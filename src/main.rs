use std::ffi::CString;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::num::NonZeroU32;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::time::Instant;

use anyhow::{Context, Result};
use clap::Parser;
use log::{debug, error, info, warn};

use natstream::event::ConntrackEvent;
use natstream::export::{self, CounterWidth, Encoder, Profile, Protocol, Template};
use natstream::netlink::constants::{
    DEFAULT_RECV_BUF_SIZE, DEFAULT_SEND_BUF_SIZE, RECV_BATCH_SIZE, RECV_SLOT_SIZE, buffer_size,
    socklen,
};
use natstream::netlink::socket::ReceiveBatch;
use natstream::netlink::{NetlinkSocket, parse_conntrack_messages};
use natstream::signals::{self, SignalFd};

/// How long the supervisor waits for the worker to exit on its own after
/// SIGTERM before escalating to SIGKILL.
const WORKER_STOP_GRACE: Duration = Duration::from_secs(10);

/// Delay before the first restart, doubled on each successive failure.
const RESTART_BACKOFF_MIN: Duration = Duration::from_secs(1);

/// Ceiling for the restart delay.
const RESTART_BACKOFF_MAX: Duration = Duration::from_secs(60);

/// A worker that stayed up at least this long is treated as a fresh failure
/// rather than part of a crash loop, and resets the backoff.
const HEALTHY_RUNTIME: Duration = Duration::from_secs(60);

/// Maximum time to keep the first record of a partial message buffered.
const FLUSH_TIMEOUT: Duration = Duration::from_millis(100);

/// How often the drop and error counters are reported.
const STATS_INTERVAL_SECS: u64 = 10;

/// Batches to drain before returning to the timers.
///
/// Without a bound, traffic arriving as fast as it can be read would keep the
/// loop here indefinitely and the template retransmit would never come round.
const MAX_BATCHES_PER_POLL: usize = 64;

const CONNTRACK_ACCT_SYSCTL: &str = "/proc/sys/net/netfilter/nf_conntrack_acct";
const CONNTRACK_EVENTS_SYSCTL: &str = "/proc/sys/net/netfilter/nf_conntrack_events";
const CONNTRACK_TIMESTAMP_SYSCTL: &str = "/proc/sys/net/netfilter/nf_conntrack_timestamp";

#[derive(Parser, Debug)]
#[command(
    name = "natstream",
    version,
    about = "Conntrack NAT event IPFIX / NetFlow v9 exporter"
)]
struct Args {
    /// Flow collector address (ip:port); repeat, or separate with commas, to
    /// export the same records to several collectors
    #[arg(short, long, required = true, value_delimiter = ',')]
    collector: Vec<SocketAddr>,

    /// Netlink receive buffer size in bytes
    #[arg(long, default_value_t = DEFAULT_RECV_BUF_SIZE)]
    recv_buf: usize,

    /// UDP send buffer size in bytes
    #[arg(long, default_value_t = DEFAULT_SEND_BUF_SIZE)]
    send_buf: usize,

    /// Observation domain ID
    #[arg(long, default_value_t = 0)]
    domain_id: u32,

    /// Export protocol to speak
    #[arg(long, value_enum, default_value_t = Protocol::Ipfix)]
    protocol: Protocol,

    /// Which field set to export
    #[arg(long, value_enum, default_value_t = Profile::Full)]
    profile: Profile,

    /// Byte and packet counter width, in bytes (4 or 8)
    #[arg(long, default_value_t = 8)]
    counter_width: u8,

    /// Template ID to advertise (must be at least 256)
    #[arg(long, default_value_t = export::elements::DEFAULT_TEMPLATE_ID)]
    template_id: u16,

    /// Seconds between template retransmissions (1 to 4294967295)
    #[arg(long, default_value_t = export::elements::DEFAULT_TEMPLATE_INTERVAL_SECS)]
    template_interval: u32,

    /// Also refresh the template every N export packets (default: time only)
    #[arg(long, value_name = "N")]
    template_packets: Option<NonZeroU32>,

    /// Enable verbose (debug) logging
    #[arg(short, long)]
    verbose: bool,

    /// Run as a background daemon with self-supervision
    #[arg(long)]
    daemon: bool,

    /// In --daemon mode, append log output to this file instead of discarding it
    #[arg(long, value_name = "PATH")]
    log_file: Option<PathBuf>,

    /// Do not touch the `nf_conntrack` sysctls; assume they are already set
    #[arg(long)]
    no_sysctl: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();

    // Init logger
    let log_level = if args.verbose { "debug" } else { "info" };
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(log_level))
        .format_timestamp_millis()
        .init();

    let template = validate_config(&args)?;
    if args.daemon {
        return run_supervisor(&args, &template);
    }

    run_worker(&args, template)
}

fn validate_config(args: &Args) -> Result<Template> {
    // Validate the configuration before touching anything on the system, so a
    // bad flag is reported as a bad flag rather than as whatever fails next.
    if let Some(addr) = args.collector.iter().find(|addr| addr.port() == 0) {
        anyhow::bail!("--collector {addr} requires a nonzero destination port");
    }
    if args.template_interval == 0 {
        anyhow::bail!("--template-interval must be at least 1 second");
    }
    Template::resolve(
        args.protocol,
        args.profile,
        CounterWidth::from_bytes(args.counter_width)?,
        args.template_id,
    )
    .context("Invalid export configuration")
}

// Keep the event loop and the state it updates together.
#[allow(clippy::too_many_lines)]
fn run_worker(args: &Args, template: Template) -> Result<()> {
    info!(
        "Starting natstream worker, collectors={}",
        join_addresses(&args.collector)
    );
    apply_conntrack_sysctl_settings(args)?;

    // Consume shutdown signals through a descriptor so they are observed by the
    // same poll() that waits for netlink data, with no EINTR races.
    let signals = SignalFd::new(&[libc::SIGTERM, libc::SIGINT])
        .context("Failed to set up signal handling")?;

    // One socket per collector; every message goes to all of them.
    let collectors = open_collectors(&args.collector, args.send_buf)?;

    let limit = message_limit(&collectors);
    info!(
        "Exporting {:?}, profile={:?}, counters={}B, record={}B, template id={}, \
         UDP payload limit={limit}B, {} records alongside the template",
        template.protocol,
        template.profile,
        template.counter_width.bytes(),
        template.record_size,
        template.template_id,
        template.max_records_for_limit(limit),
    );

    let mut encoder = Encoder::new(args.domain_id, template);
    encoder.set_message_limit(limit)?;

    // Create netlink socket
    let nl_socket = NetlinkSocket::open(args.recv_buf).context("Failed to open netlink socket")?;

    let mut exporter = Exporter::new(
        encoder,
        collectors,
        Duration::from_secs(u64::from(args.template_interval)),
        args.template_packets,
    );

    let mut last_stats_time = Instant::now();
    let mut nl_drops = 0u64;
    let mut truncated_msgs: u64 = 0;
    let mut prev_truncated_msgs: u64 = 0;
    let mut foreign_msgs: u64 = 0;
    let mut prev_foreign_msgs: u64 = 0;
    let mut prev_saturated: u64 = 0;

    // Slots for the batched receive, sized once and reused.
    let mut batch = ReceiveBatch::new(RECV_BATCH_SIZE, RECV_SLOT_SIZE);

    exporter.send_startup_templates();
    info!("Listening for conntrack NAT events...");

    let stats_interval = Duration::from_secs(STATS_INTERVAL_SECS);

    let mut running = true;
    while running {
        // Check deadlines even when every poll returns immediately with data.
        let now = Instant::now();
        exporter.send_due(now);

        if now.duration_since(last_stats_time) >= stats_interval {
            exporter.refresh_path_mtu();
            let collectors = &mut exporter.collectors;
            let new_nl_drops = drop_delta(nl_drops, nl_socket.get_drops());
            nl_drops += new_nl_drops;
            let send_errors: u64 = collectors.iter().map(|c| c.send_errors).sum();
            let new_send_errors: u64 = collectors
                .iter()
                .map(|c| c.send_errors.saturating_sub(c.prev_send_errors))
                .sum();
            let new_truncated = truncated_msgs.saturating_sub(prev_truncated_msgs);
            let new_foreign = foreign_msgs.saturating_sub(prev_foreign_msgs);
            let saturated = exporter.encoder.saturated_counters();
            let new_saturated = saturated.saturating_sub(prev_saturated);
            if new_nl_drops > 0
                || new_send_errors > 0
                || new_truncated > 0
                || new_foreign > 0
                || new_saturated > 0
            {
                warn!(
                    "drops: nl_recv={new_nl_drops} udp_send={new_send_errors} truncated={new_truncated} foreign={new_foreign} clamped_counters={new_saturated} \
                     (total: nl_recv={nl_drops} udp_send={send_errors} truncated={truncated_msgs} foreign={foreign_msgs} clamped_counters={saturated})",
                );
            }
            // With several collectors the total says nothing about which one
            // is unreachable, so name the ones that failed.
            if new_send_errors > 0 && collectors.len() > 1 {
                warn!(
                    "udp_send failures by collector: {}",
                    failure_breakdown(collectors)
                );
            }
            for collector in collectors {
                collector.prev_send_errors = collector.send_errors;
            }
            prev_truncated_msgs = truncated_msgs;
            prev_foreign_msgs = foreign_msgs;
            prev_saturated = saturated;
            last_stats_time = now;
        }

        let deadline = exporter
            .next_deadline()
            .min(last_stats_time + stats_interval);
        let timeout = ms_until(deadline, Instant::now());
        let (ready, signalled) = match nl_socket.poll_with(signals.as_raw_fd(), timeout) {
            Ok(state) => state,
            Err(e) => {
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e).context("poll() on netlink socket failed");
            }
        };

        if signalled {
            for sig in signals.read_pending().context("failed to read signalfd")? {
                info!("Received signal {sig}, shutting down");
                running = false;
            }
            if !running {
                break;
            }
        }

        if !ready {
            continue;
        }

        // Drain the socket rather than going back to poll() for every
        // datagram. Under load the kernel has more queued the moment we finish
        // one batch, and a poll() per receive was half the ingest syscalls.
        for _ in 0..MAX_BATCHES_PER_POLL {
            let received = match nl_socket.recv_batch(&mut batch) {
                Ok(0) => break,
                Ok(received) => received,
                Err(e) => match e.kind() {
                    // Drained, or interrupted by a signal that the next poll()
                    // will report. Either way there is nothing more to read.
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => break,
                    _ => {
                        error!("recvmmsg() failed: {e}");
                        break;
                    }
                },
            };

            for index in 0..received {
                let (datagram, bytes) = batch.datagram(index);

                // Conntrack notifications originate in the kernel, which uses
                // port ID 0.
                if datagram.sender_portid != 0 {
                    foreign_msgs += 1;
                    continue;
                }

                if datagram.datagram_len > datagram.len {
                    truncated_msgs += 1;
                    warn!(
                        "netlink datagram truncated: kept {} of {} bytes",
                        datagram.len, datagram.datagram_len
                    );
                }

                if datagram.len == 0 {
                    continue;
                }

                parse_conntrack_messages(bytes, |event| {
                    debug!("{event}");
                    exporter.add_record(&event);
                });
            }

            // A partly filled batch means the socket had nothing more to give.
            if received < batch.capacity() {
                break;
            }
        }
    }

    if exporter.flush_deadline.is_some() {
        exporter.flush("shutdown");
    }

    info!("Worker shutting down.");
    Ok(())
}

/// Each collector gets a connected UDP socket of its own address family.
/// Linux associates route information and asynchronous errors with this
/// socket. A successful connect does not guarantee a listening peer.
struct Collector {
    addr: SocketAddr,
    socket: UdpSocket,
    /// Sends to this collector that failed since the process started.
    send_errors: u64,
    /// The value of `send_errors` at the last stats report, for the delta.
    prev_send_errors: u64,
}

impl Collector {
    fn open(addr: SocketAddr, send_buf: usize) -> Result<Self> {
        let socket = UdpSocket::bind(bind_address(addr))
            .with_context(|| format!("Failed to bind UDP socket for collector {addr}"))?;
        socket
            .connect(addr)
            .with_context(|| format!("Failed to connect UDP socket to collector {addr}"))?;
        // A full queue at one destination must not stall the other
        // collectors, netlink ingestion or signal handling.
        socket
            .set_nonblocking(true)
            .with_context(|| format!("Failed to make UDP socket nonblocking for {addr}"))?;
        // A path can shrink between MTU checks. Let Linux report EMSGSIZE
        // so the next batch can adapt without fragmenting the current one.
        let (level, option, mode) = if addr.is_ipv6() {
            (
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                libc::IPV6_PMTUDISC_DO,
            )
        } else {
            (
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                libc::IP_PMTUDISC_DO,
            )
        };
        // SAFETY: the option takes an int and the socket stays open throughout.
        if unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                option,
                (&raw const mode).cast(),
                socklen::<libc::c_int>(),
            )
        } < 0
        {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("Failed to enable path MTU discovery for {addr}"));
        }
        set_send_buf(&socket, send_buf);
        Ok(Self {
            addr,
            socket,
            send_errors: 0,
            prev_send_errors: 0,
        })
    }

    fn path_mtu(&self) -> Option<usize> {
        let (level, option) = if self.addr.is_ipv6() {
            (libc::IPPROTO_IPV6, libc::IPV6_MTU)
        } else {
            (libc::IPPROTO_IP, libc::IP_MTU)
        };
        let mut mtu: libc::c_int = 0;
        let mut len = socklen::<libc::c_int>();
        // SAFETY: both connected-socket options write an int into mtu.
        let ret = unsafe {
            libc::getsockopt(
                self.socket.as_raw_fd(),
                level,
                option,
                (&raw mut mtu).cast(),
                &raw mut len,
            )
        };
        if ret == 0 && len == socklen::<libc::c_int>() && mtu > 0 {
            usize::try_from(mtu).ok()
        } else {
            None
        }
    }
}

fn payload_limit(addr: SocketAddr, mtu: Option<usize>) -> usize {
    // RFC 7011 section 10.3.3 gives 512 bytes for the entire packet when
    // the PMTU is unknown. Reserve the IP header and the 8-byte UDP header.
    let headers = if addr.is_ipv6() { 40 + 8 } else { 20 + 8 };
    mtu.unwrap_or(512)
        .saturating_sub(headers)
        .min(export::elements::MAX_MSG_SIZE)
}

fn message_limit(collectors: &[Collector]) -> usize {
    collectors
        .iter()
        .map(|c| payload_limit(c.addr, c.path_mtu()))
        .min()
        .unwrap_or(export::elements::MAX_MSG_SIZE)
}

/// The socket must be of the collector's own family: an IPv4 socket cannot
/// `connect()` to an IPv6 collector, nor the other way round.
fn bind_address(collector: SocketAddr) -> SocketAddr {
    if collector.is_ipv6() {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    }
}

/// An IPv4-mapped address and its native IPv4 spelling reach the same UDP
/// endpoint on Linux. Keep the scope and flow info of native IPv6 addresses.
fn collector_endpoint(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => addr,
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(addr, |ip| SocketAddr::from((ip, v6.port()))),
    }
}

/// Open one socket per distinct endpoint. Fail startup if a socket or
/// local route cannot be established.
fn open_collectors(addrs: &[SocketAddr], send_buf: usize) -> Result<Vec<Collector>> {
    let mut collectors: Vec<Collector> = Vec::with_capacity(addrs.len());
    for addr in addrs.iter().copied().map(collector_endpoint) {
        if collectors.iter().any(|existing| existing.addr == addr) {
            warn!("Collector {addr} given more than once; exporting to it once");
            continue;
        }
        collectors.push(Collector::open(addr, send_buf)?);
    }
    Ok(collectors)
}

fn join_addresses(addrs: &[SocketAddr]) -> String {
    addrs
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The socket starts at zero. The low 32 bits of the running total
/// therefore equal the most recent successful kernel sample.
fn drop_delta(total: u64, sample: Option<u32>) -> u64 {
    #[allow(clippy::cast_possible_truncation)]
    let previous = total as u32;
    sample.map_or(0, |current| u64::from(current.wrapping_sub(previous)))
}

/// The collectors that failed since the last report, and how often, for the
/// stats line.
fn failure_breakdown(collectors: &[Collector]) -> String {
    collectors
        .iter()
        .filter(|c| c.send_errors > c.prev_send_errors)
        .map(|c| format!("{}={}", c.addr, c.send_errors - c.prev_send_errors))
        .collect::<Vec<_>>()
        .join(" ")
}

/// One encoder feeds all collectors. Only accepted records arm the flush
/// deadline, and unrelated netlink traffic never moves it.
struct Exporter {
    encoder: Encoder,
    collectors: Vec<Collector>,
    flush_deadline: Option<Instant>,
    next_template: Instant,
    template_interval: Duration,
    template_packets: Option<NonZeroU32>,
    packets_since_template: u32,
    retry_template: bool,
}

impl Exporter {
    fn new(
        encoder: Encoder,
        collectors: Vec<Collector>,
        template_interval: Duration,
        template_packets: Option<NonZeroU32>,
    ) -> Self {
        Self {
            encoder,
            collectors,
            flush_deadline: None,
            next_template: Instant::now(),
            template_interval,
            template_packets,
            packets_since_template: 0,
            retry_template: false,
        }
    }

    fn next_deadline(&self) -> Instant {
        self.flush_deadline
            .map_or(self.next_template, |flush| flush.min(self.next_template))
    }

    fn refresh_path_mtu(&mut self) {
        let limit = message_limit(&self.collectors);
        if limit != self.encoder.message_limit() {
            match self.encoder.set_message_limit(limit) {
                Ok(()) => info!("Adjusted UDP payload limit to {limit} bytes"),
                Err(e) => warn!("Cannot adjust to path MTU: {e}"),
            }
        }
    }

    fn begin_data(&mut self) {
        // RFC 3954 section 7 counts export packets, including a packet that
        // carries both the refreshed template and its data.
        let refresh = self
            .template_packets
            .is_some_and(|limit| self.packets_since_template >= limit.get() - 1);
        // On a local template send error the next data packet must carry
        // its own template, even before either refresh threshold is due.
        self.encoder.begin_message(refresh || self.retry_template);
        self.flush_deadline = Some(Instant::now() + FLUSH_TIMEOUT);
    }

    fn add_record(&mut self, event: &ConntrackEvent) {
        if self.flush_deadline.is_none() {
            self.begin_data();
        }
        if !self.encoder.add_record(event) {
            self.flush("full");
            self.begin_data();
            if !self.encoder.add_record(event) {
                error!("BUG: failed to add record to fresh message");
            }
        }
    }

    fn send_startup_templates(&mut self) {
        // RFC 7011 section 8.4 recommends multiple separate copies before
        // the first data. Neither copy advances the IPFIX record sequence.
        self.send_template();
        if self.encoder.protocol() == Protocol::Ipfix {
            self.send_template();
        }
    }

    fn send_template(&mut self) {
        self.encoder.begin_message(true);
        self.flush("template");
    }

    fn send_due(&mut self, now: Instant) {
        let refresh = now >= self.next_template;
        if self
            .flush_deadline
            .is_some_and(|deadline| now >= deadline || refresh)
        {
            self.flush("flush");
        }
        // A count-based refresh in the flush above already reset the timer.
        if now >= self.next_template {
            self.send_template();
        }
    }

    fn flush(&mut self, reason: &str) {
        debug_assert!(self.encoder.has_pending_output());
        let has_template = self.encoder.template_included();
        if has_template {
            self.retry_template = false;
            // Advance both triggers even if a send fails, to avoid spinning.
            self.next_template = Instant::now() + self.template_interval;
            self.packets_since_template = 0;
        } else {
            self.packets_since_template = self.packets_since_template.saturating_add(1);
        }
        // The message is encoded once; only the send() repeats per collector.
        let mut mtu_changed = false;
        let (data, count) = self.encoder.finalize();
        for collector in &mut self.collectors {
            match collector.socket.send(data) {
                Ok(_) => debug!(
                    "Sent message with {count} records to {} ({reason})",
                    collector.addr
                ),
                Err(e) => {
                    self.retry_template |= has_template;
                    mtu_changed |= e.raw_os_error() == Some(libc::EMSGSIZE);
                    collector.send_errors += 1;
                    warn!("sendto() to {} failed: {e}", collector.addr);
                }
            }
        }
        self.flush_deadline = None;
        if mtu_changed {
            self.refresh_path_mtu();
        }
    }
}

fn run_supervisor(args: &Args, template: &Template) -> Result<()> {
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(anyhow::anyhow!(
            "fork() failed: {}",
            io::Error::last_os_error()
        ));
    }
    if pid > 0 {
        info!("Daemon started, supervisor pid={pid}");
        return Ok(());
    }

    if unsafe { libc::setsid() } < 0 {
        return Err(anyhow::anyhow!(
            "setsid() failed: {}",
            io::Error::last_os_error()
        ));
    }
    redirect_stdio(args.log_file.as_deref())?;

    // SIGCHLD is included so a worker exit wakes the poll() below, letting the
    // supervisor wait on signals and child status through one descriptor.
    let signals = SignalFd::new(&[libc::SIGTERM, libc::SIGINT, libc::SIGCHLD])
        .context("Failed to set up signal handling")?;

    info!("Supervisor started, pid={}", std::process::id());
    let mut backoff = RESTART_BACKOFF_MIN;
    loop {
        let started = Instant::now();
        let child_pid = unsafe { libc::fork() };
        if child_pid < 0 {
            return Err(anyhow::anyhow!(
                "supervisor fork() failed: {}",
                io::Error::last_os_error()
            ));
        }

        if child_pid == 0 {
            // The child must not share the supervisor's signalfd or its
            // inherited signal mask.
            signals.close_in_child();
            let rc = match signals::unblock_all().context("Failed to reset signal mask") {
                Err(e) => {
                    error!("{e:#}");
                    1
                }
                Ok(()) => match run_worker(args, template.clone()) {
                    Ok(()) => 0,
                    Err(e) => {
                        error!("Worker exited with error: {e:#}");
                        1
                    }
                },
            };
            unsafe { libc::_exit(rc) };
        }

        match supervise_child(&signals, child_pid)? {
            Supervision::ShutdownRequested => break,
            Supervision::Exited(status) => {
                if !should_restart(status) {
                    info!("Worker exited cleanly; supervisor stopping");
                    break;
                }
                // A worker that stayed up is a fresh failure, not a crash loop.
                if started.elapsed() >= HEALTHY_RUNTIME {
                    backoff = RESTART_BACKOFF_MIN;
                }
                warn!("Worker terminated (status=0x{status:x}); restarting in {backoff:?}");
                if wait_before_restart(&signals, backoff)? {
                    break;
                }
                backoff = (backoff * 2).min(RESTART_BACKOFF_MAX);
            }
        }
    }

    info!("Supervisor shutting down.");
    Ok(())
}

enum Supervision {
    /// The worker exited on its own with this wait status.
    Exited(libc::c_int),
    /// A shutdown signal arrived; the worker has been stopped and reaped.
    ShutdownRequested,
}

/// Wait for the worker to exit, or for a shutdown signal — in which case the
/// signal is forwarded to the worker and we wait for it to go away.
fn supervise_child(signals: &SignalFd, child_pid: libc::pid_t) -> Result<Supervision> {
    let mut shutting_down = false;
    let mut kill_deadline: Option<Instant> = None;

    loop {
        if let Some(status) = try_reap(child_pid)? {
            return Ok(if shutting_down {
                Supervision::ShutdownRequested
            } else {
                Supervision::Exited(status)
            });
        }

        let timeout = match kill_deadline {
            Some(deadline) => ms_until(deadline, Instant::now()),
            None => -1,
        };

        let ready = match signals::poll_readable(signals.as_raw_fd(), timeout) {
            Ok(ready) => ready,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).context("poll() on signalfd failed"),
        };

        if ready {
            // SIGCHLD needs no handling beyond waking us for the reap above.
            for sig in signals
                .read_pending()
                .context("failed to read signalfd")?
                .into_iter()
                .filter(|&sig| sig != libc::SIGCHLD)
            {
                if !shutting_down {
                    info!("Received signal {sig}, stopping worker pid={child_pid}");
                    shutting_down = true;
                    unsafe { libc::kill(child_pid, libc::SIGTERM) };
                    kill_deadline = Some(Instant::now() + WORKER_STOP_GRACE);
                }
            }
        } else if kill_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            warn!(
                "Worker pid={child_pid} did not exit within {WORKER_STOP_GRACE:?}; sending SIGKILL"
            );
            unsafe { libc::kill(child_pid, libc::SIGKILL) };
            kill_deadline = None;
        }
    }
}

/// Wait out the restart backoff, returning true if a shutdown signal arrives
/// first — the delay must not make the daemon unresponsive to SIGTERM.
fn wait_before_restart(signals: &SignalFd, delay: Duration) -> Result<bool> {
    let deadline = Instant::now() + delay;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Ok(false);
        }

        let ready = match signals::poll_readable(signals.as_raw_fd(), ms_until(deadline, now)) {
            Ok(ready) => ready,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).context("poll() on signalfd failed"),
        };

        if !ready {
            continue;
        }
        if let Some(sig) = signals
            .read_pending()
            .context("failed to read signalfd")?
            .into_iter()
            .find(|&sig| sig != libc::SIGCHLD)
        {
            info!("Received signal {sig} while waiting to restart");
            return Ok(true);
        }
    }
}

/// Reap the worker if it has already exited, without blocking.
fn try_reap(child_pid: libc::pid_t) -> Result<Option<libc::c_int>> {
    let mut status: libc::c_int = 0;
    let rc = unsafe { libc::waitpid(child_pid, &raw mut status, libc::WNOHANG) };
    if rc == child_pid {
        return Ok(Some(status));
    }
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(anyhow::anyhow!("waitpid() failed: {err}"));
        }
    }
    Ok(None)
}

/// Milliseconds from `now` until `deadline`, clamped to a `poll()` timeout.
fn ms_until(deadline: Instant, now: Instant) -> i32 {
    // Rounding down the last fraction of a millisecond would spin in poll(0)
    // until the deadline actually arrives.
    let millis = deadline
        .saturating_duration_since(now)
        .as_nanos()
        .div_ceil(1_000_000);
    i32::try_from(millis).unwrap_or(i32::MAX)
}

fn should_restart(status: libc::c_int) -> bool {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status) != 0
    } else {
        libc::WIFSIGNALED(status)
    }
}

/// Detach stdio from the terminal. Log output goes to `log_file` when given;
/// otherwise it is discarded, which leaves the daemon unable to explain itself.
fn redirect_stdio(log_file: Option<&Path>) -> Result<()> {
    let devnull = open_fd(Path::new("/dev/null"), libc::O_RDWR, 0)?;

    let out_fd = match log_file {
        Some(path) => open_fd(path, libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND, 0o640)?,
        None => devnull,
    };

    let result = (|| {
        dup2_checked(devnull, libc::STDIN_FILENO)?;
        dup2_checked(out_fd, libc::STDOUT_FILENO)?;
        dup2_checked(out_fd, libc::STDERR_FILENO)
    })();

    if out_fd != devnull && out_fd > libc::STDERR_FILENO {
        unsafe { libc::close(out_fd) };
    }
    if devnull > libc::STDERR_FILENO {
        unsafe { libc::close(devnull) };
    }

    result
}

fn open_fd(path: &Path, flags: libc::c_int, mode: libc::c_uint) -> Result<libc::c_int> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("path {} contains a NUL byte", path.display()))?;
    let fd = unsafe { libc::open(c_path.as_ptr(), flags, mode) };
    if fd < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("failed to open {}", path.display()));
    }
    Ok(fd)
}

fn dup2_checked(fd: libc::c_int, target_fd: libc::c_int) -> Result<()> {
    if unsafe { libc::dup2(fd, target_fd) } < 0 {
        return Err(io::Error::last_os_error()).context("dup2() failed");
    }
    Ok(())
}

fn set_send_buf(socket: &UdpSocket, size: usize) {
    let fd = socket.as_raw_fd();
    let buf_size = buffer_size(size);

    // Try SO_SNDBUFFORCE first
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUFFORCE,
            (&raw const buf_size).cast::<libc::c_void>(),
            socklen::<libc::c_int>(),
        )
    };
    if ret < 0 {
        debug!("SO_SNDBUFFORCE failed, falling back to SO_SNDBUF");
        let ret = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&raw const buf_size).cast::<libc::c_void>(),
                socklen::<libc::c_int>(),
            )
        };
        if ret < 0 {
            warn!("Failed to set SO_SNDBUF: {}", io::Error::last_os_error());
        }
    }
}

fn apply_conntrack_sysctl_settings(args: &Args) -> Result<()> {
    if args.no_sysctl {
        info!("Skipping conntrack sysctl setup (--no-sysctl)");
        return Ok(());
    }

    // Without event delivery there is nothing at all to export, so a failure
    // here is worth refusing to start over.
    set_proc_sysctl(CONNTRACK_EVENTS_SYSCTL, "1").context(
        "failed to enable conntrack event delivery; load the nf_conntrack \
         module, run with CAP_NET_ADMIN, or pass --no-sysctl if the sysctls \
         are already set",
    )?;

    // Without accounting the flows are still exported, just with zero counters.
    // That is degraded, not fatal.
    if let Err(e) = set_proc_sysctl(CONNTRACK_ACCT_SYSCTL, "1") {
        warn!("conntrack accounting unavailable, counters will be zero: {e:#}");
    }

    // Likewise for timestamping: without it the kernel attaches no timestamp
    // extension to a conntrack, so a record's flow times fall back to when the
    // exporter saw the event rather than when the flow actually ran.
    if let Err(e) = set_proc_sysctl(CONNTRACK_TIMESTAMP_SYSCTL, "1") {
        warn!(
            "conntrack timestamping unavailable, flow timestamps will report \
             when the event was observed rather than when the flow ran: {e:#}"
        );
    }

    Ok(())
}

fn set_proc_sysctl(path: &str, value: &str) -> Result<()> {
    let desired = format!("{value}\n");
    let current = fs::read_to_string(path)
        .with_context(|| format!("failed to read sysctl {path}"))?
        .trim()
        .to_string();

    if current != value {
        fs::write(path, desired.as_bytes())
            .with_context(|| format!("failed to write sysctl {path}={value}"))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    use std::sync::atomic::{AtomicU32, Ordering};

    // ---- Supervisor restart policy ----

    /// Real wait statuses rather than hand-assembled ones, so the test cannot
    /// agree with a wrong idea of the encoding.
    fn wait_status(shell: &str) -> libc::c_int {
        use std::os::unix::process::ExitStatusExt;
        Command::new("/bin/sh")
            .arg("-c")
            .arg(shell)
            .status()
            .expect("failed to run /bin/sh")
            .into_raw()
    }

    /// A worker that exited cleanly asked to stop; restarting it would fight
    /// the operator. Anything else is a failure worth restarting.
    #[test]
    fn only_a_clean_exit_stops_the_supervisor() {
        assert!(!should_restart(wait_status("exit 0")));

        for code in [1, 2, 42, 127] {
            assert!(
                should_restart(wait_status(&format!("exit {code}"))),
                "exit {code} should restart"
            );
        }
    }

    #[test]
    fn a_worker_killed_by_a_signal_is_restarted() {
        // The crash this whole supervisor exists for.
        assert!(should_restart(wait_status("kill -9 $$")));
        assert!(should_restart(wait_status("kill -SEGV $$")));
        assert!(should_restart(wait_status("kill -TERM $$")));
    }

    // ---- poll() timeout arithmetic ----

    #[test]
    fn a_future_deadline_becomes_its_distance_in_milliseconds() {
        let now = Instant::now();
        assert_eq!(ms_until(now + Duration::from_millis(250), now), 250);
        assert_eq!(ms_until(now + Duration::from_secs(30), now), 30_000);
        assert_eq!(ms_until(now + Duration::from_nanos(1), now), 1);
        assert_eq!(ms_until(now + Duration::from_micros(1_001), now), 2);
    }

    /// A deadline already past must poll without waiting, not block forever —
    /// a negative timeout means "block" to `poll()`.
    #[test]
    fn a_deadline_already_past_yields_a_zero_timeout() {
        let now = Instant::now();
        assert_eq!(
            ms_until(now.checked_sub(Duration::from_secs(1)).unwrap(), now),
            0
        );
        assert_eq!(ms_until(now, now), 0);
    }

    /// `poll()` takes an int; a duration that would overflow it must clamp to a
    /// long wait rather than wrapping into a negative "block forever".
    #[test]
    fn an_enormous_deadline_clamps_instead_of_wrapping() {
        let now = Instant::now();
        let timeout = ms_until(now + Duration::from_secs(60 * 60 * 24 * 365), now);
        assert!(timeout > 0, "must not wrap negative");
        assert_eq!(timeout, i32::MAX);
    }

    // ---- sysctl handling ----

    fn temp_path(name: &str) -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let mut path = std::env::temp_dir();
        path.push(format!(
            "natstream_test_{}_{}_{name}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        path
    }

    fn write_file(path: &Path, contents: &str) {
        fs::write(path, contents).unwrap();
    }

    #[test]
    fn a_sysctl_holding_the_wrong_value_is_rewritten() {
        let path = temp_path("events");
        write_file(&path, "0\n");

        set_proc_sysctl(path.to_str().unwrap(), "1").unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), "1\n");
        fs::remove_file(&path).ok();
    }

    /// /proc/sys returns the value with a trailing newline, which is not part
    /// of the value.
    #[test]
    fn surrounding_whitespace_is_not_part_of_the_value() {
        for already_set in ["1\n", "1", "  1  \n", "1\n\n"] {
            let path = temp_path("acct");
            write_file(&path, already_set);

            set_proc_sysctl(path.to_str().unwrap(), "1").unwrap();

            assert_eq!(
                fs::read_to_string(&path).unwrap(),
                already_set,
                "{already_set:?} already reads as 1 and must be left alone"
            );
            fs::remove_file(&path).ok();
        }
    }

    /// Writing a sysctl that already holds the right value is not just wasted
    /// work: on a host where /proc/sys is read-only, the write fails and the
    /// exporter would refuse to start over a setting that was already correct.
    #[test]
    fn a_sysctl_already_holding_the_value_is_not_written() {
        let path = temp_path("readonly");
        write_file(&path, "1\n");

        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();

        let result = set_proc_sysctl(path.to_str().unwrap(), "1");

        // root ignores the permission bits, so the read-only file only proves
        // anything for an unprivileged run; the Ok is checked either way.
        assert!(result.is_ok(), "{:?}", result.err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "1\n");

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).ok();
        fs::remove_file(&path).ok();
    }

    /// The usual cause is `nf_conntrack` not being loaded, so the message has to
    /// name the path the operator should go looking for.
    #[test]
    fn a_missing_sysctl_reports_the_path_it_could_not_read() {
        let path = temp_path("absent");
        let err = set_proc_sysctl(path.to_str().unwrap(), "1").unwrap_err();

        let message = format!("{err:#}");
        assert!(message.contains("failed to read sysctl"), "{message}");
        assert!(message.contains(path.to_str().unwrap()), "{message}");
    }

    // ---- Command line ----

    fn parse(args: &[&str]) -> Args {
        let mut command_line = vec!["natstream"];
        command_line.extend_from_slice(args);
        Args::try_parse_from(command_line).expect("arguments should parse")
    }

    #[test]
    fn the_command_line_definition_is_well_formed() {
        use clap::CommandFactory;
        Args::command().debug_assert();
    }

    #[test]
    fn help_reports_the_resolved_field_counts_for_each_profile() {
        use clap::CommandFactory;
        let help = Args::command().render_long_help().to_string();
        for profile in [Profile::Full, Profile::NatSource, Profile::FlowOnly] {
            let count = |protocol| {
                Template::resolve(protocol, profile, CounterWidth::Eight, 256)
                    .unwrap()
                    .field_count()
            };
            let counts = format!(
                "{} IPFIX fields, {} v9 fields",
                count(Protocol::Ipfix),
                count(Protocol::Netflow9)
            );
            assert!(help.contains(&counts), "{profile:?} should list {counts}");
        }
    }

    /// The defaults are documented in the README and in the field-layout table,
    /// so changing one silently changes what every existing deployment exports.
    #[test]
    fn the_documented_defaults_apply_when_nothing_is_given() {
        let args = parse(&["--collector", "203.0.113.10:4739"]);

        assert_eq!(
            args.collector,
            vec!["203.0.113.10:4739".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(args.protocol, Protocol::Ipfix);
        assert_eq!(args.profile, Profile::Full);
        assert_eq!(args.counter_width, 8);
        assert_eq!(args.template_id, 256);
        assert_eq!(args.template_interval, 5);
        assert_eq!(args.template_packets, None);
        assert_eq!(args.domain_id, 0);
        assert_eq!(args.recv_buf, DEFAULT_RECV_BUF_SIZE);
        assert_eq!(args.send_buf, DEFAULT_SEND_BUF_SIZE);
        assert!(!args.verbose);
        assert!(!args.daemon);
        assert!(!args.no_sysctl);
        assert_eq!(args.log_file, None);
    }

    #[test]
    fn the_collector_is_required() {
        let err = Args::try_parse_from(["natstream"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn the_collector_must_be_an_address_and_port() {
        for bad in [
            "203.0.113.10",
            "not-an-address",
            "203.0.113.10:notaport",
            "",
        ] {
            assert!(
                Args::try_parse_from(["natstream", "--collector", bad]).is_err(),
                "{bad:?} should not parse as a collector"
            );
        }

        // An IPv6 collector is a valid endpoint even though the exported flows
        // are IPv4.
        let args = parse(&["-c", "[2001:db8::1]:4739"]);
        assert_eq!(args.collector[0].port(), 4739);
        assert!(args.collector[0].is_ipv6());
    }

    /// Both spellings of a multi-collector export, since the README offers
    /// each: a repeated flag, and one comma-separated value.
    #[test]
    fn several_collectors_are_accepted_repeated_or_comma_separated() {
        let expected: Vec<SocketAddr> = vec![
            "203.0.113.10:4739".parse().unwrap(),
            "198.51.100.7:2055".parse().unwrap(),
        ];

        let repeated = parse(&["-c", "203.0.113.10:4739", "-c", "198.51.100.7:2055"]);
        assert_eq!(repeated.collector, expected);

        let comma_separated = parse(&["-c", "203.0.113.10:4739,198.51.100.7:2055"]);
        assert_eq!(comma_separated.collector, expected);

        // The delimiter must not split an IPv6 address, which has no commas
        // but plenty of colons.
        let mixed = parse(&["-c", "[2001:db8::1]:4739,198.51.100.7:2055"]);
        assert_eq!(mixed.collector.len(), 2);
        assert!(mixed.collector[0].is_ipv6());
    }

    #[test]
    fn udp_payload_limits_include_both_transport_and_network_headers() {
        let v4 = "127.0.0.1:4739".parse().unwrap();
        let v6 = "[::1]:4739".parse().unwrap();
        assert_eq!(payload_limit(v4, Some(1500)), 1472);
        assert_eq!(payload_limit(v6, Some(1500)), 1452);
        assert_eq!(payload_limit(v6, Some(1280)), 1232);
        assert_eq!(payload_limit(v4, None), 484);
        assert_eq!(payload_limit(v6, None), 464);
        assert_eq!(
            payload_limit(v4, Some(9000)),
            export::elements::MAX_MSG_SIZE
        );
        assert_eq!(payload_limit(v4, Some(20)), 0);
    }

    /// A collector reached over IPv6 needs an IPv6 socket; connecting an
    /// `AF_INET` socket to it fails outright.
    #[test]
    fn the_socket_family_follows_the_collector() {
        let v4: SocketAddr = "203.0.113.10:4739".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:4739".parse().unwrap();

        assert!(bind_address(v4).is_ipv4());
        assert!(bind_address(v6).is_ipv6());
        assert_eq!(bind_address(v4).port(), 0);
        assert_eq!(bind_address(v6).port(), 0);
    }

    /// Exporting to the same collector twice would show up there as every flow
    /// counted twice, which is worse than the typo that caused it.
    #[test]
    fn mapped_collectors_use_ipv4_without_losing_native_ipv6_scope() {
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:4739".parse().unwrap();
        assert_eq!(
            collector_endpoint(mapped),
            "127.0.0.1:4739".parse().unwrap()
        );
        for addr in ["[::1]:4739", "[fe80::1%3]:2055"] {
            let addr = addr.parse().unwrap();
            assert_eq!(collector_endpoint(addr), addr);
        }
    }

    #[test]
    fn a_collector_named_twice_is_exported_to_once() {
        let first: SocketAddr = "127.0.0.1:4739".parse().unwrap();
        let second: SocketAddr = "127.0.0.1:2055".parse().unwrap();
        let mapped = "[::ffff:127.0.0.1]:4739".parse().unwrap();
        let collectors = open_collectors(&[mapped, second, first, second], DEFAULT_SEND_BUF_SIZE)
            .expect("loopback");

        assert_eq!(
            collectors.iter().map(|c| c.addr).collect::<Vec<_>>(),
            vec![first, second]
        );
    }

    #[test]
    fn a_failed_template_send_includes_the_template_in_the_next_packet() {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = receiver.local_addr().unwrap();
        // An unconnected socket makes send() fail deterministically.
        let collector = Collector {
            socket: UdpSocket::bind("127.0.0.1:0").unwrap(),
            addr,
            send_errors: 0,
            prev_send_errors: 0,
        };
        let template =
            Template::resolve(Protocol::Netflow9, Profile::Full, CounterWidth::Eight, 256).unwrap();
        let mut exporter = Exporter::new(
            Encoder::new(0, template),
            vec![collector],
            Duration::from_secs(60),
            None,
        );
        exporter.send_startup_templates();
        assert_eq!(exporter.collectors[0].send_errors, 1);
        assert!(exporter.next_deadline() > Instant::now());

        exporter.collectors[0].socket.connect(addr).unwrap();
        exporter.begin_data();
        assert!(exporter.encoder.template_included());
        exporter.flush("retry");
        exporter.begin_data();
        assert!(!exporter.encoder.template_included());
    }

    /// The point of the whole feature: two collectors, one encode, and the
    /// same bytes at both ends.
    #[test]
    fn every_collector_receives_the_same_message() {
        // Bind the receiving ends first, so the ports are real and free.
        let first = UdpSocket::bind("127.0.0.1:0").expect("loopback");
        let second = UdpSocket::bind("127.0.0.1:0").expect("loopback");
        for socket in [&first, &second] {
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
        }
        let addrs = vec![first.local_addr().unwrap(), second.local_addr().unwrap()];

        let collectors = open_collectors(&addrs, DEFAULT_SEND_BUF_SIZE).expect("loopback");
        let template = Template::resolve(
            Protocol::Ipfix,
            Profile::Full,
            CounterWidth::from_bytes(8).unwrap(),
            export::elements::DEFAULT_TEMPLATE_ID,
        )
        .unwrap();
        let mut exporter = Exporter::new(
            Encoder::new(0, template),
            collectors,
            Duration::from_secs(5),
            None,
        );
        exporter.send_startup_templates();

        let mut at_first = [0u8; 2048];
        let mut at_second = [0u8; 2048];
        let first_len = first
            .recv(&mut at_first)
            .expect("nothing at the first collector");
        let second_len = second
            .recv(&mut at_second)
            .expect("nothing at the second collector");

        assert_eq!(at_first[..first_len], at_second[..second_len]);
        assert!(first_len > 0);
        assert!(exporter.collectors.iter().all(|c| c.send_errors == 0));
    }

    #[test]
    fn collector_backpressure_cannot_block_the_event_loop() {
        let addr = "127.0.0.1:4739".parse().unwrap();
        let collector = Collector::open(addr, DEFAULT_SEND_BUF_SIZE).unwrap();
        // SAFETY: F_GETFL only reads the open socket's status flags.
        let flags = unsafe { libc::fcntl(collector.socket.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::O_NONBLOCK, 0);
    }

    #[test]
    fn drop_accounting_survives_unavailable_samples_and_counter_wrap() {
        let mut total = 0u64;
        for (sample, expected_delta) in [
            (Some(5), 5),
            (None, 0),
            (Some(8), 3),
            (Some(u32::MAX), u64::from(u32::MAX) - 8),
            (Some(0), 1),
            (None, 0),
            (Some(2), 2),
        ] {
            let delta = drop_delta(total, sample);
            assert_eq!(delta, expected_delta);
            total += delta;
        }
        assert_eq!(total, (1u64 << 32) + 2);
    }

    /// The per-collector counters exist so the stats line can say which
    /// destination stopped answering; the total alone cannot.
    #[test]
    fn the_failure_breakdown_names_only_the_collectors_that_failed() {
        let addrs: Vec<SocketAddr> = vec![
            "127.0.0.1:4739".parse().unwrap(),
            "127.0.0.1:2055".parse().unwrap(),
        ];
        let mut collectors = open_collectors(&addrs, DEFAULT_SEND_BUF_SIZE).expect("loopback");
        collectors[0].send_errors = 7;
        collectors[0].prev_send_errors = 4;

        assert_eq!(failure_breakdown(&collectors), "127.0.0.1:4739=3");
    }

    /// The value names the README tells operators to put in `EXPORTER_OPTS`.
    #[test]
    fn the_documented_enum_values_are_accepted() {
        assert_eq!(
            parse(&["-c", "10.0.0.1:1", "--protocol", "netflow9"]).protocol,
            Protocol::Netflow9
        );
        assert_eq!(
            parse(&["-c", "10.0.0.1:1", "--protocol", "ipfix"]).protocol,
            Protocol::Ipfix
        );
        assert_eq!(
            parse(&["-c", "10.0.0.1:1", "--profile", "nat-source"]).profile,
            Profile::NatSource
        );
        assert_eq!(
            parse(&["-c", "10.0.0.1:1", "--profile", "flow-only"]).profile,
            Profile::FlowOnly
        );
        assert_eq!(
            parse(&["-c", "10.0.0.1:1", "--profile", "full"]).profile,
            Profile::Full
        );
    }

    #[test]
    fn an_unknown_protocol_or_profile_is_refused() {
        for args in [
            ["--protocol", "netflow5"],
            ["--protocol", "sflow"],
            ["--profile", "everything"],
        ] {
            assert!(
                Args::try_parse_from(["natstream", "-c", "10.0.0.1:1", args[0], args[1]]).is_err(),
                "{args:?} should be refused"
            );
        }
    }

    #[test]
    fn the_remaining_options_are_carried_through() {
        let args = parse(&[
            "-c",
            "203.0.113.10:2055",
            "--counter-width",
            "4",
            "--template-id",
            "300",
            "--template-interval",
            "60",
            "--template-packets",
            "20",
            "--domain-id",
            "100",
            "--recv-buf",
            "8388608",
            "--send-buf",
            "8388608",
            "--log-file",
            "/var/log/natstream.log",
            "--verbose",
            "--daemon",
            "--no-sysctl",
        ]);

        assert_eq!(args.counter_width, 4);
        assert_eq!(args.template_id, 300);
        assert_eq!(args.template_interval, 60);
        assert_eq!(args.template_packets, NonZeroU32::new(20));
        assert_eq!(args.domain_id, 100);
        assert_eq!(args.recv_buf, 8 * 1024 * 1024);
        assert_eq!(args.send_buf, 8 * 1024 * 1024);
        assert_eq!(args.log_file, Some(PathBuf::from("/var/log/natstream.log")));
        assert!(args.verbose);
        assert!(args.daemon);
        assert!(args.no_sysctl);
    }

    #[test]
    fn the_short_flags_match_their_long_forms() {
        let short = parse(&["-c", "10.0.0.1:4739", "-v"]);
        let long = parse(&["--collector", "10.0.0.1:4739", "--verbose"]);

        assert_eq!(short.collector, long.collector);
        assert_eq!(short.verbose, long.verbose);
    }
}
