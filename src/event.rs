use std::fmt;
use std::net::Ipv4Addr;

use crate::export::elements::{NAT44_SESSION_CREATE, NAT44_SESSION_DELETE};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatEventType {
    Create,
    Delete,
}

impl NatEventType {
    /// The natEvent code (RFC 8158), which is the same under IPFIX and
    /// `NetFlow` v9.
    pub fn nat_event_code(self) -> u8 {
        match self {
            NatEventType::Create => NAT44_SESSION_CREATE,
            NatEventType::Delete => NAT44_SESSION_DELETE,
        }
    }
}

impl fmt::Display for NatEventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NatEventType::Create => write!(f, "CREATE"),
            NatEventType::Delete => write!(f, "DELETE"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConntrackEvent {
    pub nat_event: NatEventType,
    pub protocol: u8,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub post_nat_src_ip: Ipv4Addr,
    pub post_nat_src_port: u16,
    pub post_nat_dst_ip: Ipv4Addr,
    pub post_nat_dst_port: u16,
    pub orig_bytes: u64,
    pub orig_packets: u64,
    pub reply_bytes: u64,
    pub reply_packets: u64,
    /// Kernel time of the individual notification, in Unix nanoseconds.
    /// Newer kernels can send this even when the lifetime fields are absent.
    pub event_time_ns: Option<u64>,
    /// When the kernel first saw this flow, in nanoseconds since the Unix
    /// epoch. `None` unless `nf_conntrack_timestamp` is enabled, since the
    /// timestamp extension is not attached to a conntrack without it.
    pub flow_start_ns: Option<u64>,
    /// When the kernel tore the flow down, on the same clock. `None` on a
    /// CREATE, which has not ended yet.
    pub flow_end_ns: Option<u64>,
}

impl fmt::Display for ConntrackEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} proto={} {}:{} -> {}:{} nat={}:{} -> {}:{} orig={}/{} reply={}/{}",
            self.nat_event,
            self.protocol,
            self.src_ip,
            self.src_port,
            self.dst_ip,
            self.dst_port,
            self.post_nat_src_ip,
            self.post_nat_src_port,
            self.post_nat_dst_ip,
            self.post_nat_dst_port,
            self.orig_bytes,
            self.orig_packets,
            self.reply_bytes,
            self.reply_packets,
        )
    }
}
