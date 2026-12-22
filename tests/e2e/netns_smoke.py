"""End-to-end smoke test: real conntrack NAT events through the real exporter.

Runs inside a user + network namespace (see `run-netns.sh`), where an
unprivileged user holds CAP_NET_ADMIN over a network stack of its own. That is
enough to set the conntrack sysctls, install a NAT rule and join the conntrack
netlink group, so the exporter runs exactly as it does in production — no
netlink is faked and no record is hand-assembled.

The flow it builds, and everything it asserts about the export, live in
`natflow.py`, which the QEMU test shares.
"""

import argparse
import contextlib
import os
import socket
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from flowdecode import Collector, describe  # noqa: E402
from natflow import (  # noqa: E402
    COLLECTOR_HOST,
    COLLECTOR_PORT,
    REAL_IP,
    REAL_PORT,
    STARTUP_TEMPLATES,
    TEMPLATE_INTERVAL,
    VIRTUAL_IP,
    VIRTUAL_PORT,
    Failure,
    check,
    collect_the_session,
    exchange_packets,
    run,
    setup_nat,
    verify_export,
)


# The second destination for --fanout. Any free port will do; this one is next
# to the first so a packet capture reads in one glance.
MIRROR_PORT = COLLECTOR_PORT + 1


def verify_fanout(primary, mirror, log_text):
    """The second collector must receive the whole export, not a share of it."""
    mirror.collect_until(lambda c: len(c.records) >= len(primary.records), 10)

    expected = [describe(record) for record in primary.records]
    received = [describe(record) for record in mirror.records]
    check(received == expected,
          "the second collector received a different export:\n"
          + "\n".join(f"  first:  {line}" for line in expected) + "\n"
          + "\n".join(f"  second: {line}" for line in received)
          + f"\n--- exporter ---\n{log_text}")
    check(mirror.templates,
          "the second collector never received a template, so it could not "
          f"have decoded anything\n--- exporter ---\n{log_text}")


class Exporter:
    """The exporter under test, with its log captured for assertions."""

    def __init__(self, binary, collector, extra_args, verbose=True):
        # Debug logging formats and writes a line per event. That is what the
        # smoke test reads its assertions from, and exactly what a throughput
        # measurement must not pay for.
        verbosity = ["--verbose"] if verbose else []
        self.command = [binary, "--collector", collector, *verbosity, *extra_args]
        self.process = None
        self.log = []
        self._reader = None

    def __enter__(self):
        self.process = subprocess.Popen(
            self.command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        self._reader = threading.Thread(target=self._drain, daemon=True)
        self._reader.start()
        return self

    def _drain(self):
        for line in self.process.stdout:
            self.log.append(line.rstrip("\n"))

    def wait_for_log(self, needle, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if any(needle in line for line in self.log):
                return True
            if self.process.poll() is not None:
                return False
            time.sleep(0.02)
        return False

    @property
    def log_text(self):
        return "\n".join(self.log)

    def __exit__(self, *_):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        if self._reader is not None:
            self._reader.join(timeout=2)


def verify_path_mtu(collector, mirror, mtu):
    """Send a burst large enough to exceed one IPv6 datagram."""
    check(collector.collect_until(lambda c: bool(c.templates), 5),
          "the startup template never arrived")
    with contextlib.ExitStack() as stack:
        def udp_socket():
            return stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))

        udp_socket().bind((REAL_IP, REAL_PORT))
        for _ in range(40):
            udp_socket().sendto(b"x", (VIRTUAL_IP, VIRTUAL_PORT))
        for destination in (collector, mirror):
            check(destination.collect_until(lambda c: len(c.records) >= 40, 5),
                  f"missing records at {destination.address}")
    packets = [m.raw for m in collector.messages if m.records]
    check(packets == [m.raw for m in mirror.messages if m.records],
          "IPv4 and IPv6 collectors received different data")
    check(all(len(p) + 48 <= mtu for p in packets),
          f"UDP payload exceeded the IPv6 path budget of {mtu - 48} bytes")
    print(f"ok: IPv4 and IPv6 at MTU {mtu}, data sizes "
          f"{[len(p) for p in packets]}", flush=True)


def verify_busy_timers(collector, protocol):
    """Keep netlink readable without filling the partial NAT message."""
    check(collector.collect_until(lambda c: bool(c.templates), 5),
          "the startup template never arrived")
    started = time.monotonic()
    port = exchange_packets()
    first_seen = None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink:
        sink.bind((COLLECTOR_HOST, 0))
        while time.monotonic() - started < 2 * TEMPLATE_INTERVAL:
            # A fresh source port creates a new, untranslated conntrack.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.sendto(b".", sink.getsockname())
            collector.collect_until(lambda _: False, 0.015)
            if collector.records and first_seen is None:
                first_seen = time.monotonic() - started
            if sum(bool(m.templates) for m in collector.messages) > STARTUP_TEMPLATES[protocol]:
                break
    check(first_seen is not None and first_seen < TEMPLATE_INTERVAL / 2,
          f"unrelated traffic delayed the partial message ({first_seen}s)")
    check([r["sourceTransportPort"] for r in collector.records] == [port],
          "the one NAT record was lost or duplicated")
    check(sum(bool(m.templates) for m in collector.messages) > STARTUP_TEMPLATES[protocol],
          "continuous unrelated traffic prevented template refresh")
    print(f"ok: partial message after {first_seen:.3f}s and template refreshed "
          "during continuous non-NAT traffic", flush=True)


def verify_packet_refresh(collector, interval):
    """Force one data packet per flow and check two complete refresh cycles."""
    check(collector.collect_until(lambda c: bool(c.templates), 5),
          "the startup template never arrived")
    for number in range(1, 2 * interval + 1):
        port = exchange_packets()
        check(collector.collect_until(lambda c: len(c.records) == number, 3),
              f"missing record for flow {number}")
        packet = collector.messages[-1]
        check(packet.records[0]["sourceTransportPort"] == port,
              f"wrong record for flow {number}")
        check(bool(packet.templates) == (number % interval == 0),
              f"wrong template refresh at data packet {number}")
    print(f"ok: template every {interval} export packet(s)", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exporter", required=True, help="path to the binary")
    parser.add_argument("--protocol", default="ipfix", choices=["ipfix", "netflow9"])
    parser.add_argument("--profile", default="full",
                        choices=["full", "nat-source", "flow-only"])
    parser.add_argument("--counter-width", default="8", choices=["4", "8"])
    parser.add_argument("--timeout", type=float, default=30,
                        help="seconds to wait for the expected records")
    parser.add_argument("--mtu", type=int, choices=[1280, 1500],
                        help="check the shared UDP payload budget for IPv4 and IPv6")
    parser.add_argument("--busy", action="store_true",
                        help="exercise export timers under non-NAT traffic")
    parser.add_argument("--template-packets", type=int, choices=[1, 2],
                        help="exercise packet-count template refresh")
    parser.add_argument("--fanout", action="store_true",
                        help="export to a second collector as well, and check "
                             "both received the same records")
    args = parser.parse_args()

    setup_nat()

    extra = [
        "--protocol", args.protocol,
        "--profile", args.profile,
        "--counter-width", args.counter_width,
        "--template-interval", "60" if args.template_packets else str(TEMPLATE_INTERVAL),
    ]
    if args.template_packets:
        extra.extend(["--template-packets", str(args.template_packets)])

    with contextlib.ExitStack() as stack:
        collector = stack.enter_context(Collector(COLLECTOR_HOST, COLLECTOR_PORT))
        target = f"{COLLECTOR_HOST}:{COLLECTOR_PORT}"

        mirror = None
        if args.mtu:
            run("ip", "link", "set", "dev", "lo", "mtu", str(args.mtu))
            mirror = stack.enter_context(Collector("::1", MIRROR_PORT))
            target += f",{mirror.address}"
        elif args.fanout:
            mirror = stack.enter_context(Collector(COLLECTOR_HOST, MIRROR_PORT))
            target += f",{COLLECTOR_HOST}:{MIRROR_PORT}"

        exporter = stack.enter_context(Exporter(args.exporter, target, extra))

        if not exporter.wait_for_log("Listening for conntrack NAT events", 15):
            raise Failure(
                "the exporter never reached its event loop:\n" + exporter.log_text)

        # The startup line the README promises, reporting the resolved shape.
        check(any("Exporting" in line and "record=" in line for line in exporter.log),
              "the effective configuration was not logged:\n" + exporter.log_text)

        if args.mtu:
            verify_path_mtu(collector, mirror, args.mtu)
            return 0
        if args.busy:
            verify_busy_timers(collector, args.protocol)
            return 0
        if args.template_packets:
            verify_packet_refresh(collector, args.template_packets)
            return 0

        client_port, arrived = collect_the_session(
            collector, args.timeout, args.profile)

        verify_export(collector, client_port, arrived, args.protocol,
                      args.profile, args.counter_width,
                      extra_context=f"\n--- exporter ---\n{exporter.log_text}")

        if mirror is not None:
            verify_fanout(collector, mirror, exporter.log_text)

        print(f"ok: {args.protocol}/{args.profile}/{args.counter_width}B — "
              f"{len(collector.records)} record(s) over "
              f"{len(collector.messages)} message(s)"
              + (f", mirrored to {len(mirror.records)} record(s) at "
                 f"{mirror.address}" if mirror is not None else ""), flush=True)
        for record in collector.records:
            print(f"  {describe(record)}", flush=True)

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Failure as error:
        print(f"FAIL: {error}", file=sys.stderr, flush=True)
        sys.exit(1)
