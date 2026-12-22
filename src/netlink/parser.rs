use std::net::Ipv4Addr;

use log::debug;

use crate::event::{ConntrackEvent, NatEventType};

#[cfg(test)]
use super::constants::NFPROTO_IPV6;
use super::constants::{
    CTA_COUNTERS_BYTES, CTA_COUNTERS_ORIG, CTA_COUNTERS_PACKETS, CTA_COUNTERS_REPLY, CTA_IP_V4_DST,
    CTA_IP_V4_SRC, CTA_PROTO_DST_PORT, CTA_PROTO_NUM, CTA_PROTO_SRC_PORT, CTA_STATUS,
    CTA_TIMESTAMP, CTA_TIMESTAMP_EVENT, CTA_TIMESTAMP_START, CTA_TIMESTAMP_STOP, CTA_TUPLE_IP,
    CTA_TUPLE_ORIG, CTA_TUPLE_PROTO, CTA_TUPLE_REPLY, IPCTNL_MSG_CT_DELETE, IPCTNL_MSG_CT_NEW,
    IPS_NAT_MASK, NFGENMSG_LEN, NFNL_SUBSYS_CTNETLINK, NFPROTO_IPV4, NLA_ALIGNTO, NLA_HDRLEN,
    NLA_TYPE_MASK, NLMSG_HDRLEN, NLMSG_MIN_TYPE,
};

/// Parse all conntrack messages from a netlink recv buffer.
/// Calls the callback for each valid NAT event found.
pub fn parse_conntrack_messages<F>(buf: &[u8], mut callback: F)
where
    F: FnMut(ConntrackEvent),
{
    let len = buf.len();
    let mut offset = 0;

    while offset + NLMSG_HDRLEN <= len {
        // Parse nlmsghdr: u32 len, u16 type, u16 flags, u32 seq, u32 pid
        let nlmsg_len = read_u32(&buf[offset..]) as usize;
        let nlmsg_type = read_u16(&buf[offset + 4..]);

        if nlmsg_len < NLMSG_HDRLEN || nlmsg_len > len - offset {
            break;
        }

        // Only conntrack messages carry the event layout parsed below. Without
        // this check the low byte alone decides, and NLMSG_ERROR (0x2) is
        // indistinguishable from IPCTNL_MSG_CT_DELETE, as is any message from
        // another nfnetlink subsystem whose type happens to collide.
        // A well-framed control message need not carry an nfgenmsg. Skip
        // this message while preserving the rest of the datagram.
        if nlmsg_type < NLMSG_MIN_TYPE
            || (nlmsg_type >> 8) != NFNL_SUBSYS_CTNETLINK
            || nlmsg_len < NLMSG_HDRLEN + NFGENMSG_LEN
        {
            offset = nla_align(offset + nlmsg_len);
            continue;
        }

        // Determine event type from nlmsg_type subsystem message
        let msg_type = (nlmsg_type & 0xFF) as u8;
        let nat_event = match msg_type {
            IPCTNL_MSG_CT_NEW => NatEventType::Create,
            IPCTNL_MSG_CT_DELETE => NatEventType::Delete,
            _ => {
                offset = nla_align(offset + nlmsg_len);
                continue;
            }
        };

        // Parse nfgenmsg: u8 nfgen_family, u8 version, u16 res_id
        let nfgen_family = buf[offset + NLMSG_HDRLEN];

        // Only handle IPv4
        if nfgen_family != NFPROTO_IPV4 {
            offset = nla_align(offset + nlmsg_len);
            continue;
        }

        // Parse NLA tree
        let nla_start = offset + NLMSG_HDRLEN + NFGENMSG_LEN;
        let nla_end = offset + nlmsg_len;

        if let Some(event) = parse_nla_tree(nat_event, &buf[nla_start..nla_end]) {
            callback(event);
        }

        offset = nla_align(offset + nlmsg_len);
    }
}

/// Consume one aligned attribute from a nonempty sequence. A broken header
/// or length invalidates the enclosing event, including at nested levels.
#[inline]
fn next_attr<'a>(data: &mut &'a [u8]) -> Option<(u16, &'a [u8])> {
    let header = data.get(..NLA_HDRLEN)?;
    let len = usize::from(read_u16(header));
    let kind = read_u16(&header[2..]) & NLA_TYPE_MASK;
    let payload = data.get(NLA_HDRLEN..len)?;
    // Padding after the final payload need not be included in its parent.
    *data = &data[nla_align(len).min(data.len())..];
    Some((kind, payload))
}

/// Parse the NLA attribute tree within a single conntrack message.
fn parse_nla_tree(nat_event: NatEventType, mut data: &[u8]) -> Option<ConntrackEvent> {
    let mut orig = None;
    let mut reply = None;
    let mut status: u32 = 0;
    let mut orig_bytes: u64 = 0;
    let mut orig_packets: u64 = 0;
    let mut reply_bytes: u64 = 0;
    let mut reply_packets: u64 = 0;
    let mut event_time_ns = None;
    let mut flow_start_ns: Option<u64> = None;
    let mut flow_end_ns: Option<u64> = None;

    while !data.is_empty() {
        let (nla_type, payload) = next_attr(&mut data)?;
        match nla_type {
            // Defer parsing the nested tuples until we know this is NAT.
            CTA_TUPLE_ORIG => orig = Some(payload),
            CTA_TUPLE_REPLY => reply = Some(payload),
            CTA_STATUS if payload.len() == 4 => status = read_u32_be(payload),
            CTA_COUNTERS_ORIG => {
                parse_counters(payload, &mut orig_bytes, &mut orig_packets)?;
            }
            CTA_COUNTERS_REPLY => {
                parse_counters(payload, &mut reply_bytes, &mut reply_packets)?;
            }
            CTA_TIMESTAMP => {
                parse_timestamp(payload, &mut flow_start_ns, &mut flow_end_ns)?;
            }
            CTA_TIMESTAMP_EVENT if payload.len() == 8 => {
                event_time_ns = Some(read_u64_be(payload)).filter(|ns| *ns != 0);
            }
            _ => {}
        }
    }

    // Filter: must have status with NAT bits set
    if (status & IPS_NAT_MASK) == 0 {
        debug!("Skipping non-NAT event (status=0x{status:08x})");
        return None;
    }

    let orig = parse_tuple(orig?)?;
    let reply = parse_tuple(reply?)?;
    if orig.protocol != reply.protocol {
        return None;
    }

    Some(ConntrackEvent {
        nat_event,
        protocol: orig.protocol,
        src_ip: orig.src_ip,
        dst_ip: orig.dst_ip,
        src_port: orig.src_port,
        dst_port: orig.dst_port,
        // The kernel's reply tuple has both translations applied and the
        // direction reversed. An untranslated endpoint remains unchanged.
        post_nat_src_ip: reply.dst_ip,
        post_nat_src_port: reply.dst_port,
        post_nat_dst_ip: reply.src_ip,
        post_nat_dst_port: reply.src_port,
        orig_bytes,
        orig_packets,
        reply_bytes,
        reply_packets,
        event_time_ns,
        flow_start_ns,
        flow_end_ns,
    })
}

struct Tuple {
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
}

fn parse_tuple(mut data: &[u8]) -> Option<Tuple> {
    let mut addresses = None;
    let mut transport = None;
    while !data.is_empty() {
        let (kind, payload) = next_attr(&mut data)?;
        match kind {
            CTA_TUPLE_IP => addresses = Some(payload),
            CTA_TUPLE_PROTO => transport = Some(payload),
            _ => {}
        }
    }
    let (src_ip, dst_ip) = parse_tuple_ip(addresses?)?;
    let (protocol, src_port, dst_port) = parse_tuple_proto(transport?)?;
    Some(Tuple {
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
    })
}

fn parse_tuple_ip(mut data: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let mut src = None;
    let mut dst = None;
    while !data.is_empty() {
        let (kind, payload) = next_attr(&mut data)?;
        match kind {
            CTA_IP_V4_SRC => src = Some(<[u8; 4]>::try_from(payload).ok()?),
            CTA_IP_V4_DST => dst = Some(<[u8; 4]>::try_from(payload).ok()?),
            _ => {}
        }
    }
    Some((Ipv4Addr::from(src?), Ipv4Addr::from(dst?)))
}

fn parse_tuple_proto(mut data: &[u8]) -> Option<(u8, u16, u16)> {
    let mut protocol = None;
    let mut src = None;
    let mut dst = None;
    while !data.is_empty() {
        let (kind, payload) = next_attr(&mut data)?;
        match kind {
            CTA_PROTO_NUM if payload.len() == 1 => protocol = Some(payload[0]),
            CTA_PROTO_SRC_PORT => src = Some(u16::from_be_bytes(payload.try_into().ok()?)),
            CTA_PROTO_DST_PORT => dst = Some(u16::from_be_bytes(payload.try_into().ok()?)),
            _ => {}
        }
    }
    let protocol = protocol?;
    let needs_ports = matches!(
        i32::from(protocol),
        libc::IPPROTO_TCP
            | libc::IPPROTO_UDP
            | libc::IPPROTO_SCTP
            | libc::IPPROTO_DCCP
            | libc::IPPROTO_UDPLITE
    );
    match (src, dst) {
        (Some(src), Some(dst)) => Some((protocol, src, dst)),
        // Protocols such as ICMP have no transport ports.
        (None, None) if !needs_ports => Some((protocol, 0, 0)),
        _ => None,
    }
}

/// Parse `CTA_COUNTERS` nested attributes.
fn parse_counters(mut data: &[u8], bytes: &mut u64, packets: &mut u64) -> Option<()> {
    while !data.is_empty() {
        let (nla_type, payload) = next_attr(&mut data)?;
        match nla_type {
            CTA_COUNTERS_PACKETS if payload.len() >= 8 => *packets = read_u64_be(payload),
            CTA_COUNTERS_BYTES if payload.len() >= 8 => *bytes = read_u64_be(payload),
            _ => {}
        }
    }
    Some(())
}

/// Parse `CTA_TIMESTAMP` nested attributes.
///
/// A zero is how the kernel reports "not set" here rather than a real instant —
/// `stop` is zero on every CREATE, since the flow has not ended — so it is
/// dropped instead of being exported as 1970.
fn parse_timestamp(
    mut data: &[u8],
    start_ns: &mut Option<u64>,
    stop_ns: &mut Option<u64>,
) -> Option<()> {
    while !data.is_empty() {
        let (nla_type, payload) = next_attr(&mut data)?;
        match nla_type {
            CTA_TIMESTAMP_START if payload.len() >= 8 => {
                *start_ns = Some(read_u64_be(payload)).filter(|ns| *ns != 0);
            }
            CTA_TIMESTAMP_STOP if payload.len() >= 8 => {
                *stop_ns = Some(read_u64_be(payload)).filter(|ns| *ns != 0);
            }
            _ => {}
        }
    }
    Some(())
}

// Helper functions for reading native-endian and network-byte-order integers

#[inline]
fn read_u16(data: &[u8]) -> u16 {
    u16::from_ne_bytes([data[0], data[1]])
}

#[inline]
fn read_u32(data: &[u8]) -> u32 {
    u32::from_ne_bytes([data[0], data[1], data[2], data[3]])
}

#[inline]
fn read_u32_be(data: &[u8]) -> u32 {
    u32::from_be_bytes([data[0], data[1], data[2], data[3]])
}

#[inline]
fn read_u64_be(data: &[u8]) -> u64 {
    u64::from_be_bytes([
        data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
    ])
}

#[inline]
fn nla_align(len: usize) -> usize {
    (len + NLA_ALIGNTO - 1) & !(NLA_ALIGNTO - 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::constants::{IPS_DST_NAT, IPS_SRC_NAT};

    mod fixture {
        use super::{
            CTA_COUNTERS_BYTES, CTA_COUNTERS_PACKETS, CTA_IP_V4_DST, CTA_IP_V4_SRC,
            CTA_PROTO_DST_PORT, CTA_PROTO_NUM, CTA_PROTO_SRC_PORT, CTA_TIMESTAMP,
            CTA_TIMESTAMP_START, CTA_TIMESTAMP_STOP, CTA_TUPLE_IP, CTA_TUPLE_PROTO,
            NFNL_SUBSYS_CTNETLINK, NLA_ALIGNTO, NLA_HDRLEN, NLMSG_HDRLEN,
        };
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/netlink.rs"
        ));
    }
    use fixture::{attr, counters, ct_event, message, nested, timestamp, tuple};

    fn parse(buf: &[u8]) -> Vec<ConntrackEvent> {
        let mut events = Vec::new();
        parse_conntrack_messages(buf, |event| events.push(event));
        events
    }

    /// SNAT: 192.168.1.10:1234 -> 8.8.8.8:53, source rewritten to 203.0.113.5:40000.
    #[rustfmt::skip] // the tuple pair reads as a table
    fn snat_event() -> Vec<u8> {
        ct_event(
            IPCTNL_MSG_CT_NEW,
            NFPROTO_IPV4,
            &[
                tuple(CTA_TUPLE_ORIG, [192, 168, 1, 10], [8, 8, 8, 8], 6, 1234, 53),
                tuple(CTA_TUPLE_REPLY, [8, 8, 8, 8], [203, 0, 113, 5], 6, 53, 40000),
                attr(CTA_STATUS, &IPS_SRC_NAT.to_be_bytes()),
                counters(CTA_COUNTERS_ORIG, 7, 700),
                counters(CTA_COUNTERS_REPLY, 9, 900),
            ],
        )
    }

    #[test]
    fn snat_event_reports_the_translated_source() {
        let events = parse(&snat_event());
        assert_eq!(events.len(), 1);
        let e = &events[0];

        assert_eq!(e.nat_event, NatEventType::Create);
        assert_eq!(e.protocol, 6);
        assert_eq!(e.src_ip, Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(e.src_port, 1234);
        assert_eq!(e.dst_ip, Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(e.dst_port, 53);

        // The reply tuple's destination is what the source was rewritten to.
        assert_eq!(e.post_nat_src_ip, Ipv4Addr::new(203, 0, 113, 5));
        assert_eq!(e.post_nat_src_port, 40000);
        // The destination was not translated, so it is unchanged.
        assert_eq!(e.post_nat_dst_ip, Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(e.post_nat_dst_port, 53);

        assert_eq!(e.orig_packets, 7);
        assert_eq!(e.orig_bytes, 700);
        assert_eq!(e.reply_packets, 9);
        assert_eq!(e.reply_bytes, 900);
    }

    /// The timestamp extension is what makes a record's flow times real rather
    /// than "whenever the exporter got round to it".
    #[test]
    #[rustfmt::skip] // the tuple pair reads as a table
    fn flow_timestamps_come_from_the_kernel_when_the_extension_is_present() {
        let buf = ct_event(
            IPCTNL_MSG_CT_DELETE,
            NFPROTO_IPV4,
            &[
                tuple(CTA_TUPLE_ORIG, [192, 168, 1, 10], [8, 8, 8, 8], 6, 1234, 53),
                tuple(CTA_TUPLE_REPLY, [8, 8, 8, 8], [203, 0, 113, 5], 6, 53, 40000),
                attr(CTA_STATUS, &IPS_SRC_NAT.to_be_bytes()),
                timestamp(1_700_000_000_123_456_789, 1_700_000_030_987_654_321),
            ],
        );

        let events = parse(&buf);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].flow_start_ns, Some(1_700_000_000_123_456_789));
        assert_eq!(events[0].flow_end_ns, Some(1_700_000_030_987_654_321));
    }

    /// `nf_conntrack_timestamp` is off by default, and then the kernel attaches
    /// no extension at all. The event is still exported; only its times are
    /// unknown.
    #[test]
    fn an_event_without_the_extension_reports_no_flow_times() {
        let events = parse(&snat_event());
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_time_ns, None);
        assert_eq!(events[0].flow_start_ns, None);
        assert_eq!(events[0].flow_end_ns, None);
    }

    #[test]
    fn notification_time_is_independent_of_the_conntrack_lifetime() {
        let now = 1_700_000_000_123_456_789u64;
        for (payload, expected) in [
            (now.to_be_bytes().to_vec(), Some(now)),
            (vec![0; 8], None),
            (vec![1; 4], None),
        ] {
            let msg = ct_event(
                IPCTNL_MSG_CT_NEW,
                NFPROTO_IPV4,
                &[
                    tuple(CTA_TUPLE_ORIG, [10, 0, 0, 1], [10, 0, 0, 2], 6, 1000, 80),
                    tuple(
                        CTA_TUPLE_REPLY,
                        [10, 0, 0, 2],
                        [203, 0, 113, 9],
                        6,
                        80,
                        2000,
                    ),
                    attr(CTA_STATUS, &IPS_SRC_NAT.to_be_bytes()),
                    attr(27, &payload),
                ],
            );
            let events = parse(&msg);
            assert_eq!(events[0].event_time_ns, expected);
            assert_eq!(events[0].flow_start_ns, None);
            assert_eq!(events[0].flow_end_ns, None);
        }
    }

    /// A conntrack that has not been torn down carries a zero stop, which is
    /// the kernel's "not set" and not an instant in 1970.
    #[test]
    #[rustfmt::skip] // the tuple pair reads as a table
    fn a_zero_stop_is_reported_as_no_end_rather_than_the_epoch() {
        let buf = ct_event(
            IPCTNL_MSG_CT_NEW,
            NFPROTO_IPV4,
            &[
                tuple(CTA_TUPLE_ORIG, [192, 168, 1, 10], [8, 8, 8, 8], 6, 1234, 53),
                tuple(CTA_TUPLE_REPLY, [8, 8, 8, 8], [203, 0, 113, 5], 6, 53, 40000),
                attr(CTA_STATUS, &IPS_SRC_NAT.to_be_bytes()),
                timestamp(1_700_000_000_123_456_789, 0),
            ],
        );

        let events = parse(&buf);
        assert_eq!(events[0].flow_start_ns, Some(1_700_000_000_123_456_789));
        assert_eq!(events[0].flow_end_ns, None, "a CREATE has not ended");
    }

    #[test]
    #[rustfmt::skip] // the tuple pair reads as a table
    fn dnat_event_reports_the_translated_destination() {
        // 10.0.0.1:5000 -> 203.0.113.1:80, destination rewritten to 10.0.0.99:8080.
        let buf = ct_event(
            IPCTNL_MSG_CT_NEW,
            NFPROTO_IPV4,
            &[
                tuple(CTA_TUPLE_ORIG, [10, 0, 0, 1], [203, 0, 113, 1], 6, 5000, 80),
                tuple(CTA_TUPLE_REPLY, [10, 0, 0, 99], [10, 0, 0, 1], 6, 8080, 5000),
                attr(CTA_STATUS, &IPS_DST_NAT.to_be_bytes()),
            ],
        );

        let events = parse(&buf);
        assert_eq!(events.len(), 1);
        let e = &events[0];

        assert_eq!(e.post_nat_dst_ip, Ipv4Addr::new(10, 0, 0, 99));
        assert_eq!(e.post_nat_dst_port, 8080);
        // The source was not translated, so it is reported unchanged rather
        // than being confused with the rewritten destination.
        assert_eq!(e.post_nat_src_ip, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(e.post_nat_src_port, 5000);
    }

    #[test]
    #[rustfmt::skip] // the tuple pair reads as a table
    fn delete_message_yields_a_delete_event() {
        let buf = ct_event(
            IPCTNL_MSG_CT_DELETE,
            NFPROTO_IPV4,
            &[
                tuple(CTA_TUPLE_ORIG, [192, 168, 1, 10], [8, 8, 8, 8], 17, 1234, 53),
                tuple(CTA_TUPLE_REPLY, [8, 8, 8, 8], [203, 0, 113, 5], 17, 53, 40000),
                attr(CTA_STATUS, &IPS_SRC_NAT.to_be_bytes()),
            ],
        );

        let events = parse(&buf);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].nat_event, NatEventType::Delete);
    }

    #[test]
    fn events_without_nat_status_are_filtered() {
        let buf = ct_event(
            IPCTNL_MSG_CT_NEW,
            NFPROTO_IPV4,
            &[
                tuple(CTA_TUPLE_ORIG, [10, 0, 0, 1], [10, 0, 0, 2], 6, 1000, 2000),
                tuple(CTA_TUPLE_REPLY, [10, 0, 0, 2], [10, 0, 0, 1], 6, 2000, 1000),
                attr(CTA_STATUS, &0x0000_0188u32.to_be_bytes()),
            ],
        );

        assert!(parse(&buf).is_empty());
    }

    #[test]
    fn events_missing_status_are_filtered() {
        let buf = ct_event(
            IPCTNL_MSG_CT_NEW,
            NFPROTO_IPV4,
            &[
                tuple(CTA_TUPLE_ORIG, [10, 0, 0, 1], [10, 0, 0, 2], 6, 1000, 2000),
                tuple(CTA_TUPLE_REPLY, [10, 0, 0, 2], [10, 0, 0, 1], 6, 2000, 1000),
            ],
        );
        assert!(parse(&buf).is_empty());
    }

    #[test]
    #[rustfmt::skip] // the tuple pair reads as a table
    fn netlink_control_messages_are_not_events() {
        // NLMSG_ERROR is 0x2, the same low byte as IPCTNL_MSG_CT_DELETE. Without
        // a subsystem check this parses as a NAT session teardown.
        let buf = message(
            0x2,
            NFPROTO_IPV4,
            &[
                tuple(CTA_TUPLE_ORIG, [10, 0, 0, 1], [10, 0, 0, 2], 6, 1000, 2000),
                tuple(CTA_TUPLE_REPLY, [10, 0, 0, 2], [203, 0, 113, 9], 6, 2000, 1000),
                attr(CTA_STATUS, &IPS_SRC_NAT.to_be_bytes()),
            ],
        );

        assert!(parse(&buf).is_empty());
    }

    #[test]
    fn other_nfnetlink_subsystems_are_ignored() {
        // Subsystem 2 is the expectation table; its message type 0 would
        // otherwise look like IPCTNL_MSG_CT_NEW.
        let mut buf = snat_event();
        buf[4..6].copy_from_slice(&(2u16 << 8).to_ne_bytes());
        assert!(parse(&buf).is_empty());
    }

    #[test]
    fn non_ipv4_events_are_skipped() {
        let mut buf = snat_event();
        buf[NLMSG_HDRLEN] = NFPROTO_IPV6;
        assert!(parse(&buf).is_empty());
    }

    #[test]
    fn header_only_messages_do_not_hide_the_next_event() {
        for kind in [1, 3, NFNL_SUBSYS_CTNETLINK << 8] {
            // NLMSG_NOOP and NLMSG_DONE can omit the nfgenmsg entirely.
            let mut buf = vec![0u8; NLMSG_HDRLEN];
            buf[..4].copy_from_slice(&u32::try_from(NLMSG_HDRLEN).unwrap().to_ne_bytes());
            buf[4..6].copy_from_slice(&kind.to_ne_bytes());
            buf.extend_from_slice(&snat_event());
            assert_eq!(parse(&buf).len(), 1, "type {kind}");
        }
    }

    #[test]
    fn several_messages_in_one_datagram_are_all_parsed() {
        let mut buf = snat_event();
        buf.extend_from_slice(&snat_event());
        buf.extend_from_slice(&snat_event());

        assert_eq!(parse(&buf).len(), 3);
    }

    #[test]
    fn a_truncated_datagram_yields_only_whole_messages() {
        let mut buf = snat_event();
        let whole = buf.len();
        buf.extend_from_slice(&snat_event());
        buf.truncate(whole + 24); // second message cut mid-attribute

        assert_eq!(parse(&buf).len(), 1);
    }

    #[test]
    fn malformed_input_does_not_panic() {
        // Every prefix of a valid datagram, plus some obvious garbage.
        let valid = snat_event();
        for len in 0..valid.len() {
            parse(&valid[..len]);
        }
        parse(&[0xFF; 64]);
        parse(&[0x00; 64]);

        // A message claiming a length shorter than its own header must not
        // send the parser backwards or into a loop.
        let mut short = snat_event();
        short[0..4].copy_from_slice(&4u32.to_ne_bytes());
        parse(&short);
    }

    #[test]
    fn broken_attribute_lengths_discard_only_the_affected_message() {
        for broken in [
            vec![0; 4],
            vec![255; 4],
            nested(CTA_COUNTERS_ORIG, &[vec![0; 4]]),
        ] {
            let mut buf = snat_event();
            buf.extend(broken);
            let len = u32::try_from(buf.len()).unwrap();
            buf[..4].copy_from_slice(&len.to_ne_bytes());
            assert!(parse(&buf).is_empty());
            buf.extend(snat_event());
            assert_eq!(parse(&buf).len(), 1);
        }
    }

    fn tuple_with_proto(kind: u16, src: &[u8], proto: &[Vec<u8>]) -> Vec<u8> {
        nested(
            kind,
            &[
                nested(
                    CTA_TUPLE_IP,
                    &[
                        attr(CTA_IP_V4_SRC, src),
                        attr(CTA_IP_V4_DST, &[10, 0, 0, 2]),
                    ],
                ),
                nested(CTA_TUPLE_PROTO, proto),
            ],
        )
    }

    #[test]
    fn incomplete_or_inconsistent_tuples_cannot_create_zero_filled_records() {
        let status = attr(CTA_STATUS, &IPS_SRC_NAT.to_be_bytes());
        let orig = tuple(CTA_TUPLE_ORIG, [10, 0, 0, 1], [10, 0, 0, 2], 6, 1000, 80);
        let reply = |protocol| {
            tuple(
                CTA_TUPLE_REPLY,
                [10, 0, 0, 2],
                [203, 0, 113, 9],
                protocol,
                80,
                2000,
            )
        };
        let proto = [
            attr(CTA_PROTO_NUM, &[6]),
            attr(CTA_PROTO_SRC_PORT, &1000u16.to_be_bytes()),
            attr(CTA_PROTO_DST_PORT, &80u16.to_be_bytes()),
        ];
        let source = [10, 0, 0, 1];
        let partial =
            |ip: &[u8], transport: &[Vec<u8>]| tuple_with_proto(CTA_TUPLE_ORIG, ip, transport);
        for mut attrs in [
            vec![],
            vec![orig.clone()],
            vec![reply(6)],
            vec![orig, reply(17)],
            vec![partial(&source[..2], &proto), reply(6)],
            vec![partial(&source, &proto[1..]), reply(6)],
            vec![partial(&source, &proto[..1]), reply(6)],
            vec![partial(&source, &proto[..2]), reply(6)],
        ] {
            attrs.push(status.clone());
            let msg = ct_event(IPCTNL_MSG_CT_NEW, NFPROTO_IPV4, &attrs);
            assert!(parse(&msg).is_empty());
        }
    }

    #[test]
    fn portless_protocols_and_explicit_port_zero_are_valid() {
        for protocol in [1, 17, 47] {
            let mut proto = vec![attr(CTA_PROTO_NUM, &[protocol])];
            if protocol == 17 {
                proto.push(attr(CTA_PROTO_SRC_PORT, &[0, 0]));
                proto.push(attr(CTA_PROTO_DST_PORT, &[0, 0]));
            }
            let msg = ct_event(
                IPCTNL_MSG_CT_NEW,
                NFPROTO_IPV4,
                &[
                    tuple_with_proto(CTA_TUPLE_ORIG, &[10, 0, 0, 1], &proto),
                    tuple_with_proto(CTA_TUPLE_REPLY, &[10, 0, 0, 2], &proto),
                    attr(CTA_STATUS, &IPS_SRC_NAT.to_be_bytes()),
                    // An empty top-level pad can share the status attribute ID.
                    attr(CTA_STATUS, &[]),
                ],
            );
            let events = parse(&msg);
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].protocol, protocol);
            assert_eq!(events[0].src_port, 0);
            assert_eq!(events[0].post_nat_src_port, 0);
        }
    }
}
