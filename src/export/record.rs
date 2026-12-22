//! Data records are the field values concatenated in template order. IPFIX
//! and `NetFlow` v9 share the field writer but use different clocks for flow
//! times. IPFIX NAT records also include an absolute event time (RFC 8158).

use std::time::Duration;

use crate::event::{ConntrackEvent, NatEventType};

use super::template::{FieldSource, ResolvedField};

/// A field's value, before it is written at the width the template advertises.
enum Value {
    Byte(u8),
    Port(u16),
    Addr([u8; 4]),
    Counter(u64),
    Timestamp(u64),
}

/// What a flow timestamp is measured against, which is the one part of a record
/// the two protocols do not agree on.
///
/// IPFIX carries `flowStart/EndMilliseconds`, absolute milliseconds since the
/// Unix epoch. `NetFlow` v9 carries `FIRST/LAST_SWITCHED`, milliseconds counted
/// from the same zero as its header's sysUpTime — so encoding one needs to know
/// where that zero is.
#[derive(Debug, Clone, Copy)]
pub struct TimeBase {
    /// Wall clock when the exporter last looked, in nanoseconds since the
    /// epoch. Stands in for a flow timestamp the kernel did not report.
    pub observed_ns: u64,
    /// Monotonic time since the exporter started, sampled at observation.
    /// Only v9 needs to translate wall time into uptime.
    uptime_ns: Option<u64>,
}

impl TimeBase {
    pub fn ipfix(observed_ns: u64) -> Self {
        Self {
            observed_ns,
            uptime_ns: None,
        }
    }

    pub fn netflow9(observed_ns: u64, uptime: Duration) -> Self {
        Self {
            observed_ns,
            uptime_ns: Some(u64::try_from(uptime.as_nanos()).unwrap_or(u64::MAX)),
        }
    }

    /// An epoch-nanosecond instant, in the units the protocol's timestamp
    /// element carries.
    fn encode(self, ns: u64) -> u64 {
        // Subtract before rounding. Truncating two wall timestamps separately
        // can place a record 1 ms beyond the header's monotonic sysUpTime.
        // Clamp future wall times to now and pre-restart flows to uptime zero.
        let timestamp_ns = match self.uptime_ns {
            Some(uptime) => uptime.saturating_sub(self.observed_ns.saturating_sub(ns)),
            None => ns,
        };
        timestamp_ns / 1_000_000
    }

    /// RFC 8158 timestamps the event itself. When the kernel lacks a
    /// notification timestamp, use the corresponding lifetime endpoint.
    fn observation_ms(self, event: &ConntrackEvent) -> u64 {
        let endpoint = match event.nat_event {
            NatEventType::Create => event.flow_start_ns,
            NatEventType::Delete => event.flow_end_ns,
        };
        event.event_time_ns.or(endpoint).unwrap_or(self.observed_ns) / 1_000_000
    }

    /// NEW can carry only the event timestamp. If DELETE lacks the start,
    /// use the stop as both endpoints to avoid a negative duration.
    fn start_of(self, event: &ConntrackEvent) -> u64 {
        self.encode(
            event
                .flow_start_ns
                .or(event.flow_end_ns)
                .or(event.event_time_ns)
                .unwrap_or(self.observed_ns),
        )
    }

    /// When the flow ended. A CREATE has not ended, so it reports the instant
    /// it began — a zero-length flow, which is what a session-create record is.
    fn end_of(self, event: &ConntrackEvent) -> u64 {
        let fallback = match event.nat_event {
            NatEventType::Create => event.flow_start_ns.or(event.event_time_ns),
            NatEventType::Delete => event.event_time_ns,
        };
        self.encode(event.flow_end_ns.or(fallback).unwrap_or(self.observed_ns))
    }
}

fn value_of(source: FieldSource, event: &ConntrackEvent, time: TimeBase) -> Value {
    match source {
        FieldSource::NatEvent => Value::Byte(event.nat_event.nat_event_code()),
        FieldSource::Protocol => Value::Byte(event.protocol),
        FieldSource::SrcIp => Value::Addr(event.src_ip.octets()),
        FieldSource::DstIp => Value::Addr(event.dst_ip.octets()),
        FieldSource::SrcPort => Value::Port(event.src_port),
        FieldSource::DstPort => Value::Port(event.dst_port),
        FieldSource::PostNatSrcIp => Value::Addr(event.post_nat_src_ip.octets()),
        FieldSource::PostNatSrcPort => Value::Port(event.post_nat_src_port),
        FieldSource::PostNatDstIp => Value::Addr(event.post_nat_dst_ip.octets()),
        FieldSource::PostNatDstPort => Value::Port(event.post_nat_dst_port),
        FieldSource::OrigBytes => Value::Counter(event.orig_bytes),
        FieldSource::OrigPackets => Value::Counter(event.orig_packets),
        FieldSource::ReplyBytes => Value::Counter(event.reply_bytes),
        FieldSource::ReplyPackets => Value::Counter(event.reply_packets),
        FieldSource::FlowStart => Value::Timestamp(time.start_of(event)),
        FieldSource::FlowEnd => Value::Timestamp(time.end_of(event)),
        FieldSource::ObservationTime => Value::Timestamp(time.observation_ms(event)),
    }
}

/// Largest value a counter of `len` bytes can carry.
const fn counter_max(len: usize) -> u64 {
    if len >= 8 {
        u64::MAX
    } else {
        (1u64 << (len * 8)) - 1
    }
}

/// Write one record at `offset`, advancing it. Returns how many counters had to
/// be clamped because the configured width could not hold them.
///
/// The caller guarantees the record fits; field widths are validated when the
/// template is resolved.
pub fn write_record(
    buf: &mut [u8],
    offset: &mut usize,
    fields: &[ResolvedField],
    event: &ConntrackEvent,
    time: TimeBase,
) -> u64 {
    let mut saturated = 0;

    for field in fields {
        let len = field.length as usize;
        debug_assert!(
            field.source.natural_len().is_none_or(|n| n as usize == len),
            "field width does not match its source"
        );

        match value_of(field.source, event, time) {
            Value::Byte(value) => {
                buf[*offset] = value;
                *offset += 1;
            }
            Value::Port(value) => {
                buf[*offset..*offset + 2].copy_from_slice(&value.to_be_bytes());
                *offset += 2;
            }
            Value::Addr(value) => {
                buf[*offset..*offset + 4].copy_from_slice(&value);
                *offset += 4;
            }
            Value::Counter(value) => {
                // Truncating a counter would report a plausible wrong number;
                // clamping at least reports a number the collector can spot.
                let max = counter_max(len);
                let value = if value > max {
                    saturated += 1;
                    max
                } else {
                    value
                };
                buf[*offset..*offset + len].copy_from_slice(&value.to_be_bytes()[8 - len..]);
                *offset += len;
            }
            Value::Timestamp(value) => {
                // Unlike a counter this truncates rather than clamps, because
                // the only narrow case is v9's 32-bit uptime count, which wraps
                // every 49.7 days — and the header's own sysUpTime wraps with
                // it. Clamping would make a flow timestamp disagree with the
                // sysUpTime a collector reads it against.
                buf[*offset..*offset + len].copy_from_slice(&value.to_be_bytes()[8 - len..]);
                *offset += len;
            }
        }
    }

    saturated
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::export::elements::{
        DEFAULT_TEMPLATE_ID, NAT44_SESSION_CREATE, NAT44_SESSION_DELETE,
    };
    use crate::export::template::{CounterWidth, Profile, Protocol, Template};
    use crate::export::test_fixture::{
        FIXTURE_END_NS, FIXTURE_START_NS, be16, be32, be64, event as fixture_event,
    };

    /// The exporter came up five seconds before the fixture flow started, and
    /// looks at the clock half a second after it ended.
    const UPTIME_ZERO_MS: u64 = FIXTURE_START_NS / 1_000_000 - 5_000;
    const OBSERVED_NS: u64 = FIXTURE_END_NS + 500_000_000;

    const FIXTURE_START_MS: u64 = FIXTURE_START_NS / 1_000_000;
    const FIXTURE_END_MS: u64 = FIXTURE_END_NS / 1_000_000;

    fn event() -> ConntrackEvent {
        fixture_event(17)
    }

    fn template(profile: Profile, width: CounterWidth) -> Template {
        Template::resolve(Protocol::Ipfix, profile, width, DEFAULT_TEMPLATE_ID).unwrap()
    }

    fn time_base(protocol: Protocol) -> TimeBase {
        match protocol {
            Protocol::Ipfix => TimeBase::ipfix(OBSERVED_NS),
            Protocol::Netflow9 => TimeBase::netflow9(
                OBSERVED_NS,
                Duration::from_nanos(OBSERVED_NS - UPTIME_ZERO_MS * 1_000_000),
            ),
        }
    }

    /// Encode one record on its own, returning the bytes and the clamp count.
    fn encode(template: &Template, event: &ConntrackEvent) -> (Vec<u8>, u64) {
        let mut buf = vec![0u8; template.record_size];
        let mut offset = 0;
        let time = time_base(template.protocol);
        let saturated = write_record(&mut buf, &mut offset, &template.fields, event, time);
        assert_eq!(
            offset, template.record_size,
            "a record must occupy exactly the advertised size"
        );
        (buf, saturated)
    }

    #[test]
    fn a_full_record_carries_every_field_in_template_order() {
        let template = template(Profile::Full, CounterWidth::Eight);
        let (r, saturated) = encode(&template, &event());

        assert_eq!(saturated, 0);
        assert_eq!(r[0], NAT44_SESSION_CREATE);
        assert_eq!(r[1], 17, "protocolIdentifier");
        assert_eq!(&r[2..6], &[192, 168, 1, 10]);
        assert_eq!(&r[6..10], &[8, 8, 8, 8]);
        assert_eq!(be16(&r[10..12]), 1234);
        assert_eq!(be16(&r[12..14]), 53);
        assert_eq!(&r[14..18], &[203, 0, 113, 5]);
        assert_eq!(be16(&r[18..20]), 40000);
        assert_eq!(&r[20..24], &[8, 8, 8, 8]);
        assert_eq!(be16(&r[24..26]), 53);
        assert_eq!(be64(&r[26..34]), 700);
        assert_eq!(be64(&r[34..42]), 7);
        assert_eq!(be64(&r[42..50]), 900);
        assert_eq!(be64(&r[50..58]), 9);
        assert_eq!(be64(&r[58..66]), FIXTURE_START_MS, "flowStartMilliseconds");
        assert_eq!(be64(&r[66..74]), FIXTURE_END_MS, "flowEndMilliseconds");
        assert_eq!(
            be64(&r[74..82]),
            FIXTURE_START_MS,
            "observationTimeMilliseconds"
        );
        assert_eq!(r.len(), 82);
    }

    #[test]
    fn the_nat_event_code_follows_the_event_type() {
        let template = template(Profile::Full, CounterWidth::Eight);

        let (create, _) = encode(&template, &event());
        assert_eq!(create[0], NAT44_SESSION_CREATE);

        let mut ev = event();
        ev.nat_event = NatEventType::Delete;
        let (delete, _) = encode(&template, &ev);
        assert_eq!(delete[0], NAT44_SESSION_DELETE);
    }

    /// The narrow record is the same values in the same order, with the four
    /// counters at half the width.
    #[test]
    fn narrow_counters_shrink_only_the_counters() {
        let template = template(Profile::Full, CounterWidth::Four);
        let (r, saturated) = encode(&template, &event());

        assert_eq!(saturated, 0);
        assert_eq!(r.len(), 66);
        // Everything up to the counters is byte-identical to the wide record.
        let (wide, _) = encode(
            &self::template(Profile::Full, CounterWidth::Eight),
            &event(),
        );
        assert_eq!(&r[..26], &wide[..26]);

        assert_eq!(be32(&r[26..30]), 700);
        assert_eq!(be32(&r[30..34]), 7);
        assert_eq!(be32(&r[34..38]), 900);
        assert_eq!(be32(&r[38..42]), 9);
        // The timestamps keep their own width whatever the counters do.
        assert_eq!(be64(&r[42..50]), FIXTURE_START_MS);
        assert_eq!(be64(&r[50..58]), FIXTURE_END_MS);
    }

    /// A `flow-only` record stops after the five-tuple and the counters — no
    /// natEvent byte, no postNAT addresses.
    #[test]
    fn a_flow_only_record_holds_the_pre_nat_tuple_and_counters() {
        let template = template(Profile::FlowOnly, CounterWidth::Eight);
        let (r, _) = encode(&template, &event());

        assert_eq!(r.len(), 61);
        assert_eq!(r[0], 17, "the record now opens on the protocol");
        assert_eq!(&r[1..5], &[192, 168, 1, 10], "pre-NAT source");
        assert_eq!(&r[5..9], &[8, 8, 8, 8]);
        assert_eq!(be16(&r[9..11]), 1234);
        assert_eq!(be16(&r[11..13]), 53);
        assert_eq!(be64(&r[13..21]), 700);
        assert_eq!(be64(&r[21..29]), 7);
        assert_eq!(be64(&r[29..37]), 900);
        assert_eq!(be64(&r[37..45]), 9);
        assert_eq!(be64(&r[45..53]), FIXTURE_START_MS);
        assert_eq!(be64(&r[53..61]), FIXTURE_END_MS);

        // The translated address must not appear anywhere in the record.
        assert!(
            !r.windows(4).any(|w| w == [203, 0, 113, 5]),
            "flow-only must carry no NAT information"
        );
    }

    #[test]
    fn a_nat_source_record_stops_after_the_source_translation() {
        let template = template(Profile::NatSource, CounterWidth::Eight);
        let (r, _) = encode(&template, &event());

        assert_eq!(r.len(), 76);
        assert_eq!(r[0], NAT44_SESSION_CREATE);
        assert_eq!(&r[14..18], &[203, 0, 113, 5], "postNATSourceIPv4Address");
        assert_eq!(be16(&r[18..20]), 40000);
        // The counters follow immediately; no destination translation.
        assert_eq!(be64(&r[20..28]), 700);
        assert_eq!(be64(&r[28..36]), 7);
    }

    // ---- Flow timestamps ----

    #[test]
    fn nat_event_time_tracks_the_notification_then_the_matching_endpoint() {
        for profile in [Profile::Full, Profile::NatSource] {
            let template = template(profile, CounterWidth::Eight);
            let observation = |ev: &ConntrackEvent| {
                let (record, _) = encode(&template, ev);
                be64(&record[record.len() - 8..])
            };
            let mut ev = event();
            assert_eq!(observation(&ev), FIXTURE_START_MS);
            ev.nat_event = NatEventType::Delete;
            assert_eq!(observation(&ev), FIXTURE_END_MS);
            ev.event_time_ns = Some(FIXTURE_END_NS + 30_123_456);
            assert_eq!(observation(&ev), FIXTURE_END_MS + 30);
            ev.event_time_ns = None;
            ev.flow_end_ns = None;
            assert_eq!(observation(&ev), OBSERVED_NS / 1_000_000);
        }
    }

    #[test]
    fn kernel_notification_time_precedes_the_local_fallback() {
        let time = time_base(Protocol::Ipfix);
        let mut ev = event();
        ev.flow_start_ns = None;
        ev.flow_end_ns = None;
        ev.event_time_ns = Some(FIXTURE_START_NS);
        assert_eq!(time.start_of(&ev), FIXTURE_START_MS);
        assert_eq!(time.end_of(&ev), FIXTURE_START_MS);

        ev.nat_event = NatEventType::Delete;
        ev.flow_start_ns = Some(FIXTURE_START_NS);
        ev.event_time_ns = Some(FIXTURE_END_NS);
        assert_eq!(time.start_of(&ev), FIXTURE_START_MS);
        assert_eq!(time.end_of(&ev), FIXTURE_END_MS);
    }

    #[test]
    fn netflow9_rounds_only_after_mapping_wall_time_to_uptime() {
        // Start at 0.9 ms, observe at 21.1 ms. The exporter is 20.2 ms old.
        let time = TimeBase::netflow9(21_100_000, Duration::from_micros(20_200));
        assert_eq!(time.encode(21_100_000), 20);
        assert_eq!(time.encode(21_000_000), 20);
        assert_eq!(time.encode(20_899_999), 19);
        assert_eq!(time.encode(30_000_000), 20, "future clock reading");
        assert_eq!(time.encode(500_000), 0, "before exporter startup");
    }

    /// Without `nf_conntrack_timestamp` the kernel reports nothing, and a
    /// record has to say something: when the exporter saw the event. That is
    /// wrong by however long the flow had already been running, but it is a
    /// real instant, which is what a collector needs to place the flow at all.
    #[test]
    fn a_flow_the_kernel_did_not_timestamp_falls_back_to_the_observation_time() {
        let template = template(Profile::Full, CounterWidth::Eight);

        let mut ev = event();
        ev.flow_start_ns = None;
        ev.flow_end_ns = None;
        let (r, _) = encode(&template, &ev);

        let observed_ms = OBSERVED_NS / 1_000_000;
        assert_eq!(be64(&r[58..66]), observed_ms);
        assert_eq!(be64(&r[66..74]), observed_ms);
    }

    /// A CREATE has not ended, so it reports the instant it began rather than
    /// stretching the flow out to when the exporter happened to look.
    #[test]
    fn a_create_reports_the_instant_it_began_as_both_ends() {
        let template = template(Profile::Full, CounterWidth::Eight);

        let mut ev = event();
        ev.flow_end_ns = None;
        let (r, _) = encode(&template, &ev);

        assert_eq!(be64(&r[58..66]), FIXTURE_START_MS);
        assert_eq!(be64(&r[66..74]), FIXTURE_START_MS, "a zero-length flow");
    }

    fn v9_template() -> Template {
        Template::resolve(
            Protocol::Netflow9,
            Profile::Full,
            CounterWidth::Eight,
            DEFAULT_TEMPLATE_ID,
        )
        .unwrap()
    }

    /// v9's `FIRST`/`LAST_SWITCHED` are milliseconds since the exporter's
    /// sysUpTime zero, not since the epoch — a different quantity from IPFIX's,
    /// not just a narrower one.
    #[test]
    fn netflow9_reports_flow_times_against_its_own_uptime() {
        let template = v9_template();
        let (r, _) = encode(&template, &event());

        assert_eq!(r.len(), 66, "the timestamps are 4 bytes each under v9");
        // The fixture exporter came up 5s before the flow, which ran for 1s.
        assert_eq!(be32(&r[58..62]), 5_000, "FIRST_SWITCHED");
        assert_eq!(be32(&r[62..66]), 6_000, "LAST_SWITCHED");
    }

    /// A session that outlived a restart has a start with no representation in
    /// an uptime-relative field. Reporting zero says "at or before I came up";
    /// wrapping would say the flow started 49 days in the future.
    #[test]
    fn a_netflow9_flow_older_than_the_exporter_reports_the_start_of_its_uptime() {
        let template = v9_template();

        let mut ev = event();
        ev.flow_start_ns = Some((UPTIME_ZERO_MS - 60_000) * 1_000_000);
        let (r, _) = encode(&template, &ev);

        assert_eq!(be32(&r[58..62]), 0, "clamped, not wrapped to a huge uptime");
        assert_eq!(be32(&r[62..66]), 6_000, "the end is still representable");
    }

    // ---- Counter clamping ----

    #[test]
    fn counter_max_is_the_widest_value_the_field_can_hold() {
        assert_eq!(counter_max(4), u64::from(u32::MAX));
        assert_eq!(counter_max(8), u64::MAX);
    }

    /// A counter too wide for its field is clamped, so the collector sees an
    /// obviously pegged value rather than a plausible small one.
    #[test]
    fn an_oversized_counter_is_clamped_to_the_field_maximum() {
        let template = template(Profile::Full, CounterWidth::Four);

        let mut ev = event();
        ev.orig_bytes = u64::from(u32::MAX) + 1;
        let (r, saturated) = encode(&template, &ev);

        assert_eq!(saturated, 1);
        assert_eq!(
            be32(&r[26..30]),
            u32::MAX,
            "clamped, not truncated to a small value"
        );
    }

    /// Truncation is the failure this guards against: the low 32 bits of 2^32
    /// are zero, so a truncating encoder would report a busy flow as idle.
    #[test]
    fn clamping_never_reports_a_smaller_number_than_the_truth() {
        let template = template(Profile::Full, CounterWidth::Four);

        for value in [
            u64::from(u32::MAX) + 1, // truncates to 0
            1u64 << 32,
            (1u64 << 32) | 5, // truncates to 5
            u64::MAX,
        ] {
            let mut ev = event();
            ev.orig_bytes = value;
            let (r, saturated) = encode(&template, &ev);

            assert_eq!(saturated, 1, "value {value} must be reported as clamped");
            assert_eq!(be32(&r[26..30]), u32::MAX, "value {value}");
        }
    }

    #[test]
    fn a_counter_that_exactly_fills_the_field_is_not_clamped() {
        let template = template(Profile::Full, CounterWidth::Four);

        let mut ev = event();
        ev.orig_bytes = u64::from(u32::MAX);
        let (r, saturated) = encode(&template, &ev);

        assert_eq!(saturated, 0, "the maximum value still fits");
        assert_eq!(be32(&r[26..30]), u32::MAX);
    }

    #[test]
    fn every_oversized_counter_is_counted_separately() {
        let template = template(Profile::Full, CounterWidth::Four);

        let mut ev = event();
        ev.orig_bytes = u64::MAX;
        ev.orig_packets = 1;
        ev.reply_bytes = u64::MAX;
        ev.reply_packets = u64::MAX;
        let (_, saturated) = encode(&template, &ev);

        assert_eq!(saturated, 3, "three of the four counters overflowed");
    }

    #[test]
    fn wide_counters_hold_everything_conntrack_can_report() {
        let template = template(Profile::Full, CounterWidth::Eight);

        let mut ev = event();
        ev.orig_bytes = u64::MAX;
        ev.reply_packets = u64::MAX;
        let (r, saturated) = encode(&template, &ev);

        assert_eq!(saturated, 0, "conntrack counters are u64");
        assert_eq!(be64(&r[26..34]), u64::MAX);
        assert_eq!(be64(&r[50..58]), u64::MAX);
    }

    /// Every profile and width must produce a record of exactly the size the
    /// template advertises, since the encoder reserves space from that figure.
    #[test]
    fn a_record_always_occupies_exactly_the_advertised_size() {
        for protocol in [Protocol::Ipfix, Protocol::Netflow9] {
            for profile in [Profile::Full, Profile::NatSource, Profile::FlowOnly] {
                for width in [CounterWidth::Four, CounterWidth::Eight] {
                    let template =
                        Template::resolve(protocol, profile, width, DEFAULT_TEMPLATE_ID).unwrap();
                    // `encode` asserts the offset lands on record_size.
                    encode(&template, &event());
                }
            }
        }
    }
}
