use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::event::ConntrackEvent;

use super::elements::{ENTERPRISE_BIT, MAX_MSG_SIZE, SET_HEADER_LEN};
use super::record::{TimeBase, write_record};
use super::template::{Protocol, Template, align_up};

#[inline]
fn put_u16(buf: &mut [u8], offset: &mut usize, value: u16) {
    buf[*offset..*offset + 2].copy_from_slice(&value.to_be_bytes());
    *offset += 2;
}

#[inline]
fn put_u32(buf: &mut [u8], offset: &mut usize, value: u32) {
    buf[*offset..*offset + 4].copy_from_slice(&value.to_be_bytes());
    *offset += 4;
}

/// Narrow a length to the 16-bit field both protocols carry it in.
///
/// Every caller is bounded by `MAX_MSG_SIZE`, which is far below `u16::MAX`, so
/// this cannot fail. It is written as a conversion rather than a cast so that a
/// future change to the message budget cannot silently truncate a length field
/// instead — a corrupt length is the one error a collector cannot recover from.
#[inline]
fn message_len(value: usize) -> u16 {
    u16::try_from(value).expect("message lengths are bounded by MAX_MSG_SIZE")
}

/// Pre-allocated message encoder for both export protocols.
///
/// The resolved template describes both the advertised fields and the bytes
/// written by the shared record encoder.
pub struct Encoder {
    buf: [u8; MAX_MSG_SIZE],
    message_limit: usize,
    offset: usize,
    record_count: u32,
    data_set_offset: usize,
    data_set_open: bool,
    template_included: bool,
    sequence_number: u32,
    observation_domain_id: u32,
    template: Template,
    saturated_counters: u64,
    /// Reference point for `NetFlow` v9's sysUpTime.
    started: Instant,
}

/// Time since the Unix epoch, or zero if the clock is set before it.
fn epoch_now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// Epoch nanoseconds, saturating rather than wrapping. The saturation point is
/// the year 2554, well past the 2106 wrap of the protocols' own time fields.
fn epoch_now_ns() -> u64 {
    u64::try_from(epoch_now().as_nanos()).unwrap_or(u64::MAX)
}

impl Encoder {
    pub fn new(observation_domain_id: u32, template: Template) -> Self {
        Encoder {
            buf: [0u8; MAX_MSG_SIZE],
            message_limit: MAX_MSG_SIZE,
            offset: 0,
            record_count: 0,
            data_set_offset: 0,
            data_set_open: false,
            template_included: false,
            sequence_number: 0,
            observation_domain_id,
            template,
            saturated_counters: 0,
            started: Instant::now(),
        }
    }

    /// Limit subsequent record additions to the connected paths' UDP budget.
    /// A change leaves already buffered records intact.
    ///
    /// # Errors
    ///
    /// If the limit cannot hold the template and one complete record.
    pub fn set_message_limit(&mut self, limit: usize) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.template.max_records_for_limit(limit) > 0,
            "a template and one record cannot fit in a {limit}-byte UDP payload"
        );
        self.message_limit = limit.min(MAX_MSG_SIZE);
        Ok(())
    }

    pub fn message_limit(&self) -> usize {
        self.message_limit
    }

    /// A message can collect events across many receives. A missing timestamp
    /// must reflect when this event was observed, even in a partly full message.
    fn time_base(&self) -> TimeBase {
        let observed_ns = epoch_now_ns();
        match self.protocol() {
            Protocol::Ipfix => TimeBase::ipfix(observed_ns),
            Protocol::Netflow9 => TimeBase::netflow9(observed_ns, self.started.elapsed()),
        }
    }

    pub fn protocol(&self) -> Protocol {
        self.template.protocol
    }

    /// How many counter values have been clamped because the configured counter
    /// width could not hold them.
    pub fn saturated_counters(&self) -> u64 {
        self.saturated_counters
    }

    /// Begin a new message. If `include_template` is true, the template set is
    /// written first.
    ///
    /// The data set header is deferred until the first record, so a message
    /// that ends up with no records carries no empty data set — which lets a
    /// template be sent on its own when there is no traffic to attach it to.
    pub fn begin_message(&mut self, include_template: bool) {
        self.record_count = 0;
        self.data_set_open = false;
        self.template_included = include_template;

        // Reserve space for the message header (filled in finalize)
        self.offset = self.protocol().header_len();

        if include_template {
            self.write_template_set();
        }
    }

    /// Try to add a record to the current message. Returns false if the message
    /// is full and the record was not added.
    pub fn add_record(&mut self, event: &ConntrackEvent) -> bool {
        // The data set header has to fit too if this is the first record, as
        // does any padding finalize will append to the set.
        let needed = if self.data_set_open {
            self.template.record_size
        } else {
            SET_HEADER_LEN + self.template.record_size
        };
        if align_up(self.offset + needed, self.protocol().set_alignment()) > self.message_limit {
            return false;
        }

        if !self.data_set_open {
            // Data set header (set_id = template ID, length = placeholder)
            self.data_set_offset = self.offset;
            let template_id = self.template.template_id;
            put_u16(&mut self.buf, &mut self.offset, template_id);
            put_u16(&mut self.buf, &mut self.offset, 0);
            self.data_set_open = true;
        }

        let time = self.time_base();
        let Encoder {
            buf,
            offset,
            template,
            ..
        } = self;
        let saturated = write_record(buf, offset, &template.fields, event, time);

        self.saturated_counters += saturated;
        self.record_count += 1;
        true
    }

    /// Returns true if the current message carries the template set.
    pub fn template_included(&self) -> bool {
        self.template_included
    }

    /// Returns true if the current message is worth sending: it holds records,
    /// the template, or both.
    pub fn has_pending_output(&self) -> bool {
        self.record_count > 0 || self.template_included
    }

    /// Finalize the message: fill in the header and the data set length.
    /// Returns the ready-to-send bytes and the number of records.
    /// # Panics
    ///
    /// If a length outgrew the 16-bit field it is written into, which the
    /// message budget makes impossible.
    pub fn finalize(&mut self) -> (&[u8], u32) {
        // Close the data set: pad it out if the protocol asks for aligned sets,
        // then patch its length, which includes that padding.
        if self.data_set_open {
            self.pad_set();
            let data_set_len = message_len(self.offset - self.data_set_offset);
            self.buf[self.data_set_offset + 2..self.data_set_offset + 4]
                .copy_from_slice(&data_set_len.to_be_bytes());
        }

        // Export Time is a 32-bit count of seconds in both protocols, so this
        // is the field's own width. It wraps in 2106.
        #[allow(clippy::cast_possible_truncation)]
        let unix_secs = epoch_now().as_secs() as u32;
        let count = self.record_count;

        let version = self.protocol().version().to_be_bytes();
        self.buf[0..2].copy_from_slice(&version);

        match self.protocol() {
            Protocol::Ipfix => {
                // Length in bytes
                self.buf[2..4].copy_from_slice(&message_len(self.offset).to_be_bytes());
                // Export Time
                self.buf[4..8].copy_from_slice(&unix_secs.to_be_bytes());
                // Sequence Number: data records exported before this message
                self.buf[8..12].copy_from_slice(&self.sequence_number.to_be_bytes());
                // Observation Domain ID
                self.buf[12..16].copy_from_slice(&self.observation_domain_id.to_be_bytes());

                // RFC 7011 expects this counter to wrap at 2^32.
                self.sequence_number = self.sequence_number.wrapping_add(count);
            }
            Protocol::Netflow9 => {
                // "The total number of records in the Export Packet, which is
                // the sum of Options FlowSet records, Template FlowSet records,
                // and Data FlowSet records" — records, not FlowSets, and there
                // is no message length field at all.
                let template_records = u32::from(self.template_included);
                let record_total = u16::try_from(count + template_records)
                    .expect("a message holds far fewer records than u16::MAX");

                self.buf[2..4].copy_from_slice(&record_total.to_be_bytes());
                // sysUpTime, milliseconds since this exporter started. Wraps
                // after ~49.7 days, which is inherent to the 32-bit field.
                #[allow(clippy::cast_possible_truncation)] // the field is 32 bits
                let uptime_ms = self.started.elapsed().as_millis() as u32;
                self.buf[4..8].copy_from_slice(&uptime_ms.to_be_bytes());
                self.buf[8..12].copy_from_slice(&unix_secs.to_be_bytes());
                // Sequence Number counts exported *packets*, not records.
                self.buf[12..16].copy_from_slice(&self.sequence_number.to_be_bytes());
                // Source ID
                self.buf[16..20].copy_from_slice(&self.observation_domain_id.to_be_bytes());

                self.sequence_number = self.sequence_number.wrapping_add(1);
            }
        }

        (&self.buf[..self.offset], count)
    }

    /// Zero-fill up to the protocol's set alignment.
    fn pad_set(&mut self) {
        let padded = align_up(self.offset, self.protocol().set_alignment());
        self.buf[self.offset..padded].fill(0);
        self.offset = padded;
    }

    fn write_template_set(&mut self) {
        let set_start = self.offset;

        let Encoder {
            buf,
            offset,
            template,
            ..
        } = self;
        let protocol = template.protocol;

        // Set header: template set / FlowSet ID, then length
        put_u16(buf, offset, protocol.template_set_id());
        put_u16(buf, offset, message_len(template.set_size()));

        // Template record header: template_id, field_count
        put_u16(buf, offset, template.template_id);
        put_u16(buf, offset, template.field_count());

        // Field specifiers. Under IPFIX, enterprise-specific elements set the
        // enterprise bit and append the Private Enterprise Number; NetFlow v9
        // has no such mechanism, and resolving the template for it never
        // produces an enterprise field.
        for field in &template.fields {
            if let Some(pen) = field.pen {
                debug_assert!(protocol.supports_enterprise());
                put_u16(buf, offset, field.id | ENTERPRISE_BIT);
                put_u16(buf, offset, field.length);
                put_u32(buf, offset, pen);
            } else {
                put_u16(buf, offset, field.id);
                put_u16(buf, offset, field.length);
            }
        }

        self.pad_set();
        debug_assert_eq!(self.offset - set_start, self.template.set_size());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::NatEventType;
    use crate::export::elements::{
        DEFAULT_TEMPLATE_ID, ENTERPRISE_NUMBER_LEN, FIELD_SPECIFIER_LEN, IPFIX_HEADER_LEN,
        IPFIX_TEMPLATE_SET_ID, IPFIX_VERSION, NAT44_SESSION_CREATE, NAT44_SESSION_DELETE,
        NETFLOW9_ALIGNMENT, NETFLOW9_HEADER_LEN, NETFLOW9_TEMPLATE_FLOWSET_ID, NETFLOW9_VERSION,
        V9_OUT_BYTES, V9_OUT_PKTS,
    };
    use crate::export::template::{CounterWidth, Profile, Protocol};
    use crate::export::test_fixture::{be16, be32, be64, event as fixture_event};

    fn template() -> Template {
        Template::resolve(
            Protocol::Ipfix,
            Profile::Full,
            CounterWidth::Eight,
            DEFAULT_TEMPLATE_ID,
        )
        .unwrap()
    }

    fn encoder() -> Encoder {
        Encoder::new(0, template())
    }

    fn event() -> ConntrackEvent {
        fixture_event(6)
    }

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write;
        bytes.iter().fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
    }

    /// Captured from the exporter on the wire, with the export time zeroed. The
    /// default configuration must keep producing exactly these bytes.
    ///
    /// Changing this means rechecking deployed collectors. The last field
    /// is observationTimeMilliseconds (IE 323), required by RFC 8158.
    const GOLDEN_IPFIX_TEMPLATE_MESSAGE: &str = "000a006400000000000000000000000000020054\
                                                 0100001100e600010004000100080004000c0004\
                                                 00070002000b000200e1000400e3000200e20004\
                                                 00e4000200010008000200088001000800007279\
                                                 8002000800007279009800080099000801430008";

    #[test]
    fn the_default_template_message_is_unchanged_on_the_wire() {
        let mut enc = encoder();
        enc.begin_message(true);
        let (msg, _) = enc.finalize();

        let mut msg = msg.to_vec();
        msg[4..8].fill(0); // export time varies

        assert_eq!(hex(&msg), GOLDEN_IPFIX_TEMPLATE_MESSAGE);
    }

    #[test]
    fn message_header_describes_the_message() {
        let mut enc = Encoder::new(42, template());
        enc.begin_message(false);
        assert!(enc.add_record(&event()));
        let (msg, count) = enc.finalize();

        assert_eq!(count, 1);
        assert_eq!(be16(&msg[0..2]), IPFIX_VERSION);
        assert_eq!(
            be16(&msg[2..4]) as usize,
            msg.len(),
            "length field must match"
        );
        assert_ne!(be32(&msg[4..8]), 0, "export time should be set");
        assert_eq!(be32(&msg[8..12]), 0, "first message starts at sequence 0");
        assert_eq!(be32(&msg[12..16]), 42, "observation domain id");
    }

    #[test]
    fn a_template_only_message_carries_no_data_set() {
        let mut enc = encoder();
        enc.begin_message(true);

        assert!(enc.template_included());
        assert!(
            enc.has_pending_output(),
            "a template alone is worth sending"
        );

        let set_size = enc.template.set_size();
        let (msg, count) = enc.finalize();
        assert_eq!(count, 0);
        assert_eq!(msg.len(), IPFIX_HEADER_LEN + set_size);
        assert_eq!(be16(&msg[2..4]) as usize, msg.len());

        // Exactly one set, the template set, with no empty data set trailing it.
        assert_eq!(be16(&msg[16..18]), IPFIX_TEMPLATE_SET_ID);
        assert_eq!(be16(&msg[18..20]) as usize, set_size);
        assert_eq!(be16(&msg[20..22]), DEFAULT_TEMPLATE_ID);
        assert_eq!(be16(&msg[22..24]), 17);
    }

    #[test]
    fn an_empty_message_without_a_template_is_not_worth_sending() {
        let mut enc = encoder();
        enc.begin_message(false);
        assert!(!enc.has_pending_output());
    }

    #[test]
    fn the_template_describes_the_fields_the_encoder_writes() {
        let mut enc = encoder();
        enc.begin_message(true);
        let fields = enc.template.fields.clone();
        let (msg, _) = enc.finalize();

        let mut offset = IPFIX_HEADER_LEN + SET_HEADER_LEN + 4; // sets, template header
        let mut record_size = 0;
        for field in &fields {
            let raw_id = be16(&msg[offset..]);
            let length = be16(&msg[offset + 2..]);
            offset += FIELD_SPECIFIER_LEN;

            assert_eq!(length, field.length);
            if let Some(pen) = field.pen {
                assert_eq!(raw_id & ENTERPRISE_BIT, ENTERPRISE_BIT, "enterprise bit");
                assert_eq!(raw_id & !ENTERPRISE_BIT, field.id);
                assert_eq!(be32(&msg[offset..]), pen);
                offset += ENTERPRISE_NUMBER_LEN;
            } else {
                assert_eq!(raw_id, field.id);
                assert_eq!(raw_id & ENTERPRISE_BIT, 0, "no enterprise bit");
            }
            record_size += length as usize;
        }

        assert_eq!(offset, msg.len(), "template set consumes the whole message");
        assert_eq!(record_size, 82);
    }

    #[test]
    fn record_fields_are_written_in_template_order() {
        let mut enc = encoder();
        enc.begin_message(false);
        assert!(enc.add_record(&event()));
        let record_size = enc.template.record_size;
        let (msg, _) = enc.finalize();

        // Data set header, then the record.
        assert_eq!(be16(&msg[16..18]), DEFAULT_TEMPLATE_ID);
        assert_eq!(be16(&msg[18..20]) as usize, SET_HEADER_LEN + record_size);

        let r = &msg[20..];
        assert_eq!(r.len(), record_size);
        assert_eq!(r[0], NAT44_SESSION_CREATE);
        assert_eq!(r[1], 6);
        assert_eq!(&r[2..6], &[192, 168, 1, 10]);
        assert_eq!(&r[6..10], &[8, 8, 8, 8]);
        assert_eq!(be16(&r[10..12]), 1234);
        assert_eq!(be16(&r[12..14]), 53);
        assert_eq!(&r[14..18], &[203, 0, 113, 5]);
        assert_eq!(be16(&r[18..20]), 40000);
        assert_eq!(&r[20..24], &[8, 8, 8, 8]);
        assert_eq!(be16(&r[24..26]), 53);
        assert_eq!(be64(&r[26..34]), 700, "octetDeltaCount");
        assert_eq!(be64(&r[34..42]), 7, "packetDeltaCount");
        assert_eq!(be64(&r[42..50]), 900, "reverseOctetDeltaCount");
        assert_eq!(be64(&r[50..58]), 9, "reversePacketDeltaCount");
    }

    #[test]
    fn a_delete_event_sets_the_delete_nat_event_code() {
        let mut enc = encoder();
        enc.begin_message(false);
        let mut ev = event();
        ev.nat_event = NatEventType::Delete;
        assert!(enc.add_record(&ev));
        let (msg, _) = enc.finalize();
        assert_eq!(msg[20], NAT44_SESSION_DELETE);
    }

    /// Fill a message and return (records accepted, encoded length).
    fn fill(include_template: bool) -> (u32, usize) {
        let mut enc = encoder();
        enc.begin_message(include_template);
        let mut accepted = 0;
        while enc.add_record(&event()) {
            accepted += 1;
            assert!(
                accepted < 1000,
                "add_record never reported the message full"
            );
        }
        let (msg, count) = enc.finalize();
        assert_eq!(count, accepted);
        (accepted, msg.len())
    }

    #[test]
    fn path_limits_include_padding_and_allow_exact_fits() {
        for protocol in [Protocol::Ipfix, Protocol::Netflow9] {
            for profile in [Profile::Full, Profile::NatSource, Profile::FlowOnly] {
                for width in [CounterWidth::Four, CounterWidth::Eight] {
                    let t = Template::resolve(protocol, profile, width, 256).unwrap();
                    let mut enc = Encoder::new(0, t.clone());
                    let overhead = protocol.header_len() + t.set_size();
                    let minimum = overhead + t.data_set_size(1);
                    assert!(enc.set_message_limit(minimum - 1).is_err());
                    assert_eq!(enc.message_limit(), MAX_MSG_SIZE);
                    for limit in [minimum, 464, 484, 1232, 1451, 1452, usize::MAX] {
                        enc.set_message_limit(limit).unwrap();
                        enc.begin_message(true);
                        let capacity = t.max_records_for_limit(limit);
                        for _ in 0..capacity {
                            assert!(enc.add_record(&event()));
                        }
                        assert!(!enc.add_record(&event()));
                        let (msg, _) = enc.finalize();
                        assert_eq!(msg.len(), overhead + t.data_set_size(capacity));
                        assert!(msg.len() <= limit.min(MAX_MSG_SIZE));
                        assert!(overhead + t.data_set_size(capacity + 1) > limit.min(MAX_MSG_SIZE));
                    }
                }
            }
        }
    }

    #[test]
    fn a_full_message_stays_within_the_mtu_budget() {
        for include_template in [false, true] {
            let (records, len) = fill(include_template);
            assert!(records > 0);
            assert!(
                len <= MAX_MSG_SIZE,
                "{len} bytes exceeds the {MAX_MSG_SIZE} byte limit"
            );
            // One more record would not have fit.
            assert!(len + template().record_size > MAX_MSG_SIZE);
        }
    }

    #[test]
    fn a_template_leaves_room_for_fewer_records() {
        let (without, _) = fill(false);
        let (with, _) = fill(true);
        assert!(with < without);
    }

    #[test]
    fn a_rejected_record_fits_in_a_fresh_message() {
        let mut enc = encoder();
        enc.begin_message(false);
        while enc.add_record(&event()) {}
        enc.finalize();

        // This is the recovery path the worker takes when a message fills up.
        enc.begin_message(false);
        assert!(enc.add_record(&event()));
    }

    #[test]
    fn the_sequence_number_counts_records_sent_before_each_message() {
        let mut enc = encoder();

        enc.begin_message(false);
        assert!(enc.add_record(&event()));
        assert!(enc.add_record(&event()));
        let (msg, count) = enc.finalize();
        assert_eq!(count, 2);
        assert_eq!(be32(&msg[8..12]), 0);

        enc.begin_message(false);
        assert!(enc.add_record(&event()));
        let (msg, _) = enc.finalize();
        assert_eq!(be32(&msg[8..12]), 2, "counts records, not messages");

        // A template-only message carries no records and must not advance it.
        enc.begin_message(true);
        let (msg, count) = enc.finalize();
        assert_eq!(count, 0);
        assert_eq!(be32(&msg[8..12]), 3);

        enc.begin_message(false);
        assert!(enc.add_record(&event()));
        let (msg, _) = enc.finalize();
        assert_eq!(be32(&msg[8..12]), 3);
    }

    #[test]
    fn the_sequence_number_wraps_instead_of_overflowing() {
        let mut enc = encoder();
        enc.sequence_number = u32::MAX;
        enc.begin_message(false);
        assert!(enc.add_record(&event()));
        assert!(enc.add_record(&event()));
        enc.finalize();
        assert_eq!(enc.sequence_number, 1);
    }

    // ---- NetFlow v9 ----

    fn v9_template(profile: Profile, width: CounterWidth) -> Template {
        Template::resolve(Protocol::Netflow9, profile, width, DEFAULT_TEMPLATE_ID).unwrap()
    }

    fn v9_encoder() -> Encoder {
        Encoder::new(0, v9_template(Profile::Full, CounterWidth::Eight))
    }

    #[test]
    fn a_netflow9_header_describes_the_packet() {
        let mut enc = Encoder::new(7, v9_template(Profile::Full, CounterWidth::Eight));
        enc.begin_message(false);
        assert!(enc.add_record(&event()));
        let (msg, count) = enc.finalize();

        assert_eq!(count, 1);
        assert_eq!(be16(&msg[0..2]), NETFLOW9_VERSION);
        // v9 has no length field; the datagram length is implicit.
        assert_eq!(be16(&msg[2..4]), 1, "Count is a record count");
        assert!(be32(&msg[8..12]) > 0, "unix seconds");
        assert_eq!(be32(&msg[12..16]), 0, "first packet is sequence 0");
        assert_eq!(be32(&msg[16..20]), 7, "source id");
        assert_eq!(msg.len(), NETFLOW9_HEADER_LEN + SET_HEADER_LEN + 66 + 2);
    }

    #[test]
    fn the_netflow9_count_totals_template_and_data_records() {
        let mut enc = v9_encoder();

        // Template alone: one template record.
        enc.begin_message(true);
        let (msg, _) = enc.finalize();
        assert_eq!(be16(&msg[2..4]), 1);

        // Template plus five data records.
        enc.begin_message(true);
        for _ in 0..5 {
            assert!(enc.add_record(&event()));
        }
        let (msg, _) = enc.finalize();
        assert_eq!(be16(&msg[2..4]), 6);

        // Data records alone.
        enc.begin_message(false);
        for _ in 0..3 {
            assert!(enc.add_record(&event()));
        }
        let (msg, _) = enc.finalize();
        assert_eq!(be16(&msg[2..4]), 3);
    }

    #[test]
    fn the_netflow9_sequence_number_counts_packets_not_records() {
        let mut enc = v9_encoder();

        for expected in 0..3u32 {
            enc.begin_message(false);
            assert!(enc.add_record(&event()));
            assert!(enc.add_record(&event()));
            let (msg, _) = enc.finalize();
            assert_eq!(be32(&msg[12..16]), expected, "one per exported packet");
        }
    }

    #[test]
    fn netflow9_sys_up_time_advances() {
        let mut enc = v9_encoder();
        enc.begin_message(true);
        let (msg, _) = enc.finalize();
        let first = be32(&msg[4..8]);

        std::thread::sleep(std::time::Duration::from_millis(15));

        enc.begin_message(true);
        let (msg, _) = enc.finalize();
        assert!(be32(&msg[4..8]) > first, "sysUpTime must advance");
    }

    #[test]
    fn a_netflow9_template_uses_flowset_zero_and_plain_specifiers() {
        let mut enc = v9_encoder();
        enc.begin_message(true);
        let fields = enc.template.fields.clone();
        let set_size = enc.template.set_size();
        let (msg, _) = enc.finalize();

        assert_eq!(be16(&msg[20..22]), NETFLOW9_TEMPLATE_FLOWSET_ID);
        assert_eq!(be16(&msg[22..24]) as usize, set_size);
        assert_eq!(be16(&msg[24..26]), DEFAULT_TEMPLATE_ID);
        assert_eq!(be16(&msg[26..28]), 16);

        // Specifiers are a flat (type, length) pair: stride is always 4 and no
        // enterprise bit is ever set.
        let mut offset = NETFLOW9_HEADER_LEN + SET_HEADER_LEN + 4;
        for field in &fields {
            assert!(field.pen.is_none(), "v9 cannot express enterprise elements");
            assert_eq!(be16(&msg[offset..]), field.id);
            assert_eq!(be16(&msg[offset..]) & ENTERPRISE_BIT, 0);
            assert_eq!(be16(&msg[offset + 2..]), field.length);
            offset += FIELD_SPECIFIER_LEN;
        }
        assert_eq!(offset, msg.len());
    }

    #[test]
    fn netflow9_maps_the_reply_counters_onto_out_bytes_and_packets() {
        let template = v9_template(Profile::Full, CounterWidth::Eight);
        let ids: Vec<u16> = template.fields.iter().map(|f| f.id).collect();

        // The forward counters keep IN_BYTES/IN_PKTS, and the reply direction
        // becomes OUT_BYTES/OUT_PKTS rather than an enterprise reverse element.
        assert_eq!(&ids[10..14], &[1, 2, V9_OUT_BYTES, V9_OUT_PKTS]);
    }

    #[test]
    fn netflow9_pads_data_flowsets_to_a_four_byte_boundary() {
        // 66-byte records leave an odd FlowSet length for odd record counts.
        for records in 1..=4 {
            let mut enc = v9_encoder();
            enc.begin_message(false);
            for _ in 0..records {
                assert!(enc.add_record(&event()));
            }
            let (msg, count) = enc.finalize();
            assert_eq!(count, records);

            let flowset_len = be16(&msg[22..24]) as usize;
            assert_eq!(
                flowset_len % NETFLOW9_ALIGNMENT,
                0,
                "FlowSet length must be 4-byte aligned"
            );
            assert_eq!(
                flowset_len,
                SET_HEADER_LEN + records as usize * 66 + (records as usize % 2) * 2,
                "length includes the padding"
            );
            assert_eq!(msg.len(), NETFLOW9_HEADER_LEN + flowset_len);
        }
    }

    #[test]
    fn a_netflow9_template_only_packet_carries_no_data_flowset() {
        let mut enc = v9_encoder();
        enc.begin_message(true);
        let set_size = enc.template.set_size();
        let (msg, count) = enc.finalize();

        assert_eq!(count, 0);
        assert_eq!(msg.len(), NETFLOW9_HEADER_LEN + set_size);
        assert_eq!(msg.len(), 92, "20-byte header plus a 72-byte template");
    }

    /// The header's sysUpTime and the record's `FIRST`/`LAST_SWITCHED` have to be
    /// read against each other, so they must come from the same zero. This is
    /// the join between the encoder's clock and the record writer's.
    #[test]
    fn netflow9_flow_times_share_the_clock_with_sys_up_time() {
        let mut enc = Encoder::new(0, v9_template(Profile::Full, CounterWidth::Eight));

        // A flow the kernel did not timestamp, so the record reports when the
        // exporter observed it — which is inside this message's lifetime.
        let mut ev = event();
        ev.flow_start_ns = None;
        ev.flow_end_ns = None;

        std::thread::sleep(std::time::Duration::from_millis(20));
        enc.begin_message(false);
        assert!(enc.add_record(&ev));
        let (msg, _) = enc.finalize();

        let sys_up_time = be32(&msg[4..8]);
        let first_switched = be32(&msg[24 + 58..24 + 62]);
        let last_switched = be32(&msg[24 + 62..24 + 66]);

        assert!(sys_up_time >= 20, "the exporter has been up for 20ms");
        assert!(
            first_switched <= sys_up_time,
            "a flow cannot be switched after the packet reporting it was built: \
             {first_switched} > {sys_up_time}"
        );
        // The record was observed just before the header was written.
        assert!(sys_up_time - first_switched < 1_000);
        assert_eq!(first_switched, last_switched);
    }

    #[test]
    fn missing_timestamps_follow_each_event_in_a_batch() {
        let mut enc = encoder();
        let mut ev = event();
        ev.flow_start_ns = None;
        ev.flow_end_ns = None;

        let record_size = enc.template.record_size;
        enc.begin_message(false);
        assert!(enc.add_record(&ev));
        std::thread::sleep(Duration::from_millis(5));
        let earliest = epoch_now_ns() / 1_000_000;
        assert!(enc.add_record(&ev));
        let (msg, _) = enc.finalize();

        let first = IPFIX_HEADER_LEN + SET_HEADER_LEN + 58;
        let second = first + record_size;
        assert!(be64(&msg[first..]) < earliest);
        assert!(be64(&msg[second..]) >= earliest);
        assert_eq!(be64(&msg[second..]), be64(&msg[second + 8..]));
    }

    /// IPFIX carries the same instant as absolute epoch milliseconds, which is
    /// what makes it the protocol that survives an exporter restart.
    #[test]
    fn ipfix_flow_times_are_absolute_epoch_milliseconds() {
        let mut enc = encoder();

        let mut ev = event();
        ev.flow_start_ns = None;
        ev.flow_end_ns = None;

        enc.begin_message(false);
        assert!(enc.add_record(&ev));
        let (msg, _) = enc.finalize();

        let export_time = u64::from(be32(&msg[4..8]));
        let flow_start_ms = be64(&msg[20 + 58..20 + 66]);

        // Both were read from the same clock a message apart, so they land in
        // the same second or the one either side of a tick.
        assert!(
            export_time.abs_diff(flow_start_ms / 1_000) <= 1,
            "flow start {flow_start_ms}ms is not the export time {export_time}s"
        );
    }

    #[test]
    fn every_configuration_agrees_with_the_template_it_advertises() {
        for protocol in [Protocol::Ipfix, Protocol::Netflow9] {
            for profile in [Profile::Full, Profile::NatSource, Profile::FlowOnly] {
                for width in [CounterWidth::Four, CounterWidth::Eight] {
                    let template =
                        Template::resolve(protocol, profile, width, DEFAULT_TEMPLATE_ID).unwrap();
                    let declared: usize = template.fields.iter().map(|f| f.length as usize).sum();
                    assert_eq!(declared, template.record_size);

                    let label = format!("{protocol:?}/{profile:?}/{width:?}");
                    let header_len = protocol.header_len();
                    let mut enc = Encoder::new(0, template.clone());

                    // One record must occupy exactly the advertised size.
                    enc.begin_message(false);
                    assert!(enc.add_record(&event()), "{label}: first record rejected");
                    let (msg, _) = enc.finalize();
                    let padding = if protocol == Protocol::Netflow9 {
                        align_up(SET_HEADER_LEN + template.record_size, NETFLOW9_ALIGNMENT)
                            - SET_HEADER_LEN
                            - template.record_size
                    } else {
                        0
                    };
                    assert_eq!(
                        msg.len(),
                        header_len + SET_HEADER_LEN + template.record_size + padding,
                        "{label}: message size"
                    );

                    // A full message must stay inside the MTU budget, and the
                    // reported capacity must be achievable with the template.
                    enc.begin_message(true);
                    let mut accepted = 0;
                    while enc.add_record(&event()) {
                        accepted += 1;
                    }
                    let (msg, count) = enc.finalize();
                    assert_eq!(count, accepted);
                    assert!(accepted > 0, "{label}: no records fit");
                    assert!(msg.len() <= MAX_MSG_SIZE, "{label}: {} bytes", msg.len());
                    assert_eq!(
                        accepted as usize,
                        template.max_records_per_message(),
                        "{label}: reported capacity"
                    );
                }
            }
        }
    }

    #[test]
    fn narrow_counters_clamp_instead_of_truncating() {
        let template = Template::resolve(
            Protocol::Ipfix,
            Profile::Full,
            CounterWidth::Four,
            DEFAULT_TEMPLATE_ID,
        )
        .unwrap();
        let mut enc = Encoder::new(0, template);
        enc.begin_message(false);

        let mut ev = event();
        ev.orig_bytes = u64::MAX;
        ev.orig_packets = 5;
        assert!(enc.add_record(&ev));

        assert_eq!(enc.saturated_counters(), 1, "only the oversized counter");

        let (msg, _) = enc.finalize();
        let r = &msg[20..];
        assert_eq!(
            be32(&r[26..30]),
            u32::MAX,
            "clamped, not wrapped to a small value"
        );
        assert_eq!(be32(&r[30..34]), 5);
    }
}
