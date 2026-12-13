//! DNS metadata: transaction type and status flags only.
//!
//! Parsed transiently to advance the message: the header (ID, QR, opcode, RCODE, section
//! counts) and the QTYPE of the questions. **Names are skipped, never copied**: a name is
//! walked label by label only to find where QTYPE/QCLASS start, and answer, authority and
//! additional records are not read at all (the v1 projection needs none of them). Nothing
//! retains a name, an answer or a byte of payload, and diagnostics carry counts only.
//!
//! Transactions pair by ID inside one connection with per-ID FIFO queues; a response may
//! arrive before its query. Registered ports: 53/udp, 53/tcp, 137/udp, 5353/udp, 5355/udp.

use crate::util::{be16, byte_at};
use std::collections::{BTreeMap, VecDeque};

/// Pending messages per ID before the next insertion flushes that queue (strict `>`).
pub const MAX_PENDING_PER_ID: usize = 50;
/// Distinct pending IDs before the next new ID flushes everything (strict `>`).
pub const MAX_PENDING_IDS: usize = 50;
/// Places an ID's queue may keep while nearly empty.
const IDLE_CAPACITY: usize = 4;
/// Bytes of one DNS-over-TCP message kept for header + question parsing (the rest is skipped).
pub const TCP_HEAD_BYTES: usize = 512;
/// Questions inspected per message.
const MAX_QUESTIONS: u16 = 8;
/// Longest wire-form name (RFC 1035) we will walk.
const MAX_NAME_BYTES: usize = 255;

/// True for the five registered DNS ports.
pub fn is_dns_port(port: u16, tcp: bool) -> bool {
    matches!((port, tcp), (53, _) | (137, false) | (5353, false) | (5355, false))
}

/// Header facts and question types of one message. No names, no answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsMsg {
    /// Transaction ID.
    pub id: u16,
    /// QR bit (true for a response).
    pub is_response: bool,
    /// Opcode (only 0 is tracked).
    pub opcode: u8,
    /// RCODE (low four header bits).
    pub rcode: u8,
    /// QDCOUNT from the header.
    pub qdcount: u16,
    /// ANCOUNT.
    pub ancount: u16,
    /// NSCOUNT.
    pub nscount: u16,
    /// ARCOUNT.
    pub arcount: u16,
    /// QTYPE of the last fully parsed question.
    pub qtype: Option<u16>,
    /// Whether at least one question was fully parsed (name + QTYPE + QCLASS).
    pub question_parsed: bool,
}

impl DnsMsg {
    /// The rejection flag: a response whose question parsed and which carries no answer,
    /// authority or additional records (RCODE is deliberately not consulted), or a
    /// nonzero-RCODE response with zero questions.
    pub fn rejected(&self) -> bool {
        self.is_response
            && ((self.question_parsed && self.ancount == 0 && self.nscount == 0 && self.arcount == 0)
                || (self.rcode != 0 && self.qdcount == 0))
    }
}

/// Parse a message (or the head of one). `None` when the 12-byte header is not present.
///
/// Question parsing failures do not fail the message: the header is still a valid
/// observation and the unparsed question is reported through `question_parsed`.
pub fn parse_message(msg: &[u8]) -> Option<DnsMsg> {
    let id = be16(msg, 0)?;
    let flags = be16(msg, 2)?;
    let qdcount = be16(msg, 4)?;
    let ancount = be16(msg, 6)?;
    let nscount = be16(msg, 8)?;
    let arcount = be16(msg, 10)?;
    let mut pos = 12usize;
    let mut qtype = None;
    let mut question_parsed = false;
    for _ in 0..qdcount.min(MAX_QUESTIONS) {
        let Some(after_name) = skip_name(msg, pos) else { break };
        let (Some(t), Some(_class)) = (be16(msg, after_name), be16(msg, after_name.saturating_add(2))) else {
            break;
        };
        qtype = Some(t);
        question_parsed = true;
        pos = after_name.saturating_add(4);
    }
    Some(DnsMsg {
        id,
        is_response: flags & 0x8000 != 0,
        opcode: ((flags >> 11) & 0x0f) as u8,
        rcode: (flags & 0x000f) as u8,
        qdcount,
        ancount,
        nscount,
        arcount,
        qtype,
        question_parsed,
    })
}

/// Return the offset just past the name starting at `pos`. A compression pointer ends the
/// name (two bytes) and is **not followed**, so there are no loops to bound; label lengths
/// and the total are checked; reserved label types (`01`, `10`) are refused.
fn skip_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    let mut total = 0usize;
    loop {
        let len = byte_at(msg, pos)?;
        match len & 0xc0 {
            0x00 => {
                if len == 0 {
                    return pos.checked_add(1);
                }
                total = total.checked_add(usize::from(len) + 1)?;
                // Every name still needs a root octet, even when a pointer supplies the suffix.
                if total >= MAX_NAME_BYTES {
                    return None;
                }
                pos = pos.checked_add(usize::from(len) + 1)?;
                if pos > msg.len() {
                    return None;
                }
            }
            0xc0 => {
                // Pointer: must have its second byte present.
                byte_at(msg, pos.checked_add(1)?)?;
                return pos.checked_add(2);
            }
            _ => return None,
        }
    }
}

/// One DNS transaction record, ready to become a `dns` record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsDone {
    /// Native time of the first tracked message of the transaction.
    pub ts_ns: u64,
    /// QTYPE from a query-side message only.
    pub qtype: Option<u16>,
    /// RCODE from the reply.
    pub rcode: Option<u16>,
    /// Rejection flag.
    pub rejected: bool,
}

#[derive(Clone, Copy, Debug)]
struct Txn {
    ts_ns: u64,
    qtype: Option<u16>,
    rcode: Option<u16>,
    rejected: bool,
    saw_query: bool,
    saw_reply: bool,
}

impl Txn {
    fn done(&self) -> DnsDone {
        DnsDone { ts_ns: self.ts_ns, qtype: self.qtype, rcode: self.rcode, rejected: self.rejected }
    }
}

/// Per-direction DNS-over-TCP framing: 2-byte length, then the message.
#[derive(Default)]
struct TcpFraming {
    len_hi: Option<u8>,
    remaining: usize,
    head: Vec<u8>,
    in_body: bool,
    dead: bool,
}

/// Outcome counters the caller folds into [`crate::health::Health`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DnsStats {
    /// Messages whose header parsed (any opcode).
    pub messages: u64,
    /// Messages too short to hold a header.
    pub malformed: u64,
    /// Messages with an opcode other than 0 (not tracked).
    pub untracked_opcode: u64,
    /// UDP messages truncated by the capture (not counted as complete).
    pub truncated_capture: u64,
    /// Messages whose first question could not be parsed.
    pub question_unparsed: u64,
    /// Pressure flushes (queue or distinct-ID thresholds).
    pub pressure_flushes: u64,
    /// TCP directions whose framing was lost to a stream gap.
    pub gap_stops: u64,
}

/// Per-connection DNS state: bounded transaction queues plus TCP framing.
#[derive(Default)]
pub struct DnsFlow {
    by_id: BTreeMap<u16, VecDeque<Txn>>,
    pending: usize,
    tcp: [TcpFraming; 2],
    /// Counters since the last [`DnsFlow::take_stats`].
    stats: DnsStats,
}

impl std::fmt::Debug for DnsFlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsFlow").field("pending", &self.pending).finish_non_exhaustive()
    }
}

impl DnsFlow {
    /// New empty state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pending (unmatched) transaction halves currently held.
    pub fn pending(&self) -> usize {
        self.pending
    }

    /// Return and reset the accumulated counters.
    pub fn take_stats(&mut self) -> DnsStats {
        std::mem::take(&mut self.stats)
    }

    /// Swap the two directions (role flip).
    pub fn flip(&mut self) {
        self.tcp.swap(0, 1);
    }

    /// Feed one complete UDP datagram payload. `complete` is false when the capture cut
    /// the datagram short; such a message does not count as an observed side.
    pub fn on_datagram(&mut self, ts_ns: u64, payload: &[u8], complete: bool, out: &mut Vec<DnsDone>) -> bool {
        self.on_message(ts_ns, payload, complete, out)
    }

    /// Feed in-order TCP stream bytes for direction `dir` (0 = originator, 1 = responder).
    /// Returns true when at least one message header parsed.
    pub fn on_stream(&mut self, dir: usize, ts_ns: u64, mut data: &[u8], out: &mut Vec<DnsDone>) -> bool {
        let mut confirmed = false;
        while !data.is_empty() {
            let Some(framing) = self.tcp.get_mut(dir) else { return confirmed };
            if framing.dead {
                return confirmed;
            }
            if !framing.in_body {
                let Some((&first, rest)) = data.split_first() else { break };
                data = rest;
                match framing.len_hi.take() {
                    None => framing.len_hi = Some(first),
                    Some(hi) => {
                        let len = (usize::from(hi) << 8) | usize::from(first);
                        framing.remaining = len;
                        framing.head.clear();
                        framing.in_body = true;
                        if len == 0 {
                            framing.in_body = false;
                            self.stats.malformed = self.stats.malformed.saturating_add(1);
                        }
                    }
                }
                continue;
            }
            let take = framing.remaining.min(data.len());
            let (chunk, rest) = data.split_at_checked(take).unwrap_or((data, &[]));
            data = rest;
            let room = TCP_HEAD_BYTES.saturating_sub(framing.head.len());
            let kept = chunk.get(..room.min(chunk.len())).unwrap_or(&[]);
            if framing.head.is_empty() && !kept.is_empty() {
                // Allocate the kept head once, exactly (`remaining` is still the whole message here).
                // Amortised growth could double it: 511 then 1 byte left 1,022 bytes held per direction
                // for the life of the flow, outside the parser budget.
                framing.head.reserve_exact(framing.remaining.min(TCP_HEAD_BYTES));
            }
            framing.head.extend_from_slice(kept);
            framing.remaining = framing.remaining.saturating_sub(take);
            if framing.remaining == 0 {
                framing.in_body = false;
                let head = std::mem::take(&mut framing.head);
                confirmed |= self.on_message(ts_ns, &head, true, out);
            }
        }
        confirmed
    }

    /// A content gap in a TCP direction: framing is lost, so that direction stops.
    pub fn on_gap(&mut self, dir: usize) {
        if let Some(framing) = self.tcp.get_mut(dir) {
            if !framing.dead {
                self.stats.gap_stops = self.stats.gap_stops.saturating_add(1);
            }
            framing.dead = true;
            framing.head = Vec::new();
        }
    }

    fn on_message(&mut self, ts_ns: u64, msg: &[u8], complete: bool, out: &mut Vec<DnsDone>) -> bool {
        let Some(parsed) = parse_message(msg) else {
            self.stats.malformed = self.stats.malformed.saturating_add(1);
            return false;
        };
        self.stats.messages = self.stats.messages.saturating_add(1);
        if parsed.opcode != 0 {
            self.stats.untracked_opcode = self.stats.untracked_opcode.saturating_add(1);
            return true;
        }
        if !complete {
            self.stats.truncated_capture = self.stats.truncated_capture.saturating_add(1);
            return true;
        }
        if parsed.qdcount > 0 && !parsed.question_parsed {
            self.stats.question_unparsed = self.stats.question_unparsed.saturating_add(1);
        }
        self.track(ts_ns, &parsed, out);
        true
    }

    fn track(&mut self, ts_ns: u64, msg: &DnsMsg, out: &mut Vec<DnsDone>) {
        // Pressure checks use strict greater-than *before* insertion.
        let exists = self.by_id.contains_key(&msg.id);
        if exists {
            let over = self.by_id.get(&msg.id).is_some_and(|q| q.len() > MAX_PENDING_PER_ID);
            if over {
                self.flush_id(msg.id, out);
            }
        } else if self.by_id.len() > MAX_PENDING_IDS {
            self.flush_all(out);
            self.stats.pressure_flushes = self.stats.pressure_flushes.saturating_add(1);
        }

        let queue = self.by_id.entry(msg.id).or_default();
        // Pair with the oldest opposite-kind half (FIFO per ID).
        let position = queue.iter().position(|t| if msg.is_response { t.saw_query && !t.saw_reply } else { t.saw_reply && !t.saw_query });
        if let Some(index) = position {
            if let Some(mut txn) = queue.remove(index) {
                // Give back the room of halves already answered: one half left behind otherwise kept
                // its ID's queue at its largest (64 places) for the life of the flow, which the
                // pending bounds, counting halves, do not see.
                if queue.capacity() > IDLE_CAPACITY.max(queue.len().saturating_mul(4)) {
                    // Moved, not shrunk in place: that leaves a hole too small for the next queue to
                    // grow into, and the process stays as large as before.
                    let mut small = VecDeque::with_capacity(queue.len());
                    small.append(queue);
                    *queue = small;
                }
                if msg.is_response {
                    txn.saw_reply = true;
                    txn.rcode = Some(u16::from(msg.rcode));
                    txn.rejected |= msg.rejected();
                } else {
                    txn.saw_query = true;
                    txn.qtype = msg.qtype;
                }
                self.pending = self.pending.saturating_sub(1);
                out.push(txn.done());
            }
        } else {
            let mut txn = Txn { ts_ns, qtype: None, rcode: None, rejected: false, saw_query: false, saw_reply: false };
            if msg.is_response {
                txn.saw_reply = true;
                txn.rcode = Some(u16::from(msg.rcode));
                txn.rejected = msg.rejected();
            } else {
                txn.saw_query = true;
                txn.qtype = msg.qtype;
            }
            queue.push_back(txn);
            self.pending = self.pending.saturating_add(1);
        }
        if self.by_id.get(&msg.id).is_some_and(VecDeque::is_empty) {
            self.by_id.remove(&msg.id);
        }
    }

    fn flush_id(&mut self, id: u16, out: &mut Vec<DnsDone>) {
        if let Some(queue) = self.by_id.remove(&id) {
            self.pending = self.pending.saturating_sub(queue.len());
            out.extend(queue.iter().map(Txn::done));
            self.stats.pressure_flushes = self.stats.pressure_flushes.saturating_add(1);
        }
    }

    /// Finalize framing at flow removal, accounting for unfinished TCP messages.
    pub fn finish(&mut self, out: &mut Vec<DnsDone>) {
        for framing in &mut self.tcp {
            if !framing.dead && (framing.len_hi.is_some() || framing.in_body) {
                self.stats.truncated_capture = self.stats.truncated_capture.saturating_add(1);
            }
            *framing = TcpFraming { dead: true, ..Default::default() };
        }
        self.flush_all(out);
    }

    /// Emit every unmatched half (at flow removal or memory pressure). Unmatched halves are
    /// logged, never silently dropped as though they had matched.
    pub fn flush_all(&mut self, out: &mut Vec<DnsDone>) {
        for queue in std::mem::take(&mut self.by_id).into_values() {
            out.extend(queue.iter().map(Txn::done));
        }
        self.pending = 0;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Build a message: one question with the given labels.
    pub(crate) fn message(id: u16, flags: u16, labels: &[&str], qtype: u16, an: u16, ns: u16, ar: u16) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&id.to_be_bytes());
        m.extend_from_slice(&flags.to_be_bytes());
        m.extend_from_slice(&u16::from(!labels.is_empty()).to_be_bytes());
        m.extend_from_slice(&an.to_be_bytes());
        m.extend_from_slice(&ns.to_be_bytes());
        m.extend_from_slice(&ar.to_be_bytes());
        if !labels.is_empty() {
            for label in labels {
                m.push(label.len() as u8);
                m.extend_from_slice(label.as_bytes());
            }
            m.push(0);
            m.extend_from_slice(&qtype.to_be_bytes());
            m.extend_from_slice(&1u16.to_be_bytes());
        }
        m
    }

    fn run(msgs: &[(u64, Vec<u8>)]) -> (DnsFlow, Vec<DnsDone>) {
        let mut flow = DnsFlow::new();
        let mut out = Vec::new();
        for (ts, m) in msgs {
            assert!(flow.on_datagram(*ts, m, true, &mut out));
        }
        (flow, out)
    }

    #[test]
    fn review_incomplete_tcp_framing_is_private_and_counted_once_at_finish() {
        let msg = message(1, 0x0100, &["private-canary"], 1, 0, 0, 0);
        let mut framed = (msg.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&msg);
        let mut flow = DnsFlow::new();
        let mut out = Vec::new();
        flow.on_stream(0, 1, &framed[..framed.len() - 1], &mut out);
        assert!(!format!("{flow:?}").contains(&format!("{:?}", &msg[..msg.len() - 1])));
        flow.finish(&mut out);
        flow.finish(&mut out);
        assert_eq!(flow.take_stats().truncated_capture, 1);
        assert!(out.is_empty());
    }

    #[test]
    fn query_and_reply_pair_into_one_record() {
        let q = message(7, 0x0100, &["secret-host", "example", "test"], 28, 0, 0, 0);
        let r = message(7, 0x8180, &["secret-host", "example", "test"], 28, 1, 0, 0);
        let (flow, out) = run(&[(10, q), (20, r)]);
        assert_eq!(flow.pending(), 0);
        assert_eq!(out, vec![DnsDone { ts_ns: 10, qtype: Some(28), rcode: Some(0), rejected: false }]);
    }

    #[test]
    fn response_first_keeps_earlier_ts_and_merges_the_late_query() {
        let q = message(9, 0x0100, &["a"], 1, 0, 0, 0);
        let r = message(9, 0x8183, &["a"], 1, 0, 1, 0);
        let (flow, out) = run(&[(5, r), (50, q)]);
        assert_eq!(flow.pending(), 0);
        assert_eq!(out, vec![DnsDone { ts_ns: 5, qtype: Some(1), rcode: Some(3), rejected: false }]);
    }

    #[test]
    fn same_id_pairs_fifo_and_retransmits_stay_separate() {
        let q = message(1, 0x0100, &["a"], 1, 0, 0, 0);
        let r = message(1, 0x8180, &["a"], 1, 1, 0, 0);
        let (flow, out) = run(&[(1, q.clone()), (2, q), (3, r.clone()), (4, r)]);
        assert_eq!(flow.pending(), 0);
        assert_eq!(out.iter().map(|d| d.ts_ns).collect::<Vec<_>>(), vec![1, 2]);
    }

    #[test]
    fn rejection_is_count_based_not_rcode_based() {
        // NOERROR, question present, no RRs: rejected true (count-based trigger).
        let m = parse_message(&message(1, 0x8180, &["a"], 1, 0, 0, 0)).unwrap();
        assert!(m.rejected());
        // NXDOMAIN with an authority RR: not rejected via the question path.
        let m = parse_message(&message(1, 0x8183, &["a"], 1, 0, 1, 0)).unwrap();
        assert!(!m.rejected());
        // REFUSED with RRs absent: still the count-based rule.
        let m = parse_message(&message(1, 0x8185, &["a"], 1, 0, 0, 0)).unwrap();
        assert!(m.rejected());
        // Zero questions, rcode != 0: rejected through the second route.
        let m = parse_message(&message(1, 0x8182, &[], 0, 0, 0, 0)).unwrap();
        assert!(m.rejected());
        // Zero questions, rcode 0: not rejected.
        let m = parse_message(&message(1, 0x8180, &[], 0, 0, 0, 0)).unwrap();
        assert!(!m.rejected());
        // A query is never rejected.
        let m = parse_message(&message(1, 0x0100, &["a"], 1, 0, 0, 0)).unwrap();
        assert!(!m.rejected());
    }

    #[test]
    fn response_only_has_no_qtype_even_with_a_question() {
        let r = message(3, 0x8180, &["a"], 15, 1, 0, 0);
        let (mut flow, mut out) = run(&[(1, r)]);
        assert!(out.is_empty());
        flow.flush_all(&mut out);
        assert_eq!(out, vec![DnsDone { ts_ns: 1, qtype: None, rcode: Some(0), rejected: false }]);
        assert_eq!(flow.pending(), 0);
    }

    #[test]
    fn unmatched_queries_flush_at_removal() {
        let (mut flow, mut out) = run(&[(1, message(1, 0x0100, &["a"], 1, 0, 0, 0)), (2, message(2, 0x0100, &["b"], 28, 0, 0, 0))]);
        assert_eq!(flow.pending(), 2);
        flow.flush_all(&mut out);
        let mut got: Vec<_> = out.iter().map(|d| (d.ts_ns, d.qtype, d.rcode)).collect();
        got.sort_unstable();
        assert_eq!(got, vec![(1, Some(1), None), (2, Some(28), None)]);
    }

    #[test]
    fn nonzero_opcode_is_not_tracked() {
        let m = message(1, 0x2800, &["a"], 1, 0, 0, 0); // opcode 5 (UPDATE)
        let (mut flow, out) = run(&[(1, m)]);
        assert!(out.is_empty());
        assert_eq!(flow.pending(), 0);
        assert_eq!(flow.take_stats().untracked_opcode, 1);
    }

    #[test]
    fn pressure_thresholds_are_strictly_greater_than() {
        // Same ID: the 52nd insertion sees len 51 > 50 and flushes first.
        let mut flow = DnsFlow::new();
        let mut out = Vec::new();
        let q = message(1, 0x0100, &["a"], 1, 0, 0, 0);
        for n in 0..51 {
            flow.on_datagram(n, &q, true, &mut out);
        }
        assert!(out.is_empty(), "51 pending queries are still held");
        assert_eq!(flow.pending(), 51);
        flow.on_datagram(51, &q, true, &mut out);
        assert_eq!(out.len(), 51, "the 52nd message flushes the 51 older halves");
        assert_eq!(flow.pending(), 1);
        assert_eq!(flow.take_stats().pressure_flushes, 1);

        // Distinct IDs: the 52nd new ID sees 51 IDs > 50 and flushes all.
        let mut flow = DnsFlow::new();
        let mut out = Vec::new();
        for id in 0..51u16 {
            flow.on_datagram(u64::from(id), &message(id, 0x0100, &["a"], 1, 0, 0, 0), true, &mut out);
        }
        assert!(out.is_empty());
        flow.on_datagram(99, &message(500, 0x0100, &["a"], 1, 0, 0, 0), true, &mut out);
        assert_eq!(out.len(), 51);
        assert_eq!(flow.pending(), 1);
    }

    /// One half left waiting must not hold the room its ID's queue had at its largest: over the
    /// IDs of a flow and the flow table that is far more memory than the sensor has.
    #[test]
    fn answered_queries_give_their_memory_back() {
        let q = message(7, 0x0100, &["a"], 1, 0, 0, 0);
        let r = message(7, 0x8180, &["a"], 1, 0, 0, 0);
        let mut msgs = vec![(1, q); MAX_PENDING_PER_ID];
        msgs.extend(vec![(2, r); MAX_PENDING_PER_ID - 1]);
        let (flow, out) = run(&msgs);
        assert_eq!((out.len(), flow.pending()), (MAX_PENDING_PER_ID - 1, 1));
        let held = flow.by_id.get(&7).map_or(0, VecDeque::capacity);
        assert!(held <= 8, "{held}");
    }

    #[test]
    fn truncated_capture_is_not_a_complete_side() {
        let mut flow = DnsFlow::new();
        let mut out = Vec::new();
        flow.on_datagram(1, &message(1, 0x0100, &["a"], 1, 0, 0, 0), false, &mut out);
        assert_eq!(flow.pending(), 0);
        assert_eq!(flow.take_stats().truncated_capture, 1);
    }

    #[test]
    fn compression_pointers_and_bad_labels_are_safe() {
        let mut m = message(1, 0x8180, &[], 0, 0, 0, 0);
        m[5] = 1;
        m.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]); // pointer to offset 12 (itself): not followed
        let parsed = parse_message(&m).unwrap();
        assert_eq!(parsed.qtype, Some(1));
        let mut bad = message(1, 0x0100, &[], 0, 0, 0, 0);
        bad[5] = 1;
        bad.extend_from_slice(&[0x80, 0, 0, 1, 0, 1]); // reserved label type
        let parsed = parse_message(&bad).unwrap();
        assert!(!parsed.question_parsed);
        let mut long = message(1, 0x0100, &[], 0, 0, 0, 0);
        long[5] = 1;
        for _ in 0..10 {
            long.push(63);
            long.extend_from_slice(&[b'a'; 63]);
        }
        long.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert!(!parse_message(&long).unwrap().question_parsed, "names over 255 bytes are refused");
    }

    #[test]
    fn name_length_includes_the_root_and_keeps_the_header() {
        let full = "a".repeat(63);
        for (tail, expected) in [(61, Some(28)), (62, None)] {
            // Three 64-byte labels, the final label including its length, and the root.
            let last = "b".repeat(tail);
            let wire = message(7, 0x0100, &[&full, &full, &full, &last], 28, 0, 0, 0);
            let mut flow = DnsFlow::new();
            let mut out = Vec::new();
            assert!(flow.on_datagram(10, &wire, true, &mut out));
            flow.finish(&mut out);
            assert_eq!(out, [DnsDone { ts_ns: 10, qtype: expected, rcode: None, rejected: false }]);
            assert_eq!(flow.take_stats().question_unparsed, u64::from(expected.is_none()));
        }
    }

    #[test]
    fn tcp_framing_handles_split_prefix_and_multiple_messages() {
        let q1 = message(1, 0x0100, &["a"], 1, 0, 0, 0);
        let r1 = message(1, 0x8180, &["a"], 1, 1, 0, 0);
        let mut stream = Vec::new();
        for m in [&q1, &r1] {
            stream.extend_from_slice(&(m.len() as u16).to_be_bytes());
            stream.extend_from_slice(m);
        }
        for step in [1usize, 2, 3, 7, stream.len()] {
            let mut flow = DnsFlow::new();
            let mut out = Vec::new();
            // Query bytes on dir 0 only, reply on dir 1: split them back apart.
            let first = 2 + q1.len();
            for chunk in stream.get(..first).unwrap().chunks(step) {
                flow.on_stream(0, 1, chunk, &mut out);
            }
            for chunk in stream.get(first..).unwrap().chunks(step) {
                flow.on_stream(1, 2, chunk, &mut out);
            }
            assert_eq!(out, vec![DnsDone { ts_ns: 1, qtype: Some(1), rcode: Some(0), rejected: false }], "step {step}");
        }
        // Two messages in one segment.
        let mut flow = DnsFlow::new();
        let mut out = Vec::new();
        let both: Vec<u8> = [&q1, &r1].iter().flat_map(|m| (m.len() as u16).to_be_bytes().into_iter().chain(m.iter().copied())).collect();
        flow.on_stream(0, 5, &both, &mut out);
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn tcp_large_message_keeps_only_the_head() {
        let mut big = message(4, 0x0100, &["a"], 1, 0, 0, 0);
        big.resize(60_000, 0xaa);
        let mut stream = (big.len() as u16).to_be_bytes().to_vec();
        stream.extend_from_slice(&big);
        let mut flow = DnsFlow::new();
        let mut out = Vec::new();
        for chunk in stream.chunks(1460) {
            flow.on_stream(0, 1, chunk, &mut out);
        }
        assert_eq!(flow.pending(), 1);
        assert!(flow.tcp.first().is_some_and(|f| f.head.capacity() < 4096), "head buffer stays small");
    }

    #[test]
    fn an_unfinished_message_holds_at_most_the_head_bytes() {
        // A declared 65,535-byte message whose first bytes arrive as 511 and then 1: the head is
        // full and the flow holds it until the message ends, the direction gaps or the flow goes.
        let mut flow = DnsFlow::new();
        let mut out = Vec::new();
        let mut first = vec![0xff, 0xff];
        first.extend_from_slice(&[0u8; 511]);
        flow.on_stream(0, 1, &first, &mut out);
        flow.on_stream(0, 2, &[0u8], &mut out);
        let held = flow.tcp.first().map_or(0, |f| f.head.capacity());
        assert_eq!(flow.tcp.first().map(|f| f.head.len()), Some(TCP_HEAD_BYTES));
        assert!(held <= TCP_HEAD_BYTES, "{held} bytes held for a {TCP_HEAD_BYTES}-byte head");
        // A short message allocates no more than its own length.
        let mut short = DnsFlow::new();
        short.on_stream(1, 1, &[0x00, 0x40, 0x01, 0x02], &mut out);
        assert!(short.tcp.get(1).is_some_and(|f| f.head.capacity() <= 0x40));
    }

    #[test]
    fn gap_stops_a_direction() {
        let mut flow = DnsFlow::new();
        let mut out = Vec::new();
        flow.on_gap(0);
        let m = message(1, 0x0100, &["a"], 1, 0, 0, 0);
        let mut framed = (m.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&m);
        flow.on_stream(0, 1, &framed, &mut out);
        assert_eq!(flow.pending(), 0);
    }

    #[test]
    fn sentinel_names_never_reach_output() {
        let secret = "sentinel-secret-name-4f9a";
        let q = message(1, 0x0100, &[secret, "test"], 1, 0, 0, 0);
        let (mut flow, mut out) = run(&[(1, q)]);
        flow.flush_all(&mut out);
        let rendered = format!("{out:?} {:?}", flow);
        assert!(!rendered.contains(secret));
        assert!(!rendered.contains("sentinel"));
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn compressed_question_needs_a_complete_type_and_class(
            id in any::<u16>(), qtype in any::<u16>(), label_len in 1usize..64,
        ) {
            // A second question uses the first name. No name bytes are needed to project its type.
            let label = "x".repeat(label_len);
            let mut wire = message(id, 0x0100, &[&label, "test"], 1, 0, 0, 0);
            if let Some(count) = wire.get_mut(5) {
                *count = 2;
            }
            let mut suffix = vec![0xc0, 0x0c];
            suffix.extend_from_slice(&qtype.to_be_bytes());
            suffix.extend_from_slice(&1u16.to_be_bytes());
            for octet in suffix {
                prop_assert_eq!(parse_message(&wire).and_then(|m| m.qtype), Some(1));
                wire.push(octet);
            }
            prop_assert_eq!(parse_message(&wire).map(|m| (m.id, m.qtype)), Some((id, Some(qtype))));
        }
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic_and_stay_bounded(
            msgs in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..300), 0..40),
            stream in proptest::collection::vec(any::<u8>(), 0..2000),
        ) {
            let mut flow = DnsFlow::new();
            let mut out = Vec::new();
            for (i, m) in msgs.iter().enumerate() {
                flow.on_datagram(i as u64, m, true, &mut out);
                prop_assert!(flow.pending() <= (MAX_PENDING_IDS + 2) * (MAX_PENDING_PER_ID + 2));
            }
            for chunk in stream.chunks(37) {
                flow.on_stream(0, 1, chunk, &mut out);
                flow.on_stream(1, 2, chunk, &mut out);
            }
            flow.flush_all(&mut out);
            prop_assert_eq!(flow.pending(), 0);
        }

        #[test]
        fn parse_message_is_total(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
            if let Some(m) = parse_message(&bytes) {
                prop_assert!(m.rcode <= 15);
                prop_assert!(m.opcode <= 15);
            }
        }

        #[test]
        fn segmentation_invariance_for_tcp(step in 1usize..40) {
            let q = message(11, 0x0100, &["x"], 16, 0, 0, 0);
            let r = message(11, 0x8180, &["x"], 16, 1, 0, 0);
            let frame = |m: &Vec<u8>| { let mut f = (m.len() as u16).to_be_bytes().to_vec(); f.extend_from_slice(m); f };
            let mut whole = DnsFlow::new();
            let mut a = Vec::new();
            whole.on_stream(0, 1, &frame(&q), &mut a);
            whole.on_stream(1, 2, &frame(&r), &mut a);
            let mut split = DnsFlow::new();
            let mut b = Vec::new();
            for c in frame(&q).chunks(step) { split.on_stream(0, 1, c, &mut b); }
            for c in frame(&r).chunks(step) { split.on_stream(1, 2, c, &mut b); }
            prop_assert_eq!(a, b);
        }
    }
}
