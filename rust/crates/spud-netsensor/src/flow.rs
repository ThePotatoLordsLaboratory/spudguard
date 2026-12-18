//! Connection tracking: flow keys and roles, the TCP endpoint state machine and history,
//! sequence-derived sizes and content gaps, timeouts and the final `conn` projection.
//!
//! State is bounded per flow: two TCP directions with at most [`MAX_HOLES`] outstanding
//! sequence holes each, a history string capped at [`HIST_MAX`] characters, and the
//! application parsers' own bounded state. Nothing keeps payload.
//!
//! Interpretation notes (the spec leaves these to qualification, and this crate chooses):
//! the unanswered-SYN "attempt" timer removes the flow (an `S0` row appears about five
//! seconds after the last SYN rather than after 300 s); partial-close (one side closed)
//! does not remove the flow before inactivity; the 6 s closed-session check is folded into
//! the 5 s close/reset delay. Out-of-order TCP data is not reassembled: a segment ahead of
//! the stream opens a hole, the application parsers see a gap, and only holes the peer later
//! ACKs unfilled are added to `missed_bytes`.

use crate::decode::{IcmpMsg, TcpSeg, UdpDgram, VlanIds};
use crate::dns::{self, DnsDone, DnsFlow};
use crate::health::Health;
use crate::http::{self, HttpDone, HttpFlow};
use crate::record::{Body, ConnBody, ConnState, DnsBody, HttpBody, Record, ServiceSet, TlsBody, Transport, MAX_COUNTER};
use crate::tls::{self, TlsCertFlags, TlsDone, TlsFlow};
use crate::util::{Budget, Pair};
use spud_proto::{Map, Value};
use std::net::IpAddr;

/// Canonical schema tag for opt-in extended sensor sidecar records.
pub const EXTENDED_SCHEMA: &str = "spudguard.netsensor-extended.v1";

/// Outstanding sequence holes tracked per TCP direction.
pub const MAX_HOLES: usize = 8;
/// Longest accepted forward jump in sequence space (larger is treated as implausible).
pub const MAX_FORWARD_JUMP: u32 = 1 << 30;
/// History characters kept per connection (then a single `x` marks the limit).
pub const HIST_MAX: usize = 48;
const NS: u64 = 1_000_000_000;

/// Interactive ports whose established flows get the long lifetime.
const INTERACTIVE_PORTS: [u16; 4] = [21, 22, 23, 513];

/// Timeouts in nanoseconds (packaged values by default).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// Unanswered SYN (originator SYN_SENT, responder silent).
    pub tcp_attempt: u64,
    /// Delay after both sides closed before the state is flushed.
    pub tcp_close: u64,
    /// Delay after a reset before the state is flushed.
    pub tcp_reset: u64,
    /// TCP inactivity.
    pub tcp_inactivity: u64,
    /// TCP inactivity for established interactive ports (21, 22, 23, 513).
    pub tcp_interactive: u64,
    /// UDP inactivity.
    pub udp_inactivity: u64,
    /// ICMP inactivity.
    pub icmp_inactivity: u64,
    /// DNS session check period (UDP flows with confirmed DNS).
    pub dns_check: u64,
    /// A DNS flow expires at a check when idle at least this long.
    pub dns_idle: u64,
    /// Recorded for parity, not scheduled: SYN establishment check (5 s).
    pub tcp_syn_check: u64,
    /// Recorded for parity, not scheduled: closed-session check (6 s).
    pub tcp_closed_check: u64,
    /// Recorded for parity, not scheduled: partial-close event delay (3 s).
    pub tcp_partial_close: u64,
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            tcp_attempt: 5 * NS,
            tcp_close: 5 * NS,
            tcp_reset: 5 * NS,
            tcp_inactivity: 300 * NS,
            tcp_interactive: 3_600 * NS,
            udp_inactivity: 60 * NS,
            icmp_inactivity: 60 * NS,
            dns_check: 10 * NS,
            dns_idle: 9 * NS,
            tcp_syn_check: 5 * NS,
            tcp_closed_check: 6 * NS,
            tcp_partial_close: 3 * NS,
        }
    }
}

/// Transport family kept internally so ICMP and ICMPv6 (both spelled `icmp`) never collide.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Proto {
    /// TCP
    Tcp,
    /// UDP
    Udp,
    /// ICMP over IPv4
    Icmp4,
    /// ICMP over IPv6
    Icmp6,
}

/// One endpoint (address plus port or ICMP pseudo-port).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ep {
    /// Address.
    pub ip: IpAddr,
    /// Port or pseudo-port.
    pub port: u16,
}

/// The link a packet was seen on: capture interface label plus VLAN tags. Two packets with the
/// same addresses on different links are different flows, so link-local traffic (`fe80::/10`,
/// `169.254/16`) and overlapping private ranges on different links never merge.
///
/// `iface` is an opaque non-zero label chosen by the capture source or configuration; `0` means
/// "interface not identified" ([`LinkScope::UNSCOPED`]). It is never an authenticated identity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LinkScope {
    /// Interface label; zero means not identified.
    pub iface: u32,
    /// VLAN ids carried by the frame.
    pub vlan: VlanIds,
}

impl LinkScope {
    /// No interface and no VLAN: the scope [`FlowKey::new`] uses.
    pub const UNSCOPED: LinkScope = LinkScope { iface: 0, vlan: VlanIds::UNTAGGED };

    /// Scope for an interface label and the frame's VLAN tags.
    pub fn new(iface: u32, vlan: VlanIds) -> LinkScope {
        LinkScope { iface, vlan }
    }

    /// True when the capture interface is not identified.
    pub fn iface_unknown(&self) -> bool {
        self.iface == 0
    }
}

/// True for link-local unicast and multicast addresses, whose meaning depends on the link.
pub fn is_link_scoped(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_link_local(),
        IpAddr::V6(v) => {
            (v.segments()[0] & 0xffc0) == 0xfe80
                || (v.is_multicast() && (v.segments()[0] & 0x000f) <= 2)
                || v.to_ipv4_mapped().is_some_and(|mapped| mapped.is_link_local())
        }
    }
}

/// True for an IPv4-mapped IPv6 address (`::ffff:0:0/96`). Such an address never equals, and its
/// flows never merge with, the IPv4 address embedded in it: one is what an IPv6 header carried and
/// the other what an IPv4 header carried.
pub fn is_ipv4_mapped(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v) if v.to_ipv4_mapped().is_some())
}

/// Direction-independent flow identity within one link scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    scope: LinkScope,
    proto: Proto,
    lo: Ep,
    hi: Ep,
    /// 0 = bidirectional; 1/2 = one-way with the source being `lo`/`hi`.
    one_way: u8,
}

impl FlowKey {
    /// Build the key for a packet from `src` to `dst` with no link scope ([`LinkScope::UNSCOPED`]).
    pub fn new(proto: Proto, src: Ep, dst: Ep, one_way: bool) -> FlowKey {
        FlowKey::scoped(LinkScope::UNSCOPED, proto, src, dst, one_way)
    }

    /// Build the key for a packet from `src` to `dst` seen on `scope`.
    pub fn scoped(scope: LinkScope, proto: Proto, src: Ep, dst: Ep, one_way: bool) -> FlowKey {
        let (lo, hi) = if src <= dst { (src, dst) } else { (dst, src) };
        let tag = match (one_way, src <= dst) {
            (false, _) => 0,
            (true, true) => 1,
            (true, false) => 2,
        };
        FlowKey { scope, proto, lo, hi, one_way: tag }
    }

    /// The link scope this key belongs to.
    pub fn scope(&self) -> LinkScope {
        self.scope
    }
}

/// ICMP pseudo-ports. Recognised request/reply pairs use `(type, counterpart)` and are
/// bidirectional; anything else uses `(type, code)` and is one-way. The echo identifier is
/// deliberately absent from the key, as in the reviewed native construction.
pub fn icmp_ports(msg: &IcmpMsg) -> (u16, u16, bool) {
    const V4: [(u8, u8); 5] = [(8, 0), (9, 10), (13, 14), (15, 16), (17, 18)];
    const V6: [(u8, u8); 6] = [(128, 129), (130, 131), (133, 134), (135, 136), (139, 140), (144, 145)];
    let table: &[(u8, u8)] = if msg.v6 { &V6 } else { &V4 };
    for (a, b) in table {
        if msg.icmp_type == *a {
            return (u16::from(*a), u16::from(*b), false);
        }
        if msg.icmp_type == *b {
            return (u16::from(*b), u16::from(*a), false);
        }
    }
    (u16::from(msg.icmp_type), u16::from(msg.code), true)
}

/// TCP endpoint state (kept distinct: PARTIAL and INACTIVE only group at classification).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum EpState {
    #[default]
    Inactive,
    SynSent,
    SynAckSent,
    Partial,
    Established,
    Closed,
    Reset,
}

/// Per-direction TCP tracking: state, sequence accounting and history bookkeeping.
#[derive(Clone, Debug, Default)]
pub struct TcpDir {
    /// Endpoint state.
    pub state: EpState,
    base: Option<u32>,
    next: u32,
    size: u64,
    holes: Vec<(u32, u32)>,
    syn_seq: Option<u32>,
    fin_end: Option<u32>,
    h_a: bool,
    h_d: bool,
    h_i: bool,
    h_q: bool,
    last_s: Option<u32>,
    last_h: Option<u32>,
    last_f: Option<u32>,
    last_r: Option<u32>,
    n_g: u32,
    n_t: u32,
    n_w: u32,
}

impl TcpDir {
    /// Sequence-space payload size so far (excludes SYN and FIN units).
    pub fn size(&self) -> u64 {
        self.size
    }
}

fn seq_diff(a: u32, b: u32) -> i64 {
    i64::from(a.wrapping_sub(b) as i32)
}

/// Remove the part of every hole covered by `[start, start + len)`; return bytes filled.
fn fill_holes(holes: &mut Vec<(u32, u32)>, start: u32, len: u32) -> u64 {
    let mut filled = 0u64;
    let mut kept: Vec<(u32, u32)> = Vec::with_capacity(holes.len() + 1);
    for &(hs, hl) in holes.iter() {
        let a = seq_diff(start, hs);
        let b = a + i64::from(len);
        let lo = a.max(0);
        let hi = b.min(i64::from(hl));
        if lo >= hi {
            kept.push((hs, hl));
            continue;
        }
        filled = filled.saturating_add((hi - lo) as u64);
        if lo > 0 {
            kept.push((hs, lo as u32));
        }
        if hi < i64::from(hl) {
            kept.push((hs.wrapping_add(hi as u32), (i64::from(hl) - hi) as u32));
        }
    }
    *holes = kept;
    filled
}

/// Application-layer attachment of a flow.
enum App {
    None,
    Dns(Box<DnsFlow>),
    Stream(Box<StreamApp>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Undecided,
    Tls,
    Http,
    Neither,
}

struct Detect {
    prefix: [u8; 8],
    len: usize,
    kind: Kind,
}

impl Detect {
    fn new() -> Self {
        Detect { prefix: [0; 8], len: 0, kind: Kind::Undecided }
    }
}

struct StreamApp {
    detect: Pair<Detect>,
    tls: Option<Box<TlsFlow>>,
    http: Option<Box<HttpFlow>>,
}

/// Optional opt-in extended metadata collector (TLS JA4 / cert flags, QUIC Initial).
pub struct ExtendedOpts<'a> {
    /// Emit TLS JA4 fingerprints and TLS 1.2 structural certificate flags.
    pub emit_tls_ja4: bool,
    /// Emit QUIC Long Header Initial metadata once per UDP flow.
    pub emit_quic: bool,
    /// Bounded outbox for canonical `spudguard.netsensor-extended.v1` objects.
    pub out: &'a mut Vec<Value>,
    /// Maximum entries kept in `out` before dropping new items.
    pub cap: usize,
    /// Count of extended records dropped because `out` reached `cap`.
    pub dropped: &'a mut u64,
}

/// Mutable context shared by flow operations: counters, the parser budget and the output
/// queue (records only, never bytes).
pub struct Ctx<'a> {
    /// Pipeline counters.
    pub health: &'a mut Health,
    /// Shared parser-buffer budget.
    pub budget: &'a mut Budget,
    /// Finished records, in emission order.
    pub out: &'a mut Vec<Record>,
    /// Optional opt-in extended metadata sink (off when `None`).
    pub extended: Option<ExtendedOpts<'a>>,
}

/// One tracked connection.
pub struct Flow {
    /// Table id.
    pub id: u64,
    /// Opaque correlation label.
    pub uid: String,
    /// Directional key (stable across role flips).
    pub key: FlowKey,
    proto: Proto,
    orig: Ep,
    resp: Ep,
    start_ns: u64,
    last_ns: u64,
    productive_ns: u64,
    pkts: Pair<u64>,
    bytes: Pair<u64>,
    tcp: Pair<TcpDir>,
    hist: String,
    hist_full: bool,
    missed: u64,
    services: ServiceSet,
    app: App,
    quic_checked: bool,
    tls_meta_emitted: bool,
    /// Currently scheduled deadline (managed by the sensor's timer index).
    pub deadline: u64,
}

struct Marks {
    buf: [char; 8],
    n: usize,
}

impl Marks {
    fn push(&mut self, c: char) {
        if let Some(slot) = self.buf.get_mut(self.n) {
            *slot = c;
            self.n += 1;
        }
    }
}

/// Final TCP classification, in the spec's precedence order.
pub fn classify_tcp(orig: EpState, resp: EpState, sizes: (u64, u64), history: &str) -> ConnState {
    use EpState::{Closed, Established, Inactive, Partial, Reset, SynAckSent, SynSent};
    let quiet = |s: EpState| matches!(s, Inactive | Partial);
    if resp == Reset && (matches!(orig, SynSent | SynAckSent) || (orig == Reset && sizes == (0, 0))) {
        ConnState::REJ
    } else if resp == Reset && quiet(orig) {
        ConnState::RSTRH
    } else if resp == Reset {
        ConnState::RSTR
    } else if orig == Reset && quiet(resp) {
        if rstos0_history(history) { ConnState::RSTOS0 } else { ConnState::OTH }
    } else if orig == Reset {
        ConnState::RSTO
    } else if orig == Closed && resp == Closed {
        ConnState::SF
    } else if orig == Closed {
        if quiet(resp) { ConnState::SH } else { ConnState::S2 }
    } else if resp == Closed {
        if quiet(orig) { ConnState::SHR } else { ConnState::S3 }
    } else if orig == SynSent && resp == Inactive {
        ConnState::S0
    } else if orig == Established && resp == Established {
        ConnState::S1
    } else {
        ConnState::OTH
    }
}

/// History starts with an optional direction-flip marker, then the originator SYN, and
/// reaches the originator reset without H/A/F/G/I/Q markers in between.
fn rstos0_history(history: &str) -> bool {
    let mut chars = history.chars().peekable();
    if chars.peek() == Some(&'^') {
        chars.next();
    }
    if chars.next() != Some('S') {
        return false;
    }
    for c in chars {
        match c {
            'R' => return true,
            'H' | 'A' | 'F' | 'G' | 'I' | 'Q' => return false,
            _ => {}
        }
    }
    false
}

/// UDP final classification.
pub fn classify_udp(orig_active: bool, resp_active: bool) -> ConnState {
    match (orig_active, resp_active) {
        (true, true) => ConnState::SF,
        (true, false) => ConnState::S0,
        (false, true) => ConnState::SHR,
        (false, false) => ConnState::OTH,
    }
}

impl Flow {
    /// Create a flow whose first packet arrived at `ts`.
    pub fn new(id: u64, uid: String, key: FlowKey, proto: Proto, orig: Ep, resp: Ep, ts: u64) -> Flow {
        let tcp_transport = proto == Proto::Tcp;
        let dns_port = dns::is_dns_port(orig.port, tcp_transport) || dns::is_dns_port(resp.port, tcp_transport);
        let app = match proto {
            Proto::Tcp if dns_port => App::Dns(Box::new(DnsFlow::new())),
            Proto::Tcp => App::Stream(Box::new(StreamApp { detect: Pair { orig: Detect::new(), resp: Detect::new() }, tls: None, http: None })),
            Proto::Udp if dns_port => App::Dns(Box::new(DnsFlow::new())),
            _ => App::None,
        };
        Flow {
            id,
            uid,
            key,
            proto,
            orig,
            resp,
            start_ns: ts,
            last_ns: ts,
            productive_ns: ts,
            pkts: Pair::default(),
            bytes: Pair::default(),
            tcp: Pair::default(),
            hist: String::new(),
            hist_full: false,
            missed: 0,
            services: ServiceSet::default(),
            app,
            quic_checked: false,
            tls_meta_emitted: false,
            deadline: ts,
        }
    }

    /// Originator endpoint.
    pub fn orig(&self) -> Ep {
        self.orig
    }

    /// Responder endpoint.
    pub fn resp(&self) -> Ep {
        self.resp
    }

    /// Transport family.
    pub fn proto(&self) -> Proto {
        self.proto
    }

    /// The history string (internal; never exported by schema v1).
    pub fn history(&self) -> &str {
        &self.hist
    }

    /// Direction of a packet from `src`: 0 for the originator, 1 for the responder.
    pub fn dir_of(&self, src: Ep) -> usize {
        usize::from(self.orig != src)
    }

    /// Pending application halves (DNS + HTTP) held by this flow.
    pub fn pending_app(&self) -> usize {
        match &self.app {
            App::Dns(d) => d.pending(),
            App::Stream(s) => s.http.as_ref().map_or(0, |h| h.pending()),
            App::None => 0,
        }
    }

    fn transport(&self) -> Transport {
        match self.proto {
            Proto::Tcp => Transport::Tcp,
            Proto::Udp => Transport::Udp,
            Proto::Icmp4 | Proto::Icmp6 => Transport::Icmp,
        }
    }

    fn record(&self, ts_ns: u64, transport: Transport, body: Body) -> Record {
        Record {
            ts_ns,
            uid: self.uid.clone(),
            orig_h: self.orig.ip,
            orig_p: self.orig.port,
            resp_h: self.resp.ip,
            resp_p: self.resp.port,
            transport,
            body,
        }
    }

    fn touch(&mut self, dir: usize, ts: u64) {
        self.last_ns = self.last_ns.max(ts);
        let pkts = self.pkts.get_mut(dir);
        *pkts = pkts.saturating_add(1);
    }

    // ---- role handling --------------------------------------------------------------

    /// A pure SYN from the responder before the originator ever sent a SYN flips roles.
    pub fn should_flip(&self, dir: usize, seg: &TcpSeg<'_>) -> bool {
        let f = seg.flags;
        dir == 1
            && f.syn
            && !f.ack
            && !f.rst
            && self.tcp.orig.syn_seq.is_none()
            && matches!(self.tcp.orig.state, EpState::Inactive | EpState::Partial)
            && matches!(self.tcp.resp.state, EpState::Inactive | EpState::Partial)
    }

    /// Swap every direction-dependent piece of state (not just the endpoint labels).
    pub fn flip(&mut self) {
        std::mem::swap(&mut self.orig, &mut self.resp);
        self.pkts.swap();
        self.bytes.swap();
        self.tcp.swap();
        match &mut self.app {
            App::Dns(d) => d.flip(),
            App::Stream(s) => {
                s.detect.swap();
                if let Some(t) = s.tls.as_mut() {
                    t.flip();
                }
                if let Some(h) = s.http.as_mut() {
                    h.flip();
                }
            }
            App::None => {}
        }
        if self.hist.len() < HIST_MAX {
            self.hist.push('^');
        }
    }

    /// A pure SYN that cannot belong to the current connection generation.
    pub fn is_new_generation(&self, dir: usize, seg: &TcpSeg<'_>) -> bool {
        let f = seg.flags;
        if !(f.syn && !f.ack && !f.rst) {
            return false;
        }
        let ended = |s: EpState| matches!(s, EpState::Closed | EpState::Reset);
        if ended(self.tcp.orig.state) || ended(self.tcp.resp.state) {
            return true;
        }
        let td = self.tcp.get(dir);
        td.base.is_some() && td.syn_seq != Some(seg.seq)
    }

    // ---- timers -----------------------------------------------------------------------

    /// True once both sides have sent at least one packet (a reply was seen).
    pub fn answered(&self) -> bool {
        self.pkts.orig > 0 && self.pkts.resp > 0
    }

    /// When this flow should next be removed absent further packets.
    pub fn compute_deadline(&self, t: &Timeouts) -> u64 {
        use EpState::{Closed, Established, Inactive, Reset, SynSent};
        let last = self.last_ns;
        let (o, r) = (self.tcp.orig.state, self.tcp.resp.state);
        let span = match self.proto {
            Proto::Tcp => {
                if o == Reset || r == Reset {
                    t.tcp_reset
                } else if o == Closed && r == Closed {
                    t.tcp_close
                } else if o == SynSent && r == Inactive {
                    t.tcp_attempt
                } else if o == Established && r == Established && INTERACTIVE_PORTS.contains(&self.resp.port) {
                    t.tcp_interactive
                } else {
                    t.tcp_inactivity
                }
            }
            Proto::Udp => {
                if self.services.contains(ServiceSet::DNS) && t.dns_check > 0 {
                    // First check on the periodic grid (anchored at flow start) where the
                    // flow has been idle for at least `dns_idle`.
                    let need = last.saturating_add(t.dns_idle).saturating_sub(self.start_ns);
                    let k = need.div_ceil(t.dns_check);
                    return self.start_ns.saturating_add(k.saturating_mul(t.dns_check));
                }
                t.udp_inactivity
            }
            Proto::Icmp4 | Proto::Icmp6 => t.icmp_inactivity,
        };
        last.saturating_add(span)
    }

    // ---- packets ------------------------------------------------------------------------

    /// Handle one UDP datagram.
    pub fn on_udp(&mut self, dir: usize, dgram: &UdpDgram<'_>, ts: u64, ctx: &mut Ctx<'_>) {
        self.touch(dir, ts);
        if dgram.missing > 0 {
            ctx.health.udp_payload_truncated = ctx.health.udp_payload_truncated.saturating_add(1);
        }
        self.productive_ns = self.last_ns;
        let bytes = self.bytes.get_mut(dir);
        *bytes = bytes.saturating_add((dgram.payload.len() as u64).saturating_add(dgram.missing as u64));
        let mut done: Vec<DnsDone> = Vec::new();
        let mut confirmed = false;
        let mut stats = dns::DnsStats::default();
        if let App::Dns(d) = &mut self.app {
            confirmed = d.on_datagram(ts, dgram.payload, dgram.missing == 0, &mut done);
            stats = d.take_stats();
        }
        fold_dns(ctx.health, stats);
        if confirmed {
            self.services.insert(ServiceSet::DNS);
        }
        self.emit_dns(done, ctx);
        if !self.quic_checked && !matches!(self.app, App::Dns(_)) && dgram.missing == 0
            && let Some(ext) = ctx.extended.as_mut()
            && ext.emit_quic
        {
            self.quic_checked = true;
            if let Some(meta) = crate::quic::parse_quic_initial(dgram.payload) {
                if ext.out.len() < ext.cap {
                    ext.out.push(self.extended_quic(ts, &meta));
                } else {
                    *ext.dropped = ext.dropped.saturating_add(1);
                }
            }
        }
    }

    /// Handle one ICMP / ICMPv6 message.
    pub fn on_icmp(&mut self, dir: usize, msg: &IcmpMsg, ts: u64) {
        self.touch(dir, ts);
        self.productive_ns = self.last_ns;
        let bytes = self.bytes.get_mut(dir);
        *bytes = bytes.saturating_add(msg.body_len as u64);
    }

    /// Handle one TCP segment.
    pub fn on_tcp(&mut self, dir: usize, seg: &TcpSeg<'_>, ts: u64, ctx: &mut Ctx<'_>) {
        self.touch(dir, ts);
        let was_closed = [self.tcp.orig.state, self.tcp.resp.state]
            .iter()
            .any(|s| matches!(s, EpState::Closed | EpState::Reset));
        self.tcp_history(dir, seg);
        self.tcp_states(dir, seg);
        let new_bytes = self.tcp_sequence(dir, seg, ts, ctx);
        self.tcp_ack(dir, seg, ts, ctx);
        let f = seg.flags;
        if !was_closed || new_bytes > 0 || f.fin || f.rst {
            self.productive_ns = self.last_ns;
        }
    }

    fn hist_push(&mut self, dir: usize, c: char) {
        if self.hist.len() >= HIST_MAX {
            if !self.hist_full {
                self.hist.push('x');
                self.hist_full = true;
            }
            return;
        }
        self.hist.push(if dir == 0 { c.to_ascii_uppercase() } else { c });
    }

    fn tcp_history(&mut self, dir: usize, seg: &TcpSeg<'_>) {
        let f = seg.flags;
        let declared = seg.payload.len().saturating_add(seg.missing);
        let td = self.tcp.get_mut(dir);
        let mut marks = Marks { buf: [' '; 8], n: 0 };
        if f.syn && !f.ack && !f.rst && td.last_s != Some(seg.seq) {
            td.last_s = Some(seg.seq);
            marks.push('s');
        }
        if f.syn && f.ack && !f.rst && td.last_h != Some(seg.seq) {
            td.last_h = Some(seg.seq);
            marks.push('h');
        }
        if ((f.syn && f.fin) || (f.syn && f.rst)) && !td.h_q {
            td.h_q = true;
            marks.push('q');
        }
        if f.ack && !f.syn && !f.fin && !f.rst && declared == 0 && !td.h_a {
            td.h_a = true;
            marks.push('a');
        }
        if declared > 0 && !td.h_d {
            td.h_d = true;
            marks.push('d');
        }
        if f.fin && !f.syn && td.last_f != Some(seg.seq) {
            td.last_f = Some(seg.seq);
            marks.push('f');
        }
        if f.rst && td.last_r != Some(seg.seq) {
            td.last_r = Some(seg.seq);
            marks.push('r');
        }
        let inconsistent = (f.fin && f.rst) || (!f.syn && !f.ack && !f.fin && !f.rst);
        if inconsistent && !td.h_i {
            td.h_i = true;
            marks.push('i');
        }
        if seg.window == 0 && !f.rst && !f.syn {
            td.n_w = td.n_w.saturating_add(1);
            if crate::util::is_milestone(td.n_w) {
                marks.push('w');
            }
        }
        for c in marks.buf.iter().take(marks.n).copied().collect::<Vec<_>>() {
            self.hist_push(dir, c);
        }
    }

    fn tcp_states(&mut self, dir: usize, seg: &TcpSeg<'_>) {
        use EpState::{Closed, Established, Inactive, Partial, Reset, SynAckSent, SynSent};
        let f = seg.flags;
        let (me, peer) = self.tcp.both_mut(dir);
        if f.rst {
            me.state = Reset;
            return;
        }
        if f.syn && !f.ack {
            if me.state == Inactive {
                me.state = SynSent;
            }
            return;
        }
        if f.syn && f.ack {
            if matches!(me.state, Inactive | SynSent) {
                me.state = SynAckSent;
            }
            return;
        }
        if f.fin {
            me.state = Closed;
            return;
        }
        match me.state {
            Inactive => {
                if peer.state == SynAckSent {
                    me.state = Established;
                    peer.state = Established;
                } else {
                    me.state = Partial;
                }
            }
            SynSent => {
                if peer.state == SynAckSent {
                    me.state = Established;
                    peer.state = Established;
                }
            }
            SynAckSent => {
                if peer.state == Established {
                    me.state = Established;
                }
            }
            Partial | Established | Closed | Reset => {}
        }
    }

    /// Sequence-space accounting and in-order delivery. Returns payload bytes newly covered.
    fn tcp_sequence(&mut self, dir: usize, seg: &TcpSeg<'_>, ts: u64, ctx: &mut Ctx<'_>) -> u64 {
        struct Plan {
            gap_before: u64,
            skip: usize,
            deliver: bool,
            new_bytes: u64,
            retransmit: bool,
            overflow_missed: u64,
        }
        let f = seg.flags;
        let declared = seg.payload.len().saturating_add(seg.missing);
        let mut plan = Plan { gap_before: 0, skip: 0, deliver: false, new_bytes: 0, retransmit: false, overflow_missed: 0 };
        let mut implausible = false;
        {
            let td = self.tcp.get_mut(dir);
            if f.syn && td.syn_seq.is_none() {
                td.syn_seq = Some(seg.seq);
                if td.base.is_none() {
                    td.base = Some(seg.seq.wrapping_add(1));
                    td.next = seg.seq.wrapping_add(1);
                }
            }
            let data_seq = if f.syn { seg.seq.wrapping_add(1) } else { seg.seq };
            if declared > 0 {
                if td.base.is_none() {
                    td.base = Some(data_seq);
                    td.next = data_seq;
                }
                let len32 = u32::try_from(declared).unwrap_or(u32::MAX);
                let end = data_seq.wrapping_add(len32);
                let rel = seq_diff(data_seq, td.next);
                if rel == 0 {
                    td.next = end;
                    td.size = td.size.saturating_add(declared as u64);
                    plan.new_bytes = declared as u64;
                    plan.deliver = true;
                } else if rel > 0 {
                    if rel > i64::from(MAX_FORWARD_JUMP) {
                        implausible = true;
                    } else {
                        let gap = rel as u32;
                        if td.holes.len() >= MAX_HOLES {
                            // Oldest hole becomes a counted miss; the table stays bounded.
                            let (_, oldest) = td.holes.remove(0);
                            plan.overflow_missed = plan.overflow_missed.saturating_add(u64::from(oldest));
                            ctx.health.tcp_hole_overflow = ctx.health.tcp_hole_overflow.saturating_add(1);
                        }
                        td.holes.push((td.next, gap));
                        td.size = td.size.saturating_add(u64::from(gap)).saturating_add(declared as u64);
                        td.next = end;
                        plan.gap_before = u64::from(gap);
                        plan.new_bytes = declared as u64;
                        plan.deliver = true;
                    }
                } else {
                    let overlap = (-rel) as u64;
                    if overlap >= declared as u64 {
                        // Entirely old: a retransmission, or the late fill of an earlier hole.
                        let filled = fill_holes(&mut td.holes, data_seq, len32);
                        plan.retransmit = filled == 0;
                        // A fill can split a hole in two; keep the table bounded.
                        while td.holes.len() > MAX_HOLES {
                            let (_, oldest) = td.holes.remove(0);
                            plan.overflow_missed = plan.overflow_missed.saturating_add(u64::from(oldest));
                            ctx.health.tcp_hole_overflow = ctx.health.tcp_hole_overflow.saturating_add(1);
                        }
                    } else {
                        let fresh = declared as u64 - overlap;
                        td.next = end;
                        td.size = td.size.saturating_add(fresh);
                        plan.new_bytes = fresh;
                        plan.retransmit = true;
                        plan.skip = overlap as usize;
                        plan.deliver = true;
                    }
                }
            }
            if f.fin {
                let fin_at = data_seq.wrapping_add(u32::try_from(declared).unwrap_or(u32::MAX));
                td.fin_end = Some(fin_at);
            }
            if plan.retransmit {
                td.n_t = td.n_t.saturating_add(1);
                plan.retransmit = crate::util::is_milestone(td.n_t);
            }
        }
        if implausible {
            ctx.health.tcp_implausible_segments = ctx.health.tcp_implausible_segments.saturating_add(1);
            let td = self.tcp.get_mut(dir);
            if !td.h_i {
                td.h_i = true;
                self.hist_push(dir, 'i');
            }
            return 0;
        }
        if plan.retransmit {
            self.hist_push(dir, 't');
        }
        if plan.overflow_missed > 0 {
            self.note_gap(dir, plan.overflow_missed, true, false, ts, ctx);
        }
        if plan.gap_before > 0 {
            // The hole is a gap for the parsers now; it is only *missed* once ACKed unfilled.
            self.note_gap(dir, plan.gap_before, false, true, ts, ctx);
        }
        if plan.deliver {
            let data = seg.payload.get(plan.skip..).unwrap_or(&[]);
            if !data.is_empty() {
                self.deliver(dir, ts, data, ctx);
            }
            // Bytes the capture cut off inside this segment are a gap for the parsers.
            let cut_start = seg.payload.len().max(plan.skip);
            let cut = declared.saturating_sub(cut_start);
            if cut > 0 {
                ctx.health.tcp_payload_truncated = ctx.health.tcp_payload_truncated.saturating_add(1);
                self.note_gap(dir, cut as u64, true, true, ts, ctx);
            }
        }
        plan.new_bytes
    }

    /// Account an ACK against the peer's stream: unfilled holes it covers and bytes it
    /// covers that were never seen are content gaps.
    fn tcp_ack(&mut self, dir: usize, seg: &TcpSeg<'_>, ts: u64, ctx: &mut Ctx<'_>) {
        let f = seg.flags;
        if !f.ack || f.rst {
            return;
        }
        let ack = seg.ack;
        let mut missed_now = 0u64;
        let mut unseen = 0u64;
        {
            let (_, peer) = self.tcp.both_mut(dir);
            if peer.base.is_none() {
                return;
            }
            // Holes the peer has acknowledged without us ever seeing the bytes.
            let mut kept = Vec::with_capacity(peer.holes.len());
            for &(hs, hl) in &peer.holes {
                let covered = seq_diff(ack, hs).clamp(0, i64::from(hl)) as u32;
                missed_now = missed_now.saturating_add(u64::from(covered));
                if covered < hl {
                    kept.push((hs.wrapping_add(covered), hl - covered));
                }
            }
            peer.holes = kept;
            let fin_unit = u32::from(peer.fin_end == Some(peer.next));
            let top = peer.next.wrapping_add(fin_unit);
            let beyond = seq_diff(ack, top);
            if beyond > 0 {
                if beyond <= i64::from(MAX_FORWARD_JUMP) {
                    unseen = beyond as u64;
                    peer.next = peer.next.wrapping_add(beyond as u32);
                    peer.size = peer.size.saturating_add(unseen);
                } else {
                    ctx.health.tcp_implausible_segments = ctx.health.tcp_implausible_segments.saturating_add(1);
                }
            }
        }
        if missed_now > 0 {
            // Holes already reached the parsers when they opened.
            self.note_gap(dir ^ 1, missed_now, true, false, ts, ctx);
        }
        if unseen > 0 {
            self.note_gap(dir ^ 1, unseen, true, true, ts, ctx);
        }
    }

    /// Record a content gap in direction `dir`. `count_missed` adds it to `missed_bytes`
    /// (confirmed absent from the capture); `deliver` tells the parsers (they cannot resync).
    fn note_gap(&mut self, dir: usize, len: u64, count_missed: bool, deliver: bool, ts: u64, ctx: &mut Ctx<'_>) {
        if count_missed {
            self.missed = self.missed.saturating_add(len);
            ctx.health.tcp_content_gaps = ctx.health.tcp_content_gaps.saturating_add(1);
            ctx.health.tcp_missed_bytes = ctx.health.tcp_missed_bytes.saturating_add(len);
            let td = self.tcp.get_mut(dir);
            td.n_g = td.n_g.saturating_add(1);
            if crate::util::is_milestone(td.n_g) {
                self.hist_push(dir, 'g');
            }
        }
        if deliver {
            self.deliver_gap(dir, len, ts, ctx);
        }
    }

    // ---- application delivery -------------------------------------------------------------

    fn deliver_gap(&mut self, dir: usize, len: u64, ts: u64, ctx: &mut Ctx<'_>) {
        let mut http_out: Vec<HttpDone> = Vec::new();
        match &mut self.app {
            App::Dns(d) => {
                d.on_gap(dir);
                fold_dns(ctx.health, d.take_stats());
            }
            App::Stream(s) => {
                if let Some(t) = s.tls.as_mut() {
                    t.on_gap(dir, ctx.budget);
                }
                if let Some(h) = s.http.as_mut() {
                    h.on_gap(dir, ts, len, &mut http_out);
                }
                // An undecided direction cannot be classified across a gap.
                let det = s.detect.get_mut(dir);
                if det.kind == Kind::Undecided {
                    *det = Detect { kind: Kind::Neither, ..Detect::new() };
                }
            }
            App::None => {}
        }
        self.emit_http(http_out, ctx);
        self.fold_stream_stats(ctx);
    }

    fn deliver(&mut self, dir: usize, ts: u64, data: &[u8], ctx: &mut Ctx<'_>) {
        if matches!(self.app, App::Stream(_)) {
            self.deliver_stream(dir, ts, data, ctx);
            return;
        }
        let mut done: Vec<DnsDone> = Vec::new();
        let mut stats = dns::DnsStats::default();
        let mut confirmed = false;
        if let App::Dns(d) = &mut self.app {
            confirmed = d.on_stream(dir, ts, data, &mut done);
            stats = d.take_stats();
        }
        fold_dns(ctx.health, stats);
        if confirmed {
            self.services.insert(ServiceSet::DNS);
        }
        self.emit_dns(done, ctx);
    }

    fn deliver_stream(&mut self, dir: usize, ts: u64, data: &[u8], ctx: &mut Ctx<'_>) {
        let mut tls_out: Vec<TlsDone> = Vec::new();
        let mut http_out: Vec<HttpDone> = Vec::new();
        if let App::Stream(s) = &mut self.app {
            let mut rest = data;
            let mut replay = [0u8; 8];
            let mut replay_len = 0usize;
            let det = s.detect.get_mut(dir);
            if det.kind == Kind::Undecided {
                let take = (det.prefix.len() - det.len).min(rest.len());
                let (head, tail) = rest.split_at_checked(take).unwrap_or((rest, &[]));
                if let Some(dest) = det.prefix.get_mut(det.len..det.len + head.len()) {
                    dest.copy_from_slice(head);
                }
                det.len += head.len();
                rest = tail;
                let seen = det.prefix.get(..det.len).unwrap_or(&[]);
                let tls_verdict = tls::looks_like_tls(seen);
                let http_verdict = http::looks_like_http(seen);
                det.kind = if tls_verdict == Some(true) {
                    Kind::Tls
                } else if http_verdict == Some(true) {
                    Kind::Http
                } else if tls_verdict == Some(false) && http_verdict == Some(false) {
                    Kind::Neither
                } else {
                    Kind::Undecided
                };
                if det.kind == Kind::Undecided {
                    return;
                }
                // Only undecided streams need a saved prefix. Move it out for this one replay.
                replay_len = std::mem::take(&mut det.len);
                replay = std::mem::take(&mut det.prefix);
            }
            let kind = s.detect.get(dir).kind;
            let chunks: [&[u8]; 2] = [replay.get(..replay_len).unwrap_or(&[]), rest];
            for chunk in chunks {
                if chunk.is_empty() {
                    continue;
                }
                match kind {
                    Kind::Tls => {
                        let want_certs = ctx.extended.as_ref().is_some_and(|e| e.emit_tls_ja4);
                        let tls = s.tls.get_or_insert_with(|| {
                            Box::new(if want_certs { TlsFlow::with_cert_flags() } else { TlsFlow::new() })
                        });
                        tls.on_stream(dir, ts, chunk, ctx.budget, &mut tls_out);
                    }
                    Kind::Http => {
                        let http = s.http.get_or_insert_with(|| Box::new(HttpFlow::new()));
                        http.on_stream(dir, ts, chunk, &mut http_out);
                    }
                    Kind::Neither | Kind::Undecided => {}
                }
            }
            if s.tls.as_ref().is_some_and(|t| t.confirmed()) {
                self.services.insert(ServiceSet::SSL);
            }
            if s.http.as_ref().is_some_and(|h| h.confirmed()) {
                self.services.insert(ServiceSet::HTTP);
            }
        }
        self.emit_tls(tls_out, ctx);
        self.emit_http(http_out, ctx);
        self.fold_stream_stats(ctx);
    }

    fn fold_stream_stats(&mut self, ctx: &mut Ctx<'_>) {
        if let App::Stream(s) = &mut self.app {
            if let Some(t) = s.tls.as_mut() {
                let st = t.take_stats();
                ctx.health.tls_violations = ctx.health.tls_violations.saturating_add(st.violations);
                ctx.health.tls_oversize_hello = ctx.health.tls_oversize_hello.saturating_add(st.oversize_hello);
                ctx.health.tls_budget_denied = ctx.health.tls_budget_denied.saturating_add(st.budget_denied);
            }
            if let Some(h) = s.http.as_mut() {
                let st = h.take_stats();
                let hh = &mut *ctx.health;
                hh.http_violations = hh.http_violations.saturating_add(st.violations);
                hh.http_ambiguous_framing = hh.http_ambiguous_framing.saturating_add(st.ambiguous_framing);
                hh.http_encoded_body_not_decoded = hh.http_encoded_body_not_decoded.saturating_add(st.encoded_body_not_decoded);
                hh.http_pressure_flushes = hh.http_pressure_flushes.saturating_add(st.pressure_flushes);
                hh.http_gap_stops = hh.http_gap_stops.saturating_add(st.gap_stops);
            }
        }
    }

    // ---- record emission --------------------------------------------------------------------

    fn emit_dns(&self, done: Vec<DnsDone>, ctx: &mut Ctx<'_>) {
        for d in done {
            let body = Body::Dns(DnsBody { qtype: d.qtype, rcode: d.rcode, rejected: d.rejected });
            ctx.out.push(self.record(d.ts_ns, self.transport(), body));
        }
    }

    fn emit_tls(&mut self, done: Vec<TlsDone>, ctx: &mut Ctx<'_>) {
        let mut first_done: Option<TlsDone> = None;
        for d in done {
            if first_done.is_none() {
                first_done = Some(d);
            }
            let body = Body::Tls(TlsBody { version: d.version, cipher: d.cipher, resumed: d.resumed, established: d.established });
            // The pilot hard-codes `tcp` for TLS rows.
            ctx.out.push(self.record(d.ts_ns, Transport::Tcp, body));
        }
        if let Some(d) = first_done
            && !self.tls_meta_emitted
            && ctx.extended.as_ref().is_some_and(|e| e.emit_tls_ja4)
        {
            let (ja4, cert_flags) = match &self.app {
                App::Stream(s) => s.tls.as_ref().map_or((None, None), |t| (t.ja4().map(str::to_owned), t.cert_flags())),
                _ => (None, None),
            };
            if ja4.is_some() || cert_flags.is_some() {
                self.tls_meta_emitted = true;
                let value = self.extended_tls_meta(d, ja4, cert_flags);
                if let Some(ext) = ctx.extended.as_mut() {
                    if ext.out.len() < ext.cap {
                        ext.out.push(value);
                    } else {
                        *ext.dropped = ext.dropped.saturating_add(1);
                    }
                }
            }
        }
    }

    fn extended_quic(&self, ts_ns: u64, meta: &crate::quic::QuicInitialMeta) -> Value {
        let mut m = match meta.to_value() {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        m.insert("schema".into(), Value::from(EXTENDED_SCHEMA));
        m.insert("ts".into(), Value::from(ts_ns / NS));
        m.insert("uid".into(), Value::from(self.uid.as_str()));
        m.insert("orig_h".into(), Value::from(self.orig.ip.to_string()));
        m.insert("orig_p".into(), Value::from(u64::from(self.orig.port)));
        m.insert("resp_h".into(), Value::from(self.resp.ip.to_string()));
        m.insert("resp_p".into(), Value::from(u64::from(self.resp.port)));
        Value::Object(m)
    }

    fn extended_tls_meta(&self, done: TlsDone, ja4: Option<String>, cert_flags: Option<TlsCertFlags>) -> Value {
        let mut m = Map::new();
        m.insert("schema".into(), Value::from(EXTENDED_SCHEMA));
        m.insert("kind".into(), Value::from("tls_meta"));
        m.insert("ts".into(), Value::from(done.ts_ns / NS));
        m.insert("uid".into(), Value::from(self.uid.as_str()));
        m.insert("orig_h".into(), Value::from(self.orig.ip.to_string()));
        m.insert("orig_p".into(), Value::from(u64::from(self.orig.port)));
        m.insert("resp_h".into(), Value::from(self.resp.ip.to_string()));
        m.insert("resp_p".into(), Value::from(u64::from(self.resp.port)));
        m.insert("established".into(), Value::Bool(done.established));
        if let Some(ver) = done.version {
            m.insert("version_hex".into(), Value::from(format!("0x{ver:04x}")));
        }
        if let Some(fp) = ja4 {
            m.insert("ja4".into(), Value::from(fp));
        }
        if let Some(cf) = cert_flags {
            let mut cm = Map::new();
            cm.insert("cert_count".into(), Value::from(u64::from(cf.cert_count)));
            cm.insert("leaf_der_len".into(), Value::from(u64::from(cf.leaf_der_len)));
            cm.insert("self_issued".into(), Value::Bool(cf.self_issued));
            if let Some(days) = cf.validity_days {
                cm.insert("validity_days".into(), Value::from(u64::from(days)));
            }
            cm.insert("short_lived".into(), Value::Bool(cf.short_lived));
            cm.insert("excessive_validity".into(), Value::Bool(cf.excessive_validity));
            m.insert("cert_flags".into(), Value::Object(cm));
        }
        Value::Object(m)
    }

    fn emit_http(&self, done: Vec<HttpDone>, ctx: &mut Ctx<'_>) {
        for d in done {
            let body = Body::Http(HttpBody {
                method: d.method,
                status_code: d.status,
                request_body_len: d.request_body_len,
                response_body_len: d.response_body_len,
            });
            ctx.out.push(self.record(d.ts_ns, Transport::Tcp, body));
        }
    }

    /// Flush every pending application record now (memory pressure). The flow continues.
    pub fn flush_app(&mut self, ctx: &mut Ctx<'_>) {
        let mut dns_out: Vec<DnsDone> = Vec::new();
        let mut http_out: Vec<HttpDone> = Vec::new();
        match &mut self.app {
            App::Dns(d) => d.flush_all(&mut dns_out),
            App::Stream(s) => {
                if let Some(h) = s.http.as_mut() {
                    h.flush_pending(&mut http_out);
                }
            }
            App::None => {}
        }
        ctx.health.app_pressure_flushes = ctx.health.app_pressure_flushes.saturating_add(1);
        self.emit_dns(dns_out, ctx);
        self.emit_http(http_out, ctx);
    }

    /// Remove the flow: flush application state, then emit the single final `conn` record.
    pub fn finalize(&mut self, ctx: &mut Ctx<'_>) {
        let ts = self.last_ns;
        let mut dns_out: Vec<DnsDone> = Vec::new();
        let mut tls_out: Vec<TlsDone> = Vec::new();
        let mut http_out: Vec<HttpDone> = Vec::new();
        let mut dns_stats = dns::DnsStats::default();
        match &mut self.app {
            App::Dns(d) => {
                d.finish(&mut dns_out);
                dns_stats = d.take_stats();
            }
            App::Stream(s) => {
                if let Some(t) = s.tls.as_mut() {
                    t.finish(ts, ctx.budget, &mut tls_out);
                }
                if let Some(h) = s.http.as_mut() {
                    h.finish(ts, &mut http_out);
                }
            }
            App::None => {}
        }
        fold_dns(ctx.health, dns_stats);
        self.emit_dns(dns_out, ctx);
        self.emit_tls(tls_out, ctx);
        self.emit_http(http_out, ctx);
        self.fold_stream_stats(ctx);
        let body = self.conn_body(ctx);
        ctx.out.push(self.record(self.start_ns, self.transport(), Body::Conn(body)));
    }

    /// The final connection snapshot.
    fn conn_body(&self, ctx: &mut Ctx<'_>) -> ConnBody {
        let span = self.productive_ns.saturating_sub(self.start_ns);
        let duration = (span > 0).then(|| crate::record::ns_to_secs(span));
        let (orig_size, resp_size) = match self.proto {
            Proto::Tcp => (self.tcp.orig.size, self.tcp.resp.size),
            _ => (self.bytes.orig, self.bytes.resp),
        };
        let conn_state = match self.proto {
            Proto::Tcp => classify_tcp(self.tcp.orig.state, self.tcp.resp.state, (orig_size, resp_size), &self.hist),
            Proto::Udp => classify_udp(self.pkts.orig > 0, self.pkts.resp > 0),
            // The packaged policy leaves ICMP at OTH; no echo-reply SF is invented.
            Proto::Icmp4 | Proto::Icmp6 => ConnState::OTH,
        };
        let mut clamp = |v: u64| {
            if v > MAX_COUNTER {
                ctx.health.counters_clamped = ctx.health.counters_clamped.saturating_add(1);
            }
            v.min(MAX_COUNTER)
        };
        ConnBody {
            duration,
            // Sizes are copied only when the native duration is strictly positive.
            orig_bytes: duration.map(|_| clamp(orig_size)),
            resp_bytes: duration.map(|_| clamp(resp_size)),
            orig_pkts: Some(clamp(self.pkts.orig)),
            resp_pkts: Some(clamp(self.pkts.resp)),
            conn_state: Some(conn_state),
            service: self.services,
            missed_bytes: Some(clamp(self.missed)),
        }
    }
}

fn fold_dns(health: &mut Health, stats: dns::DnsStats) {
    health.dns_gap_stops = health.dns_gap_stops.saturating_add(stats.gap_stops);
    health.dns_messages = health.dns_messages.saturating_add(stats.messages);
    health.dns_malformed = health.dns_malformed.saturating_add(stats.malformed);
    health.dns_untracked_opcode = health.dns_untracked_opcode.saturating_add(stats.untracked_opcode);
    health.dns_truncated_capture = health.dns_truncated_capture.saturating_add(stats.truncated_capture);
    health.dns_question_unparsed = health.dns_question_unparsed.saturating_add(stats.question_unparsed);
    health.dns_pressure_flushes = health.dns_pressure_flushes.saturating_add(stats.pressure_flushes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::TcpFlags;
    use proptest::prelude::*;
    use std::net::Ipv4Addr;

    fn ep(last: u8, port: u16) -> Ep {
        Ep { ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)), port }
    }

    fn new_flow(proto: Proto) -> Flow {
        let (o, r) = (ep(1, 40000), ep(2, 80));
        Flow::new(1, "Ctest".into(), FlowKey::new(proto, o, r, false), proto, o, r, 0)
    }

    struct Harness {
        flow: Flow,
        health: Health,
        budget: Budget,
        out: Vec<Record>,
    }

    impl Harness {
        fn new() -> Self {
            Harness { flow: new_flow(Proto::Tcp), health: Health::default(), budget: Budget::new(1 << 20), out: Vec::new() }
        }

        fn tcp(&mut self, dir: usize, ts: u64, flags: &str, seq: u32, ack: u32, payload: &[u8]) {
            let flags = TcpFlags { syn: flags.contains('S'), ack: flags.contains('A'), fin: flags.contains('F'), rst: flags.contains('R') };
            let seg = TcpSeg { sport: 0, dport: 0, seq, ack, flags, window: 1000, payload, missing: 0 };
            let mut ctx = Ctx { health: &mut self.health, budget: &mut self.budget, out: &mut self.out, extended: None };
            self.flow.on_tcp(dir, &seg, ts, &mut ctx);
        }

        fn finish(&mut self) -> ConnBody {
            let mut ctx = Ctx { health: &mut self.health, budget: &mut self.budget, out: &mut self.out, extended: None };
            self.flow.finalize(&mut ctx);
            match self.out.last().map(|r| r.body.clone()) {
                Some(Body::Conn(c)) => c,
                _ => panic!("no conn record"),
            }
        }
    }

    #[test]
    fn clean_handshake_data_and_close_is_sf_with_sequence_sizes() {
        let mut h = Harness::new();
        h.tcp(0, 1_000, "S", 100, 0, b"");
        h.tcp(1, 2_000, "SA", 500, 101, b"");
        h.tcp(0, 3_000, "A", 101, 501, b"");
        h.tcp(0, 4_000, "A", 101, 501, b"hello"); // 5 bytes
        h.tcp(1, 5_000, "A", 501, 106, b"worldwide"); // 9 bytes
        h.tcp(0, 6_000, "FA", 106, 510, b"");
        h.tcp(1, 7_000, "FA", 510, 107, b"");
        h.tcp(0, 8_000, "A", 107, 511, b""); // final ACK
        let conn = h.finish();
        assert_eq!(conn.conn_state, Some(ConnState::SF));
        assert_eq!((conn.orig_pkts, conn.resp_pkts), (Some(5), Some(3)));
        assert_eq!((conn.orig_bytes, conn.resp_bytes), (Some(5), Some(9)), "no SYN/FIN units counted");
        // Duration ends at the second FIN (7 us); the trailing pure ACK does not extend it.
        assert_eq!(conn.duration, Some(7e-6));
        assert_eq!(conn.missed_bytes, Some(0));
        assert_eq!(h.flow.history(), "ShADdFf");
    }

    #[test]
    fn retransmissions_do_not_add_bytes_but_do_add_packets_and_history() {
        let mut h = Harness::new();
        h.tcp(0, 1, "S", 0, 0, b"");
        h.tcp(1, 2, "SA", 0, 1, b"");
        h.tcp(0, 3, "A", 1, 1, b"abcd");
        h.tcp(0, 4, "A", 1, 1, b"abcd");
        h.tcp(0, 5, "A", 3, 1, b"cdef"); // overlap of 2, 2 new
        let conn = h.finish();
        assert_eq!(conn.orig_bytes, Some(6));
        assert_eq!(conn.orig_pkts, Some(4));
        assert!(h.flow.history().contains('T'));
    }

    #[test]
    fn sequence_wraparound_is_handled() {
        let mut h = Harness::new();
        h.tcp(0, 1, "S", u32::MAX - 2, 0, b"");
        h.tcp(1, 2, "SA", 10, u32::MAX - 1, b"");
        h.tcp(0, 3, "A", u32::MAX - 1, 11, b"abcdef"); // crosses 2^32
        h.tcp(0, 4, "A", 4, 11, b"gh");
        let conn = h.finish();
        assert_eq!(conn.orig_bytes, Some(8));
        assert_eq!(conn.missed_bytes, Some(0));
    }

    #[test]
    fn acked_hole_becomes_missed_bytes_and_gap_marker() {
        let mut h = Harness::new();
        h.tcp(0, 1, "S", 0, 0, b"");
        h.tcp(1, 2, "SA", 0, 1, b"");
        h.tcp(0, 3, "A", 1, 1, b"aaaa");
        h.tcp(0, 4, "A", 11, 1, b"bbbb"); // hole of 6 bytes at 5..11
        assert_eq!(h.flow.tcp.orig.holes, vec![(5, 6)]);
        h.tcp(1, 5, "A", 1, 15, b""); // peer ACKs through 15 without us seeing 5..11
        let conn = h.finish();
        assert_eq!(conn.missed_bytes, Some(6));
        assert_eq!(conn.orig_bytes, Some(14), "sequence span includes the hole");
        assert!(h.flow.history().contains('G'));
        assert_eq!(h.health.tcp_missed_bytes, 6);
    }

    #[test]
    fn late_fill_of_a_hole_is_not_missed() {
        let mut h = Harness::new();
        h.tcp(0, 1, "S", 0, 0, b"");
        h.tcp(1, 2, "SA", 0, 1, b"");
        h.tcp(0, 3, "A", 1, 1, b"aa");
        h.tcp(0, 4, "A", 7, 1, b"cc"); // hole 3..7
        h.tcp(0, 5, "A", 3, 1, b"bbbb"); // fills it
        h.tcp(1, 6, "A", 1, 9, b"");
        let conn = h.finish();
        assert_eq!(conn.missed_bytes, Some(0));
        assert_eq!(conn.orig_bytes, Some(8));
    }

    #[test]
    fn ack_beyond_everything_seen_counts_unseen_tail_and_fin_unit_does_not() {
        let mut h = Harness::new();
        h.tcp(0, 1, "S", 0, 0, b"");
        h.tcp(1, 2, "SA", 0, 1, b"");
        h.tcp(0, 3, "A", 1, 1, b"abc");
        h.tcp(1, 4, "A", 1, 20, b""); // acks 16 bytes we never saw
        assert_eq!(h.health.tcp_missed_bytes, 16);
        // FIN's own unit is not a gap.
        let mut g = Harness::new();
        g.tcp(0, 1, "S", 0, 0, b"");
        g.tcp(1, 2, "SA", 0, 1, b"");
        g.tcp(0, 3, "FA", 1, 1, b"abc");
        g.tcp(1, 4, "A", 1, 5, b"");
        assert_eq!(g.health.tcp_missed_bytes, 0);
        assert_eq!(g.flow.tcp.orig.size(), 3);
    }

    #[test]
    fn implausible_forward_jumps_are_ignored_and_counted() {
        let mut h = Harness::new();
        h.tcp(0, 1, "S", 0, 0, b"");
        h.tcp(0, 2, "A", 0x7000_0000, 0, b"zz");
        assert_eq!(h.health.tcp_implausible_segments, 1);
        assert_eq!(h.flow.tcp.orig.size(), 0);
    }

    #[test]
    fn hole_table_is_bounded() {
        let mut h = Harness::new();
        h.tcp(0, 1, "S", 0, 0, b"");
        let mut seq = 1u32;
        for i in 0..40 {
            seq += 10;
            h.tcp(0, 2 + i, "A", seq, 0, b"x");
            seq += 1;
        }
        assert!(h.flow.tcp.orig.holes.len() <= MAX_HOLES);
        assert!(h.health.tcp_hole_overflow > 0);
        assert!(h.health.tcp_missed_bytes > 0, "overflowed holes are counted, never forgotten");
    }

    #[test]
    fn classification_table_covers_all_thirteen_states_in_precedence_order() {
        use EpState::*;
        let none = (0, 0);
        let cases = [
            (SynSent, Reset, none, "S", ConnState::REJ),
            (SynAckSent, Reset, none, "", ConnState::REJ),
            (Reset, Reset, none, "", ConnState::REJ),
            (Reset, Reset, (1, 0), "", ConnState::RSTR),
            (Inactive, Reset, none, "", ConnState::RSTRH),
            (Partial, Reset, none, "", ConnState::RSTRH),
            (Established, Reset, none, "", ConnState::RSTR),
            (Reset, Inactive, none, "SR", ConnState::RSTOS0),
            (Reset, Partial, none, "^SR", ConnState::RSTOS0),
            (Reset, Partial, none, "SAR", ConnState::OTH),
            (Reset, Inactive, none, "SDR", ConnState::RSTOS0),
            (Reset, Inactive, none, "DR", ConnState::OTH),
            (Reset, Established, none, "", ConnState::RSTO),
            (Closed, Closed, none, "", ConnState::SF),
            (Closed, Inactive, none, "", ConnState::SH),
            (Closed, Partial, none, "", ConnState::SH),
            (Closed, Established, none, "", ConnState::S2),
            (Inactive, Closed, none, "", ConnState::SHR),
            (Partial, Closed, none, "", ConnState::SHR),
            (Established, Closed, none, "", ConnState::S3),
            (SynSent, Inactive, none, "", ConnState::S0),
            (Established, Established, none, "", ConnState::S1),
            (SynSent, SynAckSent, none, "", ConnState::OTH),
            (Partial, Partial, none, "", ConnState::OTH),
            (Inactive, Inactive, none, "", ConnState::OTH),
        ];
        for (o, r, sizes, hist, expect) in cases {
            assert_eq!(classify_tcp(o, r, sizes, hist), expect, "{o:?}/{r:?}/{hist}");
        }
        let produced: std::collections::HashSet<_> = cases.iter().map(|c| c.4.as_str()).collect();
        assert_eq!(produced.len(), 13, "all 13 labels are reachable");
    }

    #[test]
    fn udp_classification() {
        assert_eq!(classify_udp(true, true), ConnState::SF);
        assert_eq!(classify_udp(true, false), ConnState::S0);
        assert_eq!(classify_udp(false, true), ConnState::SHR);
        assert_eq!(classify_udp(false, false), ConnState::OTH);
    }

    #[test]
    fn syn_only_is_s0_with_zero_duration_so_sizes_are_absent() {
        let mut h = Harness::new();
        h.tcp(0, 0, "S", 0, 0, b"");
        let conn = h.finish();
        assert_eq!(conn.conn_state, Some(ConnState::S0));
        assert_eq!((conn.duration, conn.orig_bytes, conn.resp_bytes), (None, None, None));
        assert_eq!((conn.orig_pkts, conn.resp_pkts), (Some(1), Some(0)));
    }

    #[test]
    fn rejected_and_reset_paths() {
        let mut h = Harness::new();
        h.tcp(0, 1, "S", 0, 0, b"");
        h.tcp(1, 2, "RA", 0, 1, b"");
        assert_eq!(h.finish().conn_state, Some(ConnState::REJ));

        let mut h = Harness::new();
        h.tcp(0, 1, "S", 0, 0, b"");
        h.tcp(0, 2, "R", 1, 0, b"");
        assert_eq!(h.finish().conn_state, Some(ConnState::RSTOS0));

        let mut h = Harness::new();
        h.tcp(0, 1, "S", 0, 0, b"");
        h.tcp(1, 2, "SA", 0, 1, b"");
        h.tcp(0, 3, "A", 1, 1, b"");
        h.tcp(0, 4, "R", 1, 1, b"");
        assert_eq!(h.finish().conn_state, Some(ConnState::RSTO));
    }

    #[test]
    fn midstream_and_half_open_fin() {
        let mut h = Harness::new();
        h.tcp(0, 1, "A", 1000, 1, b"data");
        h.tcp(1, 2, "A", 1, 1004, b"resp");
        assert_eq!(h.finish().conn_state, Some(ConnState::OTH));
        let mut h = Harness::new();
        h.tcp(0, 1, "FA", 1000, 1, b"");
        assert_eq!(h.finish().conn_state, Some(ConnState::SH));
    }

    #[test]
    fn history_markers_follow_the_once_and_milestone_rules() {
        let mut h = Harness::new();
        h.tcp(0, 1, "S", 0, 0, b"");
        h.tcp(0, 2, "S", 0, 0, b""); // same seq: no new 'S'
        h.tcp(0, 3, "S", 5, 0, b""); // changed seq: new marker (also a "new generation" for the sensor)
        for i in 0..12 {
            h.tcp(1, 10 + i, "A", 1, 1, b"");
        }
        assert_eq!(h.flow.history(), "SSa");
    }

    #[test]
    fn zero_window_uses_logarithmic_milestones() {
        let mut h = Harness::new();
        for i in 0..120u64 {
            let seg = TcpSeg { sport: 0, dport: 0, seq: 1, ack: 1, flags: TcpFlags { ack: true, ..Default::default() }, window: 0, payload: b"", missing: 0 };
            let mut ctx = Ctx { health: &mut h.health, budget: &mut h.budget, out: &mut h.out, extended: None };
            h.flow.on_tcp(0, &seg, i, &mut ctx);
        }
        let ws = h.flow.history().chars().filter(|c| *c == 'W').count();
        assert_eq!(ws, 3, "occurrences 1, 10 and 100");
    }

    #[test]
    fn history_is_capped_with_one_x() {
        let mut h = Harness::new();
        for i in 0..200u32 {
            h.tcp(0, u64::from(i) + 1, "S", i * 7, 0, b"");
        }
        assert!(h.flow.history().len() <= HIST_MAX + 1);
        assert_eq!(h.flow.history().chars().filter(|c| *c == 'x').count(), 1);
    }

    #[test]
    fn flip_swaps_all_directional_state_not_just_labels() {
        let mut h = Harness::new();
        h.tcp(0, 1, "A", 1000, 1, b"abc");
        h.tcp(1, 2, "A", 1, 1003, b"zz");
        let seg = TcpSeg { sport: 0, dport: 0, seq: 77, ack: 0, flags: TcpFlags { syn: true, ..Default::default() }, window: 1, payload: b"", missing: 0 };
        assert!(h.flow.should_flip(1, &seg));
        let (before_o, before_r) = (h.flow.orig(), h.flow.resp());
        h.flow.flip();
        assert_eq!((h.flow.orig(), h.flow.resp()), (before_r, before_o));
        assert_eq!((h.flow.tcp.orig.size(), h.flow.tcp.resp.size()), (2, 3));
        assert_eq!((h.flow.pkts.orig, h.flow.pkts.resp), (1, 1));
        assert!(h.flow.history().ends_with('^'));
    }

    #[test]
    fn new_generation_detection() {
        let mut h = Harness::new();
        h.tcp(0, 1, "S", 100, 0, b"");
        let syn = |seq| TcpSeg { sport: 0, dport: 0, seq, ack: 0, flags: TcpFlags { syn: true, ..Default::default() }, window: 1, payload: b"", missing: 0 };
        assert!(!h.flow.is_new_generation(0, &syn(100)), "retransmitted SYN joins the connection");
        h.tcp(0, 2, "A", 101, 1, b"x");
        assert!(h.flow.is_new_generation(0, &syn(9000)), "a different ISN after data is a new connection");
        let mut closed = Harness::new();
        closed.tcp(0, 1, "R", 0, 0, b"");
        assert!(closed.flow.is_new_generation(0, &syn(1)));
        let ack = TcpSeg { flags: TcpFlags { ack: true, ..Default::default() }, ..syn(1) };
        assert!(!closed.flow.is_new_generation(0, &ack));
    }

    #[test]
    fn deadlines_follow_the_packaged_timeouts() {
        let t = Timeouts::default();
        let mut h = Harness::new();
        h.tcp(0, 1_000, "S", 0, 0, b"");
        assert_eq!(h.flow.compute_deadline(&t), 1_000 + 5 * NS, "unanswered attempt");
        h.tcp(1, 2_000, "SA", 0, 1, b"");
        h.tcp(0, 3_000, "A", 1, 1, b"");
        assert_eq!(h.flow.compute_deadline(&t), 3_000 + 300 * NS);
        h.tcp(0, 4_000, "FA", 1, 1, b"");
        assert_eq!(h.flow.compute_deadline(&t), 4_000 + 300 * NS, "one side closed: inactivity only");
        h.tcp(1, 5_000, "FA", 1, 2, b"");
        assert_eq!(h.flow.compute_deadline(&t), 5_000 + 5 * NS, "both closed: flush delay");
        let mut r = Harness::new();
        r.tcp(0, 1_000, "R", 0, 0, b"");
        assert_eq!(r.flow.compute_deadline(&t), 1_000 + 5 * NS);
        // Interactive: established SSH.
        let (o, rs) = (ep(1, 40000), ep(2, 22));
        let mut ssh = Harness::new();
        ssh.flow = Flow::new(2, "Cssh".into(), FlowKey::new(Proto::Tcp, o, rs, false), Proto::Tcp, o, rs, 0);
        ssh.tcp(0, 1, "S", 0, 0, b"");
        ssh.tcp(1, 2, "SA", 0, 1, b"");
        ssh.tcp(0, 3, "A", 1, 1, b"");
        assert_eq!(ssh.flow.compute_deadline(&t), 3 + 3_600 * NS);
        // UDP / ICMP.
        let mut udp = new_flow(Proto::Udp);
        udp.last_ns = 10;
        assert_eq!(udp.compute_deadline(&t), 10 + 60 * NS);
        let mut icmp = new_flow(Proto::Icmp4);
        icmp.last_ns = 10;
        assert_eq!(icmp.compute_deadline(&t), 10 + 60 * NS);
    }

    #[test]
    fn dns_udp_flows_expire_on_the_ten_second_grid() {
        let t = Timeouts::default();
        let (o, r) = (ep(1, 5353), ep(2, 53));
        let mut flow = Flow::new(3, "Cdns".into(), FlowKey::new(Proto::Udp, o, r, false), Proto::Udp, o, r, 0);
        flow.services.insert(ServiceSet::DNS);
        flow.last_ns = 0;
        assert_eq!(flow.compute_deadline(&t), 10 * NS, "idle 10 s >= 9 s at the first check");
        flow.last_ns = NS; // idle only 9 s at the first check
        assert_eq!(flow.compute_deadline(&t), 10 * NS);
        flow.last_ns = NS + 1; // idle just under 9 s at t=10: rescheduled to t=20
        assert_eq!(flow.compute_deadline(&t), 20 * NS);
    }

    #[test]
    fn icmp_pseudo_ports_follow_the_pair_tables() {
        let m = |v6, t, c| IcmpMsg { v6, icmp_type: t, code: c, body_len: 0 };
        assert_eq!(icmp_ports(&m(false, 8, 0)), (8, 0, false));
        assert_eq!(icmp_ports(&m(false, 0, 0)), (0, 8, false));
        assert_eq!(icmp_ports(&m(true, 128, 0)), (128, 129, false), "IPv6 echo is 128/129, not 128/0");
        assert_eq!(icmp_ports(&m(true, 129, 0)), (129, 128, false));
        assert_eq!(icmp_ports(&m(false, 3, 1)), (3, 1, true));
        assert_eq!(icmp_ports(&m(true, 1, 4)), (1, 4, true));
        assert_eq!(icmp_ports(&m(false, 128, 0)), (128, 0, true), "v6 pair types are not v4 pairs");
        for (a, b) in [(9u8, 10u8), (13, 14), (15, 16), (17, 18)] {
            assert_eq!(icmp_ports(&m(false, a, 0)), (u16::from(a), u16::from(b), false));
            assert_eq!(icmp_ports(&m(false, b, 0)), (u16::from(b), u16::from(a), false));
        }
        for (a, b) in [(130u8, 131u8), (133, 134), (135, 136), (139, 140), (144, 145)] {
            assert_eq!(icmp_ports(&m(true, a, 0)), (u16::from(a), u16::from(b), false));
        }
    }

    #[test]
    fn flow_keys_are_direction_independent_except_one_way() {
        let (a, b) = (ep(1, 8), ep(2, 0));
        assert_eq!(FlowKey::new(Proto::Icmp4, a, b, false), FlowKey::new(Proto::Icmp4, b, a, false));
        assert_ne!(FlowKey::new(Proto::Icmp4, a, b, true), FlowKey::new(Proto::Icmp4, b, a, true));
        assert_ne!(FlowKey::new(Proto::Icmp4, a, b, false), FlowKey::new(Proto::Icmp6, a, b, false));
        assert_ne!(FlowKey::new(Proto::Tcp, a, b, false), FlowKey::new(Proto::Udp, a, b, false));
        let v6 = Ep { ip: IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped()), port: 8 };
        assert_ne!(FlowKey::new(Proto::Tcp, a, b, false), FlowKey::new(Proto::Tcp, v6, b, false), "no v6-into-v4 folding");
        // Link scope is part of the key; the unscoped constructor is the unscoped scope.
        let l1 = LinkScope::new(1, VlanIds::UNTAGGED);
        let l2 = LinkScope::new(2, VlanIds::UNTAGGED);
        let v10 = LinkScope::new(1, VlanIds { outer: Some(10), inner: None });
        assert_eq!(FlowKey::scoped(l1, Proto::Udp, a, b, false), FlowKey::scoped(l1, Proto::Udp, b, a, false));
        assert_ne!(FlowKey::scoped(l1, Proto::Udp, a, b, false), FlowKey::scoped(l2, Proto::Udp, a, b, false));
        assert_ne!(FlowKey::scoped(l1, Proto::Udp, a, b, false), FlowKey::scoped(v10, Proto::Udp, a, b, false));
        assert_eq!(FlowKey::new(Proto::Udp, a, b, false), FlowKey::scoped(LinkScope::UNSCOPED, Proto::Udp, a, b, false));
        assert_ne!(FlowKey::new(Proto::Udp, a, b, false), FlowKey::scoped(l1, Proto::Udp, a, b, false));
        assert!(LinkScope::UNSCOPED.iface_unknown() && !l1.iface_unknown());
        let ll: IpAddr = "fe80::1".parse().unwrap();
        assert!(is_link_scoped(&ll) && is_link_scoped(&"169.254.0.9".parse().unwrap()) && is_link_scoped(&"ff02::fb".parse().unwrap()));
        assert!(!is_link_scoped(&"2001:db8::1".parse().unwrap()) && !is_link_scoped(&"192.0.2.1".parse().unwrap()));
        assert!(!is_link_scoped(&"ff0e::1".parse().unwrap()), "global multicast is not link-scoped");
    }

    #[test]
    fn detector_forgets_prefix_after_classification_or_gap() {
        for (data, gap, kind) in [
            (b"GET /abc HTTP/1.1\r\n\r\n".as_slice(), false, Kind::Http),
            (b"unrecognized", false, Kind::Neither),
            (b"GE", true, Kind::Neither),
        ] {
            let mut h = Harness::new();
            let mut ctx = Ctx { health: &mut h.health, budget: &mut h.budget, out: &mut h.out, extended: None };
            h.flow.deliver_stream(0, 1, data, &mut ctx);
            if gap {
                h.flow.deliver_gap(0, 1, 2, &mut ctx);
            }
            assert!(matches!(&h.flow.app, App::Stream(stream)
                if stream.detect.orig.kind == kind
                    && stream.detect.orig.len == 0
                    && stream.detect.orig.prefix == [0; 8]));
        }
    }

    #[test]
    fn dns_over_tcp_and_service_confirmation() {
        let (o, r) = (ep(1, 41000), ep(2, 53));
        let mut h = Harness::new();
        h.flow = Flow::new(5, "Cd".into(), FlowKey::new(Proto::Tcp, o, r, false), Proto::Tcp, o, r, 0);
        let query = crate::dns::tests::message(9, 0x0100, &["host", "test"], 1, 0, 0, 0);
        let mut framed = (query.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&query);
        h.tcp(0, 1, "S", 0, 0, b"");
        h.tcp(1, 2, "SA", 0, 1, b"");
        h.tcp(0, 3, "A", 1, 1, &framed);
        let conn = h.finish();
        assert_eq!(conn.service.render().as_deref(), Some("dns"));
        let kinds: Vec<_> = h.out.iter().map(Record::kind).collect();
        assert_eq!(kinds, vec!["dns", "conn"], "application records precede the final connection row");
        assert!(h.out.iter().all(|r| r.uid == "Ctest" || r.uid == "Cd"));
    }

    #[test]
    fn exactly_one_conn_record_even_if_finalized_after_much_traffic() {
        let mut h = Harness::new();
        for i in 0..50u64 {
            h.tcp((i % 2) as usize, i, "A", i as u32 * 3, 0, b"abc");
        }
        h.finish();
        assert_eq!(h.out.iter().filter(|r| r.kind() == "conn").count(), 1);
    }

    proptest! {
        #[test]
        fn arbitrary_segment_sequences_never_panic_and_stay_bounded(
            segs in proptest::collection::vec((0usize..2, 0u8..16, any::<u32>(), any::<u32>(), proptest::collection::vec(any::<u8>(), 0..40), 0usize..30, any::<u16>()), 0..80)
        ) {
            let mut h = Harness::new();
            for (i, (dir, bits, seq, ack, payload, missing, window)) in segs.iter().enumerate() {
                let flags = TcpFlags { syn: bits & 1 != 0, ack: bits & 2 != 0, fin: bits & 4 != 0, rst: bits & 8 != 0 };
                let seg = TcpSeg { sport: 0, dport: 0, seq: *seq, ack: *ack, flags, window: *window, payload, missing: *missing };
                let mut ctx = Ctx { health: &mut h.health, budget: &mut h.budget, out: &mut h.out, extended: None };
                h.flow.on_tcp(*dir, &seg, i as u64, &mut ctx);
                prop_assert!(h.flow.tcp.orig.holes.len() <= MAX_HOLES && h.flow.tcp.resp.holes.len() <= MAX_HOLES);
                prop_assert!(h.flow.history().len() <= HIST_MAX + 1);
            }
            let conn = h.finish();
            prop_assert!(conn.orig_pkts.is_some());
            prop_assert_eq!(h.budget.used(), 0);
        }

        #[test]
        fn retransmission_invariance_of_payload_size(
            chunks in proptest::collection::vec(1usize..30, 1..10), repeats in proptest::collection::vec(0usize..3, 1..10)
        ) {
            let mut once = Harness::new();
            let mut many = Harness::new();
            let mut seq = 1u32;
            for (i, len) in chunks.iter().enumerate() {
                let payload = vec![b'p'; *len];
                once.tcp(0, i as u64, "A", seq, 0, &payload);
                many.tcp(0, i as u64, "A", seq, 0, &payload);
                for _ in 0..repeats.get(i).copied().unwrap_or(0) {
                    many.tcp(0, i as u64, "A", seq, 0, &payload);
                }
                seq = seq.wrapping_add(*len as u32);
            }
            prop_assert_eq!(once.flow.tcp.orig.size(), many.flow.tcp.orig.size());
            prop_assert!(many.flow.pkts.orig >= once.flow.pkts.orig);
        }

        #[test]
        fn udp_icmp_paths_never_panic(sizes in proptest::collection::vec(0usize..2000, 0..30)) {
            let mut flow = new_flow(Proto::Udp);
            for (i, n) in sizes.iter().enumerate() {
                let payload = vec![0u8; (*n).min(100)];
                let d = UdpDgram { sport: 1, dport: 2, payload: &payload, missing: *n };
                let mut health = Health::default();
                let mut budget = Budget::new(10);
                let mut out = Vec::new();
                let mut ctx = Ctx { health: &mut health, budget: &mut budget, out: &mut out, extended: None };
                flow.on_udp(i % 2, &d, i as u64, &mut ctx);
                flow.on_icmp(i % 2, &IcmpMsg { v6: false, icmp_type: 8, code: 0, body_len: *n }, i as u64);
            }
        }
    }
}
