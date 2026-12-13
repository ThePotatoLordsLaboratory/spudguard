//! The receive loop and everything it touches, all behind traits.
//!
//! [`DatagramSource`] abstracts the socket, [`Clock`] abstracts time and [`RecordHandler`] abstracts
//! the consumer (JSON lines for the existing pipe, or the in-process detector), so parsing and
//! detection are fully testable without a socket. Nothing here starts on import: a socket exists only
//! after [`UdpSource::bind`] is called with an explicit configured address.
//!
//! The loop is a single owner: receive, process, hand off. The kernel socket buffer is the only queue
//! in front of the parser, so there is no in-process queue to overflow (`queue_drops` stays zero).
//! Datagrams the kernel drops because that buffer is full are learned from the socket's own drop
//! counter: every [`DROP_POLL_MS`] the loop asks the source ([`DatagramSource::kernel_drops`]) and
//! reports the increase through [`Collector::note_socket_drop`]. [`UdpSource`] reads the counter from
//! `/proc/self/net/udp` (or `udp6`), the line for its own socket, bounded and read-only. A source that
//! cannot read it says [`KernelDrops::Unknown`], which health shows as unknown, never as zero.

use crate::collector::Collector;
use crate::config::FlowConfig;
use crate::detector::{Alert, Detector};
use crate::error::FlowError;
use crate::model::{Datagram, FlowRecord};
use crate::output::{LineSink, OutputQueue, RecordSinkMeta, detector_line, full_line};
use std::io::{self, BufRead, Read};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Result of one receive attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recv {
    /// A datagram of `len` bytes (the buffer holds at most `max_datagram + 1`; a longer one is oversized).
    Datagram {
        /// Bytes received.
        len: usize,
        /// Remote endpoint.
        peer: SocketAddr,
    },
    /// Nothing arrived within the source's poll interval.
    Idle,
    /// The source is finished (test sources; a UDP socket never closes by itself).
    Closed,
}

/// How often the loop asks its source for the kernel's drop counter, in monotonic milliseconds.
pub const DROP_POLL_MS: u64 = 5_000;
/// Most bytes read from `/proc/self/net/udp` (or `udp6`) in one look (about 15,000 sockets). A host
/// with more UDP sockets than that, whose line for this socket lies past the limit, reports unknown.
pub const MAX_PROC_NET_UDP_BYTES: u64 = 2 * 1024 * 1024;

/// What a source can say about datagrams the kernel dropped before this process read them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelDrops {
    /// Not observable: a test source, or the counter could not be read this time.
    Unknown,
    /// Read from the kernel for this socket.
    Counted {
        /// Datagrams dropped on this socket since it was opened (cumulative).
        drops: u64,
        /// Bytes waiting in the socket's receive queue at the time of the read.
        queued_bytes: u64,
    },
}

impl KernelDrops {
    /// `counted` or `unknown`, for the health file.
    pub fn label(self) -> &'static str {
        match self {
            KernelDrops::Unknown => "unknown",
            KernelDrops::Counted { .. } => "counted",
        }
    }
}

/// A source of datagrams.
pub trait DatagramSource {
    /// Receive one datagram into `buf`.
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<Recv>;

    /// The kernel's cumulative drop counter for this source, when it can be read. The default is
    /// [`KernelDrops::Unknown`]: a source that cannot see drops must never claim zero.
    fn kernel_drops(&mut self) -> KernelDrops {
        KernelDrops::Unknown
    }

    /// The receive buffer the kernel gave this source, in bytes, when known.
    fn receive_buffer_bytes(&self) -> Option<u64> {
        None
    }
}

/// Monotonic and wall time.
pub trait Clock {
    /// Monotonic milliseconds.
    fn mono_ms(&self) -> u64;
    /// Wall-clock Unix nanoseconds.
    fn wall_ns(&self) -> u64;
}

/// The system clock. Constructing it reads no state beyond `Instant::now()`.
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    /// Start a monotonic epoch now.
    pub fn new() -> Self {
        SystemClock { start: Instant::now() }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn mono_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn wall_ns(&self) -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
    }
}

/// Cooperative shutdown.
pub trait StopSignal {
    /// True once the loop should end.
    fn should_stop(&self) -> bool;
}

impl StopSignal for AtomicBool {
    fn should_stop(&self) -> bool {
        self.load(Ordering::Relaxed)
    }
}

impl StopSignal for Arc<AtomicBool> {
    fn should_stop(&self) -> bool {
        self.load(Ordering::Relaxed)
    }
}

/// A UDP socket bound to the **configured** address. There is no default address.
///
/// The receive buffer is the kernel default (`net.core.rmem_default`): the standard library cannot
/// set `SO_RCVBUF`, and this workspace allows no `unsafe` code and no new dependency. The default in
/// force is read once at bind and reported; a host owner who needs more raises that setting.
pub struct UdpSource {
    socket: UdpSocket,
    /// Inode of the socket (from `/proc/self/fd/<fd>`), to find its line in `/proc/self/net/udp*`.
    inode: Option<u64>,
    ipv6: bool,
    rcvbuf: Option<u64>,
}

impl UdpSource {
    /// Bind the configured listener. Fails closed when `cfg.bind` is unset or invalid.
    pub fn bind(cfg: &FlowConfig, poll: Duration) -> Result<Self, FlowError> {
        cfg.validate()?;
        let addr = cfg.bind.ok_or(FlowError::Config("no_bind_configured"))?;
        let socket = UdpSocket::bind(addr)?;
        socket.set_read_timeout(Some(poll.max(Duration::from_millis(1))))?;
        let inode = socket_inode(&socket);
        let rcvbuf = read_small_number(std::path::Path::new("/proc/sys/net/core/rmem_default"));
        Ok(UdpSource { socket, inode, ipv6: addr.is_ipv6(), rcvbuf })
    }

    /// The bound address (useful when the configured port was 0 on loopback).
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

impl DatagramSource for UdpSource {
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<Recv> {
        match self.socket.recv_from(buf) {
            Ok((len, peer)) => Ok(Recv::Datagram { len, peer }),
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {
                Ok(Recv::Idle)
            }
            Err(e) => Err(e),
        }
    }

    fn kernel_drops(&mut self) -> KernelDrops {
        let Some(inode) = self.inode else { return KernelDrops::Unknown };
        let table = if self.ipv6 { "/proc/self/net/udp6" } else { "/proc/self/net/udp" };
        let Ok(file) = std::fs::File::open(table) else { return KernelDrops::Unknown };
        find_socket_line(io::BufReader::new(file.take(MAX_PROC_NET_UDP_BYTES)), inode)
    }

    fn receive_buffer_bytes(&self) -> Option<u64> {
        self.rcvbuf
    }
}

/// The socket's inode, from the `socket:[N]` link `/proc/self/fd/<fd>` names. Safe code only.
fn socket_inode(socket: &UdpSocket) -> Option<u64> {
    use std::os::fd::AsRawFd;
    let link = std::fs::read_link(format!("/proc/self/fd/{}", socket.as_raw_fd())).ok()?;
    let text = link.to_str()?;
    text.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

/// A small decimal number from a `/proc` file (at most 64 bytes read).
fn read_small_number(path: &std::path::Path) -> Option<u64> {
    let mut text = String::new();
    std::fs::File::open(path).ok()?.take(64).read_to_string(&mut text).ok()?;
    text.trim().parse().ok()
}

/// Find the line for socket `inode` in a `/proc/net/udp`-format table and read its `drops` (last
/// column) and `rx_queue` (hexadecimal, after the colon in the fifth column). The reader must
/// already be bounded; each line is read into one reused buffer. A table without the line, or a
/// line that does not parse, is [`KernelDrops::Unknown`].
pub fn find_socket_line<R: BufRead>(mut reader: R, inode: u64) -> KernelDrops {
    let mut line = Vec::with_capacity(256);
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return KernelDrops::Unknown,
            Ok(_) => {}
        }
        let Ok(text) = std::str::from_utf8(&line) else { continue };
        let fields: Vec<&str> = text.split_ascii_whitespace().collect();
        // sl local rem st tx:rx tr:when retrnsmt uid timeout inode ref pointer drops
        if fields.len() < 13 || fields.get(9).and_then(|f| f.parse::<u64>().ok()) != Some(inode) {
            continue;
        }
        let drops = fields.last().and_then(|f| f.parse::<u64>().ok());
        let queued = fields
            .get(4)
            .and_then(|f| f.split_once(':'))
            .and_then(|(_, rx)| u64::from_str_radix(rx, 16).ok());
        return match (drops, queued) {
            (Some(drops), Some(queued_bytes)) => KernelDrops::Counted { drops, queued_bytes },
            _ => KernelDrops::Unknown,
        };
    }
}

/// Consumer of validated records.
pub trait RecordHandler {
    /// Whether the handler needs timestamps bracketing actual source drop-counter polls.
    fn observes_kernel_polls(&self) -> bool { false }
    /// A fresh source reading (including Unknown), bracketed by wall times.
    fn kernel_polled(&mut self, _started_ns: u64, _finished_ns: u64, _reading: KernelDrops) {}

    /// The collector admitted a datagram at this wall time, including one with no traffic records.
    fn datagram_receipt(&mut self, _wall_ns: u64, _collector: &Collector) {}
    /// Handle one record. An error ends the loop (output failure semantics).
    fn record(&mut self, rec: &FlowRecord) -> Result<(), FlowError>;
    /// Flush at shutdown.
    fn finish(&mut self) -> Result<(), FlowError> {
        Ok(())
    }
    /// Lines or alerts dropped inside the handler (reported in the loop summary).
    fn dropped(&self) -> u64 {
        0
    }
}

/// Writes records as JSON lines through a bounded queue (the GoFlow2-compatible pipe).
pub struct JsonLineHandler<K: LineSink> {
    queue: OutputQueue,
    sink: K,
    max_line: usize,
    full: bool,
    written: u64,
}

impl<K: LineSink> JsonLineHandler<K> {
    /// `full` selects the metadata-rich line; otherwise exactly the six detector keys.
    pub fn new(cfg: &FlowConfig, sink: K, full: bool) -> Self {
        let l = &cfg.limits;
        JsonLineHandler {
            queue: OutputQueue::new(l.output_queue_records, l.output_queue_bytes),
            sink,
            max_line: l.max_line_bytes,
            full,
            written: 0,
        }
    }

    /// Lines written to the sink.
    pub fn written(&self) -> u64 {
        self.written
    }

    /// The sink (for inspection in tests).
    pub fn sink(&self) -> &K {
        &self.sink
    }

    /// Bytes in the active record file (`0` for non-rotating sinks).
    pub fn record_bytes_current(&self) -> u64
    where
        K: RecordSinkMeta,
    {
        self.sink.bytes_current()
    }

    /// Record-file rotations since open.
    pub fn record_rotations(&self) -> u64
    where
        K: RecordSinkMeta,
    {
        self.sink.rotations()
    }

    fn drain(&mut self) -> Result<(), FlowError> {
        while let Some(line) = self.queue.pop() {
            self.sink.write_line(&line)?;
            self.written = self.written.saturating_add(1);
        }
        self.sink.flush()?;
        Ok(())
    }
}

impl<K: LineSink> RecordHandler for JsonLineHandler<K> {
    fn record(&mut self, rec: &FlowRecord) -> Result<(), FlowError> {
        let line = if self.full { full_line(rec, self.max_line)? } else { detector_line(rec, self.max_line)? };
        self.queue.push(line);
        self.drain()
    }

    fn finish(&mut self) -> Result<(), FlowError> {
        self.drain()
    }

    fn dropped(&self) -> u64 {
        self.queue.dropped()
    }
}

/// Where alerts go.
pub trait AlertSink {
    /// Deliver one alert.
    fn alert(&mut self, a: &Alert) -> io::Result<()>;
}

/// Runs the detector on every record. Detector time is the collector's receipt time, never an
/// exporter timestamp, matching `flow_watch.py` (`time.time()`).
pub struct DetectorHandler<A: AlertSink> {
    detector: Detector,
    sink: A,
}

impl<A: AlertSink> DetectorHandler<A> {
    /// Wrap a detector.
    pub fn new(detector: Detector, sink: A) -> Self {
        DetectorHandler { detector, sink }
    }

    /// The detector (state, health, snapshot).
    pub fn detector(&self) -> &Detector {
        &self.detector
    }

    /// The detector, mutably (threat-list reloads, state restore).
    pub fn detector_mut(&mut self) -> &mut Detector {
        &mut self.detector
    }

    /// The alert sink.
    pub fn sink(&self) -> &A {
        &self.sink
    }
}

impl<A: AlertSink> RecordHandler for DetectorHandler<A> {
    fn record(&mut self, rec: &FlowRecord) -> Result<(), FlowError> {
        let now = rec.received_ns as f64 / 1e9;
        for a in self.detector.observe_record(rec, now) {
            self.sink.alert(&a)?;
        }
        Ok(())
    }
}

/// Why the loop ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndReason {
    /// The stop signal fired.
    Stopped,
    /// The source reported it was finished.
    SourceClosed,
    /// The handler failed (sink error, write failure).
    HandlerFailed,
    /// The socket failed.
    ReceiveFailed,
}

/// Summary of a loop run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoopReport {
    /// Datagrams received.
    pub received: u64,
    /// Records handed to the handler.
    pub records: u64,
    /// Why it ended.
    pub ended: EndReason,
}

/// The receive loop.
pub struct ReceiveLoop<S: DatagramSource, C: Clock, H: RecordHandler> {
    source: S,
    clock: C,
    handler: H,
    collector: Collector,
    buf: Vec<u8>,
    listener: u32,
    last_tick_ms: u64,
    received: u64,
    records: u64,
    last_drop_poll_ms: Option<u64>,
    drops_seen: u64,
    kernel_drops: KernelDrops,
}

impl<S: DatagramSource, C: Clock, H: RecordHandler> ReceiveLoop<S, C, H> {
    /// Assemble a loop. The scratch buffer holds `max_datagram + 1` bytes so an oversized or
    /// kernel-truncated datagram is detected rather than parsed as a prefix.
    pub fn new(source: S, clock: C, handler: H, collector: Collector, cfg: &FlowConfig) -> Self {
        ReceiveLoop {
            source,
            clock,
            handler,
            collector,
            buf: vec![0; cfg.limits.max_datagram.saturating_add(1)],
            listener: cfg.listener_id,
            last_tick_ms: 0,
            received: 0,
            records: 0,
            last_drop_poll_ms: None,
            drops_seen: 0,
            kernel_drops: KernelDrops::Unknown,
        }
    }

    /// The source.
    pub fn source(&self) -> &S {
        &self.source
    }

    /// The source, mutably.
    pub fn source_mut(&mut self) -> &mut S {
        &mut self.source
    }

    /// The last reading of the source's kernel drop counter.
    pub fn kernel_drops(&self) -> KernelDrops {
        self.kernel_drops
    }

    /// Ask the source for its kernel drop counter now and report any increase to the collector
    /// (which marks every stream sequence-uncertain). A reading that fails leaves the count already
    /// made and shows the state as unknown until a reading works again.
    pub fn poll_kernel_drops(&mut self) {
        self.last_drop_poll_ms = Some(self.clock.mono_ms());
        let started_ns = self.handler.observes_kernel_polls().then(|| self.clock.wall_ns());
        let reading = self.source.kernel_drops();
        if let Some(started) = started_ns {
            self.handler.kernel_polled(started, self.clock.wall_ns(), reading);
        }
        if let KernelDrops::Counted { drops, .. } = reading
            && drops > self.drops_seen
        {
            self.collector.note_socket_drop(drops - self.drops_seen);
            self.drops_seen = drops;
        }
        self.kernel_drops = reading;
    }

    /// The collector (stats, health).
    pub fn collector(&self) -> &Collector {
        &self.collector
    }

    /// The collector, mutably.
    pub fn collector_mut(&mut self) -> &mut Collector {
        &mut self.collector
    }

    /// The clock the loop reads (health scheduling needs the same monotonic and wall time).
    pub fn clock(&self) -> &C {
        &self.clock
    }

    /// The handler.
    pub fn handler(&self) -> &H {
        &self.handler
    }

    /// The handler, mutably.
    pub fn handler_mut(&mut self) -> &mut H {
        &mut self.handler
    }

    /// One receive-and-process cycle. `Ok(None)` means keep going; `Ok(Some(reason))` ends the loop.
    pub fn step(&mut self) -> Result<Option<EndReason>, FlowError> {
        let now = self.clock.mono_ms();
        if now.saturating_sub(self.last_tick_ms) >= 1000 {
            self.last_tick_ms = now;
            self.collector.tick(now);
        }
        if self.last_drop_poll_ms.is_none_or(|last| now.saturating_sub(last) >= DROP_POLL_MS) {
            self.poll_kernel_drops();
        }
        let (len, peer) = match self.source.recv(&mut self.buf) {
            Ok(Recv::Datagram { len, peer }) => (len, peer),
            Ok(Recv::Idle) => return Ok(None),
            Ok(Recv::Closed) => return Ok(Some(EndReason::SourceClosed)),
            Err(_) => return Ok(Some(EndReason::ReceiveFailed)),
        };
        self.received = self.received.saturating_add(1);
        let payload = self.buf.get(..len.min(self.buf.len())).unwrap_or(&[]);
        let dg = Datagram { payload, peer, listener: self.listener, mono_ms: now, wall_ns: self.clock.wall_ns() };
        let outcome = self.collector.process(&dg);
        if outcome.dropped.is_none() {
            self.handler.datagram_receipt(dg.wall_ns, &self.collector);
        }
        for rec in &outcome.records {
            self.records = self.records.saturating_add(1);
            if self.handler.record(rec).is_err() {
                self.collector.note_output_failure(1);
                return Ok(Some(EndReason::HandlerFailed));
            }
        }
        Ok(None)
    }

    /// Run until the stop signal, the source closing, or a failure. Flushes the handler on exit.
    pub fn run(&mut self, stop: &dyn StopSignal) -> LoopReport {
        let ended = loop {
            if stop.should_stop() {
                break EndReason::Stopped;
            }
            match self.step() {
                Ok(None) => {}
                Ok(Some(reason)) => break reason,
                Err(_) => break EndReason::HandlerFailed,
            }
        };
        if self.handler.finish().is_err() {
            self.collector.note_output_failure(1);
        }
        LoopReport { received: self.received, records: self.records, ended }
    }

    /// Take the parts back (for inspection after a run).
    pub fn into_parts(self) -> (S, H, Collector) {
        (self.source, self.handler, self.collector)
    }
}

/// A scripted source for tests and replays: yields the queued datagrams, then `Closed`.
pub struct ScriptedSource {
    items: std::collections::VecDeque<(Vec<u8>, SocketAddr)>,
}

impl ScriptedSource {
    /// Queue datagrams.
    pub fn new(items: impl IntoIterator<Item = (Vec<u8>, SocketAddr)>) -> Self {
        ScriptedSource { items: items.into_iter().collect() }
    }
}

impl DatagramSource for ScriptedSource {
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<Recv> {
        let Some((data, peer)) = self.items.pop_front() else { return Ok(Recv::Closed) };
        // Copy at most the buffer, like recv_from; a longer datagram fills the +1 sentinel byte.
        let n = data.len().min(buf.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..n), data.get(..n)) {
            dst.copy_from_slice(src);
        }
        Ok(Recv::Datagram { len: n, peer })
    }
}

/// A manually advanced clock.
#[derive(Clone, Debug, Default)]
pub struct ManualClock {
    /// Monotonic milliseconds.
    pub mono: std::cell::Cell<u64>,
    /// Wall nanoseconds.
    pub wall: std::cell::Cell<u64>,
}

impl Clock for ManualClock {
    fn mono_ms(&self) -> u64 {
        self.mono.get()
    }

    fn wall_ns(&self) -> u64 {
        self.wall.get()
    }
}
