//! The receive loop with no socket (scripted source, manual clock), plus loopback-only UDP.

mod support;

use spud_flow::config::FlowConfig;
use spud_flow::detector::{Alert, Detector};
use spud_flow::ingress::*;
use spud_flow::output::LineSink;
use spud_flow::{Collector, FlowError, Reason};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use support::*;

#[derive(Default)]
struct Lines(Vec<u8>);

impl LineSink for Lines {
    fn write_line(&mut self, line: &[u8]) -> io::Result<()> {
        self.0.extend_from_slice(line);
        Ok(())
    }
}

struct FailingSink;

impl LineSink for FailingSink {
    fn write_line(&mut self, _line: &[u8]) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed"))
    }
}

#[derive(Default)]
struct Alerts(Vec<Alert>);

impl AlertSink for Alerts {
    fn alert(&mut self, a: &Alert) -> io::Result<()> {
        self.0.push(a.clone());
        Ok(())
    }
}

fn rig_loop<H: RecordHandler>(
    items: Vec<Vec<u8>>,
    handler: H,
    cfg: &FlowConfig,
) -> ReceiveLoop<ScriptedSource, ManualClock, H> {
    let src = ScriptedSource::new(items.into_iter().map(|d| (d, peer())));
    let clock = ManualClock::default();
    clock.mono.set(10_000);
    clock.wall.set(1_793_580_000_000_000_000);
    ReceiveLoop::new(src, clock, handler, Collector::new(cfg.clone()).unwrap(), cfg)
}

#[test]
fn json_lines_flow_end_to_end_without_a_socket() {
    let cfg = cfg();
    let handler = JsonLineHandler::new(&cfg, Lines::default(), false);
    let mut lp = rig_loop(vec![canonical_message(0), canonical_data(1, &[spec_record(), spec_record()])], handler, &cfg);
    let report = lp.run(&AtomicBool::new(false));
    assert_eq!(report, LoopReport { received: 2, records: 3, ended: EndReason::SourceClosed });
    let text = String::from_utf8(lp.handler().sink().0.clone()).unwrap();
    let lines: Vec<serde_json::Value> = text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["proto"], "TCP");
    assert_eq!(lines[2]["src_mac"], "02:00:00:00:00:01");
    assert_eq!(lp.handler().written(), 3);
}

#[test]
fn bad_input_in_the_stream_is_counted_and_the_loop_keeps_going() {
    let cfg = cfg();
    let handler = JsonLineHandler::new(&cfg, Lines::default(), false);
    let mut lp = rig_loop(
        vec![vec![0xff; 40], vec![], canonical_message(0), vec![0; 9001], canonical_data(1, &[spec_record()])],
        handler,
        &cfg,
    );
    let report = lp.run(&AtomicBool::new(false));
    assert_eq!(report.records, 2);
    let s = lp.collector().stats();
    assert_eq!((s.count(Reason::UnsupportedVersion), s.count(Reason::Oversized)), (1, 1));
}

#[test]
fn a_failing_sink_ends_the_loop_and_is_counted_as_an_output_failure() {
    let cfg = cfg();
    let handler = JsonLineHandler::new(&cfg, FailingSink, false);
    let mut lp = rig_loop(vec![canonical_message(0), canonical_data(1, &[spec_record()])], handler, &cfg);
    let report = lp.run(&AtomicBool::new(false));
    assert_eq!(report.ended, EndReason::HandlerFailed);
    assert_eq!(lp.collector().stats().count(Reason::OutputFailed), 1, "the failed write is counted once and ends the loop");
    assert_eq!(report.records, 1, "the loop stopped at the first failing record");
    assert!(lp.collector().stream_health().iter().all(|h| h.seq_state == spud_flow::sequence::State::Tracking));
}

#[test]
fn stop_signal_ends_the_loop_before_reading() {
    let cfg = cfg();
    let handler = JsonLineHandler::new(&cfg, Lines::default(), false);
    let mut lp = rig_loop(vec![canonical_message(0)], handler, &cfg);
    let stop = AtomicBool::new(false);
    stop.store(true, Ordering::Relaxed);
    let r = lp.run(&stop);
    assert_eq!((r.received, r.ended), (0, EndReason::Stopped));
}

#[test]
fn detector_runs_in_process_on_receipt_time() {
    let cfg = cfg();
    let det = Detector::new(spud_flow::site::testing::detector_config(), ["02:00:00:00:00:01"], 0.0, None);
    let handler = DetectorHandler::new(det, Alerts::default());
    // an internal untrusted device (IoT 192.0.2.128/26) opens SSH to a server on another network
    let rec = canonical_record([192, 0, 2, 148], [198, 51, 100, 11], 5555, 22, 6, 100, 1, [2, 0, 0, 0, 0, 1]);
    let tpl = ipfix(0, 1, &[ipfix_tpl_set(256, &canonical_fields())]);
    let first = canonical_data(0, std::slice::from_ref(&rec));
    let mut lp = rig_loop(vec![tpl, first, canonical_data(1, &[rec])], handler, &cfg);
    let r = lp.run(&AtomicBool::new(false));
    assert_eq!(r.records, 2);
    let alerts = &lp.handler().sink().0;
    assert_eq!(alerts.len(), 1, "second identical flow is rate limited");
    assert_eq!(alerts[0].defense_flow_type, "untrusted_admin_attempt");
    assert_eq!(alerts[0].observed_at, 1_793_580_000.0, "detector time is the collector's receipt time");
    assert_eq!(lp.handler().detector().health(1_793_580_000.0).flows, 2);
}

#[test]
fn no_default_listener_and_nothing_starts_on_import() {
    let cfg = FlowConfig::default();
    assert!(cfg.bind.is_none());
    let err = UdpSource::bind(&cfg, std::time::Duration::from_millis(10)).err().unwrap();
    assert_eq!(err.code(), "no_bind_configured");
    let wildcard = FlowConfig { bind: Some("0.0.0.0:2055".parse().unwrap()), ..Default::default() };
    assert_eq!(UdpSource::bind(&wildcard, std::time::Duration::from_millis(10)).err().unwrap().code(), "wildcard_bind_refused");
    let mc = FlowConfig { bind: Some("224.0.0.9:2055".parse().unwrap()), ..Default::default() };
    assert!(matches!(UdpSource::bind(&mc, std::time::Duration::from_millis(10)), Err(FlowError::Config(_))));
}

/// Loopback only. The cargo sandbox gives the test a private network namespace whose `lo` may be
/// down; binding then fails with EADDRNOTAVAIL and the test reports that instead of failing.
#[test]
fn loopback_udp_end_to_end() {
    use std::net::UdpSocket;
    let cfg = FlowConfig {
        bind: Some("127.0.0.1:0".parse().unwrap()),
        allowed_exporters: vec!["127.0.0.0/8".parse().unwrap()],
        ..Default::default()
    };
    let mut src = match UdpSource::bind(&cfg, std::time::Duration::from_millis(200)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("SKIPPED loopback_udp_end_to_end: cannot bind loopback in this sandbox ({})", e.code());
            return;
        }
    };
    let dest = src.local_addr().unwrap();
    assert!(dest.ip().is_loopback());
    let tx = match UdpSocket::bind("127.0.0.1:0") {
        Ok(t) => t,
        Err(_) => return,
    };
    let msg = canonical_message(0);
    if tx.send_to(&msg, dest).is_err() {
        eprintln!("SKIPPED loopback_udp_end_to_end: cannot send on loopback");
        return;
    }
    let mut buf = vec![0u8; 9001];
    match src.recv(&mut buf).unwrap() {
        Recv::Datagram { len, peer } => {
            assert_eq!(len, msg.len());
            assert!(peer.ip().is_loopback());
            assert_eq!(buf.get(..len).unwrap(), msg.as_slice());
        }
        other => panic!("expected a datagram, got {other:?}"),
    }
    // nothing more: the poll interval elapses and the source reports Idle
    assert_eq!(src.recv(&mut buf).unwrap(), Recv::Idle);
    // The real socket finds its own line in /proc/self/net/udp: no drops, nothing queued (review F2).
    match src.kernel_drops() {
        KernelDrops::Counted { drops, queued_bytes } => assert_eq!((drops, queued_bytes), (0, 0)),
        KernelDrops::Unknown => eprintln!("NOTE loopback_udp_end_to_end: /proc/self/net/udp not readable here"),
    }
}

/// A source whose kernel drop counter the test sets.
struct DroppingSource {
    inner: ScriptedSource,
    drops: u64,
}

impl DatagramSource for DroppingSource {
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<Recv> {
        self.inner.recv(buf)
    }

    fn kernel_drops(&mut self) -> KernelDrops {
        KernelDrops::Counted { drops: self.drops, queued_bytes: 512 }
    }
}

/// Review F2: drops the kernel reports for the socket reach `socket_drops`, each one once; a source
/// that cannot see them reports unknown, not zero.
#[test]
fn kernel_drops_reported_by_the_source_are_counted_once() {
    let cfg = cfg();
    let src = DroppingSource { inner: ScriptedSource::new([(canonical_message(0), peer())]), drops: 5 };
    let clock = ManualClock::default();
    clock.mono.set(10_000);
    let handler = JsonLineHandler::new(&cfg, Lines::default(), false);
    let mut lp = ReceiveLoop::new(src, clock, handler, Collector::new(cfg.clone()).unwrap(), &cfg);
    lp.run(&AtomicBool::new(false));
    assert_eq!(lp.collector().stats().count(Reason::SocketDrop), 5);
    lp.poll_kernel_drops();
    assert_eq!(lp.collector().stats().count(Reason::SocketDrop), 5, "the same total adds nothing");
    lp.source_mut().drops = 9;
    lp.poll_kernel_drops();
    assert_eq!(lp.collector().stats().count(Reason::SocketDrop), 9);
    assert_eq!(lp.kernel_drops(), KernelDrops::Counted { drops: 9, queued_bytes: 512 });
    assert_eq!(lp.kernel_drops().label(), "counted");

    let mut plain = rig_loop(vec![canonical_message(0)], JsonLineHandler::new(&cfg, Lines::default(), false), &cfg);
    plain.run(&AtomicBool::new(false));
    assert_eq!(plain.kernel_drops(), KernelDrops::Unknown);
    assert_eq!(plain.kernel_drops().label(), "unknown");
}

/// The `/proc/net/udp` line parser: finds the line by inode, reads the last column and `rx_queue`.
#[test]
fn proc_net_udp_lines_are_found_by_inode() {
    let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
   12: 0A0200C0:0807 00000000:0000 07 00000000:00000000 00:00000000 00000000   990        0 4411 2 0000000000000000 0\n\
   13: 0B0200C0:0807 00000000:0000 07 00000000:00001200 00:00000000 00000000   990        0 4412 2 0000000000000000 37\n";
    let find = |inode| find_socket_line(std::io::Cursor::new(table.as_bytes()), inode);
    assert_eq!(find(4412), KernelDrops::Counted { drops: 37, queued_bytes: 0x1200 });
    assert_eq!(find(4411), KernelDrops::Counted { drops: 0, queued_bytes: 0 });
    assert_eq!(find(9999), KernelDrops::Unknown);
    assert_eq!(find_socket_line(std::io::Cursor::new(b"garbage\n".as_slice()), 1), KernelDrops::Unknown);
    // A bounded reader that stops before the line reports unknown.
    use std::io::Read;
    assert_eq!(find_socket_line(std::io::BufReader::new(table.as_bytes().take(200)), 4412), KernelDrops::Unknown);
}
