//! Opt-in netns fixture, never invoked by cargo test. Script restricts capabilities.
#![forbid(unsafe_code)]
use spud_netsensor::{SensorError, clock::SystemClock, record::Record,
    sensor::{RecordSink, Sensor, SensorConfig, SinkError}, source::AfPacketSource, uid::OsUidSource};
use std::io::{self, Write};
use std::sync::atomic::Ordering;

struct Output;
impl RecordSink for Output {
    fn accept(&mut self, _: &Record, bytes: &[u8]) -> Result<(), SinkError> {
        let mut out = io::stdout().lock();
        out.write_all(bytes).and_then(|()| out.write_all(b"\n")).map_err(|_| SinkError::Failed)
    }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Fail closed unless explicitly launched by the namespace harness.
    if std::env::var("SPUD_NETNS_TEST").as_deref() != Ok("1") {
        return Err("netns_harness_required".into());
    }
    let caps = std::fs::read_to_string("/proc/self/status")?;
    let effective = caps.lines().find_map(|s| s.strip_prefix("CapEff:\t")).ok_or("caps_missing")?;
    if u64::from_str_radix(effective, 16)? != 1 << 13 { return Err("requires_only_net_raw".into()); }
    let mut signals = nix::sys::signal::SigSet::empty();
    signals.add(nix::sys::signal::Signal::SIGTERM);
    signals.thread_block()?;
    let mut source = AfPacketSource::open("sg0")?;
    let stop = source.stop_handle();
    std::thread::spawn(move || { if signals.wait().is_ok() { stop.store(true, Ordering::Release); } });
    let mut sensor = Sensor::new(SensorConfig::new(source.own_mac()), Box::new(OsUidSource::new()?))?;
    eprintln!("READY net_raw_only rcvbuf_bytes={}", source.receive_buffer_bytes()?);
    if std::env::var("SPUD_FORCE_DROP").is_ok() { std::thread::sleep(std::time::Duration::from_secs(2)); }
    let result = sensor.run(&mut source, &SystemClock::new(), &mut Output);
    let loss = sensor.loss_report();
    eprintln!("RESULT frames={} records={} dropped={} fault={:?}", sensor.health().frames_seen,
        sensor.health().records_emitted(), loss.capture_dropped_total, loss.fault);
    if std::env::var("SPUD_IDENTITY_CHANGE").is_ok() {
        if !matches!(result, Err(SensorError::LiveCapture)) || loss.fault != Some(spud_netsensor::health::FaultCode::SourceFailure) {
            return Err("identity_change_not_faulted".into());
        }
    } else if std::env::var("SPUD_FORCE_DROP").is_ok() {
        // Drops are counted and capture goes on until the stop signal: no fault.
        if loss.capture_dropped_total == 0 || loss.fault.is_some() || result.is_err() { return Err("drop_not_reported".into()); }
    } else { result?; }
    Ok(())
}
