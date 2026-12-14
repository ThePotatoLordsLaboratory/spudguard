//! Marker decisions take independently observed health and injected clocks.
//! These pure producers never turn a marker into proof of qualification.
use crate::clock::{Clock, MAX_ERROR_US};
use spud_proto::{Rejected, Value};
pub struct LanObservation<'a> {
    pub selected_source: &'a str,
    pub qualified_source: &'a str,
    pub synchronized: bool,
    pub observed_at_ms: i64,
    pub max_error_us: i64,
}
pub fn lan_marker(clock: &impl Clock, obs: &LanObservation<'_>) -> Result<Vec<u8>, Rejected> {
    let now = clock.wall_ms();
    if !obs.synchronized
        || obs.selected_source != obs.qualified_source
        || obs.qualified_source.parse::<std::net::IpAddr>().is_err()
        || !(0..=5000).contains(&now.saturating_sub(obs.observed_at_ms))
        || !(0..MAX_ERROR_US).contains(&obs.max_error_us)
    {
        return Err(Rejected::new("time_untrusted"));
    }
    timesync_body(obs.observed_at_ms, obs.max_error_us, "lan")
}
fn timesync_body(synced_at_ms: i64, max_error_us: i64, source: &str) -> Result<Vec<u8>, Rejected> {
    spud_proto::canonical(&Value::Object(spud_proto::map_of([
        ("schema", Value::from("spudguard.timesync.v1")),
        ("source", Value::from(source)),
        ("synced_at_ms", Value::from(synced_at_ms)),
        ("max_error_us", Value::from(max_error_us)),
    ])))
    .map(String::into_bytes)
    .map_err(|_| Rejected::new("time_untrusted"))
}
pub struct GuardianHealth {
    pub timer_active: bool,
    pub last_cycle_success: bool,
    pub cycle_checked_at_ms: i64,
}
pub fn guardian_marker(
    clock: &impl Clock,
    health: &GuardianHealth,
    qualification: &spud_proto::Sha256Hex,
) -> Result<Vec<u8>, Rejected> {
    let now = clock.wall_ms();
    if !health.timer_active
        || !health.last_cycle_success
        || !(0..=5000).contains(&now.saturating_sub(health.cycle_checked_at_ms))
    {
        return Err(Rejected::new("guardian_unavailable"));
    }
    spud_proto::canonical(&Value::Object(spud_proto::map_of([
        ("qualification_sha256", Value::from(qualification.as_str())),
        ("checked_at", Value::from(now / 1000)),
    ])))
    .map(String::into_bytes)
    .map_err(|_| Rejected::new("guardian_unavailable"))
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Fake(i64);
    impl Clock for Fake {
        fn wall_ms(&self) -> i64 {
            self.0
        }
        fn monotonic_ms(&self) -> i64 {
            self.0
        }
    }
    #[test]
    fn trust_loss_backward_time_and_dead_producer_refuse() {
        spud_response::denylist::enable_test_site();
        let mut obs = LanObservation {
            selected_source: "192.0.2.1",
            qualified_source: "192.0.2.1",
            synchronized: true,
            observed_at_ms: 10000,
            max_error_us: 500,
        };
        let body = lan_marker(&Fake(10000), &obs).unwrap();
        crate::clock::TimesyncMarker::new("/x", false).evaluate(&body, 10000).unwrap();
        assert!(lan_marker(&Fake(9999), &obs).is_err());
        assert!(lan_marker(&Fake(15001), &obs).is_err());
        obs.synchronized = false;
        assert!(lan_marker(&Fake(10000), &obs).is_err());
        let mut health = GuardianHealth { timer_active: true, last_cycle_success: true, cycle_checked_at_ms: 10000 };
        assert!(guardian_marker(&Fake(10000), &health, &spud_proto::Sha256Hex::zero()).is_ok());
        health.timer_active = false;
        assert!(guardian_marker(&Fake(10000), &health, &spud_proto::Sha256Hex::zero()).is_err());
        // Cleanup clocks remain independent of admission trust.
        assert_eq!(
            crate::guardian::decide(
                spud_proto::types::LeaseMode::Lease,
                None,
                10000,
                10000,
                "boot",
                crate::guardian::Identity::Matches
            ),
            crate::guardian::Decision::Release
        );
    }
}

/// Strict chronyc CSV observation. Unknown layouts and local/refclock sources refuse.
/// Root distance plus current system offset conservatively bounds clock error.
pub fn chrony_marker(clock: &impl Clock, qualified: &str, sources: &str, tracking: &str) -> Result<Vec<u8>, Rejected> {
    let fail = Rejected::new("time_untrusted");
    let selected: Vec<_> =
        sources.lines().map(|l| l.split(',').collect::<Vec<_>>()).filter(|f| f.get(1) == Some(&"*")).collect();
    let source = selected.first().ok_or(fail)?;
    if selected.len() != 1
        || source.len() != 10
        || !matches!(source.first(), Some(&"^" | &"="))
        || source.get(2).is_none_or(|s| s.parse::<std::net::IpAddr>().is_err())
        || (!qualified.is_empty() && source.get(2) != Some(&qualified))
    {
        return Err(fail);
    }
    let fields: Vec<_> = tracking.trim().split(',').collect();
    if fields.len() != 14 || fields.get(13) != Some(&"Normal") || fields.get(1) != source.get(2) {
        return Err(fail);
    }
    let number = |i: usize| -> Result<f64, Rejected> {
        let n = fields.get(i).ok_or(fail)?.parse::<f64>().map_err(|_| fail)?;
        if !n.is_finite() {
            return Err(fail);
        }
        Ok(n)
    };
    let stratum = fields.get(2).ok_or(fail)?.parse::<u8>().map_err(|_| fail)?;
    let reference = number(3)? * 1000.0;
    let now = clock.wall_ms();
    let age = now as f64 - reference;
    let delay = number(10)?;
    let dispersion = number(11)?;
    if !(1..=15).contains(&stratum)
        || !(0.0..=crate::clock::MAX_SYNC_AGE_MS as f64).contains(&age)
        || delay < 0.0
        || dispersion < 0.0
    {
        return Err(fail);
    }
    let error = ((number(4)?.abs() + delay / 2.0 + dispersion) * 1_000_000.0).ceil();
    if !(0.0..MAX_ERROR_US as f64).contains(&error) {
        return Err(fail);
    }
    lan_marker(
        clock,
        &LanObservation {
            selected_source: source.get(2).ok_or(fail)?,
            qualified_source: source.get(2).ok_or(fail)?,
            synchronized: true,
            observed_at_ms: now,
            max_error_us: error as i64,
        },
    )?;
    // Preserve actual synchronization age; polling must not mint another 24h.
    timesync_body(reference as i64, error as i64, if qualified.is_empty() { "wan" } else { "lan" })
}
/// systemd v257 NTPMessage tuple (timesyncd-bus.c); all times are microseconds.
/// Include path delay, offset and jitter, rather than trusting configured maxima.
pub fn timesyncd_marker(clock: &impl Clock, synced: &str, raw: &[u8]) -> Result<Vec<u8>, Rejected> {
    let fail = Rejected::new("time_untrusted");
    if synced.trim() != "yes" {
        return Err(fail);
    }
    let root = spud_proto::strict::parse(raw, &spud_proto::strict::Limits::MANIFEST).map_err(|_| fail)?;
    let o = root.as_object().ok_or(fail)?;
    if o.len() != 2 || root.get("type").and_then(Value::as_str) != Some("(uuuuittayttttbtt)") {
        return Err(fail);
    }
    let data = root.get("data").and_then(Value::as_array).ok_or(fail)?;
    if data.len() != 1 {
        return Err(fail);
    }
    let a = data.first().ok_or(fail)?.as_array().ok_or(fail)?;
    if a.len() != 15 {
        return Err(fail);
    }
    let n = |i: usize| a.get(i).ok_or(fail)?.as_i64().ok_or(fail);
    let refid = a.get(7).ok_or(fail)?.as_array().ok_or(fail)?;
    if refid.len() != 4 || refid.iter().any(|b| b.as_u64().is_none_or(|n| n > 255)) || !(-128..=127).contains(&n(4)?) {
        return Err(fail);
    }
    if !(0..=2).contains(&n(0)?)
        || !(3..=4).contains(&n(1)?)
        || n(2)? != 4
        || !(1..=15).contains(&n(3)?)
        || a.get(12) != Some(&Value::from(false))
        || n(13)? <= 0
    {
        return Err(fail);
    }
    let reference = n(11)? / 1000;
    let age = clock.wall_ms().checked_sub(reference).ok_or(fail)?;
    if !(0..=crate::clock::MAX_SYNC_AGE_MS).contains(&age) {
        return Err(fail);
    }
    let t1 = n(8)? as i128;
    let t2 = n(9)? as i128;
    let t3 = n(10)? as i128;
    let t4 = n(11)? as i128;
    if t1 <= 0 || t2 <= 0 || t3 < t2 || t4 < t1 {
        return Err(fail);
    }
    let delay = (t4 - t1) - (t3 - t2);
    let root_delay = n(5)?;
    let dispersion = n(6)?;
    let jitter = n(14)?;
    if delay < 0 || root_delay < 0 || dispersion < 0 || jitter < 0 {
        return Err(fail);
    }
    let offset = ((t2 - t1) + (t3 - t4)).abs();
    let error = (offset + delay + root_delay as i128 + 1) / 2 + dispersion as i128 + jitter as i128;
    if !(0..MAX_ERROR_US as i128).contains(&error) {
        return Err(fail);
    }
    timesync_body(reference, error as i64, "wan")
}
/// systemd's completion timestamp is boot-relative, so wall clock rollback cannot
/// manufacture a fresh successful guardian cycle.
pub fn systemd_health(clock: &impl Clock, timer: &str, service: &str) -> Result<GuardianHealth, Rejected> {
    let fail = Rejected::new("guardian_unavailable");
    let mut values = std::collections::BTreeMap::new();
    for line in service.lines() {
        let (key, value) = line.split_once('=').ok_or(fail)?;
        if values.insert(key, value).is_some() {
            return Err(fail);
        }
    }
    if values.len() != 4
        || values.get("Result") != Some(&"success")
        || values.get("ExecMainCode") != Some(&"1")
        || values.get("ExecMainStatus") != Some(&"0")
        || timer.trim() != "active"
    {
        return Err(fail);
    }
    let us = values.get("ExecMainExitTimestampMonotonic").ok_or(fail)?.parse::<i64>().map_err(|_| fail)?;
    let age = clock.monotonic_ms().checked_sub(us / 1000).ok_or(fail)?;
    if us <= 0 || !(0..=5000).contains(&age) {
        return Err(fail);
    }
    Ok(GuardianHealth { timer_active: true, last_cycle_success: true, cycle_checked_at_ms: clock.wall_ms() })
}
/// Atomically replace a marker only in a pre-created root-owned runtime directory.
/// A failed probe revokes the previous trust. The old marker stays in place while
/// the probe runs, so readers never see a gap on a healthy node. Each marker has its
/// own lock so that the time and health probes cannot refuse each other.
fn publish(path: &std::path::Path, produce: impl FnOnce() -> Result<Vec<u8>, Rejected>) -> Result<(), Rejected> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let fail = Rejected::new("supervision_publication");
    let parent = path.parent().ok_or(fail)?;
    let meta = std::fs::symlink_metadata(parent).map_err(|_| fail)?;
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(fail);
    }
    let _lock = crate::recovery::WriterLock::acquire(&path.with_extension("lock"))?;
    let body = match produce() {
        Ok(body) => body,
        Err(e) => {
            match std::fs::remove_file(path) {
                Ok(()) => crate::privfile::sync_parent(path).map_err(|_| fail)?,
                Err(r) if r.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(fail),
            }
            return Err(e);
        }
    };
    let tmp = path.with_extension("pending");
    // A previous crash may leave a pending file; it never counts as trust.
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(fail),
    }
    crate::privfile::create_private_file_excl(&tmp, &body).map_err(|_| fail)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).map_err(|_| fail)?;
    std::fs::File::open(&tmp).and_then(|f| f.sync_all()).map_err(|_| fail)?;
    std::fs::rename(&tmp, path).map_err(|_| fail)?;
    crate::privfile::sync_parent(path).map_err(|_| fail)
}
/// Covers one guardian cycle plus a failed cycle's replacement.
const HEALTH_SAMPLES: u32 = 6;
/// Fixed-path entry points called by the supplied source units, never by release.
pub fn run(mode: &str) -> Result<(), Rejected> {
    if nix::unistd::geteuid().as_raw() != 0 {
        return Err(Rejected::new("supervision_requires_root"));
    }
    let clock = crate::clock::SystemClock;
    let text = |raw: Vec<u8>| String::from_utf8(raw).map_err(|_| Rejected::new("supervision_observation"));
    match mode {
        "--time-sync" => publish(std::path::Path::new("/run/spudguard/timesync.json"), || {
            let chrony = || {
                let sources = text(crate::process::chrony_probe(true)?)?;
                let tracking = text(crate::process::chrony_probe(false)?)?;
                chrony_marker(&clock, "", &sources, &tracking)
            };
            chrony().or_else(|e| {
                // The fallback's error would otherwise hide why chrony was refused.
                eprintln!("chrony probe refused: {}; trying timesyncd", e.code());
                let synced = text(crate::process::timesync_probe(true)?)?;
                let message = crate::process::timesync_probe(false)?;
                timesyncd_marker(&clock, &synced, &message)
            })
        }),
        "--lan-time" => publish(std::path::Path::new("/run/spudguard/timesync.json"), || {
            let (raw, _) = crate::config::trusted(std::path::Path::new("/etc/spudguard/lan-time-source"), 128)?;
            let source = text(raw)?;
            let sources = text(crate::process::chrony_probe(true)?)?;
            let tracking = text(crate::process::chrony_probe(false)?)?;
            chrony_marker(&clock, source.trim(), &sources, &tracking)
        }),
        "--guardian-health" => publish(std::path::Path::new("/run/spudguard/guardian-ready.json"), || {
            let config = crate::config::LocalConfig::load(std::path::Path::new(crate::config::DEFAULT_CONFIG))?;
            // The guardian runs every second, so a single sample can land mid-cycle.
            // Age is still checked on each sample; only the sampling moment moves.
            let mut last = Rejected::new("guardian_unavailable");
            for attempt in 0..HEALTH_SAMPLES {
                if attempt > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
                let timer = text(crate::process::supervision_probe(true)?)?;
                let service = text(crate::process::supervision_probe(false)?)?;
                match systemd_health(&clock, &timer, &service) {
                    Ok(health) => return guardian_marker(&clock, &health, &config.qualification_digest),
                    Err(e) => last = e,
                }
            }
            Err(last)
        }),
        _ => Err(Rejected::new("invalid_arguments")),
    }
}

#[cfg(test)]
mod adapter_tests {
    use super::*;
    struct Fake {
        wall: i64,
        boot: i64,
    }
    impl Clock for Fake {
        fn wall_ms(&self) -> i64 {
            self.wall
        }
        fn monotonic_ms(&self) -> i64 {
            self.boot
        }
    }
    const SOURCES: &str = "^,*,192.0.2.1,2,6,377,3,0.00001,0.00001,0.0005";
    const TRACKING: &str = "C0000201,192.0.2.1,2,1000.0,0.0001,0,0,0,0,0,0.001,0.002,64,Normal";
    fn clock() -> Fake {
        Fake { wall: 1_001_000, boot: 10000 }
    }
    fn service(at: i64) -> String {
        format!("Result=success\nExecMainCode=1\nExecMainStatus=0\nExecMainExitTimestampMonotonic={at}\n")
    }
    #[test]
    fn chrony_observation_is_consumable_and_source_pinned() {
        spud_response::denylist::enable_test_site();
        let body = chrony_marker(&clock(), "192.0.2.1", SOURCES, TRACKING).unwrap();
        let consumer = crate::clock::TimesyncMarker::new("/unused", false);
        consumer.evaluate(&body, clock().wall).unwrap();
        assert!(consumer.evaluate(&body, 1_000_000 + crate::clock::MAX_SYNC_AGE_MS + 1).is_err());
        assert!(chrony_marker(&clock(), "192.0.2.2", SOURCES, TRACKING).is_err());
        assert!(chrony_marker(&clock(), "192.0.2.1", &format!("{SOURCES}\n{SOURCES}"), TRACKING).is_err());
    }
    #[test]
    fn chrony_lost_sync_stale_future_nan_and_large_error_refuse() {
        spud_response::denylist::enable_test_site();
        for tracking in [
            TRACKING.replace("Normal", "Not synchronised"),
            TRACKING.replace("1000.0", "2000"),
            TRACKING.replace("0.002", "NaN"),
            TRACKING.replace("0.002", "1.0"),
            TRACKING.replace("0.002", "-1"),
            TRACKING.replace(",2,1000", ",0,1000"),
            TRACKING.replace("192.0.2.1", "192.0.2.2"),
        ] {
            assert!(chrony_marker(&clock(), "192.0.2.1", SOURCES, &tracking).is_err(), "{tracking}");
        }
        let old = Fake { wall: crate::clock::MAX_SYNC_AGE_MS + 1_000_001, boot: 10000 };
        assert!(chrony_marker(&old, "192.0.2.1", SOURCES, TRACKING).is_err());
    }
    #[test]
    fn public_chrony_default_and_timesyncd_bounds() {
        let public = chrony_marker(&clock(), "", SOURCES, TRACKING).unwrap();
        crate::clock::TimesyncMarker::new("/unused", true).evaluate(&public, clock().wall).unwrap();
        assert!(crate::clock::TimesyncMarker::new("/unused", false).evaluate(&public, clock().wall).is_err());
        let body = r#"{"type":"(uuuuittayttttbtt)","data":[[0,4,4,2,-20,1000,2000,[1,2,3,4],1000000000,1000000500,1000000600,1000001000,false,1,100]]}"#;
        let good = timesyncd_marker(&clock(), "yes", body.as_bytes()).unwrap();
        crate::clock::TimesyncMarker::new("/unused", true).evaluate(&good, clock().wall).unwrap();
        assert!(timesyncd_marker(&clock(), "no", body.as_bytes()).is_err());
        for (from, to) in [
            ("0,4,4,2", "3,4,4,2"),
            ("0,4,4,2", "0,4,4,0"),
            ("1000,2000", "1000,2000000"),
            ("false", "true"),
            ("false,1", "false,0"),
            ("[1,2,3,4]", "[1,2,3]"),
            ("1000001000", "2000001000"),
        ] {
            assert!(timesyncd_marker(&clock(), "yes", body.replace(from, to).as_bytes()).is_err());
        }
        assert!(timesyncd_marker(&Fake { wall: 999999, boot: 0 }, "yes", body.as_bytes()).is_err());
        assert!(
            timesyncd_marker(
                &Fake { wall: 1000001 + crate::clock::MAX_SYNC_AGE_MS + 1, boot: 0 },
                "yes",
                body.as_bytes()
            )
            .is_err()
        );
    }
    #[test]
    fn health_requires_completed_success_and_live_timer() {
        spud_response::denylist::enable_test_site();
        assert!(systemd_health(&clock(), "active\n", &service(9_000_000)).is_ok());
        for s in [
            service(0),
            service(4_999_000),
            service(11_000_000),
            service(9_000_000).replace("success", "exit-code"),
            service(9_000_000).replace("ExecMainCode=1", "ExecMainCode=2"),
            service(9_000_000).replace("ExecMainStatus=0", "ExecMainStatus=1"),
            format!("{}Result=success\n", service(9_000_000)),
        ] {
            assert!(systemd_health(&clock(), "active", &s).is_err());
        }
        assert!(systemd_health(&clock(), "inactive", &service(9_000_000)).is_err());
    }
    #[test]
    fn stale_boot_timestamp_cannot_be_rescued_by_wall_jump() {
        spud_response::denylist::enable_test_site();
        let c = Fake { wall: 0, boot: 16000 };
        assert!(systemd_health(&c, "active", &service(9_000_000)).is_err());
        let reboot = Fake { wall: 1_001_000, boot: 100 };
        assert!(systemd_health(&reboot, "active", &service(9_000_000)).is_err());
    }
    #[test]
    fn publication_replacement_and_revocation_in_user_mount_namespace() {
        spud_response::denylist::enable_test_site();
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if std::env::var_os("SG_SUPERVISION_PUBLICATION_CHILD").is_none() {
            let status = std::process::Command::new("/usr/bin/unshare")
                .args(["-Urnm"])
                .arg(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "supervision::adapter_tests::publication_replacement_and_revocation_in_user_mount_namespace",
                ])
                .env("SG_SUPERVISION_PUBLICATION_CHILD", "1")
                .env("SPUDGUARD_NETNS_TEST", "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        assert_eq!(nix::unistd::geteuid().as_raw(), 0);
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = dir.path().join("marker.json");
        publish(&path, || Ok(b"first".to_vec())).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.uid(), 0);
        assert_eq!(meta.mode() & 0o777, 0o644);
        assert_eq!(meta.nlink(), 1);
        std::fs::write(path.with_extension("pending"), b"interrupted").unwrap();
        publish(&path, || {
            assert_eq!(std::fs::read(&path).unwrap(), b"first");
            Ok(b"second".to_vec())
        })
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        assert!(!path.with_extension("pending").exists());
        assert!(publish(&path, || Err(Rejected::new("time_untrusted"))).is_err());
        assert!(!path.exists());
        // Refuse a writable publication directory before touching its contents.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(publish(&path, || Ok(b"unsafe".to_vec())).is_err());
        assert!(!path.exists());
    }
    #[test]
    fn loss_of_time_trust_does_not_gate_boot_deadline_cleanup() {
        spud_response::denylist::enable_test_site();
        let c = Fake { wall: 1, boot: 20000 };
        assert!(chrony_marker(&c, "192.0.2.1", SOURCES, TRACKING).is_err());
        let deadline = crate::guardian::Deadline { wall_ms: 100000, boot_ms: 20000, boot_id: "boot".into() };
        assert_eq!(
            crate::guardian::decide(
                spud_proto::types::LeaseMode::Lease,
                Some(&deadline),
                c.wall,
                c.boot,
                "boot",
                crate::guardian::Identity::Matches
            ),
            crate::guardian::Decision::Release
        );
    }
}
