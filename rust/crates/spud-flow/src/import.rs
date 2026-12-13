//! One-shot hand-over of what an older detector learned into this service's state file.
//!
//! The older detector keeps its learning in a plain JSON file (`started`, `device_started`,
//! `known_macs`, `admin_paths`) and, separately, a list of devices known from the network
//! controller. This module reads those two files strictly, checks every address with the same
//! acceptance test the service applies when it loads its own state, and writes the service's state
//! file through [`state_file::save_state`] (atomic, owner-only, envelope and digest). It opens no
//! socket and never starts the service.
//!
//! Guarantees: nothing is partly imported (any refusal happens before the first byte is written);
//! an existing state file is never replaced; no address, MAC or path from the files appears in a
//! returned code or in the summary, only counts.

use crate::detector::{DetectorState, MAX_LEARNED};
use crate::model::{format_mac, parse_mac};
use crate::service::ServiceConfig;
use crate::state_file::{self, MAX_STATE_FILE_BYTES, snapshot_accepts};
use serde::Deserialize;
use std::net::IpAddr;
use std::path::Path;

/// How far a learning start may lie in the future (clock differences between machines).
pub const FUTURE_TOLERANCE_SECS: f64 = 300.0;

/// The older detector's state file: exactly these four members.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OldState {
    started: f64,
    device_started: f64,
    known_macs: Vec<String>,
    admin_paths: Vec<(String, String, u16)>,
}

/// The older detector's list of devices known from the network controller. `source` is ignored.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KnownFile {
    client_macs: Vec<String>,
    unifi_device_macs: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    source: Option<String>,
}

/// What an import wrote, as counts and two flags. Holds no address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImportSummary {
    pub known_macs: usize,
    pub admin_paths: usize,
    /// The new-device learning period is already over.
    pub device_learning_done: bool,
    /// The administration-path learning period is already over.
    pub admin_learning_done: bool,
}

impl ImportSummary {
    /// The single line the program prints.
    pub fn line(&self) -> String {
        format!(
            "state_imported known_macs={} admin_paths={} device_learning_done={} admin_learning_done={}",
            self.known_macs, self.admin_paths, self.device_learning_done, self.admin_learning_done
        )
    }
}

/// Codes for one input file, so the two files are told apart.
struct Codes {
    oversized: &'static str,
    unreadable: &'static str,
    invalid: &'static str,
}

const STATE_CODES: Codes =
    Codes { oversized: "import_state_oversized", unreadable: "import_state_unreadable", invalid: "import_state_invalid" };
const KNOWN_CODES: Codes =
    Codes { oversized: "import_known_oversized", unreadable: "import_known_unreadable", invalid: "import_known_invalid" };

/// Read one input with the crate's bounded private reader and the strict parser.
fn read_strict<T: serde::de::DeserializeOwned>(path: &Path, codes: &Codes) -> Result<T, &'static str> {
    let bytes = spud_store::fs::read_private_file_bounded(path, MAX_STATE_FILE_BYTES, spud_store::fs::ModeRule::OwnerOnly)
        .map_err(|e| match e {
            spud_store::StoreError::TooLarge => codes.oversized,
            _ => codes.unreadable,
        })?;
    spud_proto::from_slice(&bytes, &spud_proto::strict::Limits::with_max_bytes(MAX_STATE_FILE_BYTES as usize))
        .map_err(|_| codes.invalid)
}

/// Import the older detector's state into the state file the configuration names.
///
/// `now_unix` is the save time written into the envelope and the reference for the learning flags.
/// The service must not be running: a running service saves its own state over the file.
pub fn import_state(
    cfg: &ServiceConfig,
    old_state: &Path,
    known_file: Option<&Path>,
    now_unix: u64,
) -> Result<ImportSummary, &'static str> {
    cfg.validate().map_err(|e| e.code())?;
    let target = cfg.state.as_deref().ok_or("import_no_state_configured")?;
    let detector_cfg = cfg.site.detector_config().map_err(|e| e.reason)?;

    let old: OldState = read_strict(old_state, &STATE_CODES)?;
    let known: Option<KnownFile> = match known_file {
        Some(path) => Some(read_strict(path, &KNOWN_CODES)?),
        None => None,
    };

    let old_snapshot = DetectorState {
        started: old.started,
        device_started: old.device_started,
        known_macs: old.known_macs,
        admin_paths: old.admin_paths,
    };
    if !snapshot_accepts(&old_snapshot) {
        return Err("import_state_rejected");
    }
    let now = now_unix as f64;
    if old_snapshot.started > now + FUTURE_TOLERANCE_SECS || old_snapshot.device_started > now + FUTURE_TOLERANCE_SECS {
        return Err("import_start_in_future");
    }

    // Store every MAC in the detector's own form (lowercase, colons), then merge the controller's.
    let mut macs: Vec<String> = Vec::new();
    for m in &old_snapshot.known_macs {
        macs.push(format_mac(&parse_mac(m).ok_or("import_state_rejected")?));
    }
    if let Some(known) = &known {
        for m in known.client_macs.iter().chain(known.unifi_device_macs.iter()) {
            macs.push(format_mac(&parse_mac(m).ok_or("import_known_rejected")?));
        }
    }
    macs.sort();
    macs.dedup();
    if macs.len() > MAX_LEARNED {
        return Err("import_over_cap");
    }
    let mut paths: Vec<(String, String, u16)> = Vec::new();
    for (s, d, p) in &old_snapshot.admin_paths {
        let s = s.parse::<IpAddr>().map_err(|_| "import_state_rejected")?.to_string();
        let d = d.parse::<IpAddr>().map_err(|_| "import_state_rejected")?.to_string();
        paths.push((s, d, *p));
    }
    paths.sort();
    paths.dedup();

    let snapshot = DetectorState {
        started: old_snapshot.started,
        device_started: old_snapshot.device_started,
        known_macs: macs,
        admin_paths: paths,
    };
    if !snapshot_accepts(&snapshot) {
        return Err("import_over_cap");
    }

    // Never replace a state file, including a dangling link; the operator moves it away first.
    if std::fs::symlink_metadata(target).is_ok() {
        return Err("import_state_exists");
    }
    state_file::save_state(target, &snapshot, now_unix).map_err(|e| e.code())?;
    Ok(ImportSummary {
        known_macs: snapshot.known_macs.len(),
        admin_paths: snapshot.admin_paths.len(),
        device_learning_done: now - snapshot.device_started >= detector_cfg.device_learn_seconds,
        admin_learning_done: now - snapshot.started >= detector_cfg.learn_seconds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detector::{Detector, DetectorFlow, FlowProto};
    use crate::state_file::{StateLoaded, load_state};
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    const NOW: u64 = 1_793_580_000;

    struct Fixture {
        dir: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
            Fixture { dir }
        }
        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }
        fn private(&self, name: &str, text: &str) -> PathBuf {
            let p = self.path(name);
            std::fs::write(&p, text).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            p
        }
        fn config(&self, with_state: bool) -> ServiceConfig {
            let mut v = json!({
                "flow": {"bind": "127.0.0.1:0", "allowed_exporters": ["192.0.2.0/24"], "listener_id": 1},
                "site": {"network": [{"cidr": "192.0.2.0/25", "name": "MAIN LAN"}], "admins": [], "gateway_mac_prefix": "02:00:5e:00:53"},
                "alerts": self.path("alerts.jsonl"),
                "health": self.path("health.json")
            });
            if with_state {
                v["state"] = json!(self.path("state.json"));
            }
            let p = self.private("flowd.json", &v.to_string());
            ServiceConfig::load(&p).unwrap()
        }
        fn old(&self, body: serde_json::Value) -> PathBuf {
            self.private("old.json", &body.to_string())
        }
        /// Every refusal leaves the state path and its directory exactly as they were.
        fn assert_untouched(&self) {
            assert!(!self.path("state.json").exists());
            let names: Vec<_> = std::fs::read_dir(self.dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert!(names.iter().all(|n| !n.contains(".tmp-")), "{names:?}");
        }
    }

    fn good(started: f64, device_started: f64) -> serde_json::Value {
        json!({
            "started": started,
            "device_started": device_started,
            "known_macs": ["02:00:5E:10:53:0A", "02:00:5e:10:53:0b", "02:00:5e:10:53:0a"],
            "admin_paths": [["192.0.2.10", "198.51.100.5", 22]]
        })
    }

    fn mac(i: usize) -> String {
        format!("02:00:5e:10:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff)
    }

    #[test]
    fn import_is_loaded_by_the_service_and_keeps_start_times() {
        let f = Fixture::new();
        let cfg = f.config(true);
        let old = f.old(good(NOW as f64 - 200_000.0, NOW as f64 - 90_000.0));
        let known = f.private(
            "known.json",
            &json!({"client_macs": ["02:00:5E:10:53:20"], "unifi_device_macs": ["02:00:5e:10:53:0b", "02:00:5e:10:53:21"], "source": "x"})
                .to_string(),
        );
        let s = import_state(&cfg, &old, Some(&known), NOW).unwrap();
        assert_eq!(
            s,
            ImportSummary { known_macs: 4, admin_paths: 1, device_learning_done: true, admin_learning_done: true }
        );
        assert_eq!(
            s.line(),
            "state_imported known_macs=4 admin_paths=1 device_learning_done=true admin_learning_done=true"
        );
        let state = f.path("state.json");
        assert_eq!(std::fs::metadata(&state).unwrap().permissions().mode() & 0o777, 0o600);
        let out = load_state(&state, cfg.state_max_age_secs, NOW + 5);
        assert_eq!(out.loaded, StateLoaded::Loaded);
        assert_eq!(out.saved_at_unix, Some(NOW));
        let snap = out.snapshot.unwrap();
        assert_eq!(snap.started, NOW as f64 - 200_000.0);
        assert_eq!(snap.device_started, NOW as f64 - 90_000.0);
        assert_eq!(
            snap.known_macs,
            ["02:00:5e:10:53:0a", "02:00:5e:10:53:0b", "02:00:5e:10:53:20", "02:00:5e:10:53:21"]
        );
        assert_eq!(snap.admin_paths, [("192.0.2.10".to_owned(), "198.51.100.5".to_owned(), 22)]);

        // The detector started from it knows these devices and flags another one.
        let dcfg = cfg.site.detector_config().unwrap();
        let mut det = Detector::new(dcfg, std::iter::empty::<&str>(), (NOW + 5) as f64, Some(snap));
        let flow = |m: [u8; 6]| DetectorFlow {
            src: "192.0.2.77".parse().unwrap(),
            dst: "192.0.2.78".parse().unwrap(),
            dst_port: 443,
            bytes: 10,
            proto: FlowProto::Tcp,
            src_mac: m,
            sampling_rate: 1,
        };
        assert!(det.observe(&flow([2, 0, 0x5e, 0x10, 0x53, 0x20]), (NOW + 5) as f64).is_empty());
        assert!(det.observe(&flow([2, 0, 0x5e, 0x10, 0x53, 0x0a]), (NOW + 5) as f64).is_empty());
        assert_eq!(det.observe(&flow([2, 0, 0x5e, 0x10, 0x53, 0x99]), (NOW + 5) as f64).len(), 1);
    }

    #[test]
    fn learning_flags_follow_the_start_times() {
        let f = Fixture::new();
        let cfg = f.config(true);
        let old = f.old(good(NOW as f64 - 100.0, NOW as f64 - 100.0));
        let s = import_state(&cfg, &old, None, NOW).unwrap();
        assert!(!s.device_learning_done && !s.admin_learning_done);
        assert_eq!(s.known_macs, 2);
    }

    fn refused(f: &Fixture, old: serde_json::Value, known: Option<serde_json::Value>) -> &'static str {
        let cfg = f.config(true);
        let old = f.old(old);
        let known = known.map(|k| f.private("known.json", &k.to_string()));
        let code = import_state(&cfg, &old, known.as_deref(), NOW).unwrap_err();
        f.assert_untouched();
        code
    }

    #[test]
    fn each_bad_old_state_is_refused_with_its_code_and_writes_nothing() {
        let t = NOW as f64 - 10.0;
        let cases: Vec<(serde_json::Value, &str)> = vec![
            (json!({"started": t, "device_started": t, "known_macs": [], "admin_paths": [], "extra": 1}), "import_state_invalid"),
            (json!({"started": t, "device_started": t, "known_macs": []}), "import_state_invalid"),
            (json!({"started": "1", "device_started": t, "known_macs": [], "admin_paths": []}), "import_state_invalid"),
            (json!({"started": t, "device_started": t, "known_macs": [5], "admin_paths": []}), "import_state_invalid"),
            (json!({"started": t, "device_started": t, "known_macs": [], "admin_paths": [["192.0.2.1", "192.0.2.2", 70000]]}), "import_state_invalid"),
            (json!({"started": t, "device_started": t, "known_macs": ["02:00:5e:10:53"], "admin_paths": []}), "import_state_rejected"),
            (json!({"started": t, "device_started": t, "known_macs": ["00-00-5e-00-53-01"], "admin_paths": []}), "import_state_rejected"),
            (json!({"started": t, "device_started": t, "known_macs": [], "admin_paths": [["not-an-address", "192.0.2.2", 22]]}), "import_state_rejected"),
            (json!({"started": t, "device_started": t, "known_macs": [], "admin_paths": [["192.0.2.1", "192.0.2", 22]]}), "import_state_rejected"),
            (json!({"started": NOW as f64 + 100_000.0, "device_started": t, "known_macs": [], "admin_paths": []}), "import_start_in_future"),
            (json!({"started": t, "device_started": NOW as f64 + 100_000.0, "known_macs": [], "admin_paths": []}), "import_start_in_future"),
            (json!([]), "import_state_invalid"),
        ];
        for (body, code) in cases {
            let f = Fixture::new();
            assert_eq!(refused(&f, body.clone(), None), code, "{body}");
        }
        // Duplicate members are refused by the strict reader.
        let f = Fixture::new();
        let cfg = f.config(true);
        let dup = f.private(
            "old.json",
            r#"{"started":1,"started":2,"device_started":1,"known_macs":[],"admin_paths":[]}"#,
        );
        assert_eq!(import_state(&cfg, &dup, None, NOW).unwrap_err(), "import_state_invalid");
        f.assert_untouched();
    }

    #[test]
    fn a_start_time_slightly_ahead_is_tolerated_but_not_a_non_finite_one() {
        let f = Fixture::new();
        let cfg = f.config(true);
        let old = f.old(good(NOW as f64 + 60.0, NOW as f64 + 60.0));
        assert!(import_state(&cfg, &old, None, NOW).is_ok());
        let f = Fixture::new();
        let cfg = f.config(true);
        let old = f.private("old.json", r#"{"started":1e999,"device_started":1,"known_macs":[],"admin_paths":[]}"#);
        assert!(import_state(&cfg, &old, None, NOW).is_err());
        f.assert_untouched();
    }

    #[test]
    fn caps_hold_for_each_list_and_for_the_union() {
        let t = NOW as f64 - 10.0;
        let over: Vec<String> = (0..=MAX_LEARNED).map(mac).collect();
        let f = Fixture::new();
        let body = json!({"started": t, "device_started": t, "known_macs": over, "admin_paths": []});
        assert_eq!(refused(&f, body, None), "import_state_rejected");

        let paths: Vec<_> = (0..=MAX_LEARNED).map(|i| json!(["192.0.2.1", "198.51.100.1", i % 60000])).collect();
        let f = Fixture::new();
        let body = json!({"started": t, "device_started": t, "known_macs": [], "admin_paths": paths});
        assert_eq!(refused(&f, body, None), "import_state_rejected");

        // Union over the cap: neither list is, together they are.
        let f = Fixture::new();
        let a: Vec<String> = (0..15_000).map(mac).collect();
        let b: Vec<String> = (15_000..21_000).map(mac).collect();
        let body = json!({"started": t, "device_started": t, "known_macs": a, "admin_paths": []});
        let known = json!({"client_macs": b, "unifi_device_macs": []});
        assert_eq!(refused(&f, body, Some(known)), "import_over_cap");

        // Exactly the cap is accepted, and overlap does not count twice.
        let f = Fixture::new();
        let cfg = f.config(true);
        let a: Vec<String> = (0..15_000).map(mac).collect();
        let b: Vec<String> = (10_000..MAX_LEARNED).map(mac).collect();
        let old = f.old(json!({"started": t, "device_started": t, "known_macs": a, "admin_paths": []}));
        let known = f.private("known.json", &json!({"client_macs": b, "unifi_device_macs": []}).to_string());
        assert_eq!(import_state(&cfg, &old, Some(&known), NOW).unwrap().known_macs, MAX_LEARNED);
    }

    #[test]
    fn a_bad_known_devices_file_is_refused() {
        let t = NOW as f64 - 10.0;
        let ok = || json!({"started": t, "device_started": t, "known_macs": [], "admin_paths": []});
        for (known, code) in [
            (json!({"client_macs": ["zz:00:5e:00:53:01"], "unifi_device_macs": []}), "import_known_rejected"),
            (json!({"client_macs": [], "unifi_device_macs": ["02:00:5e:10:53"]}), "import_known_rejected"),
            (json!({"client_macs": [], "unifi_device_macs": [], "other": 1}), "import_known_invalid"),
            (json!({"client_macs": []}), "import_known_invalid"),
            (json!({"client_macs": "x", "unifi_device_macs": []}), "import_known_invalid"),
            (json!({"client_macs": [], "unifi_device_macs": [], "source": 4}), "import_known_invalid"),
        ] {
            let f = Fixture::new();
            assert_eq!(refused(&f, ok(), Some(known.clone())), code, "{known}");
        }
    }

    #[test]
    fn unreadable_oversized_and_linked_inputs_are_refused() {
        let f = Fixture::new();
        let cfg = f.config(true);
        let missing = f.path("missing.json");
        assert_eq!(import_state(&cfg, &missing, None, NOW).unwrap_err(), "import_state_unreadable");

        let big = f.private("big.json", "");
        std::fs::OpenOptions::new().write(true).open(&big).unwrap().set_len(MAX_STATE_FILE_BYTES + 1).unwrap();
        assert_eq!(import_state(&cfg, &big, None, NOW).unwrap_err(), "import_state_oversized");

        let real = f.private("real.json", &good(1.0, 1.0).to_string());
        let link = f.path("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(import_state(&cfg, &link, None, NOW).unwrap_err(), "import_state_unreadable");

        let wide = f.old(good(1.0, 1.0));
        std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(import_state(&cfg, &wide, None, NOW).unwrap_err(), "import_state_unreadable");

        let known_link = f.path("known-link.json");
        std::os::unix::fs::symlink(&real, &known_link).unwrap();
        assert_eq!(import_state(&cfg, &real, Some(&known_link), NOW).unwrap_err(), "import_known_unreadable");
        assert_eq!(import_state(&cfg, &real, Some(&big), NOW).unwrap_err(), "import_known_oversized");
        f.assert_untouched();
    }

    #[test]
    fn an_existing_state_file_is_never_replaced() {
        let f = Fixture::new();
        let cfg = f.config(true);
        let old = f.old(good(1.0, 1.0));
        let existing = f.private("state.json", "keep me");
        assert_eq!(import_state(&cfg, &old, None, NOW).unwrap_err(), "import_state_exists");
        assert_eq!(std::fs::read_to_string(&existing).unwrap(), "keep me");
        std::fs::remove_file(&existing).unwrap();
        std::os::unix::fs::symlink(f.path("nowhere"), f.path("state.json")).unwrap();
        assert_eq!(import_state(&cfg, &old, None, NOW).unwrap_err(), "import_state_exists");
        assert!(!f.path("nowhere").exists());
    }

    #[test]
    fn no_state_path_in_the_configuration_is_refused() {
        let f = Fixture::new();
        let cfg = f.config(false);
        let old = f.old(good(1.0, 1.0));
        assert_eq!(import_state(&cfg, &old, None, NOW).unwrap_err(), "import_no_state_configured");
        f.assert_untouched();
    }
}
