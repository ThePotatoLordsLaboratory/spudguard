//! Nothing new by default: a sensor configured without any of the box's settings, on fixed
//! inputs, fixed paths and a fixed clock, produces the same bytes as the build before the box
//! (HEAD 61be1c82): the same records in its spool, byte for byte, the same HELLO, and the same
//! tables in its state. The digest below was taken from that build by running this same file
//! there (it uses only what both builds have); `SPUD_DEFAULT_BYTES_OUT=<file>` writes the
//! normalized dump the digest is taken over, to compare by eye.
//!
//! The settings name the account the log belongs to, which has to be the one running the test,
//! and the records carry the settings file's digest. That digest is checked to be the one of
//! this run's settings, and then stands in the dump as the one the build before had. HELLO's
//! `agent_version` is treated the same way: checked to be this crate's version, then replaced.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
use spud_agent::{
    spool::SpoolSink,
    supervisor::{Cancellation, Config, Supervisor},
};
use std::{os::unix::fs::PermissionsExt, path::Path};

/// Fixed, so the configuration's digest (and every record that names it) is the same in every
/// run. The build sandbox gives each run its own `/tmp`.
const ROOT: &str = "/tmp/spud-default-bytes-fixture";

/// The digest of the dump from HEAD 61be1c82, the build before the box.
const HEAD_DIGEST: &str = "019ecaf3a785b50e016230eb975dadd6c3656b1274bbd9ea194f87ff969bf4a0";

/// The account the digest was taken under.
const HEAD_UID: u32 = 1000;

/// The package version the build before had.
const HEAD_VERSION: &str = "0.1.0";

/// The settings, for a log that belongs to `uid`.
fn settings(state: &Path, log: &Path, uid: u32) -> String {
    format!(
        "state_dir={state:?}\ndevice='{}'\nepoch=1\npolicy_digest='{}'\n[[sources]]\nid='log'\nkind='tail'\npath={log:?}\nexpected_uid={uid}\nfrom_start=true\n",
        "01".repeat(32),
        "02".repeat(32),
    )
}

fn private(p: &Path) {
    std::fs::create_dir_all(p).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
}

fn file(p: &Path, b: &[u8]) {
    std::fs::write(p, b).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn append(p: &Path, b: &[u8]) {
    use std::io::Write;
    std::fs::OpenOptions::new().append(true).open(p).unwrap().write_all(b).unwrap();
}

/// Members whose value depends on the machine or the run rather than on the build: the input
/// file's identity, and this process's own measurements. Replaced by their kind, so a change of
/// shape still shows.
/// `event_id` and `cursor` are digests over the data, so they follow the inode; the spool's byte
/// totals in health follow the number of digits of the inode in each stored record.
const VOLATILE: [&str; 5] = ["inode", "event_id", "cursor", "backlog_bytes", "spool_bytes"];

/// The sensor's own load, in every health record since Wave 26C ([`spud_agent::self_load`]):
/// its resident memory always, its processor use once a reading has an earlier one far enough
/// back. Both are measurements of this process, so they differ from run to run, and the build
/// before had neither member: each is checked to be a whole number and then left out, so every
/// other byte is still compared. (The load never costs a health record another member, so the
/// record without it is the one the build before wrote.)
const OWN_LOAD: [&str; 2] = ["rss_bytes", "cpu_millicores"];

/// Take the load out of a stored health record; whether it carried its memory figure.
fn strip_own_load(v: &mut spud_proto::Value) -> bool {
    let data = v
        .as_object_mut()
        .and_then(|r| r.get_mut("body"))
        .and_then(spud_proto::Value::as_object_mut)
        .and_then(|b| b.get_mut("data"))
        .and_then(spud_proto::Value::as_object_mut)
        .expect("a health record has data");
    let mut memory = false;
    for key in OWN_LOAD {
        if let Some(x) = data.remove(key) {
            assert!(x.as_u64().is_some(), "{key} is a whole number: {x:?}");
            memory |= key == "rss_bytes";
        }
    }
    memory
}

fn normalize(v: &mut spud_proto::Value) {
    match v {
        spud_proto::Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                // The input file system's device number (a number; a device id is a string).
                let fs_device = k == "device" && x.as_u64().is_some();
                if VOLATILE.contains(&k.as_str()) || fs_device {
                    *x = spud_proto::Value::from("volatile");
                } else {
                    normalize(x);
                }
            }
        }
        spud_proto::Value::Array(a) => a.iter_mut().for_each(normalize),
        _ => {}
    }
}

#[test]
fn a_sensor_without_the_new_settings_writes_what_the_build_before_did() {
    let root = Path::new(ROOT);
    let _ = std::fs::remove_dir_all(root);
    private(root);
    let state = root.join("state");
    let inputs = root.join("inputs");
    private(&state);
    private(&inputs);
    let log = inputs.join("log");
    file(&log, b"first line\nsecond line\n");
    let cfg = root.join("agent.toml");
    let written = settings(&state, &log, spud_store::fs::current_uid());
    file(&cfg, written.as_bytes());
    let c = Config::load(&cfg).unwrap();
    let digest_of = |text: &str| spud_proto::digest::sha256_hex(text.as_bytes()).as_str().to_owned();
    let (this_run, at_head) = (digest_of(&written), digest_of(&settings(&state, &log, HEAD_UID)));
    assert_eq!(c.config_sha256, this_run);
    let t0: i64 = 1_700_000_000_000;
    let mut s = Supervisor::open(c, t0, Default::default()).unwrap();
    let mut now = t0;
    for step in 0..4 {
        s.tick(now, &Cancellation::default()).unwrap();
        append(&log, format!("line at step {step}\n").as_bytes());
        // Past a heartbeat each step; past a rich health record on the last.
        now += if step == 2 { 900_001 } else { 61_000 };
    }
    s.tick(now, &Cancellation::default()).unwrap();

    let mut dump = String::new();
    {
        let mut st = s.db().prepare("SELECT seq, source, lane, body FROM spool ORDER BY seq").unwrap();
        let rows = st
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, Vec<u8>>(3)?)))
            .unwrap();
        for row in rows {
            let (seq, source, lane, body) = row.unwrap();
            let mut v = spud_proto::strict::parse(&body, &spud_proto::strict::Limits::EVENT).unwrap();
            if source == "health" {
                assert!(strip_own_load(&mut v), "a health record without the sensor's memory (seq {seq})");
            }
            normalize(&mut v);
            dump.push_str(&format!("spool {seq} {source} {lane} {}\n", spud_proto::canonical::to_string(&v)));
        }
    }
    {
        let mut st = s.db().prepare("SELECT type, name, sql FROM sqlite_master ORDER BY type, name").unwrap();
        let rows =
            st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?))).unwrap();
        for row in rows {
            let (ty, name, sql) = row.unwrap();
            dump.push_str(&format!("schema {ty} {name} {}\n", sql.unwrap_or_default()));
        }
    }
    let mut names: Vec<String> =
        std::fs::read_dir(&state).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    dump.push_str(&format!("files {names:?}\n"));
    let device = spud_wire::ids::DeviceId::parse(&"01".repeat(32)).unwrap();
    let spool = SpoolSink::new(s.db(), device, 1, spud_proto::digest::Sha256Hex::parse(&"02".repeat(32)).unwrap(), Default::default()).unwrap();
    let hello = spool.hello("boot-1", 1, Default::default()).unwrap();
    let bytes = spud_wire::msg::Message::Hello(hello).encode().unwrap();
    dump.push_str(&format!("hello {}\n", String::from_utf8_lossy(&bytes)));

    // Two values may differ: the settings' digest, between accounts, and the sensor's version,
    // between releases. Every other byte is compared as it is.
    assert!(dump.contains(&this_run), "no record names the settings it was made under");
    assert!(this_run == at_head || !dump.contains(&at_head), "a record names settings that were not used");
    let dump = dump.replace(&this_run, &at_head);
    let names_version = |v: &str| format!("\"agent_version\":\"{v}\"");
    let this_version = names_version(env!("CARGO_PKG_VERSION"));
    assert_eq!(dump.matches(&this_version).count(), 1, "HELLO does not name this crate's version, once");
    assert_eq!(dump.matches("\"agent_version\":").count(), 1, "another record names a sensor version");
    let dump = dump.replace(&this_version, &names_version(HEAD_VERSION));

    if let Some(out) = std::env::var_os("SPUD_DEFAULT_BYTES_OUT") {
        std::fs::write(out, &dump).unwrap();
    }
    let digest = spud_proto::digest::sha256_hex(dump.as_bytes());
    eprintln!("default bytes digest {digest}");
    assert_eq!(digest.as_str(), HEAD_DIGEST, "a sensor without the new settings differs from the build before");
}
