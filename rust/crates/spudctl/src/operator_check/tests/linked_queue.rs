//! A made-up work queue whose cases share facts, for the unit tests and the command-line tests.
//! Every name and address in it is invented.
use rusqlite::{Connection, params};
use spud_proto::{Value, canonical, digest};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub fn case(n: u32) -> String {
    format!("evt-{n:064x}")
}

/// In `dir`: cases 1 and 2, a minute apart, share an address, an asset and a rule. 3 shares
/// nothing. 4 has no asset, as only a Wazuh alert has one. 5 was archived.
pub fn queue(dir: &Path) -> PathBuf {
    let path = dir.join("queue.sqlite");
    let db = Connection::open(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    db.execute_batch(
        "CREATE TABLE events(id TEXT PRIMARY KEY,body TEXT NOT NULL,body_digest TEXT NOT NULL,created REAL NOT NULL,
             state TEXT NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,result TEXT);
         CREATE TABLE archived_events(id TEXT PRIMARY KEY,body_digest TEXT NOT NULL,archived REAL NOT NULL);",
    )
    .unwrap();
    for (n, ip, agent, rule, at) in [
        (1, "192.0.2.10", Some("001"), "5712", 5_000),
        (2, "192.0.2.10", Some("001"), "5712", 5_060),
        (3, "198.51.100.7", Some("002"), "203", 90_000),
        (4, "203.0.113.4", None, "77", 200_000),
    ] {
        let mut event = spud_proto::map_of([
            ("event_id", Value::from(case(n))),
            ("src_ip", Value::from(ip)),
            ("signature_id", Value::from(rule)),
            ("observed_at", Value::from(at)),
            ("detector_severity", Value::from("high")),
        ]);
        if let Some(agent) = agent {
            let claims = [("manager_name_claim", "manager-a"), ("agent_id_claim", agent)];
            event.insert("source_metadata".into(), Value::Object(spud_proto::map_of(claims)));
        }
        let event = Value::Object(event);
        db.execute(
            "INSERT INTO events(id,body,body_digest,created,state) VALUES(?1,?2,?3,1000,'needs_review')",
            params![case(n), canonical::to_string(&event), digest::digest_value(&event).as_str()],
        )
        .unwrap();
    }
    db.execute("INSERT INTO archived_events VALUES(?1,'x',1000)", [case(5)]).unwrap();
    path
}
