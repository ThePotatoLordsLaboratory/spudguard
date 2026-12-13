//! The health records with the recovery members (`fault_recovered`, `latch_recovered`) still
//! have the shape an older manager reads. The manager's reader is
//! `spudd::agent_watch::parse_health` and `parse_detail` (unchanged by those members);
//! this crate may not depend on `spudd`, so [`manager_reads`] restates
//! the rules it applies, each with the line it comes from:
//!
//! 1. `fault_latched` is a boolean and `latched_conditions` is absent (else the whole record
//!    is refused).
//! 2. `rich` is absent or a boolean; `sources` and `sources_omitted` only in a rich record,
//!    `sources` an array of at most 64 arrays whose first two members are non-empty strings of
//!    at most 256 bytes; `sources_omitted` a whole number of at most 64.
//! 3. The fault detail (else it is counted malformed and dropped): `latched_count` a whole
//!    number of at most 256; `latch_last_ms` null or a time (0 to 253402300799999);
//!    `latches_retired` a whole number; `latches` and `latch_history` only in a rich record, at
//!    most 8 and 4 entries, each exactly FIVE members `[code, first, last, seen, mark]`: a
//!    non-empty code of at most 64 bytes, two times, a count, and the quiet seconds (at most
//!    999999999) or, retired, a time. A sixth member makes the entry, and so the whole detail,
//!    malformed: that is why `recovered` is not put in the entries.
//! 4. Every member is read by name; a member it does not name is not read at all (the record's
//!    `data` is an object looked up key by key), so `fault_recovered` and `latch_recovered` are
//!    passed over by it. The same holds for `fim_loss_causes`, `fim_loss_roots` and
//!    `fim_loss_last`.
//! 5. The file-watch members it does read (`fim_loss`, `agent_watch.rs:452`): `fim_loss_recovered`
//!    and `fim_loss_unrecovered` whole numbers (else that part is not read), the `_ms` members
//!    times or null. Unchanged here, and none of the new names is among them.
//!
//! 6. The envelope: the manager decodes the stored record (`agent_feed::decode_record`, with its
//!    `record_limits`: 16 KiB, depth 16, 4096 items, 16384 values, no floats) as a wire
//!    `EventRecord` whose `source` is `health`, whose body's `source` is `health` and whose
//!    body's `data` is an object. Here the record goes through the real spool and is decoded
//!    from the spool's stored bytes the same way.
//! 7. The members it reads on their own (each read apart; a wrong shape drops that member
//!    only): `journal_native` an object of at most 32 whole numbers; `fim_watch_holes` an
//!    object of at most 16 whole numbers (at most 1,000,000); `fim_reader.state` a string;
//!    `fim_watch_hole_list` at most 64 rows `[root id (1 to 24 of A-Za-z0-9_-), folder (null
//!    or 1 to 1024 bytes), reason]` with an optional fourth member `true`/`false`, and
//!    `fim_watch_hole_list_rest` a whole number of at most 1,000,000.
//!
//! Size: a short record at most 1024 bytes, a rich one at most 4096 (the gateway's limits).
#![forbid(unsafe_code)]
use spud_agent::{
    event::{EventSink, MemorySink},
    health,
    spool::{Limits, SpoolSink},
    state,
};
use spud_wire::{ids::DeviceId, msg::EventRecord};
use spud_proto::Value;

const MAX_TIME_MS: i64 = 253_402_300_799_999;

fn time(v: &Value) -> bool {
    v.as_i64().is_some_and(|t| (0..=MAX_TIME_MS).contains(&t))
}
fn whole(v: &Value, max: u64) -> bool {
    v.as_u64().is_some_and(|n| n <= max)
}
fn entry(v: &Value, retired: bool) -> Result<(), String> {
    let Value::Array(cells) = v else { return Err("entry not an array".into()) };
    let [code, first, last, seen, mark] = cells.as_slice() else {
        return Err(format!("entry of {} members", cells.len()));
    };
    let code_ok = code.as_str().is_some_and(|c| !c.is_empty() && c.len() <= 64);
    let mark_ok = if retired { time(mark) } else { whole(mark, 999_999_999) };
    if code_ok && time(first) && time(last) && whole(seen, i64::MAX as u64) && mark_ok {
        Ok(())
    } else {
        Err(format!("entry {v:?}"))
    }
}
/// The running manager's rules (module text). `Ok` when it reads the record and its detail.
fn manager_reads(data: &Value) -> Result<(), String> {
    let Value::Object(m) = data else { return Err("data".into()) };
    match (m.get("fault_latched"), m.get("latched_conditions")) {
        (Some(Value::Bool(_)), None) => {}
        _ => return Err("rule 1".into()),
    }
    let rich = match m.get("rich") {
        None => false,
        Some(Value::Bool(r)) => *r,
        _ => return Err("rule 2: rich".into()),
    };
    match (rich, m.get("sources_omitted")) {
        (_, None) => {}
        (true, Some(v)) if whole(v, 64) => {}
        _ => return Err("rule 2: sources_omitted".into()),
    }
    match (rich, m.get("sources")) {
        (false, None) => {}
        (true, Some(Value::Array(rows))) if rows.len() <= 64 => {
            for row in rows {
                let Value::Array(cells) = row else { return Err("rule 2: source row".into()) };
                let ok = |i: usize| cells.get(i).and_then(Value::as_str).is_some_and(|s| !s.is_empty() && s.len() <= 256);
                if !(ok(0) && ok(1)) {
                    return Err("rule 2: source id or status".into());
                }
            }
        }
        _ => return Err("rule 2: sources".into()),
    }
    let n = m.get("latched_count").ok_or("rule 3: latched_count")?;
    if !whole(n, 256) {
        return Err("rule 3: latched_count".into());
    }
    match m.get("latch_last_ms").ok_or("rule 3: latch_last_ms")? {
        Value::Null => {}
        v if time(v) => {}
        _ => return Err("rule 3: latch_last_ms".into()),
    }
    if !whole(m.get("latches_retired").ok_or("rule 3: latches_retired")?, i64::MAX as u64) {
        return Err("rule 3: latches_retired".into());
    }
    let listed = m.get("latches").is_some() || m.get("latch_history").is_some();
    if listed && !rich {
        return Err("rule 3: lists in a short record".into());
    }
    for (key, max, retired) in [("latches", 8, false), ("latch_history", 4, true)] {
        match m.get(key) {
            None => {}
            Some(Value::Array(rows)) if rows.len() <= max => {
                for r in rows {
                    entry(r, retired)?;
                }
            }
            Some(_) => return Err(format!("rule 3: {key}")),
        }
    }
    if rich {
        for k in ["fim_loss_recovered", "fim_loss_unrecovered"] {
            if !m.get(k).is_some_and(|v| whole(v, i64::MAX as u64)) {
                return Err(format!("rule 5: {k}"));
            }
        }
    }
    let object_of_whole = |key: &str, max_members: usize, max: u64| match m.get(key) {
        None => Ok(()),
        Some(Value::Object(o)) if o.len() <= max_members && o.values().all(|v| whole(v, max)) => Ok(()),
        Some(_) => Err(format!("rule 7: {key}")),
    };
    object_of_whole("journal_native", 32, i64::MAX as u64)?;
    object_of_whole("fim_watch_holes", 16, 1_000_000)?;
    if let Some(r) = m.get("fim_reader")
        && r.get("state").and_then(Value::as_str).is_none()
    {
        return Err("rule 7: fim_reader".into());
    }
    if let Some(list) = m.get("fim_watch_hole_list") {
        let Value::Array(rows) = list else { return Err("rule 7: hole list".into()) };
        if rows.len() > 64 {
            return Err("rule 7: hole list length".into());
        }
        for row in rows {
            let cells = row.as_array().map(Vec::as_slice).unwrap_or_default();
            let root = cells.first().and_then(Value::as_str).is_some_and(|r| {
                (1..=24).contains(&r.len()) && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            });
            let folder = match cells.get(1) {
                Some(Value::Null) => true,
                Some(Value::String(f)) => !f.is_empty() && f.len() <= 1024,
                _ => false,
            };
            let reason = cells.get(2).and_then(Value::as_str).is_some();
            let tail = cells.len() == 3 || (cells.len() == 4 && matches!(cells.get(3), Some(Value::Bool(_))));
            if !(root && folder && reason && tail) {
                return Err(format!("rule 7: hole row {row:?}"));
            }
        }
        if !m.get("fim_watch_hole_list_rest").is_none_or(|v| whole(v, 1_000_000)) {
            return Err("rule 7: hole list rest".into());
        }
    }
    Ok(())
}

/// One record built and admitted to the real spool, then decoded from the spool's stored
/// bytes as the manager decodes a stored record (rule 6): its `data`, and its size as sent.
fn body(db: &spud_store::Db, rich: bool, now: i64) -> (Value, usize) {
    let policy = spud_proto::digest::sha256_hex(b"policy");
    let mut spool = SpoolSink::new(db, DeviceId::from_bytes([1; 32]), 1, policy, Limits::default()).unwrap();
    let mut built = MemorySink::with_capacity(1 << 20);
    // Built on the state as it is and rolled back, so every record of the test reads the same
    // state (an admitted record is itself evidence that health records are admitted again);
    // the same event is then admitted to the spool, which stores it as it would be sent.
    db.execute_batch("BEGIN").unwrap();
    health::runtime_report(db, &mut built, now, rich, &"03".repeat(32)).unwrap();
    db.execute_batch("ROLLBACK").unwrap();
    let event = built.events.pop().unwrap();
    spool.admit(std::slice::from_ref(&event)).unwrap();
    let stored: Vec<u8> = db.query_row("SELECT body FROM spool ORDER BY seq DESC LIMIT 1", [], |r| r.get(0)).unwrap();
    let limits = spud_proto::strict::Limits {
        max_bytes: spud_wire::limits::MAX_EVENT_BYTES,
        max_depth: 16,
        max_string_bytes: spud_wire::limits::MAX_EVENT_BYTES,
        max_container_items: 4096,
        max_total_values: 16_384,
        allow_floats: false,
    };
    let record: EventRecord = spud_proto::from_slice(&stored, &limits).expect("rule 6: the stored record decodes");
    assert_eq!(record.source, "health", "rule 6");
    assert_eq!(record.body.get("source").and_then(Value::as_str), Some("health"), "rule 6");
    let data = record.body.get("data").cloned().expect("rule 6: data");
    assert!(matches!(data, Value::Object(_)), "rule 6");
    (data, event.encoded().len())
}

/// Every condition the sensor latches, recovered or not, in both records: read by the
/// running manager's rules, the new members beside the lists, never inside an entry.
#[test]
fn records_with_recovery_members_keep_the_shape_the_running_manager_reads() {
    let dir = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .unwrap();
    let db = state::open_state(dir.path(), 1).unwrap();
    db.execute_batch(
        "CREATE TABLE endpoint_sources(id TEXT PRIMARY KEY,binding TEXT NOT NULL,next_ms INTEGER NOT NULL DEFAULT 0,
            backoff_ms INTEGER NOT NULL DEFAULT 1000,status TEXT NOT NULL DEFAULT 'new',progress INTEGER NOT NULL DEFAULT 0);
         INSERT INTO endpoint_sources(id,binding,status) VALUES('journal','NativeJournal|x','ok');
         CREATE TABLE endpoint_schedule(id INTEGER PRIMARY KEY CHECK(id=1),turn INTEGER NOT NULL,last_ms INTEGER NOT NULL);
         INSERT INTO endpoint_schedule VALUES(1,0,0);",
    )
    .unwrap();
    // The members of rule 7 present: holes (one named, with a folder), the reader's state, a
    // native journal counter.
    db.execute_batch(
        "INSERT INTO fim_watch_holes VALUES('root-a',CAST('sub/folder' AS BLOB),'fim_watch_failed',1),('root-b',x'','absent',1);
         INSERT INTO fim_reader_state(id,status,code,written_ms,checked_ms,roots,omitted) VALUES(1,'ok',NULL,1,2,1,0);",
    )
    .unwrap();
    state::bump(&db, "journal_native_bad_entries", 3).unwrap();
    let now = 1_800_000_000_000;
    // Nothing latched: no `fault_recovered`.
    for rich in [false, true] {
        let (data, _) = body(&db, rich, now);
        manager_reads(&data).unwrap();
        assert_eq!(data.get("fault_recovered"), None);
    }
    let kinds = [
        "audit_incomplete",
        "audit_retirement_incomplete",
        "fim_loss",
        "fim_reader",
        "health_incomplete",
        "journal_loss",
        "scheduling_clock_uncertain",
        "source_incomplete",
        "source_loss",
        "uplink_incomplete",
    ];
    for (i, k) in kinds.iter().enumerate() {
        state::latch(&db, k, now - 60_000 + i as i64).unwrap();
    }
    // Three have recovered (a later turn was saved; no source is failing), the rest not.
    db.execute("UPDATE endpoint_schedule SET last_ms=?1", [now]).unwrap();
    // A turn that began after the faults, as the supervisor stamps it.
    state::note_evidence(&db, "evidence_turn", state::order_now(&db).unwrap()).unwrap();
    let (short, len) = body(&db, false, now);
    manager_reads(&short).unwrap();
    assert!(len <= 1024, "{len}");
    assert_eq!(short.get("fault_recovered"), Some(&Value::Bool(false)));
    assert_eq!(short.get("latch_recovered"), None, "the short record names none");
    let (rich, len) = body(&db, true, now);
    manager_reads(&rich).unwrap();
    assert!(len <= 4096, "{len}");
    for key in ["fim_watch_hole_list", "fim_watch_holes", "fim_reader", "journal_native"] {
        assert!(rich.get(key).is_some(), "{key} present, so rule 7 was applied to it");
    }
    let entries = rich.get("latches").and_then(Value::as_array).unwrap();
    assert_eq!(entries.len(), 8);
    assert!(entries.iter().all(|e| e.as_array().is_some_and(|c| c.len() == 5)), "five members each");
    let Some(Value::Object(by_code)) = rich.get("latch_recovered") else { panic!("{rich:?}") };
    assert_eq!(by_code.len(), 8, "one per listed entry");
    for e in entries {
        let code = e.as_array().unwrap()[0].as_str().unwrap();
        let want = matches!(code, "audit_retirement_incomplete" | "scheduling_clock_uncertain" | "source_incomplete");
        assert_eq!(by_code.get(code), Some(&Value::Bool(want)), "{code}");
    }
    let text = spud_proto::canonical::to_string(&rich);
    assert!(!text.contains("\"recovered\""), "no member of that name inside an entry");
    // Why the file watch latched: every reason counted at its largest, each in a root with the
    // longest id, beside everything above. Read by the same rules, within both bounds.
    for (i, r) in spud_agent::fim_watch::FIM_LOSS_REASONS.iter().enumerate() {
        db.execute(
            "INSERT INTO fim_loss_causes VALUES(?1,9223372036854775807,?2,'x-0123456789abcdef012345',?3)",
            spud_store::rusqlite::params![r, now - i as i64, i as i64],
        )
        .unwrap();
    }
    // A root not whole now (every cause): `fim_coverage` in the rich record only.
    db.execute(
        "INSERT INTO fim_roots(root_id,path,last_scan_whole,last_scan_causes,last_scan_content_unread,
            last_scan_reader_deferred,coverage_run) VALUES('root-c','/r',0,31,4096,4096,1)",
        [],
    )
    .unwrap();
    db.execute("UPDATE fim_watch_now SET run_ord=1, scan_root='root-c', scan_started_ms=0", []).unwrap();
    let (short, len) = body(&db, false, now);
    manager_reads(&short).unwrap();
    assert!(len <= 1024, "{len}");
    assert_eq!(short.get("fim_loss_causes"), None);
    assert_eq!(short.get("fim_coverage"), None);
    let (rich, len) = body(&db, true, now);
    manager_reads(&rich).unwrap();
    assert!(len <= 4096, "{len}");
    let Some(Value::Object(causes)) = rich.get("fim_loss_causes") else { panic!("{rich:?}") };
    assert_eq!(causes.len(), spud_agent::fim_watch::FIM_LOSS_REASONS.len());
    assert!(rich.get("fim_loss_roots").is_some() && rich.get("fim_loss_last").is_some());
    assert!(rich.get("fim_coverage").is_some(), "{rich:?}");
    assert!(rich.get("fim_scan_open").is_some(), "{rich:?}");
    assert_eq!(short.get("fim_scan_open"), None);
}
