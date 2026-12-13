use crate as agent;
use crate::{
    state,
    supervisor::{Cancellation, Kind, SourceConfig, Supervisor},
};
use spud_proto::Value;
use std::path::Path;

#[path = "../../tests/support/audit_exec.rs"]
mod fixtures;
use fixtures::*;

fn box_records(s: &mut Supervisor, dir: &Path, now: i64) -> Vec<Value> {
    use std::io::{BufRead, BufReader};

    s.blackbox_mut().unwrap().flush(now).unwrap();
    let mut segments: Vec<_> = std::fs::read_dir(dir.join("blackbox"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "gz"))
        .collect();
    segments.sort();
    segments
        .into_iter()
        .flat_map(|p| {
            let gz = flate2::read::MultiGzDecoder::new(std::fs::File::open(p).unwrap());
            BufReader::new(gz).lines().map(|line| {
                let line = line.unwrap();
                assert!(line.len() <= 1024);
                assert!(!line.contains("fixture-argv-secret"));
                spud_proto::strict::parse(line.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap()
            })
        })
        .collect()
}

fn spool_bodies(s: &Supervisor) -> Vec<Vec<u8>> {
    s.db()
        .prepare("SELECT body FROM spool ORDER BY seq")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

const BOX_NOW: i64 = T as i64 + 10_000;

#[test]
fn box_exec_is_opt_in_and_requires_an_enabled_box_and_audit_exec() {
    let inputs = private();
    let dir = private();
    let log = inputs.path().join("audit.log");
    let mut c = config(dir.path(), &log);
    let omitted: SourceConfig = toml::from_str("id = \"x\"\nkind = \"audit_exec\"").unwrap();
    let set: SourceConfig = toml::from_str("id = \"x\"\nkind = \"audit_exec\"\nbox_exec = true").unwrap();
    assert!(!omitted.box_exec);
    assert!(set.box_exec);
    c.validate().unwrap();
    c.sources[0].box_exec = true;
    assert_eq!(c.validate().unwrap_err().code(), "source_box_exec");
    c.blackbox = Some(crate::blackbox::BlackboxConfig { enabled: false, ..Default::default() });
    assert_eq!(c.validate().unwrap_err().code(), "source_box_exec");
    c.blackbox.as_mut().unwrap().enabled = true;
    c.validate().unwrap();
    c.sources[0].kind = Kind::Audit;
    assert_eq!(c.validate().unwrap_err().code(), "source_box_exec");
}

#[test]
fn box_exec_projects_committed_starts_and_preserves_exact_spool_bytes() {
    use std::os::unix::fs::MetadataExt;
    for detect in [false, true] {
        for seconds in [0, 60] {
            let mut baseline = Vec::new();
            for box_exec in [false, true] {
                let inputs = private();
                let dir = private();
                let log = inputs.path().join("audit.log");
                let mut start = command_group(T, 1, None);
                start[1] = execve(1, "argc=2 a0=\"tool\" a1=\"fixture-argv-secret\"");
                let mut repeated = start.clone();
                for line in &mut repeated {
                    *line = line.replace(":1)", ":2)");
                }
                file(&log, lines(&[start, repeated, file_group(T, 6)].concat()).as_bytes());
                let mut c = config(dir.path(), &log);
                c.blackbox = Some(Default::default());
                c.sources[0].detect = detect;
                c.sources[0].coalesce_seconds = seconds;
                c.sources[0].box_exec = box_exec;
                let mut s = Supervisor::open(c, BOX_NOW, Default::default()).unwrap();
                s.set_work_clock(Box::new(|| 0));
                // Pinned bytes: the sensor's own load (read from /proc) differs from run to run.
                s.set_self_load(None);

                s.db().execute_batch(
                    "CREATE TRIGGER fail_checkpoint BEFORE UPDATE OF last_success_ms ON tail_cursors
                     WHEN NEW.offset > OLD.offset BEGIN SELECT RAISE(ABORT, 'fixture checkpoint'); END;",
                ).unwrap();
                tick(&mut s, BOX_NOW);
                assert_eq!(crate::tail::health(s.db(), "x").unwrap().offset, 0);
                assert!(box_records(&mut s, dir.path(), BOX_NOW).is_empty(), "failed checkpoint");
                s.db().execute_batch("DROP TRIGGER fail_checkpoint").unwrap();
                tick(&mut s, BOX_NOW + 2_000);
                assert!(crate::tail::health(s.db(), "x").unwrap().offset > 0);

                // Keep an open group in the rotated file while closing another
                // start in the current file. The poll commits without a reusable window.
                let held = command_group(T + 500, 3, None);
                append(&log, &lines(&held[..5]));
                tick(&mut s, BOX_NOW + 3_000);
                let rotated = log.with_extension("log.1");
                std::fs::rename(&log, &rotated).unwrap();
                let mut failed = command_group(T + 600, 5, None);
                failed[0] = failed[0].replace("success=yes exit=0", "success=no exit=-13");
                file(&log, lines(&[command_group(T + 600, 4, None), failed].concat()).as_bytes());
                tick(&mut s, BOX_NOW + 4_000);
                assert_eq!(
                    crate::tail::health(s.db(), "x").unwrap().inode,
                    Some(std::fs::metadata(&rotated).unwrap().ino())
                );
                let records = box_records(&mut s, dir.path(), BOX_NOW + 4_000);
                assert_eq!(records.len(), if box_exec { 3 } else { 0 });
                append(&log, &lines(&held[5..]));
                tick(&mut s, BOX_NOW + 5_000);
                tick(&mut s, BOX_NOW + 62_000);
                assert_eq!(state::counter(s.db(), "tail_rotations_followed").unwrap(), 1);

                let spool = spool_bodies(&s);
                let records = box_records(&mut s, dir.path(), BOX_NOW + 62_000);
                if !box_exec {
                    assert!(records.is_empty());
                    baseline = spool;
                    continue;
                }
                assert_eq!(spool, baseline, "detect={detect}, coalesce_seconds={seconds}");
                assert!(spool.iter().all(|b| !String::from_utf8_lossy(b).contains("blackbox_exec_start")));
                let serials: Vec<_> = records
                    .iter()
                    .map(|r| r.get("data").unwrap().get("serial").unwrap().as_str().unwrap())
                    .collect();
                assert_eq!(serials, ["1", "2", "4", "3"]);
                let first = &records[0];
                assert_eq!(first.get("route"), Some(&Value::from("retain_only")));
                let data = first.get("data").unwrap();
                let stream = audit_events(&s);
                let sent = stream.iter().find(|d| d.get("serial") == Some(&Value::from("1"))).unwrap();
                assert_eq!(data.get("argv_sha256"), sent.get("argv").unwrap().get("redacted_sha256"));
                for key in ["boot_id", "epoch", "assembly_complete"] {
                    assert_eq!(data.get(key), sent.get(key), "{key}");
                }
                assert_eq!(data.get("exe_path"), Some(&Value::from("/usr/bin/tool")));
                assert_eq!(data.get("pid"), Some(&Value::from(900)));
                assert_eq!(data.get("ppid"), Some(&Value::from(1)));
                assert_eq!(data.get("uid"), Some(&Value::from(0)));
                assert_eq!(data.get("audit_ms"), Some(&Value::from(T)));
                assert_eq!(data.get("collected_ms"), Some(&Value::from(BOX_NOW + 2_000)));
                assert!(data.get("argv").is_none());
                if seconds != 0 {
                    assert!(stream.iter().all(|d| d.get("serial") != Some(&Value::from("2"))));
                }
            }
        }
    }
}

#[test]
fn box_exec_caps_the_whole_turn_and_reports_drops_in_rich_health() {
    let inputs = private();
    let dir = private();
    let log = inputs.path().join("audit.log");
    let second_log = inputs.path().join("audit2.log");
    let commands: Vec<_> = (1..=10).flat_map(|serial| command_group(T, serial, None)).collect();
    for path in [&log, &second_log] {
        file(path, lines(&commands).as_bytes());
    }
    let mut c = config(dir.path(), &log);
    c.blackbox = Some(Default::default());
    c.sources[0].box_exec = true;
    c.sources.push(SourceConfig { id: "y".into(), path: Some(second_log), ..c.sources[0].clone() });
    let mut s = Supervisor::open(c, BOX_NOW, Default::default()).unwrap();
    s.set_work_clock(Box::new(|| 0));
    tick(&mut s, BOX_NOW);
    assert_eq!(audit_events(&s).len(), 20);
    assert_eq!(box_records(&mut s, dir.path(), BOX_NOW).len(), 16);
    assert_eq!(state::counter(s.db(), "box_exec_dropped").unwrap(), 4);
    assert!(spool_bodies(&s).iter().any(|b| String::from_utf8_lossy(b).contains("\"box_exec_dropped\":4")));

    append(&log, &lines(&command_group(T + 1_000, 11, None)));
    tick(&mut s, BOX_NOW + 1_000);
    assert_eq!(box_records(&mut s, dir.path(), BOX_NOW + 1_000).len(), 17);
    assert_eq!(state::counter(s.db(), "box_exec_dropped").unwrap(), 4);
}

#[test]
fn a_failed_box_exec_counter_write_preserves_stream_cursor_and_assembler_checkpoint() {
    let mut baseline = None;
    for box_exec in [false, true] {
        let inputs = private();
        let state_dir = private();
        let log = inputs.path().join("audit.log");
        let mut commands: Vec<_> = (1..=20).flat_map(|serial| command_group(T, serial, None)).collect();
        commands.push(command_group(T, 21, None).remove(0));
        file(&log, lines(&commands).as_bytes());
        let mut c = config(state_dir.path(), &log);
        c.blackbox = Some(Default::default());
        c.sources[0].box_exec = box_exec;
        c.sources[0].coalesce_seconds = 60;
        let mut sensor = Supervisor::open(c, BOX_NOW, Default::default()).unwrap();
        sensor.set_work_clock(Box::new(|| 0));
        let db = sensor.db();
        db.execute_batch(
            "CREATE TRIGGER fail_projection_counter BEFORE INSERT ON counters
             WHEN NEW.name='box_exec_dropped' BEGIN SELECT RAISE(ABORT, 'fixture projection counter'); END;",
        ).unwrap();
        let turn = sensor.tick(BOX_NOW, &Cancellation::default()).unwrap();
        assert!(!turn.incomplete);
        assert_eq!(turn.attempted, 1);
        let db = sensor.db();
        let stream: Vec<(i64, Vec<u8>)> = db.prepare("SELECT seq,body FROM spool WHERE source='audit' ORDER BY seq").unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect();
        assert!(!stream.is_empty());
        let cursor: (i64, i64, i64) = db.query_row(
            "SELECT offset,last_success_ms,gaps FROM tail_cursors WHERE collector_id='x'", [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert!(cursor.0 > 0);
        let checkpoint: (i64, i64, String) = db.query_row(
            "SELECT epoch,read_end,leads FROM endpoint_audit_exec_read WHERE source='x'", [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        let open: Vec<(String, i64, i64)> = db.prepare(
            "SELECT serial,first_ms,tainted FROM endpoint_audit_exec WHERE source='x' ORDER BY serial",
        ).unwrap().query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().map(Result::unwrap).collect();
        assert_eq!(open.len(), 1);
        let status: (String, i64, i64) = db.query_row(
            "SELECT status,backoff_ms,progress FROM endpoint_sources WHERE id='x'", [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert_eq!(status.0, "ok");
        let snapshot = (stream, cursor, checkpoint, open, status);
        if box_exec {
            assert_eq!(Some(snapshot), baseline);
            assert_eq!(state::counter(db, "box_exec_dropped").unwrap(), 0);
            assert!(spool_bodies(&sensor).iter().any(|b| String::from_utf8_lossy(b).contains("\"box_exec_accounting_failures\":1")));
            assert_eq!(box_records(&mut sensor, state_dir.path(), BOX_NOW).len(), 16);
            sensor.db().execute_batch("DROP TRIGGER fail_projection_counter").unwrap();
            tick(&mut sensor, BOX_NOW + 1_000);
            assert_eq!(state::counter(sensor.db(), "box_exec_dropped").unwrap(), 4);
        } else {
            baseline = Some(snapshot);
        }
    }
}
