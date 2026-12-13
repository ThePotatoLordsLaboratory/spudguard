use super::*;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[test]
fn no_field_set_asks_for_arguments_environments_or_credentials() {
    for service in ["SYSTEM", "SUDO"] {
        for level in 0..LEVELS.len() {
            let fields = fields(service, level);
            assert!(!fields.is_empty());
            for (path, _) in &fields {
                for refused in REFUSED_FIELDS {
                    // Neither a refused field itself nor anything that would bring it along (a parent).
                    assert!(*path != refused && !refused.starts_with(&format!("{path}.")), "{service} {level} {path}");
                }
                assert!(!path.contains("cred") && !path.contains("key") && !path.contains("token") && !path.contains("pass"));
            }
        }
        assert!(fields(service, LEVELS.len()).is_empty());
        let allowed = fields(service, 0);
        for base in [Projection::BASE, Projection::ACCOUNT] {
            for subset in searching(service, base).probes {
                let selected = subset.fields(service);
                assert!(selected.iter().all(|field| allowed.contains(field)), "every query keeps the original path and alias");
                assert!(selected.len() <= allowed.len());
            }
        }
    }
    let p = params("SUDO", &["id-1"], 100, 101, 0, 2);
    let text = String::from_utf8(canonical::to_vec(&p)).unwrap();
    assert!(text.contains(r#"["audit_id","in",["id-1"]]"#), "{text}");
    assert!(text.contains(r#"["event_data.sudo.accept.command","accept_command"]"#), "{text}");
}

/// The search once `base` (the full set refused) or `account` (both refused) answered.
fn searching(service: &str, base: Projection) -> ServiceSelect {
    let mut sel = ServiceSelect::new(service, 0);
    sel.ladder.retain(|p| *p == Projection::ACCOUNT || *p == base);
    sel.front_answered(service);
    sel
}

#[test]
fn only_the_program_of_a_command_is_kept() {
    assert_eq!(program("/usr/bin/example-job"), (Some("/usr/bin/example-job".into()), None));
    assert_eq!(program("/usr/bin/tool --password hunter2"), (Some("/usr/bin/tool".into()), Some("arguments_dropped")));
    assert_eq!(program("  /bin/sh\t-c 'x'"), (Some("/bin/sh".into()), Some("arguments_dropped")));
    assert_eq!(program("TOKEN=abc /bin/sh"), (None, Some("refused")));
    assert_eq!(program("-c"), (None, Some("refused")));
    assert_eq!(program("   "), (None, None));
    let (kept, note) = program("/usr/bin/ro\u{202E}ot x");
    assert_eq!((kept.as_deref(), note), (Some("/usr/bin/ro\u{FFFD}ot"), Some("arguments_dropped")));
    let (kept, _) = program(&format!("/{}", "a".repeat(400)));
    assert_eq!(kept.unwrap().chars().count(), MAX_ACTION_CHARS);
}

fn obj(pairs: &[(&str, Value)]) -> Map {
    pairs.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect()
}

#[test]
fn facts_are_bounded_and_cleaned() {
    let f = facts(
        "SYSTEM",
        &obj(&[
            ("username", "root".into()),
            ("address", "192.0.2.10:5555".into()),
            ("session", Value::from(42)),
            ("auid", "0".into()),
            ("exe", "/usr/sbin/example-task".into()),
            ("comm", "example-task".into()),
        ]),
    );
    assert_eq!(f.username.as_deref(), Some("root"));
    assert_eq!(f.address.as_deref(), Some("192.0.2.10"));
    assert_eq!(f.session.as_deref(), Some("42"));
    assert_eq!(f.user_id, Some(0));
    assert_eq!(f.action.as_deref(), Some("/usr/sbin/example-task"));
    // Unset login id, an address that does not parse, an empty name, the second command member.
    let f = facts(
        "SYSTEM",
        &obj(&[("username", "".into()), ("address", "not an address".into()), ("auid", Value::from(4_294_967_295i64)), ("exe", Value::Null), ("comm", "task".into())]),
    );
    assert_eq!((f.username, f.address, f.user_id, f.action.as_deref()), (None, None, None, Some("task")));
    let f = facts("SUDO", &obj(&[("username", "user\u{200B}a".into()), ("reject_command", "/usr/bin/id -u".into())]));
    assert_eq!(f.username.as_deref(), Some("user\u{FFFD}a"));
    assert_eq!((f.action.as_deref(), f.action_note), (Some("/usr/bin/id"), Some("arguments_dropped")));
}

/// A source that refuses the field sets below `accept` and answers from `rows` (full rows with
/// every context member; each answer keeps only the asked-for members).
struct Fake {
    accept: usize,
    rows: Vec<Map>,
    asked: Arc<Mutex<Vec<(usize, usize)>>>,
    fail: Option<&'static str>,
    extra_member: bool,
}

impl AuditSource for Fake {
    fn query(&mut self, _: &str, _: i64, _: i64, _: usize) -> Result<Vec<Value>, &'static str> {
        Ok(Vec::new())
    }
    fn context(&mut self, service: &str, ids: &[&str], start: i64, end: i64, level: usize, limit: usize) -> Result<Vec<Value>, &'static str> {
        self.asked.lock().unwrap().push((level, ids.len()));
        if let Some(code) = self.fail {
            return Err(code);
        }
        if level < self.accept {
            return Err("rpc_error_einval");
        }
        let keep: Vec<&str> = crate::nas_api::FIELDS.iter().copied().chain(fields(service, level).iter().map(label)).collect();
        let mut out: Vec<Value> = self
            .rows
            .iter()
            .filter(|r| {
                let t = r.get("message_timestamp").and_then(Value::as_i64).unwrap();
                ids.contains(&r.get("audit_id").and_then(Value::as_str).unwrap()) && start <= t && t < end
            })
            .map(|r| {
                let mut m: Map = r.iter().filter(|(k, _)| keep.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect();
                if self.extra_member {
                    m.insert("event_data".into(), Value::Object(Map::new()));
                }
                Value::Object(m)
            })
            .collect();
        out.truncate(limit);
        Ok(out)
    }
}

fn aid(n: usize) -> String {
    format!("00000000-0000-4000-8000-{n:012x}")
}

fn row(n: usize) -> Map {
    obj(&[
        ("audit_id", aid(n).into()),
        ("message_timestamp", Value::from(1000 + n as i64)),
        ("event", "ESCALATION".into()),
        ("success", Value::Bool(true)),
        ("service", "SYSTEM".into()),
        ("username", "root".into()),
        ("address", Value::Null),
        ("session", "7".into()),
        ("exe", "/usr/sbin/example-task".into()),
        ("comm", "example-task".into()),
        ("auid", Value::from(0)),
    ])
}

fn written(n: usize) -> Written {
    Written { event_id: format!("evt-{:064x}", n), time: 1000 + n as i64, audit_id: Some(aid(n)), success: true, repeated: false }
}

type Lines = Arc<Mutex<Vec<Vec<u8>>>>;

struct Capture(Lines, bool);

impl Sink for Capture {
    fn append(&mut self, line: &[u8]) -> Result<(), &'static str> {
        if self.1 {
            return Err("output_write_failed");
        }
        self.0.lock().unwrap().push(line.to_vec());
        Ok(())
    }
    fn sync(&mut self) -> Result<(), &'static str> {
        Ok(())
    }
}

fn run(fake: &mut Fake, events: &[Written], ctx: Option<Context>) -> (Context, Vec<ec::AuditContext>) {
    let lines: Lines = Arc::default();
    let mut ctx = ctx.unwrap_or_else(|| Context::new(Box::new(Capture(Arc::clone(&lines), false))));
    if Arc::strong_count(&lines) == 1 {
        ctx.sink = Box::new(Capture(Arc::clone(&lines), false));
    }
    ctx.start_poll();
    let deadline = Instant::now() + Duration::from_secs(60);
    ctx.write("store-a", "SYSTEM", events, fake, 5000, deadline, &AtomicBool::new(false));
    ctx.finish_poll("store-a", fake, 5000, deadline, &AtomicBool::new(false));
    let records = lines
        .lock()
        .unwrap()
        .iter()
        .map(|l| {
            assert!(l.ends_with(b"\n"));
            ec::check_audit_context(l.strip_suffix(b"\n").unwrap()).unwrap()
        })
        .collect();
    (ctx, records)
}

fn fake(accept: usize, n: usize) -> Fake {
    Fake { accept, rows: (0..n).map(row).collect(), asked: Arc::default(), fail: None, extra_member: false }
}

#[test]
fn an_escalation_gets_its_account_program_and_session() {
    let mut f = fake(0, 1);
    let (ctx, r) = run(&mut f, &[written(0)], None);
    assert_eq!(r.len(), 1);
    let r = &r[0];
    assert_eq!((r.state.as_str(), r.select.as_deref()), ("ok", Some("detail")));
    assert_eq!(r.username.as_deref(), Some("root"));
    assert_eq!(r.action.as_deref(), Some("/usr/sbin/example-task"));
    assert_eq!((r.user_id, r.session.as_deref(), r.address.as_deref()), (Some(0), Some("7"), None));
    assert_eq!((r.event_id.as_str(), r.success, r.time), (written(0).event_id.as_str(), true, 1000));
    let h = ctx.health("store-a");
    assert_eq!(h.select.get("SYSTEM"), Some(&"detail"));
    assert_eq!((h.counts.records, h.counts.queries, h.counts.states.get("ok")), (1, 1, Some(&1)));
}

#[test]
fn a_refused_field_set_steps_down_and_is_remembered() {
    let mut f = fake(1, 2);
    let (ctx, r) = run(&mut f, &[written(0)], None);
    assert_eq!((r[0].state.as_str(), r[0].select.as_deref(), r[0].action.as_deref()), ("ok", Some("base"), None));
    assert_eq!(r[0].username.as_deref(), Some("root"));
    assert_eq!(*f.asked.lock().unwrap(), vec![(0, 1), (1, 1)]);
    assert_eq!(ctx.health("store-a").counts.selects_refused, 1);
    // The next poll starts at the set that worked.
    let (_ctx, r) = run(&mut f, &[written(1)], Some(ctx));
    assert_eq!(r[0].select.as_deref(), Some("base"));
    assert_eq!(f.asked.lock().unwrap().last(), Some(&(1, 1)));
    // Every set refused: the events say so, and no more queries until the re-probe time.
    let mut f = fake(9, 1);
    let (mut ctx, r) = run(&mut f, &[written(0)], None);
    assert_eq!(r[0].state, "refused");
    assert_eq!(ctx.health("store-a").select.get("SYSTEM"), Some(&"refused"));
    let asked = f.asked.lock().unwrap().len();
    assert_eq!(asked, 3);
    ctx.start_poll();
    let deadline = Instant::now() + Duration::from_secs(60);
    ctx.write("store-a", "SYSTEM", &[written(0)], &mut f, 5000 + REPROBE_SECS - 1, deadline, &AtomicBool::new(false));
    assert_eq!(f.asked.lock().unwrap().len(), 3);
    ctx.start_poll();
    ctx.write("store-a", "SYSTEM", &[written(0)], &mut f, 5000 + REPROBE_SECS, deadline, &AtomicBool::new(false));
    assert_eq!(f.asked.lock().unwrap().len(), 6, "all three sets asked again after the re-probe time");
}

#[test]
fn every_event_gets_a_record_that_says_why_when_nothing_was_read() {
    // The budget: 4 queries of 5 ids; the rest are skipped.
    let mut f = fake(0, 25);
    let events: Vec<Written> = (0..25).map(written).collect();
    let (ctx, r) = run(&mut f, &events, None);
    assert_eq!(r.len(), 25);
    assert_eq!(r.iter().filter(|r| r.state == "ok").count(), 20);
    assert_eq!(r.iter().filter(|r| r.state == "skipped").count(), 5);
    assert_eq!(ctx.health("store-a").counts.queries, QUERIES_PER_POLL as u64);
    // No id, a repeated row, a row the server no longer has, two rows under one id.
    let mut f = fake(0, 3);
    f.rows.push(row(2));
    let mut no_id = written(0);
    no_id.audit_id = None;
    let mut repeated = written(1);
    repeated.repeated = true;
    let (_, r) = run(&mut f, &[no_id, repeated, written(2), written(7)], None);
    let states: Vec<&str> = r.iter().map(|r| r.state.as_str()).collect();
    assert_eq!(states, ["no_audit_id", "ambiguous", "ambiguous", "not_found"]);
    // A lost connection, and an answer with a member nobody asked for.
    let mut f = fake(0, 1);
    f.fail = Some("connection_lost");
    assert_eq!(run(&mut f, &[written(0)], None).1[0].state, "failed");
    let mut f = fake(0, 1);
    f.extra_member = true;
    let (_, r) = run(&mut f, &[written(0)], None);
    assert_eq!((r[0].state.as_str(), r[0].username.as_deref()), ("invalid", None));
}

#[test]
fn a_failed_context_write_is_counted_and_nothing_else_happens() {
    let mut f = fake(0, 1);
    let lines: Lines = Arc::default();
    let mut ctx = Context::new(Box::new(Capture(Arc::clone(&lines), true)));
    ctx.start_poll();
    let deadline = Instant::now() + Duration::from_secs(60);
    ctx.write("store-a", "SYSTEM", &[written(0)], &mut f, 5000, deadline, &AtomicBool::new(false));
    assert_eq!(ctx.health("store-a").counts.write_failures, 1);
    assert!(lines.lock().unwrap().is_empty());
}


/// A source whose answer to each field set `rule` decides: an error code, or rows (with one
/// member nobody asked for when it says `true`). It answers for the ids of [`row`] 0..12.
struct Scripted {
    rule: Box<dyn FnMut(Projection) -> Result<bool, &'static str>>,
    calls: Vec<Projection>,
}

impl AuditSource for Scripted {
    fn query(&mut self, _: &str, _: i64, _: i64, _: usize) -> Result<Vec<Value>, &'static str> {
        unreachable!()
    }

    fn context_selected(&mut self, service: &str, ids: &[&str], start: i64, end: i64, projection: Projection, limit: usize)
        -> Result<Vec<Value>, &'static str>
    {
        self.calls.push(projection);
        assert!(ids.len() <= IDS_PER_QUERY && limit == 2 * ids.len());
        let selected = projection.fields(service);
        // Only subsets of the approved paths, never wider.
        let allowed = fields(service, 0);
        assert!(selected.iter().all(|f| allowed.contains(f)));
        let p = selected_params(service, ids, start, end, Some(projection), limit);
        let wire = p.as_array().unwrap()[0].get("query-options").unwrap().get("select").unwrap().as_array().unwrap();
        assert_eq!(wire.len(), crate::nas_api::FIELDS.len() + selected.len());
        let extra = (self.rule)(projection)?;
        Ok((0..12)
            .filter(|n| ids.contains(&aid(*n).as_str()))
            .map(|n| {
                let mut m = row(n);
                m.insert("address".into(), "192.0.2.17".into());
                m.insert("service".into(), service.into());
                m.insert("reject_command".into(), "/bin/example --private-value".into());
                m.retain(|k, _| crate::nas_api::FIELDS.contains(&k.as_str()) || selected.iter().any(|f| label(f) == k));
                if extra {
                    m.insert("event_data".into(), Value::Object(Map::new()));
                }
                Value::Object(m)
            })
            .collect())
    }
}

fn scripted(rule: impl FnMut(Projection) -> Result<bool, &'static str> + 'static) -> Scripted {
    Scripted { rule: Box::new(rule), calls: Vec::new() }
}

/// Detail bits of SYSTEM: 1 exe, 2 comm, 4 auid.
fn system(detail: u8) -> Projection {
    Projection { session: true, detail }
}

fn has(p: Projection, bit: u8) -> bool {
    p.detail & bit != 0
}

struct Rig {
    ctx: Context,
    lines: Lines,
}

impl Rig {
    fn new() -> Self {
        let lines: Lines = Arc::default();
        Rig { ctx: Context::new(Box::new(Capture(Arc::clone(&lines), false))), lines }
    }

    /// One server poll: the services in order, then the probes; the records and the queries made.
    fn poll(&mut self, source: &mut Scripted, server: &str, now: i64, services: &[(&str, &[Written])]) -> (Vec<ec::AuditContext>, Vec<Projection>) {
        source.calls.clear();
        self.lines.lock().unwrap().clear();
        self.ctx.start_poll();
        let deadline = Instant::now() + Duration::from_secs(5);
        let stop = AtomicBool::new(false);
        for (service, events) in services {
            self.ctx.write(server, service, events, source, now, deadline, &stop);
        }
        self.ctx.finish_poll(server, source, now, deadline, &stop);
        assert!(source.calls.len() <= QUERIES_PER_POLL as usize, "{:?}", source.calls);
        let records = self.lines.lock().unwrap().iter().map(|b| ec::check_audit_context(b.strip_suffix(b"\n").unwrap()).unwrap()).collect();
        (records, source.calls.clone())
    }
}

#[test]
fn probing_never_costs_a_record_its_context_and_finds_the_usable_detail_later() {
    // The server refuses the program path (`exe`) and every set naming it.
    let mut source = scripted(|p| if has(p, 1) { Err("rpc_error_einval") } else { Ok(false) });
    let mut rig = Rig::new();
    let events = (0..6).map(written).collect::<Vec<_>>();
    // Full refused, base for both chunks, then one probe with what is left.
    let (records, calls) = rig.poll(&mut source, "store-a", 5000, &[("SYSTEM", &events)]);
    assert_eq!(calls, [Projection::full("SYSTEM"), Projection::BASE, Projection::BASE, system(1 | 4)]);
    assert_eq!(records.len(), 6);
    for r in &records {
        assert_eq!((r.state.as_str(), r.select.as_deref(), r.action.as_deref()), ("ok", Some("base"), None));
        assert_eq!((r.username.as_deref(), r.address.as_deref(), r.session.as_deref()), (Some("root"), Some("192.0.2.17"), Some("7")));
    }
    let h = rig.ctx.health("store-a");
    assert_eq!((h.select.get("SYSTEM"), h.counts.selects_refused, h.counts.probes), (Some(&"base"), 2, 1));
    assert_eq!(h.last_refusal.get("SYSTEM"), Some(&"rpc_error_einval"));
    // The next poll reads with base and probes the next subset, which the server takes.
    let (records, calls) = rig.poll(&mut source, "store-a", 5060, &[("SYSTEM", &events[..1])]);
    assert_eq!(calls, [Projection::BASE, system(2 | 4)]);
    assert_eq!(records[0].select.as_deref(), Some("base"));
    assert_eq!(rig.ctx.health("store-a").select.get("SYSTEM"), Some(&"detail_comm_auid"));
    // From then on the records carry the program (from `comm`) and the login id; no more probes.
    let (records, calls) = rig.poll(&mut source, "store-a", 5120, &[("SYSTEM", &events)]);
    assert_eq!(calls, [system(2 | 4), system(2 | 4)]);
    for r in &records {
        assert_eq!((r.state.as_str(), r.select.as_deref(), r.action.as_deref(), r.user_id), ("ok", Some("detail"), Some("example-task"), Some(0)));
    }
    // A day later only the full set is asked again, at the poll's end; refused with the same code,
    // the subsets are not searched again.
    let (records, calls) = rig.poll(&mut source, "store-a", 5000 + REPROBE_SECS, &[("SYSTEM", &events)]);
    assert_eq!(calls, [system(2 | 4), system(2 | 4), Projection::full("SYSTEM")]);
    assert!(records.iter().all(|r| r.state == "ok"));
    let (_, calls) = rig.poll(&mut source, "store-a", 5060 + REPROBE_SECS, &[("SYSTEM", &events[..1])]);
    assert_eq!(calls, [system(2 | 4)]);
    // The server now takes the full set: the next daily probe finds it.
    source.rule = Box::new(|_| Ok(false));
    let (_, calls) = rig.poll(&mut source, "store-a", 5000 + 2 * REPROBE_SECS, &[("SYSTEM", &events[..1])]);
    assert_eq!(calls, [system(2 | 4), Projection::full("SYSTEM")]);
    let (records, calls) = rig.poll(&mut source, "store-a", 5060 + 2 * REPROBE_SECS, &[("SYSTEM", &events[..1])]);
    assert_eq!(calls, [Projection::full("SYSTEM")]);
    assert_eq!((records[0].action.as_deref(), rig.ctx.health("store-a").select.get("SYSTEM")), (Some("/usr/sbin/example-task"), Some(&"detail")));
}

#[test]
fn a_search_in_one_service_leaves_the_budget_to_the_records_of_the_next() {
    let mut source = scripted(|p| if has(p, 1) { Err("rpc_error_einval") } else { Ok(false) });
    let mut rig = Rig::new();
    let system_events = (0..6).map(written).collect::<Vec<_>>();
    let sudo_events = (6..11).map(written).collect::<Vec<_>>();
    // Stepping down is part of reading, as in the build before the subset search: SUDO's full
    // set (it names `accept_command`, refused here too) takes the last query. No query went to a
    // probe while a record was waiting.
    let (records, calls) = rig.poll(&mut source, "store-a", 5000, &[("SYSTEM", &system_events), ("SUDO", &sudo_events)]);
    assert_eq!(calls.len(), 4);
    assert_eq!(&calls[..3], [Projection::full("SYSTEM"), Projection::BASE, Projection::BASE]);
    assert_eq!(records.len(), 11);
    assert!(records[..6].iter().all(|r| r.state == "ok"), "no SYSTEM record lost to a probe");
    assert!(records[6..].iter().all(|r| r.state == "skipped"));
    // A SUDO server that takes everything: SYSTEM's search leaves it its query.
    let mut source = scripted(|p| if p.detail == 7 { Err("rpc_error_einval") } else { Ok(false) });
    let mut rig = Rig::new();
    let (records, calls) = rig.poll(&mut source, "store-a", 5000, &[("SYSTEM", &system_events), ("SUDO", &sudo_events)]);
    assert_eq!(calls, [Projection::full("SYSTEM"), Projection::BASE, Projection::BASE, Projection::full("SUDO")]);
    assert!(records.iter().all(|r| r.state == "ok"));
    assert_eq!(records[6].action.as_deref(), Some("/bin/example"));
}

#[test]
fn a_server_that_refuses_every_detail_subset_is_not_asked_them_again_every_day() {
    let mut source = scripted(|p| if p.detail != 0 { Err("rpc_error_einval") } else { Ok(false) });
    let mut rig = Rig::new();
    let one = [written(0)];
    let mut asked = Vec::new();
    for poll in 0..4 {
        let (records, calls) = rig.poll(&mut source, "store-a", 5000 + 60 * poll, &[("SYSTEM", &one)]);
        assert_eq!(records[0].state, "ok");
        asked.extend(calls);
    }
    // Full, then base every poll, and the six subsets one each with what was left.
    assert_eq!(asked.iter().filter(|p| **p == Projection::BASE).count(), 4);
    assert_eq!(asked.len(), 1 + 4 + 6);
    let h = rig.ctx.health("store-a");
    assert_eq!((h.select.get("SYSTEM"), h.counts.selects_refused, h.counts.probes), (Some(&"base"), 7, 6));
    let (_, calls) = rig.poll(&mut source, "store-a", 6000, &[("SYSTEM", &one)]);
    assert_eq!(calls, [Projection::BASE]);
    // A day on: one query for the full set; the same refusal, so nothing else.
    for day in 1..3 {
        let (_, calls) = rig.poll(&mut source, "store-a", 5000 + day * REPROBE_SECS, &[("SYSTEM", &one)]);
        assert_eq!(calls, [Projection::BASE, Projection::full("SYSTEM")]);
        let (_, calls) = rig.poll(&mut source, "store-a", 5060 + day * REPROBE_SECS, &[("SYSTEM", &one)]);
        assert_eq!(calls, [Projection::BASE]);
    }
    // The full set refused with another code: the subsets are searched once more.
    source.rule = Box::new(|p| if p.detail != 0 { Err("rpc_error_enotsup") } else { Ok(false) });
    let (_, calls) = rig.poll(&mut source, "store-a", 5000 + 3 * REPROBE_SECS, &[("SYSTEM", &one)]);
    assert_eq!(calls, [Projection::BASE, Projection::full("SYSTEM"), system(1 | 4), system(2 | 4)]);
    assert_eq!(rig.ctx.health("store-a").last_refusal.get("SYSTEM"), Some(&"rpc_error_enotsup"));
}

#[test]
fn a_bad_probe_answer_keeps_the_good_one_and_is_not_asked_again() {
    // Full refused; the first subset answers with a member nobody asked for.
    let mut source = scripted(|p| match p.detail {
        7 => Err("rpc_error_einval"),
        5 => Ok(true),
        _ => Ok(false),
    });
    let mut rig = Rig::new();
    let events = (0..6).map(written).collect::<Vec<_>>();
    let (records, calls) = rig.poll(&mut source, "store-a", 5000, &[("SYSTEM", &events)]);
    assert_eq!(calls.last(), Some(&system(1 | 4)));
    for r in &records {
        assert_eq!((r.state.as_str(), r.select.as_deref(), r.username.as_deref(), r.session.as_deref()), ("ok", Some("base"), Some("root"), Some("7")));
    }
    let h = rig.ctx.health("store-a");
    assert_eq!((h.counts.probes_dropped_invalid, h.select.get("SYSTEM")), (1, Some(&"base")));
    let mut asked = calls;
    for poll in 1..4 {
        let (records, calls) = rig.poll(&mut source, "store-a", 5000 + 60 * poll, &[("SYSTEM", &events)]);
        assert!(records.iter().all(|r| r.state == "ok"));
        asked.extend(calls);
    }
    assert_eq!(asked.iter().filter(|p| **p == system(1 | 4)).count(), 1, "the bad subset is dropped");
    assert_eq!(rig.ctx.health("store-a").select.get("SYSTEM"), Some(&"detail_comm_auid"));
    // The answer set itself answering badly still says so.
    source.rule = Box::new(|_| Ok(true));
    let (records, _) = rig.poll(&mut source, "store-a", 6000, &[("SYSTEM", &events[..1])]);
    assert_eq!((records[0].state.as_str(), records[0].username.as_deref()), ("invalid", None));
}

#[test]
fn one_passing_fault_is_not_a_refusal() {
    let mut first = true;
    let mut source = scripted(move |_| if std::mem::take(&mut first) { Err("rpc_error_internal") } else { Ok(false) });
    let mut rig = Rig::new();
    let events = (0..6).map(written).collect::<Vec<_>>();
    let (records, calls) = rig.poll(&mut source, "store-a", 5000, &[("SYSTEM", &events)]);
    // The faulting chunk is read with base at once; the next chunk asks the full set again.
    assert_eq!(calls, [Projection::full("SYSTEM"), Projection::BASE, Projection::full("SYSTEM")]);
    for r in &records[..5] {
        assert_eq!((r.state.as_str(), r.select.as_deref(), r.username.as_deref(), r.session.as_deref()), ("ok", Some("base"), Some("root"), Some("7")));
    }
    assert_eq!((records[5].state.as_str(), records[5].select.as_deref()), ("ok", Some("detail")));
    let h = rig.ctx.health("store-a");
    assert_eq!((h.counts.selects_refused, h.counts.passing_faults, h.select.get("SYSTEM")), (0, 1, Some(&"detail")));
    assert_eq!(h.counts.fallback_reads, 1);
    assert_eq!((h.last_fault.get("SYSTEM"), h.last_refusal.get("SYSTEM"), h.fallback_from.get("SYSTEM")), (Some(&"rpc_error_internal"), None, None));
    let (records, calls) = rig.poll(&mut source, "store-a", 5060, &[("SYSTEM", &events[..1])]);
    assert_eq!((calls.as_slice(), records[0].state.as_str()), ([Projection::full("SYSTEM")].as_slice(), "ok"));
}

#[test]
fn a_set_that_always_faults_falls_back_for_the_records_without_being_refused() {
    // A server that answers the full set with an internal error every time.
    let mut source = scripted(|p| if p.detail != 0 { Err("rpc_error_internal") } else { Ok(false) });
    let mut rig = Rig::new();
    let one = [written(0)];
    // Every fault: that chunk is read with base, and nothing is refused. The third in a row
    // makes base read every chunk.
    for poll in 0..i64::from(FAULTS_BEFORE_FALLBACK) - 1 {
        let (records, calls) = rig.poll(&mut source, "store-a", 5000 + 60 * poll, &[("SYSTEM", &one)]);
        assert_eq!(calls, [Projection::full("SYSTEM"), Projection::BASE]);
        assert_eq!((records[0].state.as_str(), records[0].select.as_deref()), ("ok", Some("base")));
        assert_eq!(rig.ctx.health("store-a").fallback_from.get("SYSTEM"), None);
    }
    let (records, calls) = rig.poll(&mut source, "store-a", 5120, &[("SYSTEM", &one)]);
    assert_eq!(calls, [Projection::full("SYSTEM"), Projection::BASE]);
    assert_eq!((records[0].state.as_str(), records[0].select.as_deref(), records[0].session.as_deref()), ("ok", Some("base"), Some("7")));
    let h = rig.ctx.health("store-a");
    assert_eq!((h.select.get("SYSTEM"), h.fallback_from.get("SYSTEM"), h.last_fault.get("SYSTEM")), (Some(&"base"), Some(&"detail"), Some(&"rpc_error_internal")));
    assert_eq!((h.counts.selects_refused, h.counts.passing_faults, h.counts.fallback_reads), (0, 3, 3));
    // Later polls read with base straight away; the full set waits for the recheck time.
    let events = (0..6).map(written).collect::<Vec<_>>();
    let (records, calls) = rig.poll(&mut source, "store-a", 5180, &[("SYSTEM", &events)]);
    assert_eq!(calls, [Projection::BASE, Projection::BASE]);
    assert!(records.iter().all(|r| r.state == "ok"));
    let (_, calls) = rig.poll(&mut source, "store-a", 5120 + FAULT_RECHECK_SECS, &[("SYSTEM", &one)]);
    assert_eq!(calls, [Projection::BASE, Projection::full("SYSTEM")]);
    assert_eq!(rig.ctx.health("store-a").counts.selects_refused, 0);
    // The full set answers again at a recheck: back to it.
    source.rule = Box::new(|_| Ok(false));
    let (_, calls) = rig.poll(&mut source, "store-a", 5120 + 2 * FAULT_RECHECK_SECS, &[("SYSTEM", &one)]);
    assert_eq!(calls, [Projection::BASE, Projection::full("SYSTEM")]);
    let (records, calls) = rig.poll(&mut source, "store-a", 5180 + 2 * FAULT_RECHECK_SECS, &[("SYSTEM", &one)]);
    assert_eq!((calls.as_slice(), records[0].action.as_deref()), ([Projection::full("SYSTEM")].as_slice(), Some("/usr/sbin/example-task")));
    let h = rig.ctx.health("store-a");
    assert_eq!((h.select.get("SYSTEM"), h.fallback_from.get("SYSTEM")), (Some(&"detail"), None));
}

#[test]
fn every_set_has_its_own_fixed_health_name() {
    for service in ["SYSTEM", "SUDO"] {
        let mut seen = Vec::new();
        for base in [Projection::BASE, Projection::ACCOUNT] {
            let sel = searching(service, base);
            assert!(!sel.probes.is_empty());
            for p in sel.probes.iter().copied().chain([base, Projection::full(service)]) {
                let name = p.name(service);
                assert!(name != "detail_unknown" && (name == "detail") == (p == Projection::full(service)), "{service} {p:?} {name}");
                if !seen.contains(&name) {
                    seen.push(name);
                }
            }
        }
        assert_eq!(seen.len(), if service == "SUDO" { 3 + 2 + 3 } else { 3 + 6 + 7 }, "{seen:?}");
    }
}
