//! Tests of `spudctl fleet`'s decisions. A scripted machine answers each step from a
//! queue, for what needs root (or a real machine) to see for real: upgrades that keep
//! or roll back, refused configurations, announcements, the gateway's address list and
//! firewall, the address check, the sources gate, status. The far-side scripts
//! themselves are run for real in `fleet_remote_tests.rs` and `tests/fleet_rehearsal.rs`.
use super::*;
use std::cell::RefCell;
use std::collections::VecDeque;

#[test]
fn enrol_lines_are_read_strictly() {
    let d = "a".repeat(64);
    let line = format!("device={d} asset=host1 epoch=1 generation=1 policy={d} fingerprint={d}");
    assert_eq!(enrol_line(&line).unwrap().len(), 6);
    assert!(enrol_line(&line.replace("asset=", "assets=")).is_err());
    assert!(enrol_line(&format!("{line} extra=1")).is_err());
    assert!(enrol_line(&line.replace("epoch=1", "epoch=x")).is_err());
}

/// The manager's own account writes its health record, so what is found there is not trusted
/// to be a small file: a pipe is not waited for, and a link or a large file is not read.
#[test]
fn the_manager_health_record_is_read_only_from_a_bounded_regular_file() {
    let t = tempfile::tempdir().unwrap();
    let read = |p: &Path| {
        let (tx, rx) = std::sync::mpsc::channel();
        let p = p.to_owned();
        std::thread::spawn(move || tx.send(manager_health(&p)));
        rx.recv_timeout(Duration::from_secs(30)).expect("the read did not end")
    };
    let record = t.path().join("health.json");
    std::fs::write(&record, b"{}").unwrap();
    assert_eq!(read(&record).as_deref(), Some(&b"{}"[..]));
    let link = t.path().join("link.json");
    std::os::unix::fs::symlink(&record, &link).unwrap();
    assert_eq!(read(&link), None);
    let large = t.path().join("large.json");
    std::fs::File::create(&large).unwrap().set_len(MAX_HEALTH_BYTES).unwrap();
    assert_eq!(read(&large), None);
    let pipe = t.path().join("pipe.json");
    nix::unistd::mkfifo(&pipe, nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR).unwrap();
    assert_eq!(read(&pipe), None);
}

#[test]
fn device_rows_and_allow_lists() {
    let d = "b".repeat(64);
    let rows = device_rows(&format!("status=active device={d} last_contact=1800000000 records=3\nstatus=revoked device={d} last_contact=0 records=0\n")).unwrap();
    assert_eq!(rows.first().unwrap().last_contact, Some(1_800_000_000));
    assert!(device_rows("status=weird device=x last_contact=0 records=0").is_err());
    assert_eq!(allow_addresses("[Service]\nIPAddressAllow=192.0.2.10\nIPAddressAllow=192.0.2.11/32\n"), ["192.0.2.10", "192.0.2.11"]);
    assert_eq!(allow_addresses("192.0.2.10/32 2001:db8::1/128"), ["192.0.2.10", "2001:db8::1"]);
    assert!(allow_addresses("[Service]\nIPAddressAllow=192.0.2.10\nIPAddressAllow=\n").is_empty());
}

/// A machine that answers each step from a queue, and remembers every step and script.
struct Scripted {
    replies: RefCell<BTreeMap<String, VecDeque<Reply>>>,
    seen: RefCell<Vec<String>>,
    scripts: RefCell<Vec<String>>,
}

impl Scripted {
    fn new() -> Self {
        Scripted { replies: RefCell::new(BTreeMap::new()), seen: RefCell::new(vec![]), scripts: RefCell::new(vec![]) }
    }
    fn push(&self, step: &str, r: Reply) {
        self.replies.borrow_mut().entry(step.into()).or_default().push_back(r);
    }
    fn set(&self, step: &str, r: Reply) {
        let mut q = self.replies.borrow_mut();
        let e = q.entry(step.into()).or_default();
        e.clear();
        e.push_back(r);
    }
    fn seen(&self, step: &str) -> usize {
        self.seen.borrow().iter().filter(|s| *s == step).count()
    }
}

impl Transport for Scripted {
    fn describe(&self) -> String {
        "scripted".into()
    }
    fn run(&self, script: &str, _: Duration) -> Result<Reply> {
        let step = script.lines().rev().find_map(|l| l.strip_prefix("say done ")).unwrap_or_default().to_owned();
        self.seen.borrow_mut().push(step.clone());
        self.scripts.borrow_mut().push(script.to_owned());
        let r = self.replies.borrow_mut().get_mut(&step).and_then(VecDeque::pop_front);
        r.ok_or(rej("scripted_no_reply"))
    }
}

struct Same<'a>(&'a Scripted);
impl Reacher for Same<'_> {
    fn reach<'s>(&'s self, _: &Machine) -> Box<dyn Transport + 's> {
        Box::new(Borrowed(self.0))
    }
}
struct Borrowed<'a>(&'a Scripted);
impl Transport for Borrowed<'_> {
    fn describe(&self) -> String {
        "scripted".into()
    }
    fn run(&self, script: &str, t: Duration) -> Result<Reply> {
        self.0.run(script, t)
    }
}

fn reply(step: &str, fields: &[(&str, String)]) -> Reply {
    let mut f: BTreeMap<String, String> = fields.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect();
    f.insert("done".into(), step.into());
    f.insert("started".into(), step.into());
    Reply { status: Some(0), fields: f, failed: None, stderr_tail: String::new(), timed_out: false }
}

fn failed(step: &str, code: &str, fields: &[(&str, String)]) -> Reply {
    let mut r = reply(step, fields);
    r.fields.remove("done");
    r.status = Some(3);
    r.failed = Some(code.into());
    r
}

fn b64(s: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(s)
}

/// Fields of a probe reply, edited in place by a test case.
type Fields = Vec<(&'static str, String)>;
type ProbeEdit = Box<dyn Fn(&Rig, &mut Fields)>;

struct Rig {
    _t: tempfile::TempDir,
    root: std::path::PathBuf,
    list: FleetList,
    list_text: String,
    s: Scripted,
    dev: String,
    now: i64,
}

impl Rig {
    fn probe_fields(&self, program_sha: &str, config_sha: &str) -> Vec<(&'static str, String)> {
        vec![
            ("uid", "0".into()),
            ("user", "root".into()),
            ("now", self.now.to_string()),
            ("arch", "not_elf".into()),
            ("libc", "glibc 2.36".into()),
            ("tools_missing", String::new()),
            ("free_kb", "10000000".into()),
            ("mem_available_kb", "1000000".into()),
            ("route_address", "192.0.2.11".into()),
            ("program_sha256", program_sha.into()),
            ("config_sha256", config_sha.into()),
            ("config_has_audit", "no".into()),
            ("pid", "4242".into()),
            ("auditd", "running".into()),
            ("audit_log_meta", "root:root 600".into()),
            ("audit_dir_meta", "root:root 700".into()),
            ("audit_log_group", String::new()),
        ]
    }

    fn rows(&self, t: i64) -> Reply {
        reply("gateway_status", &[("now", self.now.to_string()), ("devices_rc", "0".into()), ("devices_b64", b64(&format!("status=active device={} last_contact={t} records=0\n", self.dev))), ("devices_err_b64", String::new())])
    }

    fn fleet<'a>(&'a self, r: &'a Same<'a>) -> Fleet<'a> {
        let mut f = Fleet::new(&self.list, r);
        f.poll = Duration::from_millis(1);
        f.delivery_wait = Duration::from_millis(150);
        f.manager_wait = Duration::from_millis(50);
        f
    }

    fn fleet_sha(&self) -> String {
        spud_proto::digest::sha256_hex(&std::fs::read(&self.list.fleet.agent_program).unwrap()).to_string()
    }
}

/// An enrolled `host1` (authority, gateway and device certificates) on a scripted machine.
fn rig(edit: impl Fn(String) -> String, program: &[u8]) -> Rig {
    let t = crate::pki::tests::private_tmp();
    let root = t.path().to_path_buf();
    let pki_dir = root.join("pki");
    std::fs::create_dir(&pki_dir).unwrap();
    std::fs::set_permissions(&pki_dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    crate::pki::init(&pki_dir, "test", pki::now_unix()).unwrap();
    let a = Authority::open(&pki_dir).unwrap();
    let (_, gw_req) = crate::pki::tests::request();
    a.issue("gateway", Kind::Gateway, Some("gateway.example.test"), &gw_req, pki::now_unix(), true).unwrap();
    let (_, req) = crate::pki::tests::request();
    let dev = a.issue("host1", Kind::Device, None, &req, pki::now_unix(), true).unwrap().record.key_sha256;
    let prog = root.join("spud-agent");
    std::fs::write(&prog, program).unwrap();
    let text = crate::fleet_list::tests::example(None)
        .replace("/var/lib/spudctl-fleet", &root.join("state").to_string_lossy())
        .replace("/var/lib/spudctl-pki", &pki_dir.to_string_lossy())
        .replace("/opt/spudguard/build/spud-agent\"", &format!("{}\"", prog.to_string_lossy()))
        .replace("/var/lib/spudguard-shadow/shadow-manager-1/health.json", &root.join("manager-health.json").to_string_lossy());
    let list_text = edit(text);
    let list = FleetList::parse(&list_text).unwrap();
    Rig { _t: t, root, list, list_text, s: Scripted::new(), dev, now: pki::now_unix() }
}

/// The replies of an upgrade that replaces the program and the configuration.
fn upgrade_replies(g: &Rig, delivers: bool) {
    let s = &g.s;
    s.push("probe", reply("probe", &g.probe_fields("old", "old")));
    s.push("gateway_status", g.rows(g.now - 30));
    for _ in 0..400 {
        s.push("gateway_status", g.rows(if delivers { g.now + 10 } else { g.now - 30 }));
    }
    s.push("push", reply("push", &[("size", std::fs::metadata(&g.list.fleet.agent_program).unwrap().len().to_string())]));
    s.push("upgrade_check", reply("upgrade_check", &[("config_check", "ok".into())]));
    s.push("upgrade_replace", reply("upgrade_replace", &[("kept_program", "/var/lib/spudctl-remote/kept/_usr_local_bin_spud-agent.before-x".into()), ("kept_config", "/var/lib/spudctl-remote/kept/_etc_spudguard_agent.toml.before-x".into())]));
    s.push("restart_decide", reply("restart_decide", &[("pid", "4242".into()), ("needed", "yes".into()), ("reasons", " program_changed settings_changed:agent.toml".into())]));
    s.push("restart", reply("restart", &[("asked_at", g.now.to_string()), ("active", "active".into())]));
    s.push("upgrade_rollback", reply("upgrade_rollback", &[("restored_at", (g.now + 6).to_string())]));
}

fn status_of(v: &Value) -> &str {
    v.get("status").and_then(Value::as_str).unwrap_or_default()
}

#[test]
fn upgrade_keeps_the_new_program_when_delivery_resumes() {
    let g = rig(|t| t, b"new program");
    upgrade_replies(&g, true);
    let r = Same(&g.s);
    let mut f = g.fleet(&r);
    let out = f.upgrade("host1").unwrap();
    assert_eq!(status_of(&out), "upgraded", "{out:?}");
    assert_eq!(g.s.seen("upgrade_rollback"), 0);
    assert_eq!(g.s.seen("restart"), 1);
    let text = spud_proto::canonical::to_string(&out);
    assert!(text.contains("restarted (program_changed settings_changed:agent.toml)"), "{text}");
    // The agent's step order: probe first, check before any replacement, restart last.
    let order: Vec<String> = g.s.seen.borrow().iter().filter(|x| *x != "gateway_status").cloned().collect();
    assert_eq!(order, ["probe", "push", "upgrade_check", "upgrade_replace", "restart_decide", "restart"]);
}

#[test]
fn upgrade_rolls_back_by_itself_when_delivery_does_not_resume() {
    let g = rig(|t| t, b"new program");
    upgrade_replies(&g, false);
    let r = Same(&g.s);
    let mut f = g.fleet(&r);
    let out = f.upgrade("host1").unwrap();
    assert_eq!(status_of(&out), "rolled_back", "{out:?}");
    assert_eq!(out.get("reason").and_then(Value::as_str), Some("delivery_not_seen"));
    let rollback = g.s.scripts.borrow().iter().find(|s| s.contains("say done upgrade_rollback")).cloned().unwrap();
    assert!(rollback.contains("_usr_local_bin_spud-agent.before-x") && rollback.contains("_etc_spudguard_agent.toml.before-x"), "both kept files go back");
}

#[test]
fn a_refused_configuration_replaces_nothing_and_restarts_nothing() {
    let g = rig(|t| t, b"new program");
    upgrade_replies(&g, true);
    let stderr = "{\"fields\":{\"message\":\"source_refused\",\"source\":\"files\",\"code\":\"fim_extra_root\"}}\n{\"fields\":{\"message\":\"agent_failed\",\"code\":\"fim_extra_root\"}}\n";
    g.s.set("upgrade_check", failed("upgrade_check", "agent_refuses_its_configuration", &[("check_rc", "2".into()), ("check_stderr_b64", b64(stderr))]));
    let r = Same(&g.s);
    let mut f = g.fleet(&r);
    let out = f.upgrade("host1").unwrap();
    assert_eq!(out.get("code").and_then(Value::as_str), Some("agent_refuses_its_configuration"), "{out:?}");
    assert_eq!(out.get("failed").and_then(|f| f.get("agent_code")).and_then(Value::as_str), Some("fim_extra_root"));
    assert_eq!(out.get("failed").and_then(|f| f.get("step")).and_then(Value::as_str), Some("check"));
    for step in ["upgrade_replace", "restart_decide", "restart", "upgrade_rollback"] {
        assert_eq!(g.s.seen(step), 0, "{step} must not run after a refusal");
    }
}

#[test]
fn a_current_agent_is_left_alone_and_the_run_says_so() {
    let g = rig(|t| t, b"new program");
    let r = Same(&g.s);
    let f = g.fleet(&r);
    let cfg = f.config_text(g.list.machine("host1").unwrap(), &g.dev, false).ok().unwrap();
    let cfg_sha = spud_proto::digest::sha256_hex(cfg.as_bytes()).to_string();
    drop(f);
    g.s.push("probe", reply("probe", &g.probe_fields(&g.fleet_sha(), &cfg_sha)));
    g.s.push("gateway_status", g.rows(g.now - 30));
    g.s.push("restart_decide", reply("restart_decide", &[("pid", "4242".into()), ("needed", "no".into())]));
    let mut f = g.fleet(&r);
    let out = f.upgrade("host1").unwrap();
    assert_eq!(status_of(&out), "current", "{out:?}");
    assert_eq!(out.get("agent").and_then(Value::as_str), Some("left_alone: current"));
    for step in ["push", "upgrade_check", "upgrade_replace", "restart"] {
        assert_eq!(g.s.seen(step), 0, "{step}");
    }
    // A running program that is not the installed one is restarted although nothing is replaced.
    g.s.push("probe", reply("probe", &g.probe_fields(&g.fleet_sha(), &cfg_sha)));
    g.s.push("gateway_status", g.rows(g.now - 30));
    g.s.push("restart_decide", reply("restart_decide", &[("pid", "4242".into()), ("needed", "yes".into()), ("reasons", " program_changed".into())]));
    g.s.push("restart", reply("restart", &[("asked_at", g.now.to_string()), ("active", "active".into())]));
    g.s.push("gateway_status", g.rows(g.now + 10));
    let mut f = g.fleet(&r);
    let out = f.upgrade("host1").unwrap();
    assert_eq!(status_of(&out), "restarted", "{out:?}");
}

#[test]
fn announcements_come_before_any_replacement() {
    let g = rig(
        |t| t.replace("[manager]\n", "[manager]\nstate = \"/var/lib/spudguard-shadow/shadow-manager-1\"\n"),
        b"new program",
    );
    upgrade_replies(&g, true);
    let r = Same(&g.s);
    let mut f = g.fleet(&r);
    let out = f.upgrade("host1").unwrap();
    assert_eq!(out.get("code").and_then(Value::as_str), Some("announce_first"), "{out:?}");
    let cmds = spud_proto::canonical::to_string(out.get("announce_commands").unwrap());
    assert!(cmds.contains(&format!("--path /usr/local/bin/spud-agent --sha256 {}", g.fleet_sha())), "{cmds}");
    assert!(cmds.contains("--path /etc/spudguard/agent.toml") && cmds.contains("--asset 002") && cmds.contains("sudo -u spudguard-shadow"));
    assert_eq!(g.s.seen("upgrade_replace"), 0, "nothing replaced before the announcement");
    // Repeated with --announced, the run goes on.
    upgrade_replies(&g, true);
    let mut f = g.fleet(&r);
    f.announced = true;
    let out = f.upgrade("host1").unwrap();
    assert_eq!(status_of(&out), "upgraded", "{out:?}");
    // With `announce = "run"`, the tool runs `spudd announce-change` itself, one file after another, before replacing.
    let g = rig(
        |t| t.replace("[manager]\n", "[manager]\nstate = \"/var/lib/spudguard-shadow/shadow-manager-1\"\nannounce = \"run\"\n"),
        b"new program",
    );
    upgrade_replies(&g, true);
    g.s.push("announce", reply("announce", &[("rc", "0".into()), ("err_b64", String::new())]));
    g.s.push("announce", reply("announce", &[("rc", "0".into()), ("err_b64", String::new())]));
    let r = Same(&g.s);
    let mut f = g.fleet(&r);
    let out = f.upgrade("host1").unwrap();
    assert_eq!(status_of(&out), "upgraded", "{out:?}");
    let order: Vec<String> = g.s.seen.borrow().iter().filter(|x| ["announce", "upgrade_replace"].contains(&x.as_str())).cloned().collect();
    assert_eq!(order, ["announce", "announce", "upgrade_replace"]);
}

#[test]
fn the_probe_stops_on_what_real_installs_ran_into() {
    let cases: Vec<(&str, ProbeEdit, &[u8])> = vec![
        ("clock_difference_too_large", Box::new(|g, f| f[2].1 = (g.now + 400).to_string()), b"new program"),
        ("architecture_differs", Box::new(|_, f| f[3].1 = "aarch64".into()), b"new program"),
        ("libc_too_old", Box::new(|_, _| {}), b"new program GLIBC_2.39\0"),
        ("libc_missing", Box::new(|_, f| f[4].1 = String::new()), b"new program GLIBC_2.17\0"),
        ("not_enough_space", Box::new(|_, f| f[6].1 = "10".into()), b"new program"),
        ("not_enough_memory", Box::new(|_, f| f[7].1 = "1000".into()), b"new program"),
        ("tools_missing", Box::new(|_, f| f[5].1 = " setpriv".into()), b"new program"),
        ("route_address_unknown", Box::new(|_, f| f[8].1 = "unknown".into()), b"new program"),
        ("machine_address_differs_from_list", Box::new(|_, f| f[8].1 = "192.0.2.99".into()), b"new program"),
    ];
    for (code, edit, program) in cases {
        let g = rig(|t| t, program);
        let mut fields = g.probe_fields("old", "old");
        edit(&g, &mut fields);
        g.s.push("probe", reply("probe", &fields));
        let r = Same(&g.s);
        let mut f = g.fleet(&r);
        let out = f.upgrade("host1").unwrap();
        assert_eq!(out.get("code").and_then(Value::as_str), Some(code), "{out:?}");
        assert_eq!(g.s.seen.borrow().as_slice(), ["probe"], "{code}: nothing after the probe");
        assert!(out.get("far_side").and_then(Value::as_str).unwrap().starts_with("ran; failed at step probe"));
    }
}

#[test]
fn an_address_move_stops_the_run_until_it_is_accepted() {
    let g = rig(|t| t, b"new program");
    g.s.push("probe", reply("probe", &g.probe_fields("old", "old")));
    g.s.push("gateway_status", g.rows(g.now - 30));
    let r = Same(&g.s);
    let mut f = g.fleet(&r);
    let _ = f.upgrade("host1").unwrap();
    let recorded = g.root.join("state/machines/host1/address.txt");
    assert_eq!(std::fs::read_to_string(&recorded).unwrap(), "192.0.2.11\n", "the first probe records the address");
    // The machine now reaches the gateway from another address; the list was changed to it.
    let moved = rig(|t| t.replace("address = \"192.0.2.11\"", "address = \"192.0.2.12\""), b"new program");
    std::fs::create_dir_all(moved.root.join("state/machines/host1")).unwrap();
    for d in ["state", "state/machines", "state/machines/host1"] {
        std::fs::set_permissions(moved.root.join(d), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    }
    spud_store::fs::write_private_file_atomic(&moved.root.join("state/machines/host1/address.txt"), b"192.0.2.11\n").unwrap();
    let mut fields = moved.probe_fields("old", "old");
    fields[8].1 = "192.0.2.12".into();
    moved.s.push("probe", reply("probe", &fields));
    let r2 = Same(&moved.s);
    let mut f = moved.fleet(&r2);
    let out = f.upgrade("host1").unwrap();
    assert_eq!(out.get("code").and_then(Value::as_str), Some("machine_address_moved"), "{out:?}");
    assert!(out.get("detail").and_then(Value::as_str).unwrap().contains("fleet accept-address --list LIST --machine host1 --address 192.0.2.12"));
    // Accepting another address than the list's is refused; the list's is accepted.
    let mut f = moved.fleet(&r2);
    assert_eq!(f.accept_address("host1", "192.0.2.13").unwrap_err().code(), "fleet_list_says_another_address");
    let ok = f.accept_address("host1", "192.0.2.12").unwrap();
    assert_eq!(ok.get("previous").and_then(Value::as_str), Some("192.0.2.11"));
    moved.s.push("probe", reply("probe", &fields));
    moved.s.push("gateway_status", moved.rows(moved.now - 30));
    let mut f = moved.fleet(&r2);
    let out = f.upgrade("host1").unwrap();
    assert_ne!(out.get("code").and_then(Value::as_str), Some("machine_address_moved"), "{out:?}");
}

#[test]
fn the_audit_source_waits_for_a_dated_dry_run_note() {
    let audit = |extra: &str| {
        let e = extra.to_owned();
        rig(move |t| t.replace("[[machine]]\nname = \"host1\"", &format!("[[machine]]\nname = \"host1\"\n{e}")).replace("files = { detect = true", "groups = [\"spudguard-audit\"]\nfiles = { detect = true"), b"new program")
    };
    let probe_with = |g: &Rig, edit: &dyn Fn(&mut Fields)| {
        let mut f = g.probe_fields("old", "old");
        edit(&mut f);
        g.s.push("probe", reply("probe", &f));
        let r = Same(&g.s);
        let mut fl = g.fleet(&r);
        let p = fl.probe(g.list.machine("host1").unwrap());
        (p, std::mem::take(&mut fl.log))
    };
    // No note: held, and the dry-run command is said.
    let g = audit("audit = { kind = \"audit_exec\" }");
    let (p, log) = probe_with(&g, &|_| {});
    assert!(!p.ok().unwrap().include_audit);
    let text = spud_proto::canonical::to_string(&Value::from(log));
    assert!(text.contains("audit source held") && text.contains("audit_live 30 /var/log/audit/audit.log"), "{text}");
    // A note, but the agent's account cannot read the log: stop.
    let g = audit("audit = { kind = \"audit_exec\", live_dry_run = \"2026-11-10: audit_live 30 min, verdict clean\" }");
    let (p, _) = probe_with(&g, &|_| {});
    assert_eq!(p.err().unwrap().code, "audit_log_not_readable_by_agent");
    // A note and a log group the unit has: included.
    let (p, _) = probe_with(&g, &|f| {
        f[14].1 = "root:spudguard-audit 640".into();
        f[15].1 = "root:spudguard-audit 750".into();
    });
    assert!(p.ok().unwrap().include_audit);
    // No note, but the agent there already reads an audit source: kept.
    let g = audit("audit = { kind = \"audit_exec\" }");
    let (p, _) = probe_with(&g, &|f| {
        f[11].1 = "yes".into();
        f[14].1 = "root:spudguard-audit 640".into();
        f[15].1 = "root:spudguard-audit 750".into();
    });
    assert!(p.ok().unwrap().include_audit);
    // The plan names the gate and the command.
    let r = Same(&g.s);
    let plan = spud_proto::canonical::to_string(&g.fleet(&r).plan(Some("host1")).unwrap());
    assert!(plan.contains("HELD until a live dry run there is noted") && plan.contains("journal: native_journal (no dry-run note needed)"), "{plan}");
}

#[test]
fn the_old_address_list_goes_back_when_enrolled_devices_are_not_accepted_again() {
    let g = rig(|t| t, b"new program");
    let allow_old = "[Service]\nIPAddressAllow=192.0.2.10\n";
    let status = |t: i64| {
        let mut r = g.rows(t);
        r.fields.insert("allow_b64".into(), b64(allow_old));
        r.fields.insert("allow_effective".into(), "192.0.2.10".into());
        r.fields.insert("health_b64".into(), b64(&format!("{{\"generated_at\": {}}}", g.now + 100)));
        r
    };
    g.s.push("gateway_status", status(g.now - 30));
    for _ in 0..400 {
        g.s.push("gateway_status", status(g.now - 30));
    }
    g.s.push("allow_write", reply("allow_write", &[("allow", "replaced".into()), ("allow_effective", "192.0.2.10 192.0.2.11".into())]));
    g.s.push("allow_write", reply("allow_write", &[("allow", "replaced".into()), ("allow_effective", "192.0.2.10".into())]));
    g.s.push("restart", reply("restart", &[("asked_at", g.now.to_string()), ("active", "active".into())]));
    g.s.push("restart", reply("restart", &[("asked_at", g.now.to_string()), ("active", "active".into())]));
    let r = Same(&g.s);
    let mut f = g.fleet(&r);
    let e = f.s_gateway_allow(g.list.machine("host1").unwrap()).err().unwrap();
    assert_eq!(e.code, "gateway_devices_not_back");
    assert!(e.detail.contains("put back"), "{}", e.detail);
    assert_eq!((g.s.seen("allow_write"), g.s.seen("restart")), (2, 2));
    let restore = g.s.scripts.borrow().iter().filter(|s| s.contains("say done allow_write")).nth(1).cloned().unwrap();
    assert!(restore.contains(&b64(allow_old)), "the old list is written back");
    // The restart is of the gateway's unit, never the agent's.
    let restart = g.s.scripts.borrow().iter().find(|s| s.contains("say done restart")).cloned().unwrap();
    assert!(restart.contains("spudguard-gateway.service") && !restart.contains("spud-agent.service"));
}

#[test]
fn the_firewall_rule_is_printed_and_added_only_on_request_and_exactly() {
    let g = rig(|t| t.replace("server_name = \"gateway.example.test\"\n", "server_name = \"gateway.example.test\"\nfirewall = { kind = \"nftables\", chain = \"input\" }\n"), b"new program");
    let before = "table inet filter {\n\tchain input { # handle 1\n\t\tct state established accept # handle 4\n\t}\n}\n";
    let after = before.replace("\t}\n}", "\t\tip saddr 192.0.2.11 tcp dport 8443 accept # handle 9\n\t}\n}");
    let m = g.list.machine("host1").unwrap().clone();
    let r = Same(&g.s);
    // Without the flag: printed, nothing added.
    g.s.push("firewall_list", reply("firewall_list", &[("list_b64", b64(before))]));
    let mut f = g.fleet(&r);
    f.s_firewall(&m).ok().unwrap();
    assert_eq!(g.s.seen("firewall_add"), 0);
    assert!(spud_proto::canonical::to_string(&Value::from(f.log.clone())).contains("nft add rule inet filter input ip saddr 192.0.2.11 tcp dport 8443 accept"));
    // With the flag, exactly the rule: added.
    g.s.push("firewall_list", reply("firewall_list", &[("list_b64", b64(before))]));
    g.s.push("firewall_add", reply("firewall_add", &[("list_b64", b64(&after))]));
    let mut f = g.fleet(&r);
    f.apply_firewall = true;
    f.s_firewall(&m).ok().unwrap();
    let add = g.s.scripts.borrow().iter().find(|s| s.contains("say done firewall_add")).cloned().unwrap();
    assert!(add.contains("\n192.0.2.11\n") && add.contains("\n8443\n"), "the address and port travel as values");
    // Another rule changed meanwhile: the added rule is taken out again.
    g.s.push("firewall_list", reply("firewall_list", &[("list_b64", b64(before))]));
    g.s.push("firewall_add", reply("firewall_add", &[("list_b64", b64(&after.replace("established", "established,related")))]));
    g.s.push("firewall_undo", reply("firewall_undo", &[("undone", "yes".into())]));
    let mut f = g.fleet(&r);
    f.apply_firewall = true;
    let e = f.s_firewall(&m).err().unwrap();
    assert_eq!(e.code, "firewall_change_not_exact");
    let undo = g.s.scripts.borrow().iter().find(|s| s.contains("say done firewall_undo")).cloned().unwrap();
    assert!(undo.contains("\n9\n"), "removed by its handle");
    // Already there: unchanged.
    g.s.push("firewall_list", reply("firewall_list", &[("list_b64", b64(&after))]));
    let mut f = g.fleet(&r);
    f.apply_firewall = true;
    f.s_firewall(&m).ok().unwrap();
    assert_eq!(g.s.seen("firewall_add"), 2);
}

#[test]
fn status_shows_builds_delivery_since_start_failing_sources_and_expiry() {
    let g = rig(|t| t, b"new program");
    let health = serde_json::json!({"agent_devices": {"named": [{"agent_id": "002", "name": "host1", "health": {"seen": true, "failing_sources": [["journal", "journal_helper_exited"]]}}]}});
    std::fs::write(g.root.join("manager-health.json"), health.to_string()).unwrap();
    g.s.push("gateway_status", g.rows(g.now - 20));
    // The far side's clock is 100 s ahead: its process start is taken back to this clock.
    let far = g.now + 100;
    let st = |step: &str| {
        reply(step, &[("now", far.to_string()), ("program_sha256", g.fleet_sha()), ("pid", "77".into()), ("process_start", (far - 60).to_string()), ("running_sha256", "older".into()), ("show_b64", b64("ActiveState=active\nNRestarts=0\n"))])
    };
    g.s.push("agent_status", st("agent_status"));
    g.s.push("agent_status", st("agent_status"));
    let r = Same(&g.s);
    let f = g.fleet(&r);
    let v = f.status(Some("host1")).unwrap();
    let m = &v.get("machines").and_then(Value::as_array).unwrap()[0];
    let get = |k: &str| spud_proto::canonical::to_string(m.get(k).unwrap());
    assert_eq!(get("installed_build"), format!("\"{}\"", g.fleet_sha()));
    assert_eq!(get("running_build"), "\"older\"");
    assert_eq!(get("running_is_installed"), "false");
    assert_eq!(get("started_at"), (g.now - 60).to_string());
    assert_eq!(get("delivered_since_start"), "true", "{m:?}");
    assert_eq!(get("failing_sources"), "[\"journal=journal_helper_exited\"]");
    assert!(m.get("last_contact_age_seconds").and_then(Value::as_i64).is_some_and(|a| (20..30).contains(&a)));
    assert!(m.get("certificate_days_left").and_then(Value::as_i64).is_some_and(|d| d >= 360));
    assert_eq!(get("certificate_renew_due"), "false");
}

#[test]
fn a_run_that_never_reached_the_machine_says_nothing_was_sent_or_run() {
    for (argv, cause) in [("[\"/bin/sh\", \"-c\", \"exit 255\"]", "cannot_connect"), ("[\"/nonexistent/spudctl-ssh\"]", "cannot_connect"), ("[\"/bin/sh\", \"-c\", \"exit 1\"]", "transport_failed")] {
        let g = rig(move |t| t.replace("command = [\"/usr/bin/ssh\", \"-T\", \"host1\", \"/bin/sh\", \"-s\"]", &format!("command = {argv}")), b"new program");
        let r = ByList;
        let mut f = Fleet::new(&g.list, &r);
        let out = f.add("host1").unwrap();
        assert_eq!(status_of(&out), "failed");
        let failed = out.get("failed").unwrap();
        assert_eq!(failed.get("code").and_then(Value::as_str), Some(cause), "{out:?}");
        assert_eq!(failed.get("ran").and_then(Value::as_str), Some("no"));
        assert_eq!(out.get("anything_ran"), Some(&Value::from(false)));
        assert!(out.get("far_side").and_then(Value::as_str).unwrap().starts_with("nothing was sent or run"), "{out:?}");
    }
}

#[test]
fn plan_contacts_nothing_and_lists_every_step() {
    let g = rig(|t| t.replace("server_name = \"gateway.example.test\"\n", "server_name = \"gateway.example.test\"\nfirewall = { kind = \"iptables\", chain = \"INPUT\" }\n"), b"new program");
    let r = Same(&g.s);
    let f = g.fleet(&r);
    let v = f.plan(None).unwrap();
    assert!(g.s.seen.borrow().is_empty());
    let text = spud_proto::canonical::to_string(&v);
    for step in ADD_STEPS.iter().chain(UPGRADE_STEPS.iter()) {
        assert!(text.contains(&format!("\"step\":\"{step}\"")), "{step}");
    }
    assert!(text.contains(&g.dev));
    assert!(text.contains("iptables -I INPUT -s 192.0.2.11 -p tcp --dport 8443 -j ACCEPT"));
    assert!(text.contains("announce-change --state <manager state directory> --asset 002 --path /usr/local/bin/spud-agent"));
    assert!(text.contains("/var/lib/spudctl-remote/kept"));
}

#[test]
fn changing_commands_print_their_plan_unless_applied_and_remove_needs_the_machine_typed_back() {
    let g = rig(|t| t, b"program");
    let path = g.root.join("fleet.toml");
    std::fs::write(&path, &g.list_text).unwrap();
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let l = path.to_string_lossy().into_owned();
    let run = |extra: &[&str]| {
        let mut args: Vec<String> = vec!["fleet".into()];
        args.extend(extra.iter().map(|s| (*s).to_owned()));
        crate::ops_cli::execute(&args)
    };
    let issued_before = Authority::open(&g.list.fleet.pki_dir).unwrap().list().unwrap();
    let state_before: Vec<_> = std::fs::read_dir(&g.root).unwrap().map(|e| e.unwrap().file_name()).collect();
    // Without --apply (and with the old --plan alias) every changing command prints its plan.
    for verb in ["add", "enrol", "upgrade", "renew", "remove"] {
        for alias in [None, Some("--plan")] {
            let mut a = vec![verb, "--list", &l, "--machine", "host1"];
            if verb == "remove" { a.extend(["--revoke", "--purge"]); }
            a.extend(alias);
            let v = run(&a).unwrap();
            assert_eq!(status_of(&v), "plan", "{verb} {alias:?}");
            assert_eq!(v.get("execution").and_then(Value::as_str), Some("none"));
            assert_eq!(v.get("command").and_then(Value::as_str), Some(verb));
            let want = if verb == "remove" { "--apply --confirm host1" } else { "--apply" };
            assert_eq!(v.get("apply_with").and_then(Value::as_str), Some(want), "{verb}");
        }
    }
    let v = run(&["accept-address", "--list", &l, "--machine", "host1", "--address", "192.0.2.11"]).unwrap();
    assert_eq!(status_of(&v), "plan");
    // Nothing was reached, written, revoked or retired.
    assert!(g.s.seen.borrow().is_empty());
    assert_eq!(Authority::open(&g.list.fleet.pki_dir).unwrap().list().unwrap(), issued_before);
    let state_after: Vec<_> = std::fs::read_dir(&g.root).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(state_after, state_before);
    // Remove cannot be undone (the key is deleted there; --revoke is for ever): it needs the
    // machine typed back, checked before anything is read from the machine.
    let code = |a: &[&str]| run(a).unwrap_err().code();
    assert_eq!(code(&["remove", "--list", &l, "--machine", "host1", "--revoke", "--apply"]), "confirm_required");
    assert_eq!(code(&["remove", "--list", &l, "--machine", "host1", "--revoke", "--apply", "--confirm", "host2"]), "confirm_mismatch");
    assert_eq!(code(&["remove", "--list", &l, "--machine", "host1", "--plan", "--apply", "--confirm", "host1"]), "invalid_arguments");
    assert_eq!(code(&["add", "--list", &l, "--machine", "host1", "--apply", "--confirm", "host1"]), "invalid_arguments");
    assert_eq!(Authority::open(&g.list.fleet.pki_dir).unwrap().list().unwrap(), issued_before);
}

/// The gateway's own machine (`main`, the shared configuration folder) between preflight
/// and verify: its device issued, its agent line and request kept, the shipped unit file.
struct SharedAdd {
    g: Rig,
    device: String,
    request: String,
}

fn shared_add() -> SharedAdd {
    let mut g = rig(|t| t, b"new program");
    let unit = g.root.join("spud-agent.service");
    std::fs::write(&unit, b"[Service]\nExecStart=/usr/local/bin/spud-agent --supervise\n").unwrap();
    std::fs::set_permissions(&unit, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    g.list = FleetList::parse(&g.list_text.replace("/opt/spudguard/build/spud-agent.service", &unit.to_string_lossy())).unwrap();
    let a = Authority::open(&g.list.fleet.pki_dir).unwrap();
    let (_, req) = crate::pki::tests::request();
    let rec = a.issue("main", Kind::Device, None, &req, pki::now_unix(), true).unwrap().record;
    let m = g.list.machine("main").unwrap();
    let st = MachineState::open(&g.list, "main").unwrap();
    let line = format!(
        "device={} asset={} epoch={} generation={} policy={} fingerprint={}",
        rec.key_sha256,
        m.asset,
        fl::EPOCH,
        fl::PIN_GENERATION,
        st.policy(m, false).unwrap(),
        rec.fingerprint
    );
    st.write("agent-line.txt", &format!("{line}\n")).unwrap();
    let request = serde_json::json!({ "device": rec.key_sha256 }).to_string();
    let s = &g.s;
    let rows = |text: String| reply("gateway_status", &[("now", g.now.to_string()), ("devices_rc", "0".into()), ("devices_b64", b64(&text)), ("devices_err_b64", String::new())]);
    // preflight: the gateway, then the shared folder's baseline.
    s.push("gateway_status", rows(String::new()));
    s.push("baseline", reply("baseline", &[("baseline_sha256", "a".repeat(64)), ("baseline_entries", "40".into())]));
    // enrol: not yet enrolled; the gateway asks for confirmation, then applies.
    s.push("gateway_status", rows(String::new()));
    s.push("enrol", reply("enrol", &[("rc", "3".into()), ("out_b64", b64(&format!("{line}\n"))), ("err_b64", b64("confirm_required\n"))]));
    s.push("enrol", reply("enrol", &[("rc", "0".into()), ("out_b64", b64(&format!("enrolled device={} applied=yes\n", rec.key_sha256))), ("err_b64", String::new())]));
    // start: not running yet, started.
    s.push("restart_decide", reply("restart_decide", &[("pid", "0".into()), ("needed", "yes".into()), ("reasons", " not_running".into())]));
    s.push("start", reply("start", &[("start", "started".into()), ("active", "active".into())]));
    s.push("stop", reply("stop", &[("stopped", "yes".into())]));
    // verify: the unit as shipped, and the device heard from after the start.
    for _ in 0..400 {
        s.push("gateway_status", rows(format!("status=active device={} last_contact={} records=5\n", rec.key_sha256, g.now + 100)));
    }
    SharedAdd { device: rec.key_sha256, request, g }
}

impl SharedAdd {
    fn baseline(&self, sha: char) {
        self.g.s.push("baseline", reply("baseline", &[("baseline_sha256", sha.to_string().repeat(64)), ("baseline_entries", "41".into())]));
    }

    fn verify_reply(&self, f: &Fleet<'_>) {
        let acc = f.layout.account.clone();
        let unit_sha = spud_proto::digest::sha256_hex(f.unit_text().unwrap().as_bytes()).to_string();
        self.g.s.push(
            "verify",
            reply(
                "verify",
                &[
                    ("show_b64", b64("ActiveState=active\nNRestarts=0\nMemoryCurrent=20000000\n")),
                    ("unit_processes", "spud-agent journalctl".into()),
                    ("listeners", "0".into()),
                    ("key_meta", format!("{acc}:{acc} 600")),
                    ("config_meta", "root:root 644".into()),
                    ("state_meta", format!("{acc}:{acc} 700")),
                    ("unit_sha256", unit_sha),
                ],
            ),
        );
    }

    /// Run `preflight`, `enrol`, `start` and `verify` in order; the first failure ends it.
    fn run(&self, f: &mut Fleet<'_>) -> (Vec<&'static str>, Option<StepError>) {
        let m = self.g.list.machine("main").unwrap().clone();
        assert!(f.shared(&m), "main is the gateway's own machine");
        let mut c = AddCtx { device: Some(self.device.clone()), request_json: Some(self.request.clone()), ..AddCtx::default() };
        let mut done = vec![];
        for step in ["preflight", "enrol", "start", "verify"] {
            match f.add_step(&m, step, &mut c) {
                Ok(()) => done.push(step),
                Err(e) => return (done, Some(e)),
            }
        }
        (done, None)
    }
}

/// Live on a fresh install (F10): enrolment writes the device into the gateway's registry
/// under the shared folder, so the preflight baseline cannot be the one `start` compares
/// with. The folder is checked against it before enrolment and baselined again after.
#[test]
fn a_first_add_on_the_gateway_machine_survives_its_own_enrolment_of_the_registry() {
    let sa = shared_add();
    sa.baseline('a'); // before enrol: unchanged since preflight
    sa.baseline('b'); // after enrol: the registry now names the device
    sa.baseline('b'); // after start: nothing more changed
    let r = Same(&sa.g.s);
    let mut f = sa.g.fleet(&r);
    sa.verify_reply(&f);
    let (done, err) = sa.run(&mut f);
    assert!(err.is_none(), "{:?}", err.map(|e| (e.code, e.detail)));
    assert_eq!(done, ["preflight", "enrol", "start", "verify"]);
    assert_eq!((sa.g.s.seen("baseline"), sa.g.s.seen("enrol"), sa.g.s.seen("stop")), (4, 2, 0));
    // The order on the machine: baseline, check, enrol twice, baseline again, then start.
    let order: Vec<String> = sa.g.s.seen.borrow().iter().filter(|x| ["baseline", "enrol", "start"].contains(&x.as_str())).cloned().collect();
    assert_eq!(order, ["baseline", "baseline", "enrol", "enrol", "baseline", "start", "baseline"]);
    let enrol = f.log.iter().find(|n| n.get("step").and_then(Value::as_str) == Some("enrol")).unwrap();
    assert_eq!(enrol.get("outcome").and_then(Value::as_str), Some("enrolled"), "{enrol:?}");
}

/// A change under the shared folder before enrolment (by the steps that install the
/// agent, or anything else meanwhile) stops the run before the gateway is asked.
#[test]
fn a_change_in_the_shared_folder_before_enrolment_enrols_nothing() {
    let sa = shared_add();
    sa.baseline('c');
    let r = Same(&sa.g.s);
    let mut f = sa.g.fleet(&r);
    let (done, err) = sa.run(&mut f);
    assert_eq!(done, ["preflight"]);
    assert_eq!(err.unwrap().code, "shared_directory_changed");
    assert_eq!((sa.g.s.seen("enrol"), sa.g.s.seen("gateway_status"), sa.g.s.seen("start")), (0, 1, 0), "the gateway was not asked to enrol");
}

/// The new baseline after enrolment still holds `start` to its word: a change it makes
/// under the shared folder, the registry included, stops the agent and fails the run.
#[test]
fn a_change_in_the_shared_folder_by_the_start_still_stops_the_agent() {
    let sa = shared_add();
    sa.baseline('a');
    sa.baseline('b');
    sa.baseline('d'); // after start: something else changed
    let r = Same(&sa.g.s);
    let mut f = sa.g.fleet(&r);
    let (done, err) = sa.run(&mut f);
    assert_eq!(done, ["preflight", "enrol"]);
    let e = err.unwrap();
    assert_eq!((e.code.as_str(), e.ran), ("shared_directory_changed", "yes"));
    assert!(e.detail.contains("the agent was stopped"), "{}", e.detail);
    assert_eq!((sa.g.s.seen("start"), sa.g.s.seen("stop"), sa.g.s.seen("verify")), (1, 1, 0));
    // And the preflight baseline itself, were start to restore it, is no longer the one held.
    let sa = shared_add();
    sa.baseline('a');
    sa.baseline('b');
    sa.baseline('a');
    let r = Same(&sa.g.s);
    let mut f = sa.g.fleet(&r);
    let (_, err) = sa.run(&mut f);
    assert_eq!(err.unwrap().code, "shared_directory_changed");
}

/// The enrolment is recorded before the shared folder is baselined again (Wave 29D): when
/// that baseline cannot be taken, the receipt still names the device enrolled at the
/// gateway, the run fails at `enrol` with `ran = yes`, and `start` never runs on the
/// preflight baseline, which no longer holds.
#[test]
fn an_enrolment_whose_new_baseline_fails_is_still_in_the_receipt() {
    let sa = shared_add();
    sa.baseline('a'); // before enrol: unchanged since preflight
    sa.g.s.push("baseline", failed("baseline", "baseline_unreadable", &[])); // after enrol
    let r = Same(&sa.g.s);
    let mut f = sa.g.fleet(&r);
    let m = sa.g.list.machine("main").unwrap().clone();
    let mut c = AddCtx { device: Some(sa.device.clone()), request_json: Some(sa.request.clone()), ..AddCtx::default() };
    let out = f.add_steps(&m, &["preflight", "enrol", "start", "verify"], &mut c).unwrap();
    assert_eq!(status_of(&out), "failed", "{out:?}");
    let steps = out.get("steps").and_then(Value::as_array).unwrap();
    let enrol: Vec<&Value> = steps.iter().filter(|n| n.get("step").and_then(Value::as_str) == Some("enrol")).collect();
    assert_eq!(enrol.len(), 1, "{out:?}");
    assert_eq!(enrol[0].get("outcome").and_then(Value::as_str), Some("enrolled"), "{out:?}");
    assert_eq!(enrol[0].get("detail").and_then(|d| d.get("applied")), Some(&Value::from(true)));
    let failed = out.get("failed").unwrap();
    assert_eq!(failed.get("step").and_then(Value::as_str), Some("enrol"));
    assert_eq!(failed.get("code").and_then(Value::as_str), Some("baseline_unreadable"));
    assert_eq!(failed.get("ran").and_then(Value::as_str), Some("yes"));
    assert!(failed.get("detail").and_then(Value::as_str).unwrap().contains("enrolled at the gateway"), "{failed:?}");
    // `done` holds only completed steps; the enrolment shows in `steps` and in the undo.
    let names = |k: &str| -> Vec<String> { out.get(k).and_then(Value::as_array).unwrap().iter().map(|s| s.as_str().unwrap().to_owned()).collect() };
    assert_eq!(names("done"), ["preflight"]);
    assert_eq!(names("remaining"), ["enrol", "start", "verify"]);
    assert!(out.get("undo").and_then(Value::as_str).unwrap().contains("--revoke (the device was enrolled"), "{out:?}");
    assert!(steps.iter().all(|n| !["start", "verify"].contains(&n.get("step").and_then(Value::as_str).unwrap_or_default())));
    assert_eq!((sa.g.s.seen("enrol"), sa.g.s.seen("baseline"), sa.g.s.seen("restart_decide"), sa.g.s.seen("start"), sa.g.s.seen("verify")), (2, 3, 0, 0, 0));
    assert!(c.baseline.is_none(), "the preflight baseline is not kept for a later start");
}
