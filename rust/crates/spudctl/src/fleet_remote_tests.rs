//! Tests of the far-side steps: they run the real step bodies with `/bin/sh` on this
//! machine, as the current user, in a temporary directory (a rehearsal: `P_ROOT=0`).
use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn tmp() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

#[test]
fn verify_waits_only_the_booked_interval_in_a_container() {
    // End the far-side script at its first sleep. The fake manager's monotonic
    // timestamp is much larger than /proc/uptime in the invoking namespace.
    let script = format!(
        "P_SETTLE=17\nP_UNITNAME=spud-agent.service\nsystemctl() {{ echo 999999999999999; }}\nsleep() {{ echo \"$1\"; exit 0; }}\n{VERIFY}"
    );
    let out = std::process::Command::new("/bin/sh").args(["-c", &script]).output().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"17\n");
}

#[test]
fn values_never_reach_the_shell_as_code() {
    let hostile = "$(touch /tmp/spudctl-should-not-exist) `id` ; rm -rf / # '\"";
    let s = Script::new("echo", "say got \"$P_X\"").var("P_X", hostile).unwrap().var("P_ROOT", "0").unwrap();
    let r = Local.run(&s.render().unwrap(), Duration::from_secs(10)).unwrap();
    assert!(r.ok("echo"), "{r:?}");
    assert_eq!(r.get("got"), Some(hostile));
    assert!(!std::path::Path::new("/tmp/spudctl-should-not-exist").exists());
    // A line break or the delimiter word is refused before anything runs.
    assert!(Script::new("echo", "").var("P_X", "a\nb").is_err());
    assert!(Script::new("echo", "").var("P_X", "SPUDCTL_EOF_x").is_err());
    // A variable is set once.
    assert!(Script::new("echo", "").var("P_X", "a").unwrap().var("P_X", "b").is_err());
}

#[test]
fn blobs_round_trip_and_failures_carry_their_code() {
    let data: Vec<u8> = (0u8..=255).cycle().take(70_000).collect();
    let s = Script::new("b", "blob \"$P_B\" > \"$W/f\"\nsay sha \"$(sha \"$W/f\")\"\nemit back_b64 \"$W/f\" 100000")
        .var("P_ROOT", "0")
        .unwrap()
        .blob("P_B", &data)
        .unwrap();
    let r = s.run(&Local, Duration::from_secs(20)).unwrap();
    assert_eq!(r.blob("back_b64", 100_000).unwrap(), data);
    assert_eq!(r.get("sha"), Some(spud_proto::digest::sha256_hex(&data).to_string().as_str()));
    let f = Script::new("f", "fail some_code").var("P_ROOT", "0").unwrap().run(&Local, Duration::from_secs(10)).unwrap();
    assert_eq!(f.failed.as_deref(), Some("some_code"));
    assert!(f.started() && !f.ok("f"));
    // A rehearsal script never asks for root; a real one refuses without it (unless this test runs as root).
    let root = Script::new("r", "").var("P_ROOT", "1").unwrap().run(&Local, Duration::from_secs(10)).unwrap();
    if nix::unistd::geteuid().is_root() {
        assert!(root.ok("r"));
    } else {
        assert_eq!(root.failed.as_deref(), Some("not_root"));
        assert!(!root.started(), "a step refused for root must not have started");
        assert_eq!(root.not_started_cause(), Some("cannot_become_root"));
    }
}

#[test]
fn replies_are_bounded_and_checked() {
    assert_eq!(Reply::parse(Some(0), b"SPUDCTL a=1\nSPUDCTL a=2\n", b"").unwrap_err().code(), "remote_reply_repeated_key");
    assert_eq!(Reply::parse(Some(0), b"SPUDCTL A=1\n", b"").unwrap_err().code(), "remote_reply_shape");
    assert_eq!(Reply::parse(Some(0), b"SPUDCTL a=\x01\n", b"").unwrap_err().code(), "remote_reply_shape");
    let r = Reply::parse(Some(0), b"Welcome banner\nSPUDCTL done=x\n", b"").unwrap();
    assert!(r.ok("x"));
    let many: String = (0..70).map(|i| format!("SPUDCTL k{i}=v\n")).collect();
    assert_eq!(Reply::parse(Some(0), many.as_bytes(), b"").unwrap_err().code(), "remote_reply_too_many_fields");
    // Text carried as base64 is the machine's own: lines and tabs pass, characters that hide
    // text or change its reading order are refused.
    use base64::Engine;
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
    let with = |s: &str| Reply::parse(Some(0), format!("SPUDCTL t={}\n", b64(s)).as_bytes(), b"").unwrap();
    assert_eq!(with("table inet filter {\n\tchain input {\n").text("t", 1024).unwrap(), "table inet filter {\n\tchain input {\n");
    assert_eq!(with("café").text("t", 1024).unwrap(), "café");
    for bad in ["device=a\u{202e}b", "a\u{200b}b", "a\u{1b}[2Jb", "a\u{0085}b", "a\rb", "a\u{2028}b"] {
        assert_eq!(with(bad).text("t", 1024).unwrap_err().code(), "remote_reply_text", "{bad:?}");
    }
}

#[test]
fn a_command_transport_runs_its_configured_argv_with_the_script_on_stdin() {
    let t = CommandTransport { argv: vec!["/bin/sh".into(), "-s".into()] };
    let r = Script::new("c", "say hi there").var("P_ROOT", "0").unwrap().run(&t, Duration::from_secs(10)).unwrap();
    assert_eq!(r.get("hi"), Some("there"));
    // A step that started and then ran out of time says both.
    let slow = Script::new("s", "sleep 5").var("P_ROOT", "0").unwrap().run(&t, Duration::from_millis(500)).unwrap();
    assert!(slow.timed_out && slow.started() && !slow.ok("s"), "{slow:?}");
    assert_eq!(slow.not_started_cause(), None);
}

/// The shell that runs the script is killed when its time is up; the command it was waiting
/// for is not, and still holds the reply open. The step ends anyway.
#[test]
fn a_step_ends_in_its_time_when_what_it_started_does_not() {
    let t = CommandTransport { argv: vec!["/bin/sh".into(), "-s".into()] };
    for (body, why) in [
        ("say hi there\nsleep 60\nsay late yes", "out of time"),
        ("say hi there\nsleep 60 &", "ended, with a process left behind"),
    ] {
        let begun = Instant::now();
        let r = Script::new("c", body).var("P_ROOT", "0").unwrap().run(&t, Duration::from_secs(2)).unwrap();
        assert!(begun.elapsed() < Duration::from_secs(30), "{why}: {:?}", begun.elapsed());
        assert!(r.timed_out && r.started() && !r.ok("c"), "{why}: {r:?}");
        assert_eq!((r.get("hi"), r.get("late")), (Some("there"), None), "{why}");
    }
}

#[test]
fn a_run_that_never_started_says_why() {
    let script = Script::new("x", "say hello yes").var("P_ROOT", "0").unwrap();
    let cases = [
        // ssh's own status when it cannot connect or log in.
        (vec!["/bin/sh".to_owned(), "-c".to_owned(), "exit 255".to_owned()], "cannot_connect"),
        // A wrapper that fails without running the script.
        (vec!["/bin/sh".to_owned(), "-c".to_owned(), "echo no such guest >&2; exit 1".to_owned()], "transport_failed"),
        // A transport that hangs before the far side reads anything.
        (vec!["/bin/sh".to_owned(), "-c".to_owned(), "sleep 5".to_owned()], "timed_out"),
    ];
    for (argv, cause) in cases {
        let r = script.run(&CommandTransport { argv }, Duration::from_millis(700)).unwrap();
        assert!(!r.started(), "{cause}: {r:?}");
        assert_eq!(r.not_started_cause(), Some(cause));
        assert_eq!(r.get("hello"), None);
    }
    let missing = script.run(&CommandTransport { argv: vec!["/nonexistent/spudctl-transport".into()] }, Duration::from_secs(2)).unwrap_err();
    assert_eq!(missing.code(), "transport_cannot_start");
}

/// Every `$P_...` in every body is inside double quotes; only the numeric variables
/// appear in arithmetic or unquoted.
#[test]
fn every_variable_is_quoted_in_every_body() {
    #[derive(Clone, Copy, PartialEq)]
    enum C {
        Top,
        Cmd,
        Arith,
        Dq,
        Sq,
    }
    for (name, body) in ALL_BODIES {
        let b = body.as_bytes();
        let mut st = vec![C::Top];
        let mut i = 0;
        let mut bad = Vec::new();
        let var_at = |i: usize| -> Option<String> {
            let rest = body.get(i..)?;
            let rest = rest.strip_prefix("${").or_else(|| rest.strip_prefix('$'))?;
            let n: String = rest.chars().take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_').collect();
            n.starts_with("P_").then_some(n)
        };
        while i < b.len() {
            let c = *st.last().unwrap();
            let ch = b[i];
            match c {
                C::Sq => {
                    if ch == b'\'' {
                        st.pop();
                    }
                }
                C::Dq => match ch {
                    b'\\' => i += 1,
                    b'"' => {
                        st.pop();
                    }
                    b'$' if body[i..].starts_with("$((") => {
                        st.push(C::Arith);
                        i += 2;
                    }
                    b'$' if body[i..].starts_with("$(") => {
                        st.push(C::Cmd);
                        i += 1;
                    }
                    _ => {}
                },
                C::Top | C::Cmd | C::Arith => match ch {
                    b'\\' => i += 1,
                    b'\'' if c != C::Arith => st.push(C::Sq),
                    b'"' => st.push(C::Dq),
                    b'#' if c != C::Arith && (i == 0 || b[i - 1].is_ascii_whitespace()) => {
                        while i < b.len() && b[i] != b'\n' {
                            i += 1;
                        }
                        continue;
                    }
                    b'$' if body[i..].starts_with("$((") => {
                        st.push(C::Arith);
                        i += 2;
                    }
                    b'$' if body[i..].starts_with("$(") => {
                        st.push(C::Cmd);
                        i += 1;
                    }
                    b'$' => {
                        if let Some(v) = var_at(i)
                            && !NUMERIC_VARS.contains(&v.as_str())
                        {
                            bad.push(v);
                        }
                    }
                    b')' if c == C::Arith && body[i..].starts_with("))") => {
                        st.pop();
                        i += 1;
                    }
                    b')' if c == C::Cmd => {
                        st.pop();
                    }
                    b'P' if c == C::Arith && body[i..].starts_with("P_") => {
                        let n: String = body[i..].chars().take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_').collect();
                        if !NUMERIC_VARS.contains(&n.as_str()) {
                            bad.push(n);
                        }
                    }
                    _ => {}
                },
            }
            i += 1;
        }
        assert!(bad.is_empty(), "{name}: unquoted {bad:?}");
        assert_eq!(st.len(), 1, "{name}: quoting does not close");
        assert!(!body.contains("eval"), "{name} uses eval");
    }
}

fn vars_of(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(p) = rest.find("P_") {
        let n: String = rest[p..].chars().take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_').collect();
        if n.len() > 2 && !out.contains(&n) {
            out.push(n.clone());
        }
        rest = &rest[p + n.len().max(2)..];
    }
    out
}

/// The far side's command line is one constant for every step, whatever the values;
/// hostile values travel on standard input only and never run.
#[test]
fn a_constant_command_line_and_hostile_values_on_standard_input_only() {
    let t = tmp();
    let run = t.path().join("run");
    std::fs::create_dir(&run).unwrap();
    let log = t.path().join("argv.log");
    let argv = vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        "cd \"$1\" && printf '%s|%s\\n' \"$0\" \"$*\" >> \"$2\" && exec /bin/sh -s".to_owned(),
        "spudctl-transport".to_owned(),
        s(&run),
        s(&log),
    ];
    let transport = CommandTransport { argv: argv.clone() };
    let hostile = "x$(touch pwned1)`touch pwned2`;touch pwned3|touch pwned4&&touch pwned5 'q\"z\\ *?[a]~#!%^{}<>";
    // Every body that runs without root; the root-only ones differ only in the commands they call.
    let bodies = [
        ("probe", PROBE),
        ("push", PUSH),
        ("install_program", INSTALL_PROGRAM),
        ("dirs", DIRS),
        ("key", KEY),
        ("certs", CERTS),
        ("config_gate", CONFIG_GATE),
        ("restart_decide", RESTART_DECIDE),
        ("agent_status", AGENT_STATUS),
        ("baseline", BASELINE),
        ("remove", REMOVE),
        ("enrol", ENROL),
        ("revoke", REVOKE),
        ("gateway_status", GATEWAY_STATUS),
        ("announce", ANNOUNCE),
        ("upgrade_program_check", UPGRADE_PROGRAM_CHECK),
        ("upgrade_replace", UPGRADE_REPLACE),
        ("upgrade_rollback", UPGRADE_ROLLBACK),
        ("cert_only", CERT_ONLY),
    ];
    let mut runs = 0;
    for (name, body) in bodies {
        let mut sc = Script::new("hostile", body).var("P_ROOT", "0").unwrap();
        let mut names = vars_of(PRELUDE);
        names.extend(vars_of(body));
        names.sort();
        names.dedup();
        for v in names.iter().filter(|v| !["P_ROOT", "P_STEP"].contains(&v.as_str())) {
            let leaked: &'static str = Box::leak(v.clone().into_boxed_str());
            sc = if NUMERIC_VARS.contains(&v.as_str()) { sc.num(leaked, 0).unwrap() } else { sc.var(leaked, hostile).unwrap() };
        }
        let script = sc.render().unwrap();
        assert!(script.contains(hostile), "{name}: the value travels in the script");
        let r = sc.run(&transport, Duration::from_secs(30)).unwrap();
        assert!(r.started(), "{name}: {r:?}");
        runs += 1;
        for p in ["pwned1", "pwned2", "pwned3", "pwned4", "pwned5"] {
            assert!(!run.join(p).exists(), "{name}: a hostile value ran ({p})");
        }
    }
    let lines: Vec<String> = std::fs::read_to_string(&log).unwrap().lines().map(str::to_owned).collect();
    assert_eq!(lines.len(), runs);
    let want = format!("spudctl-transport|{} {}", s(&run), s(&log));
    assert!(lines.iter().all(|l| *l == want), "the command line changed: {lines:?}");
}

fn rehearsal_script(root: &Path, step: &'static str, bodies: &[&'static str]) -> Script {
    let r = |p: &str| format!("{}{p}", s(root));
    Script::joined(step, bodies)
        .var("P_ROOT", "0")
        .unwrap()
        .var("P_ACCOUNT", "spudguard-agent")
        .unwrap()
        .var("P_PROGRAM", r("/usr/local/bin/spud-agent"))
        .unwrap()
        .var("P_CONFIG", r("/etc/spudguard/agent.toml"))
        .unwrap()
        .var("P_CERT", r("/etc/spudguard/pki/device.pem"))
        .unwrap()
        .var("P_CA", r("/etc/spudguard/pki/agent-ca.pem"))
        .unwrap()
        .var("P_KEY", r("/etc/spudguard/pki/device.key"))
        .unwrap()
        .var("P_UNIT", r("/etc/systemd/system/spud-agent.service"))
        .unwrap()
        .var("P_DROPINS", r("/etc/systemd/system/spud-agent.service.d"))
        .unwrap()
        .var("P_UNITNAME", "spud-agent.service")
        .unwrap()
        .var("P_TOOL", r("/var/lib/spudctl-remote"))
        .unwrap()
        .var("P_KEEP", r("/var/lib/spudctl-remote/kept"))
        .unwrap()
        .var("P_PIDFILE", r("/run/spud-agent.pid"))
        .unwrap()
}

fn mkdirs(root: &Path) {
    for d in ["usr/local/bin", "etc/spudguard/pki", "etc/systemd/system", "run"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
}

fn fake_agent(path: &Path) {
    std::fs::write(
        path,
        "#!/bin/sh\ncase \"$*\" in *--help*) echo 'usage: enroll-request'; exit 0 ;; esac\ncfg=''\nwhile [ $# -gt 0 ]; do case \"$1\" in --config) cfg=$2; shift ;; esac; shift; done\n\
if grep -q refuse-me \"$cfg\"; then echo '{\"fields\":{\"message\":\"agent_failed\",\"code\":\"source_path\"}}' >&2; exit 2; fi\nexit 0\n",
    )
    .unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir).map(|d| d.map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
    v.sort();
    v
}

/// The agent's own check decides: a refused configuration never replaces the old one,
/// and the agent's code comes back. An accepted one replaces it, and the old copy is
/// kept in the tool's folder, not in the watched settings folder.
#[test]
fn the_agents_check_gates_a_new_configuration() {
    let t = tmp();
    let root = t.path();
    mkdirs(root);
    let program = root.join("usr/local/bin/spud-agent");
    fake_agent(&program);
    let config = root.join("etc/spudguard/agent.toml");
    std::fs::write(&config, "old = true\n").unwrap();
    let gate = |text: &str| {
        rehearsal_script(root, "gate", &[CONFIG_GATE, "put \"$P_CONFIG\" 0644 root:root < \"$cand\" > /dev/null; rm -f \"$cand\""])
            .var("P_CHECK_WITH", s(&program))
            .unwrap()
            .blob("P_CONFIG_B64", text.as_bytes())
            .unwrap()
            .run(&Local, Duration::from_secs(20))
            .unwrap()
    };
    let refused = gate("refuse-me = 1\n");
    assert_eq!(refused.failed.as_deref(), Some("agent_refuses_its_configuration"), "{refused:?}");
    assert_eq!(refused.get("check_rc"), Some("2"));
    let stderr = refused.text("check_stderr_b64", 4096).unwrap();
    assert!(stderr.contains("\"code\":\"source_path\""));
    assert_eq!(std::fs::read_to_string(&config).unwrap(), "old = true\n", "the old configuration stays");
    assert!(!root.join("var/lib/spudctl-remote/check/agent.toml").exists(), "the refused candidate is removed");
    let accepted = gate("new = true\n");
    assert!(accepted.ok("gate"), "{accepted:?}");
    assert_eq!(std::fs::read_to_string(&config).unwrap(), "new = true\n");
    assert_eq!(names_in(&root.join("etc/spudguard")), ["agent.toml", "pki"], "nothing else in the watched folder");
    let kept = accepted.kept();
    assert_eq!(kept.len(), 1);
    assert!(kept[0].starts_with(&s(&root.join("var/lib/spudctl-remote/kept/"))) && kept[0].contains("agent.toml.before-"));
    assert_eq!(std::fs::read_to_string(&kept[0]).unwrap(), "old = true\n");
}

/// Program pieces carry their own hash and offset; a wrong one stops the push.
#[test]
fn program_pieces_are_checked_by_hash_and_offset() {
    let t = tmp();
    let root = t.path();
    mkdirs(root);
    let piece = |offset: u64, data: &[u8], sha: &str| {
        rehearsal_script(root, "push", &[PUSH]).num("P_OFFSET", offset).unwrap().blob("P_BLOB", data).unwrap().var("P_PIECE_SHA", sha).unwrap().run(&Local, Duration::from_secs(10)).unwrap()
    };
    let h = |d: &[u8]| spud_proto::digest::sha256_hex(d).to_string();
    let a = piece(0, b"first ", &h(b"first "));
    assert_eq!(a.get("size"), Some("6"));
    let b = piece(6, b"second", &h(b"second"));
    assert_eq!(b.get("size"), Some("12"));
    assert_eq!(piece(12, b"x", &h(b"y")).failed.as_deref(), Some("piece_corrupted_in_transit"));
    assert_eq!(piece(99, b"x", &h(b"x")).failed.as_deref(), Some("part_offset_mismatch"));
    assert_eq!(std::fs::read(root.join("var/lib/spudctl-remote/spud-agent.part")).unwrap(), b"first second");
    // The pieces are staged in the tool's folder, never next to the installed program.
    assert!(names_in(&root.join("usr/local/bin")).is_empty());
}

/// A restart is needed only when the agent does not run, its running program is not
/// the installed one, or a settings file is newer than the process.
#[test]
fn a_restart_is_decided_from_the_running_process() {
    let t = tmp();
    let root = t.path();
    mkdirs(root);
    let program = root.join("usr/local/bin/spud-agent");
    let sleep = ["/usr/bin/sleep", "/bin/sleep"].into_iter().find(|p| Path::new(p).exists()).unwrap();
    std::fs::copy(sleep, &program).unwrap();
    let config = root.join("etc/spudguard/agent.toml");
    std::fs::write(&config, "x = 1\n").unwrap();
    let hour_ago = std::time::SystemTime::now() - Duration::from_secs(3600);
    std::fs::File::options().write(true).open(&config).unwrap().set_modified(hour_ago).unwrap();
    let decide = || rehearsal_script(root, "restart_decide", &[RESTART_DECIDE]).run(&Local, Duration::from_secs(10)).unwrap();
    let none = decide();
    assert_eq!((none.get("needed"), none.get("reasons")), (Some("yes"), Some("not_running")));
    let mut child = std::process::Command::new(&program).arg("30").spawn().unwrap();
    std::fs::write(root.join("run/spud-agent.pid"), child.id().to_string()).unwrap();
    let current = decide();
    assert_eq!(current.get("needed"), Some("no"), "{current:?}");
    // Another program installed under the running one.
    let other = root.join("usr/local/bin/.other");
    std::fs::write(&other, b"another build").unwrap();
    std::fs::rename(&other, &program).unwrap();
    let changed = decide();
    assert_eq!(changed.get("needed"), Some("yes"));
    assert!(changed.get("reasons").unwrap().contains("program_changed"), "{changed:?}");
    // The same program back, and a settings file written after the start.
    std::fs::copy(sleep, &other).unwrap();
    std::fs::rename(&other, &program).unwrap();
    std::fs::write(&config, "x = 2\n").unwrap();
    let settings = decide();
    assert_eq!(settings.get("reasons").map(str::trim), Some("settings_changed:agent.toml"), "{settings:?}");
    let _ = child.kill();
    let _ = child.wait();
}

/// The probe reads and never writes: the tool's folder is not even created.
#[test]
fn the_probe_changes_nothing() {
    let t = tmp();
    let root = t.path();
    mkdirs(root);
    let r = rehearsal_script(root, "probe", &[PROBE])
        .var("P_GW_IP", "127.0.0.1")
        .unwrap()
        .num("P_GW_PORT", 8443)
        .unwrap()
        .var("P_AUDIT_LOG", s(&root.join("audit.log")))
        .unwrap()
        .run(&Local, Duration::from_secs(20))
        .unwrap();
    assert!(r.ok("probe"), "{r:?}");
    for k in ["now", "arch", "free_kb", "mem_available_kb", "route_address", "program_sha256", "config_sha256", "auditd", "audit_log_meta", "pid"] {
        assert!(r.get(k).is_some(), "{k}: {r:?}");
    }
    assert_eq!(r.get("program_sha256"), Some("none"));
    assert_eq!(r.get("audit_log_meta"), Some("absent"));
    assert!(!root.join("var").exists(), "the probe wrote something");
}
