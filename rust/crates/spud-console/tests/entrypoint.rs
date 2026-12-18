#![forbid(unsafe_code)]
use std::os::unix::fs::PermissionsExt;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// One test at a time. A program another test starts holds, until it runs, a copy of every open
/// socket here. One of those is the listener that finds a free port: connecting to it then is
/// answered, and reset, in place of the console.
fn alone() -> MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    ALONE.lock().unwrap_or_else(PoisonError::into_inner)
}

#[test]
fn config_check_never_binds_and_refuses_public_interface() {
    let _alone = alone();
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let token = dir.path().join("token");
    std::fs::write(&token, "x".repeat(43)).unwrap();
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    let cfg = dir.path().join("console.toml");
    for (bind, ok) in [("127.0.0.1:8080", true), ("[::1]:8080", true), ("0.0.0.0:8080", false)] {
        std::fs::write(&cfg, format!("bind = '{bind}'\ntoken_file = {:?}\n", token)).unwrap();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_spud-console"))
            .arg("--config")
            .arg(&cfg)
            .arg("--check")
            .output()
            .unwrap();
        assert_eq!(output.status.success(), ok);
        assert!(!String::from_utf8_lossy(&output.stderr).contains(&"x".repeat(43)));
    }
}

#[test]
fn demo_flag_and_census_path_keep_the_config_rules() {
    let _alone = alone();
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let token = dir.path().join("token");
    std::fs::write(&token, "x".repeat(43)).unwrap();
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    let cfg = dir.path().join("console.toml");
    let run = |text: String, demo: bool| {
        std::fs::write(&cfg, text).unwrap();
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_spud-console"));
        cmd.arg("--config").arg(&cfg).arg("--check");
        if demo {
            cmd.arg("--demo");
        }
        cmd.output().unwrap().status.success()
    };
    let base = |bind: &str| format!("bind = '{bind}'\ntoken_file = {:?}\n", token);
    // --demo never relaxes the loopback rule.
    assert!(run(base("127.0.0.1:8080"), true));
    assert!(!run(base("0.0.0.0:8080"), true));
    // An absolute census path is accepted; a relative one is refused.
    assert!(run(format!("{}census_file = '/srv/example/census.json'\n", base("127.0.0.1:8080")), false));
    assert!(!run(format!("{}census_file = 'census.json'\n", base("127.0.0.1:8080")), false));
}

#[test]
fn shadow_dir_keeps_the_config_rules_and_is_validated_by_check() {
    let _alone = alone();
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let token = dir.path().join("token");
    std::fs::write(&token, "x".repeat(43)).unwrap();
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    let cfg = dir.path().join("console.toml");
    let base = format!("bind = '127.0.0.1:8080'\ntoken_file = {:?}\n", token);
    let run = |text: String, extra: &[&str]| {
        std::fs::write(&cfg, text).unwrap();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_spud-console"))
            .arg("--config")
            .arg(&cfg)
            .arg("--check")
            .args(extra)
            .output()
            .unwrap();
        (output.status.success(), String::from_utf8_lossy(&output.stderr).into_owned())
    };
    // A relative shadow path is refused at config load.
    assert!(!run(format!("{base}shadow_dir = 'relative/run'\n"), &[]).0);
    // An absolute path that is not a shadow run is refused by --check, with a fixed code only.
    let missing = dir.path().join("no-such-run");
    let (ok, stderr) = run(format!("{base}shadow_dir = {:?}\n", missing), &[]);
    assert!(!ok);
    assert!(stderr.contains("shadow_file_missing") || stderr.contains("shadow_dir_unsafe"), "{stderr}");
    assert!(!stderr.contains(missing.to_str().unwrap()), "the refusal must not echo the path");
    // The same through the flag, and the flag cannot be combined with --demo.
    let (ok, _) = run(base.clone(), &["--shadow-dir", missing.to_str().unwrap()]);
    assert!(!ok);
    let (ok, _) = run(base.clone(), &["--demo", "--shadow-dir", missing.to_str().unwrap()]);
    assert!(!ok);
    // Without any shadow setting nothing changes.
    assert!(run(base, &[]).0);
}

#[test]
fn opt_in_page_files_keep_the_config_rules() {
    let _alone = alone();
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let write = |name: &str, text: String| {
        let path = dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    };
    let token = write("token", "x".repeat(43));
    let run = |extra: &str| {
        let cfg = write("console.toml", format!("bind = '127.0.0.1:8080'\ntoken_file = {token:?}\n{extra}"));
        std::process::Command::new(env!("CARGO_BIN_EXE_spud-console")).arg("--config").arg(&cfg).arg("--check").output().unwrap().status.success()
    };
    assert!(run(""));
    for key in ["ai_budget_summary", "release_compat_manifest", "release_onboarding_input", "integration_inventory", "printable_export_input", "notification_backlog_input", "action_readiness_input", "recovery_checklist_input", "backup_posture_input", "posture_pack_input", "case_custody_audit_input", "update_status_input"] {
        assert!(run(&format!("{key} = '/srv/example/file.json'\n")), "{key}");
        for bad in ["file.json", "/srv/example/../file.json"] {
            assert!(!run(&format!("{key} = '{bad}'\n")), "{key} = {bad}");
        }
    }
}

/// The program itself, over loopback: the opt-in pages answer with their files named, and are an
/// ordinary 404 under `--demo` with the very same settings file.
#[test]
fn demo_keeps_every_opt_in_page_off() {
    let _alone = alone();
    use std::io::{Read, Write};
    struct Running(std::process::Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let write = |name: &str, text: String| {
        let path = dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    };
    let token = write("token", "x".repeat(43));
    let file = write("planted.json", "{}".into());
    for (demo, expected) in [(false, "HTTP/1.1 200"), (true, "HTTP/1.1 404")] {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut text = format!("bind = '127.0.0.1:{port}'\ntoken_file = {token:?}\n");
        for key in ["release_compat_manifest", "release_onboarding_input", "integration_inventory", "ai_budget_summary", "notification_backlog_input", "action_readiness_input", "recovery_checklist_input", "backup_posture_input", "posture_pack_input", "case_custody_audit_input", "update_status_input"] {
            text.push_str(&format!("{key} = {file:?}\n"));
        }
        let cfg = write("console.toml", text);
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_spud-console"));
        cmd.arg("--config").arg(&cfg).stderr(std::process::Stdio::null());
        if demo {
            cmd.arg("--demo");
        }
        let _running = Running(cmd.spawn().unwrap());
        let get = |path: &str| {
            let mut stream = (0..200)
                .find_map(|_| {
                    let stream = std::net::TcpStream::connect(("127.0.0.1", port)).ok();
                    if stream.is_none() {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    stream
                })
                .expect("the console listens");
            let auth = "x".repeat(43);
            write!(stream, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {auth}\r\nConnection: close\r\n\r\n").unwrap();
            let mut answer = String::new();
            stream.read_to_string(&mut answer).unwrap();
            answer
        };
        for path in ["/release-impact", "/integrations", "/ai-budget", "/notifications/backlog", "/readiness", "/backups/posture", "/posture", "/custody", "/updates"] {
            let answer = get(path);
            assert!(answer.starts_with(expected), "demo {demo} {path}: {}", answer.lines().next().unwrap_or(""));
            // The mode marker is the live console's: this program connects no manager.
            assert!(!answer.contains("mode-marker"), "demo {demo} {path}");
        }
        let home = get("/");
        assert!(home.starts_with("HTTP/1.1 200"));
        assert_eq!(home.contains("Reports you turned on"), !demo, "demo {demo}");
    }
}

/// The program stops cleanly, with exit code 0, on the SIGTERM `systemctl stop` sends and on
/// Ctrl-C, with a connection left open between two pages.
#[test]
fn a_stop_signal_ends_the_console_cleanly() {
    let _alone = alone();
    use nix::sys::signal::{Signal, kill};
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};
    struct Running(std::process::Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let token = dir.path().join("token");
    std::fs::write(&token, "x".repeat(43)).unwrap();
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    let cfg = dir.path().join("console.toml");
    for (signal, demo) in [(Signal::SIGTERM, false), (Signal::SIGTERM, true), (Signal::SIGINT, false)] {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        std::fs::write(&cfg, format!("bind = '127.0.0.1:{port}'\ntoken_file = {token:?}\n")).unwrap();
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_spud-console"));
        cmd.arg("--config").arg(&cfg).stderr(std::process::Stdio::null());
        if demo {
            cmd.arg("--demo");
        }
        let mut running = Running(cmd.spawn().unwrap());
        // It answers a page first; the connection stays open.
        let mut stream = (0..200)
            .find_map(|_| {
                let stream = std::net::TcpStream::connect(("127.0.0.1", port)).ok();
                if stream.is_none() {
                    std::thread::sleep(Duration::from_millis(50));
                }
                stream
            })
            .expect("the console listens");
        stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write!(stream, "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\n\r\n", "x".repeat(43)).unwrap();
        let mut start = [0u8; 12];
        stream.read_exact(&mut start).unwrap();
        assert_eq!(&start, b"HTTP/1.1 200");
        kill(nix::unistd::Pid::from_raw(i32::try_from(running.0.id()).unwrap()), signal).unwrap();
        let until = Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(status) = running.0.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < until, "still running 20 s after {signal}");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(status.code(), Some(0), "{signal} (demo {demo}): {status}");
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err(), "{signal}: nothing listens any more");
    }
}

/// `--mint-ticket` prints the ticket and nothing else, with a name or without; only `--qr` prints
/// more, and the ticket is then the last line.
#[test]
fn a_minted_ticket_is_one_line_unless_the_code_is_asked_for() {
    let _alone = alone();
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let private = std::fs::Permissions::from_mode(0o600);
    let token = dir.path().join("token");
    std::fs::write(&token, "x".repeat(43)).unwrap();
    std::fs::set_permissions(&token, private.clone()).unwrap();
    let cfg = dir.path().join("console.toml");
    let run = |public: &str, extra: &[&str]| {
        let store = dir.path().join("operator.sqlite");
        std::fs::write(&cfg, format!("bind = '127.0.0.1:8080'\ntoken_file = {token:?}\noperator_store = {store:?}\n{public}")).unwrap();
        std::fs::set_permissions(&cfg, private.clone()).unwrap();
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_spud-console")).arg("--config").arg(&cfg).args(extra).output().unwrap();
        (out.status.success(), String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
    };
    let is_ticket = |line: &str| line.len() == 43 && line.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b));
    for extra in [&["--mint-ticket"][..], &["--mint-ticket", "--label", "My phone"]] {
        let (ok, out, err) = run("", extra);
        assert!(ok, "{extra:?}: {err}");
        assert!(out.ends_with('\n') && out.lines().count() == 1 && is_ticket(out.trim_end_matches('\n')), "{extra:?}: {out:?}");
    }
    for (public, url) in [("", "http://127.0.0.1:8080/sign-in"), ("public_host = 'console.example.test'\n", "https://console.example.test/sign-in")] {
        let (ok, out, err) = run(public, &["--mint-ticket", "--qr", "--label", "My phone"]);
        assert!(ok, "{err}");
        let ticket = out.lines().last().unwrap();
        assert!(is_ticket(ticket), "{out}");
        assert_eq!(out.matches(ticket).count(), 1, "the ticket is on its own line only");
        assert!(out.lines().any(|l| l.trim_end().ends_with(url)) && out.contains("My phone") && out.contains("in 3 minutes"), "{out}");
        assert!(out.contains('\u{2580}') && out.contains('\u{2584}') && out.contains('\u{2588}'), "the code");
        // Not to a terminal: no colour codes.
        assert!(!out.contains('\u{1b}'));
    }
    // A name that is not one, and the two flags without the ticket, are refused and print none.
    for extra in [&["--mint-ticket", "--label", ""][..], &["--mint-ticket", "--label", "a\u{202e}b"], &["--qr"], &["--label", "x"], &["--check", "--qr"]] {
        let (ok, out, _) = run("", extra);
        assert!(!ok && !out.lines().any(is_ticket), "{extra:?}: {out}");
    }
}

/// The admin key and the authenticator secret are set up by one command each: an owner-only file,
/// said once, never over another unasked, and only where the settings file says.
#[test]
fn admin_secrets_are_set_up_once_and_owner_only() {
    use std::io::Write;
    let _alone = alone();
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let cfg = dir.path().join("console.toml");
    let at = |name: &str| dir.path().join(name);
    let write = |more: &str| {
        std::fs::write(&cfg, format!("bind = '127.0.0.1:8080'\ntoken_file = {:?}\noperator_store = {:?}\nchange_inbox = {:?}\n{more}", at("token"), at("operator.sqlite"), at("changes.sqlite"))).unwrap();
    };
    let run = |extra: &[&str], typed: &str| {
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_spud-console"))
            .arg("--config")
            .arg(&cfg)
            .args(extra)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // It may have refused, and gone, before it reads.
        let _ = child.stdin.take().unwrap().write_all(typed.as_bytes());
        let out = child.wait_with_output().unwrap();
        (out.status.success(), String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
    };
    // No file named for it: refused.
    write("");
    let (ok, _, stderr) = run(&["--init-admin-key", "--generate"], "");
    assert!(!ok && stderr.contains("admin_key_file_not_set"), "{stderr}");

    write(&format!("admin_key_file = {:?}\nadmin_totp_file = {:?}\n", at("admin/admin.key"), at("admin/totp.secret")));
    let passphrase = "correct horse battery";
    let (ok, stdout, stderr) = run(&["--init-admin-key"], "too short\n");
    assert!(!ok && stdout.is_empty() && stderr.contains("invalid_admin_key") && !at("admin").exists(), "{stderr}");
    let (ok, stdout, stderr) = run(&["--init-admin-key"], &format!("{passphrase}\n"));
    assert!(ok && !stdout.contains(passphrase) && !stderr.contains(passphrase), "{stderr}");
    let kept = std::fs::read_to_string(at("admin/admin.key")).unwrap();
    assert!(kept.starts_with("spudguard-admin-key-v1:600000:") && !kept.contains(passphrase));
    assert_eq!(std::fs::metadata(at("admin/admin.key")).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(at("admin")).unwrap().permissions().mode() & 0o777, 0o700);
    let (ok, _, stderr) = run(&["--init-admin-key", "--generate"], "");
    assert!(!ok && stderr.contains("admin_file_exists"), "{stderr}");
    assert_eq!(std::fs::read_to_string(at("admin/admin.key")).unwrap(), kept);
    let (ok, stdout, _) = run(&["--init-admin-key", "--generate", "--force"], "");
    assert!(ok && stdout.lines().any(|l| l.len() == 32));
    assert_ne!(std::fs::read_to_string(at("admin/admin.key")).unwrap(), kept);

    let (ok, stdout, _) = run(&["--init-admin-totp", "--qr"], "");
    assert!(ok && stdout.contains("otpauth://totp/SpudGuard:Admin?secret=") && stdout.lines().count() > 10);
    assert_eq!(std::fs::read(at("admin/totp.secret")).unwrap().len(), 20);
    assert!(!run(&["--init-admin-totp"], "").0);
    // Never with the demo, and nothing but the two files was made.
    assert!(!run(&["--demo", "--init-admin-totp", "--force"], "").0);
    let mut made: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    made.sort();
    assert_eq!(made, ["admin", "console.toml"]);
}
