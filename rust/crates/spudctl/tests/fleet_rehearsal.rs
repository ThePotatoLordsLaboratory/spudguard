//! End to end on loopback, as the current user, in a temporary directory:
//! `spudctl pki`, a real `spudd gateway`, `spudctl fleet add` through a command
//! transport (a recording wrapper around `/bin/sh -s`), a real `spud-agent` delivering
//! through the gateway, the address check and `fleet accept-address`, `fleet upgrade`
//! (an agent left alone; a new build pushed in pieces, checked by the agent, announced
//! with the real `spudd announce-change`, put in place with the old one kept outside
//! the watched folders; the audit source added once its dry run is noted), `fleet
//! status` after the restart, `fleet renew`, and `fleet remove --revoke --purge`.
//!
//! Runs only what can run unprivileged. Planned only (they need root): the gateway's
//! address drop-in and its restart, the host firewall rule, the agent's account, the
//! unit and its drop-ins, the start and restart under systemd and the resource check,
//! and the manager restart after the site edit. The test starts and restarts the agent
//! itself, as the unit would, and says so.
//!
//! Needs the `spudd` and `spud-agent` programs built into the same target directory
//! (`cargo build -p spudd -p spud-agent --locked`). Without them the test says so
//! and passes, unless `SPUDCTL_E2E_REQUIRED=1` is set, when it fails.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn programs() -> Option<(PathBuf, PathBuf)> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?.parent()?;
    let (spudd, agent) = (dir.join("spudd"), dir.join("spud-agent"));
    (spudd.is_file() && agent.is_file()).then_some((spudd, agent))
}

fn mkdir(p: &Path, mode: u32) -> PathBuf {
    std::fs::create_dir_all(p).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    p.to_path_buf()
}

fn write(p: &Path, text: &str, mode: u32) {
    std::fs::write(p, text).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn spudctl(args: &[&str]) -> serde_json::Value {
    let out = Command::new(env!("CARGO_BIN_EXE_spudctl")).args(args).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    serde_json::from_str(text.trim()).unwrap_or_else(|_| panic!("spudctl {args:?} printed {text} / {}", String::from_utf8_lossy(&out.stderr)))
}

fn wait_for<T>(seconds: u64, mut f: impl FnMut() -> Option<T>) -> Option<T> {
    let end = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < end {
        if let Some(v) = f() {
            return Some(v);
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    None
}

struct Procs(Vec<Child>);
impl Drop for Procs {
    fn drop(&mut self) {
        for c in &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn steps(v: &serde_json::Value) -> Vec<(String, String)> {
    v["steps"].as_array().unwrap().iter().map(|s| (s["step"].as_str().unwrap().to_owned(), s["outcome"].as_str().unwrap().to_owned())).collect()
}

fn outcome(v: &serde_json::Value, step: &str) -> String {
    steps(v).into_iter().find(|(s, _)| s == step).map(|(_, o)| o).unwrap_or_default()
}

fn detail<'v>(v: &'v serde_json::Value, step: &str) -> &'v serde_json::Value {
    v["steps"].as_array().unwrap().iter().find(|s| s["step"] == step).map(|s| &s["detail"]).unwrap()
}

fn exported(export: &Path) -> usize {
    std::fs::read_to_string(export.join("export.jsonl")).map(|t| t.lines().count()).unwrap_or(0)
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    v.sort();
    v
}

fn sha256(p: &Path) -> String {
    let out = Command::new("/usr/bin/sha256sum").arg(p).output().unwrap();
    String::from_utf8_lossy(&out.stdout).split(' ').next().unwrap().to_owned()
}

#[test]
fn fleet_add_upgrade_and_status_on_loopback_as_the_current_user() {
    let Some((spudd, agent)) = programs() else {
        assert!(std::env::var("SPUDCTL_E2E_REQUIRED").as_deref() != Ok("1"), "spudd and spud-agent are not built in this target directory");
        eprintln!("SKIPPED: build spudd and spud-agent into this target directory first (cargo build -p spudd -p spud-agent --locked)");
        return;
    };
    let t = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let root = t.path();
    let me = nix::unistd::getuid().as_raw();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let s = |p: &Path| p.to_string_lossy().into_owned();

    // ---- the authority and the gateway certificate ----
    let ca = mkdir(&root.join("pki"), 0o700);
    let v = spudctl(&["pki", "init", "--dir", &s(&ca), "--name", "rehearsal", "--apply"]);
    assert_eq!(v["status"], "created", "{v}");
    let gw_pki = mkdir(&root.join("gw-pki"), 0o755);
    let gw_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    write(&gw_pki.join("gateway.key"), &gw_key.serialize_pem(), 0o600);
    let csr = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap().serialize_request(&gw_key).unwrap().pem().unwrap();
    write(&root.join("gw.csr"), &csr, 0o600);
    let v = spudctl(&["pki", "issue", "--dir", &s(&ca), "--name", "gateway", "--kind", "gateway", "--server-name", "gateway.example.test", "--request", &s(&root.join("gw.csr")), "--apply"]);
    write(&gw_pki.join("gateway.pem"), v["certificate_pem"].as_str().unwrap(), 0o644);
    write(&gw_pki.join("ca.pem"), v["authority_pem"].as_str().unwrap(), 0o644);

    // ---- a real gateway, as rehearse.py ran it ----
    let gw_state = mkdir(&root.join("gw-state"), 0o700);
    let registry = mkdir(&root.join("gw-registry"), 0o755);
    mkdir(&registry.join("private"), 0o700);
    let export = mkdir(&root.join("export"), 0o2750);
    let ack = mkdir(&root.join("ack"), 0o2750);
    let gw_cfg = root.join("gateway.toml");
    write(
        &gw_cfg,
        &format!(
            "state_dir = \"{}\"\nregistry_dir = \"{}\"\nlisten = \"127.0.0.1:{port}\"\nca_file = \"{}\"\ncertificate_file = \"{}\"\nprivate_key_file = \"{}\"\n\n[consumer]\nexport_dir = \"{}\"\nack_file = \"{}\"\nuid = {me}\n",
            s(&gw_state), s(&registry), s(&gw_pki.join("ca.pem")), s(&gw_pki.join("gateway.pem")), s(&gw_pki.join("gateway.key")), s(&export), s(&ack.join("consumer-ack.json"))
        ),
        0o640,
    );
    let mut procs = Procs(Vec::new());
    let gw_log = std::fs::File::create(root.join("gateway.log")).unwrap();
    procs.0.push(Command::new(&spudd).args(["gateway", "--config", &s(&gw_cfg)]).stdout(gw_log.try_clone().unwrap()).stderr(gw_log).spawn().unwrap());
    assert!(wait_for(20, || gw_state.join("health.json").exists().then_some(())).is_some(), "gateway did not start");

    // ---- the manager's site file and state directory, and the fleet list ----
    let site_dir = mkdir(&root.join("site"), 0o700);
    let site = site_dir.join("site.toml");
    write(
        &site,
        &format!("# rehearsal site\nschema = 1\n[collector]\nid = \"collector.example.test\"\nmanager = \"manager.example.test\"\n\n[feeds.agents]\npath = \"{}/export.jsonl\"\nack = \"{}/consumer-ack.json\"\n", s(&export), s(&ack)),
        0o600,
    );
    let mgr_state = mkdir(&root.join("mgr/shadow-manager-1"), 0o700);
    write(&mgr_state.join("SHADOW-LIVE"), "", 0o600);
    let scratch = mkdir(&root.join("src"), 0o700).join("scratch.log");
    write(&scratch, "", 0o600);
    let audit_dir = mkdir(&root.join("audit"), 0o755);
    write(&audit_dir.join("audit.log"), "", 0o644);
    let machine_root = mkdir(&root.join("machine"), 0o755);
    let unit = Path::new(env!("CARGO_MANIFEST_DIR")).join("../spud-agent/units/spud-agent.service");
    // The agent machine is reached through a command: a wrapper that records its own
    // command line and then runs /bin/sh -s on what arrives on standard input.
    let argv_log = root.join("transport-argv.log");
    let transport = format!(
        "[\"/bin/sh\", \"-c\", \"printf '%s|%s\\\\n' \\\"$0\\\" \\\"$*\\\" >> \\\"$1\\\"; exec /bin/sh -s\", \"spudctl-transport\", \"{}\"]",
        s(&argv_log)
    );
    let fleet_list = |agent_program: &Path, audit: &str| {
        format!(
            "schema = \"spudguard.fleet.v1\"\n[fleet]\nstate_dir = \"{state}\"\npki_dir = \"{ca}\"\nagent_program = \"{agent}\"\nagent_unit = \"{unit}\"\nrehearsal_root = \"{mr}\"\n\
[gateway]\nhost = \"main\"\nconnect = \"127.0.0.1:{port}\"\nserver_name = \"gateway.example.test\"\nconfig = \"{gc}\"\nprogram = \"{spudd}\"\nenrol_dir = \"{enrol}\"\nhealth = \"{gh}\"\nallow_dropin = \"{allow}\"\n\
firewall = {{ kind = \"nftables\", chain = \"input\" }}\n\
[manager]\nsite = \"{site}\"\nhealth = \"{mh}\"\nstate = \"{ms}\"\nprogram = \"{spudd}\"\nannounce = \"run\"\n\
[[machine]]\nname = \"main\"\nreach = \"local\"\naddress = \"127.0.0.1\"\nrole = \"main\"\nasset = \"main\"\nsite_id = \"001\"\nsite_name = \"main.example.test\"\njournal = {{ detect = false }}\n\
[[machine]]\nname = \"host1\"\nreach = \"command\"\ncommand = {transport}\naddress = \"127.0.0.1\"\nrole = \"endpoint\"\nasset = \"host1\"\nsite_id = \"002\"\nsite_name = \"host1.example.test\"\nchunk_bytes = 1048576\n\
tails = [{{ id = \"scratch\", path = \"{scratch}\", expected_uid = {me} }}]\n{audit}",
            state = s(&root.join("fleet-state")),
            ca = s(&ca),
            agent = s(agent_program),
            unit = s(&unit.canonicalize().unwrap()),
            mr = s(&machine_root),
            gc = s(&gw_cfg),
            spudd = s(&spudd),
            enrol = s(&root.join("enrol")),
            gh = s(&gw_state.join("health.json")),
            allow = s(&root.join("allow.conf")),
            site = s(&site),
            mh = s(&root.join("manager-health.json")),
            ms = s(&mgr_state),
            scratch = s(&scratch),
        )
    };
    let list = root.join("fleet.toml");
    write(&list, &fleet_list(&agent, ""), 0o600);
    let l = s(&list);

    // ---- plan: contacts nothing, writes nothing ----
    let plan = spudctl(&["fleet", "plan", "--list", &l]);
    assert_eq!(plan["execution"], "none", "{plan}");
    assert_eq!(std::fs::read_dir(&machine_root).unwrap().count(), 0);
    assert!(!argv_log.exists(), "the plan reached a machine");
    let host1_plan = plan["machines"].as_array().unwrap().iter().find(|m| m["machine"] == "host1").unwrap();
    assert_eq!(host1_plan["firewall_rule"], "nft add rule inet filter input ip saddr 127.0.0.1 tcp dport ".to_owned() + &port.to_string() + " accept");

    // ---- add ----
    let add = spudctl(&["fleet", "add", "--list", &l, "--machine", "host1", "--apply"]);
    assert_eq!(add["status"], "rehearsed", "{add:#}");
    assert_eq!(add["far_side"], "ran");
    for step in ["gateway", "firewall", "account", "unit", "start"] {
        assert_eq!(outcome(&add, step), "planned_needs_root", "{step}");
    }
    for (step, want) in [("probe", "done"), ("preflight", "done"), ("announce", "nothing_to_announce"), ("program", "installed"), ("key", "created"), ("certificate", "issued"), ("config", "created"), ("site", "done"), ("enrol", "enrolled")] {
        assert_eq!(outcome(&add, step), want, "{step}: {add:#}");
    }
    let probe = detail(&add, "probe");
    assert_eq!(probe["route_address"], "127.0.0.1");
    assert_eq!(probe["address_recorded"], true);
    assert_eq!(probe["agent_installed"], "none");
    assert!(detail(&add, "program")["pieces"].as_u64().unwrap() > 1, "the program travels in pieces");
    let device = add["device"].as_str().unwrap().to_owned();
    let enrol = add["steps"].as_array().unwrap().iter().find(|s| s["step"] == "enrol").unwrap();
    assert_eq!(enrol["detail"]["compared"]["agent"], enrol["detail"]["compared"]["gateway"]);
    let site_text = std::fs::read_to_string(&site).unwrap();
    assert!(site_text.starts_with("# rehearsal site") && site_text.contains(&format!("[feeds.agents.devices.\"{device}\"]")));
    assert!(std::fs::read_dir(&site_dir).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().contains(".before-add-device-host1-")));
    let key = machine_root.join("etc/spudguard/pki/device.key");
    assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
    // Nothing but the agent's own files in the watched settings folder.
    assert_eq!(names(&machine_root.join("etc/spudguard")), ["agent.toml", "pki"]);
    assert_eq!(names(&machine_root.join("etc/spudguard/pki")), ["agent-ca.pem", "device.key", "device.pem"]);
    assert_eq!(names(&machine_root.join("usr/local/bin")), ["spud-agent"]);

    // ---- add again: everything already in place ----
    let again = spudctl(&["fleet", "add", "--list", &l, "--machine", "host1", "--apply"]);
    assert_eq!(again["status"], "rehearsed", "{again:#}");
    for (step, want) in [("program", "unchanged"), ("key", "exists"), ("certificate", "reused"), ("config", "unchanged"), ("site", "unchanged"), ("enrol", "unchanged"), ("announce", "nothing_to_announce")] {
        assert_eq!(outcome(&again, step), want, "{step}");
    }

    // ---- the machine "moved": another recorded address stops the run before anything changes ----
    let recorded = root.join("fleet-state/machines/host1/address.txt");
    assert_eq!(std::fs::read_to_string(&recorded).unwrap(), "127.0.0.1\n");
    std::fs::write(&recorded, "192.0.2.99\n").unwrap();
    let moved = spudctl(&["fleet", "add", "--list", &l, "--machine", "host1", "--apply"]);
    assert_eq!(moved["failed"]["code"], "machine_address_moved", "{moved:#}");
    assert_eq!(moved["failed"]["step"], "probe");
    assert_eq!(moved["done"].as_array().unwrap().len(), 0);
    let accepted = spudctl(&["fleet", "accept-address", "--list", &l, "--machine", "host1", "--address", "127.0.0.1", "--apply"]);
    assert_eq!(accepted["status"], "accepted", "{accepted:#}");
    assert_eq!(accepted["previous"], "192.0.2.99");

    // ---- start the agent as the unit would (needs root under systemd: done by the test) ----
    let config = machine_root.join("etc/spudguard/agent.toml");
    let installed = machine_root.join("usr/local/bin/spud-agent");
    let pidfile = mkdir(&machine_root.join("run"), 0o755).join("spud-agent.pid");
    let start_agent = |procs: &mut Procs| {
        // Started a few seconds after the last file was written: the start time is known to the second.
        std::thread::sleep(Duration::from_secs(3));
        let log = std::fs::OpenOptions::new().create(true).append(true).open(root.join("agent.log")).unwrap();
        let c = Command::new(&installed)
            .args(["--config", &s(&config), "--supervise", "--service"])
            .env("RUST_LOG", "info")
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        std::fs::write(&pidfile, c.id().to_string()).unwrap();
        procs.0.push(c);
    };
    let stop_agent = |procs: &mut Procs| {
        let mut old = procs.0.pop().unwrap();
        let _ = old.kill();
        let _ = old.wait();
    };
    let poke = |what: &str| std::fs::OpenOptions::new().append(true).open(&scratch).map(|mut f| std::io::Write::write_all(&mut f, what.as_bytes())).unwrap().unwrap();
    start_agent(&mut procs);
    poke("first line\n");
    let delivering = wait_for(90, || {
        let st = spudctl(&["fleet", "status", "--list", &l, "--machine", "host1"]);
        (st["machines"][0]["delivered_since_start"] == true).then_some(st)
    });
    let st = delivering.unwrap_or_else(|| panic!("no delivery: {}", std::fs::read_to_string(root.join("agent.log")).unwrap_or_default()));
    let m = &st["machines"][0];
    assert_eq!(m["enrolled"], "active");
    assert_eq!(m["program_current"], true);
    assert_eq!(m["running_is_installed"], true, "{m:#}");
    assert!(m["certificate_days_left"].as_i64().unwrap() >= 360);
    assert!(m["failing_sources"].as_str().unwrap().starts_with("unknown"), "no manager runs here: {m:#}");
    // The tail source began after the lines already in the file; ten new ones arrive.
    let base = exported(&export);
    poke(&(0..10).map(|i| format!("rehearsal line {i}\n")).collect::<String>());
    assert!(wait_for(90, || (exported(&export) >= base + 10).then_some(())).is_some(), "export has {} lines, {base} before", exported(&export));

    // ---- upgrade with nothing new: the running agent is left alone ----
    let same = spudctl(&["fleet", "upgrade", "--list", &l, "--machine", "host1", "--apply"]);
    assert_eq!(same["status"], "current", "{same:#}");
    assert_eq!(same["agent"], "left_alone: current");
    assert_eq!(outcome(&same, "check"), "nothing_to_check");

    // ---- upgrade to a new build: pieces, the agent's own check, announced, old copy kept apart ----
    let build2 = root.join("build2");
    std::fs::copy(&agent, &build2).unwrap();
    std::fs::OpenOptions::new().append(true).open(&build2).map(|mut f| std::io::Write::write_all(&mut f, b"\nrehearsal build 2\n")).unwrap().unwrap();
    let sha2 = sha256(&build2);
    write(&list, &fleet_list(&build2, ""), 0o600);
    let up = spudctl(&["fleet", "upgrade", "--list", &l, "--machine", "host1", "--apply"]);
    assert_eq!(up["status"], "rehearsed", "{up:#}");
    assert_eq!(up["agent"], "restart needed (program_changed); planned_needs_root", "{up:#}");
    assert_eq!(outcome(&up, "check"), "ok");
    assert!(detail(&up, "check")["pieces"].as_u64().unwrap() > 1);
    assert_eq!(outcome(&up, "announce"), "announced");
    assert_eq!(sha256(&installed), sha2);
    let note = std::fs::read_to_string(mgr_state.join("change-announcements.json")).unwrap();
    assert!(note.contains(&s(&installed)) && note.contains(&sha2), "{note}");
    let kept = up["kept"].as_array().unwrap();
    assert_eq!(kept.len(), 1, "{up:#}");
    assert!(kept[0].as_str().unwrap().starts_with(&s(&machine_root.join("var/lib/spudctl-remote/kept/"))));
    assert_eq!(names(&machine_root.join("usr/local/bin")), ["spud-agent"]);
    assert_eq!(names(&machine_root.join("etc/spudguard")), ["agent.toml", "pki"]);
    // The old process still runs the old build; status says so until it restarts.
    let st = spudctl(&["fleet", "status", "--list", &l, "--machine", "host1"]);
    assert_eq!(st["machines"][0]["running_is_installed"], false, "{st:#}");
    stop_agent(&mut procs);
    start_agent(&mut procs);
    poke("after the upgrade\n");
    let st = wait_for(90, || {
        let st = spudctl(&["fleet", "status", "--list", &l, "--machine", "host1"]);
        (st["machines"][0]["delivered_since_start"] == true).then_some(st)
    })
    .unwrap_or_else(|| panic!("no delivery after the upgrade: {}", std::fs::read_to_string(root.join("agent.log")).unwrap_or_default()));
    assert_eq!(st["machines"][0]["running_is_installed"], true);
    assert_eq!(st["machines"][0]["installed_build"], sha2.as_str());
    let again = spudctl(&["fleet", "upgrade", "--list", &l, "--machine", "host1", "--apply"]);
    assert_eq!(again["status"], "current", "{again:#}");

    // ---- the audit source: held without a dry-run note, added with one ----
    let audit_log = s(&audit_dir.join("audit.log"));
    write(&list, &fleet_list(&build2, &format!("audit = {{ kind = \"audit_exec\", path = \"{audit_log}\" }}\n")), 0o600);
    let held = spudctl(&["fleet", "upgrade", "--list", &l, "--machine", "host1", "--apply"]);
    assert_eq!(held["status"], "current", "{held:#}");
    assert_eq!(detail(&held, "probe")["audit_source"], "held");
    assert!(detail(&held, "probe")["warnings"].to_string().contains("audit_live 30"));
    write(&list, &fleet_list(&build2, &format!("audit = {{ kind = \"audit_exec\", path = \"{audit_log}\", live_dry_run = \"2026-11-12: audit_live 30 min on this machine, verdict clean\" }}\n")), 0o600);
    let with = spudctl(&["fleet", "upgrade", "--list", &l, "--machine", "host1", "--apply"]);
    assert_eq!(with["status"], "rehearsed", "{with:#}");
    assert_eq!(detail(&with, "probe")["audit_source"], "included");
    assert_eq!(detail(&with, "check")["new_config"], true);
    assert_eq!(with["agent"], "restart needed (settings_changed:agent.toml); planned_needs_root", "{with:#}");
    assert!(std::fs::read_to_string(&config).unwrap().contains("kind = \"audit_exec\""));
    assert_eq!(names(&machine_root.join("etc/spudguard")), ["agent.toml", "pki"]);

    // ---- renew: same key, the gateway keeps admitting the device ----
    let renew = spudctl(&["fleet", "renew", "--list", &l, "--machine", "host1", "--apply"]);
    assert_eq!(renew["status"], "renewed", "{renew:#}");
    assert_eq!(renew["certificate"]["key_sha256"].as_str(), Some(device.as_str()));
    stop_agent(&mut procs);
    let before = exported(&export);
    start_agent(&mut procs);
    poke("after renewal\n");
    assert!(wait_for(90, || (exported(&export) > before).then_some(())).is_some(), "no delivery with the renewed certificate");

    // ---- every step went through the same command line ----
    let lines: Vec<String> = std::fs::read_to_string(&argv_log).unwrap().lines().map(str::to_owned).collect();
    assert!(lines.len() > 20, "{} steps", lines.len());
    let want = format!("spudctl-transport|{}", s(&argv_log));
    assert!(lines.iter().all(|x| *x == want), "the command line changed: {:?}", lines.iter().find(|x| **x != want));

    // ---- remove, revoke, purge ----
    stop_agent(&mut procs);
    let rm = spudctl(&["fleet", "remove", "--list", &l, "--machine", "host1", "--revoke", "--purge", "--apply", "--confirm", "host1"]);
    assert_eq!(rm["status"], "removed", "{rm:#}");
    assert!(!key.exists() && !installed.exists() && !config.exists());
    assert!(!machine_root.join("var/lib/spudctl-remote").exists());
    assert!(!std::fs::read_to_string(&site).unwrap().contains(&device));
    let devices = Command::new(&spudd).args(["gateway-devices", "--config", &s(&gw_cfg)]).output().unwrap();
    assert!(String::from_utf8_lossy(&devices.stdout).contains(&format!("status=revoked device={device}")));
    let receipts = root.join("fleet-state/receipts");
    assert!(std::fs::read_dir(&receipts).unwrap().count() >= 4);
    eprintln!(
        "rehearsed: pki, gateway, fleet add (twice) through a command transport, address move and accept-address, delivery, status, upgrade (left alone; new build with announce; audit gate), renew, remove --revoke --purge. Planned only (root): gateway address drop-in and restart, firewall rule, account, unit and drop-ins, start and restart under systemd, resource check, manager restart."
    );
}
