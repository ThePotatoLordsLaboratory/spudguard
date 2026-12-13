use super::*;
use serde_json::{Value as Json, json};
use std::{
    process::{Child, Stdio},
    time::Instant,
};

fn sha(bytes: &[u8]) -> String {
    spud_proto::digest::sha256_hex(bytes).to_string()
}

fn floor_cli(lab: &Lab, request: &Path, sha: Option<&str>) -> std::process::Output {
    let mut args =
        vec!["gateway-add-floors", "--config", lab.config.to_str().unwrap(), "--request", request.to_str().unwrap()];
    if let Some(sha) = sha {
        args.extend(["--request-sha256", sha]);
    }
    cli(&args)
}

fn ok(output: std::process::Output) -> String {
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap()
}

fn set_request(path: &Path, request: &Json) -> String {
    let bytes = serde_json::to_vec(request).unwrap();
    write_secret(path, &bytes);
    sha(&bytes)
}

fn queue_path(lab: &Lab) -> PathBuf {
    lab.state.join("gateway-store/gateway-queue.sqlite")
}

fn fixed(lab: &Lab, extra: &str) -> SocketAddr {
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = reserved.local_addr().unwrap();
    let text = config_text(&lab.state, &lab.root.path().join("certs"), &addr.to_string(), extra);
    write_secret(&lab.config, text.as_bytes());
    addr
}

struct Process(Child);

impl Process {
    fn gateway(executable: &Path, config: &Path) -> Self {
        Self(
            Command::new(executable)
                .arg("gateway")
                .arg("--config")
                .arg(config)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        )
    }

    async fn listening(&mut self, addr: SocketAddr) {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                let mut stderr = String::new();
                std::io::Read::read_to_string(self.0.stderr.as_mut().unwrap(), &mut stderr).unwrap();
                panic!("gateway process exited {status}: {stderr}");
            }
            if std::net::TcpStream::connect(addr).is_ok() {
                break;
            }
            assert!(Instant::now() < deadline, "listener never bound");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn checkpoint(state: &Path) -> (i64, Json) {
    open_db(state)
        .query_row("SELECT revision,body,digest FROM detection_checkpoint WHERE id=1", [], |row| {
            let body: Vec<u8> = row.get(1)?;
            assert_eq!(row.get::<_, String>(2)?, sha(&body));
            Ok((row.get(0)?, serde_json::from_slice(&body).unwrap()))
        })
        .unwrap()
}

fn bindings(state: &Path) -> Vec<(String, Vec<u8>, String)> {
    let db = open_db(state);
    let mut query = db.prepare("SELECT device,binding,detector_id FROM manager_wire_peers ORDER BY device").unwrap();
    query.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().map(Result::unwrap).collect()
}

async fn assert_hello(lab: &Lab, addr: SocketAddr, spool: &SpoolSink<'_>, through: i64, blackbox: bool) {
    let mut io = open_tls(&lab.pki, &lab.pki.client, &lab.pki.client_key, ALPN_WIRE, addr).await.unwrap();
    let hello = spool.hello_with_versions("boot", 1, Default::default(), true).unwrap();
    send(&mut io, Message::Hello(hello)).await;
    let Some(Message::HelloAck(ack)) = read_msg(&mut io).await else { panic!("no HELLO_ACK") };
    assert_eq!(ack.version, 3);
    assert_eq!(ack.blackbox, blackbox);
    assert_eq!(ack.streams[0].committed_through, through);
    send(&mut io, Message::goaway("done")).await;
    let _ = read_msg(&mut io).await;
}

#[tokio::test]
#[ignore = "needs a root user namespace"]
async fn floor_command_applies_two_devices_and_keeps_the_cursor() {
    assert_eq!(spud_store::fs::current_uid(), 0, "run in a root user namespace");
    apply_two_devices(None, true).await;
}

#[tokio::test]
#[ignore = "requires the staged a468aef6 executable under rust/target/baseline"]
async fn floor_command_real_baseline_reconnects_after_migration() {
    let baseline = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/baseline/spudd-a468aef6");
    assert_eq!(sha(&fs::read(&baseline).unwrap()), "edbe5b96d95f89697154b35ecd1b54dc0d72b0eeab4c226dce616f685cd9a57e");
    assert_eq!(spud_store::fs::current_uid(), 0, "run in a root user namespace");
    for split in [true, false] {
        apply_two_devices(Some(&baseline), split).await;
    }
}

async fn apply_two_devices(baseline: Option<&Path>, split: bool) {
    let lab = Lab::open("");
    let (registry, private) = if split {
        let registry = subdir(lab.root.path(), "registry");
        mode(&registry, 0o755);
        let private = subdir(&registry, "private");
        (registry, private)
    } else {
        (lab.state.clone(), lab.state.clone())
    };
    let inbox = subdir(lab.root.path(), "pull-inbox");
    let mut extra = format!("pull_inbox_dir = \"{}\"\n", inbox.display());
    if split {
        extra.push_str(&format!("registry_dir = \"{}\"\n", registry.display()));
    }
    lab.rewrite(&extra);
    let a = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "sensor-a", 1);
    let b = enroll(&lab, &lab.pki.other_pem, &lab.pki.other, "sensor-b", 10);
    let a_dir = privdir();
    let b_dir = privdir();
    let a_db = spud_agent::state::open_state(a_dir.path(), 1).unwrap();
    let b_db = spud_agent::state::open_state(b_dir.path(), 1).unwrap();
    let mut a_spool = SpoolSink::new(&a_db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    let mut b_spool = SpoolSink::new(&b_db, device_of(&lab.pki.other), 1, policy(), Default::default()).unwrap();
    let running = started(&lab).await;
    for (spool, cert, key) in [
        (&mut a_spool, &lab.pki.client, lab.pki.client_key.as_slice()),
        (&mut b_spool, &lab.pki.other, lab.pki.other_key.as_slice()),
    ] {
        spool.admit(&[event(1)]).unwrap();
        assert_eq!(deliver(running.local_addr, &lab.pki, cert, key, spool).await.unwrap(), 1);
    }
    assert_hello(&lab, running.local_addr, &a_spool, 1, false).await;
    running.finished().await.unwrap();
    let addr = fixed(&lab, &extra);
    let request_path = lab.root.path().join("floors.json");
    let mut request = json!({"devices": [
        {"device": a, "sources": {"net": "medium", "pull": "low", "blackbox": "low"}},
        {"device": b, "sources": {"net": "high", "tail": "high"}}
    ]});
    let preview_sha = set_request(&request_path, &request);
    let registry_path = registry.join("registry.json");
    let audit_path = private.join("audit.log");
    let companion = registry
        .with_file_name(format!("{}.floors-audit", registry.file_name().unwrap().to_str().unwrap()))
        .join("audit.log");
    let companion_dir = companion.parent().unwrap();
    fs::create_dir(companion_dir).unwrap();
    mode(companion_dir, 0o700);
    let snapshot =
        || (fs::read(&registry_path).unwrap(), fs::read(queue_path(&lab)).unwrap(), fs::read(&audit_path).unwrap());
    let original = snapshot();
    let preview = ok(floor_cli(&lab, &request_path, None));
    assert_eq!(snapshot(), original);
    assert!(listing(companion_dir).is_empty());
    let preview: Vec<Json> = preview.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    assert_eq!(preview.len(), 2);
    for (i, row) in preview.iter().enumerate() {
        assert_eq!(row["identity"]["device"], request["devices"][i]["device"]);
        assert_eq!(row["request_sha256"], preview_sha);
        assert_eq!(row["before"]["tail"], "high");
        assert!(row["before"]["net"].is_null());
        assert_eq!(row["after"]["net"], request["devices"][i]["sources"]["net"]);
        request["devices"][i]["expected_sha256"] = row["row_sha256"].clone();
    }
    let request_sha = set_request(&request_path, &request);
    let before_bindings = bindings(&lab.state);
    let (rev, mut body) = checkpoint(&lab.state);
    let export = export_bytes(&lab.state);
    assert_eq!(
        ok(floor_cli(&lab, &request_path, Some(&request_sha))),
        format!("applied request_sha256={request_sha}\n")
    );
    let after_bindings = bindings(&lab.state);
    for (before, after) in before_bindings.iter().zip(after_bindings) {
        assert_eq!(before.0, after.0);
        assert_eq!(before.2, after.2);
        let old: Json = serde_json::from_slice(&before.1).unwrap();
        let mut new: Json = serde_json::from_slice(&after.1).unwrap();
        assert!(new[10]["net"].is_string());
        new[10] = old[10].clone();
        assert_eq!(old, new);
    }
    let (new_rev, new_body) = checkpoint(&lab.state);
    assert_eq!(new_rev, rev + 1);
    assert_ne!(new_body["wire_bindings"], body["wire_bindings"]);
    body["wire_bindings"] = new_body["wire_bindings"].clone();
    assert_eq!(new_body, body);
    assert_eq!(export_bytes(&lab.state), export);
    let applied = snapshot();
    assert_eq!(applied.2, original.2);
    let companion_bytes = fs::read(&companion).unwrap();
    let audit: Vec<Json> =
        companion_bytes.split_inclusive(|&b| b == b'\n').map(|line| serde_json::from_slice(line).unwrap()).collect();
    assert_eq!(audit.len(), 2);
    let registry_after = gateway_listen::load_registry(&registry).unwrap();
    for (receipt, preview) in audit.iter().zip(&preview) {
        let row = registry_after.devices.iter().find(|r| r.device == receipt["device"].as_str().unwrap()).unwrap();
        assert_eq!(receipt["device"], preview["identity"]["device"]);
        assert_eq!(receipt["old_sha256"], preview["row_sha256"]);
        assert_eq!(receipt["new_sha256"], sha(&serde_json::to_vec(row).unwrap()));
        assert_eq!(receipt["request_sha256"], request_sha);
        assert_eq!(receipt["outcome"], "applied");
        let mut row = serde_json::to_value(row).unwrap();
        let sources = row.as_object_mut().unwrap().remove("sources").unwrap();
        assert_eq!(row, preview["identity"]);
        assert_eq!(sources, preview["after"]);
    }
    assert_eq!(
        ok(floor_cli(&lab, &request_path, Some(&request_sha))),
        format!("already applied request_sha256={request_sha}\n")
    );
    assert_eq!(snapshot(), applied);
    assert_eq!(fs::read(&companion).unwrap(), companion_bytes);

    let current = Path::new(env!("CARGO_BIN_EXE_spudd"));
    if let Some(baseline) = baseline {
        // First ordinary open after migration is the real older executable.
        let mut old = Process::gateway(baseline, &lab.config);
        old.listening(addr).await;
        assert_hello(&lab, addr, &a_spool, 1, true).await;
        for executable in [baseline, current] {
            let listed =
                ok(Command::new(executable).arg("gateway-devices").arg("--config").arg(&lab.config).output().unwrap());
            assert!(listed.contains(&a));
            assert!(listed.contains(&b));
        }
    }

    let running = started(&lab).await;
    assert_hello(&lab, addr, &a_spool, 1, true).await;
    a_spool.admit(&[event(2)]).unwrap();
    assert_eq!(deliver(addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &a_spool).await.unwrap(), 1);
    a_spool
        .admit(&[AgentEvent::build(Source::Net, Route::Alert, 3, spud_proto::map_of([("sequence", Value::from(3))]))
            .unwrap()])
        .unwrap();
    assert_eq!(deliver(addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &a_spool).await.unwrap(), 1);
    assert_eq!(cursor(&lab.state), 3);
    assert_eq!(stored(&lab.state).last().unwrap().source, "net");
    running.finished().await.unwrap();

    if let Some(baseline) = baseline {
        let mut old = Process::gateway(baseline, &lab.config);
        old.listening(addr).await;
        assert_hello(&lab, addr, &a_spool, 3, true).await;
        a_spool.admit(&[event(4)]).unwrap();
        assert_eq!(deliver(addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &a_spool).await.unwrap(), 1);
        assert_eq!(cursor(&lab.state), 4);
        drop(old);
        for (executable, marker) in [(baseline, 20), (current, 30)] {
            let extra = pki();
            let id = device_of(&extra.client).to_string();
            let request = lab.root.path().join(format!("enroll-{marker}.json"));
            write_request(&request, &id, &extra.client_pem, &format!("sensor-{marker}"), marker);
            let enrolled = ok(Command::new(executable)
                .arg("gateway-enroll")
                .arg("--config")
                .arg(&lab.config)
                .arg("--request")
                .arg(&request)
                .arg("--confirm")
                .arg(&id)
                .output()
                .unwrap());
            assert!(enrolled.contains(&format!("enrolled device={id}")));
        }
        assert_eq!(fs::read(&companion).unwrap(), companion_bytes);
    }
}

async fn split_floor_fixture(nested_registry: bool) -> (Lab, PathBuf, PathBuf, String) {
    let lab = Lab::open("");
    let registry = if nested_registry {
        let export = subdir(lab.root.path(), "export");
        mode(&export, 0o2750);
        subdir(&export, "export.jsonl.8")
    } else {
        subdir(lab.root.path(), "registry")
    };
    mode(&registry, 0o755);
    subdir(&registry, "private");
    lab.rewrite(&format!("registry_dir = {registry:?}"));
    let device = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "sensor-a", 1);
    let agent = privdir();
    let db = spud_agent::state::open_state(agent.path(), 1).unwrap();
    let spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    let running = started(&lab).await;
    assert_hello(&lab, running.local_addr, &spool, 0, false).await;
    running.finished().await.unwrap();

    let row = gateway_listen::load_registry(&registry).unwrap().devices.remove(0);
    assert!(!row.sources.contains_key("net"));
    let request = lab.root.path().join("floors.json");
    let digest = set_request(
        &request,
        &json!({"devices": [{
            "device": device, "expected_sha256": sha(&serde_json::to_vec(&row).unwrap()), "sources": {"net": "low"}
        }]}),
    );
    (lab, registry, request, digest)
}

fn floors_metadata(path: &Path) -> impl std::fmt::Debug + Eq {
    use std::os::unix::fs::MetadataExt;

    let m = fs::metadata(path).unwrap();
    (
        (m.dev(), m.ino(), m.nlink(), m.uid(), m.gid(), m.mode(), m.len()),
        (m.atime(), m.atime_nsec(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec()),
    )
}

fn assert_floor_cleanup_refusal(lab: &Lab, registry: &Path, request: &Path, digest: &str) {
    let private = registry.join("private");
    let companion = registry.with_file_name("registry.floors-audit");
    let snapshot = || {
        let files = [
            lab.config.as_path(),
            request,
            &registry.join("registry.json"),
            &queue_path(lab),
            &private.join("audit.log"),
        ]
        .map(|path| fs::read(path).unwrap());
        let names = [lab.state.as_path(), &lab.state.join("gateway-store"), registry, &private, &companion].map(listing);
        (files, names)
    };
    let before = snapshot();
    for confirm in [None, Some(digest)] {
        assert_code(&floor_cli(lab, request, confirm), "floor_cleanup_is_input");
        assert_eq!(snapshot(), before);
        assert!(!lab.state.join("gateway-floors.intent").exists());
        assert!(!private.join("gateway-floors.intent").exists());
        assert!(listing(&companion).is_empty());
    }
}

#[tokio::test]
#[ignore = "requires the staged a468aef6 executable under rust/target/baseline"]
async fn floor_command_refuses_settings_at_private_intent_temp_and_baseline_starts() {
    assert_eq!(spud_store::fs::current_uid(), 0, "run in a root user namespace");
    let baseline = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/baseline/spudd-a468aef6");
    assert_eq!(sha(&fs::read(&baseline).unwrap()), "edbe5b96d95f89697154b35ecd1b54dc0d72b0eeab4c226dce616f685cd9a57e");
    let (mut lab, registry, request, digest) = split_floor_fixture(false).await;
    let addr = fixed(&lab, &format!("registry_dir = {registry:?}"));
    subdir(lab.root.path(), "registry.floors-audit");
    let settings = registry.join("private/.gateway-floors.intent.tmp-1-2");
    fs::rename(&lab.config, &settings).unwrap();
    lab.config = settings;

    assert_floor_cleanup_refusal(&lab, &registry, &request, &digest);

    let agent = privdir();
    let db = spud_agent::state::open_state(agent.path(), 1).unwrap();
    let spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    let mut running = Process::gateway(&baseline, &lab.config);
    running.listening(addr).await;
    tokio::time::timeout(Duration::from_secs(8), assert_hello(&lab, addr, &spool, 0, false)).await.unwrap();
}

#[tokio::test]
#[ignore = "needs a root user namespace"]
async fn floor_command_refuses_request_at_state_fence_stage() {
    assert_eq!(spud_store::fs::current_uid(), 0, "run in a root user namespace");
    let (lab, registry, request, digest) = split_floor_fixture(false).await;
    fixed(&lab, &format!("registry_dir = {registry:?}"));
    subdir(lab.root.path(), "registry.floors-audit");
    let stage = lab.state.join(".gateway-floors.intent.stage");
    fs::rename(&request, &stage).unwrap();

    assert_floor_cleanup_refusal(&lab, &registry, &stage, &digest);
}

#[tokio::test]
#[ignore = "requires the staged a468aef6 executable under rust/target/baseline"]
async fn floor_command_refuses_occupied_export_and_both_gateways_start() {
    use std::os::unix::fs::symlink;

    assert_eq!(spud_store::fs::current_uid(), 0, "run in a root user namespace");
    let baseline = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/baseline/spudd-a468aef6");
    assert_eq!(sha(&fs::read(&baseline).unwrap()), "edbe5b96d95f89697154b35ecd1b54dc0d72b0eeab4c226dce616f685cd9a57e");
    let current = Path::new(env!("CARGO_BIN_EXE_spudd"));

    for (bits, alias) in [(0o2750, false), (0o750, false), (0o2750, true)] {
        let (lab, registry, request, digest) = split_floor_fixture(false).await;
        let private = registry.join("private");
        let companion = subdir(lab.root.path(), "registry.floors-audit");
        mode(&companion, bits);
        let export = if alias {
            // A symlink in the configured path passes the gateway's no-follow check on the final component.
            let link = lab.root.path().join("export-parent");
            symlink(lab.root.path(), &link).unwrap();
            link.join(companion.file_name().unwrap())
        } else {
            companion.clone()
        };
        let ack = subdir(lab.root.path(), "ack").join("consumer-ack.json");
        let extra =
            format!("registry_dir = {registry:?}\n[consumer]\nexport_dir = {export:?}\nack_file = {ack:?}\nuid = 1");
        let addr = fixed(&lab, &extra);
        assert!(listing(&companion).is_empty());
        started(&lab).await.finished().await.unwrap();
        // Ordinary startup creates its live export file. Restore the verified empty fixture.
        fs::remove_file(companion.join("export.jsonl")).unwrap();
        assert!(listing(&companion).is_empty());
        assert_eq!(fs::metadata(&companion).unwrap().permissions().mode() & 0o7777, bits);

        let paths = [registry.join("registry.json"), queue_path(&lab), private.join("audit.log")];
        let snapshot = || {
            let contents = paths.each_ref().map(|path| fs::read(path).unwrap());
            let metadata = paths.each_ref().map(|path| floors_metadata(path));
            let export_contents = listing(&companion);
            (contents, metadata, export_contents, floors_metadata(&companion))
        };
        let before = snapshot();
        let state_names = listing(&lab.state);
        let private_names = listing(&private);
        for confirm in [None, Some(digest.as_str())] {
            assert_code(&floor_cli(&lab, &request, confirm), "floor_audit_directory");
            assert_eq!(snapshot(), before);
            assert_eq!(listing(&lab.state), state_names);
            assert_eq!(listing(&private), private_names);
        }

        let agent = privdir();
        let db = spud_agent::state::open_state(agent.path(), 1).unwrap();
        let spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
        for executable in [baseline.as_path(), current] {
            let mut running = Process::gateway(executable, &lab.config);
            running.listening(addr).await;
            tokio::time::timeout(Duration::from_secs(8), assert_hello(&lab, addr, &spool, 0, false)).await.unwrap();
        }
    }
}

#[tokio::test]
#[ignore = "requires the staged a468aef6 executable under rust/target/baseline"]
async fn floor_command_refuses_companion_inside_export_tree() {
    assert_eq!(spud_store::fs::current_uid(), 0, "run in a root user namespace");
    let baseline = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/baseline/spudd-a468aef6");
    assert_eq!(sha(&fs::read(&baseline).unwrap()), "edbe5b96d95f89697154b35ecd1b54dc0d72b0eeab4c226dce616f685cd9a57e");
    let current = Path::new(env!("CARGO_BIN_EXE_spudd"));
    let (lab, registry, request, digest) = split_floor_fixture(true).await;
    let export = registry.parent().unwrap();
    let export_alias = lab.root.path().join("export-alias");
    std::os::unix::fs::symlink(lab.root.path(), &export_alias).unwrap();
    let configured_export = export_alias.join(export.file_name().unwrap());
    let ack = subdir(lab.root.path(), "ack").join("consumer-ack.json");
    let extra = format!(
        "registry_dir = {registry:?}\nexport_keep = 1\n[consumer]\nexport_dir = {configured_export:?}\nack_file = {ack:?}\nuid = 1"
    );
    let addr = fixed(&lab, &extra);
    let private = registry.join("private");
    let companion = export.join("export.jsonl.8.floors-audit");
    let agent = privdir();
    let db = spud_agent::state::open_state(agent.path(), 1).unwrap();
    let spool = SpoolSink::new(&db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    let snapshot = || {
        let files = [registry.join("registry.json"), queue_path(&lab), private.join("audit.log")]
            .map(|path| fs::read(path).unwrap());
        (files, listing(export), listing(&registry), listing(&private), listing(&lab.state))
    };
    for executable in [baseline.as_path(), current] {
        let mut running = Process::gateway(executable, &lab.config);
        running.listening(addr).await;
        tokio::time::timeout(Duration::from_secs(8), assert_hello(&lab, addr, &spool, 0, false)).await.unwrap();
    }
    let before = snapshot();
    for confirm in [None, Some(digest.as_str())] {
        assert_code(&floor_cli(&lab, &request, confirm), "floor_audit_directory");
        assert!(!companion.exists());
        assert_eq!(snapshot(), before);
    }

    // Provision the colliding directory explicitly to exercise the containment check.
    subdir(export, "export.jsonl.8.floors-audit");
    let before = snapshot();
    for confirm in [None, Some(digest.as_str())] {
        assert_code(&floor_cli(&lab, &request, confirm), "floor_audit_occupied");
        assert!(listing(&companion).is_empty());
        assert_eq!(snapshot(), before);
    }
    fs::remove_dir(&companion).unwrap();
    for executable in [baseline.as_path(), current] {
        let mut running = Process::gateway(executable, &lab.config);
        running.listening(addr).await;
        tokio::time::timeout(Duration::from_secs(8), assert_hello(&lab, addr, &spool, 0, false)).await.unwrap();
    }
}

#[tokio::test]
#[ignore = "needs a root user namespace"]
async fn floor_command_refuses_loaded_dangling_alias_with_trailing_slash() {
    assert_eq!(spud_store::fs::current_uid(), 0, "run in a root user namespace");
    let (lab, registry, request, digest) = split_floor_fixture(false).await;
    let private = registry.join("private");
    let alias = lab.root.path().join("inbox-link");
    let alias_with_slash = format!("{}/", alias.display());
    fixed(&lab, &format!("registry_dir = {registry:?}\npull_inbox_dir = {alias_with_slash:?}"));
    let companion = lab.root.path().join("registry.floors-audit");
    let missing = lab.root.path().join("missing");
    std::os::unix::fs::symlink(&companion, &alias).unwrap();
    let snapshot = || {
        let files = [registry.join("registry.json"), queue_path(&lab), private.join("audit.log")]
            .map(|path| fs::read(path).unwrap());
        (files, listing(lab.root.path()), listing(&private), listing(&lab.state))
    };
    let before = snapshot();
    for confirm in [None, Some(digest.as_str())] {
        assert_code(&floor_cli(&lab, &request, confirm), "floor_audit_directory");
        assert_eq!(snapshot(), before);
        assert!(!companion.exists());
        assert_eq!(fs::read_link(&alias).unwrap(), companion);
    }

    fs::remove_file(&alias).unwrap();
    std::os::unix::fs::symlink(&missing, &alias).unwrap();
    subdir(lab.root.path(), "registry.floors-audit");
    let before = snapshot();
    for confirm in [None, Some(digest.as_str())] {
        assert_code(&floor_cli(&lab, &request, confirm), "floor_config_alias_dangling");
        assert_eq!(snapshot(), before);
        assert!(listing(&companion).is_empty());
        assert_eq!(fs::read_link(&alias).unwrap(), missing);
    }
}

#[tokio::test]
#[ignore = "needs a root user namespace"]
async fn floor_command_refuses_foreign_private_stages_before_intent() {
    assert_eq!(spud_store::fs::current_uid(), 0, "run in a root user namespace");
    let (lab, registry, request, digest) = split_floor_fixture(false).await;
    fixed(&lab, &format!("registry_dir = {registry:?}"));
    subdir(lab.root.path(), "registry.floors-audit");
    let private = registry.join("private");
    let snapshot = || {
        [registry.join("registry.json"), queue_path(&lab), private.join("audit.log")]
            .map(|path| fs::read(path).unwrap())
    };
    let temporary = subdir(&private, ".gateway-floors.intent.tmp-123-0");
    let before = snapshot();
    assert_code(&floor_cli(&lab, &request, Some(&digest)), "floor_intent_temp_foreign");
    assert_eq!(snapshot(), before);
    assert!(!private.join("gateway-floors.intent").exists());
    assert!(!lab.state.join("gateway-floors.intent").exists());
    assert!(!lab.state.join(".gateway-floors.intent.stage").exists());
    started(&lab).await.finished().await.unwrap();

    fs::rename(temporary, lab.root.path().join("saved-temp")).unwrap();
    let stage = private.join(".gateway-floors.intent.stage");
    write_secret(&stage, b"foreign private entry");
    let before = snapshot();
    assert_code(&floor_cli(&lab, &request, Some(&digest)), "gateway_state_refused");
    assert_eq!(snapshot(), before);
    assert_eq!(fs::read(stage).unwrap(), b"foreign private entry");
    assert!(!private.join("gateway-floors.intent").exists());
    assert!(!lab.state.join("gateway-floors.intent").exists());
    assert!(!lab.state.join(".gateway-floors.intent.stage").exists());
}

#[tokio::test]
#[ignore = "needs a root user namespace"]
async fn floor_command_refuses_mutations_and_excludes_real_listeners() {
    assert_eq!(spud_store::fs::current_uid(), 0, "run in a root user namespace");
    let lab = Lab::open("");
    let a = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "sensor-a", 1);
    let b = enroll(&lab, &lab.pki.other_pem, &lab.pki.other, "sensor-b", 10);
    ok(cli(&["gateway-revoke", "--config", lab.config.to_str().unwrap(), "--device", &b]));
    let a_dir = privdir();
    let a_db = spud_agent::state::open_state(a_dir.path(), 1).unwrap();
    let mut spool = SpoolSink::new(&a_db, device_of(&lab.pki.client), 1, policy(), Default::default()).unwrap();
    let running = started(&lab).await;
    spool.admit(&[event(1)]).unwrap();
    assert_eq!(deliver(running.local_addr, &lab.pki, &lab.pki.client, &lab.pki.client_key, &spool).await.unwrap(), 1);
    running.finished().await.unwrap();
    let request_path = lab.root.path().join("floors.json");
    let row = gateway_listen::load_registry(&lab.state).unwrap().devices.into_iter().find(|r| r.device == a).unwrap();
    let row_sha = sha(&serde_json::to_vec(&row).unwrap());
    let make = |device: &str, expected: &str, sources: Json| {
        json!({"devices": [
            {"device": device, "expected_sha256": expected, "sources": sources}
        ]})
    };
    let valid = make(&a, &row_sha, json!({"net": "low"}));
    let valid_sha = set_request(&request_path, &valid);
    let snapshot = || {
        (
            fs::read(lab.state.join("registry.json")).unwrap(),
            fs::read(queue_path(&lab)).unwrap(),
            fs::read(lab.state.join("audit.log")).unwrap(),
        )
    };
    let before = snapshot();
    assert_code(&floor_cli(&lab, &request_path, Some(&valid_sha)), "floor_fixed_port_required");
    assert_eq!(snapshot(), before);
    let addr = fixed(&lab, "");
    let companion = subdir(lab.root.path(), "gateway-state.floors-audit");
    assert_code(&floor_cli(&lab, &request_path, Some(&"00".repeat(32))), "request_sha256_mismatch");
    assert_eq!(snapshot(), before);
    for (request, code) in [
        (make(&a, &"00".repeat(32), json!({"net": "low"})), "floor_stale_preview"),
        (make(&"ff".repeat(32), &row_sha, json!({"net": "low"})), "floor_device_unknown"),
        (make(&b, &row_sha, json!({"net": "low"})), "floor_device_inactive"),
        (make(&a, &row_sha, json!({"other": "low"})), "floor_unknown_source"),
        (make(&a, &row_sha, json!({"tail": "low"})), "floor_level_conflict"),
    ] {
        let request_sha = set_request(&request_path, &request);
        assert_code(&floor_cli(&lab, &request_path, Some(&request_sha)), code);
        assert_eq!(snapshot(), before);
        assert!(!lab.state.join("gateway-floors.intent").exists());
    }
    assert_eq!(set_request(&request_path, &valid), valid_sha);
    assert_code(
        &cli(&[
            "gateway-add-floors",
            "--store-worker",
            "--config",
            lab.state.to_str().unwrap(),
            "--request",
            "/dev/stdin",
        ]),
        "floor_store_worker",
    );
    assert_eq!(snapshot(), before);
    let foreign_stage = if spud_store::fs::current_uid() == 0 {
        let stage = subdir(&companion, ".audit.log.stage");
        assert_code(&floor_cli(&lab, &request_path, Some(&valid_sha)), "floor_audit_stage_foreign");
        assert_eq!(snapshot(), before);
        assert!(!lab.state.join("gateway-floors.intent").exists());
        Some(stage)
    } else {
        None
    };
    let current = Path::new(env!("CARGO_BIN_EXE_spudd"));
    let mut idle = Process::gateway(current, &lab.config);
    idle.listening(addr).await;
    if let Some(stage) = foreign_stage {
        fs::remove_dir(stage).unwrap();
    }
    let idle_before = snapshot();
    assert_code(&floor_cli(&lab, &request_path, Some(&valid_sha)), "gateway_running");
    assert_eq!(snapshot(), idle_before);
    drop(idle);

    // Hold the operator lock so the command reserves the listener and waits
    // before touching either durable object.
    let lock = fs::File::open(lab.state.join("registry.lock")).unwrap();
    lock.lock().unwrap();
    let mut preview = Process(
        Command::new(current)
            .args([
                "gateway-add-floors",
                "--config",
                lab.config.to_str().unwrap(),
                "--request",
                request_path.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    preview.listening(addr).await;
    assert_code(&cli(&["gateway", "--config", lab.config.to_str().unwrap()]), "gateway_bind");
    lock.unlock().unwrap();
    assert!(preview.0.wait().unwrap().success());
    let running = started(&lab).await;
    assert_hello(&lab, addr, &spool, 1, false).await;
    running.finished().await.unwrap();
}

#[test]
fn floor_registry_operators_check_the_split_fence_after_lock() {
    let lab = Lab::open("");
    let registry = subdir(lab.root.path(), "registry");
    mode(&registry, 0o755);
    let private = subdir(&registry, "private");
    lab.rewrite(&format!("registry_dir = \"{}\"\n", registry.display()));
    let device = enroll(&lab, &lab.pki.client_pem, &lab.pki.client, "sensor-a", 1);
    let next = device_of(&lab.pki.other).to_string();
    let request = lab.root.path().join("second.json");
    write_request(&request, &next, &lab.pki.other_pem, "sensor-b", 10);
    let cfg = lab.config.to_str().unwrap();
    let enroll_args = ["gateway-enroll", "--config", cfg, "--request", request.to_str().unwrap(), "--confirm", &next];
    let revoke_args = ["gateway-revoke", "--config", cfg, "--device", &device];
    let snapshot = || (fs::read(registry.join("registry.json")).unwrap(), fs::read(private.join("audit.log")).unwrap());
    let before = snapshot();
    // Split registry's ordinary scan passes when only the state sentinel
    // remains. Both post-lock checks must still refuse.
    let fence = lab.state.join("gateway-floors.intent");
    write_secret(&fence, b"");
    for args in [&enroll_args[..], &revoke_args[..]] {
        assert_code(&cli(args), "floor_pending_intent");
        assert_eq!(snapshot(), before);
    }
    fs::remove_file(fence).unwrap();
    assert!(ok(cli(&enroll_args)).contains(&format!("enrolled device={next}")));
    assert!(ok(cli(&revoke_args)).contains(&format!("revoked device={device}")));
}

#[test]
fn floor_registry_operators_tolerate_non_directory_split_state() {
    let lab = Lab::open("");
    let registry = subdir(lab.root.path(), "registry");
    mode(&registry, 0o755);
    let private = subdir(&registry, "private");
    lab.rewrite(&format!("registry_dir = {:?}\nreload_ms = 50\n", registry));
    let lock_path = private.join("registry.lock");
    write_secret(&lock_path, b"");
    let lock = fs::File::open(&lock_path).unwrap();
    let run_with_state_swap = |args: &[&str]| {
        lock.lock().unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_spudd"))
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let fds = format!("/proc/{}/fd", child.id());
        let deadline = Instant::now() + Duration::from_secs(5);
        // The CLI loads settings and scans the registry before opening this lock.
        // Holding it keeps the CLI from reaching the sentinel probe during the swap.
        loop {
            if fs::read_dir(&fds)
                .into_iter()
                .flatten()
                .flatten()
                .any(|fd| fs::read_link(fd.path()).is_ok_and(|path| path == lock_path))
            {
                break;
            }
            if child.try_wait().unwrap().is_some() || Instant::now() >= deadline {
                let _ = child.kill();
                let output = child.wait_with_output().unwrap();
                panic!("operator never opened the lock: {}", String::from_utf8_lossy(&output.stderr));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let saved = lab.root.path().join("saved-state");
        fs::rename(&lab.state, &saved).unwrap();
        write_secret(&lab.state, b"regular file in place of service state");
        lock.unlock().unwrap();
        let output = child.wait_with_output().unwrap();
        fs::remove_file(&lab.state).unwrap();
        fs::rename(saved, &lab.state).unwrap();
        ok(output)
    };

    let device = device_of(&lab.pki.client).to_string();
    let request = lab.root.path().join("enroll.json");
    write_request(&request, &device, &lab.pki.client_pem, "sensor-a", 1);
    let cfg = lab.config.to_str().unwrap();
    let output =
        run_with_state_swap(&["gateway-enroll", "--config", cfg, "--request", request.to_str().unwrap(), "--confirm", &device]);
    assert_eq!(output.lines().last().unwrap(), format!("enrolled device={device} applied=no"));
    assert_eq!(gateway_listen::load_registry(&registry).unwrap().devices[0].status, "active");

    let output = run_with_state_swap(&["gateway-revoke", "--config", cfg, "--device", &device]);
    assert_eq!(output.trim_end(), format!("revoked device={device} applied=no"));
    assert_eq!(gateway_listen::load_registry(&registry).unwrap().devices[0].status, "revoked");
    let audit = fs::read_to_string(private.join("audit.log")).unwrap();
    let actions: Vec<_> = audit.lines().map(|line| gateway_listen::parse_audit_line(line).unwrap().action).collect();
    assert_eq!(actions, ["enroll", "revoke"]);
}
