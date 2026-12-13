#![forbid(unsafe_code)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
#[test]
fn configured_fixture_once_and_check_are_real_executable_paths() {
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let source = dir.path().join("fixture.log");
    std::fs::write(&source, b"fixture line\n").unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config = dir.path().join("agent.toml");
    std::fs::write(&config,format!("state_dir = {:?}\nsource = {:?}\ncollector_id = 'fixture'\nexpected_uid = {}\ndevice = '{}'\nepoch = 1\npolicy_digest = '{}'\n",state,source,std::fs::metadata(&source).unwrap().uid(),"01".repeat(32),"02".repeat(32))).unwrap();
    let run = |mode: &str| {
        std::process::Command::new(env!("CARGO_BIN_EXE_spud-agent"))
            .arg("--config")
            .arg(&config)
            .arg(mode)
            .output()
            .unwrap()
    };
    assert!(run("--check").status.success());
    assert!(!state.join("agent-state.sqlite").exists());
    let output = run("--once");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let db = spud_agent::state::open_state(&state, 100).unwrap();
    let count: i64 = db.query_row("SELECT count(*) FROM spool", [], |r| r.get(0)).unwrap();
    assert_eq!(count, 1);
    let body: Vec<u8> = db.query_row("SELECT body FROM spool", [], |r| r.get(0)).unwrap();
    let record = spud_proto::strict::parse(&body, &spud_proto::strict::Limits::EVENT).unwrap();
    assert_eq!(
        record.get("body").unwrap().get("data").unwrap().get("config_sha256").unwrap().as_str().unwrap(),
        spud_proto::digest::sha256_hex(&std::fs::read(&config).unwrap()).as_str()
    );
    drop(db);
    assert!(run("--once").status.success());
    let db = spud_agent::state::open_state(&state, 101).unwrap();
    let count: i64 = db.query_row("SELECT count(*) FROM spool", [], |r| r.get(0)).unwrap();
    assert_eq!(count, 1);
}

#[test]
fn supervisor_modes_are_explicit_check_is_pure_and_finite_run_uses_only_fixture() {
    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let inputs = dir.path().join("input");
    std::fs::create_dir(&inputs).unwrap();
    std::fs::set_permissions(&inputs, std::fs::Permissions::from_mode(0o700)).unwrap();
    let state = dir.path().join("state");
    let cfg = dir.path().join("config.toml");
    let source = inputs.join("log");
    std::fs::write(&cfg,format!("state_dir={state:?}\ndevice='{}'\nepoch=1\npolicy_digest='{}'\n[[sources]]\nid='fixture'\nkind='tail'\npath={source:?}\nexpected_uid={}\n","01".repeat(32),"02".repeat(32),spud_store::fs::current_uid())).unwrap();
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_spud-agent"))
            .arg("--config")
            .arg(&cfg)
            .args(args)
            .output()
            .unwrap()
    };
    assert!(run(&["--supervise", "--check"]).status.success());
    assert!(!state.exists());
    assert!(!run(&["--supervise"]).status.success());
    assert!(!run(&[]).status.success());
    assert!(!run(&["--supervise", "--once", "--ticks", "1"]).status.success());
    assert!(!state.exists());
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(&source, b"TEST_SECRET\n").unwrap();
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o600)).unwrap();
    let out = run(&["--supervise", "--ticks", "1"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("TEST_SECRET"));
    let db = spud_agent::state::open_state(&state, 1).unwrap();
    let offset: i64 = db.query_row("SELECT offset FROM tail_cursors", [], |r| r.get(0)).unwrap();
    assert_eq!(offset, 12);
}

#[test]
fn manager_busy_upload_once_reports_one_warning_and_returns_failure() {
    use futures::StreamExt;
    use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use spud_wire::{
        codec::WireCodec,
        ids::{DeviceId, DeviceStatus},
        msg::Message,
        tls::{ClientAuthMode, DevicePins, SpkiPin},
    };
    use std::{sync::Arc, time::Duration};
    use tokio::io::AsyncWriteExt;

    #[derive(Debug)]
    struct FixtureDevice(DeviceId);
    impl DevicePins for FixtureDevice {
        fn device_status(&self, device: &DeviceId) -> DeviceStatus {
            if *device == self.0 { DeviceStatus::Active } else { DeviceStatus::Unknown }
        }
    }

    let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
    let write = |name, body: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    };
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca, ca_key);

    let mut manager = CertificateParams::new(vec!["manager.example.test".into()]).unwrap();
    manager.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let manager_key = KeyPair::generate().unwrap();
    let manager_cert = manager.signed_by(&manager_key, &issuer).unwrap();
    let pin = SpkiPin::from_cert(manager_cert.der()).unwrap().to_hex();

    let mut agent = CertificateParams::new(vec!["agent.example.test".into()]).unwrap();
    agent.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let key = KeyPair::generate().unwrap();
    let cert = agent.signed_by(&key, &issuer).unwrap();
    let device = SpkiPin::from_cert(cert.der()).unwrap().device_id();
    let ca_file = write("ca.pem", &ca_cert.pem());
    let cert_file = write("cert.pem", &cert.pem());
    let key_file = write("key.pem", &key.serialize_pem());
    let source = write("fixture.log", "fixture line\n");
    let state = dir.path().join("state");
    std::fs::DirBuilder::new().recursive(false).mode(0o700).create(&state).unwrap();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let server = spud_wire::tls::server_config(
        std::slice::from_ref(ca_cert.der()),
        vec![manager_cert.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(manager_key.serialize_der())),
        Arc::new(FixtureDevice(device)),
        ClientAuthMode::Telemetry,
    )
    .unwrap();
    let config = write(
        "agent.toml",
        &format!(
            "state_dir={state:?}\nsource={source:?}\ncollector_id='fixture'\nexpected_uid={}\n\
        device='{device}'\nepoch=1\npolicy_digest='{}'\n\
        [uplink]\naddress='{address}'\nserver_name='manager.example.test'\n\
        ca_file={ca_file:?}\ncertificate_file={cert_file:?}\nprivate_key_file={key_file:?}\n\
        manager_spki_pin='{pin}'\npin_generation=1\nboot_id='fixture'\n",
            spud_store::fs::current_uid(),
            "02".repeat(32),
        ),
    );
    let run = |mode| {
        std::process::Command::new(env!("CARGO_BIN_EXE_spud-agent"))
            .args(["--config"])
            .arg(&config)
            .arg(mode)
            .env_remove("RUST_LOG")
            .output()
            .unwrap()
    };
    assert!(run("--once").status.success());

    let peer = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            tokio::time::timeout(Duration::from_secs(10), async {
                let (tcp, _) = listener.accept().await.unwrap();
                let tls = tokio_rustls::TlsAcceptor::from(server).accept(tcp).await.unwrap();
                let mut framed = tokio_util::codec::Framed::new(tls, WireCodec::default());
                let Some(Ok(Message::Hello(hello))) = framed.next().await else { panic!("expected HELLO") };
                assert!(hello.versions.contains(&2));
                let mut tls = framed.into_inner();
                tls.write_all(b"\x00\x00\x00\x3b{\"code\":\"manager_busy\",\"schema\":\"spudguard.wire.goaway.v1\"}")
                    .await
                    .unwrap();
                tls.shutdown().await.unwrap();
            })
            .await
            .unwrap();
        });
    });

    let output = run("--upload-once");
    peer.join().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let line = String::from_utf8(output.stderr).unwrap();
    assert_eq!(line.lines().count(), 1, "{line}");
    let event: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(event["level"], "WARN");
    assert_eq!(event["fields"]["message"], "upload_deferred");
    assert_eq!(event["fields"]["code"], "manager_busy");
    let db = spud_agent::state::open_state(&state, 1).unwrap();
    let queued: i64 = db.query_row("SELECT count(*) FROM spool", [], |r| r.get(0)).unwrap();
    assert_eq!(queued, 1);
    assert_eq!(spud_agent::state::acked_through(&db).unwrap(), Some(0));
    assert_eq!(spud_agent::state::counter(&db, "uplink_attempt_failures").unwrap(), 0);
    assert_eq!(spud_agent::state::counter(&db, "uplink_attempt_success").unwrap(), 0);
}
