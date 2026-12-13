//! `enroll-request`: the offline request file for the gateway's `gateway-enroll`.
//! Expected JSON is written by hand from the gateway's documented format
//! (schema `spudguard.gateway.enroll-request.v1`); no spudd code is used.
#![forbid(unsafe_code)]
use base64::Engine as _;
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::PrivatePkcs8KeyDer;
use sha2::{Digest, Sha256};
use spud_agent::enroll_request::{Options, write_request};
use spud_wire::enroll::DeviceKey;
use std::{
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

const POLICY: &str = "0202020202020202020202020202020202020202020202020202020202020202";

fn private() -> tempfile::TempDir {
    tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
}
fn file(p: &Path, b: &[u8], mode: u32) {
    std::fs::write(p, b).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}
fn pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let body: Vec<String> = b64.as_bytes().chunks(64).map(|c| String::from_utf8(c.to_vec()).unwrap()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", body.join("\n"))
}
fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
/// Ed25519 SubjectPublicKeyInfo DER, written out by hand.
fn spki(public: &[u8; 32]) -> Vec<u8> {
    let mut out = hex::decode("302a300506032b6570032100").unwrap();
    out.extend_from_slice(public);
    out
}
fn cert_for(key: &DeviceKey) -> Vec<u8> {
    let kp = KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(key.to_pkcs8_der().to_vec()),
        &rcgen::PKCS_ED25519,
    )
    .unwrap();
    CertificateParams::new(vec!["agent.example.test".into()]).unwrap().self_signed(&kp).unwrap().der().to_vec()
}

struct Lab {
    dir: tempfile::TempDir,
    key: DeviceKey,
    cert_der: Vec<u8>,
    device: String,
}
impl Lab {
    fn new() -> Self {
        let key = DeviceKey::from_seed(&[5; 32]);
        let cert_der = cert_for(&key);
        let device = sha256_hex(&spki(&key.public_key()));
        let lab = Lab { dir: private(), key, cert_der, device };
        file(&lab.path("device.pem"), pem("CERTIFICATE", &lab.cert_der).as_bytes(), 0o644);
        file(&lab.path("device.key"), pem("PRIVATE KEY", &lab.key.to_pkcs8_der()).as_bytes(), 0o600);
        lab
    }
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
    /// Single-pass (`runtime`) configuration with an uplink.
    fn config(&self, device: &str, uplink: bool) -> PathBuf {
        let log = self.path("fixture.log");
        file(&log, b"line\n", 0o600);
        let state = self.path("state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut text = format!(
            "state_dir = {state:?}\nsource = {log:?}\ncollector_id = 'fixture'\nexpected_uid = {}\ndevice = '{device}'\nepoch = 3\npolicy_digest = '{POLICY}'\n",
            std::fs::metadata(&log).unwrap().uid()
        );
        if uplink {
            let pin = spud_wire::tls::SpkiPin::from_cert(&rustls::pki_types::CertificateDer::from(self.cert_der.clone()))
                .unwrap()
                .to_hex();
            text.push_str(&format!(
                "[uplink]\naddress = '192.0.2.1:8443'\nserver_name = 'gateway.example.test'\nca_file = {:?}\ncertificate_file = {:?}\nprivate_key_file = {:?}\nmanager_spki_pin = '{pin}'\npin_generation = 4\nboot_id = 'boot-1'\n",
                self.path("ca.pem"), self.path("device.pem"), self.path("device.key"),
            ));
        }
        let p = self.path("agent.toml");
        file(&p, text.as_bytes(), 0o600);
        p
    }
    fn options(&self, config: PathBuf) -> Options {
        Options {
            config,
            out: self.path("request.json"),
            asset: "asset-1".into(),
            detector_device: "11".repeat(16),
            enrollment: "22".repeat(16),
            boot: "33".repeat(16),
            target: "44".repeat(16),
            vantage: "55".repeat(16),
            sources: vec!["journal=medium".into(), "fim=high".into()],
        }
    }
}

#[test]
fn request_matches_gateway_schema_field_for_field() {
    let lab = Lab::new();
    let opts = lab.options(lab.config(&lab.device, true));
    let line = write_request(&opts).unwrap();
    let fingerprint = sha256_hex(&lab.cert_der);
    assert_eq!(
        line,
        format!(
            "device={} asset=asset-1 epoch=3 generation=4 policy={POLICY} fingerprint={fingerprint}",
            lab.device
        )
    );
    let meta = std::fs::metadata(&opts.out).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let expected = serde_json::json!({
        "schema": "spudguard.gateway.enroll-request.v1",
        "device": lab.device,
        "certificate_pem": pem("CERTIFICATE", &lab.cert_der),
        "asset": "asset-1",
        "epoch": 3,
        "generation": 4,
        "policy": POLICY,
        "detector_device": "11".repeat(16),
        "enrollment": "22".repeat(16),
        "boot": "33".repeat(16),
        "target": "44".repeat(16),
        "vantage": "55".repeat(16),
        "sources": { "journal": "medium", "fim": "high" },
    });
    let bytes = std::fs::read(&opts.out).unwrap();
    let written: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(written, expected);
    assert_eq!(written.as_object().unwrap().len(), 13);
    // Legacy byte layout, including field order, sorted source keys and the final newline.
    let certificate = serde_json::to_string(&pem("CERTIFICATE", &lab.cert_der)).unwrap();
    let legacy = format!(
        r#"{{
  "schema": "spudguard.gateway.enroll-request.v1",
  "device": "{}",
  "certificate_pem": {certificate},
  "asset": "asset-1",
  "epoch": 3,
  "generation": 4,
  "policy": "{POLICY}",
  "detector_device": "{}",
  "enrollment": "{}",
  "boot": "{}",
  "target": "{}",
  "vantage": "{}",
  "sources": {{
    "fim": "high",
    "journal": "medium"
  }}
}}
"#,
        lab.device, opts.detector_device, opts.enrollment, opts.boot, opts.target, opts.vantage
    );
    assert_eq!(bytes, legacy.as_bytes());
}

#[test]
fn request_includes_gateway_returns_and_other_additional_sources() {
    let lab = Lab::new();
    let mut opts = lab.options(lab.config(&lab.device, true));
    opts.sources.extend(["net=low", "blackbox=critical", "inventory=medium", "pull=high"].map(str::to_owned));
    write_request(&opts).unwrap();
    let request: serde_json::Value = serde_json::from_slice(&std::fs::read(&opts.out).unwrap()).unwrap();
    assert_eq!(
        request["sources"],
        serde_json::json!({
            "blackbox": "critical", "fim": "high", "inventory": "medium", "journal": "medium", "net": "low", "pull": "high",
        })
    );
}

#[test]
fn device_id_and_fingerprint_are_independently_derived() {
    let lab = Lab::new();
    // A second throwaway certificate: the values follow the certificate, not a fixed fixture.
    let other = DeviceKey::from_seed(&[9; 32]);
    let der = cert_for(&other);
    let device = sha256_hex(&spki(&other.public_key()));
    file(&lab.path("device.pem"), pem("CERTIFICATE", &der).as_bytes(), 0o644);
    file(&lab.path("device.key"), pem("PRIVATE KEY", &other.to_pkcs8_der()).as_bytes(), 0o600);
    let lab = Lab { cert_der: der.clone(), device: device.clone(), ..lab };
    let line = write_request(&lab.options(lab.config(&device, true))).unwrap();
    assert!(line.starts_with(&format!("device={device} ")), "{line}");
    assert!(line.ends_with(&format!(" fingerprint={}", sha256_hex(&der))), "{line}");
}

#[test]
fn supervisor_configuration_gives_the_same_request() {
    let lab = Lab::new();
    let runtime_line = write_request(&lab.options(lab.config(&lab.device, true))).unwrap();
    let first = std::fs::read(lab.path("request.json")).unwrap();
    std::fs::remove_file(lab.path("request.json")).unwrap();
    let uid = spud_store::fs::current_uid();
    let text = format!(
        "state_dir = {:?}\ndevice = '{}'\nepoch = 3\npolicy_digest = '{POLICY}'\n[[sources]]\nid = 'fixture'\nkind = 'tail'\npath = {:?}\nexpected_uid = {uid}\n{}",
        lab.path("state"),
        lab.device,
        lab.path("fixture.log"),
        std::fs::read_to_string(lab.path("agent.toml")).unwrap().split_once("[uplink]").map(|(_, u)| format!("[uplink]{u}")).unwrap(),
    );
    let sup = lab.path("supervisor.toml");
    file(&sup, text.as_bytes(), 0o600);
    assert_eq!(write_request(&lab.options(sup)).unwrap(), runtime_line);
    assert_eq!(std::fs::read(lab.path("request.json")).unwrap(), first);
}

#[test]
fn existing_output_is_refused_and_untouched() {
    let lab = Lab::new();
    let opts = lab.options(lab.config(&lab.device, true));
    file(&opts.out, b"keep me", 0o600);
    assert_eq!(write_request(&opts).unwrap_err().code(), "request_exists");
    assert_eq!(std::fs::read(&opts.out).unwrap(), b"keep me");
    // A dangling symlink counts as existing too.
    let link = lab.path("link.json");
    std::os::unix::fs::symlink(lab.path("nowhere"), &link).unwrap();
    let mut linked = opts.clone();
    linked.out = link;
    assert_eq!(write_request(&linked).unwrap_err().code(), "request_exists");
    assert!(!lab.path("nowhere").exists());
    // Our own first write is then refused on the second run.
    let again = lab.options(lab.config(&lab.device, true));
    std::fs::remove_file(&again.out).unwrap();
    write_request(&again).unwrap();
    let before = std::fs::read(&again.out).unwrap();
    assert_eq!(write_request(&again).unwrap_err().code(), "request_exists");
    assert_eq!(std::fs::read(&again.out).unwrap(), before);
}

fn assert_refused(opts: &Options, code: &str) {
    assert_eq!(write_request(opts).unwrap_err().code(), code);
    assert!(!opts.out.exists(), "{code} wrote a file");
    let leftovers: Vec<_> = std::fs::read_dir(opts.out.parent().unwrap())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
        .collect();
    assert!(leftovers.is_empty(), "{code} left a temporary file");
}

#[test]
fn refusals_have_fixed_codes_and_write_nothing() {
    let lab = Lab::new();
    let good = lab.options(lab.config(&lab.device, true));

    let mut o = good.clone();
    o.out = PathBuf::from("request.json");
    assert_eq!(write_request(&o).unwrap_err().code(), "request_path_relative");
    assert!(!Path::new("request.json").exists());
    let mut o = good.clone();
    o.config = PathBuf::from("agent.toml");
    assert_refused(&o, "request_path_relative");

    // Certificate that does not match the configured device id.
    let mut o = good.clone();
    o.config = lab.config(&"07".repeat(32), true);
    assert_refused(&o, "device_cert_mismatch");

    // No uplink in the configuration: no certificate to read.
    let mut o = good.clone();
    o.config = lab.config(&lab.device, false);
    assert_refused(&o, "uplink_not_configured");

    // Key that does not belong to the certificate.
    let config = lab.config(&lab.device, true);
    let real_key = std::fs::read(lab.path("device.key")).unwrap();
    file(&lab.path("device.key"), pem("PRIVATE KEY", &DeviceKey::from_seed(&[8; 32]).to_pkcs8_der()).as_bytes(), 0o600);
    let mut o = good.clone();
    o.config = config.clone();
    assert_refused(&o, "certificate_key_mismatch");
    // A group-readable key file is unreadable by the agent's own rule.
    file(&lab.path("device.key"), &real_key, 0o640);
    assert_refused(&o, "private_key_unreadable");
    file(&lab.path("device.key"), &real_key, 0o600);

    // Operator values that the gateway would refuse.
    for (bad, code) in [
        (Options { asset: "bad asset!".into(), ..o.clone() }, "request_asset"),
        (Options { boot: "ABC".into(), ..o.clone() }, "request_id"),
        (Options { target: "AA".repeat(16), ..o.clone() }, "request_id"),
        (Options { sources: vec![], ..o.clone() }, "request_source"),
        (Options { sources: vec!["journal=loud".into()], ..o.clone() }, "request_source"),
        (Options { sources: vec!["nonsense=low".into()], ..o.clone() }, "request_source"),
        (Options { sources: vec!["fim=low".into(), "fim=high".into()], ..o.clone() }, "request_source"),
    ] {
        assert_refused(&bad, code);
    }

    // Unreadable and missing certificates.
    file(&lab.path("device.pem"), b"not a certificate", 0o644);
    assert_refused(&o, "certificate_unreadable");
    std::fs::remove_file(lab.path("device.pem")).unwrap();
    assert_refused(&o, "certificate_unreadable");
}

#[test]
fn private_key_never_reaches_the_file_or_standard_output() {
    let lab = Lab::new();
    let config = lab.config(&lab.device, true);
    let out = lab.path("request.json");
    let run = std::process::Command::new(env!("CARGO_BIN_EXE_spud-agent"))
        .arg("enroll-request")
        .arg("--config")
        .arg(&config)
        .arg("--out")
        .arg(&out)
        .args(["--asset", "asset-1"])
        .args(["--detector-device", &"11".repeat(16), "--enrollment", &"22".repeat(16), "--boot", &"33".repeat(16)])
        .args(["--target", &"44".repeat(16), "--vantage", &"55".repeat(16)])
        .args(["--source", "journal=medium", "--source", "fim=high"])
        .output()
        .unwrap();
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    let stdout = String::from_utf8(run.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1);
    assert!(stdout.starts_with(&format!("device={} asset=asset-1 epoch=3 generation=4 ", lab.device)));
    let der = lab.key.to_pkcs8_der();
    let seed = der.get(der.len() - 32..).unwrap();
    let written = std::fs::read(&out).unwrap();
    let key_pem = std::fs::read_to_string(lab.path("device.key")).unwrap();
    let key_body: String = key_pem.lines().filter(|l| !l.starts_with("-----")).collect();
    for haystack in [stdout.as_bytes(), written.as_slice(), &run.stderr] {
        let text = String::from_utf8_lossy(haystack);
        assert!(!text.contains("PRIVATE KEY") && !text.contains(&key_body));
        assert!(!text.contains(&hex::encode(seed)));
        assert!(!text.contains(&base64::engine::general_purpose::STANDARD.encode(seed)));
    }
    // The command refuses with a code on stderr and exit status 2, and writes nothing.
    let refused = std::process::Command::new(env!("CARGO_BIN_EXE_spud-agent"))
        .args(["enroll-request", "--config", "agent.toml", "--out", "request.json", "--asset", "a"])
        .args(["--detector-device", &"11".repeat(16), "--enrollment", &"22".repeat(16), "--boot", &"33".repeat(16)])
        .args(["--target", &"44".repeat(16), "--vantage", &"55".repeat(16), "--source", "journal=low"])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(2));
    assert!(refused.stdout.is_empty());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("request_path_relative"));
}

#[test]
fn state_directory_is_not_touched() {
    let lab = Lab::new();
    let config = lab.config(&lab.device, true);
    write_request(&lab.options(config)).unwrap();
    assert_eq!(std::fs::read_dir(lab.path("state")).unwrap().count(), 0);
}
