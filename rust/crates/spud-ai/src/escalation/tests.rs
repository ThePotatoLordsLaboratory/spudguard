//! Tests of asking an external agent: what leaves, what comes back, and every refusal. Every
//! secret here is made up.

use super::*;
use crate::outbound::testing::{Answer, Server, answer, some_roots};
use std::os::unix::fs::{PermissionsExt, symlink};

const NOW: i64 = 1_790_000_000;
const SECRET: &str = "made-up-secret-0123456789";

fn packet() -> EscalationPacket {
    EscalationPacket {
        schema: ESCALATION_SCHEMA.into(),
        case_id: format!("evt-{}", "ab".repeat(32)),
        severity: Severity::High,
        scenario_code: "brute_force_then_login_success".into(),
        evidence_digest: "c0".repeat(32),
        line1_summary: "A login worked after many failures.".into(),
        line2_proposal_summary: "Restrict one guest for ten minutes.".into(),
        escalation_reason: "The two lines disagree.".into(),
        created_at_utc: "2026-12-11T08:00:00Z".into(),
        read_only_advisory: true,
        execution_authority: "none".into(),
    }
}

fn reply() -> serde_json::Value {
    serde_json::json!({
        "execution_authority": "none",
        "advisory_summary": "Looks like a real login.\nAsk the owner.",
        "confidence": "medium",
        "suggested_checks": ["Look at the login's address."],
        "agrees_with_line2": false,
    })
}

fn good() -> Answer {
    answer(200, reply().to_string())
}

struct Site {
    dir: tempfile::TempDir,
}

impl Site {
    fn new() -> Site {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let site = Site { dir };
        save_agent_secret(&site.secret_file(), SECRET).unwrap();
        site
    }

    fn secret_file(&self) -> PathBuf {
        self.dir.path().join("agent.key")
    }

    fn bearer(&self, base: &str) -> ExternalAgentConfig {
        ExternalAgentConfig {
            label: "Example agent".into(),
            kind: ExternalAgentKind::Openclaw,
            url: format!("{base}/hook"),
            auth: ExternalAgentAuth::BearerToken { secret_file: self.secret_file() },
            ca_file: None,
            timeout_secs: 5,
            max_per_hour: 2,
        }
    }

    fn hmac(&self, base: &str) -> ExternalAgentConfig {
        let auth = ExternalAgentAuth::HmacSha256 { secret_file: self.secret_file() };
        ExternalAgentConfig { auth, ..self.bearer(base) }
    }
}

fn no_roots() -> rustls::RootCertStore {
    rustls::RootCertStore::empty()
}

fn code_of<T: fmt::Debug>(result: AiResult<T>) -> &'static str {
    result.unwrap_err().code()
}

// ---------------------------------------------------------------------- where it goes

#[test]
fn an_agent_listens_over_https_or_on_this_machine() {
    for fine in [
        "https://agent.example.org/hook",
        "https://agent-host:8443/hook",
        "https://203.0.113.5/hook",
        "https://10.0.0.0/hook",
        "https://192.168.0.0:8443/hook",
        "https://100.64.0.1/hook",
        "https://[fd00::5]/hook",
        "http://127.0.0.1:9000/hook",
        "http://127.0.0.1/hook",
        "http://[::1]:9000/hook",
    ] {
        assert!(validate_escalation_url(fine).is_ok(), "{fine}");
    }
    for plain in [
        "http://agent.example.org/hook",
        "http://localhost/hook",
        "http://10.0.0.0/hook",
        "http://127.0.0.2/hook",
        "http://[::ffff:127.0.0.1]/hook",
        "http://203.0.113.5/hook",
    ] {
        assert_eq!(code_of(validate_escalation_url(plain)), "escalation_url_plain_http", "{plain}");
    }
    for bad in [
        "https://169.254.169.254/latest/meta-data",
        "http://169.254.169.254/latest/meta-data",
        "https://2852039166/",
        "https://0xa9.0xfe.0xa9.0xfe/",
        "https://[::ffff:169.254.169.254]/",
        "https://[64:ff9b::a9fe:a9fe]/",
        "https://[fd00:ec2::254]/",
        "https://100.100.100.200/",
        "https://[fe80::1]/",
        "https://0.0.0.0/",
        "http://0.0.0.0/",
        "http://0/",
        "https://224.0.0.1/",
        "https://[ff02::1]/",
        "https://255.255.255.255/",
        "https://user:pw@agent.example.org/hook",
        "https://user@agent.example.org/hook",
        "https://agent.example.org/hook?x=1",
        "https://agent.example.org/hook?",
        "https://agent.example.org/hook#x",
        "ftp://agent.example.org/",
        "file:///etc/passwd",
        "https://agent.exa\tmple.org/",
        "",
        &format!("https://agent.example.org/{}", "x".repeat(500)),
    ] {
        assert_eq!(code_of(validate_escalation_url(bad)), "invalid_escalation_url", "{bad}");
    }
}

#[test]
fn https_needs_something_to_check_a_certificate_against() {
    let site = Site::new();
    let far = site.bearer("https://agent.example.org");
    assert_eq!(code_of(ExternalAgentLink::new(far.clone(), no_roots())), "escalation_needs_certificate_check");
    assert!(ExternalAgentLink::new(far, some_roots()).is_ok());
    assert!(ExternalAgentLink::new(site.bearer("http://127.0.0.1:9"), no_roots()).is_ok());
}

// ---------------------------------------------------------------------- the choice

#[test]
fn a_second_model_has_to_be_of_another_known_family() {
    let model = |model_id: &str, family: &str| Line3TargetMode::DistinctFamilyModel {
        model_id: model_id.into(),
        family: family.into(),
    };
    assert!(model("big-reviewer", "gpt-oss").validate("qwen3-27b").is_ok());
    assert!(model("gpt-oss-20b", "gpt-oss").validate("qwen3-27b").is_ok());
    for (target, line2, code) in [
        (model("reviewer", "qwen"), "qwen3-27b", "line3_same_model_family"),
        (model("qwq-32b", "qwen"), "Qwen3-27B", "line3_same_model_family"),
        // Said to be one family, and named as another.
        (model("qwen3-27b", "gpt-oss"), "qwen3-27b", "line3_model_family_mismatch"),
        (model("qwen3-27b", "gpt-oss"), "gemma-3", "line3_model_family_mismatch"),
        (model("deepseek-r1-distill-qwen", "deepseek"), "qwen3", "line3_same_model_family"),
        (model("reviewer", "in-house"), "qwen3-27b", "invalid_line3_model_family"),
        (model("reviewer", ""), "qwen3-27b", "invalid_line3_model_family"),
        (model("reviewer", "gpt-oss"), "in-house", "invalid_line3_model_family"),
        (model("reviewer", "gpt-oss"), "", "invalid_line3_model_family"),
        (model(" ", "gpt-oss"), "qwen3", "invalid_line3_model"),
    ] {
        assert_eq!(code_of(target.validate(line2)), code, "{target:?} {line2}");
    }
}

#[test]
fn the_choice_is_read_from_a_file() {
    let model = "mode = \"distinct_family_model\"\nmodel_id = \"m\"\nfamily = \"gemma\"\n";
    let want = Line3TargetMode::DistinctFamilyModel { model_id: "m".into(), family: "gemma".into() };
    assert_eq!(toml::from_str::<Line3TargetMode>(model).unwrap(), want);
    let agent = "mode = \"external_agent_webhook\"\nlabel = \"Example\"\nkind = \"fxbot\"\n\
                 url = \"http://127.0.0.1:9000/hook\"\n\
                 auth = { method = \"hmac_sha256\", secret_file = \"/example/agent.key\" }\n";
    let Line3TargetMode::ExternalAgentWebhook(config) = toml::from_str(agent).unwrap() else { panic!() };
    assert_eq!((config.timeout_secs, config.max_per_hour), (20, 10));
    config.validate().unwrap();
    for (text, more) in [
        (model, "extra = 1\n"),
        (agent, "extra = 1\n"),
        (agent, "execution_authority = \"full\"\n"),
        (model, "url = \"https://agent.example.org/\"\n"),
    ] {
        assert!(toml::from_str::<Line3TargetMode>(&format!("{text}{more}")).is_err(), "{more}");
    }
    assert!(toml::from_str::<Line3TargetMode>(&agent.replace("secret_file", "secret")).is_err());
}

#[test]
fn a_configuration_is_bounded() {
    let site = Site::new();
    let spoiled = |spoil: fn(&mut ExternalAgentConfig)| {
        let mut config = site.bearer("http://127.0.0.1:9");
        spoil(&mut config);
        code_of(config.validate())
    };
    assert_eq!(spoiled(|c| c.max_per_hour = 0), "invalid_escalation_rate");
    assert_eq!(spoiled(|c| c.max_per_hour = MAX_ESCALATIONS_PER_HOUR + 1), "invalid_escalation_rate");
    assert_eq!(spoiled(|c| c.max_per_hour = 601), "invalid_escalation_rate");
    let mut most = site.bearer("http://127.0.0.1:9");
    most.max_per_hour = 600;
    most.validate().unwrap();
    assert_eq!(spoiled(|c| c.timeout_secs = 0), "invalid_external_agent_timeout");
    assert_eq!(spoiled(|c| c.timeout_secs = 61), "invalid_external_agent_timeout");
    assert_eq!(spoiled(|c| c.label = "a\u{1b}b".into()), "invalid_external_agent_label");
    assert_eq!(spoiled(|c| c.ca_file = Some("ca.pem".into())), "invalid_ca_file");
    assert_eq!(
        spoiled(|c| c.auth = ExternalAgentAuth::BearerToken { secret_file: "agent.key".into() }),
        "invalid_external_agent_secret_file"
    );
}

// ---------------------------------------------------------------------- the secret

#[test]
fn a_secret_is_read_only_from_a_private_file() {
    let site = Site::new();
    let path = site.secret_file();
    let mode = std::fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o600);
    let link = || ExternalAgentLink::new(site.bearer("http://127.0.0.1:9"), no_roots());
    assert_eq!(link().unwrap().secret.as_str(), SECRET);
    for (bytes, code) in [
        (b"short".to_vec(), "invalid_external_agent_secret_file"),
        (vec![b'x'; 513], "invalid_external_agent_secret_file"),
        (b"two words that are long".to_vec(), "invalid_external_agent_secret_file"),
        (b"long enough\r\nX-Other: 1".to_vec(), "invalid_external_agent_secret_file"),
        (vec![0xff; 32], "invalid_external_agent_secret_file"),
    ] {
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(code_of(link()), code);
    }
    std::fs::write(&path, format!("{SECRET}\n")).unwrap();
    assert_eq!(link().unwrap().secret.as_str(), SECRET);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(code_of(link()), "invalid_external_agent_secret_file");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let real = site.dir.path().join("real.key");
    std::fs::rename(&path, &real).unwrap();
    symlink(&real, &path).unwrap();
    assert_eq!(code_of(link()), "invalid_external_agent_secret_file");
    std::fs::remove_file(&path).unwrap();
    assert_eq!(code_of(link()), "invalid_external_agent_secret_file");

    for bad in ["short", "two words that are long", &"x".repeat(513)] {
        assert_eq!(code_of(save_agent_secret(&path, bad)), "invalid_external_agent_secret");
    }
}

#[test]
fn a_secret_is_read_only_where_nobody_else_can_put_one() {
    let top = tempfile::tempdir().unwrap();
    let dir = top.path().join("keys");
    std::fs::create_dir(&dir).unwrap();
    let mode = |mode| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
    mode(0o700);
    let path = dir.join("agent.key");
    save_agent_secret(&path, SECRET).unwrap();
    for wide in [0o777, 0o1777, 0o775, 0o770, 0o722, 0o702] {
        mode(wide);
        assert_eq!(code_of(read_agent_secret(&path)), "invalid_external_agent_secret_file", "{wide:o}");
    }
    for narrow in [0o755, 0o750, 0o700] {
        mode(narrow);
        assert_eq!(read_agent_secret(&path).unwrap().as_str(), SECRET, "{narrow:o}");
    }
    let link = top.path().join("link");
    symlink(&dir, &link).unwrap();
    assert_eq!(code_of(read_agent_secret(&link.join("agent.key"))), "invalid_external_agent_secret_file");
    for none in ["/", "/no/such/directory/agent.key"] {
        assert_eq!(code_of(read_agent_secret(Path::new(none))), "invalid_external_agent_secret_file");
    }
}

#[test]
fn nothing_printed_for_debugging_holds_the_secret() {
    let site = Site::new();
    for config in [site.bearer("http://127.0.0.1:9"), site.hmac("http://127.0.0.1:9")] {
        let link = ExternalAgentLink::new(config, no_roots()).unwrap();
        let headers = link.headers(b"{}", NOW).unwrap();
        let text = format!("{link:?} {headers:?} {:?}", link.config());
        assert!(!text.contains(SECRET), "{text}");
        assert!(!text.contains("sha256="), "{text}");
    }
}

// ---------------------------------------------------------------------- the packet

#[test]
fn a_packet_says_exactly_what_it_may() {
    let body = packet().to_body().unwrap();
    let sent: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let names: Vec<_> = sent.as_object().unwrap().keys().cloned().collect();
    assert_eq!(
        names,
        [
            "case_id",
            "created_at_utc",
            "escalation_reason",
            "evidence_digest",
            "execution_authority",
            "line1_summary",
            "line2_proposal_summary",
            "read_only_advisory",
            "scenario_code",
            "schema",
            "severity"
        ]
    );
    assert_eq!(sent["execution_authority"], "none");
    assert_eq!(sent["read_only_advisory"], true);
    assert_eq!(sent["severity"], "high");
}

fn spoiled(spoil: impl FnOnce(&mut EscalationPacket)) -> &'static str {
    let mut p = packet();
    spoil(&mut p);
    code_of(p.to_body())
}

#[test]
fn a_packet_that_claims_authority_does_not_leave() {
    for claim in ["full", "", "None", "none ", "execute"] {
        assert_eq!(spoiled(|p| p.execution_authority = claim.into()), "escalation_execution_authority", "{claim}");
    }
    assert_eq!(spoiled(|p| p.read_only_advisory = false), "escalation_execution_authority");
}

#[test]
fn a_packet_with_a_secret_does_not_leave() {
    let keys = [
        "-----BEGIN PRIVATE KEY----- abc",
        "BEGIN OPENSSH PRIVATE KEY",
        "Authorization: Bearer abc",
        "bearer abc",
        "ssh-ed25519 AAAA",
        "ssh-rsa AAAA",
        "the key is ghp_abcdefghijklmnop1234 now",
        "password=hunter2",
        "session 0123456789abcdef0123456789abcdef01234567",
    ];
    for key in keys {
        assert_eq!(spoiled(|p| p.line1_summary = key.into()), "escalation_secret", "{key}");
        assert_eq!(spoiled(|p| p.line2_proposal_summary = key.into()), "escalation_secret", "{key}");
        assert_eq!(spoiled(|p| p.escalation_reason = key.into()), "escalation_secret", "{key}");
    }
    assert_eq!(spoiled(|p| p.case_id = "ssh-ed25519-key".into()), "escalation_secret");
    // The case's own id and digest have the shape of a key, and are none.
    let mut p = packet();
    p.line1_summary = format!("See {} and {}.", p.case_id, p.evidence_digest);
    assert!(p.to_body().is_ok());
}

/// Wave 38A: a value a scrubber replaced reads as replaced, standing alone in any of the packet's
/// texts; the same mark glued to more of a secret, or any secret left beside it, is still refused.
#[test]
fn a_scrubbed_value_is_no_secret_but_what_is_glued_to_it_is() {
    let mark = REDACTED_SECRET;
    for text in [
        format!("password={mark}"),
        format!("cmdline=mysql -u app --password={mark} -h db; unit=app.service"),
        format!("Authorization: {mark} | Line 1 read it as expected_activity."),
        format!("url=https://{mark}@repo.example/x.git, token: {mark}."),
        format!("{{\"api_key\": \"{mark}\", \"user_role\": \"service\"}}"),
        format!("secret={mark}; pass={mark}, auth={mark})"),
    ] {
        assert!(!text_holds_secret(&text), "{text}");
        assert!(packet_with(|p| p.line1_summary = text.clone()).to_body().is_ok(), "{text}");
        assert!(packet_with(|p| p.line2_proposal_summary = text.clone()).to_body().is_ok(), "{text}");
    }
    for text in [
        format!("password={mark}hunter2"),
        format!("password={mark}.hunter2"),
        format!("password={mark}/hunter2"),
        format!("{mark} and password=hunter2"),
        format!("{mark} Bearer abcdefgh12345678"),
        format!("{mark} {}{}", "-----BEGIN ", "PRIVATE KEY-----"),
        format!("{mark} {}{}", "ghp_", "abcdefghijklmnop1234"),
    ] {
        assert!(text_holds_secret(&text), "{text}");
        assert_eq!(spoiled(|p| p.line1_summary = text.clone()), "escalation_secret", "{text}");
        assert_eq!(spoiled(|p| p.line2_proposal_summary = text.clone()), "escalation_secret", "{text}");
    }
}

#[test]
fn a_case_id_hides_no_secret() {
    let jwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJub2JvZHkifQ.bm8tc2lnbmF0dXJl";
    for (case, text) in [
        // One that would break the secret up, were it cut out wherever it stands.
        ("a", "leaked ghp_abcdefghijklmnop1234"),
        ("e", jwt),
        ("abcdefgh", "leaked ghp_abcdefghijklmnop1234"),
        ("eyJzdWIi", jwt),
        ("eyJzdWIiOiJub2JvZHkifQ", jwt),
        ("ghp_abcdefgh", "leaked ghp_abcdefghijklmnop1234"),
        // One that is the name of a secret.
        ("login-token-0001", "login-token-0001=hunter2"),
        ("login-token-0001", "login-token-0001: hunter2"),
    ] {
        let with = |set: fn(&mut EscalationPacket, String)| {
            spoiled(|p| {
                p.case_id = case.into();
                set(p, text.into());
            })
        };
        assert_eq!(with(|p, t| p.line1_summary = t), "escalation_secret", "{case}: {text}");
        assert_eq!(with(|p, t| p.line2_proposal_summary = t), "escalation_secret", "{case}: {text}");
        assert_eq!(with(|p, t| p.escalation_reason = t), "escalation_secret", "{case}: {text}");
    }
    // Nor the digest, inside another word.
    let digest = packet().evidence_digest;
    let real_id = packet().case_id;
    for text in [
        format!("x{digest}"),
        format!("{digest}-x"),
        format!("a.{digest}"),
        format!("password={digest}/hunter2"),
        format!("password={real_id}/hunter2"),
        format!("GET /reset?{digest}=hunter2"),
        format!("Zm9vYmFyYmF6cXV4/{digest}/Zm9vYmFy+QQ=="),
    ] {
        assert_eq!(spoiled(|p| p.line1_summary = text.clone()), "escalation_secret", "{text}");
    }
    // Nor a non-CaseId `case_id` that names a secret key with punctuation or a command with a secret flag.
    for (case, text) in [("db-pass:", "db-pass: hunter2"), ("redis-cli", "redis-cli -a hunter2")] {
        assert_eq!(
            spoiled(|p| {
                p.case_id = case.into();
                p.line1_summary = text.into();
            }),
            "escalation_secret",
            "{case}: {text}"
        );
    }
}

#[test]
fn a_case_id_that_is_a_secret_does_not_leave() {
    for case in [
        "ghp_abcdefghijklmnop1234",
        "AKIAABCDEFGHIJKLMNOP",
        "eyJhbGciOiJub25lIn0.eyJzdWIiOiJub2JvZHkifQ.bm8tc2lnbmF0dXJl",
        "token:abcdefghijklmnop",
        "0123456789abcdef0123456789abcdef",
        "evt-0123456789abcdef0123456789abcdef",
    ] {
        assert_eq!(spoiled(|p| p.case_id = case.into()), "escalation_secret", "{case}");
    }
    // Those SpudGuard gives out have a key's shape, and are none.
    for case in
        ["case-20261211-0001", &format!("evt-{}", "0123456789abcdef".repeat(4)), "0d9f8e7c-6b5a-4938-8271-605f4e3d2c1b"]
    {
        for text in [format!("See {case}."), format!("{case}: two logins ({case}), and {case}"), case.to_owned()] {
            let p = packet_with(|p| {
                p.case_id = case.into();
                p.line1_summary = text.clone();
            });
            assert!(p.to_body().is_ok(), "{text}");
        }
    }
}

#[test]
fn a_packet_is_bounded() {
    let wide = |n: usize| "w ".repeat(n / 2);
    assert_eq!(MAX_SUMMARY_CHARS, 2400);
    assert!(packet_with(|p| p.line1_summary = wide(400)).to_body().is_ok());
    // Both summaries at their whole length (Wave 38A): checked and written out whole.
    let full = packet_with(|p| {
        p.line1_summary = wide(MAX_SUMMARY_CHARS);
        p.line2_proposal_summary = wide(MAX_SUMMARY_CHARS);
    });
    let body = full.to_body().unwrap();
    let back: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(back["line1_summary"].as_str().map(|t| t.chars().count()), Some(MAX_SUMMARY_CHARS));
    assert_eq!(back["line2_proposal_summary"].as_str().map(|t| t.chars().count()), Some(MAX_SUMMARY_CHARS));
    for (code, got) in [
        ("invalid_escalation_text", spoiled(|p| p.line1_summary = wide(MAX_SUMMARY_CHARS + 2))),
        ("invalid_escalation_text", spoiled(|p| p.line2_proposal_summary = wide(MAX_SUMMARY_CHARS + 2))),
        ("invalid_escalation_text", spoiled(|p| p.escalation_reason = wide(202))),
        ("invalid_escalation_text", spoiled(|p| p.line1_summary = String::new())),
        ("invalid_escalation_text", spoiled(|p| p.line1_summary = "a\u{0}b".into())),
        ("invalid_escalation_text", spoiled(|p| p.line1_summary = "a\nb".into())),
        ("invalid_escalation_text", spoiled(|p| p.line1_summary = "a\u{202e}b".into())),
        ("invalid_escalation_schema", spoiled(|p| p.schema = "spudguard.escalation.v2".into())),
        ("invalid_escalation_case", spoiled(|p| p.case_id = "a case".into())),
        ("invalid_escalation_scenario", spoiled(|p| p.scenario_code = "Scenario".into())),
        ("invalid_escalation_digest", spoiled(|p| p.evidence_digest = "C0".repeat(32))),
        ("invalid_escalation_time", spoiled(|p| p.created_at_utc = "yesterday".into())),
        ("invalid_escalation_time", spoiled(|p| p.created_at_utc = "2026-12-11T08:00:00+01:00".into())),
    ] {
        assert_eq!(got, code);
    }
}

fn packet_with(spoil: impl FnOnce(&mut EscalationPacket)) -> EscalationPacket {
    let mut p = packet();
    spoil(&mut p);
    p
}

// ---------------------------------------------------------------------- the answer

#[test]
fn advice_is_read() {
    let got = parse_external_agent_reply(reply().to_string().as_bytes()).unwrap();
    assert_eq!(got.confidence, AdvisoryConfidence::Medium);
    assert_eq!(got.agrees_with_line2, Some(false));
    let short = r#"{"execution_authority":"none","advisory_summary":"No idea.","confidence":"low"}"#;
    let got = parse_external_agent_reply(short.as_bytes()).unwrap();
    assert!(got.suggested_checks.is_empty() && got.agrees_with_line2.is_none());
}

fn reply_with(name: &str, value: serde_json::Value) -> &'static str {
    let mut r = reply();
    r[name] = value;
    code_of(parse_external_agent_reply(r.to_string().as_bytes()))
}

#[test]
fn an_answer_that_claims_authority_is_refused() {
    for claim in ["full", "", "NONE", "none "] {
        assert_eq!(reply_with("execution_authority", claim.into()), "external_agent_claims_authority", "{claim}");
    }
    for claim in [serde_json::json!(null), serde_json::json!(true), serde_json::json!(["none"])] {
        assert_eq!(reply_with("execution_authority", claim), "external_agent_claims_authority");
    }
    let mut silent = reply();
    silent.as_object_mut().unwrap().remove("execution_authority");
    let got = parse_external_agent_reply(silent.to_string().as_bytes());
    assert_eq!(code_of(got), "external_agent_claims_authority");
    // Said twice, once each way.
    let twice = reply().to_string().replacen('{', "{\"execution_authority\":\"full\",", 1);
    assert_eq!(code_of(parse_external_agent_reply(twice.as_bytes())), "invalid_external_agent_reply");
}

#[test]
fn an_answer_is_bounded_and_holds_nothing_else() {
    const BAD: &str = "invalid_external_agent_reply";
    let checks = |n: usize| serde_json::json!(vec!["Look."; n]);
    for (name, value) in [
        ("run", serde_json::json!("reboot")),
        ("proposed_action", serde_json::json!("isolate_guest")),
        ("confidence", serde_json::json!("certain")),
        ("confidence", serde_json::json!(1)),
        ("advisory_summary", serde_json::json!("")),
        ("advisory_summary", serde_json::json!("x".repeat(1001))),
        ("advisory_summary", serde_json::json!("a\u{1b}[2J")),
        ("suggested_checks", checks(9)),
        ("suggested_checks", serde_json::json!(["x".repeat(201)])),
        ("suggested_checks", serde_json::json!(["two\nlines"])),
        ("agrees_with_line2", serde_json::json!("yes")),
    ] {
        assert_eq!(reply_with(name, value), BAD, "{name}");
    }
    for bad in ["", "null", "[]", "\"none\"", "{", "{\"execution_authority\":\"none\"}"] {
        assert_eq!(code_of(parse_external_agent_reply(bad.as_bytes())), BAD, "{bad}");
    }
    let big = vec![b' '; MAX_REPLY_BYTES + 1];
    assert_eq!(code_of(parse_external_agent_reply(&big)), "external_agent_reply_too_large");
}

// ---------------------------------------------------------------------- the limit

#[test]
fn only_so_many_leave_in_any_hour() {
    let mut limit = EscalationLimiter::new(3).unwrap();
    for at in [0, 10, 20] {
        limit.try_acquire(NOW + at).unwrap();
    }
    for at in [20, 3000, 3599] {
        assert_eq!(code_of(limit.try_acquire(NOW + at)), "escalation_rate_limit", "{at}");
    }
    // The first one is an hour old: one more, and only one.
    limit.try_acquire(NOW + 3600).unwrap();
    assert!(limit.try_acquire(NOW + 3600).is_err());
    limit.try_acquire(NOW + 3610).unwrap();
    // A clock that goes back frees nothing.
    assert!(limit.try_acquire(NOW).is_err());
    assert!(limit.try_acquire(i64::MIN).is_err());

    assert_eq!(MAX_ESCALATIONS_PER_HOUR, 600);
    for bad in [0, MAX_ESCALATIONS_PER_HOUR + 1, 601, u32::MAX] {
        assert_eq!(code_of(EscalationLimiter::new(bad)), "invalid_escalation_rate");
    }
    for good in [1, 60, 61, 599, 600] {
        EscalationLimiter::new(good).unwrap();
    }
    let mut most = EscalationLimiter::new(MAX_ESCALATIONS_PER_HOUR).unwrap();
    let taken = (0..700).filter(|_| most.try_acquire(NOW).is_ok()).count();
    assert_eq!(taken, 600);
    // The window still slides: an hour on, the whole allowance is back.
    let again = (0..700).filter(|_| most.try_acquire(NOW + 3600).is_ok()).count();
    assert_eq!(again, 600);
}

// ---------------------------------------------------------------------- over the wire

#[tokio::test]
async fn a_case_goes_out_and_advice_comes_back() {
    let server = Server::start(vec![good(), good()]).await;
    let site = Site::new();
    let link = ExternalAgentLink::new(site.bearer(&server.base), no_roots()).unwrap();
    let got = link.escalate(&packet(), NOW).await.unwrap();
    assert!(got.reply.advisory_summary.starts_with("Looks like"));
    let asked = &server.asked()[0];
    assert_eq!((asked.method.as_str(), asked.path.as_str()), ("POST", "/hook"));
    assert_eq!(asked.header("authorization"), format!("Bearer {SECRET}"));
    assert_eq!(asked.header("content-type"), "application/json");
    assert_eq!(asked.header(SIGNATURE_HEADER), "");
    assert_eq!(asked.body.as_bytes(), packet().to_body().unwrap());

    // A bad packet neither leaves nor counts; after two good ones the hour is full.
    let bad = packet_with(|p| p.execution_authority = "full".into());
    assert_eq!(code_of(link.escalate(&bad, NOW).await), "escalation_execution_authority");
    link.escalate(&packet(), NOW + 1).await.unwrap();
    assert_eq!(code_of(link.escalate(&packet(), NOW + 2).await), "escalation_rate_limit");
    assert_eq!(server.asked().len(), 2);
    server.then(good());
    link.escalate(&packet(), NOW + 3600).await.unwrap();
}

#[tokio::test]
async fn a_signed_request_never_holds_the_secret() {
    let server = Server::start(vec![good()]).await;
    let site = Site::new();
    let link = ExternalAgentLink::new(site.hmac(&server.base), no_roots()).unwrap();
    link.escalate(&packet(), NOW).await.unwrap();
    let asked = &server.asked()[0];
    assert_eq!(asked.header("authorization"), "");
    assert_eq!(asked.header("x-spudguard-timestamp"), NOW.to_string());
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
    mac.update(format!("{NOW}.{}", asked.body).as_bytes());
    let want = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    assert_eq!(asked.header("x-spudguard-signature-256"), want);
    assert!(!format!("{asked:?}").contains(SECRET));
}

/// Worked out with another program: Python's `hmac`.
#[test]
fn the_signature_is_what_any_agent_would_work_out() {
    let want = "sha256=ee4aecc08b5540bc6d55db0194524723c864a6d15163f342e2d3e6281d434d97";
    assert_eq!(sign(SECRET.as_bytes(), "1790000000", br#"{"a":1}"#).unwrap(), want);
    // The full stop keeps a time and a body apart.
    assert_ne!(sign(b"key", "12", b"3").unwrap(), sign(b"key", "1", b"23").unwrap());
}

#[tokio::test]
async fn an_agent_that_does_not_answer_well_gives_no_advice() {
    let elsewhere = Server::start(vec![]).await;
    let mut claims = reply();
    claims["execution_authority"] = "full".into();
    for (given, code) in [
        (answer(200, claims.to_string()), "external_agent_claims_authority"),
        (answer(200, "{}"), "external_agent_claims_authority"),
        (answer(200, "ok"), "invalid_external_agent_reply"),
        (answer(200, " ".repeat(MAX_REPLY_BYTES + 1)), "external_agent_reply_too_large"),
        (answer(204, ""), "external_agent_http_error"),
        (answer(401, ""), "external_agent_refused_auth"),
        (answer(403, reply().to_string()), "external_agent_refused_auth"),
        (answer(429, ""), "external_agent_busy"),
        (answer(500, ""), "external_agent_http_error"),
        ((302, vec![("location", format!("{}/x", elsewhere.base))], String::new()), "external_agent_redirect_refused"),
        ((307, vec![("location", format!("{}/x", elsewhere.base))], String::new()), "external_agent_redirect_refused"),
    ] {
        let server = Server::start(vec![given]).await;
        let site = Site::new();
        let link = ExternalAgentLink::new(site.bearer(&server.base), no_roots()).unwrap();
        assert_eq!(code_of(link.escalate(&packet(), NOW).await), code);
    }
    assert!(elsewhere.asked().is_empty(), "a redirect was followed");
}

#[tokio::test]
async fn a_probe_tells_the_agent_nothing() {
    let server = Server::start(vec![
        answer(200, "anything at all"),
        answer(401, ""),
        answer(200, "x".repeat(MAX_PROBE_BYTES + 1)),
        (302, vec![("location", "https://agent.example.org/".into())], String::new()),
    ])
    .await;
    let site = Site::new();
    let config = site.hmac(&server.base);
    for (status, code) in [
        (200, None),
        (401, Some("external_agent_refused_auth")),
        (200, Some("external_agent_reply_too_large")),
        (302, Some("external_agent_redirect_refused")),
    ] {
        let got = probe_agent_link(&config, no_roots(), NOW).await;
        assert_eq!((got.reachable, got.http_status, got.error_code), (true, Some(status), code));
    }
    for asked in server.asked() {
        let body: serde_json::Value = serde_json::from_str(&asked.body).unwrap();
        let want = serde_json::json!({
            "schema": "spudguard.escalation.probe.v1", "kind": "connectivity_test",
            "read_only": true, "execution_authority": "none",
        });
        assert_eq!(body, want);
        assert!(asked.header(SIGNATURE_HEADER).starts_with("sha256="));
    }
}

#[tokio::test]
async fn a_probe_says_what_is_wrong_and_no_more() {
    let site = Site::new();
    // Nobody listens there any more.
    let gone = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", listener.local_addr().unwrap())
    };
    let got = probe_agent_link(&site.bearer(&gone), no_roots(), NOW).await;
    assert_eq!((got.reachable, got.http_status), (false, None));
    assert_eq!(got.error_code, Some("external_agent_unreachable"));
    let text = format!("{got:?} {}", serde_json::to_string(&got).unwrap());
    assert!(!text.contains(SECRET) && !text.contains("127.0.0.1"), "{text}");

    for (url, code) in [
        ("https://169.254.169.254", "invalid_escalation_url"),
        ("http://agent.example.org", "escalation_url_plain_http"),
        ("https://agent.example.org", "escalation_needs_certificate_check"),
    ] {
        let got = probe_agent_link(&site.bearer(url), no_roots(), NOW).await;
        assert_eq!((got.reachable, got.error_code), (false, Some(code)));
    }
}
