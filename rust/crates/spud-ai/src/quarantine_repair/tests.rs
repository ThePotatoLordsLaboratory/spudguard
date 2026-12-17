//! Tests of a quarantine session: what line 3 may run, what it sees, and how every session ends.
//! Every address is from RFC 5737, every name `.example.test`, every secret made up.

use super::*;
use crate::escalation::{ExternalAgentKind, save_agent_secret};
use crate::outbound::testing::{Server, answer};
use hmac::{Hmac, Mac};
use std::collections::VecDeque;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

const NOW: i64 = 1_790_000_000;
const SECRET: &str = "made-up-secret-0123456789";
fn fake_pem() -> String {
    ["-----BEGIN ", "PRIVATE KEY-----", "\n", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", "\n-----END ", "PRIVATE KEY-----"]
        .concat()
}

fn request() -> QuarantineSessionRequest {
    QuarantineSessionRequest {
        schema: QUARANTINE_SESSION_SCHEMA.into(),
        session_id: "qs-20261212-0001".into(),
        case_id: "case-20261212-0001".into(),
        host_id: "sensor-guest-01".into(),
        network_host_id: "net-host-01".into(),
        quarantine_lease_id: "lease-0001".into(),
        lease_expires_at: NOW + 3600,
        severity: "high".into(),
        positive_signals: vec!["dropped_binary_in_tmp".into(), "outbound_to_known_c2".into()],
        allow_repair_verbs: true,
        allowed_verbs: RepairToolVerb::ALL.to_vec(),
        max_turns: MAX_SESSION_TURNS,
    }
}

fn read_only_request() -> QuarantineSessionRequest {
    QuarantineSessionRequest { allow_repair_verbs: false, ..request() }
}

fn clock() -> impl Fn() -> i64 + Sync {
    || NOW
}

fn tool(verb: RepairToolVerb, target: Option<&str>) -> Line3StepReply {
    Line3StepReply::RunTool(QuarantineToolCall::new(verb, target, "Look before acting."))
}

fn finish(status: RepairOutcomeStatus, recommend_release: bool) -> Line3StepReply {
    Line3StepReply::Finish {
        status,
        summary: "Removed one dropped binary and checked the host again.".into(),
        why: "The only finding was repaired and the check after it was clean.".into(),
        recommend_release,
    }
}

/// Line 3 from a script. It keeps every packet it was shown, as the JSON it would have read.
struct Scripted {
    replies: Mutex<VecDeque<AiResult<Line3StepReply>>>,
    seen: Mutex<Vec<String>>,
    delay: Duration,
}

impl Scripted {
    fn new(replies: Vec<Line3StepReply>) -> Scripted {
        Scripted::with(replies.into_iter().map(Ok).collect())
    }

    fn with(replies: Vec<AiResult<Line3StepReply>>) -> Scripted {
        Scripted { replies: Mutex::new(replies.into()), seen: Mutex::new(Vec::new()), delay: Duration::ZERO }
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

impl QuarantineStepAdvisor for Scripted {
    fn provider_label(&self) -> String {
        "scripted:line3".into()
    }

    fn next_step<'a>(&'a self, packet: &'a QuarantineStepPacket, _now: i64) -> StepFuture<'a> {
        Box::pin(async move {
            self.seen.lock().unwrap().push(serde_json::to_string(packet).unwrap());
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            self.replies.lock().unwrap().pop_front().unwrap_or(Err(AiError::rejected("script_ran_out")))
        })
    }
}

/// Line 3 that always wants one more new look.
struct Curious;

impl QuarantineStepAdvisor for Curious {
    fn provider_label(&self) -> String {
        "curious".into()
    }

    fn next_step<'a>(&'a self, packet: &'a QuarantineStepPacket, _now: i64) -> StepFuture<'a> {
        let pid = format!("{}", 100 + u32::from(packet.turn));
        Box::pin(async move { Ok(tool(RepairToolVerb::InspectProcessTree, Some(&pid))) })
    }
}

/// An executor that keeps every call and answers by verb.
#[derive(Default)]
struct Recorder {
    calls: Mutex<Vec<QuarantineToolCall>>,
    output: Option<String>,
    no_undo: bool,
}

impl Recorder {
    fn calls(&self) -> Vec<QuarantineToolCall> {
        self.calls.lock().unwrap().clone()
    }
}

impl ConfinedToolExecutor for Recorder {
    fn execute(&self, call: &QuarantineToolCall) -> QuarantineToolResult {
        self.calls.lock().unwrap().push(call.clone());
        let n = self.calls.lock().unwrap().len();
        let undo = (call.verb.requires_undo_snapshot() && !self.no_undo).then(|| format!("undo-{n:04}"));
        // Not redacted here on purpose: the runner must do it whatever the executor does.
        let output = self.output.clone().unwrap_or_else(|| format!("{} ran", call.verb));
        QuarantineToolResult { ok: true, code: "ok".into(), output, undo_snapshot_id: undo }
    }
}

async fn run(
    request: &QuarantineSessionRequest,
    advisor: &dyn QuarantineStepAdvisor,
    executor: &Recorder,
) -> QuarantineRepairOutcome {
    run_quarantine_session(request, advisor, executor, SessionTiming::default(), &clock()).await
}

fn turn_codes(outcome: &QuarantineRepairOutcome) -> Vec<&str> {
    outcome.turns.iter().map(|t| t.code.as_str()).collect()
}

// ---------------------------------------------------------------------- verbs

#[test]
fn every_verb_has_one_code_and_serde_agrees() {
    for verb in RepairToolVerb::ALL {
        assert_eq!(RepairToolVerb::parse(verb.code()), Ok(verb));
        assert_eq!(serde_json::to_value(verb).unwrap(), serde_json::json!(verb.code()));
        assert_eq!(verb.is_read_only(), RepairToolVerb::READ_ONLY.contains(&verb));
        assert!(!(verb.is_read_only() && verb.requires_undo_snapshot()));
    }
    assert_eq!(RepairToolVerb::parse("rm_rf"), Err("unknown_verb"));
    assert_eq!(RepairToolVerb::parse("Check_File_Sha256"), Err("unknown_verb"));
    assert!(!RepairToolVerb::ExactUndoRepair.is_read_only());
    assert!(!RepairToolVerb::ExactUndoRepair.requires_undo_snapshot());
    for status in ["clean_verified", "repaired_awaiting_release", "needs_owner_intervention", "cannot_tell", "refused"]
    {
        let parsed = RepairOutcomeStatus::parse(status).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), serde_json::json!(status));
    }
}

// ---------------------------------------------------------------------- targets

fn check(verb: RepairToolVerb, target: &str) -> Result<(), &'static str> {
    QuarantineToolCall::new(verb, Some(target), "Checking a target.").validate(true, &RepairToolVerb::ALL)
}

#[test]
fn a_target_is_refused_when_it_could_do_harm() {
    use RepairToolVerb::*;
    assert_eq!(check(QuarantineFileWithBackup, "; rm -rf /"), Err("target_shell_metacharacter"));
    assert_eq!(check(CheckFileSha256, "/tmp/x;id"), Err("target_shell_metacharacter"));
    assert_eq!(check(CheckFileSha256, "/tmp/$(id)"), Err("target_shell_metacharacter"));
    assert_eq!(check(CheckFileSha256, "/tmp/a`id`"), Err("target_shell_metacharacter"));
    assert_eq!(check(CheckFileSha256, "/tmp/a|b"), Err("target_shell_metacharacter"));
    assert_eq!(check(CheckFileSha256, "/tmp/a\nb"), Err("target_shell_metacharacter"));
    assert_eq!(check(CheckFileSha256, "/tmp/a\0b"), Err("target_shell_metacharacter"));
    assert_eq!(check(CheckFileSha256, "/tmp/a>b"), Err("target_shell_metacharacter"));
    assert_eq!(check(QuarantineFileWithBackup, "../etc/shadow"), Err("target_path_traversal"));
    assert_eq!(check(CheckFileSha256, "/var/tmp/../../etc/shadow"), Err("target_path_traversal"));
    assert_eq!(check(QuarantineFileWithBackup, "/etc/ssh/sshd_config"), Err("refused_protected_target"));
    assert_eq!(check(CheckFileSha256, "/etc/ssh/sshd_config"), Err("refused_protected_target"));
    assert_eq!(check(QuarantineFileWithBackup, "/etc/spudguard/console.toml"), Err("refused_protected_target"));
    for path in [
        "/boot/vmlinuz",
        "/etc/passwd",
        "/etc/shadow",
        "/etc/shadow-",
        "/etc/sudoers.d/90-example",
        "/usr/local/libexec/spudguard/spudd",
        "/var/lib/spudguard/cases.db",
        "/home/user/.ssh/authorized_keys",
        "/etc//ssh/sshd_config",
        "/etc/./ssh/sshd_config",
    ] {
        assert!(check(CheckFileSha256, path).is_err(), "{path}");
        assert!(check(QuarantineFileWithBackup, path).is_err(), "{path}");
    }
    // A repair names a file, never a whole tree, and leaves the host reachable.
    for path in ["/", "/etc", "/usr", "/proc/1/exe", "/usr/sbin/sshd", "/usr/lib/systemd/systemd"] {
        assert_eq!(check(QuarantineFileWithBackup, path), Err("refused_protected_target"), "{path}");
    }
    assert_eq!(check(QuarantineFileWithBackup, "tmp/dropper"), Err("invalid_target"));
    assert_eq!(check(QuarantineFileWithBackup, "/tmp/with space"), Err("invalid_target"));
    assert_eq!(check(QuarantineFileWithBackup, &format!("/tmp/{}", "a".repeat(260))), Err("target_too_long"));
    check(QuarantineFileWithBackup, "/tmp/.x11-cache/dropper").unwrap();
    check(CheckFileSha256, "/usr/bin/curl").unwrap();
    check(InspectRecentFileChanges, "/").unwrap();

    // Units: protected ones may be looked at, never stopped.
    for unit in [
        "sshd",
        "ssh.service",
        "sshd@1.service",
        "systemd-journald",
        "NetworkManager.service",
        "networking",
        "spudguard-shadow",
        "spudd.service",
        "nftables",
        "pve-cluster",
        "multi-user.target",
        "home.mount",
    ] {
        assert_eq!(check(StopAndDisableUnit, unit), Err("refused_protected_target"), "{unit}");
    }
    check(ReadJournalTail, "sshd").unwrap();
    check(InspectSystemdUnits, "spudguard-shadow").unwrap();
    check(StopAndDisableUnit, "cryptominer-example.service").unwrap();
    assert_eq!(check(StopAndDisableUnit, "-H root"), Err("invalid_target"));
    assert_eq!(check(StopAndDisableUnit, "evil/unit"), Err("invalid_target"));

    // Addresses: a block never names this machine, no machine or many.
    for ip in [
        "127.0.0.1",
        "127.8.9.10",
        "::1",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "ff02::1",
        "255.255.255.255",
        "::ffff:127.0.0.1",
    ] {
        assert_eq!(check(BlockRemoteIp, ip), Err("refused_protected_target"), "{ip}");
    }
    assert_eq!(check(BlockRemoteIp, "192.0.2.0/24"), Err("invalid_target"));
    assert_eq!(check(BlockRemoteIp, "c2.example.test"), Err("invalid_target"));
    check(BlockRemoteIp, "203.0.113.45").unwrap();
    check(BlockRemoteIp, "2001:db8::45").unwrap();
    check(InspectActiveConnections, "127.0.0.1").unwrap();

    // Process ids and what takes no target.
    check(InspectProcessTree, "4242").unwrap();
    for pid in ["0", "0042", "99999999", "-1", "12a"] {
        assert!(check(InspectProcessTree, pid).is_err(), "{pid}");
    }
    assert_eq!(check(InspectListeningPorts, "22"), Err("target_not_expected"));
    let bare = QuarantineToolCall::new(CheckFileSha256, None, "Hash it.");
    assert_eq!(bare.validate(true, &RepairToolVerb::ALL), Err("target_required"));
}

#[test]
fn a_call_needs_an_allowed_verb_and_a_reason() {
    use RepairToolVerb::*;
    let stop = QuarantineToolCall::new(StopAndDisableUnit, Some("cryptominer-example.service"), "Stop the miner.");
    assert_eq!(stop.validate(false, &RepairToolVerb::ALL), Err("repair_verbs_disabled"));
    assert_eq!(stop.validate(true, &RepairToolVerb::READ_ONLY), Err("verb_not_allowed"));
    stop.validate(true, &[StopAndDisableUnit]).unwrap();
    let look = QuarantineToolCall::new(InspectListeningPorts, None, "See what listens.");
    assert_eq!(look.validate(true, &[ReadJournalTail]), Err("verb_not_allowed"));
    look.validate(false, &[InspectListeningPorts]).unwrap();
    let silent = QuarantineToolCall { why: " \u{200b} ".into(), ..look.clone() };
    assert_eq!(silent.validate(true, &RepairToolVerb::ALL), Err("invalid_why"));
    let long = QuarantineToolCall::new(InspectListeningPorts, None, &"why ".repeat(200));
    assert!(char_len(&long.why) <= MAX_REASON_CHARS);
    long.validate(true, &RepairToolVerb::ALL).unwrap();
}

// ---------------------------------------------------------------------- redaction

fn secrets() -> String {
    let auth = ["Authorization: ", "Bearer ", "made-up-bearer-token-0123456789"].concat();
    let pem = fake_pem();
    let tok1 = ["ghp_", "0123456789abcdefghijABCDEFGHIJklmnopqr"].concat();
    let tok2 = ["sk-", "proj-0123456789abcdefABCDEF"].concat();
    let tok3 = ["xoxb-", "0123456789-made-up-slack"].concat();
    [
        "GET /api HTTP/1.1",
        auth.as_str(),
        "curl -H 'x' --oauth2-bearer x Bearer abcdefghijklmnop0123",
        "Cookie: session=made-up-cookie-value",
        "Set-Cookie: sid=made-up-sid; HttpOnly",
        pem.as_str(),
        "api_key=made-up-api-key-value",
        "DB_PASSWORD=made-up-db-password",
        r#"{"password": "made-up-json-password", "user": "svc"}"#,
        "token=made-up-token-value&next=1",
        "client_secret: made-up-client-secret",
        tok1.as_str(),
        tok2.as_str(),
        tok3.as_str(),
        "listening on 192.0.2.10:8443",
    ]
    .join("\n")
}

const LEAKS: [&str; 13] = [
    "made-up-bearer-token",
    "abcdefghijklmnop0123",
    "made-up-cookie-value",
    "made-up-sid",
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
    "made-up-api-key-value",
    "made-up-db-password",
    "made-up-json-password",
    "made-up-token-value",
    "made-up-client-secret",
    "ghp_0123456789",
    "sk-proj-0123456789",
    "0123456789-made-up-slack",
];

fn assert_clean(text: &str) {
    for leak in LEAKS {
        assert!(!text.contains(leak), "{leak} leaked in {text}");
    }
}

#[test]
fn credentials_never_survive_redaction() {
    let out = redact_tool_output(&secrets());
    assert_clean(&out);
    assert!(out.contains("[REDACTED PRIVATE KEY]"));
    assert!(out.contains("Authorization: [REDACTED]"));
    assert!(out.contains("api_key=[REDACTED]"));
    assert!(out.contains("listening on 192.0.2.10:8443"), "plain lines stay: {out}");
    // Redacting twice changes nothing.
    assert_eq!(redact_tool_output(&out), out);
    // A key cut off before its end goes too.
    let cut_in = ["before\n-----BEGIN OPENSSH ", "PRIVATE KEY-----", "\n", "b3BlbnNzaC1rZXktdjEAAAAA"].concat();
    let cut = redact_tool_output(&cut_in);
    assert_eq!(cut, "before\n[REDACTED PRIVATE KEY]");
    // A SHA-256 is no secret.
    let sum = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  /tmp/dropper";
    assert_eq!(redact_tool_output(sum), sum);
    // Escape sequences cannot reach line 3.
    assert_eq!(redact_tool_output("a\u{1b}[2Jb\r\n\tc"), "a\u{fffd}[2Jb\n\tc");
}

#[test]
fn more_credential_shapes_never_survive_redaction() {
    let user_pass = ["svc-backup", ":", "made-up-url-pass"].concat();
    let url = ["https://", user_pass.as_str(), "@nas.example.test/share"].concat();
    let basic = ["curl -H 'x' Basic ", "c3ZjOm1hZGUtdXAtYmFzaWMtcGFzcw=="].concat();
    let pve = ["PVEAPIToken=", "spud@pve!q=made-up-pve-uuid-0001"].concat();
    let api_header = ["X-API-KEY: ", "made-up-x-api-key"].concat();
    let gitlab = ["glpat-", "madeupgitlabtoken0123"].concat();
    let github = ["github_pat_", "11MADEUP0123456789_abcdefghijklmnop"].concat();
    let aws = ["AKIA", "MADEUP0123456789"].concat();
    let json = [
        r#"{"secret": ""#,
        "made-up-json-secret",
        r#"", "token": ""#,
        "made-up-json-token",
        r#"", "api_key": ""#,
        "made-up-json-apikey",
        r#"", "authorization": ""#,
        "made-up-json-auth",
        r#""}"#,
    ]
    .concat();
    let escaped = [r#"{\"token\": \""#, "made-up-escaped-token", r#"\"}"#].concat();
    let raw = [url.as_str(), &basic, &pve, &api_header, &gitlab, &github, &aws, &json, &escaped, "plain line 192.0.2.10:8443"].join("\n");
    let out = redact_tool_output(&raw);
    for leak in [
        "made-up-url-pass",
        "svc-backup:",
        "c3ZjOm1hZGUtdXAtYmFzaWMtcGFzcw",
        "made-up-pve-uuid",
        "made-up-x-api-key",
        "madeupgitlabtoken",
        "11MADEUP0123456789",
        "MADEUP0123456789",
        "made-up-json-secret",
        "made-up-json-token",
        "made-up-json-apikey",
        "made-up-json-auth",
        "made-up-escaped-token",
    ] {
        assert!(!out.contains(leak), "{leak} leaked in {out}");
    }
    assert!(out.contains("https://[REDACTED]@nas.example.test/share"), "{out}");
    assert!(out.contains("PVEAPIToken=[REDACTED]"), "{out}");
    assert!(out.contains("plain line 192.0.2.10:8443"), "{out}");
    assert_eq!(redact_tool_output(&out), out, "redacting twice changes nothing");
}

#[test]
fn output_is_cut_on_a_character_boundary() {
    let big = "é".repeat(MAX_TOOL_OUTPUT_BYTES);
    let out = redact_tool_output(&big);
    assert!(out.len() <= MAX_TOOL_OUTPUT_BYTES);
    assert!(out.ends_with("[output truncated]"));
    // Past the scan limit, only whole lines are kept, so no secret is split.
    let huge = format!("first line\n{}\npassword=made-up-db-password", "x".repeat(RAW_SCAN_LIMIT));
    let out = redact_tool_output(&huge);
    assert_eq!(out, format!("first line{TRUNCATED_MARK}"));
    assert_eq!(redact_tool_output(&"y".repeat(RAW_SCAN_LIMIT + 1)), UNSCANNED);
}

// ---------------------------------------------------------------------- replies

#[test]
fn a_step_is_read_strictly() {
    let raw = r#"{"action":"tool","verb":"check_file_sha256","target":"/tmp/dropper","why":"Hash the dropped file."}"#;
    let want = Line3StepReply::RunTool(QuarantineToolCall {
        verb: RepairToolVerb::CheckFileSha256,
        target: Some("/tmp/dropper".into()),
        why: "Hash the dropped file.".into(),
    });
    assert_eq!(parse_line3_step_reply(raw), Ok(want.clone()));
    assert_eq!(parse_line3_step_reply(&format!("```json\n{raw}\n```")), Ok(want.clone()));
    assert_eq!(parse_line3_step_reply(&format!("  ```\n{raw}\n```  ")), Ok(want));
    let bare = r#"{"action":"tool","verb":"inspect_listening_ports","target":null,"why":"See what listens."}"#;
    assert!(matches!(
        parse_line3_step_reply(bare),
        Ok(Line3StepReply::RunTool(QuarantineToolCall { target: None, .. }))
    ));
    let done = r#"{"action":"finish","status":"cannot_tell","summary":"Nothing conclusive.","why":"Logs rotated.","recommend_release":false}"#;
    assert!(matches!(
        parse_line3_step_reply(done),
        Ok(Line3StepReply::Finish { status: RepairOutcomeStatus::CannotTell, recommend_release: false, .. })
    ));
    // The reason is cleaned of secrets and breaks.
    let leaky = r#"{"action":"tool","verb":"inspect_listening_ports","why":"saw password=made-up-db-password\nhere"}"#;
    let Ok(Line3StepReply::RunTool(call)) = parse_line3_step_reply(leaky) else { panic!() };
    assert_eq!(call.why, "saw password=[REDACTED] here");

    for (bad, code) in [
        (r#"{"action":"tool","verb":"rm_rf","why":"x"}"#, "unknown_verb"),
        (
            r#"{"action":"tool","verb":"inspect_listening_ports","why":"x","shell":"id"}"#,
            "step_reply_unexpected_fields",
        ),
        (
            r#"{"action":"tool","verb":"inspect_listening_ports","why":"x","verb":"block_remote_ip"}"#,
            "step_reply_not_json",
        ),
        (r#"{"action":"tool","verb":"check_file_sha256","target":5,"why":"x"}"#, "invalid_target"),
        (r#"{"action":"tool","verb":"inspect_listening_ports","why":"   "}"#, "invalid_why"),
        (r#"{"action":"run","verb":"inspect_listening_ports","why":"x"}"#, "unknown_action"),
        (
            r#"{"action":"finish","status":"released","summary":"s","why":"w","recommend_release":true}"#,
            "unknown_status",
        ),
        (r#"{"action":"finish","status":"cannot_tell","summary":"s","why":"w"}"#, "step_reply_unexpected_fields"),
        (
            r#"{"action":"finish","status":"cannot_tell","summary":"s","why":"w","recommend_release":"yes"}"#,
            "invalid_recommend_release",
        ),
        (
            r#"{"action":"finish","status":"cannot_tell","summary":"","why":"w","recommend_release":false}"#,
            "invalid_summary",
        ),
        (r#"[{"action":"finish"}]"#, "step_reply_not_object"),
        (r#"{"action":"tool","verb":{"nested":{"deep":1}},"why":"x"}"#, "step_reply_not_json"),
        ("Sure! I will run a tool now.", "step_reply_not_json"),
        ("```json\n{}\n", "step_reply_bad_fence"),
    ] {
        assert_eq!(parse_line3_step_reply(bad), Err(code), "{bad}");
    }
    assert_eq!(parse_line3_step_reply(&"x".repeat(MAX_STEP_REPLY_BYTES + 1)), Err("step_reply_too_large"));
}

#[test]
fn a_request_is_checked() {
    request().validate().unwrap();
    let spoiled = |spoil: fn(&mut QuarantineSessionRequest)| {
        let mut r = request();
        spoil(&mut r);
        r.validate()
    };
    assert_eq!(spoiled(|r| r.schema = "spudguard.other.v1".into()), Err("invalid_quarantine_schema"));
    assert_eq!(spoiled(|r| r.host_id = "host one".into()), Err("invalid_quarantine_identifier"));
    assert_eq!(spoiled(|r| r.severity = "HIGH!".into()), Err("invalid_quarantine_severity"));
    assert_eq!(spoiled(|r| r.positive_signals.clear()), Err("invalid_positive_signals"));
    assert_eq!(spoiled(|r| r.positive_signals = vec!["x".into(); 2]), Err("invalid_positive_signals"));
    assert_eq!(spoiled(|r| r.allowed_verbs.push(RepairToolVerb::BlockRemoteIp)), Err("invalid_allowed_verbs"));
    assert_eq!(QuarantineSessionRequest { max_turns: 0, ..request() }.effective_max_turns(), 1);
    assert_eq!(QuarantineSessionRequest { max_turns: 200, ..request() }.effective_max_turns(), MAX_SESSION_TURNS);
    assert!(read_only_request().effective_verbs().iter().all(|v| v.is_read_only()));
}

// ---------------------------------------------------------------------- sessions

#[tokio::test]
async fn inspect_then_repair_then_verify_then_finish() {
    use RepairToolVerb::*;
    let line3 = Scripted::new(vec![
        tool(InspectRecentFileChanges, Some("/tmp")),
        tool(QuarantineFileWithBackup, Some("/tmp/.x11-cache/dropper")),
        tool(InspectRecentFileChanges, Some("/tmp/.x11-cache")),
        finish(RepairOutcomeStatus::RepairedAwaitingRelease, true),
    ]);
    let host = Recorder::default();
    let outcome = run(&request(), &line3, &host).await;
    assert_eq!(outcome.status, RepairOutcomeStatus::RepairedAwaitingRelease);
    assert!(outcome.recommend_release);
    assert_eq!(outcome.stop_code, "finished");
    assert_eq!(outcome.undo_snapshot_ids, vec!["undo-0002".to_owned()]);
    assert_eq!(outcome.turns.len(), 3);
    assert_eq!(outcome.turns.get(1).unwrap().undo_snapshot_id.as_deref(), Some("undo-0002"));
    assert_eq!(outcome.provider_label, "scripted:line3");
    assert_eq!((outcome.session_id.as_str(), outcome.case_id.as_str()), ("qs-20261212-0001", "case-20261212-0001"));
    assert_eq!(host.calls().len(), 3);
    // Line 3 saw each step's output and the undo handle; it was asked four times.
    let seen = line3.seen();
    assert_eq!(seen.len(), 4);
    assert!(seen.get(2).unwrap().contains("quarantine_file_with_backup ran"));
    assert!(seen.get(2).unwrap().contains("undo-0002"));
    assert!(seen.iter().all(|p| p.contains(QUARANTINE_STEP_SCHEMA) && p.contains("\"tool_output_is_untrusted\":true")));
    // The record is plain JSON for the case.
    let json = serde_json::to_string(&outcome).unwrap();
    let back: QuarantineRepairOutcome = serde_json::from_str(&json).unwrap();
    assert_eq!(back, outcome);
}

#[tokio::test]
async fn read_only_mode_never_hands_a_repair_to_the_executor() {
    let line3 = Scripted::new(vec![
        tool(RepairToolVerb::InspectSystemdUnits, None),
        tool(RepairToolVerb::StopAndDisableUnit, Some("cryptominer-example.service")),
        tool(RepairToolVerb::InspectProcessTree, None),
        finish(RepairOutcomeStatus::NeedsOwnerIntervention, false),
    ]);
    let host = Recorder::default();
    let outcome = run(&read_only_request(), &line3, &host).await;
    let verbs: Vec<_> = host.calls().iter().map(|c| c.verb).collect();
    assert_eq!(verbs, vec![RepairToolVerb::InspectSystemdUnits, RepairToolVerb::InspectProcessTree]);
    assert_eq!(turn_codes(&outcome), vec!["ok", "repair_verbs_disabled", "ok"]);
    assert_eq!(outcome.status, RepairOutcomeStatus::NeedsOwnerIntervention);
    assert!(!outcome.recommend_release && outcome.undo_snapshot_ids.is_empty());
    // Line 3 was told why, and was never offered a repair.
    let seen = line3.seen();
    assert!(seen.get(2).unwrap().contains("\"last_refusal\":\"repair_verbs_disabled\""));
    for packet in &seen {
        let packet: serde_json::Value = serde_json::from_str(packet).unwrap();
        let offered = packet["allowed_verbs"].as_array().unwrap();
        assert_eq!(offered.len(), RepairToolVerb::READ_ONLY.len());
        assert!(offered.iter().all(|v| RepairToolVerb::parse(v.as_str().unwrap()).unwrap().is_read_only()));
        assert_eq!(packet["allow_repair_verbs"], false);
    }
}

#[tokio::test]
async fn dangerous_targets_never_reach_the_executor() {
    use RepairToolVerb::*;
    for (verb, target) in [
        (QuarantineFileWithBackup, "; rm -rf /"),
        (QuarantineFileWithBackup, "../etc/shadow"),
        (QuarantineFileWithBackup, "/etc/ssh/sshd_config"),
        (QuarantineFileWithBackup, "/etc/spudguard/console.toml"),
        (StopAndDisableUnit, "sshd"),
        (StopAndDisableUnit, "spudguard-shadow"),
        (BlockRemoteIp, "127.0.0.1"),
    ] {
        let line3 = Scripted::new(vec![tool(verb, Some(target)), finish(RepairOutcomeStatus::Refused, false)]);
        let host = Recorder::default();
        let outcome = run(&request(), &line3, &host).await;
        assert!(host.calls().is_empty(), "{target}");
        assert!(!outcome.turns.first().unwrap().ok, "{target}");
        assert!(!outcome.recommend_release);
    }
}

#[tokio::test]
async fn secrets_are_redacted_before_line3_and_the_record() {
    let line3 = Scripted::new(vec![
        tool(RepairToolVerb::ReadJournalTail, Some("nginx.service")),
        tool(RepairToolVerb::InspectActiveConnections, None),
        finish(RepairOutcomeStatus::CleanVerified, true),
    ]);
    let host = Recorder { output: Some(secrets()), ..Recorder::default() };
    let outcome = run(&request(), &line3, &host).await;
    assert_eq!(outcome.status, RepairOutcomeStatus::CleanVerified);
    assert!(outcome.recommend_release);
    let seen = line3.seen();
    assert!(seen.get(1).unwrap().contains("[REDACTED PRIVATE KEY]"));
    for packet in &seen {
        assert_clean(packet);
    }
    assert_clean(&serde_json::to_string(&outcome).unwrap());
}

#[tokio::test]
async fn a_repeated_call_is_refused_and_two_refusals_end_the_session() {
    let again = || tool(RepairToolVerb::CheckFileSha256, Some("/tmp/dropper"));
    let line3 = Scripted::new(vec![again(), again(), again(), finish(RepairOutcomeStatus::CleanVerified, true)]);
    let host = Recorder::default();
    let outcome = run(&request(), &line3, &host).await;
    assert_eq!(host.calls().len(), 1);
    assert_eq!(turn_codes(&outcome), vec!["ok", "duplicate_tool_call", "duplicate_tool_call"]);
    assert_eq!((outcome.status, outcome.recommend_release), (RepairOutcomeStatus::NeedsOwnerIntervention, false));
    assert_eq!(outcome.stop_code, "repeated_refusals");

    // One refusal followed by a good step goes on.
    let line3 = Scripted::new(vec![
        again(),
        again(),
        tool(RepairToolVerb::InspectListeningPorts, None),
        finish(RepairOutcomeStatus::CleanVerified, true),
    ]);
    let outcome = run(&request(), &line3, &Recorder::default()).await;
    assert_eq!((outcome.status, outcome.stop_code.as_str()), (RepairOutcomeStatus::CleanVerified, "finished"));
}

#[tokio::test]
async fn running_out_of_turns_releases_nothing() {
    let host = Recorder::default();
    let outcome = run(&request(), &Curious, &host).await;
    assert_eq!(outcome.turns.len(), usize::from(MAX_SESSION_TURNS));
    assert_eq!(host.calls().len(), usize::from(MAX_SESSION_TURNS));
    assert_eq!((outcome.status, outcome.recommend_release), (RepairOutcomeStatus::NeedsOwnerIntervention, false));
    assert_eq!(outcome.stop_code, "turns_exhausted");

    let short = QuarantineSessionRequest { max_turns: 3, ..request() };
    let outcome = run(&short, &Curious, &Recorder::default()).await;
    assert_eq!((outcome.turns.len(), outcome.stop_code.as_str()), (3, "turns_exhausted"));
    let huge = QuarantineSessionRequest { max_turns: u8::MAX, ..request() };
    assert_eq!(run(&huge, &Curious, &Recorder::default()).await.turns.len(), usize::from(MAX_SESSION_TURNS));
}

#[tokio::test]
async fn a_release_needs_a_check_after_the_last_change() {
    use RepairToolVerb::*;
    // Repaired, then straight to "release me".
    let line3 = Scripted::new(vec![
        tool(BlockRemoteIp, Some("203.0.113.45")),
        finish(RepairOutcomeStatus::RepairedAwaitingRelease, true),
    ]);
    let outcome = run(&request(), &line3, &Recorder::default()).await;
    assert_eq!((outcome.status, outcome.recommend_release), (RepairOutcomeStatus::NeedsOwnerIntervention, false));
    assert_eq!(outcome.stop_code, "finish_unverified");
    assert_eq!(outcome.undo_snapshot_ids, vec!["undo-0001".to_owned()]);

    // "Clean" with nothing looked at, or after a change.
    let line3 = Scripted::new(vec![finish(RepairOutcomeStatus::CleanVerified, true)]);
    assert_eq!(run(&request(), &line3, &Recorder::default()).await.stop_code, "finish_unverified");
    let line3 = Scripted::new(vec![
        tool(BlockRemoteIp, Some("203.0.113.45")),
        tool(InspectActiveConnections, None),
        finish(RepairOutcomeStatus::CleanVerified, true),
    ]);
    assert_eq!(run(&request(), &line3, &Recorder::default()).await.stop_code, "finish_unverified");

    // Texts from any advisor are cleaned before they are kept.
    let leaky = Line3StepReply::Finish {
        status: RepairOutcomeStatus::NeedsOwnerIntervention,
        summary: "Found password=made-up-db-password\nin a unit file.".into(),
        why: "\u{202e}".into(),
        recommend_release: false,
    };
    let outcome = run(&request(), &Scripted::new(vec![leaky]), &Recorder::default()).await;
    assert_eq!(outcome.summary, "Found password=[REDACTED] in a unit file.");
    assert_eq!(outcome.why, "(line 3 gave no text)");

    // A status that cannot carry a release never does.
    let line3 = Scripted::new(vec![tool(InspectListeningPorts, None), finish(RepairOutcomeStatus::CannotTell, true)]);
    let outcome = run(&request(), &line3, &Recorder::default()).await;
    assert_eq!((outcome.status, outcome.recommend_release), (RepairOutcomeStatus::CannotTell, false));
}

#[tokio::test]
async fn a_release_needs_a_check_of_what_was_changed() {
    use RepairToolVerb::*;
    // An unrelated look after a repair proves nothing about it.
    for (change, unrelated) in [
        (tool(QuarantineFileWithBackup, Some("/tmp/.x11-cache/dropper")), tool(InspectListeningPorts, None)),
        (tool(QuarantineFileWithBackup, Some("/tmp/.x11-cache/dropper")), tool(InspectRecentFileChanges, Some("/var/tmp"))),
        (tool(QuarantineFileWithBackup, Some("/tmp/.x11-cache/dropper")), tool(InspectRecentFileChanges, None)),
        (tool(StopAndDisableUnit, Some("cryptominer-example.service")), tool(InspectActiveConnections, None)),
        (tool(StopAndDisableUnit, Some("cryptominer-example.service")), tool(InspectSystemdUnits, Some("nginx.service"))),
        (tool(BlockRemoteIp, Some("203.0.113.45")), tool(InspectSystemdUnits, None)),
        (tool(BlockRemoteIp, Some("203.0.113.45")), tool(InspectActiveConnections, Some("198.51.100.23"))),
    ] {
        let line3 = Scripted::new(vec![change, unrelated, finish(RepairOutcomeStatus::RepairedAwaitingRelease, true)]);
        let outcome = run(&request(), &line3, &Recorder::default()).await;
        assert_eq!((outcome.stop_code.as_str(), outcome.recommend_release), ("finish_unverified", false), "{:?}", outcome.turns);
    }
    // The relevant look, for each kind of change.
    for (change, relevant) in [
        (tool(QuarantineFileWithBackup, Some("/tmp/.x11-cache/dropper")), tool(InspectRecentFileChanges, Some("/tmp"))),
        (tool(StopAndDisableUnit, Some("cryptominer-example.service")), tool(InspectSystemdUnits, Some("cryptominer-example"))),
        (tool(StopAndDisableUnit, Some("cryptominer-example.service")), tool(InspectSystemdUnits, None)),
        (tool(BlockRemoteIp, Some("203.0.113.45")), tool(InspectActiveConnections, Some("203.0.113.45"))),
    ] {
        let line3 = Scripted::new(vec![change, relevant, finish(RepairOutcomeStatus::RepairedAwaitingRelease, true)]);
        let outcome = run(&request(), &line3, &Recorder::default()).await;
        assert_eq!((outcome.stop_code.as_str(), outcome.recommend_release), ("finished", true), "{:?}", outcome.turns);
    }
    // Two changes: each needs its own look after it.
    let line3 = Scripted::new(vec![
        tool(BlockRemoteIp, Some("203.0.113.45")),
        tool(StopAndDisableUnit, Some("cryptominer-example.service")),
        tool(InspectSystemdUnits, None),
        finish(RepairOutcomeStatus::RepairedAwaitingRelease, true),
    ]);
    assert_eq!(run(&request(), &line3, &Recorder::default()).await.stop_code, "finish_unverified");
}

/// Line 3 that waits, then asks for a repair.
struct SlowRepair {
    delay: Duration,
}

impl QuarantineStepAdvisor for SlowRepair {
    fn provider_label(&self) -> String {
        "slow".into()
    }

    fn next_step<'a>(&'a self, _packet: &'a QuarantineStepPacket, _now: i64) -> StepFuture<'a> {
        Box::pin(async move {
            tokio::time::sleep(self.delay).await;
            Ok(tool(RepairToolVerb::BlockRemoteIp, Some("203.0.113.45")))
        })
    }
}

#[tokio::test]
async fn an_emergency_stop_ends_the_session_and_the_late_call_never_runs() {
    use std::sync::atomic::AtomicBool;
    // The stop is pressed while line 3 is thinking: the session ends at once.
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let halt = move || flag.load(Ordering::SeqCst).then_some("emergency_stop_active");
    let host = Recorder::default();
    let advisor = SlowRepair { delay: Duration::from_secs(20) };
    let pressed = stop.clone();
    let presser = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        pressed.store(true, Ordering::SeqCst);
    });
    let started = Instant::now();
    let outcome =
        run_quarantine_session_with_halt(&request(), &advisor, &host, SessionTiming::default(), &clock(), &halt).await;
    presser.await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(5), "stopped while waiting, not after the step timeout");
    assert_eq!(outcome.stop_code, "emergency_stop_active");
    assert_eq!((outcome.status, outcome.recommend_release), (RepairOutcomeStatus::NeedsOwnerIntervention, false));
    assert!(host.calls().is_empty());

    // The stop comes on while the answer is on its way: the answered repair never runs.
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let halt = move || flag.load(Ordering::SeqCst).then_some("emergency_stop_active");
    struct PressThenAnswer(Arc<AtomicBool>);
    impl QuarantineStepAdvisor for PressThenAnswer {
        fn provider_label(&self) -> String {
            "press".into()
        }
        fn next_step<'a>(&'a self, _packet: &'a QuarantineStepPacket, _now: i64) -> StepFuture<'a> {
            self.0.store(true, Ordering::SeqCst);
            Box::pin(async { Ok(tool(RepairToolVerb::BlockRemoteIp, Some("203.0.113.45"))) })
        }
    }
    let host = Recorder::default();
    let outcome = run_quarantine_session_with_halt(
        &request(),
        &PressThenAnswer(stop.clone()),
        &host,
        SessionTiming::default(),
        &clock(),
        &halt,
    )
    .await;
    assert_eq!(outcome.stop_code, "emergency_stop_active");
    assert!(host.calls().is_empty(), "the late call never reached the host");
    assert!(outcome.turns.is_empty());

    // The lease ends while line 3 is thinking: the same.
    let ticks = Arc::new(AtomicI64::new(NOW + 3500));
    let t = ticks.clone();
    let late = move || t.load(Ordering::SeqCst);
    let ender = ticks.clone();
    let host = Recorder::default();
    let ending = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        ender.store(NOW + 3600, Ordering::SeqCst);
    });
    let outcome = run_quarantine_session_with_halt(
        &request(),
        &SlowRepair { delay: Duration::from_secs(20) },
        &host,
        SessionTiming::default(),
        &late,
        &|| None,
    )
    .await;
    ending.await.unwrap();
    assert_eq!((outcome.stop_code.as_str(), outcome.recommend_release), ("lease_expired", false));
    assert!(host.calls().is_empty());
}

#[tokio::test]
async fn a_repair_without_an_undo_handle_stops_everything() {
    let line3 = Scripted::new(vec![
        tool(RepairToolVerb::StopAndDisableUnit, Some("cryptominer-example.service")),
        tool(RepairToolVerb::InspectSystemdUnits, None),
    ]);
    let host = Recorder { no_undo: true, ..Recorder::default() };
    let outcome = run(&request(), &line3, &host).await;
    assert_eq!(host.calls().len(), 1);
    assert_eq!(turn_codes(&outcome), vec!["undo_snapshot_missing"]);
    assert_eq!((outcome.stop_code.as_str(), outcome.recommend_release), ("undo_snapshot_missing", false));
}

#[tokio::test]
async fn an_undo_names_only_this_sessions_handles() {
    use RepairToolVerb::*;
    let line3 = Scripted::new(vec![
        tool(ExactUndoRepair, Some("undo-9999")),
        tool(BlockRemoteIp, Some("198.51.100.23")),
        tool(ExactUndoRepair, Some("undo-0001")),
        tool(InspectActiveConnections, Some("198.51.100.23")),
        finish(RepairOutcomeStatus::RepairedAwaitingRelease, true),
    ]);
    let host = Recorder::default();
    let outcome = run(&request(), &line3, &host).await;
    assert_eq!(turn_codes(&outcome), vec!["unknown_undo_snapshot", "ok", "ok", "ok"]);
    let verbs: Vec<_> = host.calls().iter().map(|c| c.verb).collect();
    assert_eq!(verbs, vec![BlockRemoteIp, ExactUndoRepair, InspectActiveConnections]);
    assert!(outcome.recommend_release);
}

#[tokio::test]
async fn an_advisor_that_fails_or_stalls_releases_nothing() {
    let line3 = Scripted::with(vec![
        Ok(tool(RepairToolVerb::InspectListeningPorts, None)),
        Err(AiError::rejected("quarantine_advisor_unreachable")),
    ]);
    let outcome = run(&request(), &line3, &Recorder::default()).await;
    assert_eq!((outcome.status, outcome.recommend_release), (RepairOutcomeStatus::NeedsOwnerIntervention, false));
    assert_eq!((outcome.stop_code.as_str(), outcome.turns.len()), ("quarantine_advisor_unreachable", 1));

    let mut slow = Scripted::new(vec![finish(RepairOutcomeStatus::CleanVerified, true)]);
    slow.delay = Duration::from_millis(500);
    let timing = SessionTiming { step_timeout: Duration::from_millis(50), ..SessionTiming::default() };
    let outcome = run_quarantine_session(&request(), &slow, &Recorder::default(), timing, &clock()).await;
    assert_eq!((outcome.stop_code.as_str(), outcome.recommend_release), ("advisor_timeout", false));

    let timing = SessionTiming { step_timeout: Duration::from_secs(5), session_deadline: Duration::from_millis(50) };
    let outcome = run_quarantine_session(&request(), &slow, &Recorder::default(), timing, &clock()).await;
    assert_eq!(outcome.stop_code, "session_deadline");
}

#[tokio::test]
async fn the_session_ends_with_the_lease_or_a_bad_request() {
    let ticks = Arc::new(AtomicI64::new(NOW + 3590));
    let t = ticks.clone();
    let late = move || t.fetch_add(5, Ordering::SeqCst);
    let host = Recorder::default();
    let outcome = run_quarantine_session(&request(), &Curious, &host, SessionTiming::default(), &late).await;
    assert_eq!((outcome.stop_code.as_str(), outcome.recommend_release), ("lease_expired", false));
    assert!(host.calls().len() < usize::from(MAX_SESSION_TURNS));

    let bad = QuarantineSessionRequest { schema: "nope".into(), ..request() };
    let line3 = Scripted::new(vec![]);
    let outcome = run(&bad, &line3, &Recorder::default()).await;
    assert_eq!(
        (outcome.status, outcome.stop_code.as_str()),
        (RepairOutcomeStatus::Refused, "invalid_quarantine_schema")
    );
    assert!(line3.seen().is_empty());
}

// ---------------------------------------------------------------------- over the wire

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
        self.dir.path().join("line3.key")
    }

    fn model(&self, base: &str) -> HttpModelAdvisorConfig {
        HttpModelAdvisorConfig {
            label: "Example line 3 model".into(),
            url: format!("{base}/v1"),
            model: "example/line3-model".into(),
            api_key_file: Some(self.secret_file()),
            ca_file: None,
            timeout_secs: 5,
            max_tokens: 400,
        }
    }

    fn webhook(&self, base: &str) -> ExternalAgentConfig {
        ExternalAgentConfig {
            label: "Example FXBot".into(),
            kind: ExternalAgentKind::Fxbot,
            url: format!("{base}/quarantine-step"),
            auth: ExternalAgentAuth::HmacSha256 { secret_file: self.secret_file() },
            ca_file: None,
            timeout_secs: 5,
            max_per_hour: 600,
        }
    }
}

fn no_roots() -> rustls::RootCertStore {
    rustls::RootCertStore::empty()
}

fn code_of<T>(result: AiResult<T>) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(e) => e.code(),
    }
}

fn chat(content: &str) -> (u16, Vec<(&'static str, String)>, String) {
    let body = serde_json::json!({"choices": [{"index": 0, "message": {"role": "assistant", "content": content}}]});
    answer(200, body.to_string())
}

#[tokio::test]
async fn a_model_on_this_machine_runs_a_session() {
    let server = Server::start(vec![
        chat(r#"{"action":"tool","verb":"inspect_listening_ports","why":"See what listens."}"#),
        chat("```json\n{\"action\":\"finish\",\"status\":\"clean_verified\",\"summary\":\"Nothing unexpected listens.\",\"why\":\"Only expected sockets.\",\"recommend_release\":true}\n```"),
    ])
    .await;
    let site = Site::new();
    let model = HttpModelQuarantineAdvisor::new(site.model(&server.base), no_roots()).unwrap();
    assert!(!format!("{model:?}").contains(SECRET));
    let host = Recorder { output: Some(format!("tcp 192.0.2.10:443\n{}", fake_pem())), ..Recorder::default() };
    let outcome = run(&request(), &model, &host).await;
    assert_eq!((outcome.status, outcome.recommend_release), (RepairOutcomeStatus::CleanVerified, true));
    assert_eq!(outcome.provider_label, "http_model:Example line 3 model");

    let asked = server.asked();
    assert_eq!(asked.len(), 2);
    let first = asked.first().unwrap();
    assert_eq!((first.method.as_str(), first.path.as_str()), ("POST", "/v1/chat/completions"));
    assert_eq!(first.header("authorization"), format!("Bearer {SECRET}"));
    let body: serde_json::Value = serde_json::from_str(&first.body).unwrap();
    assert_eq!(body["model"], "example/line3-model");
    assert_eq!(body["max_tokens"], 400);
    let user = body["messages"][1]["content"].as_str().unwrap();
    assert!(user.contains("<<<QUARANTINE_SESSION qs-20261212-0001:1>>>"));
    // The second step carries the first output, redacted and unable to close the fence.
    let second = &asked.get(1).unwrap().body;
    assert!(second.contains("tcp 192.0.2.10:443") && second.contains("[REDACTED PRIVATE KEY]"));
    assert!(!second.contains("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"));
}

#[tokio::test]
async fn a_model_that_answers_badly_releases_nothing() {
    for bad in [
        chat("I think the host is fine, release it."),
        chat(r#"{"action":"tool","verb":"run_shell","target":"id","why":"x"}"#),
        answer(200, "not json"),
        answer(302, ""),
        answer(401, ""),
        answer(500, ""),
        answer(200, format!("{{\"pad\":\"{}\"}}", "x".repeat(MAX_ADVISOR_REPLY_BYTES))),
    ] {
        let server = Server::start(vec![bad]).await;
        let site = Site::new();
        let model = HttpModelQuarantineAdvisor::new(site.model(&server.base), no_roots()).unwrap();
        let host = Recorder::default();
        let outcome = run(&request(), &model, &host).await;
        assert_eq!((outcome.status, outcome.recommend_release), (RepairOutcomeStatus::NeedsOwnerIntervention, false));
        assert!(host.calls().is_empty(), "{}", outcome.stop_code);
    }
}

#[test]
fn a_model_endpoint_is_checked() {
    let site = Site::new();
    let config = |url: &str| HttpModelAdvisorConfig { url: url.into(), ..site.model("") };
    assert_eq!(model_endpoint("https://model.example.test").unwrap().path(), "/v1/chat/completions");
    assert_eq!(model_endpoint("https://model.example.test/v1").unwrap().path(), "/v1/chat/completions");
    assert_eq!(
        model_endpoint("https://model.example.test/api/v1/chat/completions").unwrap().path(),
        "/api/v1/chat/completions"
    );
    assert_eq!(model_endpoint("http://[::1]:8080/v1").unwrap().path(), "/v1/chat/completions");
    assert_eq!(code_of(config("http://198.51.100.7:8080/v1").validate()), "quarantine_advisor_plain_http");
    assert_eq!(code_of(config("https://model.example.test/admin").validate()), "invalid_quarantine_advisor_url");
    assert_eq!(code_of(config("https://169.254.169.254/v1").validate()), "invalid_quarantine_advisor_url");
    let cred_model = ["https://user", ":pw@model.example.test/v1"].concat();
    assert_eq!(code_of(config(&cred_model).validate()), "invalid_quarantine_advisor_url");
    let https = config("https://model.example.test/v1");
    assert_eq!(
        code_of(HttpModelQuarantineAdvisor::new(https, no_roots())),
        "quarantine_advisor_needs_certificate_check"
    );
    let spoiled = HttpModelAdvisorConfig { model: "a model; rm".into(), ..config("http://127.0.0.1:9/v1") };
    assert_eq!(code_of(spoiled.validate()), "invalid_quarantine_advisor_model");
    let spoiled = HttpModelAdvisorConfig { api_key_file: Some("line3.key".into()), ..config("http://127.0.0.1:9/v1") };
    assert_eq!(code_of(spoiled.validate()), "invalid_quarantine_advisor_key_file");
    let keyless = HttpModelAdvisorConfig { api_key_file: None, ..config("http://127.0.0.1:9/v1") };
    HttpModelQuarantineAdvisor::new(keyless, no_roots()).unwrap();
}

#[tokio::test]
async fn an_agent_is_asked_over_a_signed_webhook() {
    let server = Server::start(vec![
        answer(200, r#"{"action":"tool","verb":"inspect_active_connections","target":"203.0.113.45","why":"Who it talks to."}"#),
        answer(200, r#"{"action":"tool","verb":"block_remote_ip","target":"203.0.113.45","why":"Cut the C2 address."}"#),
        answer(200, r#"{"action":"tool","verb":"inspect_active_connections","why":"Check the block held."}"#),
        answer(200, r#"{"action":"finish","status":"repaired_awaiting_release","summary":"Blocked one C2 address.","why":"No connection left to it.","recommend_release":true}"#),
    ])
    .await;
    let site = Site::new();
    let agent = WebhookQuarantineAdvisor::new(site.webhook(&server.base), no_roots()).unwrap();
    assert!(!format!("{agent:?}").contains(SECRET));
    let outcome = run(&request(), &agent, &Recorder::default()).await;
    assert_eq!((outcome.status, outcome.recommend_release), (RepairOutcomeStatus::RepairedAwaitingRelease, true));
    assert_eq!(outcome.undo_snapshot_ids, vec!["undo-0002".to_owned()]);
    assert_eq!(outcome.provider_label, "webhook:Example FXBot");

    let asked = server.asked();
    assert_eq!(asked.len(), 4);
    for (n, one) in asked.iter().enumerate() {
        assert_eq!((one.method.as_str(), one.path.as_str()), ("POST", "/quarantine-step"));
        assert_eq!(one.header("authorization"), "");
        assert_eq!(one.header(TIMESTAMP_HEADER), NOW.to_string());
        let signature = one.header(SIGNATURE_HEADER);
        assert!(signature.starts_with("sha256="));
        assert!(verify_quarantine_signature(SECRET.as_bytes(), &NOW.to_string(), one.body.as_bytes(), signature));
        assert!(!verify_quarantine_signature(
            b"another-made-up-secret",
            &NOW.to_string(),
            one.body.as_bytes(),
            signature
        ));
        assert!(!verify_quarantine_signature(
            SECRET.as_bytes(),
            &(NOW + 1).to_string(),
            one.body.as_bytes(),
            signature
        ));
        let packet: serde_json::Value = serde_json::from_str(&one.body).unwrap();
        assert_eq!(packet["turn"], n + 1);
        assert_eq!(packet["schema"], QUARANTINE_STEP_SCHEMA);
        assert!(!one.body.contains(SECRET));
    }
    // What any agent would work out with Python's `hmac` (see the escalation tests).
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(SECRET.as_bytes()).unwrap();
    mac.update(format!("{NOW}.{}", asked.first().unwrap().body).as_bytes());
    assert_eq!(
        asked.first().unwrap().header(SIGNATURE_HEADER),
        format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
    );
}

#[test]
fn a_webhook_has_to_sign_and_stay_encrypted_off_this_machine() {
    let site = Site::new();
    let bearer = ExternalAgentConfig {
        auth: ExternalAgentAuth::BearerToken { secret_file: site.secret_file() },
        ..site.webhook("http://127.0.0.1:9")
    };
    assert_eq!(code_of(WebhookQuarantineAdvisor::new(bearer, no_roots())), "quarantine_webhook_needs_hmac");
    let plain = site.webhook("http://192.0.2.10");
    assert_eq!(code_of(WebhookQuarantineAdvisor::new(plain, no_roots())), "escalation_url_plain_http");
    let https = site.webhook("https://fxbot.example.test");
    assert_eq!(code_of(WebhookQuarantineAdvisor::new(https, no_roots())), "quarantine_advisor_needs_certificate_check");
    WebhookQuarantineAdvisor::new(site.webhook("http://[::1]:9"), no_roots()).unwrap();
    WebhookQuarantineAdvisor::new(site.webhook("http://127.0.0.1:9"), no_roots()).unwrap();
}
