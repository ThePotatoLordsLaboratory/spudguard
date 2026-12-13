//! Reviewable bridge-only installation inventory. No implicit host mutation.
//! Shared sg-exec state; capabilities and mount namespaces separate roles.
use crate::error::{Result, ensure};
use spud_proto::Value;
/// Retained qualification receipt (spud-execd Stage A4 qualification v2).
pub const RECEIPT: &str = "/etc/spudguard/qualification-receipt.json";
/// State directories added for the Stage A4 write domains (spud-execd `state_custody`).
///
/// `confirmations` is required: `spudguard-execd-net@` and `spudguard-guardian` mount it
/// `ReadOnlyPaths=` without `-`, so those units fail to start until it exists. `claims` is
/// the applier's claim-marker directory. The four method directories are optional in
/// spud-execd (created on first use) but its read-only mounts cover a directory only if it
/// exists when a unit starts, so all four are pre-created regardless of the chosen method;
/// spud-execd accepts an existing empty one in every use.
pub const STAGE_A4_DIRS: [&str; 6] =
    ["confirmations", "claims", "one-key-counters", "passkey-counters", "printed-recovery", "replacements"];
/// Exact fixed-path inventory, including persistent evidence that uninstall must retain.
pub fn plan(uninstall: bool) -> Value {
    let mut files = Vec::new();
    let mut add = |path: String, owner: &str, mode: &str, retain: bool| {
        files.push(Value::Object(spud_proto::map_of([
            ("path", Value::from(path)),
            ("owner", Value::from(owner)),
            ("mode", Value::from(mode)),
            ("retain_on_uninstall", Value::from(retain)),
        ])));
    };
    for binary in ["sg-verify", "sg-apply", "sg-guardian", "sg-notify", "sg-table-load"] {
        add(format!("/usr/local/libexec/spudguard/{binary}"), "root:root", "0755", false);
    }
    for name in
        ["protected.json", "quarantine.json", "qualification.json", "registry.json", "policy.json", "notify.json"]
    {
        add(format!("/etc/spudguard/{name}"), "root:sg-exec", "0640", true);
    }
    // Stage A4: the retained qualification receipt that qualification.json names by path
    // and digest. Matches qualification.json's root:sg-exec 0640 custody so every sg-exec
    // role can load it while keeping private response_site inventory non-world-readable.
    add(RECEIPT.into(), "root:sg-exec", "0640", true);
    add("/usr/local/lib/spudguard/bridge-static.nft".into(), "root:root", "0644", true);
    // Unit bytes come from the reviewed payload; Stage A4's read-only domain mounts live in
    // that unit text. `spudguard-passkey-submit.socket`/`@.service` and
    // `spudguard-approval.service` stay out: the contract keeps them preview assets that
    // installation must not stage. No unit is enabled or started here.
    for name in [
        "sg-verify@.service",
        "sg-verify.socket",
        "spudguard-execd-net@.service",
        "spudguard-execd-net.socket",
        "spudguard-guardian.service",
        "spudguard-guardian.timer",
        "spudguard-notify.service",
        "spudguard-notify.timer",
        "spudguard-guardian-health.service",
        "spudguard-guardian-health.timer",
        "spudguard-lan-time.service",
        "spudguard-lan-time.timer",
        "spudguard-table.service",
    ] {
        add(format!("/usr/local/lib/systemd/system/{name}"), "root:root", "0644", false);
    }
    for dir in ["", "plans", "intents", "authority", "caps", "nonces", "documents", "totp", "notifications"] {
        add(format!("/var/lib/spudguard/{dir}"), "sg-exec:sg-exec", "0700", true);
    }
    for dir in STAGE_A4_DIRS {
        add(format!("/var/lib/spudguard/{dir}"), "sg-exec:sg-exec", "0700", true);
    }
    add("/var/lib/spudguard/writer.lock".into(), "sg-exec:sg-exec", "0600", true);
    // Required ancestors are also an explicit part of the reviewable inventory.
    // Existing ones are never modified; missing ones may be created and journaled.
    let mut parents = std::collections::BTreeSet::new();
    for item in &files {
        if let Some(path) = item.get("path").and_then(Value::as_str) {
            for parent in std::path::Path::new(path).ancestors().skip(1) {
                if parent != std::path::Path::new("/") {
                    parents.insert(parent.to_string_lossy().into_owned());
                }
            }
        }
    }
    Value::Object(spud_proto::map_of([
        ("parent_directories", Value::Array(parents.into_iter().map(Value::from).collect())),
        ("schema", Value::from("spudguard.node-install-plan.v1")),
        ("operation", Value::from(if uninstall { "uninstall" } else { "install" })),
        ("execution", Value::from("none")),
        ("qualified", Value::from(false)),
        ("privilege_model", Value::from("shared_sg_exec_systemd_sandbox")),
        ("files", Value::Array(files)),
    ]))
}
/// Execute an explicit rooted transaction through the host-effect boundary.
/// A non-host target and payload must be named; this does not qualify deployment.
pub fn execute(args: &[String]) -> Result<Value> {
    execute_with(&mut crate::runner::SystemRunner::new(), args)
}
/// Injectable Runner for disposable installation and fault exercises.
pub fn execute_with(runner: &mut impl crate::runner::Runner, args: &[String]) -> Result<Value> {
    use crate::runner::{CommandSpec, UnitName};
    use std::{path::PathBuf, time::Duration};
    ensure(!args.is_empty() && args.len() <= 2, "invalid_arguments")?;
    let uninstall = args.first().is_some_and(|s| s == "uninstall-node");
    let flag = args.get(1).map(String::as_str).unwrap_or("--dry-run");
    if flag == "--dry-run" {
        return Ok(plan(uninstall));
    }
    ensure(matches!(flag, "--execute" | "--commit" | "--rollback"), "invalid_arguments")?;
    let root = std::env::var("SPUDGUARD_INSTALL_ROOT").map_err(|_| crate::error::rej("node_install_root_required"))?;
    let source =
        std::env::var("SPUDGUARD_INSTALL_SOURCE").map_err(|_| crate::error::rej("node_install_source_required"))?;
    let host = std::env::var("SPUDGUARD_INSTALL_MODE").as_deref() == Ok("fresh-real-host-v1");
    ensure(
        PathBuf::from(&root).is_absolute()
            && (root != "/" || host)
            && (!host || root == "/")
            && PathBuf::from(&source).is_absolute(),
        "node_install_target",
    )?;
    let inventory = spud_proto::canonical::to_string(&plan(uninstall));
    let invoke = |runner: &mut _, operation: &str| -> Result<()> {
        // CommandSpec bounds each argv element; chunk embedded source and JSON.
        let script = include_str!("node_install.py").replace(
            "# HOST_IMPLEMENTATION",
            &format!("exec({})", spud_proto::canonical::to_string(&Value::from(include_str!("node_install_host.py")))),
        );
        let chunks = pieces(&script, ARG_PIECE_BYTES)?;
        let count = chunks.len();
        let bootstrap = format!(
            "import sys; code=''.join(sys.argv[1:{end}]); rest=sys.argv[{end}:]; sys.argv=[sys.argv[0]]+rest[:4]+[''.join(rest[4:])]; exec(code)",
            end = count + 1
        );
        // -I: root must not import from the working directory or environment.
        let mut argv = vec!["-I".into(), "-c".into(), bootstrap];
        argv.extend(chunks);
        argv.extend([
            root.clone(),
            source.clone(),
            operation.into(),
            if host { "fresh-real-host-v1".into() } else { "rooted".into() },
        ]);
        argv.extend(pieces(&inventory, ARG_PIECE_BYTES)?);
        let spec = CommandSpec::new("/usr/bin/python3", argv, Duration::from_secs(120))?;
        let out = crate::runner::Runner::run(runner, &spec)?;
        ensure(out.success() && !out.truncated, "node_install_transaction_failed")
    };
    let timer = UnitName::parse("spudguard-node-install-deadman.service")?;
    if flag == "--rollback" {
        invoke(runner, "rollback")?;
        runner.disarm_deadman(&timer)?;
    } else if flag == "--commit" {
        invoke(runner, "verify")?;
        runner.disarm_deadman(&timer)?;
        invoke(runner, "commit")?;
    } else if uninstall {
        invoke(runner, "uninstall")?;
        runner.daemon_reload()?;
    } else {
        // Observe before snapshot, dead-man or payload mutation. Never retire actors implicitly.
        for name in ["defense-response-guardian.timer", "defense-response-guardian.service"] {
            let state = runner.unit_status(&UnitName::parse(name)?)?;
            legacy_guardian_stopped(&state)?;
        }
        invoke(runner, "prepare")?;
        let argv = vec![
            "/usr/bin/env".into(),
            format!("SPUDGUARD_INSTALL_ROOT={root}"),
            format!("SPUDGUARD_INSTALL_SOURCE={source}"),
            format!("SPUDGUARD_INSTALL_MODE={}", if host { "fresh-real-host-v1" } else { "rooted" }),
            std::env::current_exe()?.to_string_lossy().into_owned(),
            "install-node".into(),
            "--rollback".into(),
        ];
        if let Err(e) = runner.arm_deadman(&timer, 120, &argv) {
            invoke(runner, "rollback")?;
            return Err(e);
        }
        if let Err(e) =
            invoke(runner, "install").and_then(|()| invoke(runner, "verify")).and_then(|()| runner.daemon_reload())
        {
            invoke(runner, "rollback")?;
            runner.disarm_deadman(&timer)?;
            return Err(e);
        }
    }
    Ok(Value::Object(spud_proto::map_of([("execution", Value::from(flag)), ("qualified", Value::from(false))])))
}
/// Largest piece of embedded text passed as one argument.
const ARG_PIECE_BYTES: usize = 3000;

/// Cut `text` into pieces of at most `max` bytes, each ending on a character boundary, so
/// the program run as root is exactly the reviewed source. Nothing is decoded or replaced:
/// a character longer than `max` refuses, and the joined pieces must equal the text.
fn pieces(text: &str, max: usize) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let mut cut = max.min(rest.len());
        while cut > 0 && !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        ensure(cut > 0, "node_install_source_split")?;
        let (head, tail) = rest.split_at(cut);
        out.push(head.to_owned());
        rest = tail;
    }
    ensure(out.concat() == text, "node_install_source_split")?;
    Ok(out)
}

fn legacy_guardian_stopped(state: &crate::runner::UnitStatus) -> Result<()> {
    ensure(
        matches!(state.load_state.as_str(), "loaded" | "masked" | "not-found")
            && state.active_state == "inactive"
            && state.main_pid == 0
            && state.tasks_current.unwrap_or(0) == 0,
        "legacy_guardian_not_retired",
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_guardian_preflight_refuses_live_and_unknown_states() {
        let mut s = crate::runner::UnitStatus {
            load_state: "loaded".into(),
            active_state: "inactive".into(),
            ..Default::default()
        };
        assert!(legacy_guardian_stopped(&s).is_ok());
        for state in ["active", "activating", "deactivating", "failed", ""] {
            s.active_state = state.into();
            assert!(legacy_guardian_stopped(&s).is_err());
        }
        s.active_state = "inactive".into();
        s.main_pid = 1;
        assert!(legacy_guardian_stopped(&s).is_err());
        s.main_pid = 0;
        s.tasks_current = Some(1);
        assert!(legacy_guardian_stopped(&s).is_err());
    }
    #[test]
    fn source_pieces_end_on_character_boundaries_and_join_to_the_original() {
        let mut text = "#".repeat(2999);
        text.push_str("é = '—'\n");
        text.push_str(&"x".repeat(5000));
        let p = pieces(&text, ARG_PIECE_BYTES).unwrap();
        assert!(p.iter().all(|s| !s.is_empty() && s.len() <= ARG_PIECE_BYTES));
        assert_eq!(p.concat(), text);
        assert!(!p.concat().contains('\u{fffd}'));
        // Every piece of the real embedded program joins back to it.
        let script = include_str!("node_install.py");
        assert_eq!(pieces(script, ARG_PIECE_BYTES).unwrap().concat(), script);
        // A character longer than a piece cannot be cut: refused, never replaced.
        assert_eq!(pieces("ab€", 2).unwrap_err().code(), "node_install_source_split");
        assert!(pieces("", ARG_PIECE_BYTES).unwrap().is_empty());
    }
    #[test]
    fn inventory_uses_one_account_and_retains_state() {
        let install = execute(&["install-node".into()]).unwrap();
        assert_eq!(install.get("execution").and_then(Value::as_str), Some("none"));
        let uninstall = execute(&["uninstall-node".into(), "--dry-run".into()]).unwrap();
        assert_eq!(install.get("files"), uninstall.get("files"));
        assert!(!spud_proto::canonical::to_string(&install).contains("UNRESOLVED"));
    }
    fn entry(plan: &Value, path: &str) -> Option<(String, String, bool)> {
        plan.get("files")?.as_array()?.iter().find(|f| f.get("path").and_then(Value::as_str) == Some(path)).map(|f| {
            (
                f.get("owner").and_then(Value::as_str).unwrap_or_default().to_owned(),
                f.get("mode").and_then(Value::as_str).unwrap_or_default().to_owned(),
                f.get("retain_on_uninstall").and_then(Value::as_bool).unwrap_or(false),
            )
        })
    }
    #[test]
    fn inventory_has_stage_a4_state_domains_and_the_qualification_receipt() {
        let plan = plan(false);
        let sg = |m: &str| Some(("sg-exec:sg-exec".to_owned(), m.to_owned(), true));
        // spud-execd state_custody: VERIFIER_REQUIRED, APPLIER_REQUIRED and the rest of both domains.
        for dir in [
            "nonces",
            "authority",
            "totp",
            "documents",
            "confirmations",
            "one-key-counters",
            "passkey-counters",
            "printed-recovery",
            "replacements",
            "intents",
            "plans",
            "claims",
            "notifications",
        ] {
            assert_eq!(entry(&plan, &format!("/var/lib/spudguard/{dir}")), sg("0700"), "{dir}");
        }
        assert_eq!(entry(&plan, RECEIPT), Some(("root:sg-exec".to_owned(), "0640".to_owned(), true)));
        assert_eq!(
            entry(&plan, "/etc/spudguard/qualification.json"),
            Some(("root:sg-exec".to_owned(), "0640".to_owned(), true))
        );
        // The Python transactions treat exactly the 0700 entries as directories.
        let files = plan.get("files").and_then(Value::as_array).unwrap();
        let dirs = files.iter().filter(|f| f.get("mode").and_then(Value::as_str) == Some("0700")).count();
        assert_eq!(dirs, 9 + STAGE_A4_DIRS.len());
        let paths: Vec<&str> = files.iter().filter_map(|f| f.get("path").and_then(Value::as_str)).collect();
        assert_eq!(paths.iter().collect::<std::collections::BTreeSet<_>>().len(), paths.len(), "duplicate path");
        // Preview assets are never staged by installation.
        assert!(paths.iter().all(|p| !p.contains("passkey-submit") && !p.contains("spudguard-approval")));
        // The payload's receipt path is the one the qualification checks require.
        assert!(include_str!("node_install.py").contains(&format!("RECEIPT_PATH = '{RECEIPT}'")));
    }
    #[test]
    fn embedded_program_and_inventory_fit_the_runner_argument_bounds() {
        let script = include_str!("node_install.py").replace(
            "# HOST_IMPLEMENTATION",
            &format!("exec({})", spud_proto::canonical::to_string(&Value::from(include_str!("node_install_host.py")))),
        );
        let inventory = spud_proto::canonical::to_string(&plan(false));
        let count = 3 + pieces(&script, ARG_PIECE_BYTES).unwrap().len() + 4 + pieces(&inventory, ARG_PIECE_BYTES).unwrap().len();
        assert!(count <= crate::runner::MAX_ARGS, "{count}");
    }
    /// The bridge-qualification section of the embedded installer, run unprivileged.
    fn run_qualification_checks(driver: &str) -> String {
        let source = include_str!("node_install.py");
        let start = source.find("# BEGIN bridge-qualification-v2").unwrap();
        let end = source.find("# END bridge-qualification-v2").unwrap();
        let code = format!("import hashlib\nimport json\n{}\n{driver}", &source[start..end]);
        let out = std::process::Command::new("/usr/bin/python3")
            .args(["-I", "-B", "-c", &code])
            .env_clear()
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }
    #[test]
    fn installer_refuses_qualification_pairs_spud_execd_would_refuse() {
        let out = run_qualification_checks(QUALIFICATION_CASES);
        assert!(out.trim_end().ends_with("cases ok"), "{out}");
    }
    /// Fixtures mirror spud-execd `qualification::tests` (synthetic, example.test only).
    const QUALIFICATION_CASES: &str = r##"
H = '1' * 64
cases = 0
def code(f, *a):
    try:
        f(*a)
    except Refused as e:
        return e.args[0]
    return None
def expect(want, f, *a):
    global cases
    got = code(f, *a)
    assert got == want, (want, got, a)
    cases += 1
def qual(**edit):
    q = {'schema': QUALIFICATION_V2, 'node': 'hv2.example.test', 'static_source_sha256': H,
         'static_dump_sha256': H, 'nft_sha256': H, 'kernel_release': '6.8.12-9-pve',
         'cleanup_abi': 'spudguard.bridge-cleanup.v1', 'receipt': '/etc/spudguard/qualification-receipt.json',
         'receipt_sha256': H, 'pve_manager_version': '8.4.1', 'qemu_server_version': '8.3.12',
         'systemd_version': '252.36-1~deb12u1', 'protected_sha256': H,
         'response_site': {'armable_nodes': ['hv2.example.test']}}
    q.update(edit)
    return {k: v for k, v in q.items() if v is not None}
def receipt(q, **edit):
    r = {'schema': RECEIPT_SCHEMA, 'result': 'qualified', 'qualified_at': 1765000000,
         'reviewer': 'owner-review-1', 'evidence_sha256': H}
    r.update({k: q[k] for k in RECEIPT_BOUND + RECEIPT_OPTIONAL if k in q})
    r.update(edit)
    return {k: v for k, v in r.items() if v is not None}
def raw(r):
    return json.dumps(r, separators=(',', ':')).encode()
def bound(q, data):
    q = dict(q)
    q['receipt_sha256'] = hashlib.sha256(data).hexdigest()
    return q, data
def pair(q=None, data=None, **redit):
    q = q or qual()
    return bound(q, data if data is not None else raw(receipt(q, **redit)))

# Format rules (same lists as spud-execd version_text_is_bounded_and_control_free).
for good in ['8.4.1', '252.36-1~deb12u1', '1:2.0+dfsg-3', '9']:
    assert valid_version(good), good
for bad in ['', 'v8', '8.4.1\n', '8.4 1', '8.4\0', '8.4/1', '9' * 65, '8.4.1\t', '٨.4', 8]:
    assert not valid_version(bad), bad
assert valid_kernel_release('6.8.12-9-pve')
for bad in ['6.8.12-9-pve\n', '', 'a b', 'x' * 129]:
    assert not valid_kernel_release(bad), bad
assert valid_receipt_path('/etc/spudguard/qualification-receipt.json')
for bad in ['etc/x', '/', '', '.', '..', '/etc/../x', '/etc/./x', '/etc//x', '/etc/x/', '/etc/x y',
            '/etc/\x07x', '/' + 'a' * 1024, '/etc/é']:
    assert not valid_receipt_path(bad), bad

# Happy path: the installed bytes parse back to the same pair and the receipt matches.
q, data = pair()
out = qualification_bytes(q, data)
assert json.loads(out) == q and hashlib.sha256(data).hexdigest() == json.loads(out)['receipt_sha256']
check_receipt(data, json.loads(out))
cases += 1
# Optional fields absent from both is also a valid pair.
q2, d2 = pair(qual(protected_sha256=None, response_site=None))
assert qualification_bytes(q2, d2)
cases += 1

# v1 is refused, never upgraded: also with every v2 key present, and as the old key set.
q, data = pair()
expect('qualification_requalification_required', qualification_bytes, dict(q, schema=QUALIFICATION_V1), data)
old = {k: v for k, v in q.items() if k not in ('receipt', 'receipt_sha256') + BOUND_VERSIONS}
expect('qualification_requalification_required', qualification_bytes, dict(old, schema=QUALIFICATION_V1), data)
expect('qualification_mismatch', qualification_bytes, dict(q, schema='spudguard.bridge-qualification.v3'), data)
expect('qualification_mismatch', qualification_bytes, dict(q, cleanup_abi='spudguard.bridge-cleanup.v0'), data)

# Missing, extra or mistyped qualification keys.
for k in BOUND_VERSIONS + ('receipt', 'receipt_sha256', 'kernel_release', 'node'):
    expect('local_config_invalid', qualification_bytes, {x: v for x, v in q.items() if x != k}, data)
expect('local_config_invalid', qualification_bytes, dict(q, extra='x'), data)
expect('local_config_invalid', qualification_bytes, dict(q, node=7), data)
expect('local_config_invalid', qualification_bytes, [q], data)
# Malformed versions and kernel release.
for k in BOUND_VERSIONS:
    for bad in ['', 'v8', '8.4 1', '8.4.1\n', '9' * 65, '8.4/1', 8]:
        expect('local_config_invalid', qualification_bytes, dict(q, **{k: bad}), data)
expect('local_config_invalid', qualification_bytes, dict(q, kernel_release='6.8 pve'), data)
# Bad digests: uppercase or short.
for k in ('receipt_sha256', 'static_dump_sha256', 'nft_sha256', 'static_source_sha256', 'protected_sha256'):
    expect('local_config_invalid', qualification_bytes, dict(q, **{k: 'A' * 64}), data)
    expect('local_config_invalid', qualification_bytes, dict(q, **{k: '1' * 63}), data)
# Bad receipt paths; a well-formed path other than the inventory's refuses by name.
for bad in ['.', '..', 'etc/spudguard/qualification-receipt.json', '/etc/spudguard/qualification-receipt.json/',
            '/etc/spudguard/../spudguard/qualification-receipt.json', '/etc/spudguard/./qualification-receipt.json',
            '/etc//spudguard/qualification-receipt.json', '']:
    expect('local_config_invalid', qualification_bytes, dict(q, receipt=bad), data)
expect('node_install_receipt_path', qualification_bytes, dict(q, receipt='/var/lib/qualification-receipt.json'), data)
# Values spud-execd's strict integer-only parser refuses.
expect('local_config_invalid', qualification_bytes, dict(q, response_site={'armable_nodes': ['x'], 'w': 1.5}), data)

# Receipt digest: forged, truncated or oversized bytes.
q, data = pair()
expect('qualification_receipt_mismatch', check_receipt, data[:-1], q)
expect('qualification_receipt_mismatch', check_receipt, data.replace(b'owner-review-1', b'owner-review-2'), q)
expect('qualification_receipt_mismatch', qualification_bytes, q, data + b' ')
big = raw(receipt(q, reviewer='r')).replace(b'{', b'{"pad":"' + b'x' * 70000 + b'",', 1)
expect('qualification_receipt_mismatch', check_receipt, *reversed(bound(q, big)))

# Rebound digest: every bound and optional field must repeat the qualification exactly.
for k in RECEIPT_BOUND:
    other = '9' * 64 if k.endswith('sha256') else ('9.9.9' if k.endswith('version') else 'other-value')
    expect('qualification_receipt_mismatch', check_receipt, *reversed(pair(**{k: other})))
expect('qualification_receipt_mismatch', check_receipt, *reversed(pair(protected_sha256='2' * 64)))
expect('qualification_receipt_mismatch', check_receipt, *reversed(pair(response_site={'armable_nodes': ['hv1.example.test']})))
qb = qual(response_site={'armable_nodes': ['hv2.example.test'], 'enabled': True})
expect('qualification_receipt_mismatch', check_receipt,
       *reversed(pair(qb, raw(receipt(qb, response_site={'armable_nodes': ['hv2.example.test'], 'enabled': 1})))))

# Rebound digest: receipt shape and own fields.
for edit in [dict(result='failed'), dict(schema='spudguard.bridge-qualification-receipt.v0'),
             dict(qualified_at=17), dict(qualified_at=4_102_444_800), dict(qualified_at=True),
             dict(qualified_at='1765000000'), dict(reviewer='owner review'), dict(reviewer=''),
             dict(reviewer='r' * 65), dict(evidence_sha256='A' * 64), dict(extra=1), dict(reviewer=None),
             dict(protected_sha256=None), dict(node=None), dict(systemd_version=None), dict(node=5)]:
    expect('qualification_receipt_invalid', check_receipt, *reversed(pair(**edit)))
# Optional receipt fields absent from the qualification are extra keys.
q3 = qual(protected_sha256=None)
expect('qualification_receipt_invalid', check_receipt, *reversed(pair(q3, raw(receipt(qual(), **{})))))
# Strict JSON: duplicate key, float, NaN, non-object, invalid UTF-8.
dup = raw(receipt(qual())).replace(b'{', b'{"schema":"x",', 1)
expect('qualification_receipt_invalid', check_receipt, *reversed(pair(data=dup)))
fl = raw(receipt(qual())).replace(b'1765000000', b'1765000000.0')
expect('qualification_receipt_invalid', check_receipt, *reversed(pair(data=fl)))
nan = raw(receipt(qual())).replace(b'1765000000', b'NaN')
expect('qualification_receipt_invalid', check_receipt, *reversed(pair(data=nan)))
expect('qualification_receipt_invalid', check_receipt, *reversed(pair(data=b'[]')))
expect('qualification_receipt_invalid', check_receipt, *reversed(pair(data=b'{"schema":"\xff"}')))
# Lone UTF-16 surrogate escapes refused in both qualification and receipt (spud-proto parity).
sur_q = qual(response_site={'armable_nodes': ['x']})
sur_raw = raw(sur_q).replace(b'"x"', br'"\ud800"')
expect('local_config_invalid', parse_staged_qualification, sur_raw)
sur_r = raw(receipt(sur_q)).replace(b'"x"', br'"\ud800"')
expect('qualification_receipt_invalid', check_receipt, *reversed(bound(sur_q, sur_r)))
# Staged qualification.json strict parsing before fill-in: dup keys, BOM, UTF-16, float, non-object, bare v1.
q_raw = raw(qual())
expect('local_config_invalid', parse_staged_qualification,
       q_raw.replace(b'{', b'{"schema":"spudguard.bridge-qualification.v1",', 1))
expect('local_config_invalid', parse_staged_qualification, b'\xef\xbb\xbf' + q_raw)
expect('local_config_invalid', parse_staged_qualification, q_raw.decode().encode('utf-16'))
expect('local_config_invalid', parse_staged_qualification,
       raw(qual(response_site={'armable_nodes': ['x']})).replace(b'["x"]', b'[1.5]'))
expect('local_config_invalid', parse_staged_qualification, b'[]')
bare_v1 = raw({'schema': QUALIFICATION_V1, 'node': 'hv2.example.test'})
expect('qualification_requalification_required', parse_staged_qualification, bare_v1)
assert parse_staged_qualification(q_raw) == qual()
cases += 1
print(cases, 'cases ok')
"##;
}
