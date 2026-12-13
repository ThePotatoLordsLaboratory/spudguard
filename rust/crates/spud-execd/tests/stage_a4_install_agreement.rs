#![forbid(unsafe_code)]
//! Stage A4 cross-crate agreement: `spudctl install-node` and spud-execd.
//!
//! Offline and unprivileged; no root, namespace, network or host file. spud-execd
//! does not depend on spudctl, so this reads spudctl's sources from the workspace:
//!
//! - Differential: the installer's embedded qualification v2 refusal mirror
//!   (`spudctl/src/node_install.py`, bridge-qualification-v2 section) and
//!   spud-execd's own validators decide the same synthetic pairs (from
//!   `tests/netns/qualification_pair.py`, the pair host-install.py stages) with
//!   the same code. The spud-execd side is the strict parse, v1 refusal, exact
//!   key set, schema/ABI, `receipt_sha256`, [`qualification::check_formats`] and
//!   [`qualification::check_receipt`] of `config.rs`; the host-bound checks
//!   (static source file, kernel, nft, node, dpkg versions, receipt custody
//!   read) need fixed root paths and are covered by the netns harness only.
//!   Faults spud-execd only meets later in that host-bound load (malformed
//!   `static_dump_sha256`/`nft_sha256`/`protected_sha256`) are not compared.
//! - Constants: schemas, cleanup ABI, key lists, bounds and the receipt path.
//! - Inventory: the receipt's `root:sg-exec 0640` custody, the Stage A4 state
//!   directories, every required `ReadOnlyPaths=` of a staged unit, and the
//!   excluded preview units.
use spud_execd::{config, qualification, state_custody};
use spud_proto::{Rejected, Sha256Hex, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}
fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}
fn spudctl(file: &str) -> String {
    read(&crate_dir().join("../spudctl/src").join(file))
}
fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let from = text.find(start).unwrap_or_else(|| panic!("missing {start:?}")) + start.len();
    let len = text[from..].find(end).unwrap_or_else(|| panic!("missing {end:?} after {start:?}"));
    &text[from..from + len]
}
/// Double-quoted literals (no escapes occur in the scanned lists).
fn quoted(text: &str) -> Vec<String> {
    text.split('"').skip(1).step_by(2).map(str::to_owned).collect()
}
fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Runs the installer's own bridge-qualification-v2 section on the shared
/// synthetic pair and its single-fault variants.
const DRIVER: &str = r#"
import hashlib, importlib.util, json, sys
from pathlib import Path
sys.dont_write_bytecode = True
crate = Path(sys.argv[1])
src = (crate.parent / 'spudctl/src/node_install.py').read_text()
section = src[src.index('# BEGIN bridge-qualification-v2'):src.index('# END bridge-qualification-v2')]
ins = {'hashlib': hashlib, 'json': json}
exec(compile(section, 'node_install.py[bridge-qualification-v2]', 'exec'), ins)
spec = importlib.util.spec_from_file_location('qualification_pair', crate / 'tests/netns/qualification_pair.py')
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)
def out(*f):
    print('\t'.join(str(x) for x in f))
for k in ('QUALIFICATION_V1', 'QUALIFICATION_V2', 'RECEIPT_SCHEMA', 'RECEIPT_RESULT', 'CLEANUP_ABI', 'RECEIPT_PATH',
          'MAX_QUALIFICATION_BYTES', 'MAX_RECEIPT_BYTES', 'QUALIFIED_AT_MIN', 'QUALIFIED_AT_MAX'):
    out('const', k, ins[k])
for k in ('QUALIFICATION_KEYS', 'BOUND_VERSIONS', 'RECEIPT_BOUND', 'RECEIPT_OPTIONAL', 'RECEIPT_OWN'):
    out('const', k, ','.join(ins[k]))
out('const', 'PAIR_RECEIPT_PATH', pair.RECEIPT_PATH)

def sha(b):
    return hashlib.sha256(b).hexdigest()
def installer(q_raw, r_raw):
    # The installer's decision for these exact installed bytes.
    try:
        q = ins['strict_json'](q_raw, ins['MAX_QUALIFICATION_BYTES'], 'local_config_invalid')
        assert ins['qualification_bytes'](q, r_raw) == q_raw
        return 'ok'
    except ins['Refused'] as e:
        return e.args[0]
def case(name, q_raw, r_raw, installer_only=False):
    out('case', name.encode('unicode_escape').decode().replace('\t', ' '), installer(q_raw, r_raw),
        int(installer_only), q_raw.hex(), r_raw.hex())

# The host-install.py pair, filled in as node_install_host.py does; a bool in
# response_site exercises type-exact comparison.
site = {'armable_nodes': ['hv2.example.test'], 'enabled': True}
staged, receipt = pair.staged_pair(b'fixture', site)
Q = ins['parse_staged_qualification'](staged)
Q['protected_sha256'] = sha(b'fixture')
enc = pair.encode
case('installed pair', enc(Q), receipt)

def qedit(**e):
    q = dict(Q, **e)
    return enc({k: v for k, v in q.items() if v is not None})
case('v1 schema', qedit(schema=ins['QUALIFICATION_V1']), receipt)
case('v3 schema', qedit(schema='spudguard.bridge-qualification.v3'), receipt)
case('schema not text', qedit(schema=7), receipt)
case('cleanup abi', qedit(cleanup_abi='spudguard.bridge-cleanup.v0'), receipt)
case('extra key', qedit(extra='x'), receipt)
case('node not text', qedit(node=7), receipt)
case('not an object', b'[]', receipt)
case('float in response_site', qedit(response_site={'armable_nodes': ['x'], 'w': 1.5}), receipt)
for k in ins['BOUND_VERSIONS'] + ('receipt', 'receipt_sha256', 'kernel_release', 'node', 'schema', 'cleanup_abi',
                                  'static_dump_sha256', 'nft_sha256', 'static_source_sha256'):
    case('missing ' + k, qedit(**{k: None}), receipt)
for k in ins['RECEIPT_OPTIONAL']:
    case('qualification lacks ' + k, qedit(**{k: None}), receipt)
for k in ins['BOUND_VERSIONS']:
    for bad in ('', 'v8', '8.4 1', '8.4.1\n', '9' * 65, '8.4/1', '8.4\x00', 8):
        case(f'{k} {bad!r}', qedit(**{k: bad}), receipt)
for bad in ('6.8 pve', '', 'x' * 129, '6.8\n'):
    case(f'kernel_release {bad!r}', qedit(kernel_release=bad), receipt)
for bad in ('.', '..', '', 'etc/spudguard/qualification-receipt.json', '/etc/spudguard/qualification-receipt.json/',
            '/etc/spudguard/../spudguard/qualification-receipt.json', '/etc/spudguard/./qualification-receipt.json',
            '/etc//spudguard/qualification-receipt.json', '/etc/spudguard/q r.json', '/' + 'a' * 1024):
    case(f'receipt path {bad!r}', qedit(receipt=bad), receipt)
for bad in ('A' * 64, '1' * 63, 'g' * 64):
    case(f'receipt_sha256 {bad!r}', qedit(receipt_sha256=bad), receipt)
# Installer-only: one fixed receipt destination in the inventory.
case('receipt at another valid path', qedit(receipt='/var/lib/qualification-receipt.json'), receipt, True)
# protected.json changed after the receipt was made.
case('protected.json changed', qedit(protected_sha256=sha(b'other')), receipt)

# Receipt bytes: digest first.
case('truncated receipt', enc(Q), receipt[:-1])
case('forged receipt', enc(Q), receipt.replace(b'synthetic-test', b'synthetic-tesu'))
R = pair.receipt_for(Q)
def rebind(raw, q=Q):
    return enc(dict(q, receipt_sha256=sha(raw))), raw
def redit(**e):
    r = dict(R, **e)
    return rebind(enc({k: v for k, v in r.items() if v is not None}))
big = enc(R).replace(b'{', b'{"pad":"' + b'x' * 70000 + b'",', 1)
case('oversized receipt', *rebind(big))
for k in ins['RECEIPT_BOUND']:
    other = '9' * 64 if k.endswith('sha256') else ('9.9.9' if k.endswith('version') else 'other-value')
    case(f'receipt {k} differs', *redit(**{k: other}))
case('receipt protected differs', *redit(protected_sha256='2' * 64))
case('receipt response_site differs', *redit(response_site={'armable_nodes': ['hv1.example.test'], 'enabled': True}))
case('receipt response_site 1 for true', *redit(response_site={'armable_nodes': ['hv2.example.test'], 'enabled': 1}))
case('receipt bound field not text', *redit(node=5))
lo, hi = ins['QUALIFIED_AT_MIN'], ins['QUALIFIED_AT_MAX']
for at in (lo, hi - 1):
    case(f'qualified_at {at}', *redit(qualified_at=at))
for edit in [dict(result='failed'), dict(schema='spudguard.bridge-qualification-receipt.v0'),
             dict(qualified_at=lo - 1), dict(qualified_at=hi), dict(qualified_at=True), dict(qualified_at=2**63),
             dict(qualified_at='1765000000'), dict(reviewer='owner review'), dict(reviewer=''), dict(reviewer='r' * 65),
             dict(evidence_sha256='A' * 64), dict(extra=1), dict(reviewer=None), dict(protected_sha256=None),
             dict(response_site=None), dict(node=None), dict(systemd_version=None)]:
    case('receipt ' + repr(edit), *redit(**edit))
case('receipt reviewer 64 bytes', *redit(reviewer='r' * 64))
raw = enc(R)
case('receipt duplicate key', *rebind(raw.replace(b'{', b'{"schema":"x",', 1)))
case('receipt float', *rebind(raw.replace(b'1765000000', b'1765000000.0')))
case('receipt NaN', *rebind(raw.replace(b'1765000000', b'NaN')))
case('receipt array', *rebind(b'[]'))
case('receipt invalid utf-8', *rebind(b'{"schema":"\xff"}'))
case('receipt BOM', *rebind(b'\xef\xbb\xbf' + raw))
case('receipt lone surrogate', *rebind(raw.replace(b'"hv2.example.test"]', b'"\\ud800"]', 1)))
"#;

/// spud-execd's decision for the same bytes, in `LocalConfig::load_with_versions` order.
fn execd(qraw: &[u8], receipt: &[u8], qfields: &[String]) -> Result<(), Rejected> {
    let invalid = || Rejected::new("local_config_invalid");
    let limits = spud_proto::strict::Limits {
        max_bytes: 16384,
        max_depth: 4,
        max_string_bytes: 4096,
        ..spud_proto::strict::Limits::MANIFEST
    };
    let q = spud_proto::strict::parse(qraw, &limits).map_err(|_| invalid())?;
    if q.get("schema").and_then(Value::as_str) == Some(qualification::SCHEMA_V1) {
        return Err(Rejected::new("qualification_requalification_required"));
    }
    let mut keys: Vec<&str> = qfields.iter().map(String::as_str).collect();
    keys.extend(qualification::RECEIPT_OPTIONAL.iter().filter(|k| q.get(k).is_some()));
    let o = q.as_object().ok_or_else(invalid)?;
    if o.len() != keys.len() || keys.iter().any(|k| !o.contains_key(*k)) {
        return Err(invalid());
    }
    let text = |k: &str| q.get(k).and_then(Value::as_str).ok_or_else(invalid);
    let mismatch = || Err(Rejected::new("qualification_mismatch"));
    // config.rs's short-circuit order. Comparing static_source_sha256 with the compiled
    // table and node with the quarantine config is host-bound: only the text reads stay.
    if text("schema")? != qualification::SCHEMA_V2 {
        return mismatch();
    }
    text("static_source_sha256")?;
    if text("cleanup_abi")? != config::CLEANUP_ABI {
        return mismatch();
    }
    text("node")?;
    Sha256Hex::parse(text("receipt_sha256")?).map_err(|_| invalid())?;
    qualification::check_formats(&q)?;
    qualification::check_receipt(receipt, &q)
}

fn hex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

#[test]
fn installer_and_execd_decide_every_synthetic_pair_alike() {
    let out = std::process::Command::new("/usr/bin/python3")
        .args(["-I", "-B", "-c", DRIVER])
        .arg(crate_dir())
        .env_clear()
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).unwrap();
    let mut consts = std::collections::BTreeMap::new();
    let mut cases = Vec::new();
    for line in stdout.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f.as_slice() {
            ["const", k, v] => assert!(consts.insert(*k, *v).is_none(), "{k}"),
            ["case", name, py, only, q, r] => cases.push((*name, *py, *only == "1", hex(q), hex(r))),
            _ => panic!("unexpected driver line {line:?}"),
        }
    }
    let list = |k: &str| consts[k].split(',').map(str::to_owned).collect::<Vec<_>>();
    let strs = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

    // Constants.
    assert_eq!(consts["QUALIFICATION_V1"], qualification::SCHEMA_V1);
    assert_eq!(consts["QUALIFICATION_V2"], qualification::SCHEMA_V2);
    assert_eq!(consts["RECEIPT_SCHEMA"], qualification::RECEIPT_SCHEMA);
    assert_eq!(consts["RECEIPT_RESULT"], qualification::RECEIPT_RESULT);
    assert_eq!(consts["CLEANUP_ABI"], config::CLEANUP_ABI);
    assert_eq!(consts["MAX_RECEIPT_BYTES"], qualification::MAX_RECEIPT_BYTES.to_string());
    assert_eq!(list("RECEIPT_BOUND"), strs(&qualification::RECEIPT_BOUND));
    assert_eq!(list("RECEIPT_OPTIONAL"), strs(&qualification::RECEIPT_OPTIONAL));
    let bound: Vec<&str> = qualification::BOUND_PACKAGES.iter().map(|(k, _)| *k).collect();
    assert_eq!(list("BOUND_VERSIONS"), strs(&bound));
    // Private spud-execd values, read from its source.
    let qsrc = read(&crate_dir().join("src/qualification.rs"));
    assert_eq!(list("RECEIPT_OWN"), quoted(between(&qsrc, "const RECEIPT_OWN: [&str; 5] = [", "];")));
    let at = |name: &str| squash(between(&qsrc, &format!("const {name}: i64 = "), ";")).replace('_', "");
    assert_eq!((at("QUALIFIED_AT_MIN"), at("QUALIFIED_AT_MAX")), (consts["QUALIFIED_AT_MIN"].into(), consts["QUALIFIED_AT_MAX"].into()));
    let csrc = read(&crate_dir().join("src/config.rs"));
    let qfields = quoted(between(&csrc, "let mut qfields = vec![", "];"));
    assert_eq!(list("QUALIFICATION_KEYS"), qfields);
    assert_eq!(consts["MAX_QUALIFICATION_BYTES"], "16384");
    assert!(csrc.contains(r#"trusted(Path::new(text(&v, "qualification")?), 16384)"#));
    assert!(squash(&csrc).contains("max_bytes: 16384, max_depth: 4, max_string_bytes: 4096, ..spud_proto::strict::Limits::MANIFEST"));
    assert_eq!(consts["RECEIPT_PATH"], consts["PAIR_RECEIPT_PATH"]);
    assert!(qualification::valid_receipt_path(consts["RECEIPT_PATH"]));

    // Differential decisions.
    let (mut accepted, mut refused, mut installer_only) = (0, 0, 0);
    for (name, py, only, q, r) in &cases {
        let rust = execd(q, r, &qfields).err().map_or("ok", |e| e.code());
        if *only {
            assert_eq!((rust, *py), ("ok", "node_install_receipt_path"), "{name}");
            installer_only += 1;
        } else {
            assert_eq!(rust, *py, "{name}: spud-execd {rust}, installer {py}");
            if rust == "ok" { accepted += 1 } else { refused += 1 }
        }
    }
    assert_eq!(cases.first().map(|c| (c.0, c.1)), Some(("installed pair", "ok")));
    assert_eq!((accepted, installer_only), (4, 1));
    assert!(refused >= 90, "{refused}");
    println!("{} cases: {accepted} accepted by both, {refused} refused alike, {installer_only} installer-only", cases.len());
}

#[test]
fn install_inventory_matches_execd_custody_domains_and_units() {
    let rs = spudctl("node_install.rs");
    let plan = between(&rs, "pub fn plan(", "pub fn execute(");
    // Receipt: inventory path with qualification.json's root:sg-exec 0640 custody,
    // which spud-execd's trusted reader accepts (root-owned, not group/world writable).
    let receipt = between(&rs, "pub const RECEIPT: &str = \"", "\";");
    assert_eq!(receipt, "/etc/spudguard/qualification-receipt.json");
    assert!(qualification::valid_receipt_path(receipt));
    let mode = between(plan, r#"add(RECEIPT.into(), "root:sg-exec", ""#, "\"");
    assert_eq!(mode, "0640");
    assert!(plan.contains(r#"add(RECEIPT.into(), "root:sg-exec", "0640", true);"#));
    assert!(plan.contains(r#""qualification.json""#) && plan.contains(r#"add(format!("/etc/spudguard/{name}"), "root:sg-exec", "0640", true);"#));
    let mode = u32::from_str_radix(mode, 8).unwrap();
    assert_eq!((mode & 0o022, mode & 0o007), (0, 0), "trusted reader custody; not world readable");
    assert!(spudctl("node_install.py").contains(&format!("RECEIPT_PATH = '{receipt}'")));

    // State directories: both write domains and the notifier's own directory exist after install.
    let mut dirs: BTreeSet<String> = quoted(between(plan, "for dir in [", "]")).into_iter().collect();
    dirs.extend(quoted(between(&rs, "pub const STAGE_A4_DIRS", "];")));
    // All but the circuit breaker's, which its owner makes (`sg-apply --console-breaker init`).
    let breaker = spud_execd::breaker_gate::STATE_DIR;
    assert!(!state_custody::APPLIER_REQUIRED.contains(&breaker) && !state_custody::NOTIFY_REQUIRED.contains(&breaker));
    let domains = state_custody::VERIFIER_DOMAIN.iter().chain(&state_custody::APPLIER_DOMAIN);
    for d in domains.chain(&state_custody::NOTIFY_REQUIRED).filter(|d| **d != breaker) {
        assert!(dirs.contains(*d), "{d}");
    }
    assert!(dirs.contains("notifications") && dirs.contains(""));
    assert!(plan.contains(r#"add(format!("/var/lib/spudguard/{dir}"), "sg-exec:sg-exec", "0700", true);"#));

    // Units: inventory ⊆ units/; the rest are the named preview/approver assets.
    let staged: BTreeSet<String> = quoted(plan)
        .into_iter()
        .filter(|s| [".service", ".socket", ".timer"].iter().any(|x| s.ends_with(x)))
        .collect();
    let units = crate_dir().join("units");
    let shipped: BTreeSet<String> = std::fs::read_dir(&units)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|s| [".service", ".socket", ".timer"].iter().any(|x| s.ends_with(x)))
        .collect();
    assert!(staged.is_subset(&shipped), "{:?}", staged.difference(&shipped).collect::<Vec<_>>());
    let excluded: BTreeSet<&str> = shipped.difference(&staged).map(String::as_str).collect();
    assert_eq!(
        excluded,
        BTreeSet::from([
            "spudguard-approval.service",
            "spudguard-approver.service",
            "spudguard-passkey-submit.socket",
            "spudguard-passkey-submit@.service",
        ])
    );
    // Every required (no `-`) state mount of a staged unit names an installed directory,
    // so no staged unit fails to start for a missing one.
    let mut required = 0;
    for unit in &staged {
        for line in read(&units.join(unit)).lines() {
            let Some(paths) = ["ReadOnlyPaths=", "ReadWritePaths="].iter().find_map(|p| line.strip_prefix(p)) else { continue };
            for path in paths.split_whitespace().filter(|p| !p.starts_with('-')) {
                if let Some(dir) = path.strip_prefix("/var/lib/spudguard") {
                    assert!(dirs.contains(dir.trim_start_matches('/')), "{unit}: {path}");
                    required += 1;
                }
            }
        }
    }
    assert!(required >= 13, "{required}");
}
