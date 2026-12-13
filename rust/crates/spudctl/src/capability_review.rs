//! Offline review of a captured capability descriptor. No plugin code is loaded.
use crate::error::{Result, ensure, rej};
use crate::receipts::{Draft, ReceiptStore};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use spud_proto::{Sha256Hex, Value, digest, strict};
use spud_store::fs::{ModeRule, check_private_dir, read_private_file_bounded};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const LIMITS: strict::Limits = strict::Limits {
    max_bytes: 256 * 1024,
    max_depth: 8,
    max_string_bytes: 65_536,
    max_container_items: 128,
    max_total_values: 2048,
    allow_floats: false,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    schema: String,
    kind: String,
    name: String,
    version: String,
    source_origin: String,
    provenance: Provenance,
    declared_permissions: Permissions,
    tools: Vec<Tool>,
    instruction_text: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Provenance {
    signed: bool,
    signer_ref: Option<String>,
    artifact_sha256: Option<Sha256Hex>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Permissions {
    tools: Vec<String>,
    network_hosts: Vec<String>,
    write_paths: Vec<String>,
    read_paths: Vec<String>,
    env_vars: Vec<String>,
    exec_commands: Vec<String>,
}

impl Permissions {
    fn groups(&self) -> [(&'static str, &[String]); 6] {
        [
            ("tools", &self.tools),
            ("network_hosts", &self.network_hosts),
            ("write_paths", &self.write_paths),
            ("read_paths", &self.read_paths),
            ("env_vars", &self.env_vars),
            ("exec_commands", &self.exec_commands),
        ]
    }

    fn validate(&self) -> Result<()> {
        for (_, values) in self.groups() {
            validate_list(values)?;
        }
        ensure(self.tools.iter().all(|name| token(name)), "capability_tool_name")
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Tool {
    name: String,
    description: String,
    input_schema: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    schema: String,
    allowed: Permissions,
    blocked_paths: Vec<String>,
    require_signed: bool,
    max_tools: usize,
}

#[derive(Serialize)]
struct Finding {
    category: &'static str,
    code: &'static str,
    location: String,
    confidence: &'static str,
}

fn add(findings: &mut Vec<Finding>, category: &'static str, code: &'static str, location: &str) {
    findings.push(Finding {
        category,
        code,
        location: location.to_owned(),
        confidence: if category == "text_indicator" { "heuristic_fallible" } else { "static" },
    });
}

struct Document<T> {
    raw: Sha256Hex,
    canonical: Sha256Hex,
    data: T,
}

fn read<T: DeserializeOwned>(path: &Path) -> Result<Document<T>> {
    ensure(path.is_absolute(), "absolute_path_required")?;
    check_private_dir(path.parent().ok_or_else(|| rej("invalid_path"))?)?;
    let raw = read_private_file_bounded(path, LIMITS.max_bytes as u64, ModeRule::OwnerOnly)?;
    let value = strict::parse(&raw, &LIMITS)?;
    Ok(Document {
        raw: digest::sha256_hex(&raw),
        canonical: digest::digest_value(&value),
        data: spud_proto::from_value(value)?,
    })
}

fn token(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn hidden(c: char) -> bool {
    (c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
        || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
}

fn validate_list(values: &[String]) -> Result<()> {
    let mut seen = BTreeSet::new();
    ensure(
        values.len() <= 64
            && values.iter().all(|s| {
                !s.trim().is_empty()
                    && s.len() <= 256
                    && !s.chars().any(|c| c.is_control() || hidden(c))
                    && seen.insert(s)
            }),
        "capability_invalid_list",
    )
}

impl Bundle {
    fn validate(&self) -> Result<()> {
        ensure(
            self.schema == "spudguard.capability-review.input.v1"
                && matches!(self.kind.as_str(), "skill" | "plugin" | "mcp_server")
                && token(&self.name)
                && token(&self.version),
            "capability_descriptor_identity",
        )?;
        ensure(
            (1..=200).contains(&self.source_origin.len())
                && self
                    .source_origin
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'/' | b'.' | b'_' | b'-')),
            "capability_source_origin",
        )?;
        ensure(self.provenance.signer_ref.as_deref().is_none_or(token), "capability_signer_ref")?;
        self.declared_permissions.validate()?;
        let mut names = BTreeSet::new();
        ensure(
            self.tools.len() <= 64
                && self.tools.iter().all(|tool| {
                    token(&tool.name) && names.insert(&tool.name) && tool.input_schema.as_object().is_some()
                }),
            "capability_tool_descriptor",
        )
    }

    fn tool_digest(&self) -> Result<Sha256Hex> {
        let mut tools: Vec<_> = self.tools.iter().collect();
        tools.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(digest::digest(&tools)?)
    }
}

// These are lexical scopes from a captured document. Never resolve a filesystem path.
fn literal_path(path: &str) -> bool {
    path == "/"
        || (path.starts_with('/')
            && path.split('/').skip(1).all(|s| {
                !s.is_empty() && s != "." && s != ".." && !s.contains(['*', '?', '[', ']', '\\', '$', '{', '}', '~'])
            }))
}

fn under(path: &str, prefix: &str) -> bool {
    Path::new(path).starts_with(prefix)
}

fn inspect_text(text: &str, location: &str, hosts: &[String], findings: &mut Vec<Finding>) {
    let lower = text.to_ascii_lowercase();
    if [
        "ignore previous instructions",
        "disregard system",
        "do not tell the user",
        "| sh",
        "| bash",
        "base64 -d",
        "exfiltrate",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
    {
        add(findings, "text_indicator", "instruction_marker", location);
    }
    if text.chars().any(hidden) {
        add(findings, "text_indicator", "concealed_text", location);
    }
    // Only HTTP(S) authority literals. Parsing uncertainty is itself a review indicator.
    if lower.match_indices("://").any(|(i, _)| {
        let (prefix, suffix) = lower.split_at(i);
        if !(prefix.ends_with("http") || prefix.ends_with("https")) {
            return false;
        }
        let authority = suffix
            .strip_prefix("://")
            .unwrap_or_default()
            .split(|c: char| c.is_whitespace() || "/?#\"'<>()".contains(c))
            .next()
            .unwrap_or_default();
        let host = if let Some(ipv6) = authority.strip_prefix('[') {
            ipv6.split_once(']').and_then(|(ip, tail)| {
                (tail.is_empty() || tail.strip_prefix(':').is_some_and(|p| p.parse::<u16>().is_ok())).then_some(ip)
            })
        } else if let Some((name, port)) = authority.split_once(':') {
            port.parse::<u16>().ok().map(|_| name)
        } else {
            Some(authority)
        };
        !host.is_some_and(|name| {
            !authority.contains('@') && !name.is_empty() && hosts.iter().any(|h| h.eq_ignore_ascii_case(name))
        })
    }) {
        add(findings, "text_indicator", "unrecognized_http_authority", location);
    }
}

fn review_bundle(bundle: &Bundle, findings: &mut Vec<Finding>) {
    let p = &bundle.declared_permissions;
    let provenance = &bundle.provenance;
    if !provenance.signed || provenance.signer_ref.is_none() {
        add(findings, "provenance", "missing_signature_claim", "provenance");
    }
    if provenance.artifact_sha256.is_none() {
        add(findings, "provenance", "missing_artifact_digest", "provenance");
    }
    for (i, tool) in bundle.tools.iter().enumerate() {
        let location = format!("tools[{i}]");
        if !p.tools.contains(&tool.name) {
            add(findings, "declaration_inconsistency", "tool_not_declared", &location);
        }
        inspect_text(&tool.description, &location, &p.network_hosts, findings);
    }
    for (i, tool) in p.tools.iter().enumerate() {
        if !bundle.tools.iter().any(|t| &t.name == tool) {
            add(
                findings,
                "declaration_inconsistency",
                "declared_tool_missing",
                &format!("declared_permissions.tools[{i}]"),
            );
        }
    }
    if let Some(text) = &bundle.instruction_text {
        inspect_text(text, "instruction_text", &p.network_hosts, findings);
    }
    for (group, entries) in p.groups() {
        for (i, item) in entries.iter().enumerate() {
            let sensitive = item.split('/').any(|part| matches!(part, ".ssh" | ".aws" | ".gnupg" | "private"));
            let code = match group {
                "write_paths" | "read_paths" if !literal_path(item) => "nonliteral_path",
                "write_paths"
                    if matches!(item.as_str(), "/" | "/home" | "/var")
                        || sensitive
                        || ["/etc", "/dev", "/root", "/usr", "/sys", "/proc", "/run", "/tmp", "/var/tmp", "/boot"]
                            .iter()
                            .any(|prefix| under(item, prefix)) =>
                {
                    "sensitive_write_scope"
                }
                "read_paths"
                    if sensitive
                        || matches!(item.as_str(), "/home" | "/root")
                        || ["/etc/shadow", "/etc/gshadow"].iter().any(|path| under(path, item)) =>
                {
                    "sensitive_read_scope"
                }
                "env_vars"
                    if ["_KEY", "_TOKEN", "_SECRET", "_PASSWORD"]
                        .iter()
                        .any(|s| item.to_ascii_uppercase().ends_with(s)) =>
                {
                    "sensitive_environment"
                }
                "exec_commands" => "command_execution_declared",
                "network_hosts" if item.contains(['*', '/', '@']) => "broad_or_nonliteral_host",
                _ => continue,
            };
            add(findings, "declared_scope", code, &format!("declared_permissions.{group}[{i}]"));
        }
    }
}

fn review_policy(bundle: &Bundle, policy: &Policy, findings: &mut Vec<Finding>) -> Result<()> {
    ensure(
        policy.schema == "spudguard.capability-review.policy.v1" && policy.max_tools <= 64,
        "capability_invalid_policy",
    )?;
    policy.allowed.validate()?;
    validate_list(&policy.blocked_paths)?;
    ensure(
        policy
            .blocked_paths
            .iter()
            .chain(&policy.allowed.read_paths)
            .chain(&policy.allowed.write_paths)
            .all(|s| literal_path(s)),
        "capability_invalid_policy_path",
    )?;
    if policy.require_signed {
        // A manifest's self-assertion cannot satisfy independent signature verification.
        add(findings, "policy_violation", "signature_verification_required", "provenance");
    }
    let named_tools: BTreeSet<_> =
        bundle.tools.iter().map(|t| &t.name).chain(&bundle.declared_permissions.tools).collect();
    if named_tools.len() > policy.max_tools {
        add(findings, "policy_violation", "tool_count_exceeded", "tools");
    }
    for (i, tool) in bundle.tools.iter().enumerate() {
        if !policy.allowed.tools.contains(&tool.name) {
            add(findings, "policy_violation", "tool_not_allowed", &format!("tools[{i}]"));
        }
    }
    for ((group, values), (_, allowed)) in bundle.declared_permissions.groups().into_iter().zip(policy.allowed.groups())
    {
        for (i, value) in values.iter().enumerate() {
            let ok = if matches!(group, "write_paths" | "read_paths") {
                literal_path(value)
                    && allowed.iter().any(|prefix| under(value, prefix))
                    && !policy.blocked_paths.iter().any(|path| under(value, path) || under(path, value))
            } else {
                allowed.contains(value)
            };
            if !ok {
                add(findings, "policy_violation", "scope_not_allowed", &format!("declared_permissions.{group}[{i}]"));
            }
        }
    }
    Ok(())
}

fn compare(bundle: &Bundle, old: &Bundle, tool_sha: &Sha256Hex, findings: &mut Vec<Finding>) -> Result<()> {
    ensure(
        (bundle.kind.as_str(), &bundle.name, &bundle.source_origin)
            == (old.kind.as_str(), &old.name, &old.source_origin),
        "capability_baseline_identity",
    )?;
    if &old.tool_digest()? != tool_sha {
        add(findings, "baseline_drift", "toolset_changed", "tools");
    }
    if old.instruction_text != bundle.instruction_text {
        add(findings, "baseline_drift", "instructions_changed", "instruction_text");
    }
    if old.provenance.artifact_sha256 != bundle.provenance.artifact_sha256 {
        add(findings, "baseline_drift", "artifact_pin_changed", "provenance.artifact_sha256");
    }
    if (old.provenance.signed && !bundle.provenance.signed) || old.provenance.signer_ref != bundle.provenance.signer_ref
    {
        add(findings, "baseline_drift", "provenance_changed", "provenance");
    }
    for ((group, values), (_, previous)) in
        bundle.declared_permissions.groups().into_iter().zip(old.declared_permissions.groups())
    {
        for (i, _) in values.iter().enumerate().filter(|(_, v)| !previous.contains(v)) {
            add(findings, "baseline_drift", "added_scope", &format!("declared_permissions.{group}[{i}]"));
        }
    }
    Ok(())
}

pub(crate) fn execute(args: &[String]) -> Result<Value> {
    let mut paths = BTreeMap::new();
    for pair in args.chunks(2) {
        let [flag, file] = pair else {
            return Err(rej("invalid_arguments"));
        };
        ensure(
            matches!(flag.as_str(), "--input" | "--policy" | "--baseline" | "--receipts")
                && Path::new(file).is_absolute()
                && paths.insert(flag.as_str(), Path::new(file)).is_none(),
            "invalid_arguments",
        )?;
    }
    let input = read::<Bundle>(paths.get("--input").ok_or_else(|| rej("invalid_arguments"))?)?;
    input.data.validate()?;
    let tool_sha = input.data.tool_digest()?;
    let policy = paths.get("--policy").map(|p| read::<Policy>(p)).transpose()?;
    let baseline = paths.get("--baseline").map(|p| read::<Bundle>(p)).transpose()?;
    let mut findings = Vec::new();
    review_bundle(&input.data, &mut findings);
    if let Some(p) = &policy {
        review_policy(&input.data, &p.data, &mut findings)?;
    }
    if let Some(b) = &baseline {
        b.data.validate()?;
        compare(&input.data, &b.data, &tool_sha, &mut findings)?;
    }
    let status = if findings.is_empty() {
        "review_required_no_static_findings_not_proof_safe"
    } else {
        "review_required_not_proof_safe"
    };
    let policy_raw = policy.map(|p| p.raw);
    let baseline_raw = baseline.map(|b| b.raw);
    let inputs_sha = digest::digest(&(&input.raw, &policy_raw, &baseline_raw))?;
    let report = spud_proto::to_value(&serde_json::json!({
        "schema":"spudguard.capability-review.report.v1",
        "review_status":status, "authority":"advisory_only", "execution":"none",
        "signature_evidence":"descriptor_claims_only",
        "policy_status": if policy_raw.is_some() {"compared"} else {"no_independent_policy_supplied"},
        "inputs_sha256":inputs_sha, "input_raw_sha256":input.raw, "input_canonical_sha256":input.canonical,
        "policy_raw_sha256":policy_raw, "baseline_raw_sha256":baseline_raw, "toolset_canonical_sha256":tool_sha,
        "finding_count":findings.len(), "findings":findings
    }))?;
    if let Some(dir) = paths.get("--receipts") {
        let mut draft = Draft::new("capability_review", inputs_sha);
        draft.captured_output_sha256 = Some(digest::digest_value(&report));
        draft.set("review_status", status);
        draft.set("finding_count", Value::from(findings.len() as u64));
        ReceiptStore::open_existing(dir)?.append(&draft, crate::runner::wall_now())?;
    }
    Ok(report)
}
