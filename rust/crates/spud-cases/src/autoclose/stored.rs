//! A stable stored form of [`CaseFacts`], so the manager can keep the facts of a case and
//! decide it later (see [`super::deferred`]).
//!
//! The form is one canonical JSON object (keys in code-point order, no spaces):
//!
//! ```text
//! {"digest":"<sha256 of the canonical facts object>","facts":{...},"format":"spudguard.case_facts.v1"}
//! ```
//!
//! Every field of the facts is written, with `null` for an absent optional one, so the set of
//! keys is fixed. Times keep their whole-second or fractional form. Reading is strict: the text
//! must be exactly the canonical form this module writes for the facts it holds, the format
//! must be exactly [`STORED_FACTS_FORMAT`], the digest must match, every key must be known and
//! present, and every value must pass the same checks as the constructors ([`CaseRef::parse`],
//! [`RuleFacts::new`] or [`RuleFacts::from_code`], [`Machine::mapped`], [`Addresses::new`],
//! [`ModelVerdict::new`]) and [`CaseFacts::check`]. Anything else is refused, never repaired
//! or guessed: an unknown version (`stored_facts_unknown_format`), a bad digest
//! (`stored_facts_digest`), text that is not exactly canonical (`stored_facts_not_canonical`),
//! or a missing, extra or malformed field (`stored_facts_invalid`). A later version of the
//! form gets a new format name; this build refuses it.

use super::ClosingClass;
use super::decide::{confidence, disposition};
use super::facts::{Addresses, Anchor, AnchorBasis, CaseFacts, CaseRef, Fact, Machine, ModelVerdict, RuleFacts};
use crate::error::{CasesError, Result};
use spud_proto::types::verdict::{ConfidenceBand, Disposition};
use spud_proto::types::{Severity, Timestamp};
use spud_proto::{Map, Sha256Hex, Value};

/// The format name of this version of the stored form.
pub const STORED_FACTS_FORMAT: &str = "spudguard.case_facts.v1";
/// Largest stored form accepted or written. Facts within every per-field limit need under
/// 8 KiB, so this is a margin, not a limit anyone reaches.
pub const MAX_STORED_FACTS_BYTES: usize = 16 * 1024;

fn bad() -> CasesError {
    CasesError::rejected("stored_facts_invalid")
}

fn s(v: &str) -> Value {
    Value::from(v)
}

fn opt(v: Option<&str>) -> Value {
    v.map_or(Value::Null, Value::from)
}

fn verdict_value(v: &ModelVerdict) -> Value {
    let mut o = Map::new();
    o.insert("abstained".into(), Value::Bool(v.abstained));
    o.insert("confidence".into(), s(confidence(v.confidence)));
    o.insert("disagrees_with_rule".into(), s(v.disagrees_with_rule.as_str()));
    o.insert("disposition".into(), s(disposition(v.disposition)));
    o.insert("model".into(), s(v.model()));
    o.insert("verdict_id".into(), s(v.verdict_id()));
    Value::Object(o)
}

fn facts_value(f: &CaseFacts) -> Value {
    let mut m = Map::new();
    m.insert("case_id".into(), s(f.case_id.as_str()));
    m.insert("opened_at".into(), f.opened_at.to_value());
    let mut rule = Map::new();
    rule.insert("id".into(), Value::from(i64::from(f.rule.id())));
    rule.insert("code".into(), opt(f.rule.code()));
    rule.insert("level".into(), Value::from(i64::from(f.rule.level())));
    rule.insert("categories".into(), Value::Array(f.rule.categories().iter().map(|c| s(c)).collect()));
    m.insert("rule".into(), Value::Object(rule));
    m.insert("severity".into(), s(f.severity.as_str()));
    m.insert(
        "machine".into(),
        match &f.machine {
            Machine::Unmapped => Value::Null,
            Machine::Mapped { asset_id, protected } => {
                let mut o = Map::new();
                o.insert("asset_id".into(), s(asset_id));
                o.insert("protected".into(), s(protected.as_str()));
                Value::Object(o)
            }
        },
    );
    m.insert("addresses".into(), Value::Array(f.addresses.list().iter().map(|a| s(a)).collect()));
    m.insert("evidence_digest".into(), s(f.evidence_digest.as_str()));
    m.insert("first_appearance".into(), s(f.first_appearance.as_str()));
    m.insert("persistence_change".into(), s(f.persistence_change.as_str()));
    m.insert("never_login_account".into(), s(f.never_login_account.as_str()));
    m.insert("root_shell_without_session".into(), s(f.root_shell_without_session.as_str()));
    m.insert("sensor_problem".into(), s(f.sensor_problem.as_str()));
    m.insert("message_too_long".into(), Value::Bool(f.message_too_long));
    m.insert("reopened_before".into(), Value::Bool(f.reopened_before));
    m.insert("site_binding".into(), opt(f.site_binding.as_deref()));
    m.insert(
        "anchor".into(),
        match &f.anchor {
            None => Value::Null,
            Some(a) => {
                let mut o = Map::new();
                o.insert("case_id".into(), s(a.case_id.as_str()));
                o.insert("closed_at".into(), a.closed_at.to_value());
                o.insert("asset_id".into(), s(&a.asset_id));
                o.insert("rule_id".into(), Value::from(i64::from(a.rule_id)));
                o.insert("rule_code".into(), opt(a.rule_code.as_deref()));
                o.insert("address_key".into(), s(&a.address_key));
                o.insert("severity".into(), s(a.severity.as_str()));
                let mut basis = Map::new();
                match &a.basis {
                    AnchorBasis::ClosedBy(c) => basis.insert("closed_by".into(), s(c.code())),
                    AnchorBasis::ModelReviewed(v) => basis.insert("model_reviewed".into(), verdict_value(v)),
                };
                o.insert("basis".into(), Value::Object(basis));
                o.insert("reopened_or_disagreed".into(), Value::Bool(a.reopened_or_disagreed));
                o.insert("shadow".into(), Value::Bool(a.shadow));
                Value::Object(o)
            }
        },
    );
    m.insert("verdicts".into(), Value::Array(f.verdicts.iter().map(verdict_value).collect()));
    Value::Object(m)
}

/// The limits an anchor's own fields must meet to be stored: its machine id as for
/// [`Machine::mapped`], and its address key a sha256 digest ([`Addresses::key`]).
fn anchor_ok(a: &Anchor) -> bool {
    Machine::mapped(&a.asset_id, Fact::No).is_ok() && Sha256Hex::parse(&a.address_key).is_ok()
}

/// Write the stored form. Malformed facts ([`CaseFacts::check`], or an anchor whose machine
/// id or address key could not be read back) are refused, not stored.
pub fn encode(f: &CaseFacts) -> Result<String> {
    f.check()?;
    if f.anchor.as_ref().is_some_and(|a| !anchor_ok(a)) {
        return Err(bad());
    }
    let facts = facts_value(f);
    let digest = spud_proto::digest::sha256_hex(spud_proto::canonical::to_string(&facts).as_bytes());
    let mut outer = Map::new();
    outer.insert("digest".into(), s(digest.as_str()));
    outer.insert("facts".into(), facts);
    outer.insert("format".into(), s(STORED_FACTS_FORMAT));
    let text = spud_proto::canonical::to_string(&Value::Object(outer));
    if text.len() > MAX_STORED_FACTS_BYTES {
        return Err(CasesError::rejected("stored_facts_too_large"));
    }
    Ok(text)
}

/// An object with exactly these keys, or refused.
fn exact<'a>(v: &'a Value, keys: &[&str]) -> Result<&'a Map> {
    let m = v.as_object().ok_or_else(bad)?;
    if m.len() != keys.len() || keys.iter().any(|k| !m.contains_key(*k)) {
        return Err(bad());
    }
    Ok(m)
}

fn field<'a>(m: &'a Map, k: &str) -> Result<&'a Value> {
    m.get(k).ok_or_else(bad)
}

fn text<'a>(m: &'a Map, k: &str) -> Result<&'a str> {
    field(m, k)?.as_str().ok_or_else(bad)
}

fn opt_text<'a>(m: &'a Map, k: &str) -> Result<Option<&'a str>> {
    match field(m, k)? {
        Value::Null => Ok(None),
        Value::String(t) => Ok(Some(t)),
        _ => Err(bad()),
    }
}

fn flag(m: &Map, k: &str) -> Result<bool> {
    field(m, k)?.as_bool().ok_or_else(bad)
}

fn fact(m: &Map, k: &str) -> Result<Fact> {
    Fact::parse(text(m, k)?).map_err(|_| bad())
}

fn severity(m: &Map, k: &str) -> Result<Severity> {
    Severity::parse(text(m, k)?).ok_or_else(bad)
}

fn time(m: &Map, k: &str) -> Result<Timestamp> {
    Timestamp::from_value(field(m, k)?).map_err(|_| bad())
}

fn texts<'a>(m: &'a Map, k: &str) -> Result<Vec<&'a str>> {
    let a = field(m, k)?.as_array().ok_or_else(bad)?;
    a.iter().map(|v| v.as_str().ok_or_else(bad)).collect()
}

fn verdict(v: &Value) -> Result<ModelVerdict> {
    let m = exact(v, &["abstained", "confidence", "disagrees_with_rule", "disposition", "model", "verdict_id"])?;
    let d = match text(m, "disposition")? {
        "expected_activity" => Disposition::ExpectedActivity,
        "needs_review" => Disposition::NeedsReview,
        "suspicious" => Disposition::Suspicious,
        "insufficient_evidence" => Disposition::InsufficientEvidence,
        _ => return Err(bad()),
    };
    let c = match text(m, "confidence")? {
        "low" => ConfidenceBand::Low,
        "medium" => ConfidenceBand::Medium,
        "high" => ConfidenceBand::High,
        _ => return Err(bad()),
    };
    ModelVerdict::new(text(m, "verdict_id")?, text(m, "model")?, d, c, flag(m, "abstained")?, fact(m, "disagrees_with_rule")?)
        .map_err(|_| bad())
}

fn rule_id(m: &Map, k: &str) -> Result<u32> {
    field(m, k)?.as_i64().and_then(|i| u32::try_from(i).ok()).ok_or_else(bad)
}

fn facts_from(v: &Value) -> Result<CaseFacts> {
    let m = exact(
        v,
        &[
            "addresses",
            "anchor",
            "case_id",
            "evidence_digest",
            "first_appearance",
            "machine",
            "message_too_long",
            "never_login_account",
            "opened_at",
            "persistence_change",
            "reopened_before",
            "root_shell_without_session",
            "rule",
            "sensor_problem",
            "severity",
            "site_binding",
            "verdicts",
        ],
    )?;
    let r = exact(field(m, "rule")?, &["categories", "code", "id", "level"])?;
    let level = field(r, "level")?.as_i64().and_then(|l| u8::try_from(l).ok()).ok_or_else(bad)?;
    let categories = texts(r, "categories")?;
    let rule = match opt_text(r, "code")? {
        None => RuleFacts::new(rule_id(r, "id")?, level, &categories),
        Some(code) if rule_id(r, "id")? == 0 => RuleFacts::from_code(code, level, &categories),
        Some(_) => return Err(bad()),
    }
    .map_err(|_| bad())?;
    let machine = match field(m, "machine")? {
        Value::Null => Machine::Unmapped,
        v => {
            let mm = exact(v, &["asset_id", "protected"])?;
            Machine::mapped(text(mm, "asset_id")?, fact(mm, "protected")?).map_err(|_| bad())?
        }
    };
    let mut f = CaseFacts::new(
        CaseRef::parse(text(m, "case_id")?).map_err(|_| bad())?,
        time(m, "opened_at")?,
        rule,
        severity(m, "severity")?,
        machine,
        Sha256Hex::parse(text(m, "evidence_digest")?).map_err(|_| bad())?,
    );
    f.addresses = Addresses::new(&texts(m, "addresses")?).map_err(|_| bad())?;
    f.first_appearance = fact(m, "first_appearance")?;
    f.persistence_change = fact(m, "persistence_change")?;
    f.never_login_account = fact(m, "never_login_account")?;
    f.root_shell_without_session = fact(m, "root_shell_without_session")?;
    f.sensor_problem = fact(m, "sensor_problem")?;
    f.message_too_long = flag(m, "message_too_long")?;
    f.reopened_before = flag(m, "reopened_before")?;
    f.site_binding = opt_text(m, "site_binding")?.map(str::to_owned);
    f.anchor = match field(m, "anchor")? {
        Value::Null => None,
        v => {
            let a = exact(
                v,
                &[
                    "address_key",
                    "asset_id",
                    "basis",
                    "case_id",
                    "closed_at",
                    "reopened_or_disagreed",
                    "rule_code",
                    "rule_id",
                    "severity",
                    "shadow",
                ],
            )?;
            let basis = field(a, "basis")?.as_object().ok_or_else(bad)?;
            let basis = match (basis.len(), basis.get("closed_by"), basis.get("model_reviewed")) {
                (1, Some(c), None) => {
                    AnchorBasis::ClosedBy(ClosingClass::parse(c.as_str().ok_or_else(bad)?).map_err(|_| bad())?)
                }
                (1, None, Some(v)) => AnchorBasis::ModelReviewed(verdict(v)?),
                _ => return Err(bad()),
            };
            let asset_id = text(a, "asset_id")?;
            let address_key = text(a, "address_key")?;
            let anchor = Anchor {
                case_id: CaseRef::parse(text(a, "case_id")?).map_err(|_| bad())?,
                closed_at: time(a, "closed_at")?,
                asset_id: asset_id.to_owned(),
                rule_id: rule_id(a, "rule_id")?,
                rule_code: opt_text(a, "rule_code")?.map(str::to_owned),
                address_key: address_key.to_owned(),
                severity: severity(a, "severity")?,
                basis,
                reopened_or_disagreed: flag(a, "reopened_or_disagreed")?,
                shadow: flag(a, "shadow")?,
            };
            if !anchor_ok(&anchor) {
                return Err(bad());
            }
            Some(anchor)
        }
    };
    f.verdicts = field(m, "verdicts")?.as_array().ok_or_else(bad)?.iter().map(verdict).collect::<Result<_>>()?;
    f.check().map_err(|_| bad())?;
    Ok(f)
}

/// Read a stored form back (see the module comment for every refusal). The facts returned
/// write back to exactly the same text.
pub fn decode(raw: &str) -> Result<CaseFacts> {
    if raw.len() > MAX_STORED_FACTS_BYTES {
        return Err(CasesError::rejected("stored_facts_too_large"));
    }
    let v = crate::sql::strict_json(raw, &spud_proto::strict::Limits::with_max_bytes(MAX_STORED_FACTS_BYTES))
        .map_err(|_| bad())?;
    if spud_proto::canonical::to_string(&v) != raw {
        return Err(CasesError::rejected("stored_facts_not_canonical"));
    }
    let outer = v.as_object().ok_or_else(bad)?;
    // The format is checked before anything else is read: a later version is refused as such.
    if outer.get("format").and_then(Value::as_str) != Some(STORED_FACTS_FORMAT) {
        return Err(CasesError::rejected("stored_facts_unknown_format"));
    }
    let outer = exact(&v, &["digest", "facts", "format"])?;
    let facts = field(outer, "facts")?;
    let digest = spud_proto::digest::sha256_hex(spud_proto::canonical::to_string(facts).as_bytes());
    if text(outer, "digest")? != digest.as_str() {
        return Err(CasesError::rejected("stored_facts_digest"));
    }
    let f = facts_from(facts)?;
    // Exactly what this build writes for these facts, or refused (for example an address list
    // out of order, or upper-case letters a constructor would have folded).
    if encode(&f)? != raw {
        return Err(CasesError::rejected("stored_facts_not_canonical"));
    }
    Ok(f)
}

impl CaseFacts {
    /// The stored form of these facts ([`encode`]).
    pub fn to_stored(&self) -> Result<String> {
        encode(self)
    }
    /// Facts read back from their stored form ([`decode`]).
    pub fn from_stored(text: &str) -> Result<CaseFacts> {
        decode(text)
    }
}
