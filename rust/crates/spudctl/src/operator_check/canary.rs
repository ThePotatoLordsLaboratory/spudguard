//! `canary-check`: would a sensor accept this configuration's `[canary]` section
//! ([`spud_agent::canary`])?
//!
//! The sensor's own parser decides. It is pure: no honeyfile is opened or even looked up, and
//! no decoy port is bound. Whether each honeyfile on the machine is in safe custody is checked
//! there, when the sensor arms it.

use super::{Answer, unreadable};
use crate::error::{Result, rej};
use crate::ops_cli::parse;
use spud_agent::AgentError;
use spud_agent::canary::{
    CanaryConfig, MAX_DECOYS, MAX_EXCLUSIONS, MAX_HONEYFILES, MAX_KNOWN_PEERS, decoy::bind_address,
};
use spud_agent::supervisor::ConfigFile;
use spud_proto::{Value, canonical, map_of};

pub(super) const REPORT_SCHEMA: &str = "spudguard.canary-check.v1";

/// Where a decoy port is offered, without naming the address.
fn scope(bind: &str) -> Result<&'static str> {
    let addr = bind_address(bind).map_err(|e| rej(e.code()))?;
    Ok(if addr.ip().is_loopback() { "loopback" } else { "internal" })
}

pub(super) fn check(args: &[String]) -> Result<Answer> {
    let o = parse(args, &["config"], &["json"])?;
    let file = ConfigFile::parse(&o.path("config")?).map_err(|e| match e {
        AgentError::Store(e) => unreadable(e),
        e => rej(e.code()),
    })?;
    let (state, plain) = match &file.canary {
        None => ("absent", "no [canary] section; nothing would run"),
        Some(c) if !c.enabled => ("disabled", "[canary] is present and switched off; nothing would run"),
        Some(c) if !c.active() => ("enabled_empty", "[canary] is switched on and names no canary; nothing would run"),
        Some(_) => ("enabled", "[canary] is switched on"),
    };
    let none = CanaryConfig::default();
    let c = file.canary.as_ref().unwrap_or(&none);
    let decoys = c.decoys.iter().map(|d| Ok((d, scope(&d.bind)?))).collect::<Result<Vec<_>>>()?;
    let counts = [
        ("honeyfiles", c.honeyfiles.len(), MAX_HONEYFILES),
        ("exclusions", c.exclusions.len(), MAX_EXCLUSIONS),
        ("decoys", c.decoys.len(), MAX_DECOYS),
        ("known_peers", c.known_peers.len(), MAX_KNOWN_PEERS),
    ];
    let named = |id: &str, label: &str| map_of([("id", id), ("label", label)]);
    let json = Value::Object(map_of([
        ("schema", Value::from(REPORT_SCHEMA)),
        ("status", Value::from("valid")),
        ("execution", Value::from("none")),
        ("read_only", Value::from(true)),
        ("honeyfiles_opened", Value::from(false)),
        ("sockets_bound", Value::from(false)),
        ("canary", Value::from(state)),
        ("would_run", Value::from(c.active())),
        ("config_sha256", Value::from(file.config.config_sha256.as_str())),
        (
            "counts",
            Value::Object(map_of(counts.map(|(what, n, max)| {
                (what, Value::Object(map_of([("configured", Value::from(n)), ("limit", Value::from(max))])))
            }))),
        ),
        ("honeyfiles", Value::Array(c.honeyfiles.iter().map(|h| Value::Object(named(&h.id, &h.label))).collect())),
        (
            "decoys",
            Value::Array(
                decoys
                    .iter()
                    .map(|(d, scope)| {
                        let mut m = named(&d.id, &d.label);
                        m.insert("bind_scope".into(), Value::from(*scope));
                        Value::Object(m)
                    })
                    .collect(),
            ),
        ),
        (
            "not_checked",
            Value::Array(vec![
                Value::from("honeyfile_custody_on_the_machine"),
                Value::from("decoy_port_availability"),
                Value::from("sensor_sources"),
            ]),
        ),
    ]));

    let mut text = format!("CANARY: VALID, {}\n{plain}\n", state.to_uppercase().replace('_', " "));
    for (what, n, max) in counts {
        text.push_str(&format!("  {}: {n} of at most {max}\n", what.replace('_', " ")));
    }
    for h in &c.honeyfiles {
        text.push_str(&format!("  honeyfile {} ({})\n", h.id, h.label));
    }
    for (d, scope) in &decoys {
        text.push_str(&format!("  decoy {} ({}): {scope} address\n", d.id, d.label));
    }
    text.push_str(
        "Not checked: each honeyfile's custody on the machine, whether a port is free, and the sensor's sources.\n",
    );
    text.push_str("Offline check: no honeyfile was opened and no port was bound.");
    Ok(Answer { code: 0, json: canonical::to_string(&json), text })
}

/// What a refusal means, for the codes this command is about.
pub(super) fn explain(code: &str) -> Option<&'static str> {
    Some(match code {
        "canary_config" => "The [canary] section has an unknown, missing or wrongly typed member.",
        "canary_limit" => "Too many entries: at most 32 honeyfiles, 16 exclusions, 8 decoys and 16 known peers.",
        "canary_id" => {
            "A canary id or label is empty, too long, repeated, or has characters other than letters, digits, '_' and '-'."
        }
        "canary_audit_key" => "The audit key is malformed, or a secret watch already uses it.",
        "canary_path" => {
            "A honeyfile path is not absolute and plain, is repeated, has '..', or is in a protected place: system programs, credentials or settings, or SpudGuard's own files."
        }
        "canary_exclusion" => {
            "An exclusion names no program, or one in a folder anyone may write to, or a folder that is too broad."
        }
        "canary_decoy_bind" => {
            "A decoy must listen on an explicit loopback or internal address and a port of 1024 or above, once each: never a wildcard, public or link-local address."
        }
        "canary_decoy_multihomed" => "Decoys beyond loopback must all be on one address.",
        "canary_known_peer" => "A known peer is not an internal address, or is repeated.",
        "supervisor_config" => "This is not a valid sensor configuration, so its [canary] section was not judged.",
        _ => return None,
    })
}
