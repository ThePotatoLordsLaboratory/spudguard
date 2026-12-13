//! Deterministic candidates compiled from validated facts, never model-authored text.
use crate::{
    catalogue::{ParamKind, Params, Verb},
    facts::{FactBody, FactSet},
    proposal::{Action, ActionId, Binding, EvidenceRef},
};
use serde::{Deserialize, Serialize};
use spud_proto::Rejected;
use std::collections::BTreeMap;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleRole {
    Subject,
    Observer,
    Unknown,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleFamily {
    Persistence,
    Privilege,
    Exec,
    Network,
    Unknown,
}
pub fn family(id: &str) -> RuleFamily {
    match id {
        "pb.persistence.v1" => RuleFamily::Persistence,
        "pb.privilege.v1" => RuleFamily::Privilege,
        "pb.exec.v1" => RuleFamily::Exec,
        "pb.network.v1" => RuleFamily::Network,
        _ => RuleFamily::Unknown,
    }
}
/// Narrow baseline: inert implicated regular-file candidates only. Other fact families
/// remain owner runbooks rather than guessing a destructive recipe.
pub fn candidates(
    family: RuleFamily,
    role: RuleRole,
    facts: &FactSet,
    primary: spud_proto::types::EventId,
) -> Result<Vec<Action>, Rejected> {
    if role != RuleRole::Subject {
        return Err(Rejected::new("observer_not_subject"));
    }
    if !matches!(family, RuleFamily::Persistence | RuleFamily::Privilege) {
        return Ok(Vec::new());
    }
    if !crate::threat::classify(family, facts).allows_in_place() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for f in facts.iter().filter(|f| f.implicated) {
        if !matches!(&f.body, FactBody::FileObject(file) if file.is_regular()) {
            continue;
        }
        let verb = Verb::RemoveFile;
        let mut params = Params::new();
        let mut bindings = BTreeMap::new();
        for p in verb.spec().params {
            if let ParamKind::Bound(_) = p.kind {
                params.insert(p.name.into(), f.field(p.name).ok_or(Rejected::new("fact_field_missing"))?);
                bindings.insert(p.name.into(), Binding::new(f.alias, p.name)?);
            }
        }
        if let Some(path) = params.get("path").and_then(|p| p.as_str())
            && crate::paths::check_path(verb, path, None).is_err()
        {
            continue;
        }
        if out.len() >= 5 {
            return Err(Rejected::new("action_budget"));
        }
        out.push(Action {
            id: ActionId::new((out.len() + 1) as u16)?,
            verb,
            required: true,
            params,
            bindings,
            evidence: vec![EvidenceRef::Event(primary.clone()), EvidenceRef::Fact(f.alias)],
            file_binding: None,
            rehearsable: true,
            postcondition: verb.spec().postcondition.into(),
        });
    }
    Ok(out)
}
