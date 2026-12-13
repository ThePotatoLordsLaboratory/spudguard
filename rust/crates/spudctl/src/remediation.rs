//! Confined operator driver. Runtime authority is injected by the executor,
//! never deserialized from command input. No host or network commands are run.
use crate::error::{Result, ensure, rej};
use spud_proto::{Value, types::ActionManifest};
use spud_remediate::{
    confined::Confined,
    execution::{self, Admission, Host},
    policy::{PolicyConfig, PolicyInput},
    proposal::RemediationProposal,
};
use spud_response::{admission, approval::Approval};
use std::path::Path;
#[path = "remediation_context.rs"]
mod context;

/// Real admission bridge; a fresh call consumes the executor's durable nonce.
/// The Context must carry executor-owned trust, live identity and NonceJournal.
/// A retained Admitted object or serialized approval bit cannot construct this bridge.
pub struct ResponseAdmission<'a, 'ctx> {
    pub raw: &'a [u8],
    pub approval: &'a Approval,
    pub context: &'a mut admission::Context<'ctx>,
}
impl Admission for ResponseAdmission<'_, '_> {
    fn admit(&mut self) -> execution::Result<ActionManifest> {
        admission::admit(self.raw, self.approval, self.context).map(|a| a.manifest().clone())
    }
}
/// Executor entry point for an authorized confined apply. PolicyInput is a
/// trusted local observation boundary, not a command-file schema.
pub fn apply(
    root: &Path,
    cfg: &PolicyConfig,
    input: PolicyInput<'_>,
    authority: &mut ResponseAdmission<'_, '_>,
) -> Result<Value> {
    let mut host = Confined::open(root)?;
    execution::apply(&mut host, cfg, input, authority)?;
    status("applied")
}
fn status(s: &str) -> Result<Value> {
    Ok(Value::Object(spud_proto::map_of([("status", s), ("scope", "confined_stopped_tree")])))
}
/// Standalone commands have no executor trust provider. `remediate apply` without a
/// context fails closed; with `--context` it takes the registry, policy, test key and
/// starting caps from that caller-owned file, so it authorises itself for a stopped tree the
/// caller owns (see `remediation_context.rs`). Callers integrating a qualified executor use
/// `apply` above. Inspecting a proposal does not certify policy, preservation, rehearsal or
/// owner approval.
pub fn execute(args: &[String]) -> Result<Value> {
    if let [command, operation, proposal_flag, proposal, context_flag, context] = args
        && command == "remediate"
        && operation == "apply"
        && proposal_flag == "--proposal"
        && context_flag == "--context"
    {
        return context::execute(Path::new(proposal), Path::new(context));
    }
    if args.get(1).is_some_and(|a| a == "apply") {
        return Err(rej("remediation_executor_context_required"));
    }
    let [command, operation, root, rest @ ..] = args else {
        return Err(rej("invalid_arguments"));
    };
    ensure(command == "remediate" && args.iter().all(|s| s.len() <= 4096), "invalid_arguments")?;
    let root = Path::new(root);
    ensure(root.is_absolute(), "absolute_path_required")?;
    match (operation.as_str(), rest) {
        ("dry-run", [proposal]) => {
            let raw = spud_store::fs::read_private_file_bounded(
                Path::new(proposal),
                4 * 1024 * 1024,
                spud_store::fs::ModeRule::ExactlyOwnerRw,
            )?;
            let p: RemediationProposal = spud_proto::from_slice(&raw, &spud_proto::strict::Limits::IMPORT)?;
            p.validate_shape()?;
            let mut host = Confined::inspect(root)?;
            let mut steps = Vec::new();
            for action in &p.actions {
                let typed = spud_remediate::catalogue::TypedAction::from_params(action.verb, &action.params)?;
                spud_remediate::file_binding::check(action, &p.fact_set()?)?;
                let tasks = if matches!(
                    action.file_binding,
                    Some(
                        spud_proto::types::remediation::FileBinding::RemoveAuthorizedKey { .. }
                            | spud_proto::types::remediation::FileBinding::Config { .. }
                            | spud_proto::types::remediation::FileBinding::DisableUnit { .. }
                            | spud_proto::types::remediation::FileBinding::LockLocalAccount { .. }
                    )
                ) {
                    Vec::new()
                } else {
                    execution::human_tasks(std::slice::from_ref(&typed))
                };
                let (preserved, precondition) = if let Some(
                    binding @ (spud_proto::types::remediation::FileBinding::RemoveAuthorizedKey { .. }
                    | spud_proto::types::remediation::FileBinding::Config { .. }
                    | spud_proto::types::remediation::FileBinding::DisableUnit { .. }
                    | spud_proto::types::remediation::FileBinding::LockLocalAccount { .. }),
                ) = &action.file_binding
                {
                    let code = match spud_remediate::file_binding::prepare(&mut host, binding) {
                        Ok(_) => "matched",
                        Err(e) => e.code(),
                    };
                    ("original_inode_bytes_and_metadata_before_effect", code)
                } else {
                    match &typed {
                        spud_remediate::catalogue::TypedAction::RemoveFile { path, sha256, device, inode } => {
                            let code = match host.read(path) {
                                Ok(Some(o))
                                    if o.device == *device
                                        && o.inode == *inode
                                        && spud_proto::digest::sha256_hex(&o.bytes) == *sha256 =>
                                {
                                    "matched"
                                }
                                Ok(Some(_)) => "precondition_changed",
                                Ok(None) => "precondition_missing",
                                Err(e) => e.code(),
                            };
                            ("original_inode_bytes_and_metadata_before_effect", code)
                        }
                        _ => ("no_file_effect", "not_checked"),
                    }
                };
                steps.push(Value::Object(spud_proto::map_of([
                    ("verb", Value::from(action.verb.spec().name)),
                    ("preserved", Value::from(preserved)),
                    ("precondition", Value::from(precondition)),
                    ("human_tasks", Value::Array(tasks.into_iter().map(Value::from).collect())),
                ])));
            }
            Ok(Value::Object(spud_proto::map_of([
                ("status", Value::from("inspection_only")),
                ("authority", Value::from("not_admitted")),
                ("policy", Value::from("executor_context_required")),
                ("steps", Value::Array(steps)),
                ("proposal_human_tasks", spud_proto::to_value(&p.human_tasks)?),
            ])))
        }
        ("apply", _) => Err(rej("remediation_executor_context_required")),
        ("verify" | "recover" | "rollback", []) => {
            // Each may change the tree (a failed verify rolls back), so without --apply
            // only the plan: what would run on which journal. Nothing is created or locked.
            let mut host = Confined::inspect(root)?;
            let phase = execution::Host::load(&mut host)?.map(|j| match j.phase {
                execution::Phase::Prepared => "prepared",
                execution::Phase::Applying => "applying",
                execution::Phase::Applied => "applied",
                execution::Phase::Undoing => "undoing",
                execution::Phase::RolledBack => "rolled_back",
            });
            Ok(Value::Object(spud_proto::map_of([
                ("status", Value::from("plan")),
                ("execution", Value::from("none")),
                ("operation", Value::from(operation.as_str())),
                ("scope", Value::from("confined_stopped_tree")),
                ("journal_phase", phase.map_or(Value::Null, Value::from)),
                ("apply_with", Value::from("--apply")),
            ])))
        }
        ("verify" | "recover" | "rollback", [flag]) if flag == "--apply" => {
            let mut host = Confined::open(root)?;
            match operation.as_str() {
                "verify" => execution::verify(&mut host)?,
                "recover" => execution::recover(&mut host)?,
                "rollback" => execution::rollback(&mut host)?,
                _ => return Err(rej("invalid_arguments")),
            }
            status(operation)
        }
        _ => Err(rej("invalid_arguments")),
    }
}

#[cfg(test)]
#[path = "remediation_tests.rs"]
mod tests;
