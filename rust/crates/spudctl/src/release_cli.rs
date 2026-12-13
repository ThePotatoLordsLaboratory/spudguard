//! Explicit release command dispatch. No host writes before the apply UID gate.
use crate::{config::Config, error::{Result, ensure, rej}, release::{self, Ctx}, release_keys::ReleaseKeys, runner::{Runner, SystemRunner, DryRunRunner}};
use spud_proto::Value;
use std::path::Path;

pub fn read_health(path: &Path) -> Result<Value> {
    let bytes = spud_store::fs::read_private_file_bounded(path, 256 * 1024, spud_store::fs::ModeRule::OwnerOnly)?;
    Ok(spud_proto::strict::parse(&bytes, &spud_proto::strict::Limits::with_max_bytes(256 * 1024))?)
}

pub fn execute(args: &[String]) -> Result<Value> { execute_uid(args, nix::unistd::geteuid().as_raw()) }

fn execute_uid(args: &[String], uid: u32) -> Result<Value> {
    ensure(args.len() <= 13 && args.iter().all(|s| s.len() <= 4096), "invalid_arguments")?;
    let verb = args.get(1).ok_or_else(|| rej("invalid_arguments"))?;
    ensure(matches!(verb.as_str(), "stage" | "qualify" | "promote" | "rollback" | "verify" | "status"), "unsupported_command")?;
    let mut config = None;
    let mut operand = None;
    let mut apply = false;
    let mut skip = None;
    let mut reason = None;
    let mut it = args.iter().skip(2);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--apply" if !apply => apply = true,
            "--config" if config.is_none() => config = Some(it.next().ok_or_else(|| rej("invalid_arguments"))?),
            "--source" if verb == "stage" && operand.is_none() => operand = Some(it.next().ok_or_else(|| rej("invalid_arguments"))?),
            "--release" if matches!(verb.as_str(), "qualify" | "promote" | "verify") && operand.is_none() => operand = Some(it.next().ok_or_else(|| rej("invalid_arguments"))?),
            "--to" if verb == "rollback" && operand.is_none() => operand = Some(it.next().ok_or_else(|| rej("invalid_arguments"))?),
            "--skip" if verb == "rollback" && skip.is_none() => skip = Some(it.next().ok_or_else(|| rej("invalid_arguments"))?.as_str()),
            "--reason" if verb == "rollback" && reason.is_none() => reason = Some(it.next().ok_or_else(|| rej("invalid_arguments"))?.as_str()),
            _ => return Err(rej("invalid_arguments")),
        }
    }
    let checks = release::RollbackChecks::parse(skip, reason)?;
    ensure(!apply || uid == 0, "release_apply_requires_root")?;
    let path = Path::new(config.ok_or_else(|| rej("invalid_arguments"))?);
    ensure(path.is_absolute(), "absolute_path_required")?;
    if matches!(verb.as_str(), "stage" | "qualify" | "promote") { ensure(operand.is_some(), "invalid_arguments")?; }
    if verb == "stage" { ensure(operand.is_some_and(|p| Path::new(p).is_absolute()), "absolute_path_required")?; }
    let loaded = Config::load(path)?;
    let keys = ReleaseKeys::new(&loaded.config.trusted_release_signers)?;
    if apply && !matches!(verb.as_str(), "status" | "verify") {
        match dispatch(&loaded, &keys, &mut SystemRunner::new(), verb, operand.map(String::as_str), &checks) {
            Ok(v) => Ok(v),
            Err(e) => Ok(Value::Object(spud_proto::map_of([
                ("status", "refused"), ("reason", e.code()), ("execution", "failed_state_unknown"),
            ]))),
        }
    }
    else { dispatch(&loaded, &keys, &mut DryRunRunner::new(SystemRunner::new()), verb, operand.map(String::as_str), &checks) }
}

fn dispatch<R: Runner>(loaded: &crate::config::Loaded, keys: &ReleaseKeys, runner: &mut R, verb: &str, operand: Option<&str>, checks: &release::RollbackChecks) -> Result<Value> {
    let mut ctx = Ctx::new(&loaded.config, &loaded.sha256, runner)?;
    if !keys.is_empty() { ctx.set_release_verifier(keys); }
    if matches!(verb,"promote"|"rollback") && !loaded.config.host_release_approval() && keys.is_empty() {
        let mut d = ctx.draft(if verb=="promote" {"promote"} else {"rollback"}, &[]);
        d.set("approval_mode","unconfigured");
        release::fail(&mut d,spud_proto::types::ReceiptResult::Refused,"release_verifier_missing");
        let out = ctx.finish(d)?;
        return Ok(Value::Object(spud_proto::map_of([
            ("status",Value::from("refused")),("reason",Value::from("release_verifier_missing")),
            ("execution",Value::from(if out.dry_run {"dry_run"} else {"none"})),("details",Value::Object(out.draft.details)),
        ])));
    }
    let outcome = match verb {
        "stage" => release::stage(&mut ctx, Path::new(operand.ok_or_else(|| rej("invalid_arguments"))?))?,
        "qualify" => crate::qualify::qualify(&mut ctx, operand.ok_or_else(|| rej("invalid_arguments"))?)?,
        "promote" => release::promote(&mut ctx, operand.ok_or_else(|| rej("invalid_arguments"))?)?,
        "rollback" => release::rollback_with(&mut ctx, operand, checks)?,
        "verify" => {
            let mut v = release::verify(&mut ctx, operand)?;
            if let Value::Object(ref mut m) = v {
                let ok = m.get("intact").and_then(Value::as_bool) == Some(true);
                m.insert("status".into(), Value::from(if ok { "verified" } else { "refused" }));
                if !ok { m.insert("reason".into(), m.get("code").cloned().unwrap_or(Value::from("release_drift"))); }
                m.insert("execution".into(), Value::from("none"));
            }
            return Ok(v);
        }
        "status" => {
            let target = ctx.runner.read_link(&loaded.config.paths.current_link)?;
            return Ok(Value::Object(spud_proto::map_of([
                ("status", Value::from("ok")), ("execution", Value::from("none")),
                ("current", target.map_or(Value::Null, |p| Value::from(p.to_string_lossy().into_owned()))),
                ("receipts", Value::from(ctx.chain.len())),
            ])));
        }
        _ => return Err(rej("unsupported_command")),
    };
    let d = &outcome.draft;
    let restored = d.details.get("restored").and_then(Value::as_bool);
    let execution = if outcome.dry_run { "dry_run" } else if restored == Some(true) { "rolled_back" }
        else if restored == Some(false) { "failed_state_unknown" } else if outcome.ok() { "applied" }
        else if d.result == spud_proto::types::ReceiptResult::Refused { "none" } else { "failed_state_unknown" };
    Ok(Value::Object(spud_proto::map_of([
        ("status", Value::from(if outcome.ok() { "ok" } else { "refused" })),
        ("reason", Value::from(d.reason)), ("execution", Value::from(execution)),
        ("details", Value::Object(d.details.clone())),
    ])))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unconfigured_approval_refuses_with_receipt_before_any_unit_job() {
        use std::os::unix::fs::PermissionsExt;
        let root=tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let mut cfg=Config::default(); cfg.paths.state_dir=root.path().join("state");
        let loaded=crate::config::Loaded {config:cfg,sha256:"fixture".into(),path:root.path().join("config")};
        let mut runner=crate::sim::FakeRunner::new();
        for verb in ["promote","rollback"] {
            let out=dispatch(&loaded,&ReleaseKeys::new(&[]).unwrap(),&mut runner,verb,Some(&"0".repeat(64)),&release::RollbackChecks::default()).unwrap();
            assert_eq!(out.get("reason").and_then(Value::as_str),Some("release_verifier_missing"));
            assert!(runner.log_matching("stop ").is_empty());
        }
        assert_eq!(crate::receipts::verify_dir(&loaded.config.paths.state_dir.join("receipts")).unwrap().len(),2);
    }
    #[test]
    fn apply_requires_root_before_config_is_read() {
        for verb in ["promote", "qualify"] {
            let args = ["release", verb, "--config", "/absent", "--release", "bad", "--apply"].map(String::from);
            assert_eq!(execute_uid(&args, 1000).unwrap_err().code(), "release_apply_requires_root");
        }
        let args = ["release", "qualify", "--config", "/absent"].map(String::from);
        assert_eq!(execute_uid(&args, 0).unwrap_err().code(), "invalid_arguments");
        // A skipped rollback check needs a recorded reason, and only rollback takes one.
        let args = ["release", "rollback", "--config", "/absent", "--to", "x", "--skip", "rehearse"].map(String::from);
        assert_eq!(execute_uid(&args, 0).unwrap_err().code(), "rollback_skip_reason_required");
        let args = ["release", "promote", "--config", "/absent", "--release", "x", "--skip", "rehearse", "--reason", "r"].map(String::from);
        assert_eq!(execute_uid(&args, 0).unwrap_err().code(), "invalid_arguments");
    }
    #[test]
    fn every_verb_dry_run_leaves_files_and_units_untouched() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.paths.state_dir = root.path().join("state");
        cfg.paths.releases_dir = root.path().join("releases");
        cfg.paths.current_link = root.path().join("current");
        let source = root.path().join("source");
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("program"), b"fixture").unwrap();
        let id = crate::inventory::inventory(&source, &crate::inventory::InventoryLimits::default_for(false)).unwrap().digest();
        let loaded = crate::config::Loaded { config: cfg, sha256: "fixture".into(), path: root.path().join("config") };
        for verb in ["stage", "qualify", "promote", "rollback", "verify", "status"] {
            let mut r = DryRunRunner::new(crate::sim::FakeRunner::new());
            let operand = match verb { "stage" => Some(source.to_str().unwrap()), "qualify" | "promote" | "verify" => Some(id.as_str()), _ => None };
            let v = dispatch(&loaded, &ReleaseKeys::new(&[]).unwrap(), &mut r, verb, operand, &release::RollbackChecks::default()).unwrap();
            assert!(v.get("status").is_some());
            assert!(!loaded.config.paths.state_dir.exists());
            assert!(!loaded.config.paths.releases_dir.exists());
            assert!(!loaded.config.paths.current_link.exists());
            assert_eq!(std::fs::read(source.join("program")).unwrap(), b"fixture");
        }
    }
}
