//! Useful local read-only commands, with stable coded failures.
use crate::{
    config,
    error::{Result, ensure, rej},
    inventory, receipts,
};
use spud_proto::Value;
use std::path::Path;
pub const HELP: &str = "Rule: a command that changes something prints its plan and changes nothing unless given --apply; one that cannot be undone also needs its target typed back with --confirm <exact name>. --plan is accepted and changes nothing. (install-node/uninstall-node: --dry-run is the default, --execute|--commit|--rollback apply; remediate apply is itself the apply and remediate dry-run its plan.)\nspudctl approval-methods | inventory PATH | config-check FILE | receipts-verify DIRECTORY | receipt-verify FILE | json-check FILE\ncapability-review --input BUNDLE [--policy POLICY] [--baseline EARLIER_BUNDLE] [--receipts DIRECTORY]\nremediate dry-run ROOT PROPOSAL | remediate apply --proposal PROPOSAL --context CONTEXT | remediate verify|recover|rollback ROOT [--apply]\nrelease stage|qualify|promote|rollback|verify|status --config /absolute/spudctl.toml [--source DIR|--release ID|--to ID [--skip qualify,rehearse,smoke --reason TEXT]] [--apply] (default: dry run)\nOrder: release stage, release qualify, release promote. Top-level stage/qualify/promote/rollback/migrate/install/provider/enforce remain refused.\nresources show|set-host|set-sensor|reset-sensor|render-dropin (see spudctl resources --help)\nupdate check|verify|download|apply|status|render-units (see spudctl update --help)\ncase-bundle build|verify (see spudctl case-bundle --help)\nagent-hook eval|scan (see spudctl agent-hook --help)\nrules-test --input /absolute/fixture.ndjson [--site /absolute/site.toml] [--enforce]\npki, site and fleet: see spudctl --help-fleet and rust/crates/spudctl/FLEET.md.";

/// Maximum number of CLI arguments accepted by the binary for each top-level verb.
pub fn arg_limit(first_arg: Option<&str>) -> usize {
    match first_arg {
        Some("resources") => 3 + crate::ops_cli::MAX_ARGS,
        // release rollback --config C --to ID --skip CHECKS --reason TEXT --apply
        Some("release") => 13,
        Some("capability-review") => 9,
        Some("remediate") => 8,
        // update check/verify/download/apply can carry up to ~16 flags/values
        Some("update") => 20,
        Some("install-node" | "uninstall-node") => 16,
        Some("case-bundle" | "agent-hook" | "rules-test") => 12,
        Some(verb) if crate::operator_check::VERBS.contains(&verb) => crate::operator_check::max_args(verb),
        Some("pki" | "site" | "fleet") => 3 + crate::ops_cli::MAX_ARGS,
        _ => 2,
    }
}

pub fn execute(args: &[String]) -> Result<Value> {
    if let [verb, tail @ ..] = args
        && verb == "resources"
    {
        return crate::resources::execute(tail);
    }
    if let [verb, tail @ ..] = args
        && verb == "update"
    {
        return crate::update::execute(tail);
    }
    if let [verb, tail @ ..] = args
        && verb == "case-bundle"
    {
        return crate::case_bundle::execute(tail);
    }
    if let [verb, tail @ ..] = args
        && verb == "agent-hook"
    {
        return crate::rules_test::execute_agent_hook(tail);
    }
    if let [verb, tail @ ..] = args
        && verb == "rules-test"
    {
        return crate::rules_test::execute_rules_test(tail);
    }
    if let [verb, tail @ ..] = args
        && verb == "capability-review"
    {
        return crate::capability_review::execute(tail);
    }
    if args.first().is_some_and(|s| s == "release") {
        return crate::release_cli::execute(args);
    }
    if let [verb, path] = args
        && verb == "release-health-read"
    {
        return crate::release_cli::read_health(Path::new(path));
    }
    if args.first().is_some_and(|s| s == "remediate") {
        return crate::remediation::execute(args);
    }
    if args.first().is_some_and(|s| matches!(s.as_str(), "pki" | "site" | "fleet")) {
        return crate::ops_cli::execute(args);
    }
    if args == ["approval-methods"] {
        let active = spud_execd::config::configured_method().ok();
        return spud_proto::to_value(&spud_response::approval_methods::menu(active))
            .map_err(|_| rej("approval_display_encoding"));
    }

    if args.first().is_some_and(|s| matches!(s.as_str(), "install-node" | "uninstall-node")) {
        return crate::node_install::execute(args);
    }
    ensure(args.len() == 2 && args.iter().all(|s| s.len() <= 4096), "invalid_arguments")?;
    let (command, path) = match args {
        [command, path] => (command.as_str(), Path::new(path)),
        _ => return Err(rej("invalid_arguments")),
    };
    ensure(path.is_absolute(), "absolute_path_required")?;
    match command {
        "inventory" => Ok(inventory::inventory(path, &inventory::InventoryLimits::default_for(true))?.to_value()),
        "config-check" => {
            let loaded = config::Config::load(path)?;
            let _ = loaded;
            Ok(Value::Object(spud_proto::map_of([("status", "valid"), ("execution", "none")])))
        }
        "receipts-verify" => {
            let chain = receipts::verify_dir(path)?;
            Ok(Value::Object(spud_proto::map_of([
                ("status", Value::from("verified")),
                ("records", Value::from(chain.len())),
                ("execution", Value::from("none")),
            ])))
        }
        "receipt-verify" => {
            let e = receipts::verify_file(path, None)?;
            Ok(Value::Object(spud_proto::map_of([
                ("status", Value::from("verified")),
                ("sha256", Value::from(e.digest.as_str())),
                ("execution", Value::from("none")),
            ])))
        }
        "json-check" => {
            let bytes = spud_store::fs::read_private_file_bounded(
                path,
                4 * 1024 * 1024,
                spud_store::fs::ModeRule::ExactlyOwnerRw,
            )?;
            let v = spud_proto::strict::parse(&bytes, &spud_proto::strict::Limits::IMPORT)?;
            let sha = spud_proto::digest::digest_value(&v);
            Ok(Value::Object(spud_proto::map_of([
                ("status", Value::from("valid")),
                ("canonical_sha256", Value::from(sha.as_str())),
                ("execution", Value::from("none")),
            ])))
        }
        "stage" | "qualify" | "promote" | "rollback" | "migrate" | "install" | "provider" | "enforce" => {
            Err(rej("production_operation_not_qualified"))
        }
        _ => Err(rej("unsupported_command")),
    }
}
pub fn main_result(args: &[String]) -> (u8, String) {
    if args.len() == 1 && args.first().is_some_and(|s| s == "--help" || s == "-h") {
        return (0, format!("{HELP}\n{}", crate::operator_check::USAGE));
    }
    if args.len() == 1 && args.first().is_some_and(|s| s == "--help-fleet") {
        return (0, crate::ops_cli::HELP.into());
    }
    if let [verb, tail @ ..] = args
        && crate::operator_check::VERBS.contains(&verb.as_str())
    {
        return crate::operator_check::main_result(verb, tail);
    }
    // A sheet to print, unless JSON is asked for. A refusal is JSON either way.
    if let [top, verb, tail @ ..] = args
        && top == "fleet"
        && verb == "add-sheet"
        && !tail.iter().any(|a| a == "--json")
        && let Ok(sheet) = crate::ops_cli::add_sheet(tail)
    {
        return (0, sheet.render_text());
    }
    match execute(args) {
        Ok(Value::String(text))
            if args.first().is_some_and(|s| {
                matches!(s.as_str(), "resources" | "update" | "case-bundle" | "agent-hook" | "rules-test")
            }) =>
        {
            (0, text)
        }
        Ok(v) => {
            let code = if v.get("status").and_then(Value::as_str) == Some("refused") {
                2
            } else if matches!(v.get("status").and_then(Value::as_str), Some("rolled_back" | "rollback_incomplete")) {
                1
            } else if (args.first().is_some_and(|s| s == "capability-review")
                && v.get("finding_count").and_then(Value::as_u64).is_some_and(|n| n > 0))
                || (args.first().is_some_and(|s| s == "agent-hook")
                    && v.get("decision").and_then(Value::as_str) == Some("block"))
            {
                3
            } else {
                0
            };
            (code, spud_proto::canonical::to_string(&v))
        }
        Err(e) => (
            2,
            spud_proto::canonical::to_string(&Value::Object(spud_proto::map_of([
                ("status", "refused"),
                ("reason", e.code()),
                (
                    "execution",
                    if args.first().is_some_and(|s| s == "remediate")
                        && args.get(1).is_some_and(|s| matches!(s.as_str(), "verify" | "recover" | "rollback"))
                        && args.iter().any(|s| s == "--apply")
                    {
                        "confined_state_may_have_changed"
                    } else {
                        "none"
                    },
                ),
            ]))),
        ),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    #[test]
    fn approval_menu_is_read_only_and_shares_public_table() {
        let v = execute(&["approval-methods".into()]).unwrap();
        let methods = v.get("methods").unwrap().as_array().unwrap();
        assert_eq!(methods.len(), 8);
        let two =
            methods.iter().find(|m| m.get("name").and_then(Value::as_str) == Some("Two codes with approver")).unwrap();
        assert_eq!(two.get("available").and_then(Value::as_bool), Some(true));
        assert_eq!(two.get("grade").and_then(Value::as_str), Some("B-"));
        assert_eq!(
            v.get("methods")
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .filter(|m| m.get("available").and_then(Value::as_bool) == Some(true))
                .count(),
            6
        );
    }
    #[test]
    fn unsupported_production_verbs_fail() {
        for verb in ["stage", "qualify", "promote", "rollback", "install", "enforce"] {
            let (code, out) = main_result(&[verb.into(), "/explicit/fixture".into()]);
            assert_eq!(code, 2);
            assert!(out.contains("production_operation_not_qualified"));
        }
    }
    #[test]
    fn help_lists_release_qualify_and_release_verbs_reach_the_release_parser() {
        assert!(HELP.contains("release stage|qualify|promote"));
        assert!(HELP.starts_with("Rule: a command that changes something prints its plan"));
        assert!(crate::ops_cli::HELP.starts_with("Rule: a command that changes something prints its plan"));
        let (code, out) = main_result(&["release".into(), "qualify".into()]);
        assert_eq!(code, 2);
        assert!(out.contains("invalid_arguments") && !out.contains("unsupported_command"));
    }
    #[test]
    fn json_check_is_strict_and_never_echoes_body() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let p = d.path().join("input.json");
        spud_store::fs::write_private_file_atomic(&p, b"{\"secret_fixture\":1,\"secret_fixture\":2}").unwrap();
        let (code, out) = main_result(&["json-check".into(), p.to_string_lossy().into_owned()]);
        assert_eq!(code, 2);
        assert!(!out.contains("secret_fixture"));
        assert!(out.contains("duplicate_json_key"));
    }
    #[test]
    fn binary_arg_limits_cover_every_multi_arg_subcommand() {
        assert!(arg_limit(Some("update")) >= 16);
        assert!(arg_limit(Some("install-node")) >= 12);
        assert!(arg_limit(Some("uninstall-node")) >= 12);
        assert!(arg_limit(Some("case-bundle")) >= 10);
        assert!(arg_limit(Some("agent-hook")) >= 8);
        assert!(arg_limit(Some("rules-test")) >= 8);
        assert!(arg_limit(Some("release")) >= 13);
        assert!(arg_limit(Some("resources")) >= 10);
        assert_eq!(arg_limit(Some("json-check")), 2);
    }
    proptest! {#[test]fn arguments_never_panic(args in proptest::collection::vec("[a-zA-Z0-9 _.-]{0,30}",0..8)){let _=main_result(&args);}}
}
