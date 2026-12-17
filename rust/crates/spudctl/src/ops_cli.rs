//! Argument parsing for `spudctl pki`, `spudctl site` and `spudctl fleet`. Options
//! are `--name value` pairs and a few flags; anything unknown or repeated is refused
//! before any file is read.
use crate::error::{Result, ensure, rej};
use crate::fleet::{ByList, Fleet};
use crate::fleet_list::FleetList;
use crate::pki::{self, Authority, Kind, obj};
use crate::receipts::{Draft, ReceiptStore};
use crate::sensor_wizard::{self, SensorArch, SensorEnrollmentSheet, SensorWizardInput};
use crate::site_edit;
use spud_proto::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const HELP: &str = "Rule: a command that changes something prints its plan and changes nothing unless given --apply; one that cannot be undone (fleet remove, pki renew --authority) also needs its target typed back with --confirm <exact name>. --plan is still accepted and changes nothing.\n\
spudctl pki init --dir D --name N [--apply] | pki issue --dir D --name N --kind gateway|device [--server-name S] --request FILE [--apply]\n\
pki renew --dir D --name N [--apply] | pki renew --dir D --authority [--apply --confirm AUTHORITY_NAME] | pki status --dir D [--out FILE]\n\
spudctl site device add --site F --device ID --agent-id N --name S --receipts DIR [--apply] | site device remove --site F --device ID --receipts DIR [--apply] | site device list --site F\n\
site binding add --site F --kind session|admin_ssh|admin_sudo|audit_host|service_sudo --from FILE --receipts DIR [--apply] | site binding remove --site F --kind K --index N --sha256 D --receipts DIR [--apply] | site binding list --site F\n\
spudctl fleet plan --list F [--machine M] | fleet add|upgrade --list F --machine M [--announced] [--apply-firewall] [--apply] | fleet enrol|renew --list F --machine M [--apply] | fleet status --list F [--machine M] | fleet remove --list F --machine M [--revoke] [--purge] [--apply --confirm M] | fleet accept-address --list F --machine M --address A [--apply]\n\
spudctl fleet add-sheet --arch x86_64|aarch64 --hostname H --gateway-host H --gateway-port N --gateway-cert-sha256 D --version V [--tarball-sha256 D] [--json] (prints the steps for a new sensor; changes nothing)";

/// Most arguments any of these commands takes.
pub const MAX_ARGS: usize = 16;

pub(crate) struct Opts {
    values: BTreeMap<String, String>,
    flags: Vec<String>,
}

pub(crate) fn parse(args: &[String], values: &[&str], flags: &[&str]) -> Result<Opts> {
    parse_bounded(args, values, flags, MAX_ARGS)
}

pub(crate) fn parse_bounded(args: &[String], values: &[&str], flags: &[&str], max_args: usize) -> Result<Opts> {
    ensure(args.len() <= max_args, "invalid_arguments")?;
    let mut o = Opts { values: BTreeMap::new(), flags: Vec::new() };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let name = a.strip_prefix("--").ok_or(rej("invalid_arguments"))?;
        if flags.contains(&name) {
            ensure(!o.flags.iter().any(|f| f == name), "invalid_arguments")?;
            o.flags.push(name.to_owned());
        } else if values.contains(&name) {
            let v = it.next().ok_or(rej("invalid_arguments"))?;
            ensure(!v.is_empty() && v.len() <= 4096 && !v.contains('\0'), "invalid_arguments")?;
            ensure(o.values.insert(name.to_owned(), v.clone()).is_none(), "invalid_arguments")?;
        } else {
            return Err(rej("invalid_arguments"));
        }
    }
    Ok(o)
}

impl Opts {
    fn get(&self, k: &str) -> Result<&str> {
        self.values.get(k).map(String::as_str).ok_or(rej("invalid_arguments"))
    }
    pub(crate) fn opt(&self, k: &str) -> Option<&str> {
        self.values.get(k).map(String::as_str)
    }
    pub(crate) fn path(&self, k: &str) -> Result<PathBuf> {
        let p = PathBuf::from(self.get(k)?);
        ensure(p.is_absolute(), "absolute_path_required")?;
        Ok(p)
    }
    pub(crate) fn flag(&self, k: &str) -> bool {
        self.flags.iter().any(|f| f == k)
    }
}

/// Apply or only plan? `--apply` applies. No flag, or `--plan` (kept as an alias that
/// changes nothing), prints the plan. Both together are refused.
pub(crate) fn wants_apply(o: &Opts) -> Result<bool> {
    ensure(!(o.flag("apply") && o.flag("plan")), "invalid_arguments")?;
    Ok(o.flag("apply"))
}

/// A change that cannot be undone needs its target typed back: `--confirm <exact name>`.
/// Required when applying; when given with a plan it must still match.
fn check_confirm(o: &Opts, target: &str, apply: bool) -> Result<()> {
    match o.opt("confirm") {
        None if apply => Err(rej("confirm_required")),
        None => Ok(()),
        Some(c) if c == target => Ok(()),
        Some(_) => Err(rej("confirm_mismatch")),
    }
}

/// Add `apply_with` (the flags that would apply this plan) and `execution: none` to a plan.
fn mark_plan(mut v: Value, apply_with: &str) -> Value {
    if let Value::Object(m) = &mut v {
        m.insert("apply_with".into(), Value::from(apply_with));
        m.entry("execution".to_owned()).or_insert_with(|| Value::from("none"));
    }
    v
}

fn read_small(path: &Path, max: u64) -> Result<String> {
    let (b, _) = spud_store::fs::read_trusted_config(path, max).map_err(|_| rej("input_unreadable"))?;
    String::from_utf8(b).map_err(|_| rej("input_encoding"))
}

pub fn execute(args: &[String]) -> Result<Value> {
    match args {
        [top, rest @ ..] if top == "pki" => pki_cmd(rest),
        [top, rest @ ..] if top == "site" => site_cmd(rest),
        [top, rest @ ..] if top == "fleet" => fleet_cmd(rest),
        _ => Err(rej("unsupported_command")),
    }
}

fn pki_cmd(args: &[String]) -> Result<Value> {
    let (verb, rest) = args.split_first().ok_or(rej("invalid_arguments"))?;
    let now = pki::now_unix();
    match verb.as_str() {
        "init" => {
            let o = parse(rest, &["dir", "name"], &["plan", "apply"])?;
            let dir = o.path("dir")?;
            if wants_apply(&o)? { pki::init(&dir, o.get("name")?, now) } else { Ok(mark_plan(pki::init_plan(&dir, o.get("name")?)?, "--apply")) }
        }
        "issue" => {
            let o = parse(rest, &["dir", "name", "kind", "server-name", "request"], &["plan", "apply"])?;
            let apply = wants_apply(&o)?;
            let a = Authority::open(&o.path("dir")?)?;
            let req = read_small(&o.path("request")?, 16 * 1024)?;
            let i = a.issue(o.get("name")?, Kind::parse(o.get("kind")?)?, o.opt("server-name"), &req, now, apply)?;
            let mut v = pki::describe(&i);
            if let Value::Object(m) = &mut v {
                m.insert("status".into(), Value::from(if apply { "ok" } else { "plan" }));
                m.insert("certificate_pem".into(), Value::from(i.pem.as_str()));
                m.insert("authority_pem".into(), Value::from(a.ca_pem.as_str()));
            }
            Ok(if apply { v } else { mark_plan(v, "--apply") })
        }
        "renew" => {
            let o = parse(rest, &["dir", "name", "confirm"], &["plan", "apply", "authority"])?;
            let apply = wants_apply(&o)?;
            let a = Authority::open(&o.path("dir")?)?;
            let status = Value::from(if apply { "renewed" } else { "plan" });
            if o.flag("authority") {
                ensure(o.opt("name").is_none(), "invalid_arguments")?;
                // Every gateway's and agent's ca_file must then be replaced: not undone here.
                check_confirm(&o, &a.record.name, apply)?;
                let (pem, reload) = a.renew_authority(now, apply)?;
                let v = obj([("status", status), ("authority_pem", Value::from(pem)), ("reload", Value::from(reload.into_iter().map(Value::from).collect::<Vec<_>>()))]);
                return Ok(if apply { v } else { mark_plan(v, &format!("--apply --confirm {}", a.record.name)) });
            }
            ensure(o.opt("confirm").is_none(), "invalid_arguments")?;
            let (i, reload) = a.renew(o.get("name")?, now, apply)?;
            let v = obj([
                ("status", status),
                ("certificate", pki::describe(&i)),
                ("certificate_pem", Value::from(i.pem.as_str())),
                ("reload", Value::from(reload.into_iter().map(Value::from).collect::<Vec<_>>())),
            ]);
            Ok(if apply { v } else { mark_plan(v, "--apply") })
        }
        "status" => {
            let o = parse(rest, &["dir", "out"], &[])?;
            let a = Authority::open(&o.path("dir")?)?;
            let s = a.status(now)?;
            if o.opt("out").is_some() {
                spud_store::fs::write_private_file_atomic(&o.path("out")?, spud_proto::canonical::to_string(&s).as_bytes())?;
            }
            Ok(s)
        }
        _ => Err(rej("unsupported_command")),
    }
}

fn site_receipt(dir: &Path, kind: &'static str, site: &Path, change: &site_edit::Change, copy: &Path) -> Result<()> {
    let store = ReceiptStore::open_or_create(dir)?;
    let mut d = Draft::new(kind, spud_proto::digest::sha256_hex(change.render().as_bytes()));
    d.set("site", Value::from(site.to_string_lossy().into_owned()));
    d.set("dated_copy", Value::from(copy.to_string_lossy().into_owned()));
    #[allow(clippy::cast_precision_loss)]
    store.append(&d, pki::now_unix() as f64)?;
    Ok(())
}

fn finish_site_edit(o: &Opts, read: &site_edit::SiteFile, change: &site_edit::Change, label: &str, kind: &'static str) -> Result<Value> {
    let candidate = change.apply(&read.text)?;
    if site_edit::validate(&candidate).is_err() {
        return Ok(obj([
            ("status", Value::from("refused")),
            ("reason", Value::from("site_candidate_refused_by_manager_parser")),
            ("detail", Value::from(site_edit::validation_detail(&candidate).unwrap_or_default())),
            ("execution", Value::from("none")),
        ]));
    }
    if !wants_apply(o)? {
        return Ok(mark_plan(site_edit::describe(read, change, None), "--apply"));
    }
    let receipts = o.path("receipts")?;
    let copy = site_edit::replace_keeping_copy(read, &candidate, label, pki::now_unix())?;
    site_receipt(&receipts, kind, &read.path, change, &copy)?;
    Ok(site_edit::describe(read, change, Some(&copy)))
}

fn site_cmd(args: &[String]) -> Result<Value> {
    let (what, rest) = args.split_first().ok_or(rej("invalid_arguments"))?;
    let (verb, rest) = rest.split_first().ok_or(rej("invalid_arguments"))?;
    match (what.as_str(), verb.as_str()) {
        ("device", "list") | ("binding", "list") => {
            let o = parse(rest, &["site"], &[])?;
            let read = site_edit::read_site(&o.path("site")?)?;
            if what == "device" {
                let rows: Vec<Value> = site_edit::device_list(&read.text)?
                    .into_iter()
                    .map(|(d, a, n)| obj([("device", Value::from(d)), ("agent_id", Value::from(a)), ("name", Value::from(n))]))
                    .collect();
                return Ok(obj([("status", Value::from("ok")), ("devices", Value::from(rows))]));
            }
            let rows: Vec<Value> = site_edit::binding_list(&read.text)?
                .into_iter()
                .map(|(k, i, d, j)| {
                    obj([
                        ("kind", Value::from(k)),
                        ("index", Value::from(i)),
                        ("sha256", Value::from(d)),
                        ("binding", spud_proto::strict::parse(j.to_string().as_bytes(), &spud_proto::strict::Limits::IMPORT).unwrap_or(Value::Null)),
                    ])
                })
                .collect();
            Ok(obj([("status", Value::from("ok")), ("bindings", Value::from(rows))]))
        }
        ("device", "add") => {
            let o = parse(rest, &["site", "device", "agent-id", "name", "receipts"], &["plan", "apply"])?;
            let read = site_edit::read_site(&o.path("site")?)?;
            let c = site_edit::device_add(&read.text, o.get("device")?, o.get("agent-id")?, o.get("name")?)?;
            finish_site_edit(&o, &read, &c, "device-add", "site_device_add")
        }
        ("device", "remove") => {
            let o = parse(rest, &["site", "device", "receipts"], &["plan", "apply"])?;
            let read = site_edit::read_site(&o.path("site")?)?;
            let c = site_edit::device_remove(&read.text, o.get("device")?)?;
            finish_site_edit(&o, &read, &c, "device-remove", "site_device_remove")
        }
        ("binding", "add") => {
            let o = parse(rest, &["site", "kind", "from", "receipts"], &["plan", "apply"])?;
            let read = site_edit::read_site(&o.path("site")?)?;
            let b: toml::Table = toml::from_str(&read_small(&o.path("from")?, 16 * 1024)?).map_err(|_| rej("site_binding_parse"))?;
            let c = site_edit::binding_add(&read.text, o.get("kind")?, &b)?;
            finish_site_edit(&o, &read, &c, "binding-add", "site_binding_add")
        }
        ("binding", "remove") => {
            let o = parse(rest, &["site", "kind", "index", "sha256", "receipts"], &["plan", "apply"])?;
            let read = site_edit::read_site(&o.path("site")?)?;
            let idx: usize = o.get("index")?.parse().map_err(|_| rej("invalid_arguments"))?;
            let c = site_edit::binding_remove(&read.text, o.get("kind")?, idx, o.get("sha256")?)?;
            finish_site_edit(&o, &read, &c, "binding-remove", "site_binding_remove")
        }
        _ => Err(rej("unsupported_command")),
    }
}

/// `fleet add-sheet`: text for a new sensor. Reads no file, reaches no machine.
pub(crate) fn add_sheet(args: &[String]) -> Result<SensorEnrollmentSheet> {
    let values = ["arch", "hostname", "gateway-host", "gateway-port", "gateway-cert-sha256", "version", "tarball-sha256"];
    let o = parse(args, &values, &["json"])?;
    let port = o.get("gateway-port")?;
    ensure(port.bytes().all(|b| b.is_ascii_digit()), "sensor_gateway_port")?;
    sensor_wizard::build_sensor_sheet(&SensorWizardInput {
        arch: SensorArch::parse(o.get("arch")?)?,
        hostname: o.get("hostname")?.to_owned(),
        gateway_host: o.get("gateway-host")?.to_owned(),
        gateway_port: port.parse().map_err(|_| rej("sensor_gateway_port"))?,
        gateway_cert_sha256: o.get("gateway-cert-sha256")?.to_owned(),
        release_version: o.get("version")?.to_owned(),
        release_tarball_sha256: o.opt("tarball-sha256").map(str::to_owned),
    })
}

fn fleet_cmd(args: &[String]) -> Result<Value> {
    let (verb, rest) = args.split_first().ok_or(rej("invalid_arguments"))?;
    if verb == "add-sheet" {
        let mut v = spud_proto::to_value(&add_sheet(rest)?)?;
        if let Value::Object(m) = &mut v {
            m.insert("status".into(), Value::from("ok"));
            m.insert("execution".into(), Value::from("none"));
        }
        return Ok(v);
    }
    let o = parse(rest, &["list", "machine", "address", "confirm"], &["plan", "apply", "revoke", "purge", "announced", "apply-firewall"])?;
    // Read-only commands take neither --apply nor --confirm.
    if matches!(verb.as_str(), "plan" | "status") {
        ensure(!o.flag("apply") && o.opt("confirm").is_none(), "invalid_arguments")?;
    }
    ensure(matches!(verb.as_str(), "plan" | "status" | "add" | "enrol" | "upgrade" | "renew" | "remove" | "accept-address"), "unsupported_command")?;
    let apply = wants_apply(&o)?;
    // Removing cannot be undone: the agent's key is deleted there (its device id is gone),
    // and with --revoke the gateway never enrols that id again. Check before anything is read.
    if verb == "remove" {
        check_confirm(&o, o.get("machine")?, apply)?;
    } else {
        ensure(o.opt("confirm").is_none(), "invalid_arguments")?;
    }
    let list = FleetList::load(&o.path("list")?)?;
    let reacher = ByList;
    let mut f = Fleet::new(&list, &reacher);
    f.announced = o.flag("announced");
    f.apply_firewall = o.flag("apply-firewall");
    let machine = o.opt("machine");
    let one = || machine.ok_or(rej("invalid_arguments"));
    match verb.as_str() {
        "plan" => f.plan(machine),
        "status" => f.status(machine),
        _ if !apply => {
            let name = one()?;
            let mut v = if verb == "accept-address" { f.accept_address_plan(name, o.get("address")?)? } else { f.plan(Some(name))? };
            if let Value::Object(m) = &mut v {
                m.insert("command".into(), Value::from(verb.as_str()));
            }
            let with = if verb == "remove" { format!("--apply --confirm {name}") } else { "--apply".to_owned() };
            Ok(mark_plan(v, &with))
        }
        "add" => f.add(one()?),
        "enrol" => f.enrol_saved(one()?),
        "upgrade" => f.upgrade(one()?),
        "renew" => f.renew(one()?),
        "remove" => f.remove(one()?, o.flag("revoke"), o.flag("purge")),
        "accept-address" => f.accept_address(one()?, o.get("address")?),
        _ => Err(rej("unsupported_command")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_are_strict() {
        assert!(parse(&["--dir".into()], &["dir"], &[]).is_err());
        assert!(parse(&["--dir".into(), "/a".into(), "--dir".into(), "/b".into()], &["dir"], &[]).is_err());
        assert!(parse(&["--other".into(), "x".into()], &["dir"], &[]).is_err());
        assert!(parse(&["--plan".into(), "--plan".into()], &[], &["plan"]).is_err());
        assert!(parse(&["dir".into()], &["dir"], &[]).is_err());
        let o = parse(&["--dir".into(), "/a".into(), "--plan".into()], &["dir"], &["plan"]).unwrap();
        assert!(o.flag("plan") && o.get("dir").unwrap() == "/a");
        assert_eq!(execute(&["pki".into(), "status".into(), "--dir".into(), "relative".into()]).unwrap_err().code(), "absolute_path_required");
    }

    #[test]
    fn pki_and_site_through_the_command_line() {
        let t = crate::pki::tests::private_tmp();
        let dir = t.path().join("ca");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let d = dir.to_string_lossy().into_owned();
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        for alias in [None, Some("--plan")] {
            let mut a = vec!["pki", "init", "--dir", &d, "--name", "lab"];
            a.extend(alias);
            let plan = execute(&s(&a)).unwrap();
            assert_eq!(plan.get("execution").and_then(Value::as_str), Some("none"));
            assert_eq!(plan.get("apply_with").and_then(Value::as_str), Some("--apply"));
            assert!(!dir.join("ca.key").exists());
        }
        execute(&s(&["pki", "init", "--dir", &d, "--name", "lab", "--apply"])).unwrap();
        let (_, req) = crate::pki::tests::request();
        let rp = t.path().join("req.pem");
        std::fs::write(&rp, req).unwrap();
        let rps = rp.to_string_lossy().into_owned();
        let issue = ["pki", "issue", "--dir", &d, "--name", "gateway", "--kind", "gateway", "--server-name", "gateway.example.test", "--request", &rps];
        let plan = execute(&s(&issue)).unwrap();
        assert_eq!(plan.get("status").and_then(Value::as_str), Some("plan"));
        assert!(!dir.join("issued/gateway.pem").exists());
        let mut applied = issue.to_vec();
        applied.push("--apply");
        let v = execute(&s(&applied)).unwrap();
        assert!(v.get("certificate_pem").and_then(Value::as_str).is_some_and(|p| p.contains("BEGIN CERTIFICATE")));
        assert!(dir.join("issued/gateway.pem").exists());
        // Renewing the authority cannot be undone by the tool: every ca_file must be replaced.
        // It plans by default and needs the authority's name typed back.
        let ca_before = std::fs::read(dir.join("ca.pem")).unwrap();
        let plan = execute(&s(&["pki", "renew", "--dir", &d, "--authority"])).unwrap();
        assert_eq!(plan.get("status").and_then(Value::as_str), Some("plan"));
        assert_eq!(plan.get("apply_with").and_then(Value::as_str), Some("--apply --confirm lab"));
        let code = |a: &[&str]| execute(&s(a)).unwrap_err().code();
        assert_eq!(code(&["pki", "renew", "--dir", &d, "--authority", "--apply"]), "confirm_required");
        assert_eq!(code(&["pki", "renew", "--dir", &d, "--authority", "--apply", "--confirm", "other"]), "confirm_mismatch");
        assert_eq!(code(&["pki", "renew", "--dir", &d, "--authority", "--apply", "--plan", "--confirm", "lab"]), "invalid_arguments");
        assert_eq!(std::fs::read(dir.join("ca.pem")).unwrap(), ca_before);
        let renewed = execute(&s(&["pki", "renew", "--dir", &d, "--authority", "--apply", "--confirm", "lab"])).unwrap();
        assert_eq!(renewed.get("status").and_then(Value::as_str), Some("renewed"));
        let st = execute(&s(&["pki", "status", "--dir", &d])).unwrap();
        assert_eq!(st.get("renew_due").and_then(Value::as_u64), Some(0));
        // Site through the command line: plan prints the change and writes nothing.
        let site = t.path().join("site.toml");
        std::fs::write(&site, "schema = 1\n[collector]\nid = \"c.example.test\"\nmanager = \"m.example.test\"\n[feeds.agents]\npath = \"/srv/e/export.jsonl\"\nack = \"/srv/a/consumer-ack.json\"\n").unwrap();
        std::fs::set_permissions(&site, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        let before = std::fs::read_to_string(&site).unwrap();
        let sp = site.to_string_lossy().into_owned();
        let rcp = t.path().join("receipts").to_string_lossy().into_owned();
        let dev = "c".repeat(64);
        let p = execute(&s(&["site", "device", "add", "--site", &sp, "--device", &dev, "--agent-id", "005", "--name", "h5.example.test", "--receipts", &rcp, "--plan"])).unwrap();
        assert!(p.get("change").and_then(Value::as_str).is_some_and(|c| c.contains(&dev)));
        assert_eq!(std::fs::read_to_string(&site).unwrap(), before);
        let p = execute(&s(&["site", "device", "add", "--site", &sp, "--device", &dev, "--agent-id", "005", "--name", "h5.example.test", "--receipts", &rcp])).unwrap();
        assert_eq!(p.get("status").and_then(Value::as_str), Some("plan"));
        assert_eq!(std::fs::read_to_string(&site).unwrap(), before);
        let a = execute(&s(&["site", "device", "add", "--site", &sp, "--device", &dev, "--agent-id", "005", "--name", "h5.example.test", "--receipts", &rcp, "--apply"])).unwrap();
        assert_eq!(a.get("status").and_then(Value::as_str), Some("applied"));
        assert_eq!(crate::receipts::verify_dir(Path::new(&rcp)).unwrap().len(), 1);
        let dup = execute(&s(&["site", "device", "add", "--site", &sp, "--device", &dev, "--agent-id", "006", "--name", "h6.example.test", "--receipts", &rcp, "--apply"]));
        assert_eq!(dup.unwrap_err().code(), "site_device_already_present");
    }
}
