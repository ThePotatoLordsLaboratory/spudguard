//! The "routine" label. It changes no rule match, severity, AI dispatch or response
//! authority here, but it is not retention only: in the manager a record labelled routine
//! is still evaluated by the rules, yet no case is made from it (even when a rule matched)
//! and no copy of it is stored; it is only counted. The manager uses `spud-ingest`'s copy
//! of this classifier today; this one serves replay and parity tests (see REPLAY.md).
//! The label rests on text the watched machine writes, so a local user can forge a line
//! that looks routine. Collector/asset identity must be supplied by the trusted adapter.
//! Context is scoped by collector device/inode/epoch by its owner, exactly as in Python.
use crate::Error;
use crate::site::{AuditHost, RoutineSite, Stopgap};
use regex::bytes::RegexBuilder;
use serde_json::Value;
use std::collections::BTreeMap;

/// Routine-retention context. `Default` carries an unconfigured [`RoutineSite`]:
/// nothing is bound, so nothing is ever labelled routine (fail closed).
#[derive(Default)]
pub struct RoutineSessions {
    sessions: BTreeMap<String, u64>,
    site: RoutineSite,
}
fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}
fn rx(pattern: &str, text: &str) -> bool {
    RegexBuilder::new(pattern)
        .unicode(false)
        .size_limit(256 * 1024)
        .dfa_size_limit(256 * 1024)
        .build()
        .is_ok_and(|r| r.is_match(text.as_bytes()))
}
fn exact_keys(v: &Value, keys: &[&str]) -> bool {
    v.as_object().is_some_and(|o| o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)))
}
fn age(now: u64, at: u64, max: u64) -> bool {
    now.checked_sub(at).is_some_and(|d| d <= max)
}
impl RoutineSessions {
    /// A fresh context bound to the operator's validated site facts.
    pub fn new(site: RoutineSite) -> Self {
        Self { sessions: BTreeMap::new(), site }
    }
    pub fn len(&self) -> usize {
        self.sessions.len()
    }
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
    fn seed(&mut self, key: String, now: u64) -> bool {
        if !self.sessions.contains_key(&key) && self.sessions.len() >= 32 {
            return false;
        }
        self.sessions.insert(key, now);
        true
    }
    /// Strict bounded JSON boundary. No logs or untrusted text escape on failure.
    /// `observed_at` is collector observation time, distinct from rule window clock.
    pub fn classify(&mut self, bytes: &[u8], collector: &str, observed_at: u64) -> Result<Option<String>, Error> {
        let r: Value =
            spud_proto::from_slice(bytes, &spud_proto::strict::Limits::EVENT).map_err(|_| Error::Boundary)?;
        if !self.site.applies_to(collector) {
            return Ok(None);
        }
        if let Some(family) = audit(&self.site, &r) {
            return Ok(Some(format!("audit_{family}")));
        }
        if s(&r, "location") != "journald" {
            return Ok(None);
        }
        let a = r.get("agent").unwrap_or(&Value::Null);
        let id = s(a, "id");
        let host = s(a, "name");
        let pre = r.get("predecoder").unwrap_or(&Value::Null);
        let program = s(pre, "program_name");
        if s(pre, "hostname") != host {
            return Ok(None);
        }
        let data = r.get("data").unwrap_or(&Value::Null);
        let rule = r.get("rule").unwrap_or(&Value::Null);
        let decoder = s(r.get("decoder").unwrap_or(&Value::Null), "name");
        let rid = rule
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| rule.get("id").and_then(Value::as_u64).map(|n| n.to_string()))
            .unwrap_or_default();
        let level = rule.get("level").and_then(Value::as_u64);
        let raw_value = r.get("full_log").and_then(Value::as_str);
        if r.get("full_log").is_some() && raw_value.is_none() {
            return Ok(None);
        }
        let raw = raw_value.unwrap_or("");
        let stamp_value = pre.get("timestamp").and_then(Value::as_str);
        let stamp = stamp_value.unwrap_or("");
        let header = format!("{stamp} {host} {program}[");
        let parsed =
            raw.strip_prefix(&header).and_then(|t| t.split_once("]: ")).filter(|(pid, _)| rx(r"^[0-9]{1,10}$", pid));
        let fixed = self
            .site
            .rules()
            .session
            .iter()
            .find(|b| b.agent_id == id && b.host == host)
            .map(|b| (b.account.clone(), b.source_ip.clone(), b.command.clone(), b.key_prefix()));
        if let Some((account, ip, cmd, prefix)) = fixed {
            let (account, ip, cmd) = (account.as_str(), ip.as_str(), cmd.as_deref());
            if !level.is_some_and(|l| l <= 3) {
                if program == "sudo"
                    && stamp_value.is_some()
                    && let Some((pid, _)) = parsed
                {
                    self.sessions.remove(&format!("{prefix}{pid}"));
                }
                return Ok(None);
            }
            if matches!(program, "sshd" | "sshd-session")
                && s(data, "dstuser") == account
                && data.get("srcip").is_none_or(|v| v == ip)
            {
                let yes = if rid == "5715" {
                    decoder == "sshd" && s(data, "srcip") == ip
                } else if matches!(rid.as_str(), "5501" | "5502") {
                    let action = if rid == "5501" { "opened" } else { "closed" };
                    decoder == "pam"
                        && rx(
                            &format!(
                                r"pam_unix\(sshd:session\): session {action} for user {}(?:[ (]|$)",
                                regex::escape(account)
                            ),
                            raw,
                        )
                } else {
                    false
                };
                if yes {
                    return Ok(Some("fixed_ssh".into()));
                }
            }
            if program != "sudo" || cmd.is_none() || stamp_value.is_none() {
                return Ok(None);
            }
            let Some((pid, _)) = parsed else {
                return Ok(None);
            };
            self.sessions.retain(|_, at| observed_at.saturating_sub(*at) <= 120);
            let key = format!("{prefix}{pid}");
            let seed = rid == "5402"
                && decoder == "sudo"
                && s(data, "srcuser") == account
                && s(data, "dstuser") == "root"
                && Some(s(data, "command")) == cmd;
            let seed = seed
                || rid == "5501"
                    && decoder == "pam"
                    && s(data, "srcuser") == account
                    && s(data, "dstuser") == "root"
                    && rx(
                        &format!(
                            r"pam_unix\(sudo:session\): session opened for user root\(uid=0\) by {}\(uid=[0-9]+\)$",
                            regex::escape(account)
                        ),
                        raw,
                    );
            let yes = if seed {
                self.seed(key, observed_at)
            } else if rid == "5502"
                && decoder == "pam"
                && s(data, "dstuser") == "root"
                && raw.ends_with("pam_unix(sudo:session): session closed for user root")
            {
                self.sessions.remove(&key).is_some_and(|at| age(observed_at, at, 120))
            } else {
                self.sessions.remove(&key);
                false
            };
            return Ok(yes.then(|| "fixed_sudo".into()));
        }
        if stamp_value.is_none() || raw_value.is_none() {
            return Ok(None);
        }
        let site = self.site.clone();
        let ssh_approval = site.rules().admin_ssh.iter().find(|a| a.agent_id == id && a.host == host);
        let sudo_approval = site.rules().admin_sudo.iter().find(|a| a.agent_id == id && a.host == host);
        if ssh_approval.is_none() && sudo_approval.is_none() {
            return Ok(None);
        }
        if !level.is_some_and(|l| l <= 3) {
            return Ok(None);
        }
        let Some((pid, text)) = parsed else { return Ok(None) };
        if program == "sudo" {
            let Some(sudo) = sudo_approval else { return Ok(None) };
            let account = sudo.account.as_str();
            self.sessions.retain(|k, at| {
                !(k.starts_with('8')
                    && k.split(':').next().is_some_and(|p| p.len() == 4)
                    && observed_at.saturating_sub(*at) > 120)
            });
            let key = format!("8{id}:{pid}");
            if rid == "5407" {
                let Some(run) = &sudo.runas else { return Ok(None) };
                let expected =
                    serde_json::json!({"srcuser":"root","dstuser":account,"pwd":run.pwd,"command":run.command});
                let line = format!("    root : PWD={} ; USER={account} ; COMMAND={}", run.pwd, run.command);
                return Ok((decoder == "sudo" && *data == expected && text == line)
                    .then(|| "nas_gpu_supervisor_status".into()));
            }
            if rid == "5402" {
                if decoder != "sudo" || s(data, "srcuser") != account || s(data, "dstuser") != "root" {
                    return Ok(None);
                }
                let cmd = s(data, "command");
                if cmd == sudo.command {
                    return Ok(self.seed(key, observed_at).then(|| "admin_sudo".into()));
                }
                return Ok(sudo.stopgap.as_ref().and_then(|g| stopgap(g, cmd)).map(str::to_owned));
            }
            if decoder != "pam" || !self.sessions.get(&key).is_some_and(|at| age(observed_at, *at, 120)) {
                return Ok(None);
            }
            if rid == "5501"
                && rx(
                    &format!(
                        r"^pam_unix\(sudo:session\): session opened for user root\(uid=0\) by {}\(uid=[0-9]{{1,10}}\)$",
                        regex::escape(account)
                    ),
                    text,
                )
            {
                return Ok(Some("admin_sudo".into()));
            }
            if rid == "5502" && text == "pam_unix(sudo:session): session closed for user root" {
                self.sessions.remove(&key);
                return Ok(Some("admin_sudo".into()));
            }
            return Ok(None);
        }
        let Some(ssh) = ssh_approval else { return Ok(None) };
        let (account, ssh_ip, fingerprint) = (ssh.account.as_str(), ssh.source_ip.as_str(), ssh.fingerprint.as_str());
        if !matches!(program, "sshd" | "sshd-session") {
            return Ok(None);
        }
        self.sessions.retain(|k, at| {
            !(k.starts_with('9')
                && k.split(':').next().is_some_and(|p| p.len() == 4)
                && observed_at.saturating_sub(*at) > 300)
        });
        let key = format!("9{id}:{pid}");
        if rid == "5715" {
            let pat = format!(
                r"^Accepted publickey for {} from {} port [0-9]{{1,5}} ssh2: [A-Z0-9-]{{3,20}} {}$",
                regex::escape(account),
                regex::escape(ssh_ip),
                regex::escape(fingerprint)
            );
            let yes = decoder == "sshd"
                && s(data, "srcip") == ssh_ip
                && s(data, "dstuser") == account
                && rx(&pat, text);
            return Ok((yes && self.seed(key, observed_at)).then(|| "admin_ssh".into()));
        }
        if decoder != "pam" || !self.sessions.get(&key).is_some_and(|at| age(observed_at, *at, 300)) {
            self.sessions.remove(&key);
            return Ok(None);
        }
        if rid == "5501"
            && rx(
                &format!(
                    r"^pam_unix\(sshd:session\): session opened for user {}\(uid=[0-9]{{1,10}}\) by {}\(uid=0\)$",
                    regex::escape(account),
                    regex::escape(account)
                ),
                text,
            )
        {
            return Ok(Some("admin_ssh".into()));
        }
        if rid == "5502" && text == format!("pam_unix(sshd:session): session closed for user {account}") {
            self.sessions.remove(&key);
            return Ok(Some("admin_ssh".into()));
        }
        Ok(None)
    }
}
fn stopgap(site: &Stopgap, cmd: &str) -> Option<&'static str> {
    if cmd.len() > 400 {
        return None;
    }
    let tail = cmd.strip_prefix(site.exec.as_str())?.strip_prefix(' ')?;
    if tail == "identity-observe production --hash" {
        return Some("nas_exec_identity_observe");
    }
    if tail == "probe-client production" {
        return Some("nas_exec_probe_client");
    }
    for op in ["start", "abort"] {
        if let Some(id) = tail.strip_prefix(&format!("{op} "))
            && rx("^[0-9a-f]{32}$", id)
        {
            return Some(if op == "start" { "nas_exec_start" } else { "nas_exec_abort" });
        }
    }
    rx(
        &format!(
            r"^prepare {}(?:[a-z0-9][a-z0-9._-]{{0,95}}/){{1,3}}evidence/PLAN\.json$",
            regex::escape(&site.job_root)
        ),
        tail,
    )
    .then_some("nas_exec_prepare")
}
fn audit_family(host: &AuditHost, argv: &[&str]) -> Option<&'static str> {
    const SAVELOG: [&str; 4] = ["/bin/sh", "/usr/bin/savelog", "-c", "7"];
    let allowed = |family: &str| host.families.iter().any(|f| f == family);
    match argv {
        ["sh", "/healthcheck.sh"] if allowed("docker_healthcheck") => return Some("docker_healthcheck"),
        ["/bin/sh", "/usr/local/sbin/no-mptcp-containers.sh"] if allowed("no_mptcp_containers") => {
            return Some("no_mptcp_containers");
        }
        ["/bin/sh", "/usr/lib/sysstat/sa1", "1", "1"] if allowed("sysstat_sa1") => return Some("sysstat_sa1"),
        _ => {}
    }
    let (head, name) = argv.split_at_checked(4)?;
    let [name] = name else { return None };
    (head == SAVELOG && allowed("dpkg_savelog") && host.savelog_names.iter().any(|n| n == name))
        .then_some("dpkg_savelog")
}
fn audit(site: &RoutineSite, r: &Value) -> Option<String> {
    let c: Value = serde_json::from_str(include_str!("routine-audit.json")).ok()?;
    let keys: Vec<_> = c.get("AUDIT_RECORD_KEYS")?.as_array()?.iter().filter_map(Value::as_str).collect();
    if !exact_keys(r, &keys)
        || s(r, "location") != "/var/log/audit/audit.log"
        || r.get("manager")? != &serde_json::json!({"name":site.manager_name()})
        || r.get("decoder")? != &serde_json::json!({"name":"auditd","parent":"auditd"})
    {
        return None;
    }
    let agent = r.get("agent")?;
    let host = s(agent, "name");
    let bound = site.rules().audit_host.iter().find(|h| h.host == host)?;
    let expected_agent = match &bound.ip {
        Some(ip) => serde_json::json!({"id":bound.agent_id,"name":bound.host,"ip":ip}),
        None => serde_json::json!({"id":bound.agent_id,"name":bound.host}),
    };
    if expected_agent != *agent {
        return None;
    }
    let rule = r.get("rule")?.as_object()?;
    let expected = c.get("AUDIT_RULE")?.as_object()?;
    if rule.len() != expected.len() + usize::from(rule.contains_key("firedtimes"))
        || !expected.iter().all(|(k, v)| rule.get(k) == Some(v))
    {
        return None;
    }
    let data = r.get("data")?;
    if !exact_keys(data, &["audit"]) {
        return None;
    }
    let a = data.get("audit")?;
    let keys: Vec<_> = c.get("AUDIT_KEYS")?.as_array()?.iter().filter_map(Value::as_str).collect();
    if !exact_keys(a, &keys) || !c.get("AUDIT_FIXED")?.as_object()?.iter().all(|(k, v)| a.get(k) == Some(v)) {
        return None;
    }
    let file = a.get("file")?;
    if !exact_keys(file, &["inode", "mode", "name"]) || s(file, "mode") != "0100755" {
        return None;
    }
    let ex = a.get("execve")?;
    let argc = s(ex, "argc");
    if !rx("^[1-9]$", argc) {
        return None;
    }
    let n = argc.parse::<usize>().ok()?;
    if ex.as_object()?.len() != n + 1 {
        return None;
    }
    let argv: Vec<_> = (0..n).map(|i| ex.get(format!("a{i}")).and_then(Value::as_str)).collect::<Option<_>>()?;
    let family = audit_family(bound, &argv)?;
    let fields = c.get("AUDIT_FAMILIES")?.get(family)?.as_array()?;
    if fields.first()?.as_str()? == s(a, "command")
        && fields.get(1)?.as_str()? == s(a, "cwd")
        && fields.get(2)?.as_str()? == s(file, "name")
    {
        return Some(family.to_owned());
    }
    None
}
