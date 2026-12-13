//! Which routine binding matched: the kind and a stable identifier of the exact binding.
//!
//! The routine classifiers in [`crate::routine`] answer yes or no. For a daily summary, and for
//! a tool that suggests new bindings, the caller needs to know which binding said yes. Each
//! classifier has a variant (`*_binding`, or `*_matched`) that returns a [`BindingMatch`], and
//! [`list_bindings`] lists every binding of a site with the same identifiers, so a tool can show
//! the ones that never match.
//!
//! The identifier is a SHA-256 digest of the binding's own content (every field, in a fixed
//! order, each text prefixed with its length, lists sorted), cut to 16 hexadecimal characters.
//! It does not depend on the order of the bindings in the site file or on the process, and it
//! holds no account name or address: it can go into a summary or a log as it is. Changing any
//! field of a binding gives it a new identifier, which is the point: an identifier names the
//! exact approval the owner wrote.
use crate::site::{AdminSsh, AdminSudo, AuditHost, Integration, RoutineSite, ServiceSudo, SessionBinding};
use sha2::{Digest, Sha256};

/// The kind of routine binding. The names (`as_str`) are stable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BindingKind {
    /// A service-account session binding (`SessionBinding`).
    Session,
    /// An approved administrator SSH session (`AdminSsh`).
    AdminSsh,
    /// An approved administrator sudo session (`AdminSudo`).
    AdminSudo,
    /// The manager's integration accounts (`Integration`).
    Integration,
    /// An audit command binding of one host (`AuditHost`).
    AuditHost,
    /// Package-manager context, bound to the site's collector as a whole.
    Package,
    /// A scheduled service-account sudo job (`ServiceSudo`).
    ServiceSudo,
}

impl BindingKind {
    /// The stable name: `session`, `admin_ssh`, `admin_sudo`, `integration`, `audit_host`, `package`, `service_sudo`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::AdminSsh => "admin_ssh",
            Self::AdminSudo => "admin_sudo",
            Self::Integration => "integration",
            Self::AuditHost => "audit_host",
            Self::Package => "package",
            Self::ServiceSudo => "service_sudo",
        }
    }
}

/// The binding a classifier matched.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BindingMatch {
    /// What kind of binding it is.
    pub kind: BindingKind,
    /// 16 lowercase hexadecimal characters, derived from the binding's content.
    pub id: String,
}

impl std::fmt::Display for BindingMatch {
    /// `kind:id`, for logs and summaries.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.kind.as_str(), self.id)
    }
}

/// One binding of a site, as [`list_bindings`] shows it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BindingEntry {
    /// The kind and identifier a classifier would return when this binding matches.
    pub binding: BindingMatch,
    /// The asset id the binding names, when it names one (the integration and package
    /// bindings: for the integration the manager's own agent id).
    pub agent_id: Option<String>,
    /// The host the binding names, when it names one. Never an account or an address.
    pub host: Option<String>,
}

/// A digest in progress: fixed field order, every text prefixed by its length.
struct Content(Sha256);

impl Content {
    fn new(kind: BindingKind) -> Self {
        let mut c = Content(Sha256::new());
        c.text("spudguard.routine.binding.v1");
        c.text(kind.as_str());
        c
    }

    fn text(&mut self, s: &str) -> &mut Self {
        self.0.update((s.len() as u64).to_be_bytes());
        self.0.update(s.as_bytes());
        self
    }

    fn optional(&mut self, s: Option<&str>) -> &mut Self {
        match s {
            Some(s) => {
                self.0.update([1u8]);
                self.text(s)
            }
            None => {
                self.0.update([0u8]);
                self
            }
        }
    }

    fn flag(&mut self, f: bool) -> &mut Self {
        self.0.update([u8::from(f)]);
        self
    }

    fn sorted(&mut self, items: &[String]) -> &mut Self {
        let mut items: Vec<&str> = items.iter().map(String::as_str).collect();
        items.sort_unstable();
        self.0.update((items.len() as u64).to_be_bytes());
        for item in items {
            self.text(item);
        }
        self
    }

    fn finish(self, kind: BindingKind) -> BindingMatch {
        let digest = self.0.finalize();
        BindingMatch { kind, id: hex::encode(digest.get(..8).unwrap_or_default()) }
    }
}

/// The identifier of a service-account session binding.
pub fn session_match(b: &SessionBinding) -> BindingMatch {
    let mut c = Content::new(BindingKind::Session);
    c.text(&b.agent_id).text(&b.host).text(&b.account).text(&b.source_ip).optional(b.command.as_deref()).flag(b.scoped_keys);
    c.finish(BindingKind::Session)
}

/// The identifier of an administrator SSH approval.
pub fn admin_ssh_match(b: &AdminSsh) -> BindingMatch {
    let mut c = Content::new(BindingKind::AdminSsh);
    c.text(&b.agent_id).text(&b.host).text(&b.account).text(&b.source_ip).text(&b.fingerprint);
    c.finish(BindingKind::AdminSsh)
}

/// The identifier of an administrator sudo approval.
pub fn admin_sudo_match(b: &AdminSudo) -> BindingMatch {
    let mut c = Content::new(BindingKind::AdminSudo);
    c.text(&b.agent_id).text(&b.host).text(&b.account).text(&b.command);
    match &b.runas {
        Some(r) => c.flag(true).text(&r.pwd).text(&r.command),
        None => c.flag(false),
    };
    match &b.stopgap {
        Some(s) => c.flag(true).text(&s.exec).text(&s.job_root),
        None => c.flag(false),
    };
    c.finish(BindingKind::AdminSudo)
}

/// The identifier of the integration binding.
pub fn integration_match(b: &Integration) -> BindingMatch {
    let mut c = Content::new(BindingKind::Integration);
    c.text(&b.agent_id).text(&b.source_ip).sorted(&b.accounts);
    c.finish(BindingKind::Integration)
}

/// The identifier of an audit host binding (the whole entry: its families and log names count).
pub fn audit_host_match(b: &AuditHost) -> BindingMatch {
    let mut c = Content::new(BindingKind::AuditHost);
    c.text(&b.host).text(&b.agent_id).optional(b.ip.as_deref()).sorted(&b.families).sorted(&b.savelog_names);
    c.finish(BindingKind::AuditHost)
}

/// The identifier of a scheduled service-account sudo binding (all six members count).
pub fn service_sudo_match(b: &ServiceSudo) -> BindingMatch {
    let mut c = Content::new(BindingKind::ServiceSudo);
    c.text(&b.agent_id).text(&b.host).text(&b.account).text(&b.runas).text(&b.command).text(&b.cwd);
    c.finish(BindingKind::ServiceSudo)
}

/// The identifier of the package-context binding, which is the site's collector label.
pub fn package_match(collector_id: &str) -> BindingMatch {
    let mut c = Content::new(BindingKind::Package);
    c.text(collector_id);
    c.finish(BindingKind::Package)
}

/// Every binding of `site` with the identifier a classifier returns when it matches, sorted by
/// kind and identifier (so the list does not depend on the order of the site file). The
/// package binding is listed when the site names a collector.
pub fn list_bindings(site: &RoutineSite) -> Vec<BindingEntry> {
    let r = site.rules();
    let entry = |binding: BindingMatch, agent_id: Option<&str>, host: Option<&str>| BindingEntry {
        binding,
        agent_id: agent_id.map(str::to_owned),
        host: host.map(str::to_owned),
    };
    let mut out = Vec::new();
    out.extend(r.session.iter().map(|b| entry(session_match(b), Some(&b.agent_id), Some(&b.host))));
    out.extend(r.admin_ssh.iter().map(|b| entry(admin_ssh_match(b), Some(&b.agent_id), Some(&b.host))));
    out.extend(r.admin_sudo.iter().map(|b| entry(admin_sudo_match(b), Some(&b.agent_id), Some(&b.host))));
    out.extend(r.integration.iter().map(|b| entry(integration_match(b), Some(&b.agent_id), None)));
    out.extend(r.audit_host.iter().map(|b| entry(audit_host_match(b), Some(&b.agent_id), Some(&b.host))));
    out.extend(r.service_sudo.iter().map(|b| entry(service_sudo_match(b), Some(&b.agent_id), Some(&b.host))));
    if !site.collector_id().is_empty() {
        out.push(entry(package_match(site.collector_id()), None, None));
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routine::{self, Sessions};
    use crate::site::testing::{self, ADMIN, COLLECTOR, DNS_ACCOUNT, RUNAS_COMMAND, RUNAS_PWD};
    use spud_proto::{Map, Value};

    fn record(json: serde_json::Value) -> Map {
        Value::try_from(json).unwrap().as_object().unwrap().clone()
    }

    fn runas() -> Map {
        record(serde_json::json!({"rule":{"id":"5407","level":3}, "agent":{"id":"021","name":"nas-a.example.test"},
            "location":"journald", "predecoder":{"program_name":"sudo","timestamp":"Nov 01 14:07:08","hostname":"nas-a.example.test"},
            "decoder":{"name":"sudo"},"data":{"srcuser":"root","dstuser":ADMIN,"pwd":RUNAS_PWD,"command":RUNAS_COMMAND},
            "full_log":format!("Nov 01 14:07:08 nas-a.example.test sudo[123]:     root : PWD={RUNAS_PWD} ; USER={ADMIN} ; COMMAND={RUNAS_COMMAND}")}))
    }

    fn dns_open() -> Map {
        record(serde_json::json!({
            "agent":{"id":"020","name":"dns.example.test"},"location":"journald",
            "rule":{"id":"5501","level":3},"decoder":{"name":"pam"},
            "predecoder":{"hostname":"dns.example.test","timestamp":"Nov 01 12:00:00","program_name":"sudo"},
            "data":{"srcuser":DNS_ACCOUNT,"dstuser":"root"},
            "full_log":format!("Nov 01 12:00:00 dns.example.test sudo[123]: pam_unix(sudo:session): session opened for user root(uid=0) by {DNS_ACCOUNT}(uid=123)")
        }))
    }

    fn ssh_accepted() -> Map {
        let site = testing::rules();
        let b = &site.admin_ssh[0];
        record(serde_json::json!({
            "agent":{"id":b.agent_id,"name":b.host},"location":"journald",
            "rule":{"id":"5715","level":3},"decoder":{"name":"sshd"},
            "predecoder":{"hostname":b.host,"timestamp":"Nov 01 12:00:00","program_name":"sshd"},
            "data":{"srcip":b.source_ip,"dstuser":b.account},
            "full_log":format!("Nov 01 12:00:00 {} sshd[77]: Accepted publickey for {} from {} port 50022 ssh2: ED25519 {}", b.host, b.account, b.source_ip, b.fingerprint)
        }))
    }

    fn integration_login() -> Map {
        let site = testing::rules();
        let i = site.integration.as_ref().unwrap();
        record(serde_json::json!({
            "agent":{"id":i.agent_id,"name":"manager.example.test"},"location":"journald",
            "rule":{"id":"5715","level":3},"decoder":{"name":"sshd"},
            "data":{"srcip":i.source_ip,"dstuser":i.accounts[0]}
        }))
    }

    fn sa1_audit() -> Value {
        let h = &testing::rules().audit_host[0];
        Value::try_from(serde_json::json!({
            "agent":{"id":h.agent_id,"name":h.host},
            "manager":{"name":testing::MANAGER},
            "timestamp":"2026-11-01T01:02:03.000+0000","id":"1","location":"/var/log/audit/audit.log",
            "decoder":{"name":"auditd","parent":"auditd"},
            "rule": Value::Object(routine::fixed_rule("100743").unwrap().clone()),
            "data":{"audit":{"type":"SYSCALL","arch":"c000003e","syscall":"59","success":"yes","exit":"0","tty":"(none)",
                "session":"4294967295","key":"defense_exec","exe":"/usr/bin/dash","auid":"4294967295","uid":"0","euid":"0",
                "suid":"0","fsuid":"0","gid":"0","egid":"0","sgid":"0","fsgid":"0","command":"sa1","cwd":"/",
                "pid":"1","ppid":"1","id":"1",
                "execve":{"argc":"4","a0":"/bin/sh","a1":"/usr/lib/sysstat/sa1","a2":"1","a3":"1"},
                "file":{"inode":"1","mode":"0100755","name":"/usr/lib/sysstat/sa1"}}}
        }))
        .unwrap()
    }

    #[test]
    fn identifiers_are_short_hex_digests_with_no_account_or_address() {
        let site = testing::site();
        let list = list_bindings(&site);
        assert_eq!(list.len(), 3 + 2 + 1 + 1 + 3 + 1);
        let secrets = ["svc-query", "svc-sync", "192.0.2", ADMIN, DNS_ACCOUNT, "SHA256", "example"];
        for e in &list {
            assert_eq!(e.binding.id.len(), 16);
            assert!(e.binding.id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            for s in secrets {
                assert!(!e.binding.id.contains(s) && !e.binding.to_string().contains(s));
            }
            // The entry names no account and no address, only the asset id and the host.
            assert!(e.host.as_deref().is_none_or(|h| h.ends_with(".example.test")));
        }
        let mut ids: Vec<_> = list.iter().map(|e| e.binding.id.clone()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), list.len(), "two bindings share an identifier");
    }

    #[test]
    fn identifiers_survive_reordering_and_change_with_any_field() {
        let a = list_bindings(&testing::site());
        let mut r = testing::rules();
        r.session.reverse();
        r.admin_ssh.reverse();
        r.audit_host.reverse();
        for h in &mut r.audit_host {
            h.families.reverse();
            h.savelog_names.reverse();
        }
        if let Some(i) = &mut r.integration {
            i.accounts.reverse();
        }
        let b = list_bindings(&RoutineSite::new(COLLECTOR, testing::MANAGER, r).unwrap());
        assert_eq!(a, b);
        // A second site built the same way gives the same identifiers (no process state).
        assert_eq!(a, list_bindings(&testing::site()));

        let base = session_match(&testing::rules().session[0]);
        let mut changed = testing::rules().session[0].clone();
        changed.scoped_keys = true;
        assert_ne!(session_match(&changed), base);
        let mut changed = testing::rules().session[0].clone();
        changed.command = None;
        assert_ne!(session_match(&changed), base);
        let mut changed = testing::rules().audit_host[0].clone();
        changed.families.pop();
        assert_ne!(audit_host_match(&changed), audit_host_match(&testing::rules().audit_host[0]));
        // Length prefixes: moving a character between two fields is a different binding.
        let mut x = testing::rules().session[0].clone();
        let mut y = x.clone();
        x.account = "ab".into();
        x.host = "c.example.test".into();
        y.account = "a".into();
        y.host = "bc.example.test".into();
        assert_ne!(session_match(&x), session_match(&y));
    }

    #[test]
    fn each_classifier_names_the_binding_it_matched() {
        let site = testing::site();
        let rules = testing::rules();
        let at = Value::from(1000);

        // Admin sudo: the exact run-as form (no seed), through admin and through the counter.
        let want = admin_sudo_match(&rules.admin_sudo[0]);
        let got = routine::classify_admin_binding(&site, &runas(), COLLECTOR, &at, Some(&mut Sessions::new())).unwrap();
        assert_eq!(got, Some(want.clone()));
        let counter = routine::stopgap_counter_matched(&site, &runas()).unwrap().unwrap();
        assert_eq!(counter.0, "routine_stopgap_nas_gpu_supervisor_status_retained");
        assert_eq!(counter.1, want);

        // Session binding (the DNS account's sudo session), which is the third one.
        let want = session_match(&rules.session[2]);
        let got = routine::classify_sessions_binding(&site, &dns_open(), COLLECTOR, &at, &mut Sessions::new()).unwrap();
        assert_eq!(got, Some(want));

        // Admin SSH: the first approval.
        let want = admin_ssh_match(&rules.admin_ssh[0]);
        let got = routine::classify_admin_binding(&site, &ssh_accepted(), COLLECTOR, &at, Some(&mut Sessions::new())).unwrap();
        assert_eq!(got, Some(want));

        // Integration.
        let want = integration_match(rules.integration.as_ref().unwrap());
        assert_eq!(routine::routine_integration_session_binding(&site, &integration_login(), COLLECTOR).unwrap(), Some(want));

        // Audit: the family and the host's binding.
        let want = audit_host_match(&rules.audit_host[0]);
        assert_eq!(routine::classify_audit_binding(&site, &sa1_audit(), COLLECTOR), Some(("sysstat_sa1", want)));

        // Package context.
        let dpkg = record(serde_json::json!({"location":"/var/log/dpkg.log","rule":{"id":"2902","level":3,"groups":["dpkg"]}}));
        assert_eq!(routine::classify_package_binding(&site, &dpkg, COLLECTOR), Some(package_match(COLLECTOR)));

        // Every identifier the classifiers returned is in the list.
        let listed: Vec<_> = list_bindings(&site).into_iter().map(|e| e.binding).collect();
        for m in [admin_sudo_match(&rules.admin_sudo[0]), session_match(&rules.session[2]), package_match(COLLECTOR)] {
            assert!(listed.contains(&m));
        }
    }

    #[test]
    fn no_match_is_none_and_the_old_functions_agree() {
        let site = testing::site();
        let at = Value::from(1000);
        let mut other = runas();
        other.insert("location".into(), Value::from("auth.log"));
        assert_eq!(routine::classify_admin_binding(&site, &other, COLLECTOR, &at, Some(&mut Sessions::new())).unwrap(), None);
        assert_eq!(routine::classify_admin_binding(&site, &runas(), "other", &at, Some(&mut Sessions::new())).unwrap(), None);
        assert_eq!(routine::classify_admin_binding(&site, &runas(), COLLECTOR, &at, None).unwrap(), None);
        let mut wrong_agent = runas();
        wrong_agent.get_mut("agent").unwrap().as_object_mut().unwrap().insert("id".into(), Value::from("008"));
        assert_eq!(routine::stopgap_counter_matched(&site, &wrong_agent).unwrap(), None);
        assert_eq!(routine::stopgap_counter(&site, &wrong_agent).unwrap(), None);
        let empty = RoutineSite::default();
        assert!(list_bindings(&empty).is_empty());
        assert_eq!(routine::classify_sessions_binding(&empty, &dns_open(), "", &at, &mut Sessions::new()).unwrap(), None);
        assert_eq!(routine::classify_audit_binding(&empty, &sa1_audit(), ""), None);
        assert_eq!(routine::classify_package_binding(&empty, &Map::new(), ""), None);

        // The old functions give the same answer as "a binding matched", with the same effect on the sessions.
        for item in [runas(), other, dns_open(), ssh_accepted()] {
            let (mut s1, mut s2) = (Sessions::new(), Sessions::new());
            let old = routine::classify_admin(&site, &item, COLLECTOR, &at, Some(&mut s1)).unwrap();
            let new = routine::classify_admin_binding(&site, &item, COLLECTOR, &at, Some(&mut s2)).unwrap();
            assert_eq!(old, new.is_some());
            assert_eq!(s1, s2);
            let (mut s1, mut s2) = (Sessions::new(), Sessions::new());
            let old = routine::classify_sessions(&site, &item, COLLECTOR, &at, &mut s1).unwrap();
            let new = routine::classify_sessions_binding(&site, &item, COLLECTOR, &at, &mut s2).unwrap();
            assert_eq!(old, new.is_some());
            assert_eq!(s1, s2);
        }
    }
}
