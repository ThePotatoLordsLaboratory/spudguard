//! Deterministic threat classification (PR17). The default is `unknown` unless the
//! facts positively show otherwise; the AI never sets the class.

use crate::facts::{Assurance, FactBody, FactSet};
use crate::playbook::RuleFamily;
use serde::{Deserialize, Serialize};

/// Threat class (Q&R §8.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatClass {
    /// Userland artifact with no evidence of execution: in-place fixes allowed.
    UserlandInert,
    /// Userland with execution evidence: rebuild, never in-place.
    UserlandActive,
    /// Kernel-level: rebuild only.
    Kernel,
    /// Not positively shown: rebuild only.
    Unknown,
}

impl ThreatClass {
    /// In-place verbs are allowed only for this class (PR17).
    pub fn allows_in_place(self) -> bool {
        self == ThreatClass::UserlandInert
    }
}

const KERNEL_ROOTS: &[&str] =
    &["/lib/modules/", "/usr/lib/modules/", "/boot/", "/etc/modules-load.d/", "/etc/modprobe.d/"];

/// Classify from the rule family and the facts.
pub fn classify(family: RuleFamily, facts: &FactSet) -> ThreatClass {
    if facts.any_crossview_mismatch() {
        return ThreatClass::Unknown;
    }
    let implicated: Vec<_> = facts.iter().filter(|f| f.implicated).collect();
    if implicated.is_empty() {
        return ThreatClass::Unknown;
    }
    if implicated.iter().any(|f| f.body.object_path().is_some_and(|p| KERNEL_ROOTS.iter().any(|r| p.starts_with(r)))) {
        return ThreatClass::Kernel;
    }
    if implicated.iter().any(|f| matches!(f.body, FactBody::Unparseable(_))) {
        return ThreatClass::Unknown;
    }
    if family == RuleFamily::Exec {
        return ThreatClass::UserlandActive;
    }
    let active = implicated.iter().any(|f| match &f.body {
        FactBody::AuditExec(_) | FactBody::ProcessObject(_) | FactBody::Listener(_) => true,
        FactBody::UnitObject(u) => u.is_running() || u.transient,
        _ => false,
    });
    if active {
        return ThreatClass::UserlandActive;
    }
    if !matches!(family, RuleFamily::Persistence | RuleFamily::Privilege) {
        return ThreatClass::Unknown;
    }
    // Every implicated object must be seen from outside the guest, or the guest's
    // view must agree with a consistent crossview.
    let corroborated = implicated.iter().all(|f| match &f.body {
        FactBody::Indicator(_) | FactBody::BaselineRef(_) | FactBody::Backup(_) | FactBody::Snapshot(_) => true,
        FactBody::Crossview(c) => c.consistent,
        body => {
            f.assurance == Assurance::OutOfGuest
                || f.assurance == Assurance::Hypervisor
                || body.object_path().is_some_and(|p| {
                    let mut views = facts.crossviews_for(p).peekable();
                    views.peek().is_some() && views.all(|c| c.consistent)
                })
        }
    });
    if corroborated { ThreatClass::UserlandInert } else { ThreatClass::Unknown }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::tests::{file_fact, sha};
    use crate::facts::{Crossview, Fact, FactAlias, FactSet, ProcessObject};

    #[test]
    fn default_is_unknown_and_mismatch_forces_unknown() {
        assert_eq!(classify(RuleFamily::Persistence, &FactSet::default()), ThreatClass::Unknown);
        let f = file_fact(1, "/etc/systemd/system/x.service", true);
        let set = FactSet::new(vec![f.clone()]).unwrap();
        assert_eq!(classify(RuleFamily::Persistence, &set), ThreatClass::UserlandInert);
        assert_eq!(classify(RuleFamily::Exec, &set), ThreatClass::UserlandActive);
        let cv = Fact::new(
            FactAlias::new(2).unwrap(),
            "crossview",
            Assurance::OutOfGuest,
            1,
            false,
            FactBody::Crossview(Crossview {
                subject_path: "/usr/local/bin/ls".into(),
                guest_sha256: Some(sha('a')),
                out_of_guest_sha256: Some(sha('b')),
                consistent: false,
            }),
        )
        .unwrap();
        // SC-11: rootkit-style hiding must never be classified inert.
        let set = FactSet::new(vec![f, cv]).unwrap();
        assert_eq!(classify(RuleFamily::Persistence, &set), ThreatClass::Unknown);
    }

    #[test]
    fn execution_evidence_is_active_and_kernel_paths_are_kernel() {
        let f = file_fact(1, "/etc/systemd/system/x.service", true);
        let p = Fact::new(
            FactAlias::new(2).unwrap(),
            "qga.processes",
            Assurance::GuestReported,
            1,
            true,
            FactBody::ProcessObject(ProcessObject {
                pid: 35820,
                start_time: 1,
                exe_path: "/usr/bin/python3".into(),
                exe_sha256: sha('d'),
                ppid: 35816,
                euid: 1000,
                auid: u32::MAX,
                session: u32::MAX,
            }),
        )
        .unwrap();
        let set = FactSet::new(vec![f, p]).unwrap();
        assert_eq!(classify(RuleFamily::Persistence, &set), ThreatClass::UserlandActive);
        let k = file_fact(1, "/lib/modules/6.8.0/extra/x.ko", true);
        assert_eq!(classify(RuleFamily::Persistence, &FactSet::new(vec![k]).unwrap()), ThreatClass::Kernel);
    }
}
