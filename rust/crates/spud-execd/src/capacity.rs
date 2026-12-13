//! Fixed lifetime sizes of the executor's bounded journals, and how full each is.
//!
//! Every journal file is immutable and none is archived yet, so a busy node can
//! fill one. This module only counts entries; it never moves or deletes anything.
//! `--preflight`, every guardian cycle and `lease-status` report the counts, warn
//! from 80 % and name the journal that is full.
use spud_proto::Rejected;
use std::path::Path;

/// Intent journal (`intents/`): about two per lease plus one per renewal.
pub const INTENTS: usize = 1024;
/// Saved original plans (`plans/`): one per activation or renewal.
pub const PLANS: usize = 1024;
/// Hash-chained caps snapshots (`caps/`): about four per lease, plus one per valid signature.
pub const CAPS: usize = 4096;
/// Accepted document serials (`documents/`).
pub const DOCUMENT_SERIALS: usize = 4096;
/// Phone-code custody (`totp/`): one `use-N` per accepted code, plus unfolded failures.
pub const TOTP: usize = 16384;
/// Hardware-key and passkey counters, printed recovery codes and the audit queue.
pub const COUNTERS: usize = 16384;

pub struct Journal {
    /// The directory under the state root, which is also its reported name.
    pub dir: &'static str,
    pub limit: usize,
    /// The refusal a full journal gives.
    pub full: &'static str,
}
pub const JOURNALS: [Journal; 9] = [
    Journal { dir: "intents", limit: INTENTS, full: "intent_capacity" },
    Journal { dir: "plans", limit: PLANS, full: "recovery_capacity" },
    Journal { dir: "caps", limit: CAPS, full: "caps_journal_capacity" },
    Journal { dir: "documents", limit: DOCUMENT_SERIALS, full: "serial_capacity" },
    Journal { dir: "totp", limit: TOTP, full: "totp_capacity" },
    Journal { dir: "one-key-counters", limit: COUNTERS, full: "counter_capacity" },
    Journal { dir: "passkey-counters", limit: COUNTERS, full: "counter_capacity" },
    Journal { dir: "printed-recovery", limit: COUNTERS, full: "recovery_capacity" },
    Journal { dir: "audit", limit: COUNTERS, full: "audit_capacity" },
];

pub struct Usage {
    pub journal: &'static Journal,
    /// Entries counted, at most `limit + 1`. An unreadable directory counts as full.
    pub used: usize,
}
impl Usage {
    /// 80 % or more of the lifetime size is used.
    pub fn warning(&self) -> bool {
        self.used.saturating_mul(5) >= self.journal.limit.saturating_mul(4)
    }
    /// No room for another entry.
    pub fn full(&self) -> bool {
        self.used >= self.journal.limit
    }
    pub fn line(&self) -> String {
        let flag = if self.full() {
            format!(" FULL ({}): new entries refuse", self.journal.full)
        } else if self.warning() {
            " WARNING: 80% or more used".into()
        } else {
            String::new()
        };
        format!("journal {} used={} limit={}{flag}", self.journal.dir, self.used, self.journal.limit)
    }
}

/// Count the entries of every journal present under `root`. Missing directories
/// (a method not in use) are left out. Counting is bounded by each limit.
pub fn usage(root: &Path) -> Vec<Usage> {
    JOURNALS
        .iter()
        .filter_map(|journal| {
            let dir = root.join(journal.dir);
            match std::fs::symlink_metadata(&dir) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
                Ok(m) if m.is_dir() => {}
                _ => return Some(Usage { journal, used: journal.limit }),
            }
            let used = std::fs::read_dir(&dir)
                .map_or(journal.limit, |entries| entries.take(journal.limit.saturating_add(1)).count());
            Some(Usage { journal, used })
        })
        .collect()
}

/// The first full journal's refusal, so a health check fails visibly and by name.
pub fn check(usage: &[Usage]) -> Result<(), Rejected> {
    usage.iter().find(|u| u.full()).map_or(Ok(()), |u| Err(Rejected::new(u.journal.full)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn counts_warns_from_eighty_percent_and_names_the_full_journal() {
        let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        assert!(usage(d.path()).is_empty());
        let intents = d.path().join("intents");
        std::fs::create_dir(&intents).unwrap();
        std::fs::create_dir(d.path().join("caps")).unwrap();
        for seq in 1..=819 {
            std::fs::write(intents.join(format!("{seq}.intent")), b"").unwrap();
        }
        let u = usage(d.path());
        assert_eq!(u.len(), 2);
        assert_eq!((u[0].journal.dir, u[0].used, u[0].warning(), u[0].full()), ("intents", 819, false, false));
        assert_eq!(u[0].line(), "journal intents used=819 limit=1024");
        assert_eq!(u[1].used, 0);
        check(&u).unwrap();
        std::fs::write(intents.join("820.intent"), b"").unwrap();
        let u = usage(d.path());
        assert!(u[0].warning() && !u[0].full());
        assert!(u[0].line().ends_with("WARNING: 80% or more used"));
        for seq in 821..=1100 {
            std::fs::write(intents.join(format!("{seq}.intent")), b"").unwrap();
        }
        let u = usage(d.path());
        assert_eq!(u[0].used, 1025, "counting stops just past the limit");
        assert!(u[0].full());
        assert!(u[0].line().contains("FULL (intent_capacity)"));
        assert_eq!(check(&u).unwrap_err().code(), "intent_capacity");
        // An unreadable entry is not room to spare.
        std::fs::write(d.path().join("audit"), b"not a directory").unwrap();
        let u = usage(d.path());
        assert!(u.iter().any(|u| u.journal.dir == "audit" && u.full()));
    }
}
