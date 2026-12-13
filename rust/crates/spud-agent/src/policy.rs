//! Local capability ceiling: remote candidates may only narrow it.
use crate::error::{AgentError, reject};
use serde::Deserialize;
use std::collections::BTreeSet;
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub generation: u64,
    pub sources: BTreeSet<String>,
    pub max_records: usize,
    pub max_spool_bytes: u64,
}
impl Policy {
    pub fn validate(&self) -> Result<(), AgentError> {
        if self.generation == 0
            || self.sources.len() > 16
            || self.sources.iter().any(|s| {
                !matches!(s.as_str(), "tail" | "journal" | "audit" | "fim" | "health" | "inventory" | "net")
            })
            || !(1..=1000).contains(&self.max_records)
            || self.max_spool_bytes == 0
            || self.max_spool_bytes > 64 * 1024 * 1024
        {
            return Err(reject("policy_bounds"));
        }
        Ok(())
    }
    pub fn narrow(&self, candidate: &Self) -> Result<(), AgentError> {
        self.validate()?;
        candidate.validate()?;
        if candidate.generation < self.generation
            || !candidate.sources.is_subset(&self.sources)
            || candidate.max_records > self.max_records
            || candidate.max_spool_bytes > self.max_spool_bytes
        {
            return Err(reject("policy_escalation"));
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn remote_policy_can_only_narrow_local_ceiling() {
        let ceiling =
            Policy { generation: 1, sources: ["tail".into()].into(), max_records: 100, max_spool_bytes: 1024 };
        let mut remote = ceiling.clone();
        remote.max_records = 10;
        assert!(ceiling.narrow(&remote).is_ok());
        remote.sources.insert("fim".into());
        assert!(ceiling.narrow(&remote).is_err());
        remote.sources.clear();
        remote.max_spool_bytes = 1025;
        assert!(ceiling.narrow(&remote).is_err());
    }
}
