//! Explicit maintenance admission. No schedule and no automatic deletion.
use crate::{error::Result, sql::reject};
pub trait FreeSpace {
    fn available_bytes(&self) -> Result<u64>;
}
pub trait LedgerSegments {
    fn prepare_and_seal(&mut self, max_records: u32, max_bytes: u64) -> Result<u64>;
}
#[derive(Debug, Clone, Copy)]
pub struct Usage {
    pub objects: u64,
    pub object_bytes: u64,
    pub mutable_bytes: u64,
    pub prepared: bool,
}
pub fn admit(facts: Usage, space: &dyn FreeSpace, ledger: bool) -> Result<()> {
    let estimate = if facts.prepared {
        0
    } else if ledger {
        16 * 1024 * 1024
    } else {
        8 * 1024 * 1024
    };
    if facts.objects + u64::from(!facts.prepared) > crate::segments::MAX_PARTS as u64
        || facts.object_bytes.saturating_add(estimate) > 2 * 1024 * 1024 * 1024
    {
        return Err(reject("storage_object_capacity"));
    }
    if space.available_bytes()?
        < (2_u64 * 1024 * 1024 * 1024)
            .saturating_add(facts.mutable_bytes.saturating_mul(2))
            .saturating_add(3 * estimate.max(16 * 1024 * 1024))
    {
        return Err(reject("storage_low_free_space"));
    }
    Ok(())
}
/// Coordinator must provide verified policy and usage; default is disabled.
pub fn ledger_cycle(
    enabled: bool,
    facts: Usage,
    space: &dyn FreeSpace,
    ledger: &mut dyn LedgerSegments,
) -> Result<u64> {
    if !enabled {
        return Ok(0);
    }
    admit(facts, space, true)?;
    ledger.prepare_and_seal(1000, 16 * 1024 * 1024)
}
