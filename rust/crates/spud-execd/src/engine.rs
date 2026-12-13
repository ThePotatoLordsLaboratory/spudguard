//! Injection boundary for apply/readback/undo. No production host runner is registered.
use crate::bridge::{Batch, NftRunner};
use spud_proto::{Rejected, types::Layer};
use spud_response::{containment::Containment, engine::LayerDriver};
pub trait StateStore: spud_response::intent::IntentStore {}
impl<T: spud_response::intent::IntentStore> StateStore for T {}
pub struct BridgeDriver<'a> {
    batch: &'a Batch,
    runner: &'a mut dyn NftRunner,
    target_id: String,
    manifest_id: spud_proto::types::ManifestId,
    containment_id: Option<spud_proto::types::LeaseId>,
}
impl<'a> BridgeDriver<'a> {
    pub fn new(
        a: &spud_response::admission::Admitted,
        batch: &'a Batch,
        runner: &'a mut dyn NftRunner,
    ) -> Result<Self, Rejected> {
        let m = a.manifest();
        if a.target_digest() != batch.target_digest()
            || m.allowances_digest != batch.allowances().digest()
            || m.level != batch.level()
            || m.seconds != batch.seconds()
        {
            return Err(Rejected::new("admitted_batch_mismatch"));
        }
        Ok(Self {
            batch,
            runner,
            target_id: m.target_id.clone(),
            manifest_id: m.manifest_id,
            containment_id: m.containment_id,
        })
    }

    fn check(&self, l: Layer, c: &Containment) -> Result<(), Rejected> {
        if self.containment_id.map_or(c.manifest_id != self.manifest_id, |id| id != c.lease_id)
            || c.target_id != self.target_id
            || l != Layer::BridgeNft
            || self.batch.level() != c.level
            || self.batch.seconds().is_some() != (c.mode == spud_proto::types::LeaseMode::Lease)
        {
            return Err(Rejected::new("layer_backend_unqualified"));
        }
        Ok(())
    }
}
impl LayerDriver for BridgeDriver<'_> {
    fn apply(
        &mut self,
        l: Layer,
        c: &Containment,
        authority: &mut spud_response::deadline::EffectAuthority<'_>,
    ) -> Result<(), Rejected> {
        self.check(l, c)?;
        let bounded = self.batch.bounded(authority)?;
        self.runner.apply(&bounded, authority)
    }
    fn verify(&mut self, l: Layer, c: &Containment) -> Result<bool, Rejected> {
        self.check(l, c)?;
        self.runner.readback(self.batch)
    }
    fn undo(&mut self, l: Layer, c: &Containment) -> Result<(), Rejected> {
        self.check(l, c)?;
        self.runner.remove(self.batch)
    }
    fn absent(&mut self, l: Layer, c: &Containment) -> Result<bool, Rejected> {
        self.check(l, c)?;
        self.runner.absent(self.batch)
    }
}
