//! Port-scoped typed batches. No operation can address a host interface or another table.
//! Translation to live nft syntax and pinned static-table lint require external qualification.
use spud_proto::types::{ActionManifest, AssetClass, Layer, LeaseMode, ManifestKind, QuarantineLevel};
use spud_proto::{Rejected, Sha256Hex, Value};
use spud_response::{
    allowance::{AllowanceSet, Element, check_compiled, same_24},
    denylist::Denylist,
    registry::{L4Proto, RegistryTarget},
};
/// The levels this executor can put in force: isolate, and restrict (isolate with the registry's
/// listed service clients let in). Q3 and everything that changes a guest stay refused.
pub const LEVELS: [QuarantineLevel; 2] = [QuarantineLevel::Q2, QuarantineLevel::Q1];
/// The shortest Q1 lease. The longest is [`crate::record::MAX_TICKET_SECONDS`], as for Q2.
pub const MIN_RESTRICT_SECONDS: u32 = 60;
/// Whether a lease at `level` may be this long. The target, the policy and the ticket bound it too.
pub(crate) fn lease_fits(level: QuarantineLevel, seconds: u32) -> bool {
    level != QuarantineLevel::Q1
        || (MIN_RESTRICT_SECONDS..=u32::from(crate::record::MAX_TICKET_SECONDS)).contains(&seconds)
}
/// The change requests this executor takes, before anything is spent on one.
pub(crate) fn check_profile(m: &ActionManifest) -> Result<(), Rejected> {
    use ManifestKind as K;
    let kind = match m.level {
        QuarantineLevel::Q1 => matches!(m.kind, K::Activate | K::Renew | K::Release),
        QuarantineLevel::Q2 => matches!(m.kind, K::Activate | K::Renew | K::Release | K::Unfreeze),
        QuarantineLevel::Q0 | QuarantineLevel::Q3 => false,
    };
    if !kind || m.mode != LeaseMode::Lease || m.layers != [Layer::BridgeNft] {
        return Err(Rejected::new("bridge_profile_unsupported"));
    }
    if m.seconds.is_some_and(|s| !lease_fits(m.level, s)) {
        return Err(Rejected::new("lease_duration"));
    }
    Ok(())
}
/// The static table's flow rules are TCP. A service flow in another protocol could be added to
/// its sets and would let nothing through, and no listing with one in it would be accepted:
/// not the readback, not the removal.
///
/// It lets a flow in only from the gateway's MAC, so a service client on the target's own segment
/// never gets in; its elements would only open ARP and replies towards it.
///
/// Both are refused before anything is in force.
pub(crate) fn check_renderable(t: &RegistryTarget, set: &AllowanceSet) -> Result<(), Rejected> {
    let other = set.elements.iter().any(|e| {
        matches!(e, Element::InitOut4 { proto, .. } | Element::ReplyOut4 { proto, .. }
            | Element::InitIn4 { proto, .. } | Element::ReplyIn4 { proto, .. } if *proto != L4Proto::Tcp)
    });
    if other {
        return Err(Rejected::new("bridge_service_protocol"));
    }
    let beside = |client| t.ipv4.iter().chain(&t.dhcp_reservation).any(|own| same_24(*own, client));
    if set.level == QuarantineLevel::Q1 && t.allowances.q1_service_in.iter().any(|f| beside(f.client_ip)) {
        return Err(Rejected::new("bridge_service_same_segment"));
    }
    Ok(())
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port(String);
impl Port {
    pub fn for_target(t: &RegistryTarget, index: u8) -> Result<Self, Rejected> {
        Denylist::compiled().check(&t.subject(&t.macs()))?;
        Self::for_cleanup(t, index)
    }
    fn for_cleanup(t: &RegistryTarget, index: u8) -> Result<Self, Rejected> {
        t.validate()?;
        if !t.nics.iter().any(|n| n.index == index) {
            return Err(Rejected::new("port_not_registered"));
        }
        let prefix = match t.class {
            AssetClass::PveQemu => "tap",
            AssetClass::PveLxc => "veth",
            _ => return Err(Rejected::new("port_class")),
        };
        let name = format!("{prefix}{}i{index}", t.vmid);
        if name.len() > 15 {
            return Err(Rejected::new("port_length"));
        }
        Ok(Self(name))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[derive(Clone, Debug)]
pub struct Batch {
    ports: Vec<Port>,
    pins: Vec<(Port, String, std::net::Ipv4Addr)>,
    gateway_mac: Option<String>,
    target_digest: Sha256Hex,
    allowances: AllowanceSet,
    seconds: Option<u32>,
    cleanup_only: bool,
}
impl Batch {
    pub fn build(
        t: &RegistryTarget,
        set: AllowanceSet,
        mode: LeaseMode,
        seconds: Option<u32>,
    ) -> Result<Self, Rejected> {
        Self::build_inner(t, set, mode, seconds, false)
    }
    /// Reconstruction for removal/readback only; this batch cannot create effects.
    pub(crate) fn cleanup(
        t: &RegistryTarget,
        set: AllowanceSet,
        mode: LeaseMode,
        seconds: Option<u32>,
    ) -> Result<Self, Rejected> {
        Self::build_inner(t, set, mode, seconds, true)
    }
    fn build_inner(
        t: &RegistryTarget,
        set: AllowanceSet,
        mode: LeaseMode,
        seconds: Option<u32>,
        cleanup_only: bool,
    ) -> Result<Self, Rejected> {
        if !cleanup_only {
            Denylist::compiled().check(&t.subject(&t.macs()))?;
        }
        if !t.levels.contains(&set.level) || !t.modes.contains(&mode) || !set.level.allows_mode(mode) {
            return Err(Rejected::new("level_mode_not_allowed"));
        }
        check_compiled(&set)?;
        // Only the exact locally resolved allowances may be rendered, not caller-authored tuples.
        if set != spud_response::allowance::resolve(t, set.level, &[], &Denylist::compiled())? {
            return Err(Rejected::new("allowances_digest_mismatch"));
        }
        match (mode, seconds) {
            (LeaseMode::Lease, Some(s)) if s > 0 && s <= t.max_lease_s && s <= 3600 => {}
            (LeaseMode::Hold, None) => {}
            _ => return Err(Rejected::new("manifest_seconds")),
        }
        if mode != LeaseMode::Lease || !LEVELS.contains(&set.level) {
            return Err(Rejected::new("bridge_profile_unsupported"));
        }
        // A batch that only removes or reads back names no duration of its own.
        if !cleanup_only && seconds.is_some_and(|s| !lease_fits(set.level, s)) {
            return Err(Rejected::new("manifest_seconds"));
        }
        check_renderable(t, &set)?;
        let ip =
            t.dhcp_reservation.or_else(|| t.ipv4.first().copied()).ok_or(Rejected::new("target_address_missing"))?;
        let pins = t
            .nics
            .iter()
            .map(|n| {
                Ok((
                    if cleanup_only { Port::for_cleanup(t, n.index)? } else { Port::for_target(t, n.index)? },
                    n.mac.to_ascii_lowercase(),
                    ip,
                ))
            })
            .collect::<Result<Vec<_>, Rejected>>()?;
        let ports = t
            .nics
            .iter()
            .map(|n| if cleanup_only { Port::for_cleanup(t, n.index) } else { Port::for_target(t, n.index) })
            .collect::<Result<Vec<_>, _>>()?;
        let target_digest = spud_proto::digest(t).map_err(|_| Rejected::new("target_encoding"))?;
        Ok(Self { ports, pins, gateway_mac: None, target_digest, allowances: set, seconds, cleanup_only })
    }
    pub(crate) fn require_activation(&self) -> Result<(), Rejected> {
        if self.cleanup_only { Err(Rejected::new("recovery_cannot_reapply")) } else { Ok(()) }
    }
    /// Dispatch copy capped by the immutable admitted deadline, never an extension.
    pub(crate) fn bounded(
        &self,
        authority: &mut spud_response::deadline::EffectAuthority<'_>,
    ) -> Result<Self, Rejected> {
        self.require_activation()?;
        let mut batch = self.clone();
        batch.seconds = match (self.seconds, authority.remaining_seconds()?) {
            (Some(s), Some(remaining)) => Some(s.min(remaining)),
            (None, None) => None,
            _ => return Err(Rejected::new("admitted_batch_mismatch")),
        };
        Ok(batch)
    }
    /// Gateway identity must come from trusted local configuration, never the courier.
    pub fn with_gateway_mac(mut self, mac: &str) -> Result<Self, Rejected> {
        let parts: Vec<_> = mac.split(':').collect();
        if parts.len() != 6 || parts.iter().any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit())) {
            return Err(Rejected::new("gateway_mac_invalid"));
        }
        let first = u8::from_str_radix(parts.first().copied().unwrap_or(""), 16)
            .map_err(|_| Rejected::new("gateway_mac_invalid"))?;
        if first & 1 != 0 || mac == "00:00:00:00:00:00" {
            return Err(Rejected::new("gateway_mac_invalid"));
        }
        self.gateway_mac = Some(mac.to_ascii_lowercase());
        Ok(self)
    }
    pub(crate) fn pins(&self) -> &[(Port, String, std::net::Ipv4Addr)] {
        &self.pins
    }
    pub(crate) fn gateway_mac(&self) -> Result<&str, Rejected> {
        self.gateway_mac.as_deref().ok_or(Rejected::new("gateway_identity_missing"))
    }
    pub fn ports(&self) -> &[Port] {
        &self.ports
    }
    pub fn seconds(&self) -> Option<u32> {
        self.seconds
    }
    pub fn level(&self) -> QuarantineLevel {
        self.allowances.level
    }
    pub fn target_digest(&self) -> &Sha256Hex {
        &self.target_digest
    }
    pub fn allowances(&self) -> &AllowanceSet {
        &self.allowances
    }
    pub fn digest(&self) -> Sha256Hex {
        spud_proto::digest::digest_value(&Value::Object(spud_proto::map_of([
            ("ports", Value::Array(self.ports.iter().map(|p| Value::from(p.as_str())).collect())),
            ("target_digest", Value::from(self.target_digest.as_str())),
            ("gateway_mac", self.gateway_mac.as_deref().map(Value::from).unwrap_or(Value::Null)),
            ("allowances", self.allowances.to_value()),
            ("seconds", self.seconds.map(|s| Value::from(u64::from(s))).unwrap_or(Value::Null)),
        ])))
    }
}
/// Implementors must atomically update only elements in the pinned static table;
/// readback must prove exact element equality and the entire pinned rule hash.
/// `apply` MUST re-read authority at actual commit and cap every element timeout
/// by both batch.seconds() and authority.remaining_seconds(). No live adapter is qualified.
pub trait NftRunner {
    fn apply(
        &mut self,
        batch: &Batch,
        authority: &mut spud_response::deadline::EffectAuthority<'_>,
    ) -> Result<(), Rejected>;
    fn readback(&mut self, batch: &Batch) -> Result<bool, Rejected>;
    fn remove(&mut self, batch: &Batch) -> Result<(), Rejected>;
    fn absent(&mut self, batch: &Batch) -> Result<bool, Rejected>;
    /// [`Self::remove`] and [`Self::absent`] for the members saved with a lease, which are what
    /// went in whatever the site and the registry say by now.
    fn remove_saved(&mut self, members: &[crate::nft::Member]) -> Result<(), Rejected>;
    fn saved_absent(&mut self, members: &[crate::nft::Member]) -> Result<bool, Rejected>;
}
/// Bounded strict decoder for a future qualified nft adapter. Decoding is not lint acceptance.
pub fn parse_readback(raw: &[u8]) -> Result<Value, Rejected> {
    let limits = spud_proto::strict::Limits {
        max_bytes: 1_048_576,
        max_container_items: 32768,
        max_total_values: 131072,
        ..spud_proto::strict::Limits::MANIFEST
    };
    spud_proto::strict::parse(raw, &limits).map_err(|e| Rejected::new(e.code()))
}

/// Fail-closed placeholder while the live renderer, timing and custody adapter
/// remain unqualified. No host program is invoked by this producer.
pub struct UnqualifiedRunner;
impl NftRunner for UnqualifiedRunner {
    fn apply(&mut self, _: &Batch, _: &mut spud_response::deadline::EffectAuthority<'_>) -> Result<(), Rejected> {
        Err(Rejected::new("layer_backend_unqualified"))
    }
    fn readback(&mut self, _: &Batch) -> Result<bool, Rejected> {
        Err(Rejected::new("layer_backend_unqualified"))
    }
    fn remove(&mut self, _: &Batch) -> Result<(), Rejected> {
        Err(Rejected::new("layer_backend_unqualified"))
    }
    fn absent(&mut self, _: &Batch) -> Result<bool, Rejected> {
        Err(Rejected::new("layer_backend_unqualified"))
    }
    fn remove_saved(&mut self, _: &[crate::nft::Member]) -> Result<(), Rejected> {
        Err(Rejected::new("layer_backend_unqualified"))
    }
    fn saved_absent(&mut self, _: &[crate::nft::Member]) -> Result<bool, Rejected> {
        Err(Rejected::new("layer_backend_unqualified"))
    }
}
