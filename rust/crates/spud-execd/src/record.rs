//! Fast-track fixed IPC: kind:u8, vmid:u32 BE, level:u8, seconds:u16 BE,
//! manifest_digest:[u8;32]. No strings or carrier-chosen command data.
//! Parsing is not admission: apply must look up/revalidate executor-owned evidence.
use spud_proto::{
    Rejected,
    types::{Layer, LeaseMode, ManifestKind, QuarantineLevel},
};
/// The longest lease a ticket can carry. Admission refuses longer leases before
/// any approval or caps reservation is spent.
pub const MAX_TICKET_SECONDS: u16 = 1800;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Activate = 1,
    Renew = 2,
    Release = 3,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedRecord {
    kind: Kind,
    vmid: u32,
    /// 1 or 2, for Q1 or Q2.
    level: u8,
    seconds: u16,
    digest: [u8; 32],
}
/// The level byte, for the levels [`crate::bridge::LEVELS`] holds and no other.
fn level_byte(level: QuarantineLevel) -> Option<u8> {
    match level {
        QuarantineLevel::Q1 => Some(1),
        QuarantineLevel::Q2 => Some(2),
        QuarantineLevel::Q0 | QuarantineLevel::Q3 => None,
    }
}
fn seconds_fit(kind: Kind, level: QuarantineLevel, seconds: u16) -> bool {
    seconds <= MAX_TICKET_SECONDS
        && (kind == Kind::Release || seconds != 0 && crate::bridge::lease_fits(level, seconds.into()))
}
fn field<const N: usize>(raw: &[u8], start: usize) -> Result<[u8; N], Rejected> {
    raw.get(start..start.saturating_add(N)).and_then(|b| b.try_into().ok()).ok_or(Rejected::new("admitted_record"))
}
impl AdmittedRecord {
    pub fn from_admission(a: &spud_response::admission::Admitted) -> Result<Self, Rejected> {
        let m = a.manifest();
        let level = level_byte(m.level).ok_or(Rejected::new("ipc_profile_unsupported"))?;
        if m.mode != LeaseMode::Lease || m.layers != [Layer::BridgeNft] {
            return Err(Rejected::new("ipc_profile_unsupported"));
        }
        let kind = match m.kind {
            ManifestKind::Activate => Kind::Activate,
            ManifestKind::Renew => Kind::Renew,
            ManifestKind::Release => Kind::Release,
            _ => return Err(Rejected::new("ipc_profile_unsupported")),
        };
        let seconds = u16::try_from(m.seconds.unwrap_or(0)).map_err(|_| Rejected::new("ipc_profile_unsupported"))?;
        if !seconds_fit(kind, m.level, seconds) {
            return Err(Rejected::new("ipc_profile_unsupported"));
        }
        Ok(Self { kind, vmid: a.vmid(), level, seconds, digest: crate::util::hex32(a.digest().as_str())? })
    }
    pub fn kind(&self) -> Kind {
        self.kind
    }
    pub fn vmid(&self) -> u32 {
        self.vmid
    }
    pub fn seconds(&self) -> u16 {
        self.seconds
    }
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
    pub fn encode(&self) -> [u8; 40] {
        let bytes = std::iter::once(self.kind as u8)
            .chain(self.vmid.to_be_bytes())
            .chain(std::iter::once(self.level))
            .chain(self.seconds.to_be_bytes())
            .chain(self.digest);
        let mut out = [0; 40];
        for (dst, src) in out.iter_mut().zip(bytes) {
            *dst = src;
        }
        out
    }
    pub fn parse(raw: &[u8]) -> Result<Self, Rejected> {
        let level = match raw.get(5) {
            Some(1) => QuarantineLevel::Q1,
            Some(2) => QuarantineLevel::Q2,
            _ => return Err(Rejected::new("admitted_record")),
        };
        if raw.len() != 40 {
            return Err(Rejected::new("admitted_record"));
        }
        let kind = match raw.first() {
            Some(1) => Kind::Activate,
            Some(2) => Kind::Renew,
            Some(3) => Kind::Release,
            _ => return Err(Rejected::new("admitted_record")),
        };
        let vmid = u32::from_be_bytes(field(raw, 1)?);
        let seconds = u16::from_be_bytes(field(raw, 6)?);
        if vmid == 0 || vmid > 999999999 || !seconds_fit(kind, level, seconds) {
            return Err(Rejected::new("admitted_record"));
        }
        let level = level_byte(level).ok_or(Rejected::new("admitted_record"))?;
        Ok(Self { kind, vmid, level, seconds, digest: field(raw, 8)? })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_layout_roundtrip_and_profile_rejections() {
        spud_response::denylist::enable_test_site();
        let r = AdmittedRecord { kind: Kind::Activate, vmid: 100, level: 2, seconds: 120, digest: [7; 32] };
        let raw = r.encode();
        assert_eq!(raw.len(), 40);
        assert_eq!(raw.get(..8).unwrap(), &[1, 0, 0, 0, 100, 2, 0, 120]);
        assert_eq!(AdmittedRecord::parse(&raw).unwrap(), r);
        for level in [0, 3, 4, 255] {
            let mut other = raw;
            other[5] = level;
            assert_eq!(AdmittedRecord::parse(&other).unwrap_err().code(), "admitted_record", "{level}");
        }
        // Q1 is another record, not the same one read differently.
        let mut restrict = raw;
        restrict[5] = 1;
        let q1 = AdmittedRecord::parse(&restrict).unwrap();
        assert_ne!(q1, r);
        assert_eq!(q1.encode(), restrict);
        for (seconds, ok) in [(0u16, false), (59, false), (60, true), (1800, true), (1801, false)] {
            let mut other = restrict;
            other[6..8].copy_from_slice(&seconds.to_be_bytes());
            assert_eq!(AdmittedRecord::parse(&other).is_ok(), ok, "{seconds}");
            other[0] = 3;
            assert_eq!(AdmittedRecord::parse(&other).is_ok(), seconds <= 1800, "a release names no duration");
        }
        let mut other = raw;
        other[0] = 255;
        assert!(AdmittedRecord::parse(&other).is_err());
    }
}
