//! Credentials are opaque zeroized values and never part of the public view.
use crate::error::{Result, ensure};
use std::path::Path;
use zeroize::Zeroizing;
pub struct Credential(Zeroizing<Vec<u8>>);
impl Credential {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = spud_store::fs::read_private_file_bounded(path, 16384, spud_store::fs::ModeRule::ExactlyOwnerRw)?;
        ensure(!bytes.is_empty(), "provider_credential_invalid")?;
        Ok(Self(Zeroizing::new(bytes)))
    }
    pub fn with_bytes<T>(&self, use_secret: impl FnOnce(&[u8]) -> T) -> T {
        use_secret(&self.0)
    }
}
#[derive(Debug, Clone, Copy)]
pub enum Status {
    NotConfigured,
    Ready,
    Failed,
}
pub fn public_view(status: Status) -> spud_proto::Value {
    spud_proto::Value::Object(spud_proto::map_of([
        (
            "status",
            match status {
                Status::NotConfigured => "not_configured",
                Status::Ready => "ready",
                Status::Failed => "failed",
            },
        ),
        ("execution", "none"),
    ]))
}
