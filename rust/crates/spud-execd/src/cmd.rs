//! Fixed process descriptions. No shell, environment inheritance or user program path.
//! The deployment adapter must enforce wall timeout and output caps before returning.
use spud_proto::Rejected;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Program {
    Nft,
    SshKeygen,
}
impl Program {
    pub fn path(self) -> &'static str {
        match self {
            Self::Nft => crate::paths::NFT,
            Self::SshKeygen => crate::paths::SSH_KEYGEN,
        }
    }
}
pub struct CommandSpec {
    pub program: Program,
    pub argv: Vec<String>,
    pub stdin: Vec<u8>,
    pub timeout_ms: u32,
    pub max_output: usize,
}
pub trait CommandBackend {
    fn execute(&mut self, spec: &CommandSpec) -> Result<Vec<u8>, Rejected>;
}
/// Default backend is intentionally unavailable until service custody/qualification.
pub struct Unqualified;
impl CommandBackend for Unqualified {
    fn execute(&mut self, _: &CommandSpec) -> Result<Vec<u8>, Rejected> {
        Err(Rejected::new("external_backend_unqualified"))
    }
}
