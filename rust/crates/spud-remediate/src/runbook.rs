//! Fixed owner-only runbooks; no attacker strings are interpolated as commands.
use crate::proposal::RemediationProposal;
pub fn render(_proposal: &RemediationProposal) -> &'static str {
    "Owner review required. Preserve protected evidence and backups. Keep the target held. Verify the signed registry and recovery path. Use an independently reviewed maintenance procedure. Every relaxation needs a fresh owner signature; no shell commands are generated."
}
