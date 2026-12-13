//! Pure forced-command admission; does not execute sudo or shell commands.
use crate::{
    error::{Result, ensure},
    request::Request,
};
pub fn admit(command: &str, extra_arguments: usize) -> Result<Vec<u8>> {
    ensure(extra_arguments == 0, "backup_command_not_allowed")?;
    Ok(Request::from_command(command)?.encode())
}
