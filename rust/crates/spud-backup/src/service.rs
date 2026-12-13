//! Restricted read-only service adapter. Transport and identity enforcement are
//! supplied by the coordinator; protocol parsing never selects a file path.
use crate::{
    budget::Budget,
    error::{Result, ensure},
    request::Request,
};
use std::io::Write;
pub trait ReadService {
    fn snapshot(&mut self, version: u8, out: &mut dyn Write, budget: &Budget) -> Result<()>;
    fn part(&mut self, ledger: bool, sha256: &str, out: &mut dyn Write, budget: &Budget) -> Result<()>;
}
pub fn serve(
    bytes: &[u8],
    identity_authorized: bool,
    backend: &mut dyn ReadService,
    out: &mut dyn Write,
    budget: &Budget,
) -> Result<()> {
    ensure(identity_authorized, "backup_identity_refused")?;
    budget.check("backup_deadline")?;
    match Request::parse(bytes)? {
        Request::Snapshot(v) => backend.snapshot(v, out, budget),
        Request::Part(h) => backend.part(false, &h, out, budget),
        Request::LedgerPart(h) => backend.part(true, &h, out, budget),
    }
}
