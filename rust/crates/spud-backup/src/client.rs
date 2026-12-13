//! Transport injection keeps host contacts out of this library's default path.
//! A production pinned-SSH transport must be separately qualified and wired.
use crate::{
    budget::Budget,
    bundle,
    error::{Result, ensure},
    request::Request,
};
use std::{
    io::Read,
    path::{Path, PathBuf},
};
pub trait Transport {
    fn fetch(&mut self, request: &Request, budget: &Budget) -> Result<Box<dyn Read>>;
}
pub fn receive(transport: &mut dyn Transport, parent: &Path, name: &str, budget: &Budget) -> Result<PathBuf> {
    ensure(budget.deadline().is_some(), "backup_deadline_required")?;
    let source = transport.fetch(&Request::Snapshot(1), budget)?;
    bundle::receive_bundle(source, parent, name, budget)
}
