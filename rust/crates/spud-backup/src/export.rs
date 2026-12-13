//! Coherent fixed-store export through SQLite online backup. Never raw-copy a
//! live database. A read snapshot covers all stores before any copy is made.
use crate::{
    budget::Budget,
    bundle,
    error::{BackupError, Result, ensure},
    files::{self, FileFact},
    sqlite, verify, wire,
};
use spud_proto::{Map, Value};
use spud_store::{DbPath, OpenOptions};
use std::{collections::BTreeMap, io::Write, path::Path};
pub fn capture(
    root: &Path,
    stage: &Path,
    operator: Option<&Path>,
    budget: &Budget,
) -> Result<BTreeMap<String, FileFact>> {
    files::empty_stage(stage)?;
    ensure(!files::lexists(&root.join("archive-segments"))?, "segmented_backup_not_supported")?;
    let q = DbPath::new(files::absolute(&root.join("queue.sqlite"))?)?;
    let mut db = spud_store::open_ro(&q, &OpenOptions::read_only())?;
    budget.install(&mut db)?;
    let mut names = vec![("queue.sqlite", "main"), ("ledger.sqlite", "audit"), ("archive.sqlite", "cold")];
    db.attach(&DbPath::new(files::absolute(&root.join("ledger.sqlite"))?)?, "audit", &OpenOptions::read_only())?;
    db.attach(&DbPath::new(files::absolute(&root.join("archive.sqlite"))?)?, "cold", &OpenOptions::read_only())?;
    if let Some(path) = operator {
        db.attach(&DbPath::new(files::absolute(path)?)?, "operator", &OpenOptions::read_only())?;
        names.push(("operator.sqlite", "operator"));
    }
    for (_, alias) in &names {
        ensure(sqlite::journal_mode(&db, alias)? == "delete", "backup_requires_delete_journal")?;
    }
    db.execute_batch("BEGIN")?;
    db.query_row("SELECT (SELECT count(*) FROM main.events),(SELECT count(*) FROM audit.entries),(SELECT count(*) FROM cold.events)",[],|_|Ok(()))?;
    if operator.is_some() {
        db.query_row("SELECT count(*) FROM operator.audit", [], |_| Ok(()))?;
    }
    ensure(!sqlite::has_ledger_prefixes(&db, "audit")?, "ledger_prefix_backup_not_supported")?;
    for (name, alias) in &names {
        sqlite::backup_alias(
            &db,
            alias,
            &stage.join(name),
            bundle::limit(name).unwrap_or(0),
            "backup_size_limit",
            budget,
            "backup_validation_deadline",
        )?;
    }
    db.execute_batch("ROLLBACK")?;
    db.close()?;
    ensure(!files::lexists(&root.join("archive-segments"))?, "segmented_backup_not_supported")?;
    verify::snapshot(stage, operator.is_some(), budget)?;
    let mut facts = BTreeMap::new();
    for (name, _) in names {
        let fact = files::copy_checked(
            &stage.join(name),
            None,
            bundle::limit(name).unwrap_or(0),
            budget,
            files::SNAPSHOT_COPY,
        )?;
        facts.insert(name.to_owned(), fact);
    }
    let mut m = Map::new();
    m.insert("schema_version".into(), 1.into());
    // A time no receiver accepts would make this a backup that can never be restored.
    let wall = budget.wall();
    ensure(wall >= 0.0, "invalid_manifest_time")?;
    let created = Value::from_f64(wall).ok_or(BackupError::rejected("invalid_manifest_time"))?;
    m.insert("created_at".into(), created);
    m.insert("files".into(), Value::Object(facts.iter().map(|(n, f)| (n.clone(), f.to_value())).collect()));
    spud_store::fs::write_private_file_atomic(
        &stage.join("manifest.json"),
        &spud_proto::canonical::to_vec(&Value::Object(m)),
    )?;
    Ok(facts)
}
pub fn export_snapshot<W: Write>(
    destination: W,
    root: &Path,
    temporary: &Path,
    operator: Option<&Path>,
    budget: &Budget,
) -> Result<()> {
    let stage = files::TempDir::new(Some(temporary), ".export-")?;
    let facts = capture(root, stage.path(), operator, budget)?;
    let mut gz = wire::gzip_writer(destination);
    {
        let mut tar = wire::TarWriter::new(&mut gz);
        let manifest = spud_store::fs::read_private_file_bounded(
            &stage.path().join("manifest.json"),
            65_536,
            spud_store::fs::ModeRule::ExactlyOwnerRw,
        )?;
        bundle::manifest(&manifest, &facts)?;
        tar.append_bytes("manifest.json", &manifest, budget)?;
        // Compare the bytes sent with the facts in this manifest. Keep the leased
        // reader for both passes, even for a large archive.
        for (name, fact) in &facts {
            crate::snapshot::append_snapshot_file(&mut tar, name, &stage.path().join(name), fact, budget)?;
        }
        tar.finish()?;
    }
    gz.finish()?;
    Ok(())
}
