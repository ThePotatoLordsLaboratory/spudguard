//! Repository check: every source file has a provenance entry, and adoption tags resolve.
//!
//! The clean-room record (`docs/RUST-AND-REA-PROGRAM.md` section 5.6) keeps, per crate, a
//! `PROVENANCE.json` with one entry per source file, and one decisions file,
//! `rust/specs/ADOPTIONS.json`. This test fails when:
//!
//! 1. a `.rs` file under `rust/crates/<crate>/` (source, tests, examples, binaries) has no entry
//!    in its crate's `PROVENANCE.json`, or the crate has no such file;
//! 2. an entry names an adoption id that is not in the decisions file;
//! 3. an entry, or a `//! adoption: <id>` line in a file, names an adoption whose decision is not
//!    `implement`; a file's `//! adoption:` line must also match its entry.
//!
//! It also rejects an attestation other than `no session exposure` or `not recorded`, and an
//! entry with no commit. Entries whose file no longer exists are reported on stderr, not failed.
//! An entry may also name a file that is not Rust (a recorded fixture); it is checked as an entry
//! like any other, and is noted only when its file is gone, never asked of a file that is not Rust.
//! The check reads only the public tree, so it runs inside the build sandbox.
//!
//! To regenerate the files, see the "Provenance" section of `docs/public/CONTRIBUTING.md`.
#![forbid(unsafe_code)]

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const SKIP_DIRS: &[&str] = &["target", ".git", "__pycache__"];
const ATTESTATIONS: &[&str] = &["no session exposure", "not recorded"];

fn rust_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every file under `dir`, Rust or not, relative to `base`.
fn walk(dir: &Path, base: &Path, out: &mut Vec<String>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if p.is_dir() {
            if !SKIP_DIRS.contains(&name.as_str()) {
                walk(&p, base, out);
            }
        } else if let Ok(rel) = p.strip_prefix(base) {
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
}

/// Ids named on `//! adoption: A, B` lines in the leading comment block of a source text.
fn adoption_lines(text: &str) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for line in text.lines() {
        let t = line.trim_start();
        if !t.starts_with("//!") {
            if t.is_empty() || t.starts_with("//") || t.starts_with("#![") {
                continue;
            }
            break;
        }
        if let Some(rest) = t.trim_start_matches("//!").trim().strip_prefix("adoption:") {
            for id in rest.split(',') {
                let id = id.trim();
                if !id.is_empty() {
                    ids.insert(id.to_string());
                }
            }
        }
    }
    ids
}

struct Crate {
    /// Every `.rs` file, which must have an entry: path relative to the crate dir, adoption lines.
    files: Vec<(String, BTreeSet<String>)>,
    /// Every file of the crate, Rust or not: what an entry may name without a note.
    present: BTreeSet<String>,
    provenance: Option<Value>,
}

/// The entries of every crate whose file is not there (Rust or not): notes, not failures.
fn stale_notes(crates: &BTreeMap<String, Crate>) -> Vec<String> {
    let mut out = Vec::new();
    for (name, c) in crates {
        for m in c.provenance.as_ref().and_then(|p| p["modules"].as_array()).map(Vec::as_slice).unwrap_or(&[]) {
            if let Some(path) = m["path"].as_str()
                && !c.present.contains(path)
            {
                out.push(format!("provenance: note: {name}/{path} has an entry but no file"));
            }
        }
    }
    out
}

/// Pure check over already-loaded data. Returns one message per problem.
fn problems(adoptions: &Value, crates: &BTreeMap<String, Crate>) -> Vec<String> {
    let mut out = Vec::new();
    let mut decision: BTreeMap<String, String> = BTreeMap::new();
    for a in adoptions["adoptions"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        if let (Some(id), Some(d)) = (a["id"].as_str(), a["decision"].as_str()) {
            if !["implement", "defer", "not adopted"].contains(&d) {
                out.push(format!("ADOPTIONS: {id} has unknown decision {d:?}"));
            }
            if decision.insert(id.to_string(), d.to_string()).is_some() {
                out.push(format!("ADOPTIONS: duplicate id {id}"));
            }
        }
    }
    for (name, c) in crates {
        let Some(p) = &c.provenance else {
            if !c.files.is_empty() {
                out.push(format!("{name}: no PROVENANCE.json"));
            }
            continue;
        };
        let mut entries: BTreeMap<&str, &Value> = BTreeMap::new();
        for m in p["modules"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
            match m["path"].as_str() {
                Some(path) => {
                    if entries.insert(path, m).is_some() {
                        out.push(format!("{name}/{path}: duplicate provenance entry"));
                    }
                }
                None => out.push(format!("{name}: provenance entry without a path")),
            }
        }
        for (path, lines) in &c.files {
            let Some(m) = entries.get(path.as_str()) else {
                out.push(format!("{name}/{path}: no provenance entry"));
                continue;
            };
            let ids: BTreeSet<String> = m["adoption_ids"]
                .as_array()
                .map(|v| v.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                .unwrap_or_default();
            for id in ids.iter().chain(lines.iter()) {
                match decision.get(id) {
                    None => out.push(format!("{name}/{path}: adoption id {id} is not in ADOPTIONS.json")),
                    Some(d) if d != "implement" => {
                        out.push(format!("{name}/{path}: adoption {id} has decision {d:?}, not \"implement\""))
                    }
                    Some(_) => {}
                }
            }
            if !lines.is_empty() && *lines != ids {
                out.push(format!("{name}/{path}: `//! adoption:` line does not match the provenance entry"));
            }
            let att = m["attestation"].as_str().unwrap_or("");
            if !ATTESTATIONS.contains(&att) {
                out.push(format!("{name}/{path}: attestation must be one of {ATTESTATIONS:?}"));
            }
            if m["commit"].as_str().unwrap_or("").is_empty() {
                out.push(format!("{name}/{path}: no commit recorded"));
            }
        }
    }
    for note in stale_notes(crates) {
        eprintln!("{note}");
    }
    out
}

fn load_tree() -> (Value, BTreeMap<String, Crate>) {
    let root = rust_root();
    let adoptions: Value = serde_json::from_str(
        &fs::read_to_string(root.join("specs/ADOPTIONS.json")).expect("rust/specs/ADOPTIONS.json must exist"),
    )
    .expect("ADOPTIONS.json must be valid JSON");
    let mut crates = BTreeMap::new();
    for e in fs::read_dir(root.join("crates")).expect("crates dir").flatten() {
        if !e.path().is_dir() {
            continue;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        let mut rels = Vec::new();
        walk(&e.path(), &e.path(), &mut rels);
        rels.sort();
        let present: BTreeSet<String> = rels.iter().cloned().collect();
        let files = rels
            .into_iter()
            .filter(|r| r.ends_with(".rs"))
            .map(|r| {
                let text = fs::read_to_string(e.path().join(&r)).unwrap_or_default();
                let lines = adoption_lines(&text);
                (r, lines)
            })
            .collect();
        let provenance = fs::read_to_string(e.path().join("PROVENANCE.json"))
            .ok()
            .map(|s| serde_json::from_str(&s).expect("PROVENANCE.json must be valid JSON"));
        crates.insert(name, Crate { files, present, provenance });
    }
    (adoptions, crates)
}

#[test]
fn every_source_file_has_provenance_and_adoptions_resolve() {
    let (adoptions, crates) = load_tree();
    assert!(crates.len() > 10, "found too few crates; is the tree layout unchanged?");
    let found = problems(&adoptions, &crates);
    assert!(
        found.is_empty(),
        "provenance check failed ({} problems; regenerate or add entries, see docs/public/CONTRIBUTING.md):\n{}",
        found.len(),
        found.join("\n")
    );
}

// ----- the check itself must fail on the cases it exists for -----

fn mini(entry: Value, lines: &[&str]) -> (Value, BTreeMap<String, Crate>) {
    let adoptions = serde_json::json!({"adoptions": [
        {"id": "CAP-X-01", "decision": "implement"},
        {"id": "CAP-X-02", "decision": "defer"},
        {"id": "CAP-X-03", "decision": "not adopted"}]});
    let mut m = serde_json::json!({"path": "src/a.rs", "adoption_ids": [], "attestation": "not recorded", "commit": "abc1234"});
    if let (Some(mo), Some(eo)) = (m.as_object_mut(), entry.as_object()) {
        for (k, v) in eo {
            mo.insert(k.clone(), v.clone());
        }
    }
    let c = Crate {
        files: vec![("src/a.rs".into(), lines.iter().map(|s| s.to_string()).collect())],
        present: BTreeSet::from(["src/a.rs".to_string()]),
        provenance: Some(serde_json::json!({"modules": [m]})),
    };
    (adoptions, BTreeMap::from([("c".to_string(), c)]))
}

#[test]
fn accepts_a_complete_entry() {
    let (a, c) = mini(serde_json::json!({"adoption_ids": ["CAP-X-01"]}), &[]);
    assert!(problems(&a, &c).is_empty());
}

#[test]
fn fails_on_a_file_without_an_entry() {
    let (a, mut c) = mini(serde_json::json!({}), &[]);
    if let Some(cr) = c.get_mut("c") {
        cr.files.push(("src/new.rs".into(), BTreeSet::new()));
        cr.present.insert("src/new.rs".into());
    }
    let p = problems(&a, &c);
    assert!(p.iter().any(|m| m.contains("src/new.rs: no provenance entry")), "{p:?}");
}

#[test]
fn fails_on_a_crate_without_a_provenance_file() {
    let (a, mut c) = mini(serde_json::json!({}), &[]);
    if let Some(cr) = c.get_mut("c") {
        cr.provenance = None;
    }
    assert!(problems(&a, &c).iter().any(|m| m.contains("no PROVENANCE.json")));
}

#[test]
fn fails_on_an_unknown_adoption_id() {
    let (a, c) = mini(serde_json::json!({"adoption_ids": ["CAP-X-99"]}), &[]);
    assert!(problems(&a, &c).iter().any(|m| m.contains("not in ADOPTIONS.json")));
}

#[test]
fn fails_when_the_decision_is_not_implement() {
    for id in ["CAP-X-02", "CAP-X-03"] {
        let (a, c) = mini(serde_json::json!({"adoption_ids": [id]}), &[]);
        assert!(problems(&a, &c).iter().any(|m| m.contains("not \"implement\"")), "{id}");
    }
}

#[test]
fn fails_on_an_adoption_comment_that_disagrees() {
    let (a, c) = mini(serde_json::json!({"adoption_ids": ["CAP-X-01"]}), &["CAP-X-02"]);
    let p = problems(&a, &c);
    assert!(p.iter().any(|m| m.contains("not \"implement\"")), "{p:?}");
    assert!(p.iter().any(|m| m.contains("does not match")), "{p:?}");
}

#[test]
fn fails_on_a_bad_attestation_or_missing_commit() {
    let (a, c) = mini(serde_json::json!({"attestation": "independent"}), &[]);
    assert!(problems(&a, &c).iter().any(|m| m.contains("attestation")));
    let (a, c) = mini(serde_json::json!({"commit": ""}), &[]);
    assert!(problems(&a, &c).iter().any(|m| m.contains("no commit")));
}

#[test]
fn reads_adoption_comment_lines() {
    let t = "//! Title.\n//! adoption: CAP-X-01, CAP-X-02\n//!\nuse x;\n//! adoption: CAP-X-09\n";
    let ids = adoption_lines(t);
    assert_eq!(ids, BTreeSet::from(["CAP-X-01".to_string(), "CAP-X-02".to_string()]));
}

/// 28E-L9: a recorded fixture that is not Rust and is there gives no note; one that is gone
/// still does; a `.rs` file without an entry is still a failure, and a file that is not Rust
/// needs no entry.
#[test]
fn a_recorded_fixture_that_is_not_rust_is_noted_only_when_it_is_gone() {
    let fixture = |path: &str| serde_json::json!({"path": path, "adoption_ids": [], "attestation": "not recorded", "commit": "abc1234"});
    let (a, mut c) = mini(serde_json::json!({}), &[]);
    if let Some(cr) = c.get_mut("c") {
        let modules = cr.provenance.as_mut().and_then(|p| p["modules"].as_array_mut()).unwrap();
        modules.push(fixture("tests/fixtures/state.json"));
        modules.push(fixture("tests/fixtures/gone.json"));
        cr.present.insert("tests/fixtures/state.json".into());
        // A file that is not Rust and has no entry: nothing asked of it.
        cr.present.insert("tests/fixtures/unrecorded.c".into());
    }
    assert!(problems(&a, &c).is_empty(), "{:?}", problems(&a, &c));
    assert_eq!(stale_notes(&c), vec!["provenance: note: c/tests/fixtures/gone.json has an entry but no file".to_string()]);
    // A Rust file without an entry is still a failure.
    if let Some(cr) = c.get_mut("c") {
        cr.files.push(("tests/new.rs".into(), BTreeSet::new()));
        cr.present.insert("tests/new.rs".into());
    }
    assert!(problems(&a, &c).iter().any(|m| m.contains("tests/new.rs: no provenance entry")));
}

/// The real tree: every recorded file that is not Rust is there, so no note names one.
#[test]
fn the_tree_s_recorded_fixtures_are_all_there() {
    let (_, crates) = load_tree();
    let notes = stale_notes(&crates);
    assert!(notes.iter().all(|n| n.ends_with(".rs has an entry but no file")), "{notes:?}");
}
