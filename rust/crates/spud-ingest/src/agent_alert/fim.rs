//! The `syscheck` member from an extended file-integrity event (`spud-agent` `fim_watch`,
//! kind `fim_extended`).
//!
//! `event` is `added`, `modified` or `deleted`; `path` is the watched root joined with the
//! relative path the agent carries. The before and after values are the agent's own
//! observations, under `<name>_before` / `<name>_after`: `size`, `perm` (as `ls` prints the
//! permission bits), `uid`, `gid`, `inode`, `mtime` (UTC, seconds) and `sha256` when the
//! agent hashed the content. `changed_attributes` names what differs. The agent does not
//! collect MD5, SHA-1, owner names or content, so none of those appear.
//!
//! A name the agent could not carry whole (too long, or not UTF-8) is whatever the person who
//! made the file chose, so it does not hide the change. `path` then holds what was carried, cut
//! at 4,096 bytes in all ([`MAX_PATH`]), and ends in a mark with part of the agent's hash of the
//! whole name; `path_incomplete` is `true` and `path_sha256` is that hash. A real file name may
//! hold any text, this mark too, so the mark is for a reader only: `path_incomplete` says it.
use spud_proto::{Map, Value};

/// The longest `path`, in bytes: what the file-area check (`intake::fim_area`) reads, and well
/// below what the rules take in a record.
const MAX_PATH: usize = 4_096;

/// The decoder name for each event kind.
pub(crate) fn decoder_name(event: &str) -> &'static str {
    match event {
        "added" => "syscheck_new_entry",
        "deleted" => "syscheck_deleted",
        _ => "syscheck_integrity_changed",
    }
}

/// The `syscheck` member, or the evidence-only reason.
pub(crate) fn syscheck(data: &Map) -> Result<Map, &'static str> {
    if data.get("initial_baseline").and_then(Value::as_bool) != Some(false) {
        return Err("fim_baseline");
    }
    let change = data.get("change").and_then(Value::as_str).ok_or("fim_shape")?;
    let old = data.get("old").and_then(Value::as_object);
    let new = data.get("new").and_then(Value::as_object);
    let event = match (change, old, new) {
        ("baseline", _, _) => return Err("fim_baseline"),
        (_, None, Some(_)) => "added",
        (_, Some(_), None) => "deleted",
        (_, Some(_), Some(_)) => "modified",
        (_, None, None) => return Err("fim_shape"),
    };
    let (path, cut_name_hash) = absolute(data)?;
    let mut out = Map::new();
    out.insert("path".into(), Value::from(path));
    if let Some(hash) = cut_name_hash {
        out.insert("path_incomplete".into(), Value::Bool(true));
        out.insert("path_sha256".into(), Value::from(hash));
    }
    out.insert("event".into(), Value::from(event));
    if let (Some(o), Some(n)) = (old, new) {
        let changed: Vec<Value> = [
            ("size", "size"),
            ("mode", "permission"),
            ("uid", "uid"),
            ("gid", "gid"),
            ("inode", "inode"),
            ("mtime_ns", "mtime"),
            ("sha256", "sha256"),
        ]
        .iter()
        .filter(|(k, _)| o.get(*k).is_some_and(|a| n.get(*k).is_some_and(|b| a != b)))
        .map(|(_, name)| Value::from(*name))
        .collect();
        out.insert("changed_attributes".into(), Value::Array(changed));
    }
    for (side, entry) in [("before", old), ("after", new)] {
        let Some(e) = entry else { continue };
        let mut put = |name: &str, v: Option<Value>| {
            if let Some(v) = v {
                out.insert(format!("{name}_{side}"), v);
            }
        };
        put("size", e.get("size").and_then(Value::as_u64).map(|v| Value::from(v.to_string())));
        put("perm", e.get("mode").and_then(Value::as_u64).map(|m| Value::from(perm(m))));
        put("uid", e.get("uid").and_then(Value::as_u64).map(|v| Value::from(v.to_string())));
        put("gid", e.get("gid").and_then(Value::as_u64).map(|v| Value::from(v.to_string())));
        put("inode", e.get("inode").and_then(Value::as_u64).map(|v| Value::from(spud_proto::Number::from_u64(v))));
        put("mtime", e.get("mtime_ns").and_then(Value::as_i64).and_then(mtime).map(Value::from));
        put("sha256", e.get("sha256").and_then(Value::as_str).map(Value::from));
    }
    Ok(out)
}

/// `root_path` joined with the relative `path` (`.` is the root itself), at most [`MAX_PATH`]
/// bytes; and the agent's hash of the relative name when the path does not hold all of it.
fn absolute(data: &Map) -> Result<(String, Option<&str>), &'static str> {
    let root = data.get("root_path").and_then(Value::as_str).ok_or("fim_no_root_path")?;
    if !root.starts_with('/') {
        return Err("fim_no_root_path");
    }
    let field = data.get("path").and_then(Value::as_object).ok_or("fim_shape")?;
    let complete = field.get("truncated").and_then(Value::as_bool) == Some(false);
    let value = field.get("value").and_then(Value::as_str).ok_or("fim_shape")?;
    let lossy;
    let (rel, whole) = match field.get("encoding").and_then(Value::as_str) {
        Some("utf8") => (value, complete),
        Some("base64") => {
            // Base64 over the bound is read as far as the bound (whole groups of four).
            let part = super::prefix(value, super::MAX_TEXT);
            (lossy, _) = super::lossy_base64(part, complete && part.len() == value.len()).ok_or("fim_path_base64")?;
            (lossy.as_str(), false)
        }
        _ => return Err("fim_path_base64"),
    };
    let path = if whole && rel == "." {
        root.to_owned()
    } else if rel.is_empty() || rel.starts_with('/') {
        return Err("fim_shape");
    } else {
        format!("{}/{}", root.trim_end_matches('/'), super::prefix(rel, MAX_PATH))
    };
    // A path over the bound is cut below, so it too needs the hash.
    if whole && rel.len() <= MAX_PATH && path.len() <= MAX_PATH {
        return Ok((path, None));
    }
    let hash = field
        .get("sha256")
        .and_then(Value::as_str)
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or("fim_path_truncated")?;
    let mark = format!(" [incomplete name, sha256 {}]", super::prefix(hash, 16));
    let carried = super::prefix(&path, MAX_PATH.saturating_sub(mark.len()));
    Ok((format!("{carried}{mark}"), Some(hash)))
}

/// Permission bits as `ls -l` prints them, without the type character.
fn perm(mode: u64) -> String {
    let bit = |mask: u64, c: char| if mode & mask != 0 { c } else { '-' };
    let exec = |x: u64, special: u64, set: char, unset: char| match (mode & x != 0, mode & special != 0) {
        (true, true) => set,
        (false, true) => unset,
        (true, false) => 'x',
        (false, false) => '-',
    };
    [
        bit(0o400, 'r'),
        bit(0o200, 'w'),
        exec(0o100, 0o4000, 's', 'S'),
        bit(0o040, 'r'),
        bit(0o020, 'w'),
        exec(0o010, 0o2000, 's', 'S'),
        bit(0o004, 'r'),
        bit(0o002, 'w'),
        exec(0o001, 0o1000, 't', 'T'),
    ]
    .iter()
    .collect()
}

fn mtime(ns: i64) -> Option<String> {
    let t = time::OffsetDateTime::from_unix_timestamp(ns.div_euclid(1_000_000_000)).ok()?;
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(old: &str, new: &str, rel: &str, baseline: bool) -> Map {
        let text = format!(
            r#"{{"kind":"fim_extended","change":"modified","old":{old},"new":{new},"initial_baseline":{baseline},
            "root_path":"/etc/app","path":{{"bytes":1,"encoding":"utf8","sha256":"00","truncated":false,"value":"{rel}"}}}}"#
        );
        spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::EVENT).unwrap().as_object().unwrap().clone()
    }

    const A: &str = r#"{"mode":33188,"uid":0,"gid":0,"inode":5,"size":1,"mtime_ns":0,"sha256":"aa"}"#;
    const B: &str = r#"{"mode":35309,"uid":0,"gid":0,"inode":5,"size":2,"mtime_ns":1000000000,"sha256":null}"#;

    #[test]
    fn a_change_becomes_a_syscheck_member() {
        let s = syscheck(&event(A, B, "conf/a.conf", false)).unwrap();
        assert_eq!(
            spud_proto::canonical::to_string(&Value::Object(s)),
            concat!(
                r#"{"changed_attributes":["size","permission","mtime","sha256"],"event":"modified","gid_after":"0","gid_before":"0","#,
                r#""inode_after":5,"inode_before":5,"mtime_after":"1970-01-01T00:00:01","mtime_before":"1970-01-01T00:00:00","#,
                r#""path":"/etc/app/conf/a.conf","perm_after":"rwsr-xr-x","perm_before":"rw-r--r--","sha256_before":"aa","#,
                r#""size_after":"2","size_before":"1","uid_after":"0","uid_before":"0"}"#
            )
        );
        let s = syscheck(&event("null", A, ".", false)).unwrap();
        assert_eq!((s.get("event"), s.get("path")), (Some(&Value::from("added")), Some(&Value::from("/etc/app"))));
        assert_eq!(syscheck(&event(A, "null", "x", false)).unwrap().get("event"), Some(&Value::from("deleted")));
    }

    #[test]
    fn baselines_and_unusable_paths_are_evidence_only() {
        assert_eq!(syscheck(&event("null", A, "x", true)), Err("fim_baseline"));
        let mut e = event(A, B, "x", false);
        e.remove("root_path");
        assert_eq!(syscheck(&e), Err("fim_no_root_path"));
        assert_eq!(syscheck(&event(A, B, "/abs", false)), Err("fim_shape"));
    }
}
