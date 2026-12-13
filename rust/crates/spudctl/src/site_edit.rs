//! `spudctl site device|binding add|remove|list`: edits of the manager's site file.
//!
//! Every edit is a text edit: one block of lines is inserted or taken out and
//! every other byte stays as it was, so comments, layout and keys this build does
//! not know survive. Each candidate is then checked twice before anything is
//! written: (1) parsed as TOML before and after, the difference must be exactly
//! the intended one and nothing else; (2) validated by the manager's own parser
//! (`spudd::site::SiteConfig::from_toml_str`, called as a library). Writing keeps a
//! dated copy beside the file, replaces it atomically with the same owner, group
//! and mode, and reads it back.
use crate::error::{Result, ensure, rej};
use crate::pki::{obj, stamp};
use spud_proto::Value;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Binding kinds this command edits: the array tables under `[routine]`.
pub const BINDING_KINDS: [&str; 5] = ["session", "admin_ssh", "admin_sudo", "audit_host", "service_sudo"];

/// One contiguous change: at line index `at` (0-based), `removed` lines go and `added` come.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub at: usize,
    pub removed: Vec<String>,
    pub added: Vec<String>,
}

impl Change {
    /// The change as printed by `--plan`: a hunk header, then `-` and `+` lines.
    pub fn render(&self) -> String {
        let mut out = format!("@@ line {} @@\n", self.at + 1);
        for l in &self.removed {
            out.push_str(&format!("-{l}\n"));
        }
        for l in &self.added {
            out.push_str(&format!("+{l}\n"));
        }
        out
    }

    /// Apply to `text` (split on `\n`, so a final newline is kept).
    pub fn apply(&self, text: &str) -> Result<String> {
        let mut lines: Vec<&str> = text.split('\n').collect();
        let end = self.at.checked_add(self.removed.len()).ok_or(rej("site_edit_range"))?;
        let span = lines.get(self.at..end).ok_or(rej("site_edit_range"))?;
        ensure(span.iter().zip(&self.removed).all(|(a, b)| a == b), "site_edit_range")?;
        let added: Vec<&str> = self.added.iter().map(String::as_str).collect();
        lines.splice(self.at..end, added);
        Ok(lines.join("\n"))
    }
}

/// A header line's key path (`[a.b."c"]` -> `["a","b","c"]`) and whether it is `[[...]]`.
fn header(line: &str) -> Option<(Vec<String>, bool)> {
    let code = strip_comment(line).trim();
    let (inner, array) = if let Some(s) = code.strip_prefix("[[") {
        (s.strip_suffix("]]")?, true)
    } else {
        (code.strip_prefix('[')?.strip_suffix(']')?, false)
    };
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut was_quoted = false;
    for ch in inner.chars() {
        match ch {
            '"' => {
                quoted = !quoted;
                was_quoted = true;
            }
            '.' if !quoted => {
                parts.push(if was_quoted { cur.clone() } else { cur.trim().to_owned() });
                cur.clear();
                was_quoted = false;
            }
            '\\' | '\'' | '[' | ']' => return None,
            c if was_quoted && !quoted && !c.is_whitespace() => return None,
            c if quoted || !c.is_whitespace() => cur.push(c),
            _ => {}
        }
    }
    if quoted {
        return None;
    }
    parts.push(if was_quoted { cur } else { cur.trim().to_owned() });
    if parts.iter().any(String::is_empty) {
        return None;
    }
    Some((parts, array))
}

/// The part of a line before a `#` that is not inside a basic string.
fn strip_comment(line: &str) -> &str {
    let mut quoted = false;
    for (i, ch) in line.char_indices() {
        match ch {
            '"' => quoted = !quoted,
            '#' if !quoted => return line.get(..i).unwrap_or(line),
            _ => {}
        }
    }
    line
}

struct Section {
    path: Vec<String>,
    array: bool,
    start: usize,
    /// Exclusive: the next header line, or the number of lines.
    end: usize,
}

fn sections(lines: &[&str]) -> Vec<Section> {
    let heads: Vec<(usize, Vec<String>, bool)> =
        lines.iter().enumerate().filter_map(|(i, l)| header(l).map(|(p, a)| (i, p, a))).collect();
    let mut out = Vec::new();
    for (n, (i, p, a)) in heads.iter().enumerate() {
        let end = heads.get(n + 1).map_or(lines.len(), |h| h.0);
        out.push(Section { path: p.clone(), array: *a, start: *i, end });
    }
    out
}

fn is_path(s: &Section, want: &[&str]) -> bool {
    s.path.len() == want.len() && s.path.iter().zip(want).all(|(a, b)| a == b)
}

fn starts_with(s: &Section, prefix: &[&str]) -> bool {
    s.path.len() > prefix.len() && s.path.iter().zip(prefix).all(|(a, b)| a == b)
}

fn parse(text: &str) -> Result<toml::Table> {
    toml::from_str(text).map_err(|_| rej("site_not_toml"))
}

/// The manager's own validation of a candidate (the parser `spudd` runs at start).
pub fn validate(text: &str) -> Result<()> {
    match spudd::site::SiteConfig::from_toml_str(text) {
        Ok(_) => Ok(()),
        Err(e) => {
            tracing::warn!(code = e.code, detail = ?e.detail, "site candidate refused");
            Err(rej(e.code))
        }
    }
}

/// The manager's refusal detail for a candidate, for output (`field: reason`, never a value).
pub fn validation_detail(text: &str) -> Option<String> {
    spudd::site::SiteConfig::from_toml_str(text).err().map(|e| e.to_string())
}

fn devices_of(t: &toml::Table) -> Option<&toml::Table> {
    t.get("feeds")?.as_table()?.get("agents")?.as_table()?.get("devices")?.as_table()
}

/// `(device, agent_id, name)` for every named device.
pub fn device_list(text: &str) -> Result<Vec<(String, String, String)>> {
    let t = parse(text)?;
    let mut out = Vec::new();
    if let Some(d) = devices_of(&t) {
        for (id, v) in d {
            let s = |k: &str| v.get(k).and_then(toml::Value::as_str).unwrap_or_default().to_owned();
            out.push((id.clone(), s("agent_id"), s("name")));
        }
    }
    Ok(out)
}

fn check_device_values(device: &str, agent_id: &str, name: &str) -> Result<()> {
    ensure(device.len() == 64 && device.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "site_device_id_not_64_hex")?;
    ensure(
        (3..=8).contains(&agent_id.len()) && agent_id.bytes().all(|b| b.is_ascii_digit()) && !(agent_id.len() == 8 && agent_id.starts_with('9')),
        "site_agent_id_invalid",
    )?;
    ensure(
        !name.is_empty() && name.len() <= 120 && name.trim() == name && !name.chars().any(|c| c.is_control() || c == '"' || c == '\\'),
        "site_device_name_invalid",
    )?;
    Ok(())
}

/// Insert one `[feeds.agents.devices."<id>"]` block after the last device block (or
/// at the end of `[feeds.agents]`). Refuses a missing or repeated `[feeds.agents]`, a
/// device already named, an agent id already used, or a `[[host]]` entry that gives
/// the same agent id another name.
pub fn device_add(text: &str, device: &str, agent_id: &str, name: &str) -> Result<Change> {
    check_device_values(device, agent_id, name)?;
    let before = parse(text)?;
    if let Some(d) = devices_of(&before) {
        ensure(!d.contains_key(device), "site_device_already_present")?;
        ensure(!d.values().any(|v| v.get("agent_id").and_then(toml::Value::as_str) == Some(agent_id)), "site_agent_id_already_used")?;
    }
    if let Some(hosts) = before.get("host").and_then(toml::Value::as_array) {
        for h in hosts {
            if h.get("agent_id").and_then(toml::Value::as_str) == Some(agent_id) {
                ensure(h.get("name").and_then(toml::Value::as_str) == Some(name), "site_host_name_differs")?;
            }
        }
    }
    let lines: Vec<&str> = text.split('\n').collect();
    let secs = sections(&lines);
    let agents: Vec<&Section> = secs.iter().filter(|s| is_path(s, &["feeds", "agents"]) && !s.array).collect();
    ensure(!agents.is_empty(), "site_agents_section_missing")?;
    ensure(agents.len() == 1, "site_agents_section_repeated")?;
    let last_device = secs.iter().rfind(|s| starts_with(s, &["feeds", "agents", "devices"]));
    let anchor = last_device.or(agents.first().copied()).ok_or(rej("site_agents_section_missing"))?;
    let mut at = anchor.end;
    while at > anchor.start + 1 && lines.get(at - 1).is_some_and(|l| l.trim().is_empty()) {
        at -= 1;
    }
    let added = vec![
        String::new(),
        format!("[feeds.agents.devices.\"{device}\"]"),
        format!("agent_id = \"{agent_id}\""),
        format!("name = \"{name}\""),
    ];
    let change = Change { at, removed: vec![], added };
    let after = parse(&change.apply(text)?)?;
    let mut want = before;
    let agents_t = want
        .get_mut("feeds")
        .and_then(toml::Value::as_table_mut)
        .and_then(|f| f.get_mut("agents"))
        .and_then(toml::Value::as_table_mut)
        .ok_or(rej("site_agents_section_missing"))?;
    let devs = agents_t.entry("devices").or_insert_with(|| toml::Value::Table(toml::Table::new()));
    let mut entry = toml::Table::new();
    entry.insert("agent_id".into(), agent_id.into());
    entry.insert("name".into(), name.into());
    devs.as_table_mut().ok_or(rej("site_layout_not_supported"))?.insert(device.into(), toml::Value::Table(entry));
    ensure(after == want, "site_edit_changed_more_than_the_block")?;
    Ok(change)
}

/// Take out exactly one device block. Refuses when it is absent, or holds anything
/// but `agent_id` and `name` (edited by hand: take it out by hand).
pub fn device_remove(text: &str, device: &str) -> Result<Change> {
    let before = parse(text)?;
    ensure(devices_of(&before).is_some_and(|d| d.contains_key(device)), "site_device_not_present")?;
    let lines: Vec<&str> = text.split('\n').collect();
    let found: Vec<Section> = sections(&lines).into_iter().filter(|s| is_path(s, &["feeds", "agents", "devices", device])).collect();
    let [s] = found.as_slice() else { return Err(rej("site_layout_not_supported")) };
    let body: Vec<(usize, &str)> = (s.start + 1..s.end).filter_map(|i| lines.get(i).map(|l| (i, *l))).collect();
    let keys: Vec<(usize, &str)> =
        body.iter().filter(|(_, l)| !strip_comment(l).trim().is_empty()).map(|(i, l)| (*i, *l)).collect();
    let mut names: Vec<String> = keys.iter().filter_map(|(_, l)| l.split_once('=').map(|(k, _)| k.trim().to_owned())).collect();
    names.sort();
    ensure(names == ["agent_id", "name"] && keys.len() == 2, "site_device_block_edited_by_hand")?;
    let last = keys.last().map_or(s.start, |(i, _)| *i);
    let mut start = s.start;
    if start > 0 && lines.get(start - 1).is_some_and(|l| l.trim().is_empty()) {
        start -= 1;
    }
    let removed: Vec<String> = (start..=last).filter_map(|i| lines.get(i).map(|l| (*l).to_owned())).collect();
    let change = Change { at: start, removed, added: vec![] };
    let after = parse(&change.apply(text)?)?;
    let mut want = before;
    if let Some(agents) = want.get_mut("feeds").and_then(toml::Value::as_table_mut).and_then(|f| f.get_mut("agents")).and_then(toml::Value::as_table_mut)
        && let Some(d) = agents.get_mut("devices").and_then(toml::Value::as_table_mut)
    {
        d.remove(device);
        if d.is_empty() {
            agents.remove("devices");
        }
    }
    ensure(after == want, "site_edit_changed_more_than_the_block")?;
    Ok(change)
}

fn kind_ok(kind: &str) -> Result<()> {
    ensure(BINDING_KINDS.contains(&kind), "site_binding_kind")
}

fn bindings_of<'a>(t: &'a toml::Table, kind: &str) -> &'a [toml::Value] {
    t.get("routine").and_then(|r| r.get(kind)).and_then(toml::Value::as_array).map_or(&[], Vec::as_slice)
}

/// Digest that names one binding in `list` and `remove` (sha256 of its JSON, keys sorted).
pub fn binding_digest(v: &toml::Value) -> String {
    let j = serde_json::to_value(v).unwrap_or(serde_json::Value::Null);
    spud_proto::digest::sha256_hex(&serde_json::to_vec(&j).unwrap_or_default()).to_string()
}

/// `(kind, index, digest, binding as JSON)` for every binding of the four kinds.
pub fn binding_list(text: &str) -> Result<Vec<(String, usize, String, serde_json::Value)>> {
    let t = parse(text)?;
    let mut out = Vec::new();
    for k in BINDING_KINDS {
        for (i, b) in bindings_of(&t, k).iter().enumerate() {
            out.push((k.to_owned(), i, binding_digest(b), serde_json::to_value(b).unwrap_or(serde_json::Value::Null)));
        }
    }
    Ok(out)
}

fn render_value(v: &toml::Value) -> Result<String> {
    match v {
        toml::Value::String(_) | toml::Value::Integer(_) | toml::Value::Boolean(_) => Ok(v.to_string()),
        toml::Value::Array(a) => {
            ensure(a.iter().all(|x| x.is_str()), "site_binding_value")?;
            Ok(v.to_string())
        }
        _ => Err(rej("site_binding_value")),
    }
}

/// The lines of one `[[routine.<kind>]]` block: keys in the file's order, then
/// sub-tables (`runas`, `stopgap`) as their own headers.
fn render_binding(kind: &str, b: &toml::Table) -> Result<Vec<String>> {
    let mut out = vec![format!("[[routine.{kind}]]")];
    let mut subs = Vec::new();
    for (k, v) in b {
        ensure(!k.is_empty() && k.bytes().all(|c| c.is_ascii_lowercase() || c == b'_'), "site_binding_key")?;
        if let Some(t) = v.as_table() {
            subs.push((k, t));
        } else {
            out.push(format!("{k} = {}", render_value(v)?));
        }
    }
    for (k, t) in subs {
        out.push(String::new());
        out.push(format!("[routine.{kind}.{k}]"));
        for (k2, v2) in t {
            ensure(!k2.is_empty() && k2.bytes().all(|c| c.is_ascii_lowercase() || c == b'_'), "site_binding_key")?;
            ensure(!v2.is_table(), "site_binding_value")?;
            out.push(format!("{k2} = {}", render_value(v2)?));
        }
    }
    Ok(out)
}

/// The extent of every `[[routine.<kind>]]` element: its header to the last line
/// before the next header that is not one of its own sub-tables.
fn binding_blocks(secs: &[Section], kind: &str) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();
    for s in secs {
        if s.array && is_path(s, &["routine", kind]) {
            out.push((s.start, s.end));
        } else if !s.array
            && starts_with(s, &["routine", kind])
            && s.path.len() == 3
            && let Some(last) = out.last_mut()
            && last.1 == s.start
        {
            last.1 = s.end;
        }
    }
    out
}

/// Append one binding after the last binding of its kind (or at the end of the file).
pub fn binding_add(text: &str, kind: &str, binding: &toml::Table) -> Result<Change> {
    kind_ok(kind)?;
    ensure(!binding.is_empty(), "site_binding_value")?;
    let before = parse(text)?;
    let new = toml::Value::Table(binding.clone());
    ensure(!bindings_of(&before, kind).contains(&new), "site_binding_already_present")?;
    let lines: Vec<&str> = text.split('\n').collect();
    let secs = sections(&lines);
    let blocks = binding_blocks(&secs, kind);
    let mut at = blocks.last().map_or(lines.len(), |b| b.1);
    while at > 0 && lines.get(at - 1).is_some_and(|l| l.trim().is_empty()) {
        at -= 1;
    }
    let mut added = vec![String::new()];
    added.extend(render_binding(kind, binding)?);
    let change = Change { at, removed: vec![], added };
    let after = parse(&change.apply(text)?)?;
    let mut want = before;
    let routine = want.entry("routine").or_insert_with(|| toml::Value::Table(toml::Table::new()));
    let arr = routine
        .as_table_mut()
        .ok_or(rej("site_layout_not_supported"))?
        .entry(kind)
        .or_insert_with(|| toml::Value::Array(vec![]));
    arr.as_array_mut().ok_or(rej("site_layout_not_supported"))?.push(new);
    ensure(after == want, "site_edit_changed_more_than_the_block")?;
    Ok(change)
}

/// Take out the binding at `index` of `kind`, which must have digest `expect` (from `list`).
pub fn binding_remove(text: &str, kind: &str, index: usize, expect: &str) -> Result<Change> {
    kind_ok(kind)?;
    let before = parse(text)?;
    let current = bindings_of(&before, kind).get(index).ok_or(rej("site_binding_not_present"))?;
    ensure(binding_digest(current) == expect, "site_binding_digest_mismatch")?;
    let lines: Vec<&str> = text.split('\n').collect();
    let blocks = binding_blocks(&sections(&lines), kind);
    ensure(blocks.len() == bindings_of(&before, kind).len(), "site_layout_not_supported")?;
    let (s, mut e) = *blocks.get(index).ok_or(rej("site_layout_not_supported"))?;
    while e > s + 1 && lines.get(e - 1).is_some_and(|l| l.trim().is_empty() || l.trim_start().starts_with('#')) {
        e -= 1;
    }
    let mut start = s;
    if start > 0 && lines.get(start - 1).is_some_and(|l| l.trim().is_empty()) {
        start -= 1;
    }
    let removed: Vec<String> = (start..e).filter_map(|i| lines.get(i).map(|l| (*l).to_owned())).collect();
    let change = Change { at: start, removed, added: vec![] };
    let after = parse(&change.apply(text)?)?;
    let mut want = before;
    if let Some(r) = want.get_mut("routine").and_then(toml::Value::as_table_mut) {
        if let Some(a) = r.get_mut(kind).and_then(toml::Value::as_array_mut) {
            a.remove(index);
            if a.is_empty() {
                r.remove(kind);
            }
        }
        if r.is_empty() {
            want.remove("routine");
        }
    }
    ensure(after == want, "site_edit_changed_more_than_the_block")?;
    Ok(change)
}

/// The site file as read, with its metadata.
pub struct SiteFile {
    pub path: PathBuf,
    pub text: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

/// Read the site file: absolute, a regular single-link file (not a symbolic link),
/// no group or other access (the manager refuses otherwise), at most the manager's size.
pub fn read_site(path: &Path) -> Result<SiteFile> {
    ensure(path.is_absolute(), "absolute_path_required")?;
    let m = std::fs::symlink_metadata(path).map_err(|_| rej("site_unreadable"))?;
    ensure(m.is_file() && !m.file_type().is_symlink() && m.nlink() == 1, "site_not_regular")?;
    ensure(m.permissions().mode() & 0o077 == 0, "site_permissions")?;
    ensure(m.len() <= spudd::site::MAX_SITE_BYTES, "site_too_large")?;
    let mut f = std::fs::OpenOptions::new().read(true).custom_flags(nix::libc::O_NOFOLLOW).open(path)?;
    let opened = f.metadata()?;
    ensure(opened.ino() == m.ino() && opened.dev() == m.dev(), "site_changed_meanwhile")?;
    let mut text = String::new();
    Read::by_ref(&mut f).take(spudd::site::MAX_SITE_BYTES + 1).read_to_string(&mut text).map_err(|_| rej("site_encoding"))?;
    Ok(SiteFile { path: path.to_path_buf(), text, uid: m.uid(), gid: m.gid(), mode: m.permissions().mode() & 0o7777 })
}

fn create_excl(path: &Path, mode: u32) -> Result<std::fs::File> {
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| if e.kind() == std::io::ErrorKind::AlreadyExists { rej("dated_copy_exists") } else { e.into() })?;
    f.set_permissions(std::fs::Permissions::from_mode(mode))?;
    Ok(f)
}

fn write_owned(f: &mut std::fs::File, data: &[u8], uid: u32, gid: u32, mode: u32) -> Result<()> {
    f.write_all(data)?;
    nix::unistd::fchown(&*f, Some(nix::unistd::Uid::from_raw(uid)), Some(nix::unistd::Gid::from_raw(gid)))
        .map_err(|_| rej("site_owner_not_kept"))?;
    f.set_permissions(std::fs::Permissions::from_mode(mode))?;
    f.sync_all()?;
    Ok(())
}

/// Replace `path` with `data` atomically, keeping owner, group and mode; the old
/// content first goes to a dated copy beside it. Returns the copy's path.
/// Refuses if the file changed since `read` saw it.
pub fn replace_keeping_copy(read: &SiteFile, data: &str, label: &str, now: i64) -> Result<PathBuf> {
    let again = read_site(&read.path)?;
    ensure(again.text == read.text && again.uid == read.uid && again.mode == read.mode, "site_changed_meanwhile")?;
    let dir = read.path.parent().ok_or(rej("site_unreadable"))?;
    let name = read.path.file_name().map(|n| n.to_string_lossy().into_owned()).ok_or(rej("site_unreadable"))?;
    ensure(label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'), "site_label")?;
    let copy = dir.join(format!("{name}.before-{label}-{}", stamp(now)));
    let mut c = create_excl(&copy, read.mode)?;
    write_owned(&mut c, read.text.as_bytes(), read.uid, read.gid, read.mode)?;
    let tmp = dir.join(format!(".{name}.spudctl-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let result = (|| -> Result<()> {
        let mut t = create_excl(&tmp, read.mode)?;
        write_owned(&mut t, data.as_bytes(), read.uid, read.gid, read.mode)?;
        drop(t);
        std::fs::rename(&tmp, &read.path)?;
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result?;
    let back = read_site(&read.path)?;
    ensure(back.text == data && back.uid == read.uid && back.gid == read.gid && back.mode == read.mode, "site_write_not_confirmed")?;
    Ok(copy)
}

/// Put a dated copy back (undo of a failed fleet step), keeping a copy of what it replaces.
pub fn restore(path: &Path, previous: &str, now: i64) -> Result<PathBuf> {
    let cur = read_site(path)?;
    replace_keeping_copy(&cur, previous, "restore", now)
}

/// The output of an edit (also its `--plan` form).
pub fn describe(read: &SiteFile, change: &Change, applied: Option<&Path>) -> Value {
    obj([
        ("status", Value::from(if applied.is_some() { "applied" } else { "plan" })),
        ("execution", Value::from(if applied.is_some() { "site_file_written" } else { "none" })),
        ("site", Value::from(read.path.to_string_lossy().into_owned())),
        ("change", Value::from(change.render())),
        ("dated_copy", applied.map_or(Value::Null, |p| Value::from(p.to_string_lossy().into_owned()))),
        ("validated_by", Value::from("spudd::site::SiteConfig::from_toml_str")),
        ("takes_effect", Value::from("when the manager next starts: restart its unit (it reads the site file only at start)")),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    const D1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const D2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    fn site() -> String {
        format!(
            "# Site for tests. Comments must survive.\nschema = 1\n\n[collector]\nid = \"collector.example.test\"\nmanager = \"manager.example.test\"\n\n\
[[host]]\nagent_id = \"002\"\nname = \"host1.example.test\"\n\n\
[feeds.agents]   # agents input\npath = \"/srv/example/export/export.jsonl\"\nack = \"/srv/example/ack/consumer-ack.json\"\ncases = \"shadow\"\n\n\
[feeds.agents.devices.\"{D1}\"]\nagent_id = \"001\"\nname = \"manager.example.test\"\n\n\
# routine bindings below\n[[routine.session]]\nagent_id = \"002\"\nhost = \"host1.example.test\"\naccount = \"svc-a\"\nsource_ip = \"192.0.2.10\"\nscoped_keys = true\n"
        )
    }

    #[test]
    fn the_test_site_is_valid_for_the_manager() {
        validate(&site()).unwrap();
    }

    #[test]
    fn device_add_inserts_one_block_and_keeps_every_other_byte() {
        let s = site();
        let c = device_add(&s, D2, "002", "host1.example.test").unwrap();
        let out = c.apply(&s).unwrap();
        validate(&out).unwrap();
        assert!(out.contains("# Site for tests. Comments must survive.") && out.contains("# routine bindings below") && out.contains("# agents input"));
        assert_eq!(out.lines().count(), s.lines().count() + 4);
        let devs = device_list(&out).unwrap();
        assert_eq!(devs.len(), 2);
        assert!(c.render().contains(&format!("+[feeds.agents.devices.\"{D2}\"]")));
        // Taking it out gives back the original byte for byte.
        let r = device_remove(&out, D2).unwrap();
        assert_eq!(r.apply(&out).unwrap(), s);
    }

    #[test]
    fn device_refusals() {
        let s = site();
        assert_eq!(device_add(&s, D1, "009", "x.example.test").unwrap_err().code(), "site_device_already_present");
        assert_eq!(device_add(&s, D2, "001", "x.example.test").unwrap_err().code(), "site_agent_id_already_used");
        assert_eq!(device_add(&s, D2, "002", "other.example.test").unwrap_err().code(), "site_host_name_differs");
        assert_eq!(device_add(&s, "ABC", "003", "x").unwrap_err().code(), "site_device_id_not_64_hex");
        assert_eq!(device_add(&s, D2, "99999999", "x").unwrap_err().code(), "site_agent_id_invalid");
        assert_eq!(device_add(&s, D2, "003", "bad\"name").unwrap_err().code(), "site_device_name_invalid");
        let no_agents = s.replace("[feeds.agents]   # agents input", "[feeds.other]");
        assert!(device_add(&no_agents, D2, "003", "x").is_err());
        assert_eq!(device_remove(&s, D2).unwrap_err().code(), "site_device_not_present");
        let edited = s.replace("name = \"manager.example.test\"\n", "name = \"manager.example.test\"\nextra = 1\n");
        assert_eq!(device_remove(&edited, D1).unwrap_err().code(), "site_device_block_edited_by_hand");
        // Unknown future keys elsewhere survive an add (the manager may refuse them: that is its call).
        let future = s.replace("cases = \"shadow\"\n", "cases = \"shadow\"\nfuture_key = 3\n");
        let c = device_add(&future, D2, "003", "y.example.test").unwrap();
        assert!(c.apply(&future).unwrap().contains("future_key = 3"));
    }

    #[test]
    fn binding_add_list_remove() {
        let s = site();
        let mut b = toml::Table::new();
        b.insert("agent_id".into(), "003".into());
        b.insert("host".into(), "host3.example.test".into());
        b.insert("account".into(), "svc-b".into());
        b.insert("source_ip".into(), "192.0.2.11".into());
        b.insert("scoped_keys".into(), true.into());
        let c = binding_add(&s, "session", &b).unwrap();
        let out = c.apply(&s).unwrap();
        validate(&out).unwrap();
        assert_eq!(binding_add(&out, "session", &b).unwrap_err().code(), "site_binding_already_present");
        let list = binding_list(&out).unwrap();
        assert_eq!(list.len(), 2);
        let (_, idx, digest, _) = list.iter().find(|(_, i, _, _)| *i == 1).unwrap().clone();
        assert_eq!(binding_remove(&out, "session", idx, "00").unwrap_err().code(), "site_binding_digest_mismatch");
        let r = binding_remove(&out, "session", idx, &digest).unwrap();
        assert_eq!(r.apply(&out).unwrap().trim_end(), s.trim_end());
        assert_eq!(binding_add(&s, "nonsense", &b).unwrap_err().code(), "site_binding_kind");
        // A binding the manager refuses never reaches the file: validation is the caller's last check.
        let mut bad = b.clone();
        bad.insert("source_ip".into(), "192.0.2.010".into());
        let c = binding_add(&s, "session", &bad).unwrap();
        assert!(validate(&c.apply(&s).unwrap()).is_err());
    }

    #[test]
    fn admin_sudo_with_sub_tables_round_trips() {
        let s = site();
        let b: toml::Table = toml::from_str(
            "agent_id = \"002\"\nhost = \"host1.example.test\"\naccount = \"ex\"\ncommand = \"/usr/bin/true status\"\n[runas]\npwd = \"/opt/x\"\ncommand = \"/opt/x/s status\"\n",
        )
        .unwrap();
        let c = binding_add(&s, "admin_sudo", &b).unwrap();
        let out = c.apply(&s).unwrap();
        validate(&out).unwrap();
        let (_, i, d, _) = binding_list(&out).unwrap().into_iter().find(|x| x.0 == "admin_sudo").unwrap();
        let r = binding_remove(&out, "admin_sudo", i, &d).unwrap();
        assert_eq!(r.apply(&out).unwrap().trim_end(), s.trim_end());
    }

    const SERVICE: &str = "agent_id = \"002\"\nhost = \"host1.example.test\"\naccount = \"svc-sync\"\nrunas = \"svc-data\"\ncommand = \"/usr/bin/python3 -I -B /usr/local/lib/example/sync.py\"\ncwd = \"/var/lib/svc-sync\"\n";

    fn with_service(text: &str) -> String {
        let s = site();
        let b: toml::Table = toml::from_str(text).unwrap();
        binding_add(&s, "service_sudo", &b).unwrap().apply(&s).unwrap()
    }

    #[test]
    fn service_sudo_add_list_remove_round_trip() {
        let s = site();
        let b: toml::Table = toml::from_str(SERVICE).unwrap();
        let c = binding_add(&s, "service_sudo", &b).unwrap();
        let out = c.apply(&s).unwrap();
        assert!(out.contains("[[routine.service_sudo]]\naccount = \"svc-sync\"\nagent_id = \"002\""));
        assert!(out.contains("# routine bindings below"), "other bytes stay");
        assert_eq!(binding_add(&out, "service_sudo", &b).unwrap_err().code(), "site_binding_already_present");
        let list = binding_list(&out).unwrap();
        let (_, i, d, json) = list.iter().find(|x| x.0 == "service_sudo").unwrap().clone();
        assert_eq!(json["runas"], "svc-data");
        assert_eq!(binding_remove(&out, "service_sudo", i, "00").unwrap_err().code(), "site_binding_digest_mismatch");
        assert_eq!(binding_remove(&out, "service_sudo", i + 1, &d).unwrap_err().code(), "site_binding_not_present");
        let r = binding_remove(&out, "service_sudo", i, &d).unwrap();
        assert_eq!(r.apply(&out).unwrap().trim_end(), s.trim_end());
        assert_eq!(binding_list(&s).unwrap().iter().filter(|x| x.0 == "service_sudo").count(), 0);
        // A second binding goes after the first; the other kinds are listed as before.
        let b2: toml::Table = toml::from_str(&SERVICE.replace("sync.py", "sync2.py")).unwrap();
        let two = binding_add(&out, "service_sudo", &b2).unwrap().apply(&out).unwrap();
        assert_eq!(binding_list(&two).unwrap().iter().filter(|x| x.0 == "service_sudo").count(), 2);
        assert_eq!(binding_list(&two).unwrap().iter().filter(|x| x.0 == "session").count(), 1);
    }

    #[test]
    fn service_sudo_refusals_come_from_the_managers_parser() {
        let refused = |t: &str| validation_detail(&with_service(t));
        assert_eq!(refused(&SERVICE.replace("runas = \"svc-data\"", "runas = \"svc-sync\"")).as_deref(), Some("site_config_invalid (routine.service_sudo[0].runas: same_account)"));
        assert_eq!(refused(&SERVICE.replace("cwd = \"/var/lib/svc-sync\"", "cwd = \"\"")).as_deref(), Some("site_config_invalid (routine.service_sudo[0].cwd: invalid_path)"));
        assert_eq!(refused(&SERVICE.replace("sync.py\"", "sync.py\\n\"")).as_deref(), Some("site_config_invalid (routine.service_sudo[0].command: invalid_command)"));
        assert_eq!(refused(&SERVICE.replace("sync.py\"", "sync.py\\u0007\"")).as_deref(), Some("site_config_invalid (routine.service_sudo[0].command: invalid_command)"));
        assert_eq!(refused(&SERVICE.replace("account = \"svc-sync\"", "account = \"\"")).as_deref(), Some("site_config_invalid (routine.service_sudo[0].account: invalid_account)"));
        assert!(refused(&format!("{SERVICE}extra = 1\n")).is_some(), "unknown key");
        assert!(refused(&SERVICE.replace("cwd = \"/var/lib/svc-sync\"\n", "")).is_some(), "missing member");
        // A repeat is refused by the edit itself; a kind this build does not edit too.
        let b: toml::Table = toml::from_str(SERVICE).unwrap();
        let out = with_service(SERVICE);
        assert_eq!(binding_add(&out, "service_sudo", &b).unwrap_err().code(), "site_binding_already_present");
        assert_eq!(binding_add(&site(), "service", &b).unwrap_err().code(), "site_binding_kind");
    }

    /// The manager reads the `[routine]` section twice: into the ingest rules and into the
    /// detection crate's own copy of them, which refuses a key it does not know. That copy
    /// names `service_sudo` without reading it, so a site file with the kind loads.
    #[test]
    fn the_managers_parser_takes_a_service_sudo_binding() {
        validate(&with_service(SERVICE)).unwrap();
    }

    #[test]
    fn write_keeps_a_dated_copy_owner_and_mode_and_refuses_a_changed_file() {
        let t = crate::pki::tests::private_tmp();
        let p = t.path().join("site.toml");
        std::fs::write(&p, site()).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let r = read_site(&p).unwrap();
        let c = device_add(&r.text, D2, "003", "y.example.test").unwrap();
        let new = c.apply(&r.text).unwrap();
        let copy = replace_keeping_copy(&r, &new, "device-add", 1_800_000_000).unwrap();
        assert_eq!(std::fs::read_to_string(&copy).unwrap(), site());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), new);
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o7777, 0o600);
        // The same read is now stale: refused, nothing written.
        assert_eq!(replace_keeping_copy(&r, "x", "device-add", 1_800_000_001).unwrap_err().code(), "site_changed_meanwhile");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), new);
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(read_site(&p).err().map(|e| e.code()), Some("site_permissions"));
    }

    #[test]
    fn header_parsing() {
        assert_eq!(header("[feeds.agents.devices.\"ab\"]  # c"), Some((vec!["feeds".into(), "agents".into(), "devices".into(), "ab".into()], false)));
        assert_eq!(header(" [[ routine.session ]]"), Some((vec!["routine".into(), "session".into()], true)));
        assert_eq!(header("key = \"[x]\""), None);
        assert_eq!(header("[a.\"b\"c]"), None);
    }
}
