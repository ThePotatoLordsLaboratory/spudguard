//! Fixed local files only: no NSS/network lookup. Reject duplicate names or IDs.
use spud_proto::Rejected;
fn bad() -> Rejected {
    Rejected::new("service_identity_custody")
}
pub(crate) fn resolve() -> Result<(u32, u32), Rejected> {
    resolve_name("sg-exec")
}
pub(crate) fn resolve_name(name: &str) -> Result<(u32, u32), Rejected> {
    let passwd = crate::config::trusted(std::path::Path::new("/etc/passwd"), 1024 * 1024)?.0;
    let group = crate::config::trusted(std::path::Path::new("/etc/group"), 1024 * 1024)?.0;
    let p = std::str::from_utf8(&passwd).map_err(|_| bad())?;
    let g = std::str::from_utf8(&group).map_err(|_| bad())?;
    parse_name(p, g, name)
}
#[cfg(test)]
fn parse(p: &str, g: &str) -> Result<(u32, u32), Rejected> { parse_name(p, g, "sg-exec") }
fn parse_name(p: &str, g: &str, name: &str) -> Result<(u32, u32), Rejected> {
    let rows: Vec<Vec<&str>> = p.lines().map(|l| l.split(':').collect()).collect();
    let matches: Vec<_> = rows.iter().filter(|r| r.first() == Some(&name)).collect();
    if matches.len() != 1 {
        return Err(bad());
    }
    let row = matches.first().ok_or_else(bad)?;
    let uid = row.get(2).ok_or_else(bad)?.parse::<u32>().map_err(|_| bad())?;
    let gid = row.get(3).ok_or_else(bad)?.parse::<u32>().map_err(|_| bad())?;
    let groups: Vec<Vec<&str>> = g.lines().map(|l| l.split(':').collect()).collect();
    if uid == 0
        || gid == 0
        || rows.iter().filter(|r| r.get(2).and_then(|v| v.parse::<u32>().ok()) == Some(uid)).count() != 1
        || groups.iter().filter(|r| r.first() == Some(&name)).count() != 1
        || groups.iter().filter(|r| r.get(2).and_then(|v| v.parse::<u32>().ok()) == Some(gid)).count() != 1
        || !groups
            .iter()
            .any(|r| r.first() == Some(&name) && r.get(2).and_then(|v| v.parse::<u32>().ok()) == Some(gid))
    {
        return Err(bad());
    }
    if name == "sg-approver" && (rows.iter().filter(|r| r.get(3).and_then(|v| v.parse::<u32>().ok()) == Some(gid)).count() != 1
        || groups.iter().any(|r| r.first() == Some(&name) && r.get(3).is_none_or(|members| !members.is_empty()))) {
        return Err(bad());
    }
    Ok((uid, gid))
}
/// Root can access only the specifically resolved service owner, not arbitrary UIDs.
pub(crate) fn owner_allowed(uid: u32) -> bool {
    let caller = nix::unistd::geteuid().as_raw();
    uid == caller || caller == 0 && resolve().is_ok_and(|(service, _)| uid == service)
}
/// Root-created private state inherits the validated service-owned parent.
pub(crate) fn inherit(file: &std::fs::File, parent: &std::path::Path) -> Result<(), crate::ExecError> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(parent).map_err(|e| crate::ExecError::io("state_parent", e))?;
    if nix::unistd::geteuid().as_raw() == 0 && m.uid() != 0 {
        let (uid, gid) = resolve()?;
        if m.uid() != uid || m.gid() != gid || !m.is_dir() || m.mode() & 0o077 != 0 {
            return Err(bad().into());
        }
        nix::unistd::fchown(file, Some(nix::unistd::Uid::from_raw(uid)), Some(nix::unistd::Gid::from_raw(gid)))
            .map_err(|_| bad())?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn approver_identity_cannot_share_custody_group_or_uid() {
        let p = "root:x:0:0::/:/bin/false\nsg-approver:x:124:124::/:/bin/false\n";
        let g = "root:x:0:\nsg-approver:x:124:\n";
        assert_eq!(parse_name(p,g,"sg-approver").unwrap(),(124,124));
        for extra in ["courier:x:125:124::/:/bin/false\n", "courier:x:124:125::/:/bin/false\n"] {
            assert!(parse_name(&(p.to_owned()+extra),g,"sg-approver").is_err());
        }
        assert!(parse_name(p,"root:x:0:\nsg-approver:x:124:courier\n","sg-approver").is_err());
    }
    #[test]
    fn unique_nonroot_local_identity() {
        let p = "root:x:0:0::/:/bin/sh\nsg-exec:x:123:124::/:/bin/false\n";
        let g = "root:x:0:\nsg-exec:x:124:\n";
        assert_eq!(parse(p, g).unwrap(), (123, 124));
        assert!(parse(&(p.to_owned() + "other:x:123:124::/:/bin/false\n"), g).is_err());
        assert!(parse(p, &(g.to_owned() + "other:x:124:\n")).is_err());
        assert!(parse(p, "").is_err());
    }
}
