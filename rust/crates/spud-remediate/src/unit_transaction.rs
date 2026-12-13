//! Exact symlink-set transaction. No systemd invocation or live-system effects.
use crate::{
    Verb,
    confined::Confined,
    execution::{Host, Result, Step},
};
use serde::{Deserialize, Serialize};
use spud_proto::{
    Rejected,
    types::remediation::{FileBinding, UnitLink},
};
use std::{
    fs::{self, File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::PathBuf,
};
fn bad() -> Rejected {
    Rejected::new("unit_links_changed")
}
fn io<T>(r: std::io::Result<T>) -> Result<T> {
    r.map_err(|_| bad())
}
fn fd(f: &File, name: &str) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}/{}", f.as_raw_fd(), name))
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    path: String,
    target: String,
    device: u64,
    inode: u64,
    uid: u32,
    gid: u32,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitPlan {
    name: String,
    links: Vec<Link>,
    mask: String,
    existing_mask: bool,
}
fn parent(h: &Confined, path: &str) -> Result<(File, String)> {
    crate::text::canonical_abs_path(path)?;
    if !path.starts_with("/etc/systemd/system/") && !path.starts_with("/run/systemd/system/") {
        return Err(bad());
    }
    if crate::paths::is_denied(path) {
        return Err(bad());
    }
    let mut dir = io(h.root.try_clone())?;
    let mut parts = path.trim_start_matches('/').split('/').peekable();
    while let Some(p) = parts.next() {
        if parts.peek().is_none() {
            return Ok((dir, p.into()));
        }
        dir = io(OpenOptions::new().read(true).custom_flags(0x20000 | 0x10000).open(fd(&dir, p)))?;
    }
    Err(bad())
}
fn link(dir: &File, name: &str, path: String) -> Result<Option<Link>> {
    let p = fd(dir, name);
    let m = match fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(bad()),
    };
    if !m.file_type().is_symlink() || m.nlink() != 1 {
        return Err(bad());
    }
    Ok(Some(Link {
        path,
        target: io(fs::read_link(p))?.to_str().ok_or_else(bad)?.into(),
        device: m.dev(),
        inode: m.ino(),
        uid: m.uid(),
        gid: m.gid(),
    }))
}
fn same(a: &Link, b: &Link) -> bool {
    a.target == b.target && a.device == b.device && a.inode == b.inode && a.uid == b.uid && a.gid == b.gid
}
fn scan(dir: &File, prefix: &str, out: &mut Vec<Link>, budget: &mut usize) -> Result<()> {
    for e in io(fs::read_dir(fd(dir, ".")))? {
        if *budget == 0 {
            return Err(Rejected::new("unit_scan_capacity"));
        }
        *budget -= 1;
        let e = io(e)?;
        let n = e.file_name();
        let n = n.to_str().ok_or_else(bad)?;
        if prefix.is_empty() && n == ".spud-remediation" {
            continue;
        }
        let path = format!("{prefix}/{n}");
        let ty = io(e.file_type())?;
        if ty.is_dir() {
            let child = io(OpenOptions::new().read(true).custom_flags(0x20000 | 0x10000).open(fd(dir, n)))?;
            if path.split('/').count() > 32 {
                return Err(bad());
            }
            scan(&child, &path, out, budget)?;
        } else if ty.is_symlink() {
            let l = link(dir, n, path)?.ok_or_else(bad)?;
            out.push(l);
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(())
}
fn inventory(h: &Confined, name: &str) -> Result<Vec<Link>> {
    inventory_names(h, std::collections::BTreeSet::from([name.to_string()]))
}
fn inventory_plan(h: &Confined, p: &UnitPlan) -> Result<Vec<Link>> {
    let mut names = std::collections::BTreeSet::from([p.name.clone()]);
    for l in &p.links {
        if let Some(n) = std::path::Path::new(&l.path).file_name().and_then(|n| n.to_str()) {
            names.insert(n.into());
        }
    }
    inventory_names(h, names)
}
fn inventory_names(h: &Confined, mut names: std::collections::BTreeSet<String>) -> Result<Vec<Link>> {
    let mut out = vec![];
    scan(&h.root, "", &mut out, &mut 65536)?;
    loop {
        let size = names.len();
        for l in &out {
            if std::path::Path::new(&l.target).file_name().and_then(|n| n.to_str()).is_some_and(|n| names.contains(n))
                && let Some(n) = std::path::Path::new(&l.path).file_name().and_then(|n| n.to_str())
            {
                names.insert(n.into());
            }
        }
        if names.len() == size {
            break;
        }
    }
    out.retain(|l| {
        std::path::Path::new(&l.path).file_name().and_then(|n| n.to_str()).is_some_and(|n| names.contains(n))
            || std::path::Path::new(&l.target).file_name().and_then(|n| n.to_str()).is_some_and(|n| names.contains(n))
    });
    Ok(out)
}
pub fn prepare(h: &mut Confined, b: &FileBinding) -> Result<Step> {
    let FileBinding::DisableUnit { path, before, links } = b else { return Err(bad()) };
    let object = h.read_for(Verb::DisableUnit, path)?.ok_or_else(bad)?;
    if spud_proto::digest::sha256_hex(&object.bytes) != *before {
        return Err(bad());
    }
    let name = path.rsplit('/').next().ok_or_else(bad)?.to_string();
    let mask = format!("/etc/systemd/system/{name}");
    // Masking a local unit would overwrite its signed preimage: refuse that layout.
    if *path == mask {
        return Err(Rejected::new("unit_mask_conflicts_with_unit_file"));
    }
    let observed = inventory(h, &name)?;
    let actual: Vec<_> = observed.iter().map(|l| UnitLink { path: l.path.clone(), target: l.target.clone() }).collect();
    if actual != *links {
        return Err(bad());
    }
    for l in &observed {
        parent(h, &l.path)?;
    }
    let (dir, n) = parent(h, &mask)?;
    let mask_link = link(&dir, &n, mask.clone())?;
    let existing_mask = mask_link.as_ref().is_some_and(|l| l.target == "/dev/null");
    if mask_link.is_some() && !existing_mask {
        return Err(bad());
    }
    Ok(Step {
        unit: Some(UnitPlan { name, links: observed, mask, existing_mask }),
        path: path.clone(),
        before: object,
        after: None,
        verb: Some(Verb::DisableUnit),
    })
}
pub fn change(h: &mut Confined, i: usize, s: &Step, undo: bool) -> Result<()> {
    if h.read_only || h.load()?.is_none() {
        return Err(Rejected::new("evidence_missing"));
    }
    let p = s.unit.as_ref().ok_or_else(bad)?;
    if h.read_for(Verb::DisableUnit, &s.path)?.as_ref() != Some(&s.before) {
        return Err(bad());
    }
    if !undo {
        let actual = inventory_plan(h, p)?;
        if actual.len() != p.links.len() || !actual.iter().zip(&p.links).all(|(a, b)| a.path == b.path && same(a, b)) {
            return Err(bad());
        }
    }
    let (md, mn) = parent(h, &p.mask)?;
    if undo
        && !p.existing_mask
        && let Some(l) = link(&md, &mn, p.mask.clone())?
    {
        if l.target != "/dev/null" {
            return Err(bad());
        }
        io(fs::remove_file(fd(&md, &mn)))?;
        io(md.sync_all())?;
    }
    for (j, l) in p.links.iter().enumerate() {
        if l.path == p.mask && p.existing_mask {
            continue;
        }
        let (d, n) = parent(h, &l.path)?;
        let vn = format!("unit-{i}-{j}");
        let target = link(&d, &n, l.path.clone())?;
        let vault = link(&h.state, &vn, l.path.clone())?;
        if undo {
            match (target, vault) {
                (Some(t), None) if same(&t, l) => {}
                (None, Some(v)) if same(&v, l) => {
                    io(fs::rename(fd(&h.state, &vn), fd(&d, &n)))?;
                }
                _ => return Err(bad()),
            }
        } else {
            match (target, vault) {
                (Some(t), None) if same(&t, l) => {
                    io(fs::rename(fd(&d, &n), fd(&h.state, &vn)))?;
                }
                _ => return Err(bad()),
            }
        }
        io(d.sync_all())?;
        io(h.state.sync_all())?;
    }
    if !undo && !p.existing_mask {
        io(std::os::unix::fs::symlink("/dev/null", fd(&md, &mn)))?;
        io(md.sync_all())?;
    }
    if undo {
        let actual = inventory_plan(h, p)?;
        if actual.len() != p.links.len() || !actual.iter().zip(&p.links).all(|(a, b)| a.path == b.path && same(a, b)) {
            return Err(bad());
        }
    }
    Ok(())
}
pub fn verify(h: &mut Confined, i: usize, s: &Step) -> Result<bool> {
    let p = s.unit.as_ref().ok_or_else(bad)?;
    if h.read_for(Verb::DisableUnit, &s.path)?.as_ref() != Some(&s.before) {
        return Ok(false);
    }
    let actual = inventory_plan(h, p)?;
    let [mask] = actual.as_slice() else {
        return Ok(false);
    };
    if mask.path != p.mask || mask.target != "/dev/null" {
        return Ok(false);
    }
    for (j, l) in p.links.iter().enumerate() {
        if l.path == p.mask && p.existing_mask {
            if !same(mask, l) {
                return Ok(false);
            }
            continue;
        }
        if link(&h.state, &format!("unit-{i}-{j}"), l.path.clone())?.is_none_or(|v| !same(&v, l)) {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::{self, Journal, Phase};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_runtime_link_of_the_defence_is_never_moved() {
        let root = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        for dir in [
            "usr/lib/systemd/system",
            "etc/systemd/system",
            "run/systemd/system/multi-user.target.wants",
            "run/systemd/system/spud-agent.service.d",
            "var/run/systemd/system",
        ] {
            fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        let path = "/usr/lib/systemd/system/fixture.service";
        fs::write(root.path().join(&path[1..]), b"[Service]\nExecStart=/bin/false\n").unwrap();
        let mut h = Confined::open(root.path()).unwrap();
        for denied in [
            "/run/systemd/system/spud-agent.service",
            "/run/systemd/system/wazuh-agent.service",
            "/run/systemd/system/multi-user.target.wants/spud-agent.service",
            "/run/systemd/system/multi-user.target.wants/wazuh-agent.service",
            "/run/systemd/system/spud-agent.service.d/override.conf",
            // Not a unit root: `/run` by its other name.
            "/var/run/systemd/system/fixture.service",
        ] {
            assert!(parent(&h, denied).is_err(), "{denied}");
        }
        assert!(parent(&h, "/run/systemd/system/fixture.service").is_ok());
        // The whole transaction: an ordinary runtime link is planned, one of ours refuses.
        let plan = |h: &mut Confined, link: &str| {
            let at = root.path().join(&link[1..]);
            std::os::unix::fs::symlink(path, &at).unwrap();
            let before = h.read_for(Verb::DisableUnit, path).unwrap().unwrap();
            let links = inventory(h, "fixture.service").unwrap();
            assert_eq!(links.len(), 1);
            let binding = FileBinding::DisableUnit {
                path: path.into(),
                before: spud_proto::digest::sha256_hex(&before.bytes),
                links: links.iter().map(|l| UnitLink { path: l.path.clone(), target: l.target.clone() }).collect(),
            };
            let planned = prepare(h, &binding);
            fs::remove_file(at).unwrap();
            planned
        };
        assert!(plan(&mut h, "/run/systemd/system/multi-user.target.wants/fixture.service").is_ok());
        for own in ["spud-agent.service", "wazuh-agent.service"] {
            for dir in ["/run/systemd/system", "/run/systemd/system/multi-user.target.wants"] {
                assert!(plan(&mut h, &format!("{dir}/{own}")).is_err(), "{dir}/{own}");
            }
        }
    }

    #[test]
    fn exact_links_evidence_recovery_and_inverse() {
        for interrupted in 0..=3 {
            let root = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
            fs::create_dir_all(root.path().join("usr/lib/systemd/system")).unwrap();
            fs::create_dir_all(root.path().join("etc/systemd/system/multi-user.target.wants")).unwrap();
            fs::write(root.path().join("usr/lib/systemd/system/fixture.service"), b"[Service]\nExecStart=/bin/false\n")
                .unwrap();
            for p in ["etc/systemd/system/multi-user.target.wants/fixture.service", "etc/systemd/system/alias.service"]
            {
                std::os::unix::fs::symlink("/usr/lib/systemd/system/fixture.service", root.path().join(p)).unwrap();
            }
            let mut h = Confined::open(root.path()).unwrap();
            let path = "/usr/lib/systemd/system/fixture.service";
            let before = h.read_for(Verb::DisableUnit, path).unwrap().unwrap();
            let links = inventory(&h, "fixture.service").unwrap();
            let b = FileBinding::DisableUnit {
                path: path.into(),
                before: spud_proto::digest::sha256_hex(&before.bytes),
                links: links.iter().map(|l| UnitLink { path: l.path.clone(), target: l.target.clone() }).collect(),
            };
            let mut wrong = b.clone();
            if let FileBinding::DisableUnit { links, .. } = &mut wrong {
                links.pop();
            }
            assert!(prepare(&mut h, &wrong).is_err());
            let s = prepare(&mut h, &b).unwrap();
            let (root_device, root_inode) = h.identity().unwrap();
            let mut j = Journal {
                proposal: spud_proto::Sha256Hex::zero(),
                root_device,
                root_inode,
                steps: vec![s.clone()],
                phase: Phase::Prepared,
                cursor: 0,
            };
            h.save(&j).unwrap();
            if interrupted == 0 {
                execution::run(&mut h, &mut j).unwrap();
                execution::verify(&mut h).unwrap();
            } else {
                // Simulate crash after each individual rename and after mask creation.
                for (idx, l) in links.iter().take(interrupted.min(2)).enumerate() {
                    let (d, n) = parent(&h, &l.path).unwrap();
                    fs::rename(fd(&d, &n), fd(&h.state, &format!("unit-0-{idx}"))).unwrap();
                }
                if interrupted == 3 {
                    std::os::unix::fs::symlink("/dev/null", root.path().join("etc/systemd/system/fixture.service"))
                        .unwrap();
                }
            }
            drop(h);
            let mut h = Confined::open(root.path()).unwrap();
            if interrupted != 0 {
                execution::recover(&mut h).unwrap();
            }
            execution::rollback(&mut h).unwrap();
            execution::rollback(&mut h).unwrap();
            let actual = inventory(&h, "fixture.service").unwrap();
            assert_eq!(actual.len(), links.len());
            assert!(actual.iter().zip(&links).all(|(a, b)| a.path == b.path && same(a, b)));
            assert_eq!(h.read_for(Verb::DisableUnit, path).unwrap().unwrap(), before);
        }
    }
}
