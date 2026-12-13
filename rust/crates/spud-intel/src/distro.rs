//! Distro release labels, and what a version string shows about where a package came from.
//!
//! A fixed version is a statement about **one** distro release. Ordering alone cannot carry it
//! over to a package built for another release, another archive (backports, extended security
//! maintenance) or to a bare upstream number: `2.3-1~bpo12+1` sorts after `2.0-1+deb12u3` and may
//! still lack that fix. This module reads the markers; [`crate::matcher`] turns a mismatch into
//! an explicit unknown. The markers are conventions, so an absent marker proves nothing.

use crate::version::Version;

/// A distro release this crate can recognise by more than one spelling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DistroRelease {
    /// Debian major release.
    Debian(u16),
    /// Ubuntu release as year * 100 + month (`24.04` is 2404).
    Ubuntu(u16),
}

const CODENAMES: &[(&str, DistroRelease)] = &[
    ("buster", DistroRelease::Debian(10)),
    ("bullseye", DistroRelease::Debian(11)),
    ("bookworm", DistroRelease::Debian(12)),
    ("trixie", DistroRelease::Debian(13)),
    ("forky", DistroRelease::Debian(14)),
    ("focal", DistroRelease::Ubuntu(2004)),
    ("jammy", DistroRelease::Ubuntu(2204)),
    ("noble", DistroRelease::Ubuntu(2404)),
    ("oracular", DistroRelease::Ubuntu(2410)),
    ("plucky", DistroRelease::Ubuntu(2504)),
    ("questing", DistroRelease::Ubuntu(2510)),
];

impl DistroRelease {
    /// Read a label: `debian-13`, `Debian:13`, `trixie`, `ubuntu-24.04`, `Ubuntu:24.04:LTS`,
    /// `noble`. Anything else is `None`, notably `Ubuntu:Pro:24.04:LTS`, whose fixed versions are
    /// not those of the ordinary release.
    pub fn from_label(label: &str) -> Option<Self> {
        let l = label.to_ascii_lowercase();
        if let Some((_, r)) = CODENAMES.iter().find(|(n, _)| *n == l) {
            return Some(*r);
        }
        let (name, rest) = l.split_once([':', '-'])?;
        match name {
            "debian" => {
                let (n, used) = number(rest.as_bytes())?;
                (used == rest.len()).then_some(DistroRelease::Debian(n))
            }
            "ubuntu" => {
                let rest = rest.strip_suffix(":lts").unwrap_or(rest);
                let (r, used) = ubuntu_release(rest.as_bytes())?;
                (used == rest.len()).then_some(r)
            }
            _ => None,
        }
    }
}

/// Whether two labels name the same release. Labels that are not recognised must be identical.
pub fn same_release(a: &str, b: &str) -> bool {
    a == b || DistroRelease::from_label(a).is_some_and(|x| DistroRelease::from_label(b) == Some(x))
}

/// What a Debian-style version string shows about its origin.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lineage {
    /// Release named by the last release marker.
    pub release: Option<DistroRelease>,
    /// Carries an Ubuntu revision.
    pub ubuntu: bool,
    /// Built for a backports archive (`~bpoN`).
    pub backport: bool,
    /// Built for extended security maintenance (`+esmN`, `~esmN`).
    pub esm: bool,
}

impl Lineage {
    /// Read the markers in a version. RPM versions carry none of them.
    pub fn of(version: &Version) -> Self {
        match version {
            // A native package has no revision: its markers sit at the end of the version itself.
            Version::Deb(v) => Self::read(if v.revision().is_empty() { v.upstream() } else { v.revision() }),
            Version::Rpm(_) => Lineage::default(),
        }
    }

    fn read(text: &str) -> Self {
        let mut out = Lineage { ubuntu: text.contains("ubuntu"), ..Lineage::default() };
        let b = text.as_bytes();
        for i in 0..b.len() {
            let rest = b.get(i..).unwrap_or(&[]);
            let Some(mark) = rest.strip_prefix(b"~").or_else(|| rest.strip_prefix(b"+")) else {
                // `ubuntu0.24.04.1`: the release inside an Ubuntu revision.
                if let Some((r, _)) = rest.strip_prefix(b"ubuntu0.").and_then(ubuntu_release) {
                    out.release = Some(r);
                }
                continue;
            };
            if let Some(bpo) = mark.strip_prefix(b"bpo") {
                out.backport = true;
                if let Some((r, _)) = ubuntu_release(bpo) {
                    out.release = Some(r);
                } else if let Some((n, _)) = number(bpo) {
                    out.release = Some(DistroRelease::Debian(n));
                }
            } else if let Some(deb) = mark.strip_prefix(b"deb") {
                if let Some((n, used)) = number(deb)
                    && deb.get(used) == Some(&b'u')
                {
                    out.release = Some(DistroRelease::Debian(n));
                }
            } else if mark.strip_prefix(b"esm").is_some_and(|r| r.first().is_some_and(u8::is_ascii_digit)) {
                out.esm = true;
            } else if rest.first() == Some(&b'~')
                && let Some((r, _)) = ubuntu_release(mark.strip_prefix(b"ubuntu").unwrap_or(mark))
            {
                out.release = Some(r);
            }
        }
        out
    }

    /// The installed package was built for a release other than `here`.
    pub fn is_foreign_to(&self, here: DistroRelease) -> bool {
        match here {
            DistroRelease::Debian(_) => self.ubuntu || self.release.is_some_and(|r| r != here),
            // Ubuntu carries Debian uploads, so only a marker of another Ubuntu release counts.
            DistroRelease::Ubuntu(_) => self.release.is_some_and(|r| matches!(r, DistroRelease::Ubuntu(_)) && r != here),
        }
    }

    /// A vendor bound with these markers cannot belong to `here`. A bound carried forward from an
    /// older release can.
    pub fn is_later_than(&self, here: DistroRelease) -> bool {
        match (here, self.release) {
            (DistroRelease::Debian(_), _) if self.ubuntu => true,
            (DistroRelease::Debian(h), Some(DistroRelease::Debian(r))) => r > h,
            (DistroRelease::Ubuntu(h), Some(DistroRelease::Ubuntu(r))) => r > h,
            _ => false,
        }
    }
}

/// Leading decimal number of at most four digits, and its length.
fn number(b: &[u8]) -> Option<(u16, usize)> {
    let used = b.iter().take_while(|c| c.is_ascii_digit()).count();
    if used == 0 || used > 4 {
        return None;
    }
    let n = b.iter().take(used).fold(0u16, |n, c| n * 10 + u16::from(c - b'0'));
    Some((n, used))
}

/// Leading `YY.04` or `YY.10`, and its length.
fn ubuntu_release(b: &[u8]) -> Option<(DistroRelease, usize)> {
    let [y1, y2, b'.', m1, m2, tail @ ..] = b else { return None };
    let (year, month) = (number(&[*y1, *y2])?, number(&[*m1, *m2])?);
    let whole = year.1 == 2 && month.1 == 2 && !tail.first().is_some_and(u8::is_ascii_digit);
    (whole && matches!(month.0, 4 | 10)).then_some((DistroRelease::Ubuntu(year.0 * 100 + month.0), 5))
}

#[cfg(test)]
mod tests {
    use super::DistroRelease::{Debian, Ubuntu};
    use super::*;
    use crate::version::Ecosystem;
    use proptest::prelude::*;

    fn lineage(v: &str) -> Lineage {
        Lineage::of(&Version::parse(Ecosystem::Deb, v).unwrap())
    }

    #[test]
    fn test_labels() {
        for (label, want) in [
            ("debian-13", Some(Debian(13))),
            ("Debian:13", Some(Debian(13))),
            ("trixie", Some(Debian(13))),
            ("ubuntu-24.04", Some(Ubuntu(2404))),
            ("Ubuntu:24.04:LTS", Some(Ubuntu(2404))),
            ("noble", Some(Ubuntu(2404))),
            ("Ubuntu:Pro:24.04:LTS", None),
            ("debian-sid", None),
            ("debian-13x", None),
            ("debian-99999", None),
            ("ubuntu-24.05", None),
            ("ubuntu-24.041", None),
            ("rhel-9", None),
            ("", None),
        ] {
            assert_eq!(DistroRelease::from_label(label), want, "{label}");
        }
        assert!(same_release("Debian:13", "trixie") && same_release("rhel-9", "rhel-9"));
        assert!(!same_release("debian-12", "debian-13") && !same_release("ubuntu-24.04", "Ubuntu:Pro:24.04:LTS"));
        assert!(!same_release("rhel-9", "RHEL-9"), "unrecognised labels are compared exactly");
    }

    #[test]
    fn test_version_markers() {
        let l = |release, ubuntu, backport, esm| Lineage { release, ubuntu, backport, esm };
        for (v, want) in [
            ("1.0-1", l(None, false, false, false)),
            ("1:2.3-4+deb12u4", l(Some(Debian(12)), false, false, false)),
            ("3.0-1~deb13u1", l(Some(Debian(13)), false, false, false)),
            ("12.4+deb12u5", l(Some(Debian(12)), false, false, false)),
            ("2.3-1~bpo12+1", l(Some(Debian(12)), false, true, false)),
            ("1.0-1+deb11u1~bpo10+1", l(Some(Debian(10)), false, true, false)),
            ("1:9.6p1-3ubuntu13.5", l(None, true, false, false)),
            ("2.39-0ubuntu8.13", l(None, true, false, false)),
            ("535.1-0ubuntu0.24.04.1", l(Some(Ubuntu(2404)), true, false, false)),
            ("6.8.0-45.45~22.04.1", l(Some(Ubuntu(2204)), false, false, false)),
            ("2.0-1ubuntu1~bpo24.04.1", l(Some(Ubuntu(2404)), true, true, false)),
            ("1.2-3ubuntu0.1~esm1", l(None, true, false, true)),
            // Not markers: a build suffix, a repacked upstream, a version that merely has digits.
            ("2:4.0+dfsg-2+b1", l(None, false, false, false)),
            ("1.0+debug-1", l(None, false, false, false)),
            ("1.0+deb12-1", l(None, false, false, false)),
            ("24.04.1-1", l(None, false, false, false)),
        ] {
            assert_eq!(lineage(v), want, "{v}");
        }
    }

    #[test]
    fn test_foreign_and_later() {
        assert!(lineage("1-1+deb13u1").is_foreign_to(Debian(12)));
        assert!(lineage("1-1ubuntu2").is_foreign_to(Debian(12)));
        assert!(!lineage("1-1+deb12u1").is_foreign_to(Debian(12)) && !lineage("1-1").is_foreign_to(Debian(12)));
        assert!(lineage("1-0ubuntu0.22.04.1").is_foreign_to(Ubuntu(2404)));
        assert!(!lineage("1-1+deb12u1").is_foreign_to(Ubuntu(2404)), "Ubuntu carries Debian uploads");
        assert!(lineage("1-1+deb13u1").is_later_than(Debian(12)));
        assert!(!lineage("1-1+deb11u1").is_later_than(Debian(12)), "a fix carried forward");
    }

    proptest! {
        #[test]
        fn prop_never_panics(s in "\\PC{0,80}") {
            let _ = DistroRelease::from_label(&s);
            let _ = Lineage::read(&s);
        }
    }
}
