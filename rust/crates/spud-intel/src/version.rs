//! Distro version comparison: dpkg (Debian, Ubuntu) and RPM.
//!
//! Written from the published Debian Policy §5.6.12 ordering rules and the
//! documented RPM `rpmvercmp` semantics (epoch, then version, then release; `~`
//! sorts before everything, `^` after the end of a segment). No upstream code
//! is used. Every parse is total: an unparseable string is an error, never a
//! panic, and callers map it to "unknown", never to "not vulnerable".

use crate::limits::MAX_VERSION_BYTES;
use std::cmp::Ordering;

/// Package ecosystem. Versions from different ecosystems are never compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ecosystem {
    /// dpkg: Debian and derivatives (Ubuntu).
    Deb,
    /// RPM: RHEL family, SUSE, Fedora.
    Rpm,
}

/// Why a version string was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionError {
    /// Empty, too long, or contains characters outside the ecosystem's grammar.
    Malformed,
}

/// A parsed version in one ecosystem.
#[derive(Clone, Debug)]
pub enum Version {
    /// dpkg version.
    Deb(DebVersion),
    /// RPM version.
    Rpm(RpmVersion),
}

impl Version {
    /// Parse `s` in `eco`.
    pub fn parse(eco: Ecosystem, s: &str) -> Result<Self, VersionError> {
        match eco {
            Ecosystem::Deb => DebVersion::parse(s).map(Version::Deb),
            Ecosystem::Rpm => RpmVersion::parse(s).map(Version::Rpm),
        }
    }

    /// Ecosystem of this version.
    pub fn ecosystem(&self) -> Ecosystem {
        match self {
            Version::Deb(_) => Ecosystem::Deb,
            Version::Rpm(_) => Ecosystem::Rpm,
        }
    }

    /// Compare two versions of the same ecosystem; `None` across ecosystems.
    pub fn compare(&self, other: &Version) -> Option<Ordering> {
        match (self, other) {
            (Version::Deb(a), Version::Deb(b)) => Some(a.cmp(b)),
            (Version::Rpm(a), Version::Rpm(b)) => Some(a.cmp(b)),
            _ => None,
        }
    }

    /// The epoch (0 when absent).
    pub fn epoch(&self) -> u32 {
        match self {
            Version::Deb(v) => v.epoch,
            Version::Rpm(v) => v.epoch,
        }
    }

    /// The packager's part: the Debian revision or the RPM release; empty when there is none.
    pub fn packaging(&self) -> &str {
        match self {
            Version::Deb(v) => &v.revision,
            Version::Rpm(v) => &v.release,
        }
    }

    /// Approximate heap + inline size for state accounting.
    pub fn approx_bytes(&self) -> usize {
        match self {
            Version::Deb(v) => std::mem::size_of::<DebVersion>() + v.upstream.len() + v.revision.len(),
            Version::Rpm(v) => std::mem::size_of::<RpmVersion>() + v.version.len() + v.release.len(),
        }
    }
}

// ---------------------------------------------------------------- dpkg

/// Largest epoch dpkg accepts.
const MAX_DEB_EPOCH: u32 = i32::MAX as u32;

/// A dpkg version: `[epoch:]upstream[-revision]`.
#[derive(Clone, Debug)]
pub struct DebVersion {
    epoch: u32,
    upstream: String,
    revision: String,
}

impl DebVersion {
    /// Parse and validate.
    pub fn parse(s: &str) -> Result<Self, VersionError> {
        if s.is_empty() || s.len() > MAX_VERSION_BYTES || !s.is_ascii() {
            return Err(VersionError::Malformed);
        }
        let (epoch, rest, has_epoch) = match s.split_once(':') {
            Some((e, r)) => {
                // Digits only (no sign); anything dpkg calls "too big" is refused, never wrapped.
                if e.is_empty() || !e.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(VersionError::Malformed);
                }
                let n = e.parse::<u32>().ok().filter(|n| *n <= MAX_DEB_EPOCH).ok_or(VersionError::Malformed)?;
                (n, r, true)
            }
            None => (0, s, false),
        };
        let (upstream, revision) = match rest.rsplit_once('-') {
            Some((u, r)) => (u, r),
            None => (rest, ""),
        };
        let hyphenated = rest.contains('-');
        if upstream.is_empty() || (hyphenated && revision.is_empty()) {
            return Err(VersionError::Malformed);
        }
        // Debian Policy: the upstream version starts with a digit.
        if !upstream.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            return Err(VersionError::Malformed);
        }
        let upstream_ok = upstream.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'~' | b'-') || (b == b':' && has_epoch)
        });
        let revision_ok = revision.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'~'));
        if !upstream_ok || !revision_ok {
            return Err(VersionError::Malformed);
        }
        Ok(DebVersion { epoch, upstream: upstream.to_owned(), revision: revision.to_owned() })
    }

    /// The epoch (0 when absent).
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// The upstream version.
    pub fn upstream(&self) -> &str {
        &self.upstream
    }

    /// The Debian revision; empty when there is none.
    pub fn revision(&self) -> &str {
        &self.revision
    }
}

fn deb_order(c: Option<u8>) -> i32 {
    match c {
        None => 0,
        Some(b) if b.is_ascii_digit() => 0,
        Some(b) if b.is_ascii_alphabetic() => i32::from(b),
        Some(b'~') => -1,
        Some(b) => i32::from(b).saturating_add(256),
    }
}

fn is_digit_at(s: &[u8], i: usize) -> bool {
    s.get(i).is_some_and(u8::is_ascii_digit)
}

/// Debian Policy 5.6.12 comparison of one part (upstream or revision).
fn verrevcmp(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() || j < b.len() {
        // Non-digit prefix: letters sort before non-letters, `~` before everything (even the end).
        while (i < a.len() && !is_digit_at(a, i)) || (j < b.len() && !is_digit_at(b, j)) {
            let ac = deb_order(a.get(i).copied());
            let bc = deb_order(b.get(j).copied());
            if ac != bc {
                return ac.cmp(&bc);
            }
            i += 1;
            j += 1;
        }
        // Numeric run: skip leading zeros, longer run wins, else first differing digit.
        while a.get(i) == Some(&b'0') {
            i += 1;
        }
        while b.get(j) == Some(&b'0') {
            j += 1;
        }
        let mut first_diff = 0i32;
        while is_digit_at(a, i) && is_digit_at(b, j) {
            if first_diff == 0 {
                let ad = i32::from(a.get(i).copied().unwrap_or(0));
                let bd = i32::from(b.get(j).copied().unwrap_or(0));
                first_diff = ad - bd;
            }
            i += 1;
            j += 1;
        }
        if is_digit_at(a, i) {
            return Ordering::Greater;
        }
        if is_digit_at(b, j) {
            return Ordering::Less;
        }
        if first_diff != 0 {
            return first_diff.cmp(&0);
        }
    }
    Ordering::Equal
}

impl Ord for DebVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| verrevcmp(&self.upstream, &other.upstream))
            .then_with(|| verrevcmp(&self.revision, &other.revision))
    }
}
impl PartialOrd for DebVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for DebVersion {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for DebVersion {}

// ---------------------------------------------------------------- rpm

/// An RPM EVR: `[epoch:]version[-release]`.
#[derive(Clone, Debug)]
pub struct RpmVersion {
    epoch: u32,
    version: String,
    release: String,
}

impl RpmVersion {
    /// Parse and validate.
    pub fn parse(s: &str) -> Result<Self, VersionError> {
        if s.is_empty() || s.len() > MAX_VERSION_BYTES || !s.is_ascii() {
            return Err(VersionError::Malformed);
        }
        let (epoch, rest) = match s.split_once(':') {
            Some((e, r)) => {
                if e.is_empty() || e.len() > 9 || !e.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(VersionError::Malformed);
                }
                (e.parse::<u32>().map_err(|_| VersionError::Malformed)?, r)
            }
            None => (0, s),
        };
        let (version, release) = match rest.rsplit_once('-') {
            Some((v, r)) => (v, r),
            None => (rest, ""),
        };
        if version.is_empty() || (rest.contains('-') && release.is_empty()) {
            return Err(VersionError::Malformed);
        }
        let ok = |t: &str| t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'~' | b'^'));
        if !ok(version) || !ok(release) || !version.bytes().any(|b| b.is_ascii_alphanumeric()) {
            return Err(VersionError::Malformed);
        }
        Ok(RpmVersion { epoch, version: version.to_owned(), release: release.to_owned() })
    }
}

fn rpm_skip_separators(s: &[u8], mut i: usize) -> usize {
    while s.get(i).is_some_and(|c| !c.is_ascii_alphanumeric() && *c != b'~' && *c != b'^') {
        i += 1;
    }
    i
}

fn rpm_segment(s: &[u8], start: usize, numeric: bool) -> usize {
    let mut end = start;
    while s.get(end).is_some_and(|c| if numeric { c.is_ascii_digit() } else { c.is_ascii_alphabetic() }) {
        end += 1;
    }
    end
}

/// RPM segment comparison (`rpmvercmp` semantics).
fn rpmvercmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0usize, 0usize);
    loop {
        i = rpm_skip_separators(a, i);
        j = rpm_skip_separators(b, j);
        // Tilde: sorts before everything, including the end of the string.
        let (at, bt) = (a.get(i) == Some(&b'~'), b.get(j) == Some(&b'~'));
        if at || bt {
            if !at {
                return Ordering::Greater;
            }
            if !bt {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }
        // Caret: sorts after the end of the string but before any other segment.
        let (ac, bc) = (a.get(i) == Some(&b'^'), b.get(j) == Some(&b'^'));
        if ac || bc {
            if i >= a.len() {
                return Ordering::Less;
            }
            if j >= b.len() {
                return Ordering::Greater;
            }
            if !ac {
                return Ordering::Greater;
            }
            if !bc {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }
        if i >= a.len() || j >= b.len() {
            break;
        }
        let numeric = is_digit_at(a, i);
        let (ae, be) = (rpm_segment(a, i, numeric), rpm_segment(b, j, numeric));
        let sa = a.get(i..ae).unwrap_or(&[]);
        let sb = b.get(j..be).unwrap_or(&[]);
        if sb.is_empty() {
            // Different segment types: numeric is newer than alphabetic.
            return if numeric { Ordering::Greater } else { Ordering::Less };
        }
        let ord = if numeric {
            let ta = trim_zeros(sa);
            let tb = trim_zeros(sb);
            ta.len().cmp(&tb.len()).then_with(|| ta.cmp(tb))
        } else {
            sa.cmp(sb)
        };
        if ord != Ordering::Equal {
            return ord;
        }
        i = ae;
        j = be;
    }
    match (i < a.len(), j < b.len()) {
        (false, false) => Ordering::Equal,
        (true, _) => Ordering::Greater,
        (false, true) => Ordering::Less,
    }
}

fn trim_zeros(s: &[u8]) -> &[u8] {
    let n = s.iter().take_while(|b| **b == b'0').count();
    s.get(n..).unwrap_or(&[])
}

impl Ord for RpmVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.epoch.cmp(&other.epoch).then_with(|| rpmvercmp(&self.version, &other.version)).then_with(|| {
            if self.release.is_empty() || other.release.is_empty() {
                self.release.is_empty().cmp(&other.release.is_empty()).reverse()
            } else {
                rpmvercmp(&self.release, &other.release)
            }
        })
    }
}
impl PartialOrd for RpmVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for RpmVersion {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for RpmVersion {}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn deb(s: &str) -> DebVersion {
        DebVersion::parse(s).unwrap()
    }
    fn rpm(s: &str) -> RpmVersion {
        RpmVersion::parse(s).unwrap()
    }

    #[test]
    fn test_deb_epoch_dominates() {
        assert!(deb("1:1.0-1") > deb("2.0-1"));
        assert!(deb("1:0.1") > deb("9999.9"));
        assert_eq!(deb("0:1.0-1"), deb("1.0-1"));
        assert_eq!(deb("1:1.0").epoch(), 1);
    }

    #[test]
    fn test_deb_tilde_sorts_before_end() {
        assert!(deb("1.0~rc1-1") < deb("1.0-1"));
        assert!(deb("1.0~~") < deb("1.0~"));
        assert!(deb("1.0~") < deb("1.0"));
    }

    #[test]
    fn test_deb_backport_revisions() {
        // Debian backports use `~bpoNN+M`: older than the stable revision it backports.
        assert!(deb("2.3-1~bpo12+1") < deb("2.3-1"));
        assert!(deb("2.3-1~bpo11+1") < deb("2.3-1~bpo12+1"));
        // Security uploads add `+debNuM` / `ubuntuN`: newer than the base revision.
        assert!(deb("3.0.11-1~deb12u2") < deb("3.0.11-1"));
        assert!(deb("3.0.11-1") < deb("3.0.11-1+deb12u1"));
        assert!(deb("1.2-3ubuntu1") < deb("1.2-3ubuntu1.1"));
        assert!(deb("1.2-3ubuntu0.22.04.1") < deb("1.2-3ubuntu0.22.04.2"));
        assert!(deb("1.2-3+esm1") > deb("1.2-3"));
    }

    #[test]
    fn test_deb_numeric_and_letter_ordering() {
        assert!(deb("1.10") > deb("1.9"));
        assert!(deb("1.0010") == deb("1.10"));
        assert!(deb("1.0a") > deb("1.0"));
        assert!(deb("1.0+a") > deb("1.0a"), "non-letters sort after letters");
        assert!(deb("1.0") < deb("1.0.1"));
        assert_eq!(deb("1.0"), deb("1.0-0"));
    }

    #[test]
    fn test_deb_hyphen_splits_at_last() {
        assert!(deb("1.0-1-2") > deb("1.0-1-1"));
        assert!(deb("1.0-1-2") > deb("1.0-2"));
    }

    #[test]
    fn test_deb_rejects_malformed() {
        for s in ["", ":1", "x:1", "1:", "a1.0", "1.0-", "1 0", "1.0\u{e9}", "1.0:2", "99999999999:1", "-1"] {
            assert!(DebVersion::parse(s).is_err(), "{s:?}");
        }
        assert!(DebVersion::parse(&"1".repeat(129)).is_err());
        // A colon inside upstream is legal only with an epoch.
        assert!(DebVersion::parse("1:1.0:2").is_ok());
    }

    /// Debian Policy 5.6.12, strictly increasing. Every pair was checked against
    /// `dpkg --compare-versions`.
    #[test]
    fn test_deb_policy_order() {
        for chain in [
            &["1.0~~", "1.0~~a", "1.0~", "1.0", "1.0a"][..],
            &["1.0~beta", "1.0~rc1", "1.0", "1.0-1", "1.0-1+b1", "1.0-1+deb13u1", "1.0-1.1", "1.0-2", "1.0+deb13u1"],
            // `~`, then the end, then letters (upper case first), then everything else.
            &["1.0-1~", "1.0-1", "1.0-1A", "1.0-1Z", "1.0-1a", "1.0-1z", "1.0-1+", "1.0-1."],
            &["1:1.0", "1:1.0a", "1:1.0+", "1:1.0-x-1", "1:1.0.", "1:1.0:"],
            &["2.3-1~bpo11+1", "2.3-1~bpo12+1", "2.3-1~deb12u1", "2.3-1", "2.3-1+deb12u1", "2.3-1+deb12u10"],
            &["1:9.6p1-3ubuntu13", "1:9.6p1-3ubuntu13.5", "1:9.6p1-3ubuntu13.13", "1:9.8p1-1"],
            &["2.39-0ubuntu8", "2.39-0ubuntu8.6", "2.39-0ubuntu8.13", "2.39-1"],
            &["4.0-1", "4.0+dfsg-1", "4.0+dfsg1-1", "4.0+ds-1", "4.0.1-1"],
            &["2.0", "1:0.1", "2:0~", "2147483647:0"],
        ] {
            for (i, a) in chain.iter().enumerate() {
                for b in chain.get(i + 1..).unwrap() {
                    assert!(deb(a) < deb(b), "{a} < {b}");
                    assert!(deb(b) > deb(a), "{b} > {a}");
                }
            }
        }
    }

    #[test]
    fn test_deb_equal_spellings() {
        for (a, b) in [("01", "1"), ("1.00", "1.0"), ("1.0-01", "1.0-1"), ("0:1", "1"), ("1.0-0", "1.0"), ("1.", "1.0"), ("0000000001:1", "1:1")] {
            assert_eq!(deb(a), deb(b), "{a} = {b}");
        }
    }

    /// Digit runs are compared as text: no integer width can wrap or saturate.
    #[test]
    fn test_deb_digit_runs_longer_than_any_integer() {
        let max = "18446744073709551615";
        assert!(deb(max) < deb("18446744073709551616"));
        assert!(deb("18446744073709551616") > deb("1"), "u64::MAX + 1 does not wrap to 0");
        assert!(deb(&"9".repeat(127)) < deb(&format!("1{}", "0".repeat(127))));
        assert_eq!(deb(&format!("{}1", "0".repeat(120))), deb("1"));
        assert!(deb(&format!("1.0-{}", "9".repeat(100))) < deb(&format!("1.0-1{}", "0".repeat(100))));
    }

    #[test]
    fn test_deb_epoch_limit_is_dpkgs() {
        assert_eq!(deb("2147483647:1").epoch(), 2_147_483_647);
        for s in ["2147483648:1", "4294967296:1", "4294967297:1", "18446744073709551617:1", "+1:1", "-1:1", " 1:1", "1 :1", "1.0:1"] {
            assert!(DebVersion::parse(s).is_err(), "{s:?}");
        }
    }

    #[test]
    fn test_deb_last_hyphen_splits() {
        let v = deb("1:1.0-rc-2-3+deb13u4");
        assert_eq!((v.epoch(), v.upstream(), v.revision()), (1, "1.0-rc-2", "3+deb13u4"));
        let v = deb("1.0+deb13u1");
        assert_eq!((v.upstream(), v.revision()), ("1.0+deb13u1", ""), "no hyphen: all of it is upstream");
    }

    #[test]
    fn test_deb_refuses_hostile_text() {
        for s in [
            "1.0\0", "1.0\n", "1.0\t-1", "1.0\u{1b}[0m", " 1.0", "1.0 ", "1.0_1", "1.0/2", "1.0-1_2", "1.0-1:2", "1.0;x", "< 9.8.0", "<9.8.0",
            ">=1", "v1.0", "latest", "~1", "+1", ".1", "1.0-1-", "1:-1", "1::1", "\u{ff11}.0", "1.0\u{202e}", "1.0$(x)",
        ] {
            assert!(DebVersion::parse(s).is_err(), "{s:?}");
        }
        assert!(DebVersion::parse(&format!("1.{}", "0".repeat(126))).is_ok());
        assert!(DebVersion::parse(&format!("1.{}", "0".repeat(127))).is_err());
    }

    #[test]
    fn test_rpm_basic_ordering() {
        assert!(rpm("1.0") < rpm("1.0-1"));
        assert!(rpm("1.0-1") < rpm("1.0-2"));
        assert!(rpm("1.0") < rpm("1.0-2"));
        assert!(rpm("1.0-1") < rpm("1.0-2"));
        assert!(rpm("1:1.0-1") > rpm("9.9-1"));
        assert!(rpm("1.10-1") > rpm("1.9-1"));
        assert!(rpm("1.0~rc1-1") < rpm("1.0-1"));
        assert!(rpm("1.0^git1-1") > rpm("1.0-1"));
        assert!(rpm("1.0^git1-1") < rpm("1.0.1-1"));
        assert!(rpm("1.1-1") > rpm("1.a-1"), "numeric segments are newer than alphabetic");
        assert!(rpm("1.0-1.el9_2") < rpm("1.0-1.el9_3"));
        assert!(rpm("1.0-1.el9") < rpm("1.0-1.el9_2.1"));
        assert_eq!(rpm("1.0-001"), rpm("1.0-1"));
    }

    #[test]
    fn test_rpm_rejects_malformed() {
        for s in ["", ":1", "1:", "1.0-", "1 0", "--", "...", "1.0\u{e9}"] {
            assert!(RpmVersion::parse(s).is_err(), "{s:?}");
        }
    }

    #[test]
    fn test_identical_text_in_different_ecosystems_is_not_comparable() {
        let a = Version::parse(Ecosystem::Deb, "1.0-1").unwrap();
        let b = Version::parse(Ecosystem::Rpm, "1.0-1").unwrap();
        assert_eq!(a.compare(&b), None);
        assert_eq!(a.compare(&a), Some(Ordering::Equal));
    }

    fn deb_strategy() -> impl Strategy<Value = String> {
        ("[0-9]{0,2}", "[0-9][0-9a-z.+~]{0,8}", "[0-9a-z.+~]{1,6}").prop_map(|(e, u, r)| {
            if e.is_empty() { format!("{u}-{r}") } else { format!("{e}:{u}-{r}") }
        })
    }

    proptest! {
        #[test]
        fn prop_parsers_never_panic(s in "\\PC{0,200}") {
            let _ = DebVersion::parse(&s);
            let _ = RpmVersion::parse(&s);
        }

        #[test]
        fn prop_deb_order_is_total_and_antisymmetric(a in deb_strategy(), b in deb_strategy(), c in deb_strategy()) {
            let (a, b, c) = (deb(&a), deb(&b), deb(&c));
            prop_assert_eq!(a.cmp(&b), b.cmp(&a).reverse());
            prop_assert_eq!(a.cmp(&a), Ordering::Equal);
            if a <= b && b <= c { prop_assert!(a <= c); }
        }

        #[test]
        fn prop_rpm_order_is_antisymmetric(a in "[0-9a-z.~^_+]{1,12}", b in "[0-9a-z.~^_+]{1,12}") {
            if let (Ok(x), Ok(y)) = (RpmVersion::parse(&a), RpmVersion::parse(&b)) {
                prop_assert_eq!(x.cmp(&y), y.cmp(&x).reverse());
            }
        }
    }
}
