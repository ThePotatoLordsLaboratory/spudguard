//! Tests of what an outgoing connection may reach.

use super::*;

fn ok(ip: &str, reach: Reach) -> bool {
    address_ok(ip.parse().unwrap(), reach)
}

#[test]
fn some_addresses_are_never_reached() {
    for ip in [
        "0.0.0.0",
        "0.1.2.3",
        "169.254.169.254",
        "169.254.0.1",
        "100.100.100.200",
        "224.0.0.1",
        "239.255.255.250",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "fe80::1",
        "febf::1",
        "fec0::1",
        "ff02::1",
        "fd00:ec2::254",
        // The same, wrapped.
        "::ffff:169.254.169.254",
        "::ffff:0.0.0.0",
        "64:ff9b::a9fe:a9fe",
        "2002:a9fe:a9fe::1",
        "::169.254.169.254",
        "::ffff:0:169.254.169.254",
        "::0.0.0.2",
        "::0.0.255.255",
        "2002:a9fe:a9fe:1::1",
        // Teredo: the same, every bit turned over.
        "2001:0::5601:5601",
        "2001::1",
        // Reserved, discarded, or translated by rules of the site's own.
        "64:ff9b:1::169.254.169.254",
        "64:ff9b:1::a00:1",
        "64:ff9b:1:ffff::1",
        "64:ff9b::1:0:0:0",
        "100::1",
        "0:1::1",
        "::1:0:0:0:0",
        "4000::1",
    ] {
        assert!(!ok(ip, Reach::Public) && !ok(ip, Reach::Anywhere), "{ip}");
    }
}

#[test]
fn private_addresses_are_reached_only_where_that_is_allowed() {
    for ip in ["127.0.0.1", "10.0.0.0", "172.16.0.0", "192.168.0.0", "100.64.0.1", "198.18.0.1", "::1", "fd00::5"] {
        assert!(!ok(ip, Reach::Public) && ok(ip, Reach::Anywhere), "{ip}");
    }
    for ip in ["::ffff:127.0.0.1", "::ffff:0:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::1", "2001:2::1"] {
        assert!(!ok(ip, Reach::Public) && ok(ip, Reach::Anywhere), "{ip}");
    }
    for ip in [
        "8.8.8.8",
        "203.0.113.5",
        "100.63.255.255",
        "100.128.0.1",
        "2001:db8::1",
        "64:ff9b::808:808",
        "2001:1::1",
        "2606:4700::1",
    ] {
        assert!(ok(ip, Reach::Public) && ok(ip, Reach::Anywhere), "{ip}");
    }
}

#[tokio::test]
async fn a_name_that_leads_to_a_forbidden_address_leads_nowhere() {
    use reqwest::dns::Resolve;
    let name = || "localhost".parse::<reqwest::dns::Name>().unwrap();
    assert!(Guard(Reach::Public).resolve(name()).await.is_err());
    let here: Vec<_> = Guard(Reach::Anywhere).resolve(name()).await.unwrap().collect();
    assert!(!here.is_empty() && here.iter().all(|a| a.ip().is_loopback()));
}

#[test]
fn a_ca_file_has_to_hold_a_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ca.pem");
    let none = rustls::RootCertStore::empty;
    for wrong in ["", "not a certificate"] {
        std::fs::write(&path, wrong).unwrap();
        assert_eq!(trust_roots(none(), Some(&path)).unwrap_err().code(), "invalid_ca_file");
    }
    std::fs::remove_file(&path).unwrap();
    assert_eq!(trust_roots(none(), Some(&path)).unwrap_err().code(), "invalid_ca_file");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/model-test-root.pem");
    std::fs::copy(fixture, &path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(trust_roots(none(), Some(&path)).unwrap().len(), 1);
    assert_eq!(trust_roots(testing::some_roots(), None).unwrap().len(), 1);
}
