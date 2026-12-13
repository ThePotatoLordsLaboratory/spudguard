//! "Add a sensor": one printable sheet with the commands that put SpudGuard on one more machine.
//!
//! [`build_sensor_sheet`] writes text and does nothing else: it opens no file, connects to
//! nothing and runs nothing. Everything it is given ends up in commands that root will paste, so
//! each value must be made of the few characters its kind allows. There is nothing to escape.
//!
//! No secret is on the sheet, and none is needed: a sensor makes its own key and never sends it.
//! What step 1 prints and step 2 asks for is the sensor's public device id.
use crate::error::{Result, ensure, rej};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

pub const SCHEMA: &str = "spudguard.sensor-enrollment-sheet.v1";
/// Stands for the device id that step 1 prints.
pub const TOKEN_PLACEHOLDER: &str = "<PASTE_ENROLMENT_TOKEN_FROM_STEP_1>";
/// Stands for the sensor's own address.
pub const ADDRESS_PLACEHOLDER: &str = "<SENSOR_ADDRESS>";
/// Stands for a number of three to eight digits that no other machine has.
pub const SITE_ID_PLACEHOLDER: &str = "<SITE_ID>";
/// Longest release version.
pub const MAX_VERSION: usize = 32;

/// The sensor's processor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SensorArch {
    #[serde(rename = "x86_64")]
    X86_64,
    #[serde(rename = "aarch64")]
    Aarch64,
}

impl SensorArch {
    /// As `uname -m` prints it.
    pub fn parse(text: &str) -> Result<Self> {
        match text {
            "x86_64" => Ok(SensorArch::X86_64),
            "aarch64" => Ok(SensorArch::Aarch64),
            _ => Err(rej("sensor_arch")),
        }
    }

    /// As a release names it: the Rust target triple in the tarball's name and in `SHA256SUMS`.
    pub fn platform(self) -> &'static str {
        match self {
            SensorArch::X86_64 => "x86_64-unknown-linux-gnu",
            SensorArch::Aarch64 => "aarch64-unknown-linux-gnu",
        }
    }
}

/// What the sheet is for. Checked by [`build_sensor_sheet`], not before.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SensorWizardInput {
    pub arch: SensorArch,
    /// The sensor's name: one lowercase DNS label.
    pub hostname: String,
    /// An address, or a full DNS name.
    pub gateway_host: String,
    pub gateway_port: u16,
    /// The pin of the gateway certificate's key: `key_sha256` of `gateway` in `spudctl pki status`.
    pub gateway_cert_sha256: String,
    /// Such as `1.0.0` or `1.1.0-rc.1`, without `v`.
    pub release_version: String,
    /// Of the release's tarball. Without it the sensor checks against the release's `SHA256SUMS`.
    #[serde(default)]
    pub release_tarball_sha256: Option<String>,
}

fn label(text: &str) -> bool {
    let bytes = text.as_bytes();
    let end = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    bytes.len() <= 63
        && end(bytes.first())
        && end(bytes.last())
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// A sensor's name. `gateway` and `authority` name certificates that are not a machine's.
fn hostname_ok(text: &str) -> bool {
    label(text) && !["gateway", "authority"].contains(&text)
}

fn gateway_host_ok(text: &str) -> bool {
    if let Ok(address) = text.parse::<IpAddr>() {
        return !address.is_unspecified() && !address.is_multicast();
    }
    // Digits at the end would be read as an address, and this is none.
    let top = text.rsplit('.').next().unwrap_or_default();
    text.len() <= 253
        && text.contains('.')
        && text.split('.').all(label)
        && !top.bytes().all(|b| b.is_ascii_digit())
}

fn sha256_ok(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn version_ok(text: &str) -> bool {
    let (core, pre) = text.split_once('-').map_or((text, None), |(core, pre)| (core, Some(pre)));
    let number = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
    text.len() <= MAX_VERSION
        && core.split('.').count() == 3
        && core.split('.').all(number)
        && pre.is_none_or(|p| p.split('.').all(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())))
}

impl SensorWizardInput {
    /// Refuses everything that could be more than a name, a number or a digest.
    pub fn validate(&self) -> Result<()> {
        ensure(hostname_ok(&self.hostname), "sensor_hostname")?;
        ensure(gateway_host_ok(&self.gateway_host), "sensor_gateway_host")?;
        ensure(self.gateway_port != 0, "sensor_gateway_port")?;
        ensure(sha256_ok(&self.gateway_cert_sha256), "sensor_gateway_cert_sha256")?;
        ensure(version_ok(&self.release_version), "sensor_version")?;
        ensure(self.release_tarball_sha256.as_deref().is_none_or(sha256_ok), "sensor_tarball_sha256")
    }
}

/// The sheet. [`SensorEnrollmentSheet::render_text`] is for paper, the fields for a page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SensorEnrollmentSheet {
    pub schema: &'static str,
    pub hostname: String,
    pub arch: SensorArch,
    /// Host and port.
    pub gateway: String,
    /// The release's file for this sensor.
    pub asset_name: String,
    /// For the fleet list on the manager, if the sensor is not in it yet. Has placeholders.
    pub step1_fleet_entry: String,
    /// Shows what [`step1_manager_command`](Self::step1_manager_command) would do.
    pub step1_plan_command: String,
    /// On the manager. Prints the `device` that step 2 asks for.
    pub step1_manager_command: String,
    /// On the sensor, as root, in the folder that holds the release's files.
    pub step2_sensor_commands: Vec<String>,
    pub step3_verify_checklist: Vec<String>,
    pub notes: Vec<String>,
}

/// Write the sheet. Nothing is read, sent or run.
pub fn build_sensor_sheet(input: &SensorWizardInput) -> Result<SensorEnrollmentSheet> {
    input.validate()?;
    let SensorWizardInput { arch, hostname, gateway_host, gateway_port, gateway_cert_sha256: pin, release_version, .. } = input;
    let asset = format!("spudguard-v{release_version}-{}.tar.gz", arch.platform());
    let folder = format!("/opt/spudguard/v{release_version}");
    // As the sensor's configuration has it: an address with its port, or a name.
    let (gateway, gateway_line) = match gateway_host.parse::<IpAddr>() {
        Ok(ip) => {
            let gateway = SocketAddr::new(ip, *gateway_port).to_string();
            let line = format!("address = \"{gateway}\"");
            (gateway, line)
        }
        Err(_) => (format!("{gateway_host}:{gateway_port}"), format!("server_name = \"{gateway_host}\"")),
    };
    let sums = match &input.release_tarball_sha256 {
        Some(sha) => format!("printf '%s  %s\\n' '{sha}' '{asset}'"),
        // The whole line: the file's signature, or another file with a longer name, is not it.
        None => format!("grep -Ex -- '[0-9a-f]{{64}}  {}' SHA256SUMS", asset.replace('.', r"\.")),
    };
    let fleet = format!("spudctl fleet add --list /etc/spudctl/fleet.toml --machine {hostname}");
    let config = "/etc/spudguard/agent.toml";

    let mut notes = vec![
        format!("{TOKEN_PLACEHOLDER} stands for the 64-character `device` value that step 1 prints. It is public: no secret is on this sheet, and the sensor's key never leaves the sensor."),
        "The gateway pin is `key_sha256` of `gateway` in `spudctl pki status`, not the fingerprint of the certificate file.".to_owned(),
        "Every command stops at the first thing that is not as it should be. Do not go on past an error.".to_owned(),
    ];
    if input.release_tarball_sha256.is_none() {
        notes.push("This sheet has no SHA-256 of the release file. Verify the signature of SHA256SUMS before step 2, as the getting-started guide shows.".to_owned());
    }
    Ok(SensorEnrollmentSheet {
        schema: SCHEMA,
        hostname: hostname.clone(),
        arch: *arch,
        step1_fleet_entry: format!(
            "[[machine]]\n\
             name = \"{hostname}\"\n\
             reach = \"command\"\n\
             command = [\"/usr/bin/ssh\", \"-T\", \"-o\", \"BatchMode=yes\", \"root@{ADDRESS_PLACEHOLDER}\", \"/bin/sh\", \"-s\"]\n\
             address = \"{ADDRESS_PLACEHOLDER}\"\n\
             role = \"endpoint\"\n\
             asset = \"{hostname}\"\n\
             site_id = \"{SITE_ID_PLACEHOLDER}\"\n\
             site_name = \"{hostname}\"\n\
             journal = {{ message_text = [\"sshd\", \"sudo\"], detect = true }}\n\
             files = {{ detect = true }}\n"
        ),
        step1_plan_command: fleet.clone(),
        step1_manager_command: format!("{fleet} --apply"),
        step2_sensor_commands: vec![
            // Nothing is unpacked that was not checked.
            format!("{sums} | sha256sum --check --strict - && install -d -m 0755 '{folder}' && tar -xf '{asset}' --no-same-owner -C '{folder}'"),
            format!("install -o root -g root -m 0755 \"$(find '{folder}' -type f -name spud-agent | head -n 1)\" /usr/local/bin/spud-agent"),
            // Step 1 wrote the pin. It must be this one, or the sensor is not started.
            format!(
                "grep -Fx -- 'manager_spki_pin = \"{pin}\"' {config} \
                 && grep -Fx -- '{gateway_line}' {config} \
                 && grep -Fx -- 'device = \"{TOKEN_PLACEHOLDER}\"' {config} \
                 && runuser -u spudguard-agent -- /usr/local/bin/spud-agent --config {config} --supervise --check \
                 && systemctl enable spud-agent.service \
                 && systemctl restart spud-agent.service"
            ),
            "systemctl is-active spud-agent.service".to_owned(),
        ],
        step3_verify_checklist: vec![
            format!("Open /machines in the console. Within 60 seconds {hostname} should be listed as healthy."),
            format!("On the manager, `spudctl fleet status --list /etc/spudctl/fleet.toml --machine {hostname}` should say `delivered_since_start` is true."),
            format!("If it is not listed, check that the sensor may connect to {gateway} (TCP), then read `journalctl -u spud-agent.service -n 50` on the sensor."),
        ],
        gateway,
        asset_name: asset,
        notes,
    })
}

impl SensorEnrollmentSheet {
    /// The sheet as plain text.
    pub fn render_text(&self) -> String {
        let mut out = format!("Add a sensor: {}\nGateway: {}\nRelease file: {}\n", self.hostname, self.gateway, self.asset_name);
        let mut section = |title: &str, lines: &[String]| {
            out.push_str(&format!("\n{title}\n"));
            for line in lines {
                out.push_str(&format!("\n{line}\n"));
            }
        };
        section(
            "STEP 1. On the manager",
            &[
                "If the sensor is not in /etc/spudctl/fleet.toml yet, add this, with its own address and an unused number:".to_owned(),
                self.step1_fleet_entry.trim_end().to_owned(),
                "See what would be done:".to_owned(),
                self.step1_plan_command.clone(),
                "Do it, and copy the `device` value it prints:".to_owned(),
                self.step1_manager_command.clone(),
            ],
        );
        section("STEP 2. On the sensor, as root, in the folder with the release file", &self.step2_sensor_commands);
        let ticks: Vec<String> = self.step3_verify_checklist.iter().map(|l| format!("[ ] {l}")).collect();
        section("STEP 3. Check", &ticks);
        let notes: Vec<String> = self.notes.iter().map(|n| format!("- {n}")).collect();
        section("Notes", &notes);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fleet_list::{FleetList, Layout, agent_config};
    use proptest::prelude::*;

    const PIN: &str = "abababababababababababababababababababababababababababababababab";
    const TAR: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

    fn input() -> SensorWizardInput {
        SensorWizardInput {
            arch: SensorArch::X86_64,
            hostname: "host1".into(),
            gateway_host: "192.0.2.10".into(),
            gateway_port: 8443,
            gateway_cert_sha256: PIN.into(),
            release_version: "1.0.0".into(),
            release_tarball_sha256: Some(TAR.into()),
        }
    }

    fn refusal(change: impl FnOnce(&mut SensorWizardInput)) -> Option<&'static str> {
        let mut i = input();
        change(&mut i);
        build_sensor_sheet(&i).err().map(|e| e.code())
    }

    fn commands(sheet: &SensorEnrollmentSheet) -> Vec<String> {
        let mut all = sheet.step2_sensor_commands.clone();
        all.extend([sheet.step1_plan_command.clone(), sheet.step1_manager_command.clone()]);
        all
    }

    #[test]
    fn the_sheet_has_every_step() {
        let sheet = build_sensor_sheet(&input()).unwrap();
        assert_eq!(sheet.asset_name, "spudguard-v1.0.0-x86_64-unknown-linux-gnu.tar.gz");
        assert_eq!(sheet.step1_manager_command, "spudctl fleet add --list /etc/spudctl/fleet.toml --machine host1 --apply");
        let [unpack, install, start, active] = sheet.step2_sensor_commands.as_slice() else { panic!() };
        assert!(unpack.starts_with(&format!("printf '%s  %s\\n' '{TAR}' 'spudguard-v1.0.0-x86_64-unknown-linux-gnu.tar.gz' | sha256sum --check --strict - && ")));
        assert!(install.ends_with("/usr/local/bin/spud-agent"));
        assert!(start.contains(&format!("'manager_spki_pin = \"{PIN}\"'")) && start.contains(TOKEN_PLACEHOLDER));
        assert!(start.find("--check").unwrap() < start.find("systemctl enable spud-agent.service").unwrap());
        assert!(active.contains("is-active"));
        assert!(sheet.step3_verify_checklist[0].contains("/machines") && sheet.step3_verify_checklist[0].contains("60 seconds"));
        let arm = SensorWizardInput { arch: SensorArch::Aarch64, release_version: "1.1.0-rc.1".into(), ..input() };
        assert_eq!(build_sensor_sheet(&arm).unwrap().asset_name, "spudguard-v1.1.0-rc.1-aarch64-unknown-linux-gnu.tar.gz");
    }

    #[test]
    fn without_a_digest_the_signed_sums_decide() {
        let sheet = build_sensor_sheet(&SensorWizardInput { release_tarball_sha256: None, ..input() }).unwrap();
        let unpack = &sheet.step2_sensor_commands[0];
        assert!(unpack.starts_with(r"grep -Ex -- '[0-9a-f]{64}  spudguard-v1\.0\.0-x86_64-unknown-linux-gnu\.tar\.gz' SHA256SUMS | sha256sum --check --strict - && "), "{unpack}");
        assert!(sheet.notes.iter().any(|n| n.contains("Verify the signature of SHA256SUMS")));
    }

    /// The sums of a release name more than the file this sensor has.
    #[test]
    fn only_the_line_of_the_release_file_is_checked() {
        let sheet = build_sensor_sheet(&SensorWizardInput { release_tarball_sha256: None, ..input() }).unwrap();
        let check = sheet.step2_sensor_commands[0].split(" && ").next().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (asset, empty) = (&sheet.asset_name, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        std::fs::write(dir.path().join(asset), b"").unwrap();
        let passes = |sums: String| {
            std::fs::write(dir.path().join("SHA256SUMS"), sums).unwrap();
            let run = std::process::Command::new("/bin/sh").args(["-c", check]).current_dir(dir.path()).output().unwrap();
            run.status.success()
        };
        let companions = format!(
            "{TAR}  {asset}.sig\n{TAR}  {asset}.asc\n{TAR}  old-{asset}\n{TAR}  a  {asset}\n{TAR}  {}\n",
            asset.replace('.', "x")
        );
        assert!(passes(format!("{companions}{empty}  {asset}\n")));
        assert!(!passes(companions), "nothing was checked");
        assert!(!passes(format!("{TAR}  {asset}\n")));
    }

    /// What step 1 really needs and really writes.
    #[test]
    fn the_sheet_matches_the_fleet_list_and_the_configuration_it_makes() {
        for host in ["192.0.2.10", "2001:db8::10", "gateway.example.test"] {
            let sheet = build_sensor_sheet(&SensorWizardInput { gateway_host: host.into(), ..input() }).unwrap();
            let connect = if host.ends_with("test") { "192.0.2.10:8443" } else { sheet.gateway.as_str() };
            let entry = sheet.step1_fleet_entry.replace(ADDRESS_PLACEHOLDER, "192.0.2.11").replace(SITE_ID_PLACEHOLDER, "002");
            let list = format!(
                "schema = \"spudguard.fleet.v1\"\n[fleet]\nstate_dir = \"/var/lib/spudctl-fleet\"\npki_dir = \"/var/lib/spudctl-pki\"\nagent_program = \"/opt/spudguard/build/spud-agent\"\nagent_unit = \"/opt/spudguard/build/spud-agent.service\"\n\
                 [gateway]\nhost = \"main\"\nconnect = \"{connect}\"\nserver_name = \"gateway.example.test\"\n\
                 [manager]\nsite = \"/etc/spudguard-shadow/site.toml\"\nhealth = \"/var/lib/spudguard-shadow/health.json\"\n\
                 [[machine]]\nname = \"main\"\nreach = \"local\"\naddress = \"192.0.2.10\"\nrole = \"main\"\nasset = \"main\"\nsite_id = \"001\"\nsite_name = \"main\"\njournal = {{ detect = true }}\n{entry}"
            );
            let list = FleetList::parse(&list).unwrap();
            let machine = list.machine("host1").unwrap();
            let device = "ef".repeat(32);
            let config = agent_config(&list, machine, &Layout::new(None), &device, "policy", PIN, false);
            let start = sheet.step2_sensor_commands[2].replace(TOKEN_PLACEHOLDER, &device);
            let wanted: Vec<&str> = start.split("grep -Fx -- '").skip(1).map(|r| r.split('\'').next().unwrap()).collect();
            assert_eq!(wanted.len(), 3);
            for line in wanted {
                assert!(config.lines().any(|l| l == line), "{line}\n{config}");
            }
        }
    }

    /// Adversarial probe: root pastes what comes out, so none of this may go in.
    #[test]
    fn shell_text_is_refused() {
        for bad in [
            "", " ", "a b", "a;id", "a|id", "a&id", "a&&id", "$(id)", "`id`", "${IFS}", "a'b", "a\"b", "a\\b", "a/b", "../a", "a\nid", "a\rid",
            "a\tid", "a\0", "a>b", "a<b", "a*", "a?", "a#", "a!", "~a", "{a,b}", "a=b", "a%b", "a@b", "a,b", "a(b", "a_b", "a.b\n", "-a", "a-", "A",
            "\u{e9}", "a\u{200b}", "a\u{202e}b", "a\u{ff0e}b",
        ] {
            assert_eq!(refusal(|i| i.hostname = bad.into()), Some("sensor_hostname"), "{bad:?}");
            assert_eq!(refusal(|i| i.gateway_host = bad.into()), Some("sensor_gateway_host"), "{bad:?}");
            let host = format!("{bad}.example.test");
            assert_eq!(refusal(|i| i.gateway_host = host), Some("sensor_gateway_host"), "{bad:?}");
            assert_eq!(refusal(|i| i.gateway_cert_sha256 = bad.into()), Some("sensor_gateway_cert_sha256"), "{bad:?}");
            assert_eq!(refusal(|i| i.release_tarball_sha256 = Some(bad.into())), Some("sensor_tarball_sha256"), "{bad:?}");
            assert_eq!(refusal(|i| i.release_version = bad.into()), Some("sensor_version"), "{bad:?}");
            let version = format!("1.0.0-{bad}");
            if bad != "-a" && bad != "a-" {
                assert!(refusal(|i| i.release_version = version.clone()).is_some(), "{version:?}");
            }
        }
    }

    #[test]
    fn the_limits_are_exact() {
        assert_eq!(refusal(|i| i.hostname = "a".repeat(63)), None);
        assert_eq!(refusal(|i| i.hostname = "a".repeat(64)), Some("sensor_hostname"));
        assert_eq!(refusal(|i| i.hostname = "host1.example.test".into()), Some("sensor_hostname"));
        assert_eq!(refusal(|i| i.hostname = "gateway".into()), Some("sensor_hostname"));
        for good in ["192.0.2.10", "2001:db8::10", "gateway.example.test", "a.b"] {
            assert_eq!(refusal(|i| i.gateway_host = good.into()), None, "{good}");
        }
        for bad in ["0.0.0.0", "::", "224.0.0.1", "ff02::1", "192.0.2", "192.0.2.300", "192.0.2.10:8443", "[2001:db8::1]", "fe80::1%eth0", "gateway", ".a.b", "a..b", "a.b."] {
            assert_eq!(refusal(|i| i.gateway_host = bad.into()), Some("sensor_gateway_host"), "{bad}");
        }
        assert_eq!(refusal(|i| i.gateway_host = format!("{}.b", "a.".repeat(126) + "a")), Some("sensor_gateway_host"));
        assert_eq!(refusal(|i| i.gateway_port = 0), Some("sensor_gateway_port"));
        assert_eq!(refusal(|i| i.gateway_cert_sha256 = PIN.to_uppercase()), Some("sensor_gateway_cert_sha256"));
        assert_eq!(refusal(|i| i.release_tarball_sha256 = Some(TAR[1..].into())), Some("sensor_tarball_sha256"));
        for bad in ["1.0", "1.0.0.0", "v1.0.0", "1.0.0-", "1.0.0-RC1", "1.0.0+b", "1..0", "1.0.0-.", "1.0.0-..", "1.0.0-.a", "1.0.0-a.", "1.0.0-a..b"] {
            assert_eq!(refusal(|i| i.release_version = bad.into()), Some("sensor_version"), "{bad}");
        }
        assert_eq!(refusal(|i| i.release_version = format!("1.0.0-{}", "a".repeat(MAX_VERSION - 6))), None);
        assert_eq!(refusal(|i| i.release_version = format!("1.0.0-{}", "a".repeat(MAX_VERSION - 5))), Some("sensor_version"));
    }

    #[test]
    fn every_command_is_one_line_the_shell_can_read() {
        let sheet = build_sensor_sheet(&input()).unwrap();
        for command in commands(&sheet) {
            assert!(!command.contains(['\n', '\r']));
            // `-n` reads without running anything.
            let read = std::process::Command::new("/bin/sh").args(["-n", "-c", &command]).status().unwrap();
            assert!(read.success(), "{command}");
        }
    }

    #[test]
    fn the_text_says_everything_and_calls_a_sensor_a_sensor() {
        let sheet = build_sensor_sheet(&input()).unwrap();
        let text = sheet.render_text();
        for part in commands(&sheet).iter().chain(&sheet.step3_verify_checklist).chain(&sheet.notes) {
            assert!(text.contains(part.as_str()), "{part}");
        }
        let prose = sheet.step3_verify_checklist.iter().chain(&sheet.notes).map(|l| l.replace("spud-agent.service", ""));
        for line in prose {
            assert!(!line.to_lowercase().contains("agent"), "{line}");
        }
    }

    proptest! {
        /// Whatever is accepted is made of characters no shell gives a meaning to.
        #[test]
        fn what_is_accepted_is_plain(hostname in "\\PC{0,12}|[a-z0-9.-]{0,70}", gateway_host in "\\PC{0,12}|[a-z0-9.:-]{0,70}", release_version in "\\PC{0,8}|[0-9]\\.[0-9]\\.[0-9](-.{0,6})?") {
            // One at a time: the others are good, so nothing else refuses it.
            let one = [
                (SensorWizardInput { hostname: hostname.clone(), ..input() }, &hostname),
                (SensorWizardInput { gateway_host: gateway_host.clone(), ..input() }, &gateway_host),
                (SensorWizardInput { release_version: release_version.clone(), ..input() }, &release_version),
            ];
            for (given, value) in one {
                if build_sensor_sheet(&given).is_ok() {
                    prop_assert!(value.bytes().all(|b| b.is_ascii_alphanumeric() || b".:-".contains(&b)), "{value:?}");
                    prop_assert!(!value.is_empty() && !value.starts_with('-'));
                }
            }
        }
    }

    #[test]
    fn the_command_line_prints_a_sheet() {
        let args = |more: &[&str]| -> Vec<String> {
            let mut a = vec!["fleet", "add-sheet", "--arch", "x86_64", "--hostname", "host1", "--gateway-host", "192.0.2.10", "--gateway-port", "8443", "--gateway-cert-sha256", PIN, "--version", "1.0.0"];
            a.extend(more);
            a.into_iter().map(str::to_owned).collect()
        };
        let (code, text) = crate::cli::main_result(&args(&["--tarball-sha256", TAR]));
        assert_eq!((code, text), (0, build_sensor_sheet(&input()).unwrap().render_text()));
        let (code, json) = crate::cli::main_result(&args(&["--json"]));
        let json: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!((code, &json["status"], &json["execution"]), (0, &"ok".into(), &"none".into()));
        assert_eq!(json["schema"], SCHEMA);
        assert_eq!(json["asset_name"], "spudguard-v1.0.0-x86_64-unknown-linux-gnu.tar.gz");
        for (more, reason) in [(&["--apply"][..], "invalid_arguments"), (&["--list", "/x"], "invalid_arguments"), (&["--tarball-sha256", "x;id"], "sensor_tarball_sha256")] {
            let (code, out) = crate::cli::main_result(&args(more));
            assert_eq!(code, 2);
            assert!(out.contains("\"refused\"") && out.contains(reason), "{out}");
        }
        for (at, bad, reason) in [(9, "0", "sensor_gateway_port"), (9, "65536", "sensor_gateway_port"), (9, "+1", "sensor_gateway_port"), (3, "riscv64", "sensor_arch"), (5, "$(id)", "sensor_hostname")] {
            let mut a = args(&[]);
            a[at] = bad.into();
            let (code, out) = crate::cli::main_result(&a);
            assert_eq!(code, 2);
            assert!(out.contains(reason), "{out}");
        }
        assert!(crate::ops_cli::HELP.contains("fleet add-sheet --arch"));
    }
}
