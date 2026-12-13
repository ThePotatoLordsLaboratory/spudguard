//! Admission/check/preflight CLI; operational admission requires installed qualification.
#![forbid(unsafe_code)]
use std::io::Read;
fn main() -> std::process::ExitCode {
    if spud_sys::make_non_dumpable().is_err() {
        eprintln!("non_dumpable_failed");
        return std::process::ExitCode::from(2);
    }
    if let Some(code) = spud_execd::dispatch::run("sg-verify") { return code; }
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.as_slice() == [std::ffi::OsString::from("--passkey-request")] {
        let result = (|| {
            let config = spud_execd::passkey::Config::load(std::path::Path::new("/etc/spudguard/passkeys.json"))?;
            let mut raw = Vec::new();
            std::io::stdin().take(65537).read_to_end(&mut raw).map_err(|_| spud_proto::Rejected::new("approval_input"))?;
            spud_execd::passkey::request(&raw, &config)
        })();
        return match result { Ok(public) => { println!("{public}"); std::process::ExitCode::SUCCESS }, Err(e) => { eprintln!("{}", e.code()); std::process::ExitCode::from(2) } };
    }
    if let [verb, rp_arg, origin_arg, challenge_arg, mode_arg] = args.as_slice()
        && verb == "--validate-passkey-registration" {
        let result = (|| {
            let rp = rp_arg.to_str().ok_or(spud_proto::Rejected::new("passkey_invalid"))?;
            let origin = origin_arg.to_str().ok_or(spud_proto::Rejected::new("passkey_invalid"))?;
            let challenge = challenge_arg.to_str().ok_or(spud_proto::Rejected::new("passkey_invalid"))?;
            let mode = match mode_arg.to_str() { Some("device") => spud_execd::passkey::Mode::Device, Some("synced") => spud_execd::passkey::Mode::Synced, _ => return Err(spud_proto::Rejected::new("passkey_invalid")) };
            let mut raw = Vec::new();
            std::io::stdin().take(8193).read_to_end(&mut raw).map_err(|_| spud_proto::Rejected::new("approval_input"))?;
            spud_execd::passkey::registration(&raw, rp, origin, challenge, mode)
        })();
        return match result { Ok(pin) => { println!("{pin}"); std::process::ExitCode::SUCCESS }, Err(e) => { eprintln!("{}",e.code()); std::process::ExitCode::from(2) } };
    }
    if args.len() == 1 && args.first().is_some_and(|s| s == "--static-digest") {
        let mut raw = Vec::new();
        let result = std::io::stdin().take(1048577).read_to_end(&mut raw)
            .map_err(|_| ()).and_then(|_| spud_execd::nft::decode(&raw).map_err(|_| ()));
        return match result {
            Ok(dump) => { println!("{}", dump.static_digest.as_str()); std::process::ExitCode::SUCCESS },
            Err(()) => { eprintln!("static_dump_refused"); std::process::ExitCode::from(2) },
        };
    }
    if (args.len() == 1 || args.len() == 2 && args.get(1).is_some_and(|s| s == "--reset")) && args.first().is_some_and(|s| s == "--enroll-totp") {
        return match spud_execd::totp::enroll(args.len() == 2) { Ok(()) => std::process::ExitCode::SUCCESS, Err(e) => { eprintln!("{}", e.code()); std::process::ExitCode::from(2) } };
    }
    if args.as_slice()==[std::ffi::OsString::from("--repair-totp-enrollment")] {
        return match spud_execd::totp::repair_enrollment() {Ok(())=>std::process::ExitCode::SUCCESS,Err(e)=>{eprintln!("{}",e.code());std::process::ExitCode::from(2)}};
    }
    if args.len() == 1 && args.first().is_some_and(|s| s == "--preflight") {
        return match spud_execd::local::preflight(std::path::Path::new(spud_execd::config::DEFAULT_CONFIG)) {
            Ok(()) => { eprintln!("preflight_validated_execution_unqualified"); std::process::ExitCode::SUCCESS },
            Err(e) => { eprintln!("{}", e.code()); std::process::ExitCode::from(2) },
        };
    }
    if args.len() != 1 || args.first().is_none_or(|s| s != "--check-manifest") {
        eprintln!("explicit_check_input_required");
        return std::process::ExitCode::from(2);
    }
    let mut raw = Vec::new();
    if std::io::stdin().take(131073).read_to_end(&mut raw).is_err() || raw.len() > 131072 {
        eprintln!("input_capacity");
        return std::process::ExitCode::from(2);
    }
    if spud_proto::types::ActionManifest::parse_admission(&raw).map(|_| ()).map_err(|_| ()).is_err() {
        eprintln!("invalid_input");
        return std::process::ExitCode::from(2);
    }
    eprintln!("input_validated_execution_unqualified");
    std::process::ExitCode::SUCCESS
}
