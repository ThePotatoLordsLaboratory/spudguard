fn main() {
    if let Err(e) = spud_execd::approver::run() { eprintln!("{}",e.code()); std::process::exit(2); }
}
