//! Plain-words names for the typed rules, written here and not taken from any other product.
//!
//! A case made from the manager's own rule match needs a sentence a person can read and a
//! category. Both come from this table, keyed by the typed rule's id.

/// What a matched rule is called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleLabel {
    /// One plain sentence saying what was seen.
    pub description: &'static str,
    /// One to three category words, most specific first.
    pub groups: &'static [&'static str],
}

#[derive(Clone, Copy)]
struct LabeledRule {
    id: u32,
    label: RuleLabel,
}

const LABELED_RULES: &[LabeledRule] = &[
    LabeledRule {
        id: 1,
        label: RuleLabel {
            description: "A general system log message was seen.",
            groups: &["system"],
        },
    },
    LabeledRule {
        id: 2,
        label: RuleLabel {
            description: "A firewall log message was seen.",
            groups: &["network"],
        },
    },
    LabeledRule {
        id: 4,
        label: RuleLabel {
            description: "A web server access log line was seen.",
            groups: &["web"],
        },
    },
    LabeledRule {
        id: 7,
        label: RuleLabel {
            description: "A security monitoring log message was seen.",
            groups: &["sensor_health"],
        },
    },
    LabeledRule {
        id: 500,
        label: RuleLabel {
            description: "A line decoded as monitoring agent output.",
            groups: &["sensor_health"],
        },
    },
    LabeledRule {
        id: 501,
        label: RuleLabel {
            description: "The monitoring agent reported starting for the first time here.",
            groups: &["sensor_health"],
        },
    },
    LabeledRule {
        id: 502,
        label: RuleLabel {
            description: "The central manager reported that it started.",
            groups: &["sensor_health"],
        },
    },
    LabeledRule {
        id: 503,
        label: RuleLabel {
            description: "The monitoring agent reported that it started.",
            groups: &["sensor_health"],
        },
    },
    LabeledRule {
        id: 506,
        label: RuleLabel {
            description: "The monitoring agent reported that it stopped.",
            groups: &["sensor_health"],
        },
    },
    LabeledRule {
        id: 550,
        label: RuleLabel {
            description: "A watched file was changed on disk.",
            groups: &["file_change"],
        },
    },
    LabeledRule {
        id: 553,
        label: RuleLabel {
            description: "A watched file was removed from disk.",
            groups: &["file_change"],
        },
    },
    LabeledRule {
        id: 554,
        label: RuleLabel {
            description: "A new file appeared in a watched location.",
            groups: &["file_change"],
        },
    },
    LabeledRule {
        id: 591,
        label: RuleLabel {
            description: "The monitoring service rotated its log file.",
            groups: &["sensor_health"],
        },
    },
    LabeledRule {
        id: 4100,
        label: RuleLabel {
            description: "A host firewall log line was seen.",
            groups: &["network"],
        },
    },
    LabeledRule {
        id: 5300,
        label: RuleLabel {
            description: "A switch-user authentication log line was seen.",
            groups: &["account"],
        },
    },
    LabeledRule {
        id: 5301,
        label: RuleLabel {
            description: "Switching to another user failed.",
            groups: &["login_failure", "account"],
        },
    },
    LabeledRule {
        id: 5302,
        label: RuleLabel {
            description: "Someone failed when trying to become the root user.",
            groups: &["login_failure", "account"],
        },
    },
    LabeledRule {
        id: 5303,
        label: RuleLabel {
            description: "Someone successfully became the root user.",
            groups: &["login", "account"],
        },
    },
    LabeledRule {
        id: 5304,
        label: RuleLabel {
            description: "Someone successfully switched to another user account.",
            groups: &["login", "account"],
        },
    },
    LabeledRule {
        id: 5305,
        label: RuleLabel {
            description: "A user switched accounts with su for the first time on this host.",
            groups: &["account", "session"],
        },
    },
    LabeledRule {
        id: 5306,
        label: RuleLabel {
            description: "A switch-user attempt failed with an unknown service class.",
            groups: &["login_failure", "account"],
        },
    },
    LabeledRule {
        id: 5400,
        label: RuleLabel {
            description: "A sudo privilege log line was seen.",
            groups: &["sudo"],
        },
    },
    LabeledRule {
        id: 5401,
        label: RuleLabel {
            description: "Someone typed the wrong password at a sudo prompt.",
            groups: &["sudo", "login_failure"],
        },
    },
    LabeledRule {
        id: 5402,
        label: RuleLabel {
            description: "Sudo was used to run a command as root.",
            groups: &["sudo"],
        },
    },
    LabeledRule {
        id: 5403,
        label: RuleLabel {
            description: "A user used sudo for the first time on this host.",
            groups: &["sudo"],
        },
    },
    LabeledRule {
        id: 5404,
        label: RuleLabel {
            description: "Someone failed the sudo password three times in a row.",
            groups: &["sudo", "login_failure"],
        },
    },
    LabeledRule {
        id: 5405,
        label: RuleLabel {
            description: "Someone tried sudo but is not in the sudoers list.",
            groups: &["sudo", "login_failure"],
        },
    },
    LabeledRule {
        id: 5406,
        label: RuleLabel {
            description: "Sudo refused a command that policy does not allow.",
            groups: &["sudo", "login_failure"],
        },
    },
    LabeledRule {
        id: 5407,
        label: RuleLabel {
            description: "Sudo was used to run a command as another user.",
            groups: &["sudo"],
        },
    },
    LabeledRule {
        id: 5500,
        label: RuleLabel {
            description: "A login-system (PAM) log line was seen.",
            groups: &["login"],
        },
    },
    LabeledRule {
        id: 5501,
        label: RuleLabel {
            description: "A login session was opened for a user.",
            groups: &["login", "session"],
        },
    },
    LabeledRule {
        id: 5502,
        label: RuleLabel {
            description: "A login session was closed for a user.",
            groups: &["session", "login"],
        },
    },
    LabeledRule {
        id: 5503,
        label: RuleLabel {
            description: "A user name or password check failed during login.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5504,
        label: RuleLabel {
            description: "Login was attempted for a username that does not exist.",
            groups: &["login_failure", "account"],
        },
    },
    LabeledRule {
        id: 5521,
        label: RuleLabel {
            description: "A scheduled task opened a background user session.",
            groups: &["session", "login"],
        },
    },
    LabeledRule {
        id: 5522,
        label: RuleLabel {
            description: "A scheduled task closed a background user session.",
            groups: &["session", "login"],
        },
    },
    LabeledRule {
        id: 5523,
        label: RuleLabel {
            description: "A login check failed because the username is unknown.",
            groups: &["login_failure", "account"],
        },
    },
    LabeledRule {
        id: 5551,
        label: RuleLabel {
            description: "Eight failed logins from one address within three minutes.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5552,
        label: RuleLabel {
            description: "Graphical desktop login conversation failed.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5553,
        label: RuleLabel {
            description: "Login failed to load a required authentication module.",
            groups: &["login_failure", "system"],
        },
    },
    LabeledRule {
        id: 5554,
        label: RuleLabel {
            description: "Login rejected an unsupported authentication module type.",
            groups: &["login_failure", "system"],
        },
    },
    LabeledRule {
        id: 5555,
        label: RuleLabel {
            description: "A user password was changed.",
            groups: &["account", "login"],
        },
    },
    LabeledRule {
        id: 5556,
        label: RuleLabel {
            description: "A password-check helper log line was seen.",
            groups: &["login"],
        },
    },
    LabeledRule {
        id: 5557,
        label: RuleLabel {
            description: "A background password check failed.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5700,
        label: RuleLabel {
            description: "An SSH server log line was seen.",
            groups: &["login"],
        },
    },
    LabeledRule {
        id: 5701,
        label: RuleLabel {
            description: "A client offered an unsupported SSH protocol version.",
            groups: &["login_failure", "network"],
        },
    },
    LabeledRule {
        id: 5702,
        label: RuleLabel {
            description: "Client address reverse lookup did not match the connecting host.",
            groups: &["login_failure", "network"],
        },
    },
    LabeledRule {
        id: 5703,
        label: RuleLabel {
            description: "Many reverse-DNS mismatches from one address in several minutes.",
            groups: &["login_failure", "network"],
        },
    },
    LabeledRule {
        id: 5704,
        label: RuleLabel {
            description: "An SSH client timed out before finishing login.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5705,
        label: RuleLabel {
            description: "Many SSH login timeouts within several minutes.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5706,
        label: RuleLabel {
            description: "An SSH client disconnected without identifying itself.",
            groups: &["login_failure", "network"],
        },
    },
    LabeledRule {
        id: 5707,
        label: RuleLabel {
            description: "SSH reported corrupted protocol data from a client.",
            groups: &["vulnerability", "login"],
        },
    },
    LabeledRule {
        id: 5709,
        label: RuleLabel {
            description: "SSH logged a minor error or connection problem.",
            groups: &["login", "system"],
        },
    },
    LabeledRule {
        id: 5710,
        label: RuleLabel {
            description: "An SSH login was tried for a user that does not exist.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5711,
        label: RuleLabel {
            description: "SSH reported failed authentication or an invalid user.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5712,
        label: RuleLabel {
            description: "Many invalid-user SSH tries from one address quickly.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5713,
        label: RuleLabel {
            description: "SSH saw corrupted integrity checks on a connection.",
            groups: &["vulnerability", "login"],
        },
    },
    LabeledRule {
        id: 5714,
        label: RuleLabel {
            description: "Repeated SSH integrity attacks within a short window.",
            groups: &["vulnerability", "login"],
        },
    },
    LabeledRule {
        id: 5715,
        label: RuleLabel {
            description: "Someone logged in successfully over SSH.",
            groups: &["login", "session"],
        },
    },
    LabeledRule {
        id: 5716,
        label: RuleLabel {
            description: "SSH login failed or was rejected.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5717,
        label: RuleLabel {
            description: "SSH rejected bad cryptographic parameter data.",
            groups: &["login_failure", "system"],
        },
    },
    LabeledRule {
        id: 5718,
        label: RuleLabel {
            description: "SSH refused a login for a user who is not allowed to log in.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5719,
        label: RuleLabel {
            description: "Eight SSH logins refused for not-allowed users within two minutes.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5720,
        label: RuleLabel {
            description: "Many failed SSH logins from one address in minutes.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5721,
        label: RuleLabel {
            description: "An SSH client disconnected.",
            groups: &["session", "login"],
        },
    },
    LabeledRule {
        id: 5722,
        label: RuleLabel {
            description: "An SSH connection closed.",
            groups: &["session", "login"],
        },
    },
    LabeledRule {
        id: 5723,
        label: RuleLabel {
            description: "SSH rejected malformed numeric key data.",
            groups: &["vulnerability", "login"],
        },
    },
    LabeledRule {
        id: 5724,
        label: RuleLabel {
            description: "SSH hit a buffer error while reading key data.",
            groups: &["vulnerability", "login"],
        },
    },
    LabeledRule {
        id: 5725,
        label: RuleLabel {
            description: "SSH could not write because the remote host is down.",
            groups: &["network", "login"],
        },
    },
    LabeledRule {
        id: 5726,
        label: RuleLabel {
            description: "SSH could not load a required authentication module.",
            groups: &["login_failure", "system"],
        },
    },
    LabeledRule {
        id: 5727,
        label: RuleLabel {
            description: "SSH could not bind its listening port.",
            groups: &["system", "login"],
        },
    },
    LabeledRule {
        id: 5728,
        label: RuleLabel {
            description: "SSH could not look up credentials for a user.",
            groups: &["login_failure", "account"],
        },
    },
    LabeledRule {
        id: 5729,
        label: RuleLabel {
            description: "SSH logged a low-level connection debug event.",
            groups: &["login", "system"],
        },
    },
    LabeledRule {
        id: 5730,
        label: RuleLabel {
            description: "SSH could not reach a forwarded target port.",
            groups: &["network", "login"],
        },
    },
    LabeledRule {
        id: 5731,
        label: RuleLabel {
            description: "SSH saw a suspicious protocol version probe.",
            groups: &["vulnerability", "login"],
        },
    },
    LabeledRule {
        id: 5732,
        label: RuleLabel {
            description: "SSH failed to open a forwarded connection.",
            groups: &["network", "login"],
        },
    },
    LabeledRule {
        id: 5733,
        label: RuleLabel {
            description: "SSH rejected invalid login credentials.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5734,
        label: RuleLabel {
            description: "SSH could not load a host key file.",
            groups: &["system", "login"],
        },
    },
    LabeledRule {
        id: 5735,
        label: RuleLabel {
            description: "SSH write failed because the connection broke.",
            groups: &["network", "login"],
        },
    },
    LabeledRule {
        id: 5736,
        label: RuleLabel {
            description: "SSH connection ended after a network reset.",
            groups: &["network", "login"],
        },
    },
    LabeledRule {
        id: 5737,
        label: RuleLabel {
            description: "SSH could not bind any network address.",
            groups: &["system", "login"],
        },
    },
    LabeledRule {
        id: 5738,
        label: RuleLabel {
            description: "SSH failed to record the login user identity.",
            groups: &["system", "login"],
        },
    },
    LabeledRule {
        id: 5739,
        label: RuleLabel {
            description: "SSH could not run the configured authorized-keys helper.",
            groups: &["login_failure", "system"],
        },
    },
    LabeledRule {
        id: 5740,
        label: RuleLabel {
            description: "An SSH connection was reset by the peer.",
            groups: &["network", "login"],
        },
    },
    LabeledRule {
        id: 5741,
        label: RuleLabel {
            description: "An SSH connection attempt was refused.",
            groups: &["network", "login"],
        },
    },
    LabeledRule {
        id: 5742,
        label: RuleLabel {
            description: "An SSH connection attempt timed out.",
            groups: &["network", "login"],
        },
    },
    LabeledRule {
        id: 5743,
        label: RuleLabel {
            description: "An SSH connection failed with no route to the host.",
            groups: &["network", "login"],
        },
    },
    LabeledRule {
        id: 5744,
        label: RuleLabel {
            description: "SSH port forwarding failed.",
            groups: &["network", "login"],
        },
    },
    LabeledRule {
        id: 5745,
        label: RuleLabel {
            description: "SSH reported a disconnected tunnel endpoint.",
            groups: &["network", "login"],
        },
    },
    LabeledRule {
        id: 5746,
        label: RuleLabel {
            description: "SSH could not determine the remote port.",
            groups: &["network", "login"],
        },
    },
    LabeledRule {
        id: 5747,
        label: RuleLabel {
            description: "SSH rejected a bad client key-exchange value.",
            groups: &["vulnerability", "login"],
        },
    },
    LabeledRule {
        id: 5748,
        label: RuleLabel {
            description: "SSH saw a corrupted message authentication code.",
            groups: &["vulnerability", "login"],
        },
    },
    LabeledRule {
        id: 5749,
        label: RuleLabel {
            description: "SSH received a packet with an invalid length.",
            groups: &["vulnerability", "login"],
        },
    },
    LabeledRule {
        id: 5750,
        label: RuleLabel {
            description: "SSH could not agree on encryption with the client.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5751,
        label: RuleLabel {
            description: "SSH client offered no acceptable host key algorithm.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5752,
        label: RuleLabel {
            description: "SSH could not agree on a key exchange method.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5753,
        label: RuleLabel {
            description: "SSH could not agree on a cipher with the client.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5754,
        label: RuleLabel {
            description: "SSH failed to create a session for a user.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5755,
        label: RuleLabel {
            description: "SSH rejected unsafe permissions on a key or config file.",
            groups: &["login_failure", "system"],
        },
    },
    LabeledRule {
        id: 5756,
        label: RuleLabel {
            description: "SSH subsystem requested by the client was not found.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5757,
        label: RuleLabel {
            description: "Reverse lookup suggests a possible spoofed client address.",
            groups: &["login_failure", "network"],
        },
    },
    LabeledRule {
        id: 5758,
        label: RuleLabel {
            description: "SSH cut off a client after too many login attempts.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5759,
        label: RuleLabel {
            description: "SSH could not agree on a message authentication method.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5760,
        label: RuleLabel {
            description: "SSH reported a wrong password or keyboard login failure.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 5761,
        label: RuleLabel {
            description: "A logged-in SSH user disconnected.",
            groups: &["session", "login"],
        },
    },
    LabeledRule {
        id: 5762,
        label: RuleLabel {
            description: "An SSH connection was reset.",
            groups: &["network", "login"],
        },
    },
    LabeledRule {
        id: 5763,
        label: RuleLabel {
            description: "Many failed SSH passwords from one address quickly.",
            groups: &["login_failure", "login"],
        },
    },
    LabeledRule {
        id: 31100,
        label: RuleLabel {
            description: "A web request log line under the web category.",
            groups: &["web"],
        },
    },
    LabeledRule {
        id: 31101,
        label: RuleLabel {
            description: "A web request returned a client error status.",
            groups: &["web"],
        },
    },
    LabeledRule {
        id: 31102,
        label: RuleLabel {
            description: "A web request asked for a static image, script, or style file.",
            groups: &["web"],
        },
    },
    LabeledRule {
        id: 31103,
        label: RuleLabel {
            description: "A web URL looked like a database injection attempt.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 31104,
        label: RuleLabel {
            description: "A web URL looked like a path traversal or command probe.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 31105,
        label: RuleLabel {
            description: "A web URL looked like a cross-site scripting attempt.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 31106,
        label: RuleLabel {
            description: "A suspicious web URL still returned a success status.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 31107,
        label: RuleLabel {
            description: "A web search URL used a known vulnerable parameter pattern.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 31108,
        label: RuleLabel {
            description: "A successful web request without query string was logged.",
            groups: &["web"],
        },
    },
    LabeledRule {
        id: 31109,
        label: RuleLabel {
            description: "A web URL used encoding tricks often seen in injection attacks.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 31110,
        label: RuleLabel {
            description: "A web URL carried debugger-style parameters in the query.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 31115,
        label: RuleLabel {
            description: "An unusually large web access log entry was recorded.",
            groups: &["web"],
        },
    },
    LabeledRule {
        id: 31120,
        label: RuleLabel {
            description: "A web request returned a server error status.",
            groups: &["web"],
        },
    },
    LabeledRule {
        id: 31121,
        label: RuleLabel {
            description: "The web server responded that a method is not implemented.",
            groups: &["web"],
        },
    },
    LabeledRule {
        id: 31122,
        label: RuleLabel {
            description: "The web server reported an internal error.",
            groups: &["web", "system"],
        },
    },
    LabeledRule {
        id: 31123,
        label: RuleLabel {
            description: "The web server said the service is temporarily unavailable.",
            groups: &["web"],
        },
    },
    LabeledRule {
        id: 31140,
        label: RuleLabel {
            description: "A web request came from a known search-engine address range.",
            groups: &["web"],
        },
    },
    LabeledRule {
        id: 31141,
        label: RuleLabel {
            description: "A web client closed the connection before the server finished.",
            groups: &["web"],
        },
    },
    LabeledRule {
        id: 31151,
        label: RuleLabel {
            description: "Many client-error web responses from one address in seconds.",
            groups: &["web"],
        },
    },
    LabeledRule {
        id: 31152,
        label: RuleLabel {
            description: "Many injection-like web requests from one address quickly.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 31153,
        label: RuleLabel {
            description: "Many traversal-like web requests from one address quickly.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 31154,
        label: RuleLabel {
            description: "Many scripting-like web requests from one address quickly.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 31161,
        label: RuleLabel {
            description: "Many not-implemented web responses from one address quickly.",
            groups: &["web"],
        },
    },
    LabeledRule {
        id: 31162,
        label: RuleLabel {
            description: "Many internal-error web responses from one address quickly.",
            groups: &["web", "system"],
        },
    },
    LabeledRule {
        id: 31163,
        label: RuleLabel {
            description: "Many unavailable-service web responses from one address quickly.",
            groups: &["web"],
        },
    },
    LabeledRule {
        id: 31164,
        label: RuleLabel {
            description: "A web URL used alternate encoding for common injection keywords.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 31165,
        label: RuleLabel {
            description: "A web URL used unicode or doubled encoding typical of attacks.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 31166,
        label: RuleLabel {
            description: "A web request body matched a shellshock-style function pattern.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 31167,
        label: RuleLabel {
            description: "A web request carried a shellshock-style payload variant.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 31168,
        label: RuleLabel {
            description: "A successful web hit included a shellshock-style function string.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 31169,
        label: RuleLabel {
            description: "A successful web hit included a shellshock exploit variant.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 31170,
        label: RuleLabel {
            description: "A web URL suggested a timed or blind injection test.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 31171,
        label: RuleLabel {
            description: "A web URL contained obvious database query keywords.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 31516,
        label: RuleLabel {
            description: "A web URL requested a backup, config, or other sensitive path.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 40101,
        label: RuleLabel {
            description: "A service account that should stay unused logged in successfully.",
            groups: &["login", "account"],
        },
    },
    LabeledRule {
        id: 40111,
        label: RuleLabel {
            description: "Twelve failed logins from one address in under three minutes.",
            groups: &["login_failure", "account"],
        },
    },
    LabeledRule {
        id: 40112,
        label: RuleLabel {
            description: "Login succeeded after earlier failures from the same address.",
            groups: &["login", "login_failure"],
        },
    },
    LabeledRule {
        id: 80700,
        label: RuleLabel {
            description: "A kernel audit daemon log line was seen.",
            groups: &["system"],
        },
    },
    LabeledRule {
        id: 80701,
        label: RuleLabel {
            description: "The audit service reported starting or resuming normally.",
            groups: &["system", "sensor_health"],
        },
    },
    LabeledRule {
        id: 80702,
        label: RuleLabel {
            description: "The audit service failed to start or resume.",
            groups: &["system", "sensor_health"],
        },
    },
    LabeledRule {
        id: 80703,
        label: RuleLabel {
            description: "The audit service shut down cleanly.",
            groups: &["system", "sensor_health"],
        },
    },
    LabeledRule {
        id: 80704,
        label: RuleLabel {
            description: "The audit service stopped unexpectedly.",
            groups: &["system", "sensor_health"],
        },
    },
    LabeledRule {
        id: 80705,
        label: RuleLabel {
            description: "Audit configuration was changed.",
            groups: &["file_change", "system"],
        },
    },
    LabeledRule {
        id: 80710,
        label: RuleLabel {
            description: "A network interface was switched to capture all traffic (promiscuous mode).",
            groups: &["network", "system"],
        },
    },
    LabeledRule {
        id: 80711,
        label: RuleLabel {
            description: "An audited program ended abnormally.",
            groups: &["process", "system"],
        },
    },
    LabeledRule {
        id: 80712,
        label: RuleLabel {
            description: "An unusual program execution was flagged by audit.",
            groups: &["process", "system"],
        },
    },
    LabeledRule {
        id: 80713,
        label: RuleLabel {
            description: "A file was marked executable in an unusual way.",
            groups: &["file_change", "process"],
        },
    },
    LabeledRule {
        id: 80714,
        label: RuleLabel {
            description: "Unusual file access was flagged by audit.",
            groups: &["file_change", "system"],
        },
    },
    LabeledRule {
        id: 80715,
        label: RuleLabel {
            description: "Trusted platform measurement checks failed in audit.",
            groups: &["system", "sensor_health"],
        },
    },
    LabeledRule {
        id: 80716,
        label: RuleLabel {
            description: "Audit reported a maximum access-control policy violation.",
            groups: &["system", "account"],
        },
    },
    LabeledRule {
        id: 80717,
        label: RuleLabel {
            description: "Role-based access control failed according to audit.",
            groups: &["account", "system"],
        },
    },
    LabeledRule {
        id: 80718,
        label: RuleLabel {
            description: "Audit logged creation of a new user account.",
            groups: &["account", "system"],
        },
    },
    LabeledRule {
        id: 80719,
        label: RuleLabel {
            description: "Audit logged deletion of a user account.",
            groups: &["account", "system"],
        },
    },
    LabeledRule {
        id: 80720,
        label: RuleLabel {
            description: "Audit logged modification of a user account.",
            groups: &["account", "system"],
        },
    },
    LabeledRule {
        id: 80721,
        label: RuleLabel {
            description: "Audit flagged an unusual switch to full administrator rights.",
            groups: &["account", "sudo"],
        },
    },
    LabeledRule {
        id: 80722,
        label: RuleLabel {
            description: "Audit flagged login activity for a sensitive account.",
            groups: &["login", "account"],
        },
    },
    LabeledRule {
        id: 80723,
        label: RuleLabel {
            description: "Audit flagged repeated login failures for an account.",
            groups: &["login_failure", "account"],
        },
    },
    LabeledRule {
        id: 80724,
        label: RuleLabel {
            description: "Audit flagged login from an unusual location.",
            groups: &["login", "account"],
        },
    },
    LabeledRule {
        id: 80725,
        label: RuleLabel {
            description: "Audit flagged an unusual number of simultaneous login sessions.",
            groups: &["session", "account"],
        },
    },
    LabeledRule {
        id: 80726,
        label: RuleLabel {
            description: "Audit flagged login at an unusual time.",
            groups: &["login", "account"],
        },
    },
    LabeledRule {
        id: 80730,
        label: RuleLabel {
            description: "Mandatory access control denied an action.",
            groups: &["system", "process"],
        },
    },
    LabeledRule {
        id: 80731,
        label: RuleLabel {
            description: "Mandatory access control policy status changed.",
            groups: &["system"],
        },
    },
    LabeledRule {
        id: 80732,
        label: RuleLabel {
            description: "Mandatory access control reported an internal error.",
            groups: &["system"],
        },
    },
    LabeledRule {
        id: 80740,
        label: RuleLabel {
            description: "Audit detected possible cryptographic replay of a user action.",
            groups: &["vulnerability", "login"],
        },
    },
    LabeledRule {
        id: 80741,
        label: RuleLabel {
            description: "Audit logged a change to a file's group ownership.",
            groups: &["file_change", "account"],
        },
    },
    LabeledRule {
        id: 80742,
        label: RuleLabel {
            description: "Audit logged a change to a file owner's user identity.",
            groups: &["file_change", "account"],
        },
    },
    LabeledRule {
        id: 80780,
        label: RuleLabel {
            description: "Audit watch rule flagged a write to a monitored path.",
            groups: &["file_change", "system"],
        },
    },
    LabeledRule {
        id: 80781,
        label: RuleLabel {
            description: "A monitored file was written according to audit.",
            groups: &["file_change", "system"],
        },
    },
    LabeledRule {
        id: 80782,
        label: RuleLabel {
            description: "A monitored directory was written according to audit.",
            groups: &["file_change", "system"],
        },
    },
    LabeledRule {
        id: 80783,
        label: RuleLabel {
            description: "Audit watch rule flagged a read on a monitored path.",
            groups: &["file_change", "system"],
        },
    },
    LabeledRule {
        id: 80784,
        label: RuleLabel {
            description: "A monitored file was read according to audit.",
            groups: &["file_change", "system"],
        },
    },
    LabeledRule {
        id: 80785,
        label: RuleLabel {
            description: "A monitored directory was read according to audit.",
            groups: &["file_change", "system"],
        },
    },
    LabeledRule {
        id: 80786,
        label: RuleLabel {
            description: "Audit watch rule flagged a metadata change on a monitored path.",
            groups: &["file_change", "system"],
        },
    },
    LabeledRule {
        id: 80787,
        label: RuleLabel {
            description: "Monitored file metadata was changed according to audit.",
            groups: &["file_change", "system"],
        },
    },
    LabeledRule {
        id: 80788,
        label: RuleLabel {
            description: "Monitored directory metadata was changed according to audit.",
            groups: &["file_change", "system"],
        },
    },
    LabeledRule {
        id: 80789,
        label: RuleLabel {
            description: "Audit watch rule flagged execution under a monitored path.",
            groups: &["process", "file_change"],
        },
    },
    LabeledRule {
        id: 80790,
        label: RuleLabel {
            description: "A file was created under an audit-monitored location.",
            groups: &["file_change", "system"],
        },
    },
    LabeledRule {
        id: 80791,
        label: RuleLabel {
            description: "A file was deleted under an audit-monitored location.",
            groups: &["file_change", "system"],
        },
    },
    LabeledRule {
        id: 80792,
        label: RuleLabel {
            description: "Audit flagged a watched command execution.",
            groups: &["process", "system"],
        },
    },
    LabeledRule {
        id: 80793,
        label: RuleLabel {
            description: "An account was locked according to audit.",
            groups: &["account", "login_failure"],
        },
    },
    LabeledRule {
        id: 80794,
        label: RuleLabel {
            description: "An account was unlocked according to audit.",
            groups: &["account", "login"],
        },
    },
    LabeledRule {
        id: 100500,
        label: RuleLabel {
            description: "The end-to-end self-test line arrived.",
            groups: &["self_test"],
        },
    },
    LabeledRule {
        id: 100700,
        label: RuleLabel {
            description: "A structured network-behavior summary event was seen.",
            groups: &["network"],
        },
    },
    LabeledRule {
        id: 100701,
        label: RuleLabel {
            description: "Traffic pattern suggests scanning many ports on one host.",
            groups: &["network", "vulnerability"],
        },
    },
    LabeledRule {
        id: 100702,
        label: RuleLabel {
            description: "Traffic pattern suggests scanning one port across many hosts.",
            groups: &["network", "vulnerability"],
        },
    },
    LabeledRule {
        id: 100703,
        label: RuleLabel {
            description: "Someone tried to reach an admin service from an untrusted device.",
            groups: &["network", "login_failure"],
        },
    },
    LabeledRule {
        id: 100704,
        label: RuleLabel {
            description: "A new device accessed a sensitive service.",
            groups: &["network", "login"],
        },
    },
    LabeledRule {
        id: 100705,
        label: RuleLabel {
            description: "A new path to an administrative service was observed.",
            groups: &["network", "login"],
        },
    },
    LabeledRule {
        id: 100706,
        label: RuleLabel {
            description: "A large upload left the network.",
            groups: &["network"],
        },
    },
    LabeledRule {
        id: 100707,
        label: RuleLabel {
            description: "A device not seen before appeared on the network.",
            groups: &["network"],
        },
    },
    LabeledRule {
        id: 100708,
        label: RuleLabel {
            description: "Something probed several administrative services in a sweep.",
            groups: &["network", "vulnerability"],
        },
    },
    LabeledRule {
        id: 100709,
        label: RuleLabel {
            description: "Traffic touched an address linked to known threat reports.",
            groups: &["network", "vulnerability"],
        },
    },
    LabeledRule {
        id: 100710,
        label: RuleLabel {
            description: "Outbound traffic used an unusual port from an untrusted device.",
            groups: &["network"],
        },
    },
    LabeledRule {
        id: 100711,
        label: RuleLabel {
            description: "Outbound traffic used a suspicious port.",
            groups: &["network"],
        },
    },
    LabeledRule {
        id: 100720,
        label: RuleLabel {
            description: "A structured vulnerability finding event was seen.",
            groups: &["vulnerability"],
        },
    },
    LabeledRule {
        id: 100721,
        label: RuleLabel {
            description: "A critical-severity vulnerability was reported.",
            groups: &["vulnerability"],
        },
    },
    LabeledRule {
        id: 100722,
        label: RuleLabel {
            description: "A high-severity vulnerability was reported.",
            groups: &["vulnerability"],
        },
    },
    LabeledRule {
        id: 100723,
        label: RuleLabel {
            description: "A medium-severity vulnerability was reported.",
            groups: &["vulnerability"],
        },
    },
    LabeledRule {
        id: 100740,
        label: RuleLabel {
            description: "Audit tracked a watched program execution syscall.",
            groups: &["process", "system"],
        },
    },
    LabeledRule {
        id: 100741,
        label: RuleLabel {
            description: "A shell or script interpreter was executed successfully.",
            groups: &["process"],
        },
    },
    LabeledRule {
        id: 100742,
        label: RuleLabel {
            description: "The web server's account started a shell or script interpreter.",
            groups: &["process", "web"],
        },
    },
    LabeledRule {
        id: 100743,
        label: RuleLabel {
            description: "Root started a shell with no login session and no terminal.",
            groups: &["process"],
        },
    },
    LabeledRule {
        id: 100744,
        label: RuleLabel {
            description: "User id 1000 started a shell or interpreter with no login session or terminal.",
            groups: &["process"],
        },
    },
    LabeledRule {
        id: 100760,
        label: RuleLabel {
            description: "The host firewall blocked an incoming TCP connection.",
            groups: &["network"],
        },
    },
    LabeledRule {
        id: 100761,
        label: RuleLabel {
            description: "Many blocked TCP probes between the same hosts in seconds.",
            groups: &["network", "vulnerability"],
        },
    },
    LabeledRule {
        id: 100762,
        label: RuleLabel {
            description: "A web URL tried parent-directory jumps in the path.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 100763,
        label: RuleLabel {
            description: "A high-priority shellshock-style web pattern was matched.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 100764,
        label: RuleLabel {
            description: "A web request targeted a sensitive admin or config path.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 100765,
        label: RuleLabel {
            description: "Many sensitive-path web probes from one address in seconds.",
            groups: &["web", "vulnerability"],
        },
    },
    LabeledRule {
        id: 100766,
        label: RuleLabel {
            description: "A service file was added or changed in the system's service folder.",
            groups: &["file_change", "system"],
        },
    },
    LabeledRule {
        id: 100767,
        label: RuleLabel {
            description: "A serious sudo policy denial was escalated for review.",
            groups: &["sudo", "login_failure"],
        },
    },
];

/// The label for a typed rule id, if it has one.
pub fn rule_label(id: u32) -> Option<RuleLabel> {
    LABELED_RULES
        .binary_search_by_key(&id, |entry| entry.id)
        .ok()
        .and_then(|idx| LABELED_RULES.get(idx).map(|entry| entry.label))
}

/// The label for a native rule (the pack beside the typed rules). Same style and
/// category words as the typed-rule labels.
pub fn native_label(rule: crate::Rule) -> RuleLabel {
    use crate::Rule;
    match rule {
        Rule::SourceLoss => RuleLabel {
            description: "A monitored device stopped delivering some of its records.",
            groups: &["sensor_health"],
        },
        Rule::AccountChange => RuleLabel {
            description: "A user account or group was added, removed or changed on this device.",
            groups: &["account"],
        },
        Rule::TrustChange => RuleLabel {
            description: "A setting that controls logins, admin rights or startup programs was changed.",
            groups: &["file_change", "system"],
        },
        Rule::ServicePersistence => RuleLabel {
            description: "A service ran a program soon after its startup or trust settings changed.",
            groups: &["process", "system"],
        },
        Rule::DefenderFailure => RuleLabel {
            description: "A defence component on this device reported that it is not working.",
            groups: &["sensor_health"],
        },
        Rule::ManagementAuth => RuleLabel {
            description: "A login came over a management connection not seen before.",
            groups: &["login", "network"],
        },
        Rule::CronSuccess => RuleLabel {
            description: "A scheduled task ran successfully.",
            groups: &["process", "system"],
        },
        Rule::PrivilegeDenied => RuleLabel {
            description: "A request for admin rights was refused, or the nobody account ran an admin tool.",
            groups: &["sudo", "login_failure"],
        },
    }
}
