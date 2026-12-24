//! What a system message says, for the programs whose messages matter most in
//! an investigation: sshd, sudo, su, PAM, systemd-logind, cron, the account
//! tools and the kernel's firewall lines. The syslog reader and the systemd
//! journal reader both use it, so a login reads the same from either.
//!
//! Each pattern follows the program's own source or real output
//! (docs/linux-logs.md lists them). A message that matches none is kept as it
//! is, with nothing guessed. The remote end chooses the user name sshd logs,
//! so the name may hold ` from 10.0.0.1 port 22`: every pattern takes the
//! last address and port in the message, which sshd wrote itself.

use std::net::IpAddr;
use std::sync::LazyLock;

use regex::{Captures, Regex};
use serde::Serialize;
use serde_json::{Map, Value};

/// The meaning of one message.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Parsed {
    pub action: &'static str,
    #[serde(flatten)]
    pub fields: Map<String, Value>,
}

impl Parsed {
    fn new(action: &'static str) -> Parsed {
        Parsed {
            action,
            fields: Map::new(),
        }
    }

    fn with(mut self, k: &str, v: &str) -> Parsed {
        if !v.is_empty() {
            self.fields.insert(k.into(), v.into());
        }
        self
    }

    fn num(mut self, k: &str, v: &str) -> Parsed {
        if let Ok(n) = v.parse::<u64>() {
            self.fields.insert(k.into(), n.into());
        }
        self
    }

    fn flag(mut self, k: &str, v: bool) -> Parsed {
        if v {
            self.fields.insert(k.into(), true.into());
        }
        self
    }

    /// The other end of a connection: an address, or the name a log gives.
    fn source(self, host: &str) -> Parsed {
        // an IPv6 address can carry the interface it is reached through
        let addr = host.split_once('%').map_or(host, |(a, _)| a);
        let k = if addr.parse::<IpAddr>().is_ok() {
            "source_ip"
        } else {
            "source_host"
        };
        self.with(k, host)
    }

    pub fn get(&self, k: &str) -> Option<&str> {
        self.fields.get(k).and_then(Value::as_str)
    }

    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

/// Every action [`parse`] gives.
pub const ACTIONS: [&str; 50] = [
    "ssh_login_accepted",
    "ssh_login_failed",
    "ssh_invalid_user",
    "ssh_connection",
    "ssh_connection_closed",
    "ssh_disconnected",
    "ssh_max_auth_attempts",
    "session_opened",
    "session_closed",
    "authentication_failure",
    "password_changed",
    "sudo_command",
    "sudo_denied",
    "sudo_command_continued",
    "pkexec_command",
    "pkexec_denied",
    "su_success",
    "su_failed",
    "login_session_new",
    "login_session_logged_out",
    "login_session_removed",
    "system_powering_down",
    "system_rebooting",
    "system_halting",
    "system_suspending",
    "cron_command",
    "crontab_replaced",
    "crontab_edited",
    "crontab_listed",
    "crontab_deleted",
    "anacron_job_started",
    "anacron_job_ended",
    "user_added",
    "user_deleted",
    "user_changed",
    "user_locked",
    "user_unlocked",
    "group_added",
    "group_deleted",
    "group_member_added",
    "group_member_removed",
    "firewall_packet",
    "kernel_started",
    "login_accepted",
    "login_failed",
    "usb_device",
    "kernel_module_unsigned",
    "process_crashed",
    "out_of_memory_kill",
    "promiscuous_mode",
];

macro_rules! re {
    ($name:ident, $pat:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($pat).expect("pattern"));
    };
}

fn g<'a>(c: &Captures<'a>, n: &str) -> &'a str {
    c.name(n).map_or("", |m| m.as_str())
}

/// The program's name without its folder and version suffixes, lower case:
/// `/usr/sbin/CRON` is `cron`.
fn base(program: &str) -> String {
    let p = program.rsplit('/').next().unwrap_or(program);
    p.split(['(', ' ']).next().unwrap_or(p).to_ascii_lowercase()
}

/// What `message`, logged by `program`, says; `None` when it is not one of
/// the messages above.
pub fn parse(program: &str, message: &str) -> Option<Parsed> {
    let m = message.trim();
    if m.is_empty() {
        return None;
    }
    let p = base(program);
    if let Some(x) = m.contains("pam_").then(|| pam(m)).flatten() {
        return Some(x);
    }
    match p.as_str() {
        "sshd" | "sshd-session" | "sshd-auth" | "dropbear" => sshd(m),
        "sudo" => sudo(m),
        "pkexec" => pkexec(m),
        "su" => su(m),
        "systemd-logind" => logind(m),
        "cron" | "crond" | "crontab" | "anacron" => cron(m),
        "useradd" | "userdel" | "usermod" | "groupadd" | "groupdel" | "groupmod" | "gpasswd"
        | "passwd" | "chpasswd" | "chage" | "chsh" | "chfn" | "newusers" | "adduser" => {
            accounts(&p, m)
        }
        "login" => login(m),
        "kernel" => kernel(m),
        _ => None,
    }
}

re!(
    SSH_AUTH,
    r"^(?P<r>Accepted|Failed|Postponed|Partial) (?P<method>\S+) for (?P<inv>invalid user )?(?P<user>.*) from (?P<ip>\S+) port (?P<port>\d+)(?:\s+ssh2?)?(?:: (?P<kt>\S+) (?P<fp>\S+).*)?(?: \[preauth\])?$"
);
re!(
    SSH_INVALID,
    r"^(?:Invalid|Illegal) user (?P<user>.*) from (?P<ip>\S+?)(?: port (?P<port>\d+))?$"
);
re!(
    SSH_CONN,
    r"^Connection from (?P<ip>\S+) port (?P<port>\d+)(?: on (?P<dip>\S+) port (?P<dport>\d+).*)?$"
);
re!(
    SSH_END,
    r"^(?P<how>Connection closed by|Connection reset by|Disconnected from|Disconnecting)(?P<st> authenticating| invalid)?(?: user (?P<user>.*))? (?P<ip>\S+) port (?P<port>\d+)(?:: (?P<why>.*?))?(?: \[preauth\])?$"
);
re!(
    SSH_RECV,
    r"^(?:error: )?Received disconnect from (?P<ip>\S+)(?: port (?P<port>\d+):|: )\s*(?P<code>\d+): ?(?P<why>.*?)(?: \[preauth\])?$"
);
re!(
    SSH_LOST,
    r"^(?P<why>Timeout, client not responding|Read error|Write error) from (?:remote host )?(?:(?P<inv>invalid )?user (?P<user>.*) )?(?P<ip>\S+) port (?P<port>\d+)(?:: (?P<more>.*))?$"
);
re!(
    SSH_LATE,
    r"^(?:fatal: )?Timeout before authentication for (?:connection from )?(?P<ip>\S+)(?: to (?P<dip>[^\s,]+))?(?: port (?P<port>\d+))?(?:, pid = \d+)?$"
);
re!(
    SSH_MAX,
    r"^(?:error: )?maximum authentication attempts exceeded for (?P<inv>invalid user )?(?P<user>.*) from (?P<ip>\S+) port (?P<port>\d+)(?: ssh2)?(?: \[preauth\])?$"
);

fn sshd(m: &str) -> Option<Parsed> {
    if let Some(c) = SSH_AUTH.captures(m) {
        let action = match g(&c, "r") {
            "Accepted" => "ssh_login_accepted",
            "Failed" => "ssh_login_failed",
            _ => return None,
        };
        return Some(
            Parsed::new(action)
                .with("user", g(&c, "user"))
                .flag("invalid_user", c.name("inv").is_some())
                .source(g(&c, "ip"))
                .num("source_port", g(&c, "port"))
                .with("method", g(&c, "method"))
                .with("key_type", g(&c, "kt"))
                .with("key_fingerprint", g(&c, "fp")),
        );
    }
    if let Some(c) = SSH_INVALID.captures(m) {
        return Some(
            Parsed::new("ssh_invalid_user")
                .with("user", g(&c, "user"))
                .source(g(&c, "ip"))
                .num("source_port", g(&c, "port")),
        );
    }
    if let Some(c) = SSH_CONN.captures(m) {
        return Some(
            Parsed::new("ssh_connection")
                .source(g(&c, "ip"))
                .num("source_port", g(&c, "port"))
                .with("dest_ip", g(&c, "dip"))
                .num("dest_port", g(&c, "dport")),
        );
    }
    if let Some(c) = SSH_MAX.captures(m) {
        return Some(
            Parsed::new("ssh_max_auth_attempts")
                .with("user", g(&c, "user"))
                .flag("invalid_user", c.name("inv").is_some())
                .source(g(&c, "ip"))
                .num("source_port", g(&c, "port")),
        );
    }
    if let Some(c) = SSH_RECV.captures(m) {
        return Some(
            Parsed::new("ssh_disconnected")
                .source(g(&c, "ip"))
                .num("source_port", g(&c, "port"))
                .num("reason_code", g(&c, "code"))
                .with("reason", g(&c, "why")),
        );
    }
    if let Some(c) = SSH_LOST.captures(m) {
        let (why, more) = (g(&c, "why"), g(&c, "more"));
        let why = match (why, more) {
            ("Timeout, client not responding", _) => "client not responding".to_string(),
            (w, "") => w.to_lowercase(),
            (w, more) => format!("{}: {more}", w.to_lowercase()),
        };
        return Some(
            Parsed::new("ssh_connection_closed")
                .with("user", g(&c, "user"))
                .flag("invalid_user", c.name("inv").is_some())
                .source(g(&c, "ip"))
                .num("source_port", g(&c, "port"))
                .with("reason", &why),
        );
    }
    if let Some(c) = SSH_LATE.captures(m) {
        return Some(
            Parsed::new("ssh_connection_closed")
                .flag("before_authentication", true)
                .source(g(&c, "ip"))
                .num("source_port", g(&c, "port"))
                .with("dest_ip", g(&c, "dip"))
                .with("reason", "timeout before authentication"),
        );
    }
    if let Some(c) = SSH_END.captures(m) {
        let closed = g(&c, "how").starts_with("Connection");
        return Some(
            Parsed::new(if closed {
                "ssh_connection_closed"
            } else {
                "ssh_disconnected"
            })
            .with("user", g(&c, "user"))
            .flag("invalid_user", g(&c, "st") == " invalid")
            .flag("before_authentication", m.ends_with("[preauth]"))
            .source(g(&c, "ip"))
            .num("source_port", g(&c, "port"))
            .with("reason", g(&c, "why")),
        );
    }
    None
}

re!(
    PAM_SESSION,
    r"pam_\w+\((?P<svc>[^:)]*):session\): session (?P<what>opened|closed) for user (?P<user>\S+?)(?:\(uid=(?P<uid>\d+)\))?(?: by (?P<by>[^(\s]*)(?:\(uid=(?P<byuid>\d+)\))?)?$"
);
re!(
    PAM_FAIL,
    r"pam_\w+\((?P<svc>[^:)]*):auth\): (?:(?P<n>\d+) more )?authentication failures?; logname=(?P<log>\S*) uid=(?P<uid>\d+) euid=\d+ tty=(?P<tty>\S*) ruser=(?P<ruser>\S*) rhost=(?P<rhost>\S*)(?:\s+user=(?P<user>.*))?$"
);
re!(
    PAM_NO_PASSWORD,
    r"pam_\w+\((?P<svc>[^:)]*):auth\): auth could not identify password for \[(?P<user>[^\]]*)\]$"
);
re!(
    PAM_CHAUTH,
    r"pam_\w+\((?P<svc>[^:)]*):chauthtok\): password changed for (?P<user>\S+)$"
);

fn pam(m: &str) -> Option<Parsed> {
    if let Some(c) = PAM_SESSION.captures(m) {
        return Some(
            Parsed::new(if g(&c, "what") == "opened" {
                "session_opened"
            } else {
                "session_closed"
            })
            .with("user", g(&c, "user"))
            .num("uid", g(&c, "uid"))
            .with("by_user", g(&c, "by"))
            .num("by_uid", g(&c, "byuid"))
            .with("service", g(&c, "svc")),
        );
    }
    if let Some(c) = PAM_FAIL.captures(m) {
        return Some(
            Parsed::new("authentication_failure")
                .with("user", g(&c, "user").trim())
                .source(g(&c, "rhost"))
                .with("terminal", g(&c, "tty"))
                .with("by_user", g(&c, "ruser"))
                .with("login_name", g(&c, "log"))
                .num("uid", g(&c, "uid"))
                .num("more_failures", g(&c, "n"))
                .with("service", g(&c, "svc")),
        );
    }
    if let Some(c) = PAM_NO_PASSWORD.captures(m) {
        return Some(
            Parsed::new("authentication_failure")
                .with("user", g(&c, "user"))
                .with("service", g(&c, "svc"))
                .with("reason", "no password given"),
        );
    }
    let c = PAM_CHAUTH.captures(m)?;
    Some(
        Parsed::new("password_changed")
            .with("user", g(&c, "user"))
            .with("service", g(&c, "svc")),
    )
}

/// `user : [reason ; ]KEY=value ; ... ; COMMAND=the rest`.
fn sudo(m: &str) -> Option<Parsed> {
    let (user, rest) = m.split_once(" : ")?;
    let user = user.trim();
    if user.is_empty() || user.contains(char::is_whitespace) {
        return None;
    }
    let rest = rest.trim_start();
    if let Some(more) = rest.strip_prefix("(command continued)") {
        return Some(
            Parsed::new("sudo_command_continued")
                .with("user", user)
                .with("command", more.trim_start()),
        );
    }
    let (head, command) = match rest.split_once("COMMAND=") {
        Some((h, c)) => (h, c),
        None => (rest, ""),
    };
    let mut p = Parsed::new("sudo_command").with("user", user);
    let mut known = !command.is_empty();
    for part in head.split(" ; ").map(str::trim).filter(|x| !x.is_empty()) {
        let part = part.trim_end_matches(';').trim_end();
        let key = match part.split_once('=') {
            Some(("TTY", v)) => ("terminal", v),
            Some(("PWD", v)) => ("cwd", v),
            Some(("USER", v)) => ("target_user", v),
            Some(("GROUP", v)) => ("target_group", v),
            Some(("ENV", v)) => ("environment", v),
            Some(("TSID", v)) => ("log_id", v),
            Some(("HOST", v)) => ("host", v),
            Some(("CHROOT", v)) => ("chroot", v),
            _ => {
                p.action = "sudo_denied";
                ("reason", part)
            }
        };
        known |= key.0 == "target_user";
        p = p.with(key.0, key.1);
    }
    known.then(|| p.with("command", command))
}

re!(
    PKEXEC,
    r"^(?P<user>\S+): (?P<what>.+?) \[USER=(?P<to>[^\]]*)\] \[TTY=(?P<tty>[^\]]*)\] \[CWD=(?P<cwd>.*?)\] \[COMMAND=(?P<cmd>.*)\]$"
);

/// polkit's pkexec: every line has the same fields; anything but "Executing
/// command" says why the command was not run.
fn pkexec(m: &str) -> Option<Parsed> {
    let c = PKEXEC.captures(m)?;
    let what = g(&c, "what");
    let (action, reason) = match what {
        "Executing command" => ("pkexec_command", ""),
        _ => ("pkexec_denied", what),
    };
    let tty = Some(g(&c, "tty")).filter(|t| *t != "unknown");
    Some(
        Parsed::new(action)
            .with("user", g(&c, "user"))
            .with("reason", reason)
            .with("terminal", tty.unwrap_or(""))
            .with("cwd", g(&c, "cwd"))
            .with("target_user", g(&c, "to"))
            .with("command", g(&c, "cmd")),
    )
}

re!(
    SU_UTIL,
    r"^(?P<bad>FAILED SU )?\(to (?P<to>[^)]+)\) (?P<user>\S+) on (?P<tty>\S+)$"
);
re!(
    SU_SHADOW,
    r"^(?P<ok>Successful|FAILED) su for (?P<to>\S+) by (?P<user>\S+)$"
);
re!(
    SU_SIGN,
    r"^(?P<ok>[+-]) (?P<tty>\S+) (?P<user>[^:\s]+)[:-](?P<to>\S+)$"
);

fn su(m: &str) -> Option<Parsed> {
    let (c, ok) = if let Some(c) = SU_UTIL.captures(m) {
        let ok = c.name("bad").is_none();
        (c, ok)
    } else if let Some(c) = SU_SHADOW.captures(m) {
        let ok = g(&c, "ok") == "Successful";
        (c, ok)
    } else {
        let c = SU_SIGN.captures(m)?;
        let ok = g(&c, "ok") == "+";
        (c, ok)
    };
    Some(
        Parsed::new(if ok { "su_success" } else { "su_failed" })
            .with("user", g(&c, "user"))
            .with("target_user", g(&c, "to"))
            .with("terminal", g(&c, "tty")),
    )
}

re!(
    LOGIND_NEW,
    r"^New session '?(?P<s>[^\s']+?)'? of user '?(?P<user>[^\s']+?)'?(?: with class '(?P<class>[^']*)' and type '(?P<type>[^']*)')?\.?$"
);
re!(
    LOGIND_END,
    r"^(?:(?P<rm>Removed session)|Session) '?(?P<s>[^\s'.]+)'?(?: logged out\..*)?\.?$"
);

fn logind(m: &str) -> Option<Parsed> {
    if let Some(c) = LOGIND_NEW.captures(m) {
        return Some(
            Parsed::new("login_session_new")
                .with("user", g(&c, "user"))
                .with("session", g(&c, "s"))
                .with("session_class", g(&c, "class"))
                .with("session_type", g(&c, "type")),
        );
    }
    let simple = |a| Some(Parsed::new(a));
    if m.starts_with("System is powering down") || m.starts_with("The system will power off") {
        return simple("system_powering_down");
    }
    if m.starts_with("System is rebooting") || m.starts_with("The system will reboot") {
        return simple("system_rebooting");
    }
    if m.starts_with("System is halting") || m.starts_with("The system will halt") {
        return simple("system_halting");
    }
    if m.starts_with("The system will suspend") || m.starts_with("Suspending") {
        return simple("system_suspending");
    }
    let c = LOGIND_END.captures(m)?;
    if c.name("rm").is_some() {
        Some(Parsed::new("login_session_removed").with("session", g(&c, "s")))
    } else if m.contains("logged out") {
        Some(Parsed::new("login_session_logged_out").with("session", g(&c, "s")))
    } else {
        None
    }
}

re!(
    CRON,
    r"(?s)^\((?P<user>[^)]*)\) (?P<verb>[A-Z][A-Z ]*?) \((?P<arg>.*)\)$"
);
re!(
    ANACRON,
    r"^Job `(?P<job>[^']+)' (?P<what>started|terminated)(?: \(exit status: (?P<exit>\d+)\))?(?P<rest>.*)$"
);

fn cron(m: &str) -> Option<Parsed> {
    if let Some(c) = CRON.captures(m) {
        let user = g(&c, "user");
        let arg = g(&c, "arg");
        let tab = |a| Some(Parsed::new(a).with("user", user).with("crontab_of", arg));
        return match g(&c, "verb") {
            "CMD" => Some(
                Parsed::new("cron_command")
                    .with("user", user)
                    .with("command", arg.trim_start()),
            ),
            "REPLACE" => tab("crontab_replaced"),
            "BEGIN EDIT" | "END EDIT" => tab("crontab_edited"),
            "LIST" => tab("crontab_listed"),
            "DELETE" => tab("crontab_deleted"),
            _ => None,
        };
    }
    let c = ANACRON.captures(m)?;
    Some(
        Parsed::new(if g(&c, "what") == "started" {
            "anacron_job_started"
        } else {
            "anacron_job_ended"
        })
        .with("job", g(&c, "job"))
        .num("exit_status", g(&c, "exit")),
    )
}

/// `KEY=value, KEY=value` in useradd's and groupadd's messages.
fn listed<'a>(m: &'a str, key: &str) -> &'a str {
    m.split(", ")
        .find_map(|p| {
            p.rsplit_once(": ")
                .map_or(p, |x| x.1)
                .strip_prefix(key)?
                .strip_prefix('=')
        })
        .unwrap_or("")
}

re!(
    ACC_ADD_TO,
    r"^add(?:ed)? '(?P<user>[^']+)' to (?P<sh>shadow )?group '(?P<grp>[^']+)'"
);
re!(
    ACC_DEL_FROM,
    r"^(?:delete|removed?) '(?P<user>[^']+)' from (?P<sh>shadow )?group '(?P<grp>[^']+)'"
);
re!(
    ACC_GPASSWD,
    r"^user (?P<user>\S+) (?P<what>added|removed) by (?P<by>\S+) (?:to|from) group (?P<grp>\S+)$"
);
re!(
    ACC_USER,
    r"^(?P<what>delete|lock|unlock|change|changed) user '(?P<user>[^']+)' ?(?P<rest>.*)$"
);
re!(
    ACC_GRP_DEL,
    r"^(?:removed group|group) '(?P<grp>[^']+)' (?:owned by|removed(?: from /etc/group)?$)"
);
re!(
    ACC_EXPIRY,
    r"^changed password expiry for (?P<user>\S+)$|^password for '(?P<user2>[^']+)' changed by '(?P<by>[^']+)'$"
);

fn accounts(program: &str, m: &str) -> Option<Parsed> {
    if m.starts_with("new user: name=") {
        return Some(
            Parsed::new("user_added")
                .with("user", listed(m, "name"))
                .num("uid", listed(m, "UID"))
                .num("gid", listed(m, "GID"))
                .with("home", listed(m, "home"))
                .with("shell", listed(m, "shell"))
                .with("terminal", listed(m, "from")),
        );
    }
    if m.starts_with("new group: name=") || m.starts_with("group added to ") {
        return Some(
            Parsed::new("group_added")
                .with("group", listed(m, "name"))
                .num("gid", listed(m, "GID")),
        );
    }
    for (re, action) in [
        (&ACC_ADD_TO, "group_member_added"),
        (&ACC_DEL_FROM, "group_member_removed"),
    ] {
        if let Some(c) = re.captures(m) {
            return Some(
                Parsed::new(action)
                    .with("user", g(&c, "user"))
                    .with("group", g(&c, "grp"))
                    .flag("shadow_group", c.name("sh").is_some()),
            );
        }
    }
    if let Some(c) = ACC_GPASSWD.captures(m) {
        return Some(
            Parsed::new(if g(&c, "what") == "added" {
                "group_member_added"
            } else {
                "group_member_removed"
            })
            .with("user", g(&c, "user"))
            .with("by_user", g(&c, "by"))
            .with("group", g(&c, "grp")),
        );
    }
    if let Some(c) = ACC_USER.captures(m) {
        let action = match g(&c, "what") {
            "delete" => "user_deleted",
            "lock" => "user_locked",
            "unlock" => "user_unlocked",
            _ => "user_changed",
        };
        return Some(
            Parsed::new(action)
                .with("user", g(&c, "user"))
                .with("change", g(&c, "rest")),
        );
    }
    if let Some(c) = ACC_GRP_DEL.captures(m) {
        return Some(Parsed::new("group_deleted").with("group", g(&c, "grp")));
    }
    let c = ACC_EXPIRY.captures(m)?;
    if c.name("user2").is_some() {
        return Some(
            Parsed::new("password_changed")
                .with("user", g(&c, "user2"))
                .with("by_user", g(&c, "by"))
                .with("service", program),
        );
    }
    Some(
        Parsed::new("user_changed")
            .with("user", g(&c, "user"))
            .with("change", "password expiry"),
    )
}

re!(
    LOGIN_OK,
    r"^(?:LOGIN ON (?P<tty>\S+) BY (?P<user>\S+)(?: FROM (?P<host>\S+))?|ROOT LOGIN\s+(?i:on) '?(?P<rtty>[^'\s]+)'?(?: (?i:from) '?(?P<rhost>[^'\s]+)'?)?)$"
);
re!(
    LOGIN_BAD,
    r"^FAILED LOGIN (?:\(?(?P<n>\d+)\)?)?.*?(?i:on) '?(?P<tty>[^'\s]+)'?(?: (?i:from) '?(?P<host>[^'\s]+)'?)? (?i:for) '?(?P<user>[^',]+)'?,"
);

/// The console `login` program (util-linux and shadow).
fn login(m: &str) -> Option<Parsed> {
    if let Some(c) = LOGIN_OK.captures(m) {
        let root = c.name("rtty").is_some();
        return Some(
            Parsed::new("login_accepted")
                .with("user", if root { "root" } else { g(&c, "user") })
                .with("terminal", g(&c, if root { "rtty" } else { "tty" }))
                .source(g(&c, if root { "rhost" } else { "host" })),
        );
    }
    let c = LOGIN_BAD.captures(m)?;
    Some(
        Parsed::new("login_failed")
            .with("user", g(&c, "user"))
            .with("terminal", g(&c, "tty"))
            .source(g(&c, "host"))
            .num("attempt", g(&c, "n")),
    )
}

re!(UPTIME, r"^\[\s*\d+\.\d+\]\s*");
re!(
    SEGFAULT,
    r"^(?P<comm>\S+)\[(?P<pid>\d+)\]: segfault at (?P<addr>[0-9a-f]+) "
);
re!(
    OOM,
    r"(?:Out of memory|Memory cgroup out of memory): Kill(?:ed)? process (?P<pid>\d+) \((?P<comm>[^)]*)\)"
);
re!(
    USB,
    r"^usb (?P<port>[\d.-]+): (?P<what>Product|Manufacturer|SerialNumber): (?P<v>.*)$"
);
re!(
    USB_ID,
    r"^usb (?P<port>[\d.-]+): New USB device found, idVendor=(?P<v>[0-9a-f]{4}), idProduct=(?P<p>[0-9a-f]{4})"
);
re!(
    TAINT,
    r"^(?P<m>\S+): (?:module verification failed: signature and/or required key missing|loading out-of-tree module)"
);
re!(
    PROMISC,
    r"^(?:device )?(?P<dev>\S+?):? (?P<what>entered|left) promiscuous mode$"
);

fn kernel(m: &str) -> Option<Parsed> {
    let up = UPTIME.find(m);
    let m = up.map_or(m, |x| &m[x.end()..]);
    if let Some(v) = m.strip_prefix("Linux version ") {
        let v = v.split(' ').next().unwrap_or("");
        return Some(Parsed::new("kernel_started").with("kernel_version", v));
    }
    // netfilter's LOG target: an optional prefix, then IN= OUT= and the packet
    if let Some(at) = m.find("IN=") {
        if (at == 0 || m.as_bytes()[at - 1] == b' ' || m.as_bytes()[at - 1] == b']')
            && m[at..].contains(" OUT=")
            && m[at..].contains(" SRC=")
        {
            let f = |k: &str| {
                m[at..]
                    .split(' ')
                    .find_map(|t| t.strip_prefix(k)?.strip_prefix('='))
                    .unwrap_or("")
            };
            return Some(
                Parsed::new("firewall_packet")
                    .with("rule", m[..at].trim())
                    .source(f("SRC"))
                    .num("source_port", f("SPT"))
                    .with("dest_ip", f("DST"))
                    .num("dest_port", f("DPT"))
                    .with("protocol", f("PROTO"))
                    .with("interface_in", f("IN"))
                    .with("interface_out", f("OUT")),
            );
        }
    }
    if let Some(c) = USB_ID.captures(m) {
        return Some(
            Parsed::new("usb_device")
                .with("usb_port", g(&c, "port"))
                .with("vendor_id", g(&c, "v"))
                .with("product_id", g(&c, "p")),
        );
    }
    if let Some(c) = USB.captures(m) {
        let k = match g(&c, "what") {
            "Product" => "product",
            "Manufacturer" => "manufacturer",
            _ => "serial_number",
        };
        return Some(
            Parsed::new("usb_device")
                .with("usb_port", g(&c, "port"))
                .with(k, g(&c, "v")),
        );
    }
    if let Some(c) = SEGFAULT.captures(m) {
        return Some(
            Parsed::new("process_crashed")
                .with("process", g(&c, "comm"))
                .num("process_id", g(&c, "pid")),
        );
    }
    if let Some(c) = OOM.captures(m) {
        return Some(
            Parsed::new("out_of_memory_kill")
                .with("process", g(&c, "comm"))
                .num("process_id", g(&c, "pid")),
        );
    }
    if let Some(c) = TAINT.captures(m) {
        return Some(Parsed::new("kernel_module_unsigned").with("module", g(&c, "m")));
    }
    let c = PROMISC.captures(m)?;
    Some(
        Parsed::new("promiscuous_mode")
            .with("interface", g(&c, "dev"))
            .with("change", g(&c, "what")),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The action and the fields as `k=v`, in order.
    fn show(program: &str, m: &str) -> String {
        match parse(program, m) {
            None => "-".into(),
            Some(p) => {
                assert!(ACTIONS.contains(&p.action), "{}", p.action);
                let mut s = p.action.to_string();
                for (k, v) in &p.fields {
                    s.push_str(&match v {
                        Value::String(t) => format!(" {k}={t}"),
                        o => format!(" {k}={o}"),
                    });
                }
                s
            }
        }
    }

    #[test]
    fn ssh() {
        for (m, want) in [
            ("Accepted publickey for plaso from 192.168.0.1 port 59229 ssh2: RSA SHA256:abc", "ssh_login_accepted user=plaso source_ip=192.168.0.1 source_port=59229 method=publickey key_type=RSA key_fingerprint=SHA256:abc"),
            ("Failed password for root from 188.124.3.41 port 32889 ssh2", "ssh_login_failed user=root source_ip=188.124.3.41 source_port=32889 method=password"),
            ("Failed password for invalid user a b from 2001:db8::1 port 9 ssh2", "ssh_login_failed user=a b invalid_user=true source_ip=2001:db8::1 source_port=9 method=password"),
            // a user name made to look like the end of the message
            ("Failed password for invalid user x from 1.1.1.1 port 1 ssh2 from 9.9.9.9 port 22 ssh2", "ssh_login_failed user=x from 1.1.1.1 port 1 ssh2 invalid_user=true source_ip=9.9.9.9 source_port=22 method=password"),
            ("Invalid user admin from 10.0.0.9 port 4242", "ssh_invalid_user user=admin source_ip=10.0.0.9 source_port=4242"),
            ("Invalid user  from 10.0.0.9 port 4242", "ssh_invalid_user source_ip=10.0.0.9 source_port=4242"),
            ("Connection from 10.0.0.9 port 1 on 10.0.0.1 port 22 rdomain \"\"", "ssh_connection source_ip=10.0.0.9 source_port=1 dest_ip=10.0.0.1 dest_port=22"),
            ("Connection closed by authenticating user svc-backup 192.168.1.92 port 38204 [preauth]", "ssh_connection_closed user=svc-backup before_authentication=true source_ip=192.168.1.92 source_port=38204"),
            ("Connection reset by 192.168.248.1 port 60274", "ssh_connection_closed source_ip=192.168.248.1 source_port=60274"),
            ("Disconnected from user ubuntu 192.168.137.1 port 63234", "ssh_disconnected user=ubuntu source_ip=192.168.137.1 source_port=63234"),
            ("Disconnecting invalid user bob 10.1.1.1 port 5: Too many authentication failures [preauth]", "ssh_disconnected user=bob invalid_user=true before_authentication=true source_ip=10.1.1.1 source_port=5 reason=Too many authentication failures"),
            ("Received disconnect from 192.168.137.1 port 63234:11: disconnected by user", "ssh_disconnected source_ip=192.168.137.1 source_port=63234 reason_code=11 reason=disconnected by user"),
            ("Received disconnect from 10.0.0.1: 11: bye", "ssh_disconnected source_ip=10.0.0.1 reason_code=11 reason=bye"),
            ("error: maximum authentication attempts exceeded for root from 10.0.0.1 port 5 ssh2 [preauth]", "ssh_max_auth_attempts user=root source_ip=10.0.0.1 source_port=5"),
            ("Server listening on 0.0.0.0 port 22.", "-"),
            ("Received disconnect from fe80::621:e520:10d6:6621%ens36 port 54931:11: disconnected by user", "ssh_disconnected source_ip=fe80::621:e520:10d6:6621%ens36 source_port=54931 reason_code=11 reason=disconnected by user"),
            ("error: Received disconnect from 10.0.0.1 port 5:14: No more authentication methods available [preauth]", "ssh_disconnected source_ip=10.0.0.1 source_port=5 reason_code=14 reason=No more authentication methods available"),
            ("Timeout, client not responding from user al 10.0.0.1 port 5", "ssh_connection_closed user=al source_ip=10.0.0.1 source_port=5 reason=client not responding"),
            ("Read error from remote host 10.0.0.1 port 5: Connection reset by peer", "ssh_connection_closed source_ip=10.0.0.1 source_port=5 reason=read error: Connection reset by peer"),
            ("Timeout before authentication for connection from 10.0.0.1 to 10.0.0.2, pid = 3", "ssh_connection_closed before_authentication=true source_ip=10.0.0.1 dest_ip=10.0.0.2 reason=timeout before authentication"),
            ("fatal: Timeout before authentication for 10.0.0.1 port 5", "ssh_connection_closed before_authentication=true source_ip=10.0.0.1 source_port=5 reason=timeout before authentication"),
        ] {
            assert_eq!(show("sshd", m), want, "{m}");
        }
        assert_eq!(
            show(
                "/usr/lib/openssh/sshd-session",
                "Invalid user a from 10.0.0.9 port 4"
            ),
            "ssh_invalid_user user=a source_ip=10.0.0.9 source_port=4"
        );
    }

    #[test]
    fn pam_messages() {
        assert_eq!(
            show(
                "sshd",
                "pam_unix(sshd:session): session opened for user al(uid=1000) by (uid=0)"
            ),
            "session_opened user=al uid=1000 by_uid=0 service=sshd"
        );
        assert_eq!(
            show(
                "sudo",
                "pam_unix(sudo:session): session closed for user root"
            ),
            "session_closed user=root service=sudo"
        );
        assert_eq!(
            show("sshd", "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=1.2.3.4  user=root"),
            "authentication_failure user=root source_ip=1.2.3.4 terminal=ssh uid=0 service=sshd"
        );
        assert_eq!(
            show("sshd", "PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=h user=r"),
            "-"
        );
        assert_eq!(
            show(
                "passwd",
                "pam_unix(passwd:chauthtok): password changed for bob"
            ),
            "password_changed user=bob service=passwd"
        );
    }

    #[test]
    fn sudo_and_su() {
        assert_eq!(
            show("sudo", "al : TTY=pts/1 ; PWD=/home/al ; USER=root ; COMMAND=/bin/sh -c 'a ; b=c'"),
            "sudo_command user=al terminal=pts/1 cwd=/home/al target_user=root command=/bin/sh -c 'a ; b=c'"
        );
        assert_eq!(
            show("sudo", "ubuntu :  PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/sbin/auditctl -D"),
            "sudo_command user=ubuntu cwd=/home/ubuntu target_user=root command=/usr/sbin/auditctl -D"
        );
        assert_eq!(
            show("sudo", "john.doe : user NOT in sudoers ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id"),
            "sudo_denied user=john.doe reason=user NOT in sudoers terminal=pts/1 cwd=/ target_user=root command=/usr/bin/id"
        );
        assert_eq!(
            show("sudo", "al : (command continued) more words"),
            "sudo_command_continued user=al command=more words"
        );
        assert_eq!(show("sudo", "unable to resolve host x : no"), "-");
        assert_eq!(
            show("pkexec", "al: Executing command [USER=root] [TTY=/dev/pts/6] [CWD=/home/a] b] [COMMAND=/bin/sh -c [x] y]"),
            "pkexec_command user=al terminal=/dev/pts/6 cwd=/home/a] b target_user=root command=/bin/sh -c [x] y"
        );
        assert_eq!(
            show("pkexec", "al: Error executing command as another user: Not authorized [USER=root] [TTY=unknown] [CWD=/] [COMMAND=/usr/bin/id]"),
            "pkexec_denied user=al reason=Error executing command as another user: Not authorized cwd=/ target_user=root command=/usr/bin/id"
        );
        assert_eq!(show("pkexec", "al: Executing command"), "-");
        assert_eq!(
            show("su", "(to root) al on pts/0"),
            "su_success user=al target_user=root terminal=pts/0"
        );
        assert_eq!(
            show("su", "FAILED SU (to root) al on pts/0"),
            "su_failed user=al target_user=root terminal=pts/0"
        );
        assert_eq!(
            show("su", "Successful su for root by al"),
            "su_success user=al target_user=root"
        );
        assert_eq!(
            show("su", "- /dev/pts/3 al:root"),
            "su_failed user=al target_user=root terminal=/dev/pts/3"
        );
    }

    #[test]
    fn logind_and_cron() {
        assert_eq!(
            show("systemd-logind", "New session 5 of user al."),
            "login_session_new user=al session=5"
        );
        assert_eq!(
            show(
                "systemd-logind",
                "New session '5' of user 'al' with class 'user' and type 'tty'."
            ),
            "login_session_new user=al session=5 session_class=user session_type=tty"
        );
        assert_eq!(
            show("systemd-logind", "Removed session 5."),
            "login_session_removed session=5"
        );
        assert_eq!(
            show(
                "systemd-logind",
                "Session 5 logged out. Waiting for processes to exit."
            ),
            "login_session_logged_out session=5"
        );
        assert_eq!(
            show("systemd-logind", "System is rebooting."),
            "system_rebooting"
        );
        assert_eq!(show("systemd-logind", "Watching system buttons on x"), "-");
        assert_eq!(
            show(
                "CRON",
                "(root) CMD (   cd / && run-parts --report /etc/cron.hourly)"
            ),
            "cron_command user=root command=cd / && run-parts --report /etc/cron.hourly"
        );
        assert_eq!(
            show("crontab", "(al) BEGIN EDIT (al)"),
            "crontab_edited user=al crontab_of=al"
        );
        assert_eq!(show("cron", "(CRON) INFO (pidfile fd = 3)"), "-");
        assert_eq!(
            show(
                "anacron",
                "Job `plaso-fail' terminated (exit status: 3) (produced output)"
            ),
            "anacron_job_ended job=plaso-fail exit_status=3"
        );
    }

    #[test]
    fn account_changes() {
        assert_eq!(
            show("useradd", "new user: name=bob, UID=1001, GID=1001, home=/home/bob, shell=/bin/bash, from=/dev/pts/0"),
            "user_added user=bob uid=1001 gid=1001 home=/home/bob shell=/bin/bash terminal=/dev/pts/0"
        );
        assert_eq!(
            show("groupadd", "new group: name=x, GID=7"),
            "group_added group=x gid=7"
        );
        assert_eq!(
            show("groupadd", "group added to /etc/group: name=x, GID=7"),
            "group_added group=x gid=7"
        );
        assert_eq!(
            show("usermod", "add 'bob' to group 'sudo'"),
            "group_member_added user=bob group=sudo"
        );
        assert_eq!(
            show("userdel", "delete user 'bob'"),
            "user_deleted user=bob"
        );
        assert_eq!(
            show("userdel", "removed group 'bob' owned by 'bob'"),
            "group_deleted group=bob"
        );
        assert_eq!(
            show("gpasswd", "user bob added by root to group sudo"),
            "group_member_added user=bob by_user=root group=sudo"
        );
        assert_eq!(
            show(
                "usermod",
                "change user 'bob' shell from '/bin/sh' to '/bin/bash'"
            ),
            "user_changed user=bob change=shell from '/bin/sh' to '/bin/bash'"
        );
    }

    #[test]
    fn kernel_messages() {
        assert_eq!(
            show("kernel", "[  12.345678] [UFW BLOCK] IN=eth0 OUT= MAC=aa SRC=10.0.0.9 DST=10.0.0.1 LEN=40 PROTO=TCP SPT=51000 DPT=23 WINDOW=1"),
            "firewall_packet rule=[UFW BLOCK] source_ip=10.0.0.9 source_port=51000 dest_ip=10.0.0.1 dest_port=23 protocol=TCP interface_in=eth0"
        );
        assert_eq!(
            show(
                "kernel",
                "[    0.000000] Linux version 6.8.0-31-generic (b@h) x"
            ),
            "kernel_started kernel_version=6.8.0-31-generic"
        );
        assert_eq!(
            show(
                "kernel",
                "usb 1-2: New USB device found, idVendor=0781, idProduct=5567, bcdDevice= 1.00"
            ),
            "usb_device usb_port=1-2 vendor_id=0781 product_id=5567"
        );
        assert_eq!(
            show("kernel", "device eth0 entered promiscuous mode"),
            "promiscuous_mode interface=eth0 change=entered"
        );
        assert_eq!(show("kernel", "IN= is not a packet"), "-");
    }

    #[test]
    fn console_login() {
        assert_eq!(
            show("login", "LOGIN ON tty1 BY al"),
            "login_accepted user=al terminal=tty1"
        );
        assert_eq!(
            show("login", "ROOT LOGIN ON tty1"),
            "login_accepted user=root terminal=tty1"
        );
        assert_eq!(
            show(
                "login",
                "FAILED LOGIN (1) on '/dev/tty1' FOR 'al', Authentication failure"
            ),
            "login_failed user=al terminal=/dev/tty1 attempt=1"
        );
    }
}
