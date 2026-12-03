//! Server listen settings and login methods.
//!
//! Outside a section the file accepts `host`, `port`, and `host-key`.
//! `[public_keys]`, `[certificates]`, and `[passwords]` each stay active until
//! the next section header. A section enables its login method only when it
//! contains a valid entry.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use russh::keys::ssh_key::Fingerprint;
use russh::keys::{Certificate, HashAlg, PublicKey};
use russh::{MethodKind, MethodSet};
use subtle::ConstantTimeEq;

pub const DEFAULT_LISTEN_HOSTS: [&str; 2] = ["0.0.0.0", "::"];
pub const DEFAULT_LISTEN_PORT: u16 = 2222;
pub const DEFAULT_USER: &str = "admin";
pub const DEFAULT_PASSWORD: &str = "admpass";
const CONFIG_FILE_NAME: &str = "server.conf";

struct PasswordLogin {
    user: String,
    password: String,
}

/// Credentials the server will accept. Each list is independent.
pub struct ServerConfig {
    passwords: Vec<PasswordLogin>,
    public_keys: Vec<PublicKey>,
    ca_fingerprints: Vec<Fingerprint>,
}

/// Parsed configuration file: listener overrides paired with login credentials.
pub struct ParsedConfig {
    pub auth: ServerConfig,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub host_key: Option<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    PublicKeys,
    Certificates,
    Passwords,
}

// ---------------------------------------------------------------------------
// Config file parser (bottom-up: value/line helpers -> section/file parser)
// ---------------------------------------------------------------------------

fn resolve_path(base: &Path, path: &str) -> PathBuf {
    let path = Path::new(path);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn parse_value(raw: &str) -> Result<String> {
    let starts_quoted = raw.starts_with('"');
    let ends_quoted = raw.ends_with('"');
    match (starts_quoted, ends_quoted) {
        (true, true) if raw.len() >= 2 => {
            let mut value = String::new();
            let mut chars = raw[1..raw.len() - 1].chars();
            while let Some(ch) = chars.next() {
                match ch {
                    '"' => bail!("unescaped quote"),
                    '\\' => match chars.next() {
                        Some('"') => value.push('"'),
                        Some('\\') => value.push('\\'),
                        Some(next) => {
                            value.push('\\');
                            value.push(next);
                        }
                        None => bail!("trailing escape"),
                    },
                    _ => value.push(ch),
                }
            }
            Ok(value)
        }
        (true, _) | (_, true) => bail!("unmatched quote"),
        _ if raw.contains('"') => bail!("unmatched quote"),
        _ => Ok(raw.to_string()),
    }
}

/// Strip a `# ...` comment outside double-quoted strings.
fn strip_inline_comment(raw: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in raw.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return raw[..idx].trim_end(),
            _ => {}
        }
    }
    raw
}

fn section_name(line: &str) -> Option<&str> {
    let line = strip_inline_comment(line).trim();
    let line = line.strip_prefix('[')?.strip_suffix(']')?.trim();
    if line.is_empty() {
        None
    } else {
        Some(line)
    }
}

fn parse_password(line: &str) -> Result<(String, String)> {
    let Some((user, raw)) = line.split_once('=') else {
        bail!("password line must be user = \"password\"");
    };
    let user = user.trim();
    if user.is_empty() {
        bail!("password line is missing a user");
    }
    let password = parse_value(strip_inline_comment(raw.trim()).trim())?;
    if password.is_empty() {
        bail!("password is empty");
    }
    Ok((user.to_string(), password))
}

fn apply_listen_setting(
    config: &mut ParsedConfig,
    base: &Path,
    path: &Path,
    line_number: usize,
    line: &str,
) -> Result<()> {
    let Some((key, raw)) = line.split_once('=') else {
        bail!(
            "{}:{line_number}: line is outside a section",
            path.display()
        );
    };
    let key = key.trim();
    if !matches!(key, "host" | "port" | "host-key") {
        bail!(
            "{}:{line_number}: line is outside a section",
            path.display()
        );
    }
    let value = parse_value(strip_inline_comment(raw.trim()).trim()).with_context(|| {
        format!(
            "{}:{line_number}: invalid quoted value for {key}",
            path.display()
        )
    })?;
    if value.is_empty() {
        bail!("{}:{line_number}: {key} is empty", path.display());
    }
    match key {
        "host" => {
            if let Some(previous) = &config.host {
                bail!(
                    "{}:{line_number}: duplicate host \"{previous}\" and \"{value}\"",
                    path.display()
                );
            }
            config.host = Some(value);
        }
        "port" => {
            if let Some(previous) = config.port {
                bail!(
                    "{}:{line_number}: duplicate port {previous} and \"{value}\"",
                    path.display()
                );
            }
            config.port = Some(
                value
                    .parse::<u16>()
                    .with_context(|| format!("{}:{line_number}: invalid port", path.display()))?,
            );
        }
        "host-key" => {
            if let Some(previous) = &config.host_key {
                bail!(
                    "{}:{line_number}: duplicate host-key \"{}\" and \"{value}\"",
                    path.display(),
                    previous.display()
                );
            }
            config.host_key = Some(resolve_path(base, &value));
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn parse_config(text: &str, path: &Path) -> Result<ParsedConfig> {
    let mut config = ParsedConfig {
        auth: ServerConfig {
            passwords: Vec::new(),
            public_keys: Vec::new(),
            ca_fingerprints: Vec::new(),
        },
        host: None,
        port: None,
        host_key: None,
    };
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let mut section: Option<Section> = None;
    let mut seen = [false; 3];
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    for (index, raw) in text.lines().enumerate() {
        let line_number = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = section_name(line) {
            let next = match name {
                "public_keys" => Section::PublicKeys,
                "certificates" => Section::Certificates,
                "passwords" => Section::Passwords,
                other => bail!(
                    "{}:{line_number}: unknown section [{other}]",
                    path.display()
                ),
            };
            if seen[next as usize] {
                bail!(
                    "{}:{line_number}: duplicate section [{name}]",
                    path.display()
                );
            }
            seen[next as usize] = true;
            section = Some(next);
            continue;
        }
        match section {
            None => apply_listen_setting(&mut config, base, path, line_number, line)?,
            Some(Section::PublicKeys) => {
                let key = PublicKey::from_openssh(line).with_context(|| {
                    format!(
                        "{}:{line_number}: invalid OpenSSH public key",
                        path.display()
                    )
                })?;
                config.auth.public_keys.push(key);
            }
            Some(Section::Certificates) => {
                let key = PublicKey::from_openssh(line).with_context(|| {
                    format!("{}:{line_number}: invalid OpenSSH CA key", path.display())
                })?;
                config
                    .auth
                    .ca_fingerprints
                    .push(key.fingerprint(HashAlg::Sha256));
            }
            Some(Section::Passwords) => {
                let (user, password) = parse_password(line).with_context(|| {
                    format!("{}:{line_number}: invalid password entry", path.display())
                })?;
                if config.auth.passwords.iter().any(|login| login.user == user) {
                    bail!(
                        "{}:{line_number}: duplicate password user \"{user}\"",
                        path.display()
                    );
                }
                config.auth.passwords.push(PasswordLogin { user, password });
            }
        }
    }
    Ok(config)
}

impl ParsedConfig {
    /// Load `path`. A method is enabled only by a valid entry of that kind.
    pub fn from_file(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read server config '{}'", path.display()))?;
        let config = parse_config(&text, path)?;
        if !config.auth.any_method() {
            bail!("server config '{}' enables no login method", path.display());
        }
        Ok(config)
    }
}

impl ServerConfig {
    pub fn with_password(user: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            passwords: vec![PasswordLogin {
                user: user.into(),
                password: password.into(),
            }],
            public_keys: Vec::new(),
            ca_fingerprints: Vec::new(),
        }
    }

    pub fn allows_password(&self) -> bool {
        !self.passwords.is_empty()
    }

    pub fn allows_public_key(&self) -> bool {
        !self.public_keys.is_empty()
    }

    pub fn allows_certificate(&self) -> bool {
        !self.ca_fingerprints.is_empty()
    }

    fn any_method(&self) -> bool {
        self.allows_password() || self.allows_public_key() || self.allows_certificate()
    }

    /// Load `path`. A method is enabled only by a valid entry of that kind.
    #[cfg(test)]
    pub fn from_file(path: &Path) -> Result<Self> {
        ParsedConfig::from_file(path).map(|parsed| parsed.auth)
    }

    /// `publickey` covers both raw keys and OpenSSH user certificates.
    pub fn method_set(&self) -> MethodSet {
        let mut methods = Vec::new();
        if self.allows_password() {
            methods.push(MethodKind::Password);
        }
        if self.allows_public_key() || self.allows_certificate() {
            methods.push(MethodKind::PublicKey);
        }
        MethodSet::from(methods.as_slice())
    }

    pub fn password_users(&self) -> impl Iterator<Item = &str> {
        self.passwords.iter().map(|login| login.user.as_str())
    }

    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if self.allows_password() {
            let users: Vec<_> = self.password_users().collect();
            parts.push(format!("password ({})", users.join(", ")));
        }
        if self.allows_public_key() {
            parts.push(format!("public key ({} keys)", self.public_keys.len()));
        }
        if self.allows_certificate() {
            parts.push(format!("certificate ({} CAs)", self.ca_fingerprints.len()));
        }
        parts.join(", ")
    }

    pub fn accepts_password(&self, user: &str, password: &str) -> bool {
        let mut matched = subtle::Choice::from(0u8);
        for login in &self.passwords {
            let user_ok = login.user.as_bytes().ct_eq(user.as_bytes());
            let pass_ok = login.password.as_bytes().ct_eq(password.as_bytes());
            matched |= user_ok & pass_ok;
        }
        bool::from(matched)
    }

    pub fn accepts_public_key(&self, key: &PublicKey) -> bool {
        self.public_keys
            .iter()
            .any(|allowed| allowed.key_data() == key.key_data())
    }

    /// `None` means the certificate may log in as `user`.
    pub fn reject_certificate_reason(
        &self,
        user: &str,
        certificate: &Certificate,
    ) -> Option<&'static str> {
        if !certificate.cert_type().is_user() {
            return Some("not a user certificate");
        }
        if !certificate.critical_options().is_empty() {
            return Some("critical options are not supported");
        }
        let principals = certificate.valid_principals();
        if principals.is_empty() || !principals.iter().any(|principal| principal == user) {
            return Some("principal does not match the user");
        }
        if certificate.validate(self.ca_fingerprints.iter()).is_err() {
            return Some("CA is not trusted or the certificate is outside its validity window");
        }
        None
    }

    /// OpenSSH certificate extensions grant capabilities. This server's shell
    /// implementation always allocates a PTY, so only certificates explicitly
    /// carrying the empty `permit-pty` extension may request a shell.
    pub fn certificate_allows_pty(&self, certificate: &Certificate) -> bool {
        certificate
            .extensions()
            .get("permit-pty")
            .is_some_and(String::is_empty)
    }
}

fn adjacent_config_path(executable_path: &Path) -> Option<PathBuf> {
    executable_path
        .parent()
        .map(|directory| directory.join(CONFIG_FILE_NAME))
}

fn load_config_from_paths(
    explicit_path: Option<&Path>,
    adjacent_path: Option<&Path>,
) -> Result<Option<ParsedConfig>> {
    let path = match explicit_path {
        Some(path) => Some(path),
        None => adjacent_path.filter(|path| path.is_file()),
    };
    path.map(ParsedConfig::from_file).transpose()
}

/// Load an explicitly selected config, or automatically use `server.conf`
/// beside the executable when present. An absent adjacent file means defaults.
pub fn load_startup_config(explicit_path: Option<&Path>) -> Result<Option<ParsedConfig>> {
    let adjacent_path = std::env::current_exe()
        .ok()
        .and_then(|path| adjacent_config_path(&path));
    load_config_from_paths(explicit_path, adjacent_path.as_deref())
}

// ---------------------------------------------------------------------------
// CLI parsing and startup resolution
// ---------------------------------------------------------------------------

/// Effective listener settings selected after config-file discovery.
pub struct Listen {
    pub hosts: Vec<String>,
    pub port: u16,
    pub host_key: Option<PathBuf>,
}

/// Flags exactly as written. Absent flags stay `None` so defaults are applied later.
#[derive(Default)]
pub struct Cli {
    pub host: Option<String>,
    /// Kept as text until we know whether a config file makes this value inert.
    pub port: Option<String>,
    pub user: Option<String>,
    pub password: Option<String>,
    pub host_key: Option<PathBuf>,
    pub config: Option<PathBuf>,
}

pub enum CliCommand {
    Help,
    Run(Cli),
}

pub const HELP: &str = r#"Usage: sshd_standalone [--host HOST] [--port 2222] [--user admin] [--password admpass] [--host-key PATH] [--config PATH]

--config selects a config file explicitly. Without it, a server.conf beside the
executable is loaded when present. With a config file, its host, port, host-key,
and login settings are used. Configured listen fields override matching flags;
omitted listen fields fall back to command-line values and then defaults.
Authentication is file-only when a config is loaded; --user and --password are
ignored.
Without a config file, command-line values override built-in defaults. The
server listens on 0.0.0.0 and :: (port 2222) and uses admin/admpass for password login.

  # host = "0.0.0.0"   # omit for dual-stack (0.0.0.0 and ::); set to bind a single address
  port = 2222
  host-key = "host_key"

  [public_keys]
  ssh-ed25519 AAAA... comment

  [certificates]
  ssh-ed25519 AAAA... comment

  [passwords]
  alice = "secret"

Write host, port, and host-key before any section. Inside [passwords] those
words are user names. Public keys and CA keys are OpenSSH one-line entries.
A listed public key may log in as any user name. A user certificate may log
in when it is signed by a listed CA, names that user as a principal, and
carries no critical options. Shell sessions also require the empty `permit-pty`
certificate extension; commands and SFTP do not. A relative host-key path in
the file is resolved from the file's directory. See examples/server.conf."#;

fn take_value<S>(flag: &str, args: &mut impl Iterator<Item = S>) -> Result<String>
where
    S: AsRef<str>,
{
    let Some(value) = args.next() else {
        bail!("{flag} requires a value");
    };
    let value = value.as_ref();
    if value.is_empty() || value.starts_with("--") {
        bail!("{flag} requires a value");
    }
    Ok(value.to_string())
}

fn set_once<T>(slot: &mut Option<T>, flag: &str, value: T) -> Result<()> {
    if slot.is_some() {
        bail!("duplicate {flag}");
    }
    *slot = Some(value);
    Ok(())
}

fn apply_cli_flag(cli: &mut Cli, flag: &str, value: String) -> Result<()> {
    match flag {
        "--host" => set_once(&mut cli.host, "--host", value),
        "--port" => set_once(&mut cli.port, "--port", value),
        "--user" => set_once(&mut cli.user, "--user", value),
        "--password" => set_once(&mut cli.password, "--password", value),
        "--host-key" => set_once(&mut cli.host_key, "--host-key", PathBuf::from(value)),
        "--config" => set_once(&mut cli.config, "--config", PathBuf::from(value)),
        other => bail!("unknown argument: {other}"),
    }
}

pub fn parse_cli<I, S>(args: I) -> Result<CliCommand>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut cli = Cli::default();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let arg = arg.as_ref();
        if let Some((flag, value)) = arg.split_once('=') {
            if value.is_empty() {
                bail!("{flag} requires a value");
            }
            apply_cli_flag(&mut cli, flag, value.to_string())?;
            continue;
        }
        match arg {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--host" | "--port" | "--user" | "--password" | "--host-key" | "--config" => {
                let value = take_value(arg, &mut args)?;
                apply_cli_flag(&mut cli, arg, value)?;
            }
            other => bail!("unknown argument: {other}"),
        }
    }
    Ok(CliCommand::Run(cli))
}

fn parse_cli_port(value: Option<&str>) -> Result<Option<u16>> {
    value
        .map(|value| {
            value
                .parse::<u16>()
                .with_context(|| "--port requires a number from 0 to 65535".to_string())
        })
        .transpose()
}

pub fn resolve_startup(cli: &Cli, file: Option<ParsedConfig>) -> Result<(Listen, ServerConfig)> {
    let file_host = file.as_ref().and_then(|config| config.host.as_deref());
    let file_port = file.as_ref().and_then(|config| config.port);
    let file_host_key = file.as_ref().and_then(|config| config.host_key.as_deref());

    let hosts = match file_host.or(cli.host.as_deref()) {
        Some(host) => vec![host.to_string()],
        None => DEFAULT_LISTEN_HOSTS
            .iter()
            .map(|host| (*host).to_string())
            .collect(),
    };
    let port = match file_port {
        Some(port) => port,
        None => parse_cli_port(cli.port.as_deref())?.unwrap_or(DEFAULT_LISTEN_PORT),
    };
    let host_key = file_host_key
        .or(cli.host_key.as_deref())
        .map(Path::to_path_buf);

    // Authentication is owned exclusively by the config file when one is loaded.
    let auth = file.map(|parsed| parsed.auth).unwrap_or_else(|| {
        ServerConfig::with_password(
            cli.user.as_deref().unwrap_or(DEFAULT_USER),
            cli.password.as_deref().unwrap_or(DEFAULT_PASSWORD),
        )
    });

    Ok((
        Listen {
            hosts,
            port,
            host_key,
        },
        auth,
    ))
}

#[cfg(test)]
#[path = "server_config_tests.rs"]
mod tests;
