use super::*;
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::{Algorithm, PrivateKey};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

fn temp_dir() -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "sshd-auth-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_config(body: &str) -> (TempDir, PathBuf) {
    let dir = TempDir(temp_dir());
    let path = dir.0.join("server.conf");
    std::fs::write(&path, body).unwrap();
    (dir, path)
}

fn config_error(body: &str) -> String {
    let (_dir, path) = write_config(body);
    match ParsedConfig::from_file(&path) {
        Err(error) => error.to_string(),
        Ok(_) => panic!("expected {body:?} to fail"),
    }
}

fn ed25519() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
}

fn openssh(key: &PrivateKey) -> String {
    key.public_key().to_openssh().unwrap().trim().to_string()
}

fn user_cert_validity(
    subject: &PrivateKey,
    ca: &PrivateKey,
    principal: Option<&str>,
    critical: bool,
    host: bool,
    valid_after: u64,
    valid_before: u64,
) -> Certificate {
    let mut builder = Builder::new_with_random_nonce(
        &mut rand::rng(),
        subject.public_key(),
        valid_after,
        valid_before,
    )
    .unwrap();
    builder
        .cert_type(if host { CertType::Host } else { CertType::User })
        .unwrap();
    builder.key_id("test").unwrap();
    if let Some(principal) = principal {
        builder.valid_principal(principal).unwrap();
    } else {
        builder.all_principals_valid().unwrap();
    }
    if critical {
        builder.critical_option("force-command", "true").unwrap();
    }
    builder.sign(ca).unwrap()
}

fn user_cert(
    subject: &PrivateKey,
    ca: &PrivateKey,
    principal: Option<&str>,
    critical: bool,
    host: bool,
) -> Certificate {
    user_cert_validity(subject, ca, principal, critical, host, 0, u64::MAX)
}

/// Entries the test supplies when `examples/server.conf` has deleted a section.
/// A section that is still in the file is loaded from that file, including
/// commented lines that the parser skips.
struct LoginFallback {
    public_key: PrivateKey,
    ca: PrivateKey,
}

fn section_present(text: &str, name: &str) -> bool {
    text.lines().any(|raw| {
        let line = raw.trim();
        !line.is_empty() && !line.starts_with('#') && section_name(line) == Some(name)
    })
}

fn strip_section(text: &str, name: &str) -> String {
    let mut out = String::new();
    let mut skipping = false;
    for raw in text.lines() {
        let line = raw.trim();
        let header = if line.is_empty() || line.starts_with('#') {
            None
        } else {
            section_name(line)
        };
        if header == Some(name) {
            skipping = true;
            continue;
        }
        if skipping {
            if header.is_some() {
                skipping = false;
            } else {
                continue;
            }
        }
        out.push_str(raw);
        out.push('\n');
    }
    out
}

fn with_missing_sections(text: &str, fallback: &LoginFallback) -> String {
    let mut text = text.to_string();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    if !section_present(&text, "public_keys") {
        text.push_str("[public_keys]\n");
        text.push_str(&openssh(&fallback.public_key));
        text.push('\n');
    }
    if !section_present(&text, "certificates") {
        text.push_str("[certificates]\n");
        text.push_str(&openssh(&fallback.ca));
        text.push('\n');
    }
    if !section_present(&text, "passwords") {
        text.push_str("[passwords]\nalice = \"example-password\"\n");
    }
    text
}

struct ScannedLogin {
    passwords: Vec<(String, String)>,
    public_keys: Vec<PublicKey>,
    cas: Vec<PublicKey>,
}

/// Count the same lines the parser keeps: a section stays active until the
/// next header, and blank lines and `#` comments are ignored.
fn scan_login(text: &str) -> ScannedLogin {
    let mut section: Option<Section> = None;
    let mut scanned = ScannedLogin {
        passwords: Vec::new(),
        public_keys: Vec::new(),
        cas: Vec::new(),
    };
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = section_name(line) {
            section = match name {
                "public_keys" => Some(Section::PublicKeys),
                "certificates" => Some(Section::Certificates),
                "passwords" => Some(Section::Passwords),
                _ => None,
            };
            continue;
        }
        match section {
            Some(Section::PublicKeys) => {
                scanned
                    .public_keys
                    .push(PublicKey::from_openssh(line).unwrap());
            }
            Some(Section::Certificates) => {
                scanned.cas.push(PublicKey::from_openssh(line).unwrap());
            }
            Some(Section::Passwords) => {
                scanned.passwords.push(parse_password(line).unwrap());
            }
            Some(Section::EasyTier) | None => {}
        }
    }
    scanned
}

fn describe_scanned(scanned: &ScannedLogin) -> String {
    let mut parts = Vec::new();
    if !scanned.passwords.is_empty() {
        let users: Vec<_> = scanned
            .passwords
            .iter()
            .map(|(user, _)| user.as_str())
            .collect();
        parts.push(format!("password ({})", users.join(", ")));
    }
    if !scanned.public_keys.is_empty() {
        parts.push(format!("public key ({} keys)", scanned.public_keys.len()));
    }
    if !scanned.cas.is_empty() {
        parts.push(format!("certificate ({} CAs)", scanned.cas.len()));
    }
    parts.join(", ")
}

fn assert_loaded_login(original: &str, path: &Path, fallback: &LoginFallback) {
    let text = with_missing_sections(original, fallback);
    let parsed = parse_config(&text, path).unwrap();
    let config = &parsed.auth;
    assert!(config.any_method());
    let scanned = scan_login(&text);

    assert_eq!(config.passwords.len(), scanned.passwords.len());
    for (user, password) in &scanned.passwords {
        assert!(config.accepts_password(user, password));
    }
    assert_eq!(config.public_keys.len(), scanned.public_keys.len());
    for key in &scanned.public_keys {
        assert!(config.accepts_public_key(key));
    }
    assert_eq!(config.ca_fingerprints.len(), scanned.cas.len());
    for ca in &scanned.cas {
        let fingerprint = ca.fingerprint(HashAlg::Sha256);
        assert!(config.ca_fingerprints.contains(&fingerprint));
    }
    assert_eq!(config.describe(), describe_scanned(&scanned));

    if !section_present(original, "public_keys") {
        assert!(config.accepts_public_key(fallback.public_key.public_key()));
    }
    if !section_present(original, "certificates") {
        let fingerprint = fallback.ca.public_key().fingerprint(HashAlg::Sha256);
        assert!(config.ca_fingerprints.contains(&fingerprint));
    }
    if !section_present(original, "passwords") {
        assert!(config.accepts_password("alice", "example-password"));
    }

    assert_eq!(parsed.host.as_deref(), None);
    assert_eq!(parsed.port, Some(2222));
    assert_eq!(parsed.host_key.as_deref(), None);
}

#[test]
fn file_enables_only_valid_entries_and_keeps_them_independent() {
    let alice = ed25519();
    let ca = ed25519();
    let cert = user_cert(&alice, &ca, Some("alice"), false, false);
    let body = format!(
        "[public_keys]\n{}\n\n[certificates]\n{}\n\n[passwords]\nbob = \"secret with spaces\"\n",
        openssh(&alice),
        openssh(&ca)
    );
    let (_dir, path) = write_config(&body);
    let config = ServerConfig::from_file(&path).unwrap();
    assert!(config.accepts_password("bob", "secret with spaces"));
    assert!(!config.accepts_password("admin", "admpass"));
    assert!(config.accepts_public_key(alice.public_key()));
    assert!(!config.accepts_public_key(ed25519().public_key()));
    assert!(config.reject_certificate_reason("alice", &cert).is_none());
    assert!(config.reject_certificate_reason("bob", &cert).is_some());
    let another = user_cert(&ed25519(), &ca, Some("alice"), false, false);
    assert!(config
        .reject_certificate_reason("alice", &another)
        .is_none());
    let other_ca = ed25519();
    assert!(config
        .reject_certificate_reason(
            "alice",
            &user_cert(&alice, &other_ca, Some("alice"), false, false)
        )
        .is_some());
    assert!(config
        .reject_certificate_reason("alice", &user_cert(&alice, &ca, None, false, false))
        .is_some());
    assert!(config
        .reject_certificate_reason("alice", &user_cert(&alice, &ca, Some("alice"), true, false))
        .is_some());
    assert!(config
        .reject_certificate_reason("alice", &user_cert(&alice, &ca, Some("alice"), false, true))
        .is_some());
    assert!(config
        .reject_certificate_reason(
            "alice",
            &user_cert_validity(&alice, &ca, Some("alice"), false, false, 0, 1)
        )
        .is_some());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(config
        .reject_certificate_reason(
            "alice",
            &user_cert_validity(
                &alice,
                &ca,
                Some("alice"),
                false,
                false,
                now + 3600,
                u64::MAX
            )
        )
        .is_some());
    assert!(!config.certificate_allows_pty(&cert));
    let mut pty_builder =
        Builder::new_with_random_nonce(&mut rand::rng(), alice.public_key(), 0, u64::MAX).unwrap();
    pty_builder
        .cert_type(CertType::User)
        .unwrap()
        .key_id("pty-cert")
        .unwrap()
        .valid_principal("alice")
        .unwrap()
        .extension("permit-pty", "")
        .unwrap();
    let pty_cert = pty_builder.sign(&ca).unwrap();
    assert!(config.certificate_allows_pty(&pty_cert));
    assert_eq!(
        &*config.method_set(),
        &[MethodKind::Password, MethodKind::PublicKey]
    );
}

#[test]
fn sections_may_be_empty_commented_or_omitted() {
    let kept = ed25519();
    let skipped = ed25519();
    let ca = ed25519();
    let body = format!(
        "[public_keys]\n#{}\n{}\n\n[certificates]\n{}\n\n[passwords]\nalice = \"example-password\"\n",
        openssh(&skipped),
        openssh(&kept),
        openssh(&ca)
    );
    let (_dir, path) = write_config(&body);
    let config = ServerConfig::from_file(&path).unwrap();
    assert!(config.accepts_public_key(kept.public_key()));
    assert!(!config.accepts_public_key(skipped.public_key()));

    let (_dir, path) = write_config(&format!(
        "[public_keys]\n\n[certificates]\n{}\n\n[passwords]\nalice = \"example-password\"\n",
        openssh(&ca)
    ));
    let config = ServerConfig::from_file(&path).unwrap();
    assert!(!config.allows_public_key());
    assert!(config.allows_certificate());
    assert!(config.accepts_password("alice", "example-password"));

    let (_dir, path) = write_config(&format!(
        "[public_keys]\n{}\n\n[passwords]\nalice = \"example-password\"\n",
        openssh(&kept)
    ));
    let config = ServerConfig::from_file(&path).unwrap();
    assert!(!config.allows_certificate());
    assert!(config.accepts_public_key(kept.public_key()));
}

#[test]
fn each_login_section_advertises_only_its_method() {
    let key = ed25519();
    let ca = ed25519();
    let (_dir, path) = write_config(&format!("[public_keys]\n{}\n", openssh(&key)));
    assert_eq!(
        &*ServerConfig::from_file(&path).unwrap().method_set(),
        &[MethodKind::PublicKey]
    );

    let (_dir, path) = write_config(&format!("[certificates]\n{}\n", openssh(&ca)));
    assert_eq!(
        &*ServerConfig::from_file(&path).unwrap().method_set(),
        &[MethodKind::PublicKey]
    );

    assert_eq!(
        &*ServerConfig::with_password("alice", "secret").method_set(),
        &[MethodKind::Password]
    );
}

#[test]
fn malformed_lines_and_empty_file_fail() {
    let (_dir, path) = write_config("[public_keys]\nnot-a-key\n");
    assert!(ServerConfig::from_file(&path).is_err());
    let (_dir, path) = write_config("# nothing\n");
    assert!(ServerConfig::from_file(&path).is_err());
    let (_dir, path) = write_config("Example 1\n[passwords]\nalice = \"secret\"\n");
    assert!(ServerConfig::from_file(&path).is_err());
    let (_dir, path) = write_config("[trusted_user_ca_keys]\nssh-ed25519 AAAA\n");
    assert!(ServerConfig::from_file(&path).is_err());
    let error = config_error("[passwords]\nalice = \"secret\"\n[passwords]\n");
    assert!(error.contains("duplicate section [passwords]"), "{error}");
    assert!(parse_value("\"secret\"suffix\"").is_err());
    assert_eq!(parse_value("\"secret\"").unwrap(), "secret");
    assert_eq!(
        parse_value(r#""C:\keys\host_key""#).unwrap(),
        r"C:\keys\host_key"
    );
}

#[test]
fn startup_config_uses_explicit_path_or_existing_adjacent_file() {
    let root = TempDir(temp_dir());
    let executable = root.0.join("bin").join("sshd_standalone.exe");
    std::fs::create_dir_all(executable.parent().unwrap()).unwrap();
    let adjacent = adjacent_config_path(&executable).unwrap();
    std::fs::write(&adjacent, "[passwords]\nadjacent = secret\n").unwrap();

    let explicit = root.0.join("custom.conf");
    std::fs::write(&explicit, "[passwords]\nexplicit = secret\n").unwrap();

    let selected = load_config_from_paths(Some(&explicit), Some(&adjacent))
        .unwrap()
        .expect("explicit config should load");
    assert!(selected.auth.accepts_password("explicit", "secret"));
    assert!(!selected.auth.accepts_password("adjacent", "secret"));

    let selected = load_config_from_paths(None, Some(&adjacent))
        .unwrap()
        .expect("adjacent config should load");
    assert!(selected.auth.accepts_password("adjacent", "secret"));

    let missing = root.0.join("missing.conf");
    assert!(load_config_from_paths(None, Some(&missing))
        .unwrap()
        .is_none());
    assert!(load_config_from_paths(Some(&missing), Some(&adjacent)).is_err());
}

#[test]
fn server_settings_are_optional_and_paths_are_relative_to_the_config() {
    let (dir, path) = write_config(
        "port = \"2200\"\nhost = 127.0.0.1\nhost-key = \"keys/host_key\"\n\n[passwords]\nalice = \"secret\"\n",
    );
    let parsed = ParsedConfig::from_file(&path).unwrap();
    assert_eq!(parsed.host.as_deref(), Some("127.0.0.1"));
    assert_eq!(parsed.port, Some(2200));
    assert_eq!(
        parsed.host_key.as_deref(),
        Some(dir.0.join("keys").join("host_key").as_path())
    );

    let (_dir, path) = write_config("[passwords]\nalice = \"secret\"\n");
    let parsed = ParsedConfig::from_file(&path).unwrap();
    assert_eq!(parsed.host.as_deref(), None);
    assert_eq!(parsed.port, None);
    assert_eq!(parsed.host_key.as_deref(), None);

    let (_dir, path) = write_config("port = nope\n[passwords]\nalice = \"secret\"\n");
    assert!(ParsedConfig::from_file(&path).is_err());
    let (_dir, path) = write_config("host = \"\"\n[passwords]\nalice = \"secret\"\n");
    assert!(ParsedConfig::from_file(&path).is_err());
    let error =
        config_error("host = \"127.0.0.1\"\nhost = \"10.0.0.1\"\n[passwords]\nalice = \"s\"\n");
    assert!(
        error.contains("duplicate host \"127.0.0.1\" and \"10.0.0.1\""),
        "{error}"
    );

    let error = config_error("port = 2200\nport = \"2201\"\n[passwords]\nalice = \"s\"\n");
    assert!(
        error.contains("duplicate port 2200 and \"2201\""),
        "{error}"
    );

    let error = config_error(
        "host-key = \"keys/one\"\nhost-key = \"keys/two\"\n[passwords]\nalice = \"s\"\n",
    );
    assert!(error.contains("duplicate host-key"), "{error}");
    assert!(error.contains("keys") && error.contains("two"), "{error}");

    let error = config_error("[passwords]\nalice = \"one\"\nalice = \"two\"\n");
    assert!(
        error.contains("duplicate password user \"alice\""),
        "{error}"
    );
    assert!(!error.contains("one") && !error.contains("two"), "{error}");

    let error = config_error("[passwords]\nalice = \"unterminated\n");
    assert!(
        error.contains("invalid quoted value") || error.contains("invalid password entry"),
        "{error}"
    );
    let error = config_error("port = \"2222\n[passwords]\nalice = secret\n");
    assert!(error.contains("invalid quoted value"), "{error}");
    let error = config_error("[passwords]\nalice = \"secret\"suffix\"\n");
    assert!(error.contains("invalid password entry"), "{error}");
    assert_eq!(
        parse_password("alice = \"quote: \\\"\"").unwrap().1,
        "quote: \""
    );

    let (_dir, path) = write_config("[passwords]\nalice = \"secret\"\nport = 2201\n");
    let parsed = ParsedConfig::from_file(&path).unwrap();
    assert_eq!(parsed.port, None);
    assert!(parsed.auth.accepts_password("alice", "secret"));
    assert!(parsed.auth.accepts_password("port", "2201"));

    let absolute = dir.0.join("absolute-host-key");
    let (dir, path) = write_config(&format!(
        "host-key = \"{}\"\n[passwords]\nalice = \"secret\"\n",
        absolute.display()
    ));
    let parsed = ParsedConfig::from_file(&path).unwrap();
    assert_eq!(parsed.host_key.as_deref(), Some(absolute.as_path()));
    drop(dir);
}

#[test]
fn example_config_enables_password_key_and_certificate() {
    // Content is compiled in so the test can run where the source tree is
    // absent. The path is only the base for relative settings.
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/server.conf");
    let example = include_str!("../examples/server.conf").to_string();
    let fallback = LoginFallback {
        public_key: ed25519(),
        ca: ed25519(),
    };
    assert_loaded_login(&example, &path, &fallback);

    for name in ["public_keys", "certificates", "passwords"] {
        let stripped = strip_section(&example, name);
        assert!(!section_present(&stripped, name), "{name}");
        assert_loaded_login(&stripped, &path, &fallback);
    }

    let mut bare = example;
    for name in ["public_keys", "certificates", "passwords"] {
        bare = strip_section(&bare, name);
    }
    assert_loaded_login(&bare, &path, &fallback);
}

#[test]
fn no_config_uses_cli_overrides_and_built_in_defaults() {
    let CliCommand::Run(empty) = parse_cli(std::iter::empty::<&str>()).unwrap() else {
        panic!("help");
    };
    let (listen, config, mesh) = resolve_startup(&empty, None).unwrap();
    assert!(!mesh.is_active());
    assert_eq!(listen.hosts, vec!["0.0.0.0", "::"]);
    assert_eq!(listen.port, 2222);
    assert_eq!(listen.host_key, None);
    assert!(config.accepts_password("admin", "admpass"));

    let CliCommand::Run(cli_overrides) = parse_cli([
        "--host",
        "10.0.0.8",
        "--port",
        "22",
        "--user",
        "bob",
        "--password",
        "s",
        "--host-key",
        "cli-key",
    ])
    .unwrap() else {
        panic!("help");
    };
    let (listen, config, _) = resolve_startup(&cli_overrides, None).unwrap();
    assert_eq!(listen.hosts, vec!["10.0.0.8"]);
    assert_eq!(listen.port, 22);
    assert_eq!(listen.host_key.as_deref(), Some(Path::new("cli-key")));
    assert!(config.accepts_password("bob", "s"));
}

#[test]
fn config_file_merges_listen_fields_but_owns_authentication() {
    let CliCommand::Run(cli_with_bad_port) = parse_cli([
        "--host",
        "10.0.0.8",
        "--port",
        "not-a-port",
        "--user",
        "bob",
        "--password",
        "s",
        "--host-key",
        "cli-key",
        "--config",
        "server.conf",
    ])
    .unwrap() else {
        panic!("help");
    };
    let (dir, file_config_path) = write_config(
        "host = \"127.0.0.1\"\nport = 2200\nhost-key = \"keys/host_key\"\n[passwords]\nalice = \"secret\"\n",
    );
    let file = ParsedConfig::from_file(&file_config_path).unwrap();
    let (listen, config, _) = resolve_startup(&cli_with_bad_port, Some(file)).unwrap();
    assert_eq!(listen.hosts, vec!["127.0.0.1"]);
    assert_eq!(listen.port, 2200);
    assert_eq!(
        listen.host_key.as_deref(),
        Some(dir.0.join("keys").join("host_key").as_path())
    );
    assert!(config.accepts_password("alice", "secret"));
    assert!(!config.accepts_password("bob", "s"));
    assert!(resolve_startup(&cli_with_bad_port, None).is_err());

    let CliCommand::Run(cli_overrides) = parse_cli([
        "--host",
        "10.0.0.8",
        "--port",
        "22",
        "--user",
        "bob",
        "--password",
        "s",
        "--host-key",
        "cli-key",
    ])
    .unwrap() else {
        panic!("help");
    };

    // Missing listen fields fall back to CLI values, but credentials in the
    // file remain the only password logins when a config is loaded.
    let (_listen_fallback_dir, listen_fallback_path) =
        write_config("[passwords]\nalice = \"secret\"\n");
    let file = ParsedConfig::from_file(&listen_fallback_path).unwrap();
    let (listen, config, _) = resolve_startup(&cli_overrides, Some(file)).unwrap();
    assert_eq!(listen.hosts, vec!["10.0.0.8"]);
    assert_eq!(listen.port, 22);
    assert_eq!(listen.host_key.as_deref(), Some(Path::new("cli-key")));
    assert!(config.accepts_password("alice", "secret"));
    assert!(!config.accepts_password("bob", "s"));

    // When the file omits `port`, an invalid CLI `--port` is still validated.
    let file = ParsedConfig::from_file(&listen_fallback_path).unwrap();
    assert!(resolve_startup(&cli_with_bad_port, Some(file)).is_err());

    // CLI password credentials do not add password auth to a key-only file.
    let key = ed25519();
    let (_key_only_dir, key_only_path) =
        write_config(&format!("[public_keys]\n{}\n", openssh(&key)));
    let file = ParsedConfig::from_file(&key_only_path).unwrap();
    let (_, config, _) = resolve_startup(&cli_overrides, Some(file)).unwrap();
    assert!(config.accepts_public_key(key.public_key()));
    assert!(!config.accepts_password("bob", "s"));
}

#[test]
fn cli_validation_rejects_malformed_flags_and_defers_port_check() {
    assert!(matches!(parse_cli(["-h"]), Ok(CliCommand::Help)));
    assert!(parse_cli(["--port"]).is_err());
    assert!(parse_cli(["--port", "nope"]).is_ok());
    assert!(parse_cli(["--host", "--port"]).is_err());
    assert!(parse_cli(["--port", "1", "--port", "2"]).is_err());
    assert!(parse_cli(["--wat"]).is_err());
    assert!(parse_cli(["--host", ""]).is_err());
    assert!(matches!(
        parse_cli(["--port=2222", "--host=127.0.0.1"]),
        Ok(CliCommand::Run(_))
    ));
}

#[test]
fn bom_and_inline_comments_are_supported() {
    let raw = "\u{FEFF}port = 2200 # custom port\n[passwords] # users\nalice = \"s#cret\" # inline comment\n";
    let parsed = parse_config(raw, Path::new("server.conf")).unwrap();
    assert_eq!(parsed.port, Some(2200));
    assert!(parsed.auth.accepts_password("alice", "s#cret"));
    assert!(!parsed.auth.accepts_password("alice", "wrong"));
}

#[test]
fn easytier_cli_enables_mesh_and_keeps_dual_stack_listen_defaults() {
    let CliCommand::Run(cli) = parse_cli([
        "--et-network",
        "mynet",
        "--et-secret",
        "sec",
        "--et-peer",
        "tcp://1.2.3.4:11010",
        "--et-peer",
        "udp://5.6.7.8:11010",
        "--et-ip",
        "10.144.144.2/24",
    ])
    .unwrap() else {
        panic!("help");
    };
    let (listen, _, mesh) = resolve_startup(&cli, None).unwrap();
    assert!(mesh.is_active());
    assert!(mesh.no_tun);
    assert_eq!(mesh.network_name.as_deref(), Some("mynet"));
    assert_eq!(mesh.network_secret.as_deref(), Some("sec"));
    assert_eq!(mesh.ipv4.as_deref(), Some("10.144.144.2/24"));
    assert_eq!(
        mesh.peers,
        vec!["tcp://1.2.3.4:11010", "udp://5.6.7.8:11010"]
    );
    assert_eq!(listen.hosts, vec!["0.0.0.0", "::"]);

    // Explicit --et-tun succeeds when TUN support is compiled in (Linux/macOS),
    // and fails fast on platforms without TUN support (Windows/Android/iOS).
    let CliCommand::Run(cli_tun) = parse_cli(["--et-network", "mynet", "--et-tun"]).unwrap() else {
        panic!("help");
    };
    let tun_res = resolve_startup(&cli_tun, None);
    if crate::mesh::HAS_TUN_SUPPORT {
        let (_, _, mesh_tun) = tun_res.unwrap();
        assert!(!mesh_tun.no_tun);
    } else {
        assert!(tun_res.is_err());
    }

    // --et-dhcp without --et-network or --et-config is rejected.
    let CliCommand::Run(cli_dhcp_only) = parse_cli(["--et-dhcp"]).unwrap() else {
        panic!("help");
    };
    assert!(resolve_startup(&cli_dhcp_only, None).is_err());
}

#[test]
fn easytier_config_section_parses_and_resolves_relative_config_path() {
    let (dir, config_path) = write_config(
        "[passwords]\nalice = \"secret\"\n[easytier]\nconfig = \"et.toml\"\nnetwork = \"demo\"\npeer = \"tcp://127.0.0.1:11010\"\nno-tun = true\n",
    );
    let parsed = ParsedConfig::from_file(&config_path).unwrap();
    assert!(parsed.mesh.is_active());
    assert_eq!(
        parsed.mesh.config_file.as_deref(),
        Some(dir.0.join("et.toml").as_path())
    );
    assert_eq!(parsed.mesh.network_name.as_deref(), Some("demo"));
    assert_eq!(parsed.mesh.peers, vec!["tcp://127.0.0.1:11010"]);
    assert!(parsed.mesh.no_tun);

    let CliCommand::Run(empty) = parse_cli(std::iter::empty::<&str>()).unwrap() else {
        panic!("help");
    };
    let (listen, _, mesh) = resolve_startup(&empty, Some(parsed)).unwrap();
    assert!(mesh.is_active());
    assert_eq!(listen.hosts, vec!["0.0.0.0", "::"]);
}

#[test]
fn easytier_enabled_false_disables_mesh_and_keeps_default_listen() {
    let (_dir, config_path) = write_config(
        "[passwords]\nalice = \"secret\"\n[easytier]\nnetwork = \"demo\"\nip = \"10.144.144.1/24\"\npeer = \"tcp://127.0.0.1:11010\"\ndhcp = true\nenabled = false\n",
    );
    let parsed = ParsedConfig::from_file(&config_path).unwrap();
    assert!(!parsed.mesh.is_active());

    let CliCommand::Run(empty) = parse_cli(std::iter::empty::<&str>()).unwrap() else {
        panic!("help");
    };
    let (listen, _, mesh) = resolve_startup(&empty, Some(parsed)).unwrap();
    assert!(!mesh.is_active());
    assert_eq!(listen.hosts, vec!["0.0.0.0", "::"]);
}
