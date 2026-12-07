//! A small SSH server built on [`russh`] (0.65) that supports:
//!   * password, public key, and OpenSSH user-certificate authentication,
//!   * interactive shell (`ssh user@host`),
//!   * remote command execution (`ssh user@host -p 2222 <command>`),
//!   * SCP upload/download including recursive (`scp`, `scp -r`).
//!
//! Usage:
//!   cargo run -- [--port 2222] [--user admin] [--password admpass] [--config server.conf]
//!
//! Without `--config`, a `server.conf` beside the executable is loaded when
//! present. Otherwise the server uses password login and defaults to dual-stack
//! 0.0.0.0 and :: (port 2222), user "admin", password "admpass". A loaded config file
//! overrides listen fields it sets; omitted listen fields fall back to CLI and
//! then defaults. Authentication is file-only, so `--user` and `--password` are
//! ignored whenever a config is loaded. `--config` explicitly selects the file.

mod host_key;
mod mesh;
mod scp;
mod server_config;
mod session;
mod sftp;
mod ssh;

#[cfg(test)]
mod session_tests;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use russh::server::Server as _;
use server_config::{load_startup_config, parse_cli, resolve_startup, CliCommand, HELP};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

fn display_host(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v4) if v4.is_unspecified() => "127.0.0.1".to_string(),
        std::net::IpAddr::V4(v4) => v4.to_string(),
        std::net::IpAddr::V6(v6) if v6.is_unspecified() => "[::1]".to_string(),
        std::net::IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

fn bind_socket(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        // Keep IPv4 and IPv6 listeners independent across Linux, macOS, and Windows.
        socket.set_only_v6(true)?;
    }
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener)
}

pub(crate) async fn bind_listeners(
    hosts: &[String],
    port: u16,
) -> anyhow::Result<Vec<TcpListener>> {
    let mut addrs = Vec::new();
    for host in hosts {
        let host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        let resolved = tokio::net::lookup_host((host, port))
            .await
            .with_context(|| format!("failed to resolve listen address {host}:{port}"))?;
        for addr in resolved {
            if !addrs.contains(&addr) {
                addrs.push(addr);
            }
        }
    }
    if addrs.is_empty() {
        anyhow::bail!("no listen addresses resolved for port {port}");
    }

    let mut listeners = Vec::with_capacity(addrs.len());
    let mut failures = Vec::new();
    for addr in addrs {
        match bind_socket(addr) {
            Ok(listener) => listeners.push(listener),
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                return Err(err).with_context(|| format!("failed to bind {addr}"));
            }
            Err(err) => failures.push((addr, err)),
        }
    }

    if listeners.is_empty() {
        let (addr, err) = failures.into_iter().next().expect("checked non-empty");
        return Err(err).with_context(|| format!("failed to bind {addr}"));
    }

    for (addr, err) in failures {
        log::warn!("Skipping {addr}: {err}");
    }
    Ok(listeners)
}

pub(crate) async fn run_listeners(
    server: ssh::SshServer,
    config: Arc<russh::server::Config>,
    listeners: Vec<TcpListener>,
) -> anyhow::Result<()> {
    let mut join_set = JoinSet::new();
    for listener in listeners {
        let addr = listener
            .local_addr()
            .map(|addr| addr.to_string())
            .unwrap_or_else(|_| "<unknown>".to_string());
        let mut server = server.clone();
        let config = Arc::clone(&config);
        join_set.spawn(async move {
            loop {
                match server.run_on_socket(Arc::clone(&config), &listener).await {
                    Ok(()) => return (addr, Ok(())),
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                                | std::io::ErrorKind::Interrupted
                                | std::io::ErrorKind::WouldBlock
                        ) =>
                    {
                        log::warn!("Transient accept error on {addr}: {err}");
                    }
                    Err(err) => return (addr, Err(err)),
                }
            }
        });
    }
    let mut any_ok = false;
    let mut last_error: Option<anyhow::Error> = None;
    while let Some(result) = join_set.join_next().await {
        match result {
            Ok((_, Ok(()))) => any_ok = true,
            Ok((addr, Err(err))) => {
                log::error!("Listener on {addr} stopped with error: {err}");
                last_error = Some(anyhow::Error::new(err).context(format!("listener on {addr}")));
            }
            Err(err) => {
                log::error!("Listener task panicked: {err}");
                last_error = Some(err.into());
            }
        }
    }
    if !any_ok {
        if let Some(err) = last_error {
            return Err(err);
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("info,easytier=warn,quinn=warn,tracing=warn"),
    )
    .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let cli = match parse_cli(args.iter().map(String::as_str)) {
        Ok(CliCommand::Help) => {
            println!("{HELP}");
            return Ok(());
        }
        Ok(CliCommand::Run(cli)) => cli,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };

    let file = load_startup_config(cli.config.as_deref())?;
    let (listen, auth, mesh_cfg) = match resolve_startup(&cli, file) {
        Ok(startup) => startup,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };

    let (host_key, host_key_path) = host_key::load_or_create_host_key(listen.host_key.as_deref())?;
    if let Some(path) = host_key_path {
        println!("SSH host key file: {}", path.display());
    } else {
        println!(
            "SSH host key: ephemeral (not persisted; clients will see a new key after restart)"
        );
        log::warn!("using ephemeral SSH host key; host identity changes after restart");
    }

    let russh_config = russh::server::Config {
        inactivity_timeout: Some(Duration::from_secs(3600)),
        auth_rejection_time: Duration::from_secs(2),
        auth_rejection_time_initial: Some(Duration::from_secs(0)),
        nodelay: true,
        keys: vec![host_key],
        ..Default::default()
    };

    let server = ssh::SshServer {
        config: Arc::new(auth),
    };

    let listeners = bind_listeners(&listen.hosts, listen.port).await?;
    let local_addrs: Vec<SocketAddr> = listeners
        .iter()
        .map(TcpListener::local_addr)
        .collect::<std::io::Result<Vec<_>>>()?;

    let mesh_handle = if mesh_cfg.is_active() {
        let handle = mesh::start_mesh(&mesh_cfg).await?;
        if let Some(vip) = handle.virtual_ip() {
            log::info!(
                "Embedded EasyTier started (no_tun={}, virtual_ip={vip})",
                mesh_cfg.no_tun
            );
        } else {
            log::info!(
                "Embedded EasyTier started (no_tun={})",
                mesh_cfg.no_tun
            );
        }
        Some(handle)
    } else {
        None
    };
    let listening = local_addrs
        .iter()
        .map(SocketAddr::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    log::info!("SSH server listening on {listening}");
    log::info!("Login methods: {}", server.config.describe());

    let mut display_targets = Vec::new();
    for addr in &local_addrs {
        let target = (display_host(addr.ip()), addr.port());
        if !display_targets.contains(&target) {
            display_targets.push(target);
        }
    }
    for user in server.config.password_users() {
        for (host, port) in &display_targets {
            log::info!("Password login: ssh {user}@{host} -p {port}");
        }
    }

    let run_result = tokio::select! {
        res = run_listeners(server, Arc::new(russh_config), listeners) => res,
        signal = tokio::signal::ctrl_c() => {
            if let Err(err) = signal {
                log::warn!("Failed to listen for Ctrl+C: {err}");
            } else {
                log::info!("Received shutdown signal; stopping SSH server");
            }
            Ok(())
        }
    };
    if let Some(handle) = mesh_handle {
        handle.shutdown().await;
    }
    run_result
}

#[cfg(test)]
mod tests {
    use super::display_host;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn display_host_formats_unspecified_and_brackets_ipv6() {
        assert_eq!(display_host(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), "127.0.0.1");
        assert_eq!(
            display_host(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8))),
            "10.0.0.8"
        );
        assert_eq!(display_host(IpAddr::V6(Ipv6Addr::UNSPECIFIED)), "[::1]");
        assert_eq!(display_host(IpAddr::V6(Ipv6Addr::LOCALHOST)), "[::1]");
        assert_eq!(
            display_host("2001:db8::1".parse().unwrap()),
            "[2001:db8::1]"
        );
    }
}
