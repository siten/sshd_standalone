use anyhow::{bail, Context as _, Result};
use easytier::common::config::{ConfigLoader as _, NetworkIdentity, TomlConfigLoader};
use easytier::common::global_ctx::GlobalCtxEvent;
use easytier::instance::instance::Instance;
use easytier::proto::api::instance::PeerConnInfo;
use tokio::sync::broadcast::error::RecvError;
use tokio::task::JoinHandle;

use super::MeshConfig;

pub const HAS_TUN_SUPPORT: bool = !cfg!(any(
    target_os = "windows",
    target_os = "android",
    target_os = "ios"
));

pub struct AdapterHandle {
    instance: Option<Instance>,
    event_task: Option<JoinHandle<()>>,
    virtual_ip: Option<String>,
}

impl AdapterHandle {
    pub fn virtual_ip(&self) -> Option<&str> {
        self.virtual_ip.as_deref()
    }

    pub async fn shutdown(mut self) {
        if let Some(task) = self.event_task.take() {
            task.abort();
        }
        if let Some(mut instance) = self.instance.take() {
            instance.clear_resources().await;
            drop(instance);
        }
    }
}

impl Drop for AdapterHandle {
    fn drop(&mut self) {
        if let Some(task) = self.event_task.take() {
            task.abort();
        }
        self.instance.take();
    }
}

fn format_tunnel(info: &PeerConnInfo) -> String {
    match &info.tunnel {
        Some(tunnel) => {
            let remote = tunnel
                .resolved_remote_addr
                .as_ref()
                .or(tunnel.remote_addr.as_ref())
                .map(|u| u.url.as_str())
                .filter(|u| !u.is_empty())
                .unwrap_or("unknown");
            format!("{}, {remote}", tunnel.tunnel_type)
        }
        None => "unknown".to_string(),
    }
}

fn log_mesh_event(event: &GlobalCtxEvent) {
    match event {
        GlobalCtxEvent::PeerAdded(id) => log::info!("[mesh] peer added: {id}"),
        GlobalCtxEvent::PeerRemoved(id) => log::info!("[mesh] peer removed: {id}"),
        GlobalCtxEvent::PeerConnAdded(info) => {
            log::info!(
                "[mesh] peer {} connected ({})",
                info.peer_id,
                format_tunnel(info)
            );
        }
        GlobalCtxEvent::PeerConnRemoved(info) => {
            log::info!(
                "[mesh] peer {} disconnected ({})",
                info.peer_id,
                format_tunnel(info)
            );
        }
        GlobalCtxEvent::DhcpIpv4Changed(old, new) => {
            let old = old.map_or_else(|| "none".to_string(), |ip| ip.to_string());
            let new = new.map_or_else(|| "none".to_string(), |ip| ip.to_string());
            log::info!("[mesh] dhcp ipv4 changed: {old} -> {new}");
        }
        GlobalCtxEvent::DhcpIpv4Conflicted(ip) => {
            let ip = ip.map_or_else(|| "unknown".to_string(), |ip| ip.to_string());
            log::warn!("[mesh] dhcp ipv4 conflicted: {ip}");
        }
        GlobalCtxEvent::ListenerAddFailed(url, err) => {
            log::warn!("[mesh] listener failed ({url}): {err}");
        }
        GlobalCtxEvent::ConnectError(dst, ip_ver, err) => {
            log::warn!("[mesh] connect error ({dst}, {ip_ver}): {err}");
        }
        GlobalCtxEvent::TunDeviceError(err) => {
            log::warn!("[mesh] tun device error: {err}");
        }
        _ => {}
    }
}

fn build_toml_config(config: &MeshConfig) -> Result<TomlConfigLoader> {
    let cfg = match config.config_file.as_deref() {
        Some(path) => {
            let text = std::fs::read_to_string(path).with_context(|| {
                format!("failed to read EasyTier config '{}'", path.display())
            })?;
            TomlConfigLoader::new_from_str(&text).with_context(|| {
                format!("failed to parse EasyTier config '{}'", path.display())
            })?
        }
        None => TomlConfigLoader::default(),
    };

    if config.network_name.is_some() || config.network_secret.is_some() {
        let current = cfg.get_network_identity();
        let name = config
            .network_name
            .clone()
            .unwrap_or(current.network_name);
        let secret = config
            .network_secret
            .clone()
            .or(current.network_secret)
            .unwrap_or_default();
        cfg.set_network_identity(NetworkIdentity::new(name, secret));
    }

    if let Some(hostname) = &config.hostname {
        cfg.set_hostname(Some(hostname.clone()));
    }

    if config.config_file.is_none() && config.network_name.is_none() {
        bail!(
            "EasyTier requires either a network name (--et-network / [easytier].network) or a config file (--et-config / [easytier].config)"
        );
    }

    if let Some(ipv4) = &config.ipv4 {
        let snippet = format!("ipv4 = {:?}", ipv4);
        let parsed = TomlConfigLoader::new_from_str(&snippet)
            .with_context(|| format!("invalid EasyTier IPv4 '{ipv4}'"))?;
        let parsed_ip = parsed
            .get_ipv4()
            .with_context(|| format!("invalid EasyTier IPv4 '{ipv4}'"))?;
        cfg.set_ipv4(Some(parsed_ip));
    }

    if config.dhcp {
        cfg.set_dhcp(true);
    }

    if !config.peers.is_empty() {
        let mut snippet = String::new();
        for peer in &config.peers {
            snippet.push_str(&format!("[[peer]]\nuri = {:?}\n", peer));
        }
        let parsed = TomlConfigLoader::new_from_str(&snippet)
            .context("invalid EasyTier peer URI")?;
        let parsed_peers = parsed.get_peers();
        if parsed_peers.len() != config.peers.len() {
            bail!("invalid EasyTier peer URI in {:?}", config.peers);
        }
        let mut peers = cfg.get_peers();
        peers.extend(parsed_peers);
        cfg.set_peers(peers);
    }

    let mut flags = cfg.get_flags();
    flags.no_tun = if HAS_TUN_SUPPORT { config.no_tun } else { true };
    cfg.set_flags(flags);

    Ok(cfg)
}

pub async fn start(config: &MeshConfig) -> Result<AdapterHandle> {
    let cfg = build_toml_config(config)?;
    let virtual_ip = cfg.get_ipv4().map(|ip| ip.to_string());
    let mut instance = Instance::new(cfg);

    let mut rx = instance.get_global_ctx().subscribe();
    let event_task = tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(event) => log_mesh_event(&event),
                Err(RecvError::Lagged(skipped)) => {
                    log::warn!("[mesh] event stream lagged; skipped {skipped} events");
                }
                Err(RecvError::Closed) => break,
            }
        }
    });

    if let Err(err) = instance.run().await {
        event_task.abort();
        return Err(anyhow::anyhow!("failed to start embedded EasyTier: {err:?}"));
    }

    Ok(AdapterHandle {
        instance: Some(instance),
        event_task: Some(event_task),
        virtual_ip,
    })
}

#[cfg(test)]
mod tests {
    use super::{build_toml_config, MeshConfig};
    use easytier::common::config::ConfigLoader as _;

    #[test]
    fn invalid_ipv4_is_rejected_instead_of_silently_dropped() {
        let cfg = MeshConfig {
            network_name: Some("mynet".to_string()),
            ipv4: Some("not-an-ip".to_string()),
            ..MeshConfig::default()
        };
        assert!(build_toml_config(&cfg).is_err());
    }

    #[test]
    fn active_mesh_requires_network_name_or_config_file() {
        let cfg = MeshConfig {
            dhcp: true,
            ..MeshConfig::default()
        };
        assert!(build_toml_config(&cfg).is_err());
    }

    #[test]
    fn invalid_peer_uri_is_rejected() {
        let cfg = MeshConfig {
            network_name: Some("mynet".to_string()),
            peers: vec!["not a valid uri".to_string()],
            ..MeshConfig::default()
        };
        assert!(build_toml_config(&cfg).is_err());
    }

    #[test]
    fn valid_config_handles_no_tun_according_to_platform_tun_support() {
        let cfg = MeshConfig {
            network_name: Some("mynet".to_string()),
            ipv4: Some("10.144.144.2/24".to_string()),
            no_tun: false,
            ..MeshConfig::default()
        };
        let loaded = build_toml_config(&cfg).unwrap();
        assert_eq!(
            loaded.get_ipv4().map(|ip| ip.to_string()),
            Some("10.144.144.2/24".to_string())
        );
        assert_eq!(loaded.get_flags().no_tun, !super::HAS_TUN_SUPPORT);
    }
}
