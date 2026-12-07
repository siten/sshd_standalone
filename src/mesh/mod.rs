//! Optional embedded EasyTier mesh networking support.

use std::fmt;
use std::path::PathBuf;

#[cfg(feature = "embed-easytier")]
mod easytier_adapter;
#[cfg(not(feature = "embed-easytier"))]
mod noop;

/// Whether EasyTier is compiled with TUN device support.
#[cfg(feature = "embed-easytier")]
pub const HAS_TUN_SUPPORT: bool = easytier_adapter::HAS_TUN_SUPPORT;
#[cfg(not(feature = "embed-easytier"))]
pub const HAS_TUN_SUPPORT: bool = false;

/// Provider-agnostic mesh networking configuration derived from CLI and `server.conf`.
#[derive(Clone, PartialEq, Eq)]
pub struct MeshConfig {
    /// Explicit `[easytier].enabled` override (`Some(false)` always disables mesh).
    pub enabled: Option<bool>,
    pub config_file: Option<PathBuf>,
    pub network_name: Option<String>,
    pub network_secret: Option<String>,
    pub ipv4: Option<String>,
    pub dhcp: bool,
    pub hostname: Option<String>,
    pub peers: Vec<String>,
    /// Default `true`: run purely in user space without creating a TUN interface.
    pub no_tun: bool,
}

impl fmt::Debug for MeshConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeshConfig")
            .field("enabled", &self.enabled)
            .field("config_file", &self.config_file)
            .field("network_name", &self.network_name)
            .field(
                "network_secret",
                &self.network_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("ipv4", &self.ipv4)
            .field("dhcp", &self.dhcp)
            .field("hostname", &self.hostname)
            .field("peers", &self.peers)
            .field("no_tun", &self.no_tun)
            .finish()
    }
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            enabled: None,
            config_file: None,
            network_name: None,
            network_secret: None,
            ipv4: None,
            dhcp: false,
            hostname: None,
            peers: Vec::new(),
            no_tun: true,
        }
    }
}

impl MeshConfig {
    /// Returns `true` when mesh should be started (`enabled = false` always disables it).
    pub fn is_active(&self) -> bool {
        match self.enabled {
            Some(false) => false,
            Some(true) => true,
            None => {
                self.config_file.is_some()
                    || self.network_name.is_some()
                    || self.ipv4.is_some()
                    || self.dhcp
                    || !self.peers.is_empty()
            }
        }
    }
}

/// Handle to a running embedded mesh instance. Call `shutdown().await` before
/// dropping the Tokio runtime to clear peer resources cleanly.
pub struct MeshHandle {
    #[cfg(feature = "embed-easytier")]
    inner: easytier_adapter::AdapterHandle,
    #[cfg(not(feature = "embed-easytier"))]
    _inner: noop::NoopHandle,
}

impl MeshHandle {
    /// Returns the configured/assigned virtual IPv4 address if known at startup.
    pub fn virtual_ip(&self) -> Option<&str> {
        #[cfg(feature = "embed-easytier")]
        {
            self.inner.virtual_ip()
        }
        #[cfg(not(feature = "embed-easytier"))]
        {
            None
        }
    }

    /// Gracefully shut down the embedded mesh instance.
    pub async fn shutdown(self) {
        #[cfg(feature = "embed-easytier")]
        {
            self.inner.shutdown().await;
        }
        #[cfg(not(feature = "embed-easytier"))]
        {
            let _ = self;
        }
    }
}

/// Start the embedded mesh instance using the provided configuration.
pub async fn start_mesh(config: &MeshConfig) -> anyhow::Result<MeshHandle> {
    #[cfg(feature = "embed-easytier")]
    {
        let inner = easytier_adapter::start(config).await?;
        Ok(MeshHandle { inner })
    }
    #[cfg(not(feature = "embed-easytier"))]
    {
        let _inner = noop::start(config)?;
        Ok(MeshHandle { _inner })
    }
}
