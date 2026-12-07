use anyhow::bail;

use super::MeshConfig;

pub struct NoopHandle;

pub fn start(config: &MeshConfig) -> anyhow::Result<NoopHandle> {
    if config.is_active() {
        bail!(
            "EasyTier support is not compiled into this binary; rebuild with `--features embed-easytier`"
        );
    }
    Ok(NoopHandle)
}
