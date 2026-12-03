//! Ed25519 host key persistence with fallback to an in-memory key.

use std::path::{Path, PathBuf};

fn executable_host_key_path() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()?
        .parent()
        .map(|directory| directory.join("host_key"))
}

fn displayable_path(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(path)
        }
    })
}

fn create_host_key_file(path: &Path) -> anyhow::Result<russh::keys::PrivateKey> {
    use russh::keys::ssh_key::LineEnding;

    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)?;
    }

    let key = russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)?;
    key.write_openssh_file(path, LineEnding::LF)
        .map_err(|e| anyhow::anyhow!("failed to write host key '{}': {e}", path.display()))?;

    // Best-effort: tighten permissions on Unix (ignored on Windows).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(key)
}

fn open_or_create_host_key(path: &Path) -> anyhow::Result<russh::keys::PrivateKey> {
    if path.exists() {
        return russh::keys::load_secret_key(path, None).map_err(|error| {
            anyhow::anyhow!("could not load host key '{}': {error}", path.display())
        });
    }

    create_host_key_file(path).map_err(|error| {
        anyhow::anyhow!("cannot persist host key at '{}': {error}", path.display())
    })
}

/// Load or create one Ed25519 host key.
///
/// An explicitly requested path must load or be created; it never silently
/// falls back to a different identity. Without an explicit path, try
/// `host_key` beside the executable and fall back to an in-memory key if
/// that location is unavailable.
pub fn load_or_create_host_key(
    requested: Option<&Path>,
) -> anyhow::Result<(russh::keys::PrivateKey, Option<PathBuf>)> {
    if let Some(path) = requested {
        let key = open_or_create_host_key(path)?;
        return Ok((key, Some(displayable_path(path))));
    }

    if let Some(path) = executable_host_key_path() {
        if path.exists() {
            let key = open_or_create_host_key(&path)?;
            return Ok((key, Some(displayable_path(&path))));
        }
        match open_or_create_host_key(&path) {
            Ok(key) => return Ok((key, Some(displayable_path(&path)))),
            Err(error) => log::warn!("{error}; falling back to ephemeral host key"),
        }
    }

    log::warn!("host key is not persistent; using a new in-memory key for this run");
    let key = russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)?;
    Ok((key, None))
}

#[cfg(test)]
mod tests {
    use super::load_or_create_host_key;
    use russh::keys::HashAlg;

    #[test]
    fn explicit_host_key_creates_and_reloads_same_identity() {
        let dir = std::env::temp_dir().join(format!(
            "sshd_host_key_test_{}_{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let key_path = dir.join("host_key");

        let (created, created_path) = load_or_create_host_key(Some(&key_path)).unwrap();
        assert!(created_path.is_some());
        let (reloaded, _) = load_or_create_host_key(Some(&key_path)).unwrap();
        assert_eq!(
            created.public_key().fingerprint(HashAlg::Sha256),
            reloaded.public_key().fingerprint(HashAlg::Sha256)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn explicit_corrupt_host_key_errors_without_fallback() {
        let dir = std::env::temp_dir().join(format!(
            "sshd_bad_host_key_test_{}_{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("host_key");
        std::fs::write(&key_path, "not a valid openssh private key\n").unwrap();

        assert!(load_or_create_host_key(Some(&key_path)).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
