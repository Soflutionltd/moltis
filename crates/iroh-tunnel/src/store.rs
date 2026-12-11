//! Small JSON and key files kept in the tunnel data directory.

use std::path::Path;

use serde::{Serialize, de::DeserializeOwned};

use crate::{Error, Result};

fn file_err(path: &Path, source: std::io::Error) -> Error {
    Error::File {
        path: path.display().to_string(),
        source,
    }
}

/// Writes `bytes` atomically with owner-only permissions.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|err| file_err(parent, err))?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(|err| file_err(&tmp, err))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
            .map_err(|err| file_err(&tmp, err))?;
    }
    std::fs::rename(&tmp, path).map_err(|err| file_err(path, err))
}

/// Reads a JSON file, returning `None` when it does not exist.
pub(crate) fn read_json<T: DeserializeOwned>(path: &Path, what: &'static str) -> Result<Option<T>> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|source| Error::Json { what, source }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(file_err(path, err)),
    }
}

pub(crate) fn write_json<T: Serialize>(path: &Path, value: &T, what: &'static str) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|source| Error::Json { what, source })?;
    write_private(path, &bytes)
}

pub(crate) fn remove_if_exists(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(file_err(path, err)),
    }
}

/// Loads the endpoint secret key, creating it on first use.
pub(crate) fn load_or_create_secret(path: &Path) -> Result<iroh::SecretKey> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let key: [u8; 32] = bytes.as_slice().try_into().map_err(|_| Error::File {
                path: path.display().to_string(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "secret key must be 32 bytes",
                ),
            })?;
            Ok(iroh::SecretKey::from_bytes(&key))
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let secret = iroh::SecretKey::generate();
            write_private(path, &secret.to_bytes())?;
            Ok(secret)
        },
        Err(err) => Err(file_err(path, err)),
    }
}

/// Reads the public endpoint id of a stored secret key without binding.
pub(crate) fn endpoint_id_of(path: &Path) -> Result<iroh::EndpointId> {
    Ok(load_or_create_secret(path)?.public())
}
