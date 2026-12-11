//! Peer-to-peer tunnel between a Moltis gateway and its mobile apps.
//!
//! The gateway side ([`server`]) accepts iroh QUIC connections from paired
//! devices only and forwards every bidirectional stream to the local gateway
//! TCP port. The device side ([`client`]) listens on a loopback TCP port and
//! forwards every accepted socket through the tunnel, so the app keeps talking
//! plain HTTPS/WSS to `127.0.0.1` while the bytes travel end-to-end encrypted.
//!
//! Pairing uses a one-time token shown as a QR code on the gateway machine.

pub mod client;
pub mod payload;
pub mod server;
mod store;

use std::path::Path;

use iroh::{Endpoint, endpoint::presets};

/// ALPN of the forwarding protocol: one bidirectional stream per TCP socket.
pub const TUNNEL_ALPN: &[u8] = b"moltis/tunnel/1";
/// ALPN of the pairing protocol: one request, one answer.
pub const PAIR_ALPN: &[u8] = b"moltis/pair/1";

/// Largest pairing request or answer accepted on the wire.
const MAX_PAIR_MESSAGE: usize = 4096;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("file error on {path}: {source}")]
    File {
        path: String,
        source: std::io::Error,
    },
    #[error("invalid JSON in {what}: {source}")]
    Json {
        what: &'static str,
        source: serde_json::Error,
    },
    #[error("network error: {0}")]
    Network(String),
    #[error("invalid pairing code: {0}")]
    BadPairing(String),
    #[error("pairing refused by the gateway: {0}")]
    PairingRefused(String),
    #[error("unknown gateway {0}: pair this device first")]
    UnknownServer(String),
    #[error("invalid certificate: {0}")]
    Certificate(String),
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn net(err: impl std::fmt::Display) -> Error {
    Error::Network(err.to_string())
}

/// Binds an iroh endpoint with a persistent identity stored in `key_path`.
pub(crate) async fn bind_endpoint(key_path: &Path, alpns: Vec<Vec<u8>>) -> Result<Endpoint> {
    let secret = store::load_or_create_secret(key_path)?;
    Endpoint::builder(presets::N0)
        .secret_key(secret)
        .alpns(alpns)
        .bind()
        .await
        .map_err(net)
}
