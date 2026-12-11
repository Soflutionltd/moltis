//! Gateway side: accepts paired devices and forwards their streams to the
//! local gateway port.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use {
    base64::Engine,
    iroh::endpoint::{Connection, RecvStream, SendStream, VarInt},
    serde::{Deserialize, Serialize},
    tokio::{io::AsyncWriteExt, net::TcpStream},
    tracing::{info, warn},
};

use crate::{
    Error, MAX_PAIR_MESSAGE, PAIR_ALPN, Result, TUNNEL_ALPN, bind_endpoint, net,
    payload::{PAIRING_KIND, PAIRING_VERSION, PairAnswer, PairRequest, PairingPayload, addr_hints},
    store,
};

/// How long a pairing code stays valid when no other value is given.
pub const DEFAULT_PAIRING_TTL: Duration = Duration::from_secs(10 * 60);

/// A device allowed to open the tunnel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedDevice {
    pub id: String,
    pub name: String,
    pub paired_at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct PendingPairing {
    token: String,
    expires_at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct PublishedAddr {
    id: String,
    addrs: Vec<String>,
}

/// Files of the gateway side, all inside one private directory.
#[derive(Debug, Clone)]
pub struct ServerFiles {
    dir: PathBuf,
}

impl ServerFiles {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn key(&self) -> PathBuf {
        self.dir.join("gateway.key")
    }

    fn devices(&self) -> PathBuf {
        self.dir.join("devices.json")
    }

    fn pairing(&self) -> PathBuf {
        self.dir.join("pairing.json")
    }

    fn published(&self) -> PathBuf {
        self.dir.join("endpoint.json")
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn devices_list(&self) -> Result<Vec<PairedDevice>> {
        Ok(store::read_json(&self.devices(), "paired devices")?.unwrap_or_default())
    }

    fn save_devices(&self, devices: &[PairedDevice]) -> Result<()> {
        store::write_json(&self.devices(), &devices, "paired devices")
    }

    /// Removes a paired device. Returns whether it was known.
    pub fn revoke(&self, id: &str) -> Result<bool> {
        let mut devices = self.devices_list()?;
        let before = devices.len();
        devices.retain(|device| device.id != id);
        self.save_devices(&devices)?;
        Ok(devices.len() != before)
    }

    fn is_paired(&self, id: &str) -> Result<bool> {
        Ok(self.devices_list()?.iter().any(|device| device.id == id))
    }

    /// Creates a one-time pairing code valid for `ttl`.
    pub fn create_pairing(
        &self,
        name: &str,
        scheme: &str,
        ca_der: Option<&[u8]>,
        ttl: Duration,
    ) -> Result<PairingPayload> {
        let id = store::endpoint_id_of(&self.key())?;
        let token = hex::encode(&iroh::SecretKey::generate().to_bytes()[..16]);
        let expires_at = now_secs().saturating_add(ttl.as_secs());
        store::write_json(
            &self.pairing(),
            &PendingPairing {
                token: token.clone(),
                expires_at,
            },
            "pairing code",
        )?;
        let addrs = store::read_json::<PublishedAddr>(&self.published(), "endpoint address")?
            .filter(|published| published.id == id.to_string())
            .map(|published| published.addrs)
            .unwrap_or_default();
        Ok(PairingPayload {
            kind: PAIRING_KIND.into(),
            v: PAIRING_VERSION,
            id: id.to_string(),
            token,
            name: name.into(),
            addrs,
            scheme: scheme.into(),
            ca_der: ca_der.map(|der| base64::engine::general_purpose::STANDARD.encode(der)),
        })
    }

    /// Checks a pairing token and records the device on success. The code is
    /// single use: it is deleted once a device pairs with it.
    fn redeem(&self, token: &str, device_id: &str, device_name: &str) -> Result<()> {
        let pending: PendingPairing = store::read_json(&self.pairing(), "pairing code")?
            .ok_or_else(|| Error::PairingRefused("no pairing code is active".into()))?;
        if pending.expires_at < now_secs() {
            store::remove_if_exists(&self.pairing())?;
            return Err(Error::PairingRefused("the pairing code has expired".into()));
        }
        if !constant_time_eq(pending.token.as_bytes(), token.as_bytes()) {
            return Err(Error::PairingRefused("wrong pairing code".into()));
        }
        store::remove_if_exists(&self.pairing())?;
        let mut devices = self.devices_list()?;
        devices.retain(|device| device.id != device_id);
        devices.push(PairedDevice {
            id: device_id.into(),
            name: sanitize_name(device_name),
            paired_at: now_secs(),
        });
        self.save_devices(&devices)
    }
}

/// Runs the gateway side until the process stops.
pub async fn serve(files: ServerFiles, target: SocketAddr) -> Result<()> {
    let endpoint =
        bind_endpoint(&files.key(), vec![TUNNEL_ALPN.to_vec(), PAIR_ALPN.to_vec()]).await?;
    info!(id = %endpoint.id(), %target, "iroh tunnel listening");

    let publisher = endpoint.clone();
    let published_path = files.published();
    tokio::spawn(async move {
        publisher.online().await;
        loop {
            let addr = publisher.addr();
            let published = PublishedAddr {
                id: addr.id.to_string(),
                addrs: addr_hints(&addr),
            };
            if let Err(err) = store::write_json(&published_path, &published, "endpoint address") {
                warn!(%err, "could not save the tunnel address");
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });

    while let Some(incoming) = endpoint.accept().await {
        let files = files.clone();
        tokio::spawn(async move {
            let conn = match incoming.await {
                Ok(conn) => conn,
                Err(err) => {
                    warn!(%err, "tunnel handshake failed");
                    return;
                },
            };
            let alpn = conn.alpn().to_vec();
            if alpn == PAIR_ALPN {
                handle_pairing(&files, conn).await;
            } else if alpn == TUNNEL_ALPN {
                handle_tunnel(&files, conn, target).await;
            }
        });
    }
    Ok(())
}

async fn handle_pairing(files: &ServerFiles, conn: Connection) {
    let device_id = conn.remote_id().to_string();
    let answer = match pair_exchange(files, &conn, &device_id).await {
        Ok(()) => {
            info!(%device_id, "device paired");
            PairAnswer {
                ok: true,
                error: None,
            }
        },
        Err(err) => {
            warn!(%device_id, %err, "pairing refused");
            PairAnswer {
                ok: false,
                error: Some(err.to_string()),
            }
        },
    };
    if let Ok(mut send) = conn.open_uni().await
        && let Ok(bytes) = serde_json::to_vec(&answer)
    {
        let _ = send.write_all(&bytes).await;
        let _ = send.finish();
        let _ = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
    }
}

async fn pair_exchange(files: &ServerFiles, conn: &Connection, device_id: &str) -> Result<()> {
    let mut recv = conn.accept_uni().await.map_err(net)?;
    let bytes = recv.read_to_end(MAX_PAIR_MESSAGE).await.map_err(net)?;
    let request: PairRequest = serde_json::from_slice(&bytes).map_err(|source| Error::Json {
        what: "pairing request",
        source,
    })?;
    files.redeem(&request.token, device_id, &request.device_name)
}

async fn handle_tunnel(files: &ServerFiles, conn: Connection, target: SocketAddr) {
    let device_id = conn.remote_id().to_string();
    match files.is_paired(&device_id) {
        Ok(true) => {},
        Ok(false) => {
            warn!(%device_id, "tunnel refused: device not paired");
            conn.close(VarInt::from_u32(1), b"not paired");
            return;
        },
        Err(err) => {
            warn!(%err, "tunnel refused: device list unreadable");
            conn.close(VarInt::from_u32(2), b"server error");
            return;
        },
    }
    info!(%device_id, "device connected");
    while let Ok((send, recv)) = conn.accept_bi().await {
        tokio::spawn(async move {
            match TcpStream::connect(target).await {
                Ok(tcp) => pipe(tcp, send, recv).await,
                Err(err) => warn!(%err, %target, "gateway port unreachable"),
            }
        });
    }
    info!(%device_id, "device disconnected");
}

/// Copies bytes both ways between a TCP socket and an iroh stream pair.
pub(crate) async fn pipe(tcp: TcpStream, mut send: SendStream, mut recv: RecvStream) {
    let (mut tcp_read, mut tcp_write) = tcp.into_split();
    let upstream = async {
        let _ = tokio::io::copy(&mut tcp_read, &mut send).await;
        let _ = send.finish();
    };
    let downstream = async {
        let _ = tokio::io::copy(&mut recv, &mut tcp_write).await;
        let _ = tcp_write.shutdown().await;
    };
    tokio::join!(upstream, downstream);
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

fn sanitize_name(name: &str) -> String {
    let cleaned: String = name.chars().filter(|c| !c.is_control()).take(64).collect();
    if cleaned.trim().is_empty() {
        "Device".into()
    } else {
        cleaned.trim().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_code_is_single_use() -> Result<()> {
        let dir = tempfile::tempdir().map_err(|source| Error::File {
            path: "tempdir".into(),
            source,
        })?;
        let files = ServerFiles::new(dir.path());
        let payload = files.create_pairing("Mac", "https", Some(b"der"), DEFAULT_PAIRING_TTL)?;
        assert!(payload.ca_der.is_some());
        assert!(files.redeem("wrong", "dev1", "Phone").is_err());
        files.redeem(&payload.token, "dev1", "Phone")?;
        assert!(files.is_paired("dev1")?);
        assert!(files.redeem(&payload.token, "dev2", "Other").is_err());
        assert!(files.revoke("dev1")?);
        assert!(!files.is_paired("dev1")?);
        Ok(())
    }

    #[test]
    fn expired_code_is_refused() -> Result<()> {
        let dir = tempfile::tempdir().map_err(|source| Error::File {
            path: "tempdir".into(),
            source,
        })?;
        let files = ServerFiles::new(dir.path());
        let payload = files.create_pairing("Mac", "https", None, Duration::ZERO)?;
        store::write_json(
            &files.pairing(),
            &PendingPairing {
                token: payload.token.clone(),
                expires_at: 0,
            },
            "pairing code",
        )?;
        assert!(files.redeem(&payload.token, "dev1", "Phone").is_err());
        Ok(())
    }

    #[test]
    fn names_are_cleaned() {
        assert_eq!(sanitize_name("  iPhone\n "), "iPhone");
        assert_eq!(sanitize_name(""), "Device");
    }
}
