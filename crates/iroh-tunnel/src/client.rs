//! Device side: pairs with a gateway and exposes it on a loopback TCP port.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use {
    iroh::{
        Endpoint, EndpointAddr,
        endpoint::{Connection, RecvStream, SendStream},
    },
    serde::{Deserialize, Serialize},
    tokio::{
        io::AsyncWriteExt,
        net::{TcpListener, TcpStream},
        sync::Mutex,
        task::AbortHandle,
    },
    tracing::warn,
};

use crate::{
    Error, MAX_PAIR_MESSAGE, PAIR_ALPN, Result, TUNNEL_ALPN, bind_endpoint, net,
    payload::{PairAnswer, PairRequest, PairingPayload, endpoint_addr},
    server::pipe,
    store,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const STREAM_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);

/// A gateway this device is paired with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedServer {
    pub id: String,
    pub name: String,
    pub addrs: Vec<String>,
    pub scheme: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_der: Option<String>,
}

/// Device-side tunnel. One per app process.
/// Result of a successful pairing.
#[derive(Debug, Clone)]
pub struct Paired {
    pub server: SavedServer,
    pub access_key: Option<String>,
}

pub struct Client {
    endpoint: Endpoint,
    servers_path: PathBuf,
    forwards: Mutex<HashMap<String, Forward>>,
}

/// A running loopback forward and the task that accepts on it.
struct Forward {
    port: u16,
    task: AbortHandle,
}

impl Client {
    /// Binds the device endpoint, keeping its identity in `data_dir`.
    pub async fn start(data_dir: &Path) -> Result<Arc<Self>> {
        let endpoint = bind_endpoint(&data_dir.join("device.key"), Vec::new()).await?;
        Ok(Arc::new(Self {
            endpoint,
            servers_path: data_dir.join("servers.json"),
            forwards: Mutex::new(HashMap::new()),
        }))
    }

    pub fn device_id(&self) -> String {
        self.endpoint.id().to_string()
    }

    pub fn servers(&self) -> Result<Vec<SavedServer>> {
        Ok(store::read_json(&self.servers_path, "paired gateways")?.unwrap_or_default())
    }

    fn server(&self, id: &str) -> Result<SavedServer> {
        self.servers()?
            .into_iter()
            .find(|server| server.id == id)
            .ok_or_else(|| Error::UnknownServer(id.into()))
    }

    /// Forgets a gateway on this device.
    pub fn forget(&self, id: &str) -> Result<()> {
        let mut servers = self.servers()?;
        servers.retain(|server| server.id != id);
        store::write_json(&self.servers_path, &servers, "paired gateways")
    }

    /// Pairs with the gateway described by a scanned pairing code.
    /// Pairs with a gateway and returns it, with the API key the gateway
    /// issued for this device if it issues one. The key is never written to
    /// disk here: the app keeps it in its own secure storage.
    pub async fn pair(&self, code: &str, device_name: &str) -> Result<Paired> {
        let payload = PairingPayload::parse(code)?;
        let addr = endpoint_addr(payload.endpoint_id()?, &payload.addrs);
        let conn = self.connect(addr, PAIR_ALPN).await?;

        let request = PairRequest {
            token: payload.token.clone(),
            device_name: device_name.into(),
        };
        let bytes = serde_json::to_vec(&request).map_err(|source| Error::Json {
            what: "pairing request",
            source,
        })?;
        let mut send = conn.open_uni().await.map_err(net)?;
        send.write_all(&bytes).await.map_err(net)?;
        send.finish().map_err(net)?;

        let mut recv = conn.accept_uni().await.map_err(net)?;
        let answer = recv.read_to_end(MAX_PAIR_MESSAGE).await.map_err(net)?;
        conn.close(0u32.into(), b"paired");
        let answer: PairAnswer = serde_json::from_slice(&answer).map_err(|source| Error::Json {
            what: "pairing answer",
            source,
        })?;
        if !answer.ok {
            return Err(Error::PairingRefused(
                answer.error.unwrap_or_else(|| "refused".into()),
            ));
        }

        let saved = SavedServer {
            id: payload.id,
            name: payload.name,
            addrs: payload.addrs,
            scheme: payload.scheme,
            ca_der: payload.ca_der,
        };
        let mut servers = self.servers()?;
        servers.retain(|server| server.id != saved.id);
        servers.push(saved.clone());
        store::write_json(&self.servers_path, &servers, "paired gateways")?;
        Ok(Paired {
            server: saved,
            access_key: answer.access_key,
        })
    }

    /// Starts forwarding a loopback TCP port to a paired gateway and returns
    /// the port. `preferred_port` is tried first so a saved app URL stays
    /// valid across launches; another free port is used if it is taken.
    /// Calling it again for the same gateway returns the same port while its
    /// listener still accepts; iOS can silently kill a suspended app's
    /// listening socket, so a dead forward is replaced on the same port.
    pub async fn forward(
        self: &Arc<Self>,
        server_id: &str,
        preferred_port: Option<u16>,
    ) -> Result<u16> {
        let mut forwards = self.forwards.lock().await;
        let mut preferred_port = preferred_port;
        if let Some(existing) = forwards.remove(server_id) {
            if loopback_accepts(existing.port).await {
                let port = existing.port;
                forwards.insert(server_id.into(), existing);
                return Ok(port);
            }
            warn!(port = existing.port, "loopback forward is dead, restarting it");
            existing.task.abort();
            preferred_port = Some(existing.port);
        }
        let server = self.server(server_id)?;
        let addr = endpoint_addr(
            server
                .id
                .parse()
                .map_err(|_| Error::BadPairing("invalid gateway id".into()))?,
            &server.addrs,
        );
        let listener = bind_loopback(preferred_port).await?;
        let port = listener
            .local_addr()
            .map_err(|err| Error::Network(err.to_string()))?
            .port();
        let client = Arc::clone(self);
        let task = tokio::spawn(async move {
            let session = Arc::new(Mutex::new(None::<Connection>));
            let mut listener = listener;
            loop {
                let tcp = match listener.accept().await {
                    Ok((tcp, _)) => tcp,
                    Err(err) => {
                        // iOS may reclaim listening sockets while the app is
                        // suspended: bind the same port again.
                        warn!(%err, port, "loopback listener failed, rebinding");
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        if let Ok(fresh) = bind_loopback(Some(port)).await
                            && fresh.local_addr().is_ok_and(|local| local.port() == port)
                        {
                            listener = fresh;
                        }
                        continue;
                    },
                };
                let client = Arc::clone(&client);
                let session = Arc::clone(&session);
                let addr = addr.clone();
                tokio::spawn(async move {
                    match client.open_stream(&session, addr).await {
                        Ok((send, recv)) => pipe(tcp, send, recv).await,
                        Err(err) => {
                            warn!(%err, "tunnel stream failed");
                            close_quietly(tcp).await;
                        },
                    }
                });
            }
        });
        forwards.insert(server_id.into(), Forward {
            port,
            task: task.abort_handle(),
        });
        Ok(port)
    }

    /// Opens a stream on the shared connection, reconnecting once if needed.
    async fn open_stream(
        &self,
        session: &Mutex<Option<Connection>>,
        addr: EndpointAddr,
    ) -> Result<(SendStream, RecvStream)> {
        let mut guard = session.lock().await;
        if let Some(conn) = guard.as_ref().filter(|conn| conn.close_reason().is_none())
            && let Ok(Ok(streams)) = tokio::time::timeout(STREAM_TIMEOUT, conn.open_bi()).await
        {
            return Ok(streams);
        }
        let conn = self.connect(addr, TUNNEL_ALPN).await?;
        let streams = conn.open_bi().await.map_err(net)?;
        *guard = Some(conn);
        Ok(streams)
    }

    async fn connect(&self, addr: EndpointAddr, alpn: &[u8]) -> Result<Connection> {
        tokio::time::timeout(CONNECT_TIMEOUT, self.endpoint.connect(addr, alpn))
            .await
            .map_err(|_| Error::Network("the gateway did not answer in time".into()))?
            .map_err(net)
    }
}

async fn bind_loopback(preferred_port: Option<u16>) -> Result<TcpListener> {
    if let Some(port) = preferred_port.filter(|port| *port != 0)
        && let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await
    {
        return Ok(listener);
    }
    TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|err| Error::Network(format!("loopback port: {err}")))
}

/// Whether something still accepts connections on a loopback port.
async fn loopback_accepts(port: u16) -> bool {
    matches!(
        tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(("127.0.0.1", port))).await,
        Ok(Ok(_))
    )
}

async fn close_quietly(mut tcp: TcpStream) {
    let _ = tcp.shutdown().await;
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn loopback_probe_tracks_listener() -> std::io::Result<()> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        assert!(loopback_accepts(port).await);
        drop(listener);
        assert!(!loopback_accepts(port).await);
        Ok(())
    }

    use {
        super::*,
        crate::server::{DEFAULT_PAIRING_TTL, ServerFiles, serve},
    };

    fn temp() -> Result<tempfile::TempDir> {
        tempfile::tempdir().map_err(|source| Error::File {
            path: "tempdir".into(),
            source,
        })
    }

    async fn echo_server() -> Result<SocketAddr> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(net)?;
        let addr = listener.local_addr().map_err(net)?;
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut read, mut write) = tcp.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        Ok(addr)
    }

    /// Pairs a device with a gateway over iroh and sends bytes through the
    /// loopback port. Needs network access for relays and address lookup.
    #[tokio::test]
    #[ignore = "uses the network (iroh relays)"]
    async fn end_to_end_echo() -> Result<()> {
        let gateway_dir = temp()?;
        let device_dir = temp()?;
        let target = echo_server().await?;
        let files = ServerFiles::new(gateway_dir.path());
        tokio::spawn(serve(files.clone(), target, None));
        tokio::time::sleep(Duration::from_secs(3)).await;

        let code = files
            .create_pairing("Gateway", "http", None, DEFAULT_PAIRING_TTL)?
            .to_json()?;
        let client = Client::start(device_dir.path()).await?;
        let paired = client.pair(&code, "Test phone").await?;
        assert_eq!(files.devices_list()?.len(), 1);
        assert!(paired.access_key.is_none());
        let server = paired.server;

        let port = client.forward(&server.id, None).await?;
        let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.map_err(net)?;
        tcp.write_all(b"hello tunnel").await.map_err(net)?;
        let mut buf = [0u8; 12];
        tcp.read_exact(&mut buf).await.map_err(net)?;
        assert_eq!(&buf, b"hello tunnel");
        Ok(())
    }
}
