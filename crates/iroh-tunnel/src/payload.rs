//! Pairing code shown as a QR code, and the pairing request and answer.

use {
    iroh::{EndpointAddr, EndpointId, RelayUrl},
    serde::{Deserialize, Serialize},
};

use crate::{Error, Result};

pub const PAIRING_KIND: &str = "moltis-pair";
pub const PAIRING_VERSION: u32 = 1;

/// Everything a device needs to pair with a gateway, encoded in the QR code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingPayload {
    pub kind: String,
    pub v: u32,
    /// Gateway endpoint id.
    pub id: String,
    /// One-time pairing token.
    pub token: String,
    /// Display name of the gateway.
    pub name: String,
    /// Relay URLs and direct socket addresses known when the code was made.
    #[serde(default)]
    pub addrs: Vec<String>,
    /// URL scheme the gateway serves on its local port (`https` or `http`).
    pub scheme: String,
    /// Base64 DER of the CA that signed the gateway certificate, for pinning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_der: Option<String>,
}

impl PairingPayload {
    pub fn parse(text: &str) -> Result<Self> {
        let payload: Self = serde_json::from_str(text.trim())
            .map_err(|err| Error::BadPairing(format!("not a Moltis pairing code ({err})")))?;
        if payload.kind != PAIRING_KIND {
            return Err(Error::BadPairing(format!(
                "unexpected kind {}",
                payload.kind
            )));
        }
        if payload.v != PAIRING_VERSION {
            return Err(Error::BadPairing(format!(
                "unsupported version {}",
                payload.v
            )));
        }
        if payload.token.is_empty() {
            return Err(Error::BadPairing("empty token".into()));
        }
        if payload.scheme != "https" && payload.scheme != "http" {
            return Err(Error::BadPairing(format!(
                "unsupported scheme {}",
                payload.scheme
            )));
        }
        payload.endpoint_id()?;
        Ok(payload)
    }

    pub fn endpoint_id(&self) -> Result<EndpointId> {
        self.id
            .parse()
            .map_err(|_| Error::BadPairing("invalid gateway id".into()))
    }

    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|source| Error::Json {
            what: "pairing code",
            source,
        })
    }
}

/// Builds a dialable address from an endpoint id and the stored hints.
pub fn endpoint_addr(id: EndpointId, addrs: &[String]) -> EndpointAddr {
    let mut addr = EndpointAddr::from(id);
    for raw in addrs {
        if let Ok(sock) = raw.parse::<std::net::SocketAddr>() {
            addr = addr.with_ip_addr(sock);
        } else if let Ok(relay) = raw.parse::<RelayUrl>() {
            addr = addr.with_relay_url(relay);
        }
    }
    addr
}

/// Lists the relay URLs and routable socket addresses of an endpoint address.
pub fn addr_hints(addr: &EndpointAddr) -> Vec<String> {
    let mut hints: Vec<String> = addr.relay_urls().map(ToString::to_string).collect();
    hints.extend(
        addr.ip_addrs()
            .filter(|sock| {
                let ip = sock.ip();
                !ip.is_unspecified() && !ip.is_loopback()
            })
            .take(6)
            .map(ToString::to_string),
    );
    hints
}

/// Sent by a device on the pairing ALPN.
#[derive(Debug, Serialize, Deserialize)]
pub struct PairRequest {
    pub token: String,
    pub device_name: String,
}

/// Answer of the gateway on the pairing ALPN.
#[derive(Debug, Serialize, Deserialize)]
pub struct PairAnswer {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Gateway API key issued to the new device, so it needs no password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_key: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> PairingPayload {
        PairingPayload {
            kind: PAIRING_KIND.into(),
            v: PAIRING_VERSION,
            id: iroh::SecretKey::generate().public().to_string(),
            token: "abc".into(),
            name: "Mac".into(),
            addrs: vec!["192.168.1.2:4433".into()],
            scheme: "https".into(),
            ca_der: None,
        }
    }

    #[test]
    fn round_trip() -> Result<()> {
        let payload = sample();
        let parsed = PairingPayload::parse(&payload.to_json()?)?;
        assert_eq!(parsed, payload);
        Ok(())
    }

    #[test]
    fn rejects_other_kind_and_bad_id() {
        let mut payload = sample();
        payload.kind = "other".into();
        assert!(PairingPayload::parse(&serde_json::json!(payload).to_string()).is_err());
        let mut payload = sample();
        payload.id = "nope".into();
        assert!(PairingPayload::parse(&serde_json::json!(payload).to_string()).is_err());
        assert!(PairingPayload::parse("garbage").is_err());
    }

    #[test]
    fn endpoint_addr_keeps_hints() {
        let id = iroh::SecretKey::generate().public();
        let addr = endpoint_addr(id, &["10.0.0.4:1234".into(), "not an addr".into()]);
        assert_eq!(addr.ip_addrs().count(), 1);
    }
}
