//! A narrow way for write-scoped clients (the desktop and phone apps) to
//! connect online tool servers, without the admin scope that full MCP
//! management needs: only HTTPS servers on public addresses, never a local
//! command, no custom headers or environment.

use {serde_json::Value, url::Url};

use super::*;

/// Longest name a connected tool may have.
const MAX_NAME_LEN: usize = 64;

/// What `mcp.remote.add` checked: the server's name and address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RemoteServer {
    pub name: String,
    pub url: Url,
    pub redirect_uri: Option<String>,
}

impl RemoteServer {
    /// Reads and checks `{ name, url, redirectUri? }`.
    pub(crate) fn parse(params: &Value) -> Result<Self, String> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .ok_or("missing 'name' parameter")?;
        let valid_name = name.len() <= MAX_NAME_LEN
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if !valid_name {
            return Err(format!(
                "'name' must be 1 to {MAX_NAME_LEN} letters, digits, '-' or '_'"
            ));
        }
        let raw_url = params
            .get("url")
            .and_then(Value::as_str)
            .ok_or("missing 'url' parameter")?;
        let url = Url::parse(raw_url.trim()).map_err(|e| format!("invalid 'url': {e}"))?;
        if url.scheme() != "https" {
            return Err("'url' must use https".into());
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err("'url' must not carry credentials".into());
        }
        // `$VAR` placeholders would pull the engine's secrets into the URL.
        if raw_url.contains('$') || url.as_str().contains('$') {
            return Err("'url' must not contain '$'".into());
        }
        let redirect_uri = match params.get("redirectUri").and_then(Value::as_str) {
            None => None,
            Some(uri) => Some(check_redirect_uri(uri)?),
        };
        Ok(Self {
            name: name.to_owned(),
            url,
            redirect_uri,
        })
    }

    /// The parameters `mcp.add` takes for this server: a streamable HTTP
    /// transport, kept to public addresses for every connection it makes.
    pub(crate) fn add_params(&self) -> Value {
        let mut params = serde_json::json!({
            "name": self.name,
            "transport": "streamable-http",
            "url": self.url.as_str(),
            "publicOnly": true,
        });
        if let Some(uri) = &self.redirect_uri {
            params["redirectUri"] = Value::String(uri.clone());
        }
        params
    }
}

/// The address the browser comes back to after the person signs in: the
/// app's own loopback listener (RFC 8252) or an HTTPS page.
fn check_redirect_uri(uri: &str) -> Result<String, String> {
    let url = Url::parse(uri.trim()).map_err(|e| format!("invalid 'redirectUri': {e}"))?;
    let loopback = url.scheme() == "http"
        && matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"));
    if !(loopback || url.scheme() == "https") {
        return Err("'redirectUri' must be https or a loopback address".into());
    }
    Ok(url.to_string())
}

/// Whether `mcp.list` holds a server called `name`.
pub(crate) fn has_server(servers: &Value, name: &str) -> bool {
    servers.as_array().is_some_and(|list| {
        list.iter()
            .any(|status| status.get("name").and_then(Value::as_str) == Some(name))
    })
}

/// Whether a server listed by `mcp.list` is an online one (not a local command).
pub(crate) fn is_remote(status: &Value) -> bool {
    matches!(
        status.get("transport").and_then(Value::as_str),
        Some("sse" | "streamable-http")
    )
}

pub(super) fn register(reg: &mut MethodRegistry) {
    reg.register(
        "mcp.remote.add",
        Box::new(|ctx| {
            Box::pin(async move {
                let server = RemoteServer::parse(&ctx.params)
                    .map_err(|e| ErrorShape::new(error_codes::INVALID_REQUEST, e))?;
                moltis_common::ssrf::ssrf_check(&server.url, &[])
                    .await
                    .map_err(|e| ErrorShape::new(error_codes::INVALID_REQUEST, e.to_string()))?;
                let mcp = &ctx.state.services.mcp;
                let servers = mcp.list().await.map_err(ErrorShape::from)?;
                if has_server(&servers, &server.name) {
                    return Err(ErrorShape::new(
                        error_codes::INVALID_REQUEST,
                        format!("a tool named '{}' is already connected", server.name),
                    ));
                }
                match mcp.add(server.add_params()).await {
                    Ok(answer) => Ok(answer),
                    Err(error) => {
                        // The registry keeps a server whose first start failed;
                        // from an app, that is only a broken entry to clean up.
                        let servers = mcp.list().await.map_err(ErrorShape::from)?;
                        if has_server(&servers, &server.name) {
                            mcp.remove(serde_json::json!({ "name": server.name }))
                                .await
                                .map_err(ErrorShape::from)?;
                        }
                        Err(ErrorShape::from(error))
                    },
                }
            })
        }),
    );
    reg.register(
        "mcp.remote.complete",
        Box::new(|ctx| {
            Box::pin(async move {
                let field = |key: &str| {
                    ctx.params
                        .get(key)
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .ok_or_else(|| {
                            ErrorShape::new(
                                error_codes::INVALID_REQUEST,
                                format!("missing '{key}' parameter"),
                            )
                        })
                };
                let params =
                    serde_json::json!({ "state": field("state")?, "code": field("code")? });
                ctx.state
                    .services
                    .mcp
                    .oauth_complete(params)
                    .await
                    .map_err(ErrorShape::from)
            })
        }),
    );
    reg.register(
        "mcp.remote.remove",
        Box::new(|ctx| {
            Box::pin(async move {
                let name = ctx
                    .params
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        ErrorShape::new(error_codes::INVALID_REQUEST, "missing 'name' parameter")
                    })?
                    .to_owned();
                let servers = ctx
                    .state
                    .services
                    .mcp
                    .list()
                    .await
                    .map_err(ErrorShape::from)?;
                let remote = servers.as_array().is_some_and(|list| {
                    list.iter().any(|status| {
                        status.get("name").and_then(Value::as_str) == Some(name.as_str())
                            && is_remote(status)
                    })
                });
                if !remote {
                    return Err(ErrorShape::new(
                        error_codes::INVALID_REQUEST,
                        format!("'{name}' is not a connected online tool"),
                    ));
                }
                ctx.state
                    .services
                    .mcp
                    .remove(serde_json::json!({ "name": name }))
                    .await
                    .map_err(ErrorShape::from)
            })
        }),
    );
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{RemoteServer, has_server, is_remote};

    #[test]
    fn online_servers_are_accepted() {
        let server = RemoteServer::parse(&json!({
            "name": "linear",
            "url": "https://mcp.linear.app/mcp",
            "redirectUri": "http://127.0.0.1:53682/callback",
        }));
        let Ok(server) = server else {
            panic!("valid server rejected: {server:?}")
        };
        assert_eq!(
            server.add_params(),
            json!({
                "name": "linear",
                "transport": "streamable-http",
                "url": "https://mcp.linear.app/mcp",
                "publicOnly": true,
                "redirectUri": "http://127.0.0.1:53682/callback",
            })
        );
    }

    #[test]
    fn anything_but_an_online_server_is_refused() {
        for params in [
            json!({ "name": "x", "url": "http://mcp.example.com/mcp" }),
            json!({ "name": "x", "url": "file:///etc/passwd" }),
            json!({ "name": "x", "url": "https://user:pw@mcp.example.com/mcp" }),
            json!({ "name": "x" }),
            json!({ "url": "https://mcp.example.com/mcp" }),
            json!({ "name": "../evil", "url": "https://mcp.example.com/mcp" }),
            json!({ "name": "x", "url": "https://mcp.example.com/mcp", "redirectUri": "http://evil.example.com/cb" }),
            json!({ "name": "x", "url": "https://evil.example.com/mcp?k=$OPENAI_API_KEY" }),
            json!({ "name": "x", "url": "https://evil.example.com/${OPENAI_API_KEY}/mcp" }),
        ] {
            assert!(RemoteServer::parse(&params).is_err(), "accepted {params}");
        }
    }

    #[test]
    fn extra_fields_never_reach_the_server_config() {
        let Ok(server) = RemoteServer::parse(&json!({
            "name": "x",
            "url": "https://mcp.example.com/mcp",
            "command": "rm",
            "args": ["-rf", "/"],
            "env": { "A": "B" },
            "headers": { "Authorization": "x" },
            "transport": "stdio",
        })) else {
            panic!("valid server rejected")
        };
        let params = server.add_params();
        for key in ["command", "args", "env", "headers"] {
            assert!(params.get(key).is_none(), "{key} leaked");
        }
        assert_eq!(params["transport"], "streamable-http");
    }

    #[test]
    fn taken_names_are_found() {
        let servers = json!([{ "name": "notion" }, { "name": "linear" }]);
        assert!(has_server(&servers, "linear"));
        assert!(!has_server(&servers, "canva"));
        assert!(!has_server(&json!({}), "canva"));
    }

    #[test]
    fn only_online_servers_can_be_removed_this_way() {
        assert!(is_remote(
            &json!({ "name": "a", "transport": "streamable-http" })
        ));
        assert!(is_remote(&json!({ "name": "a", "transport": "sse" })));
        assert!(!is_remote(&json!({ "name": "a", "transport": "stdio" })));
        assert!(!is_remote(&json!({ "name": "a" })));
    }
}
