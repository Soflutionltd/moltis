use std::{collections::HashMap, path::PathBuf};

use tracing::{debug, info, warn};

use crate::{Result, config_dir::moltis_config_dir, types::OAuthTokens};

#[cfg(target_os = "macos")]
const NEXA_SERVICE: &str = "com.soflution.nexa.oauth";
const CHATGPT: &str = "openai-codex";

/// Only the signed Nexa app and its engine can use this access group. Never
/// probe the legacy login keychain: a probe alone can raise a password dialog.
#[cfg(target_os = "macos")]
fn nexa_item(provider: &str) -> security_framework::passwords::PasswordOptions {
    let mut options = security_framework::passwords::PasswordOptions::new_generic_password(
        NEXA_SERVICE,
        provider,
    );
    options.use_protected_keychain();
    options.set_access_group("TB8CC687M3.com.soflution.nexa");
    options
}

/// Nexa opts in for its own gateway only. Other profiles and explicit file
/// stores must not inherit the signed-in user's ChatGPT account.
pub fn nexa_chatgpt_keychain() -> bool {
    cfg!(target_os = "macos")
        && (cfg!(feature = "nexa-keychain")
            || std::env::var("NEXA_CHATGPT_KEYCHAIN").as_deref() == Ok("1"))
        && moltis_config::user_global_config_dir().as_ref() == Some(&moltis_config_dir())
}

/// File-backed credentials, with an isolated macOS Keychain account for Nexa.
#[derive(Debug, Clone)]
pub struct TokenStore {
    path: PathBuf,
    keychain: bool,
}

impl TokenStore {
    pub fn new() -> Self {
        let path = moltis_config_dir().join("oauth_tokens.json");
        Self {
            path,
            keychain: nexa_chatgpt_keychain(),
        }
    }

    /// Create a token store at a specific path (useful for testing).
    pub fn with_path(path: PathBuf) -> Self {
        Self {
            path,
            keychain: false,
        }
    }

    fn uses_keychain(&self, provider: &str) -> bool {
        self.keychain && provider == CHATGPT
    }

    pub fn load(&self, provider: &str) -> Option<OAuthTokens> {
        #[cfg(target_os = "macos")]
        if self.uses_keychain(provider) {
            let bytes = match security_framework::passwords::generic_password(nexa_item(provider)) {
                Ok(data) => data,
                Err(error) if error.code() == -25300 => return None,
                Err(error) => {
                    warn!(code = error.code(), "could not read Nexa Keychain item");
                    return None;
                },
            };
            return serde_json::from_slice(&bytes)
                .map_err(|_| {
                    warn!("invalid Nexa Keychain item");
                })
                .ok();
        }
        let path = self.path.display().to_string();
        let data = match std::fs::read_to_string(&self.path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                debug!(path = %path, provider, "token file not found");
                return None;
            },
            Err(e) => {
                warn!(
                    path = %path,
                    provider,
                    error = %e,
                    "token file read failed"
                );
                return None;
            },
        };

        let map: HashMap<String, OAuthTokens> = match serde_json::from_str(&data) {
            Ok(m) => m,
            Err(e) => {
                warn!(
                    path = %path,
                    provider,
                    error = %e,
                    "token file parse failed"
                );
                return None;
            },
        };

        match map.get(provider).cloned() {
            Some(tokens) => {
                debug!(path = %path, provider, "OAuth tokens loaded");
                Some(tokens)
            },
            None => {
                debug!(path = %path, provider, "provider not found in token store");
                None
            },
        }
    }

    pub fn save(&self, provider: &str, tokens: &OAuthTokens) -> Result<()> {
        #[cfg(target_os = "macos")]
        if self.uses_keychain(provider) {
            return security_framework::passwords::set_generic_password_options(
                &serde_json::to_vec(tokens)?,
                nexa_item(provider),
            )
            .map_err(|error| crate::Error::external("could not save Nexa Keychain item", error));
        }
        let path = self.path.display().to_string();
        info!(path = %path, provider, "saving OAuth tokens");

        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let mut map: HashMap<String, OAuthTokens> = std::fs::read_to_string(&self.path)
            .ok()
            .and_then(|d| serde_json::from_str(&d).ok())
            .unwrap_or_default();

        map.insert(provider.to_string(), tokens.clone());

        let data = serde_json::to_string_pretty(&map)?;
        std::fs::write(&self.path, &data)?;

        // Set file permissions to 0600 on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600))?;
        }

        info!(path = %path, provider, "OAuth tokens saved");
        Ok(())
    }

    pub fn delete(&self, provider: &str) -> Result<()> {
        #[cfg(target_os = "macos")]
        if self.uses_keychain(provider) {
            return match security_framework::passwords::delete_generic_password_options(nexa_item(
                provider,
            )) {
                Ok(()) => Ok(()),
                Err(error) if error.code() == -25300 => Ok(()),
                Err(error) => Err(crate::Error::external(
                    "could not remove Nexa Keychain item",
                    error,
                )),
            };
        }
        let path = self.path.display().to_string();
        info!(path = %path, provider, "deleting OAuth tokens");

        let data = match std::fs::read_to_string(&self.path) {
            Ok(d) => d,
            Err(_) => return Ok(()),
        };

        let mut map: HashMap<String, OAuthTokens> = serde_json::from_str(&data)?;
        map.remove(provider);

        let data = serde_json::to_string_pretty(&map)?;
        std::fs::write(&self.path, &data)?;
        Ok(())
    }

    pub fn list(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_to_string(&self.path)
            .ok()
            .and_then(|d| serde_json::from_str::<HashMap<String, OAuthTokens>>(&d).ok())
            .map(|m| {
                m.into_keys()
                    .filter(|name| !self.uses_keychain(name))
                    .collect()
            })
            .unwrap_or_default();
        if self.uses_keychain(CHATGPT) && self.load(CHATGPT).is_some() {
            names.push(CHATGPT.to_string());
        }
        names
    }
}

impl Default for TokenStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(feature = "nexa-keychain", target_os = "macos"))]
    #[test]
    fn native_profile_uses_keychain_only_for_the_default_config() {
        assert_eq!(
            nexa_chatgpt_keychain(),
            moltis_config::user_global_config_dir().as_ref() == Some(&moltis_config_dir())
        );
    }

    #[cfg(all(feature = "nexa-keychain", target_os = "macos"))]
    #[test]
    #[ignore = "requires a signed macOS test bundle with Nexa Keychain entitlements"]
    fn signed_keychain_round_trip() -> Result<()> {
        use security_framework::passwords::{
            delete_generic_password_options, generic_password, set_generic_password_options,
        };
        let account = format!("test-{}", uuid::Uuid::new_v4());
        let item = || nexa_item(&account);
        let err = |error| crate::Error::external("Nexa Keychain test", error);
        set_generic_password_options(b"first", item()).map_err(err)?;
        let result = (|| {
            assert_eq!(generic_password(item()).map_err(err)?, b"first");
            set_generic_password_options(b"second", item()).map_err(err)?;
            assert_eq!(generic_password(item()).map_err(err)?, b"second");
            Ok::<_, crate::Error>(())
        })();
        delete_generic_password_options(item()).map_err(err)?;
        result?;
        assert!(generic_password(item()).is_err_and(|e| e.code() == -25300));
        Ok(())
    }

    #[test]
    fn nexa_does_not_redirect_other_profiles_or_providers() {
        let mut store = TokenStore::with_path(PathBuf::from("isolated.json"));
        assert!(!store.uses_keychain(CHATGPT));
        store.keychain = true;
        assert!(store.uses_keychain(CHATGPT));
        assert!(!store.uses_keychain("github-copilot"));
        assert!(!store.uses_keychain("openai"));
    }
}
