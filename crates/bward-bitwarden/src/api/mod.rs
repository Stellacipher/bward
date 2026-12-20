//! Bitwarden HTTP API client.

pub mod ciphers;
pub mod error;
pub mod prelogin;
pub mod sync;
pub mod token;
pub mod types;

pub use error::{ApiError, MfaContext};
pub use prelogin::PreloginResponse;
pub use token::{AuthTokens, LoginOutcome, MfaProvider, MfaRequest, PasswordLoginRequest};

use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

const USER_AGENT: &str = concat!("bward/", env!("CARGO_PKG_VERSION"));
const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Async HTTP client wrapping Bitwarden's REST endpoints.
#[derive(Debug, Clone)]
pub struct ApiClient {
    pub(crate) http: reqwest::Client,
    /// Base for API endpoints, no trailing slash (e.g. `https://api.bitwarden.com`
    /// for the cloud, or `https://self.hosted/api` for self-hosted).
    pub(crate) api_base: String,
    /// Base for identity endpoints, no trailing slash.
    pub(crate) identity_base: String,
    pub(crate) device_identifier: String,
}

/// Map a configured server URL to its API + identity bases.
///
/// Bitwarden's official cloud serves API and identity on dedicated subdomains
/// with no path prefix; self-hosted instances serve everything under one host
/// at `/api` and `/identity`.
fn derive_bases(server: &url::Url) -> (String, String) {
    let host = server.host_str().unwrap_or("").to_ascii_lowercase();
    match host.as_str() {
        "vault.bitwarden.com" | "bitwarden.com" | "www.bitwarden.com" => (
            "https://api.bitwarden.com".to_string(),
            "https://identity.bitwarden.com".to_string(),
        ),
        "vault.bitwarden.eu" | "bitwarden.eu" => (
            "https://api.bitwarden.eu".to_string(),
            "https://identity.bitwarden.eu".to_string(),
        ),
        _ => {
            let base = server.as_str().trim_end_matches('/');
            (format!("{base}/api"), format!("{base}/identity"))
        }
    }
}

impl ApiClient {
    /// Build a new client. `server_url` must parse to a base URL (scheme + host).
    /// `device_identifier` should be a stable per-installation UUID v4 (callers
    /// generate once and persist in config).
    pub fn new(server_url: &str, device_identifier: String) -> Result<Self, ApiError> {
        let server_url = url::Url::parse(server_url)
            .map_err(|e| ApiError::BadServerUrl(format!("parse: {e}")))?;
        if server_url.cannot_be_a_base() {
            return Err(ApiError::BadServerUrl("not a base URL".into()));
        }
        let (api_base, identity_base) = derive_bases(&server_url);
        // Bitwarden's /accounts/prelogin returns the account's REAL KDF settings
        // only to requests that identify a client (name + non-empty version);
        // without these headers it returns a generic anti-enumeration default
        // (e.g. 600000 iterations). Deriving with the wrong iteration count
        // yields the wrong master key, so a correct password is rejected as
        // "invalid master password". These headers are required for login to work.
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("bitwarden-client-name"),
            HeaderValue::from_static("cli"),
        );
        headers.insert(
            HeaderName::from_static("bitwarden-client-version"),
            HeaderValue::from_static(CLIENT_VERSION),
        );
        headers.insert(
            HeaderName::from_static("device-type"),
            HeaderValue::from_static("8"), // Linux desktop; matches the token form's deviceType
        );
        let http = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .default_headers(headers)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(ApiError::Network)?;
        Ok(Self {
            http,
            api_base,
            identity_base,
            device_identifier,
        })
    }

    /// Build a URL for an API endpoint. `path` must start with `/`.
    pub(crate) fn api_url(&self, path: &str) -> Result<url::Url, ApiError> {
        url::Url::parse(&format!("{}{}", self.api_base, path))
            .map_err(|e| ApiError::BadServerUrl(format!("api url {path}: {e}")))
    }

    /// Build a URL for an identity endpoint. `path` must start with `/`.
    pub(crate) fn identity_url(&self, path: &str) -> Result<url::Url, ApiError> {
        url::Url::parse(&format!("{}{}", self.identity_base, path))
            .map_err(|e| ApiError::BadServerUrl(format!("identity url {path}: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_with_valid_url_succeeds() {
        let c = ApiClient::new("https://vault.bitwarden.com", "uuid".into()).unwrap();
        assert_eq!(c.device_identifier, "uuid");
    }

    #[test]
    fn new_with_garbage_url_errors() {
        let err = ApiClient::new("not a url", "uuid".into()).unwrap_err();
        assert!(matches!(err, ApiError::BadServerUrl(_)));
    }

    #[test]
    fn official_cloud_uses_dedicated_subdomains() {
        let c = ApiClient::new("https://vault.bitwarden.com", "uuid".into()).unwrap();
        assert_eq!(
            c.api_url("/sync").unwrap().as_str(),
            "https://api.bitwarden.com/sync"
        );
        // prelogin and connect/token both live on the identity service.
        assert_eq!(
            c.identity_url("/accounts/prelogin").unwrap().as_str(),
            "https://identity.bitwarden.com/accounts/prelogin"
        );
        assert_eq!(
            c.identity_url("/connect/token").unwrap().as_str(),
            "https://identity.bitwarden.com/connect/token"
        );
    }

    #[test]
    fn eu_cloud_uses_eu_subdomains() {
        let c = ApiClient::new("https://vault.bitwarden.eu", "uuid".into()).unwrap();
        assert_eq!(
            c.api_url("/sync").unwrap().as_str(),
            "https://api.bitwarden.eu/sync"
        );
        assert_eq!(
            c.identity_url("/connect/token").unwrap().as_str(),
            "https://identity.bitwarden.eu/connect/token"
        );
    }

    #[test]
    fn self_hosted_uses_path_prefixes() {
        let c = ApiClient::new("https://vault.example.com", "uuid".into()).unwrap();
        assert_eq!(
            c.api_url("/sync").unwrap().as_str(),
            "https://vault.example.com/api/sync"
        );
        assert_eq!(
            c.identity_url("/connect/token").unwrap().as_str(),
            "https://vault.example.com/identity/connect/token"
        );
    }

    #[test]
    fn self_hosted_preserves_subpath() {
        let c = ApiClient::new("https://vault.example.com/bw", "uuid".into()).unwrap();
        assert_eq!(
            c.api_url("/sync").unwrap().as_str(),
            "https://vault.example.com/bw/api/sync"
        );
    }
}
