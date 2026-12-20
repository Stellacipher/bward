//! GET /sync and GET /accounts/revision-date (API base).

use crate::api::types::SyncResponse;
use crate::api::{ApiClient, ApiError};

impl ApiClient {
    /// When the account's vault last changed, in unix milliseconds. Much
    /// cheaper than a full sync, so it is used to decide whether one is needed.
    pub async fn revision_date(&self, access_token: &str) -> Result<i64, ApiError> {
        let url = self.api_url("/accounts/revision-date")?;
        let resp = self.http.get(url).bearer_auth(access_token).send().await?;
        let status = resp.status().as_u16();
        let body = resp.text().await?;
        match status {
            200 => body.trim().trim_matches('"').parse().map_err(|_| {
                ApiError::BadResponseContent("revision-date is not a timestamp".into())
            }),
            401 => Err(ApiError::Unauthorized),
            _ => Err(ApiError::Http { status, body }),
        }
    }

    pub async fn sync(&self, access_token: &str) -> Result<SyncResponse, ApiError> {
        let url = self.api_url("/sync")?;
        let resp = self.http.get(url).bearer_auth(access_token).send().await?;
        let status = resp.status();
        if status.as_u16() == 401 {
            return Err(ApiError::Unauthorized);
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ApiError::Http {
                status: status.as_u16(),
                body,
            });
        }
        // Read raw bytes (reqwest transparently decompresses gzip/br/deflate/zstd)
        // then parse, so a shape mismatch surfaces as a precise serde error with
        // the offending field rather than a generic body-read failure.
        let encoding = resp
            .headers()
            .get(reqwest::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("identity")
            .to_string();
        let raw = resp.bytes().await?;
        let body: SyncResponse = serde_json::from_slice(&raw).map_err(|e| {
            tracing::warn!(
                target: "bward::debug",
                "sync parse failed (content-encoding={encoding}, {} bytes): {e}",
                raw.len()
            );
            ApiError::BadResponseShape(e)
        })?;
        Ok(body)
    }
}
