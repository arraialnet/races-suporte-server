//! Internal authorization service client. Must be called at admission and
//! periodically while a relay is active. No fallback when the API fails.
use crate::races_auth::Grant;
use serde::Deserialize;
use std::time::Duration;

#[derive(Clone)]
pub struct LiveAuth {
    client: reqwest::Client,
    url: String,
    token: String,
}

#[derive(Deserialize)]
struct Response {
    active: bool,
    expires_at: u64,
}

impl LiveAuth {
    pub fn from_env() -> Result<Self, &'static str> {
        let url = std::env::var("RACES_INTERNAL_URL").map_err(|_| "missing internal URL")?;
        let parsed = reqwest::Url::parse(&url).map_err(|_| "invalid internal URL")?;
        if parsed.scheme() != "https" || parsed.host_str().is_none() || !parsed.username().is_empty()
            || parsed.password().is_some() || parsed.fragment().is_some() || parsed.query().is_some() {
            return Err("internal URL must be HTTPS without embedded credentials");
        }
        let token = std::env::var("RACES_INTERNAL_TOKEN").map_err(|_| "missing internal token")?;
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err("invalid internal token");
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build().map_err(|_| "internal client initialization failed")?;
        Ok(Self { client, url, token })
    }

    pub async fn active(&self, grant: &Grant, now: u64) -> bool {
        if !matches!(grant.endpoint.as_str(), "tech" | "customer") { return false; }
        let response = self.client.post(&self.url)
            .bearer_auth(&self.token)
            .json(&serde_json::json!({
                "session": grant.session,
                "endpoint": grant.endpoint,
                "key": base64::encode(grant.endpoint_key),
            }))
            .send().await;
        let Ok(response) = response else { return false; };
        if response.status() != reqwest::StatusCode::OK { return false; }
        let Ok(body) = response.json::<Response>().await else { return false; };
        body.active && body.expires_at > now
    }
}
