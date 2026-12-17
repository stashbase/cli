//! Sandboxes API (`/v1/sandboxes`), with the personal API key.

use std::time::Duration;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

use crate::api::client;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sandbox {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    /// creating, running, pausing, paused, resuming, deleting, deleted or error.
    pub state: String,
    pub vcpus: u32,
    pub memory_mib: u32,
    /// What it started with: `owner/name` for GitHub, else the link.
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct Jump {
    pub user: String,
    /// `host:port` of the sandbox's host.
    pub address: String,
    pub host_key: String,
    pub certificate: String,
}

#[derive(Debug, Deserialize)]
pub struct Guest {
    pub user: String,
    pub ip: String,
    pub host_key: String,
    pub certificate: String,
}

/// Certificates for this computer's key: one for the host's forwarding-only user, one for the
/// sandbox itself.
#[derive(Debug, Deserialize)]
pub struct Certificate {
    pub jump: Jump,
    pub guest: Guest,
}

#[derive(Deserialize)]
struct Data<T> {
    data: T,
}

#[derive(Deserialize)]
struct ErrorBody {
    error: ErrorCode,
}

#[derive(Deserialize)]
struct ErrorCode {
    code: String,
}

/// The server's error code, for callers that react to one (a sandbox not running yet).
#[derive(Debug)]
pub struct Refused {
    pub status: u16,
    pub code: String,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(message(&self.code, self.status))
    }
}

impl std::error::Error for Refused {}

impl Refused {
    /// The CLI's structured error (API Error, code, message, hint; or JSON with --json), like
    /// every other command's API errors.
    pub fn output(&self) -> crate::models::api_client::OutputError {
        crate::models::api_client::OutputError::Generic(
            crate::models::api_client::GenericOutputError {
                message: message(&self.code, self.status).to_owned(),
                code: (!self.code.is_empty()).then(|| self.code.clone()),
                status: Some(self.status),
                hint: hint(&self.code).map(str::to_owned),
                details: None,
            },
        )
    }
}

fn hint(code: &str) -> Option<&'static str> {
    match code {
        "sandbox_not_found" => Some("Run stashbase sandboxes list to see your cloud sandboxes."),
        "sandbox_limit_reached" => Some("Delete one with stashbase sandboxes delete <SANDBOX>."),
        "sandbox_not_running" | "sandbox_not_paused" => {
            Some("Check its state with stashbase sandboxes list.")
        }
        _ => None,
    }
}

fn message(code: &str, status: u16) -> &'static str {
    match code {
        "sandbox_not_found" => "No such cloud sandbox among yours in this workspace.",
        "sandbox_limit_reached" => "The workspace has reached its cloud sandbox limit. Delete one first.",
        "sandbox_name_taken" => "You already have a cloud sandbox with this name.",
        "access_suspended" => "Cloud sandbox access is suspended for this account. Contact support.",
        "sandbox_trial_card_required" => {
            "Start the free trial in the dashboard first (Agents > Sandboxes): it needs a card check, no charge."
        }
        "sandbox_hours_exhausted" => "This period's cloud sandbox hours are used up.",
        "sandbox_not_running" => "The cloud sandbox is not running.",
        "sandbox_not_paused" => "The cloud sandbox is not paused.",
        "conflict.terminal_unavailable" => "The cloud sandbox is starting or changing state; try again shortly.",
        "key_not_allowed" => {
            "This API key may not use cloud sandboxes. Create one with the Manage sandboxes permission in the dashboard."
        }
        "two_factor_required" => {
            "Connecting needs two-factor authentication on your account. Turn it on in the dashboard."
        }
        "invalid_request" => "The request was not valid (check the name and repository link).",
        "rate_limited" => "Too many requests; wait a minute and try again.",
        _ if status == 401 => "The API key was not accepted. Log in again with stashbase setup.",
        _ if status == 404 => "Cloud sandboxes are not available on this server.",
        _ => "The request failed on the server.",
    }
}

fn url(path: &str) -> String {
    format!("{}/v1/sandboxes{}", client::get_api_url(), path)
}

pub(crate) fn aborted() -> bool {
    crate::REQUEST_ABORTED.load(std::sync::atomic::Ordering::SeqCst)
}

/// Ctrl+C sets REQUEST_ABORTED: no new request starts, and a pending one stops. Polling loops
/// send a request every round, so they stop too.
async fn send<T: serde::de::DeserializeOwned>(request: reqwest::RequestBuilder) -> Result<T> {
    if aborted() {
        bail!("Cancelled.");
    }
    let abort = async {
        while !aborted() {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    };
    let sent = tokio::select! {
        sent = request.send() => sent,
        () = abort => bail!("Cancelled."),
    };
    let response = match sent {
        Ok(response) => response,
        Err(error) if error.is_timeout() => bail!("The request timed out."),
        Err(_) => bail!("Could not reach Stashbase. Check your connection."),
    };
    let status = response.status();
    let bytes = response.bytes().await.unwrap_or_default();
    if status.is_success() {
        return match serde_json::from_slice::<Data<T>>(&bytes) {
            Ok(body) => Ok(body.data),
            Err(_) => bail!("The server's answer could not be read."),
        };
    }
    let code = serde_json::from_slice::<ErrorBody>(&bytes)
        .map(|b| b.error.code)
        .unwrap_or_default();
    Err(Refused {
        status: status.as_u16(),
        code,
    }
    .into())
}

fn http(api_key: &str, method: reqwest::Method, path: &str) -> Result<reqwest::RequestBuilder> {
    let client = reqwest::Client::builder()
        .user_agent(client::CLI_USER_AGENT)
        .timeout(Duration::from_secs(client::get_request_timeout_secs()))
        .build()?;
    Ok(client.request(method, url(path)).bearer_auth(api_key))
}

pub async fn list(api_key: &str) -> Result<Vec<Sandbox>> {
    send(http(api_key, reqwest::Method::GET, "")?).await
}

pub async fn get(api_key: &str, id: &str) -> Result<Sandbox> {
    send(http(api_key, reqwest::Method::GET, &format!("/{id}"))?).await
}

pub async fn create(
    api_key: &str,
    name: Option<&str>,
    repo: Option<&str>,
    agent: Option<&str>,
    (vcpus, memory_mib): (u32, u32),
) -> Result<Sandbox> {
    // Only the fields given: the server takes a missing field as "none", not null.
    let mut body = serde_json::Map::new();
    body.insert("vcpus".into(), vcpus.into());
    body.insert("memory_mib".into(), memory_mib.into());
    for (field, value) in [("name", name), ("repo_url", repo), ("agent", agent)] {
        if let Some(value) = value.filter(|v| !v.trim().is_empty()) {
            body.insert(field.into(), value.into());
        }
    }
    send(http(api_key, reqwest::Method::POST, "")?.json(&body)).await
}

pub async fn change(api_key: &str, id: &str, action: &str) -> Result<Sandbox> {
    send(http(
        api_key,
        reqwest::Method::POST,
        &format!("/{id}/{action}"),
    )?)
    .await
}

/// An empty name removes it.
pub async fn rename(api_key: &str, id: &str, name: &str) -> Result<Sandbox> {
    let body = serde_json::json!({ "name": name });
    send(http(api_key, reqwest::Method::PATCH, &format!("/{id}"))?.json(&body)).await
}

pub async fn delete(api_key: &str, id: &str) -> Result<Sandbox> {
    send(http(api_key, reqwest::Method::DELETE, &format!("/{id}"))?).await
}

pub async fn certificate(api_key: &str, id: &str, public_key: &str) -> Result<Certificate> {
    let body = serde_json::json!({ "ssh_public_key": public_key });
    send(
        http(
            api_key,
            reqwest::Method::POST,
            &format!("/{id}/certificate"),
        )?
        .json(&body),
    )
    .await
}
