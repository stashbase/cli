//! The secrets of a local agent run (`/v1/agent/secrets/resolve`).

use serde::{Deserialize, Serialize};

use crate::api::client;
use crate::models::api_client::{ApiPath, OutputError, RequestApiOptionResponse, RequestArgs};

#[derive(Serialize)]
struct ResolveRequest<'a> {
    session_id: &'a str,
    secrets: &'a [String],
}

#[derive(Deserialize)]
struct ResolveResponse {
    secrets: Vec<ResolvedSecret>,
}

#[derive(Deserialize)]
pub struct ResolvedSecret {
    /// The reference as it was requested.
    pub source: String,
    pub value: String,
}

/// Fetches every `vault/NAME` reference in one request. Fails when any of them can't be read.
pub async fn resolve(
    api_key: String,
    session_id: &str,
    references: &[String],
) -> Result<Vec<ResolvedSecret>, OutputError> {
    let args = RequestArgs {
        path: ApiPath::AgentSecretsResolve,
        query: None,
        api_key,
    };
    let request = ResolveRequest {
        session_id,
        secrets: references,
    };

    match client::post_request(args, Some(&request)).await? {
        RequestApiOptionResponse::Ok(response) => {
            serde_json::from_str::<ResolveResponse>(response.text.as_deref().unwrap_or_default())
                .map(|response| response.secrets)
                .map_err(|_| OutputError::failed_to_deserialize_response_body())
        }
        RequestApiOptionResponse::Err(error) => Err(error),
    }
}
