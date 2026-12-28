use serde::{de::DeserializeOwned, Deserialize, Serialize};

use super::client;
use crate::models::api_client::{ApiPath, OutputError, RequestApiOptionResponse, RequestArgs};

#[derive(Debug, Deserialize)]
pub struct StartedLogin {
    pub device_code: String,
    pub user_code: String,
    pub url: String,
    /// Seconds until the code expires.
    pub expires_in: u64,
}

// No `Debug`: it holds the API key.
#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LoginStatus {
    Pending,
    Expired,
    Approved {
        api_key: String,
        workspace_name: String,
    },
}

pub async fn start(device_name: &str) -> Result<StartedLogin, OutputError> {
    #[derive(Serialize)]
    struct Body<'a> {
        device_name: &'a str,
    }
    post(None, &Body { device_name }).await
}

pub async fn status(device_code: &str) -> Result<LoginStatus, OutputError> {
    #[derive(Serialize)]
    struct Body<'a> {
        device_code: &'a str,
    }
    post(Some("token"), &Body { device_code }).await
}

async fn post<T: DeserializeOwned>(
    path: Option<&'static str>,
    body: &impl Serialize,
) -> Result<T, OutputError> {
    let args = RequestArgs {
        // This is how the CLI gets a key, so there is none yet.
        api_key: String::new(),
        path: ApiPath::CliLogin { path },
        query: None,
    };
    match client::post_request(args, Some(body)).await? {
        RequestApiOptionResponse::Ok(response) => {
            serde_json::from_str(response.text.as_deref().unwrap_or_default())
                .map_err(|_| OutputError::failed_to_deserialize_response_body())
        }
        RequestApiOptionResponse::Err(error) => Err(error),
    }
}
