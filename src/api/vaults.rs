use super::client;
use crate::{
    cmd::{shared::Order, vaults::VaultSortBy},
    models::{
        api_client::{
            ApiPath, DeleteRequestApiResponse, GetRequestApiResponse, OutputError,
            RequestApiOptionResponse, RequestArgs,
        },
        vaults::{CreateVaultPayload, UpdateVaultPayload},
    },
};

fn request(api_key: String, path: ApiPath) -> RequestArgs {
    RequestArgs {
        api_key,
        path,
        query: None,
    }
}

pub async fn list(
    api_key: String,
    search: Option<String>,
    sort_by: Option<VaultSortBy>,
    order: Option<Order>,
    page: Option<usize>,
    page_size: Option<usize>,
) -> Result<GetRequestApiResponse, OutputError> {
    let query = [
        ("sort_by", sort_by.map(|value| value.to_string())),
        ("order", order.map(|value| value.to_string())),
        ("search", search),
        ("page", page.map(|value| value.to_string())),
        ("page_size", page_size.map(|value| value.to_string())),
    ]
    .into_iter()
    .filter_map(|(name, value)| Some((name.to_owned(), value?)))
    .collect();

    client::get_request(RequestArgs {
        api_key,
        path: ApiPath::Vaults(None),
        query: Some(query),
    })
    .await
}

pub async fn get(api_key: String, vault: String) -> Result<GetRequestApiResponse, OutputError> {
    client::get_request(request(api_key, ApiPath::Vaults(Some(vault)))).await
}

/// Without a vault, the one the vault API key belongs to.
pub async fn get_dashboard_url(
    api_key: String,
    vault: Option<String>,
) -> Result<GetRequestApiResponse, OutputError> {
    let path = match vault {
        Some(vault) => ApiPath::Vaults(Some(format!("{vault}/dashboard-url"))),
        None => ApiPath::CurrentVault {
            path: Some("dashboard-url".to_owned()),
        },
    };

    client::get_request(request(api_key, path)).await
}

pub async fn create(
    api_key: String,
    data: &CreateVaultPayload,
) -> Result<RequestApiOptionResponse, OutputError> {
    client::post_request(request(api_key, ApiPath::Vaults(None)), Some(data)).await
}

pub async fn update(
    api_key: String,
    vault: String,
    data: &UpdateVaultPayload,
) -> Result<RequestApiOptionResponse, OutputError> {
    client::patch_request(request(api_key, ApiPath::Vaults(Some(vault))), Some(data)).await
}

pub async fn delete(
    api_key: String,
    vault: String,
) -> Result<DeleteRequestApiResponse, OutputError> {
    client::delete_request(request(api_key, ApiPath::Vaults(Some(vault)))).await
}
