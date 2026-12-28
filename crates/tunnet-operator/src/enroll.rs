use std::collections::HashMap;
use std::time::Duration;

use anyhow::Context;
use jiff::Timestamp;
use reqwest::{StatusCode, Url};
use serde::Deserialize;
use tunnet_core::control::ManagementClient;
use tunnet_core::{AgentIdentity, ManagedState, PersistedState};
use uuid::Uuid;

use crate::OperatorContext;
use crate::auth::AuthCredentials;
use crate::crds::NetworkRef;

#[derive(Clone)]
pub struct EnrolledNode {
    pub identity: AgentIdentity,
    pub endpoint_id: String,
    pub hostname: String,
    pub network_id: Uuid,
    pub network_name: String,
    pub organization_id: String,
    pub mesh_ip: String,
    pub persisted: PersistedState,
}

/// The network ID of `network_ref`, looked up in the management API if only a name is set.
pub async fn resolve_network_id(
    creds: &AuthCredentials,
    network_ref: &NetworkRef,
) -> anyhow::Result<Uuid> {
    let (None, Some(name)) = (&network_ref.id, &network_ref.name) else {
        return network_ref.network_id();
    };

    #[derive(Deserialize)]
    struct Network {
        id: Uuid,
    }

    // Applies Core's rules for management URLs, such as refusing private addresses.
    ManagementClient::new(creds.management_url.clone())?;
    let mut url = Url::parse(&creds.management_url).context("parse management URL")?;
    url.path_segments_mut()
        .map_err(|()| anyhow::anyhow!("management URL cannot be a base"))?
        .pop_if_empty()
        .extend([
            "api",
            "v1",
            "organizations",
            &creds.org_id,
            "sdk-nodes",
            "network",
        ]);
    url.query_pairs_mut().append_pair("name", name);

    let response = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()?
        .get(url)
        .bearer_auth(&creds.api_key)
        .send()
        .await
        .context("look up networkRef.name")?;
    match response.status() {
        StatusCode::OK => {
            let network: Network = response.json().await.context("parse network")?;
            Ok(network.id)
        }
        StatusCode::NOT_FOUND => anyhow::bail!(
            "networkRef.name {name}: no such network, the API key has no access to it, \
             or the management API is too old to look up names"
        ),
        status => anyhow::bail!("look up networkRef.name {name}: {status}"),
    }
}

pub async fn enroll_node(
    ctx: &OperatorContext,
    creds: &AuthCredentials,
    network_id: Uuid,
    hostname: &str,
    kind: &str,
    labels: Option<&HashMap<String, String>>,
    tags: Option<&[String]>,
) -> anyhow::Result<EnrolledNode> {
    let identity = AgentIdentity::generate();
    let endpoint_id = identity.endpoint_id_hex();

    let metadata = serde_json::json!({
        "hostname": hostname,
        "kind": kind,
        "operatorManaged": true,
        "reportedAt": Timestamp::now().to_string(),
    });

    let client = ManagementClient::new(creds.management_url.clone())?;
    let response = client
        .register_sdk_node(
            &creds.api_key,
            &creds.org_id,
            network_id,
            &endpoint_id,
            hostname,
            Some(metadata),
            Some(kind),
            labels,
            Some(ctx.node_expires_in.as_str()),
            tags,
        )
        .await?;

    let mesh_ip = response
        .snapshot
        .memberships
        .iter()
        .find(|m| m.network_id == network_id)
        .map(|m| m.assigned_ipv4.to_string())
        .unwrap_or_else(|| "0.0.0.0".into());

    let persisted = PersistedState::Managed(ManagedState {
        control_url: creds.control_url.clone(),
        network_name: response.network_name.clone(),
        network_id: response.network_id,
        organization_id: response.organization_id.clone(),
        enrolled_at: Timestamp::now(),
        management_url: None,
        dashboard_url: None,
        local_ui: Default::default(),
    });

    Ok(EnrolledNode {
        identity,
        endpoint_id,
        hostname: hostname.to_string(),
        network_id: response.network_id,
        network_name: response.network_name,
        organization_id: response.organization_id,
        mesh_ip,
        persisted,
    })
}

pub async fn deregister_nodes(
    creds: &AuthCredentials,
    items: &[(Uuid, String)],
) -> anyhow::Result<u32> {
    if items.is_empty() {
        return Ok(0);
    }
    let refs: Vec<(Uuid, &str)> = items.iter().map(|(n, e)| (*n, e.as_str())).collect();
    let client = ManagementClient::new(creds.management_url.clone())?;
    client
        .delete_devices(&creds.api_key, &creds.org_id, &refs)
        .await
}

#[cfg(test)]
mod tests {
    use axum::Json;
    use axum::extract::{Path, Query};
    use axum::http::HeaderMap;
    use axum::routing::get;
    use serde_json::{Value, json};

    use super::*;

    const NETWORK_ID: Uuid = Uuid::from_u128(1);

    async fn lookup(
        Path(org_id): Path<String>,
        Query(query): Query<HashMap<String, String>>,
        headers: HeaderMap,
    ) -> (StatusCode, Json<Value>) {
        assert_eq!(org_id, "org");
        assert_eq!(headers["authorization"], "Bearer key");
        if query["name"] == "prod & staging" {
            (StatusCode::OK, Json(json!({ "id": NETWORK_ID })))
        } else {
            (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" })))
        }
    }

    fn resolve(network_ref: NetworkRef) -> anyhow::Result<Uuid> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        // SAFETY: set before the runtime starts; every test writes the same value.
        unsafe { std::env::set_var("TUNNET_ALLOW_PRIVATE_CONTROL_ENDPOINTS", "1") };
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let app = axum::Router::new().route(
                "/api/v1/organizations/{org_id}/sdk-nodes/network",
                get(lookup),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await });
            let creds = AuthCredentials {
                api_key: "key".into(),
                org_id: "org".into(),
                control_url: url.clone(),
                management_url: url,
            };
            resolve_network_id(&creds, &network_ref).await
        })
    }

    #[test]
    fn a_network_name_is_looked_up() {
        let id = resolve(NetworkRef {
            id: None,
            name: Some("prod & staging".into()),
        });
        assert_eq!(id.unwrap(), NETWORK_ID);
    }

    #[test]
    fn an_unknown_network_name_is_reported() {
        let error = resolve(NetworkRef {
            id: None,
            name: Some("missing".into()),
        })
        .unwrap_err();
        assert!(error.to_string().contains("networkRef.name missing"));
    }

    #[test]
    fn a_network_id_takes_precedence_over_the_name() {
        let id = Uuid::from_u128(2);
        let resolved = resolve(NetworkRef {
            id: Some(id.to_string()),
            name: Some("missing".into()),
        });
        assert_eq!(resolved.unwrap(), id);
    }
}
