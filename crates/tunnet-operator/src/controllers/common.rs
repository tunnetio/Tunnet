use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use kube::api::{Patch, PatchParams};
use kube::runtime::controller::Action;
use kube::runtime::finalizer::{Event, finalizer};
use kube::{Api, Client, Resource, ResourceExt};
use serde::Serialize;
use uuid::Uuid;

use crate::auth::{self, AuthCredentials};
use crate::crds::{Condition, TunnetProxyClass};
use crate::enroll::{self, EnrolledNode};
use crate::resources::{self, NodeWorkloadSpec};
use crate::{FINALIZER, OperatorContext};

/// Thin wrapper: `anyhow::Error` does not implement [`std::error::Error`], which kube 4 requires.
#[derive(Debug)]
pub struct ReconcileError(pub anyhow::Error);

impl std::fmt::Display for ReconcileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for ReconcileError {}

impl From<anyhow::Error> for ReconcileError {
    fn from(err: anyhow::Error) -> Self {
        Self(err)
    }
}

fn map_finalizer_error(err: kube::runtime::finalizer::Error<ReconcileError>) -> ReconcileError {
    match err {
        kube::runtime::finalizer::Error::ApplyFailed(e)
        | kube::runtime::finalizer::Error::CleanupFailed(e) => e,
        kube::runtime::finalizer::Error::AddFinalizer(e) => ReconcileError(e.into()),
        kube::runtime::finalizer::Error::RemoveFinalizer(e) => ReconcileError(e.into()),
        kube::runtime::finalizer::Error::UnnamedObject => {
            ReconcileError(anyhow::anyhow!("object has no name"))
        }
        kube::runtime::finalizer::Error::InvalidFinalizer => {
            ReconcileError(anyhow::anyhow!("invalid finalizer path"))
        }
    }
}

pub fn error_policy<K>(_obj: Arc<K>, err: &ReconcileError, _ctx: Arc<OperatorContext>) -> Action {
    tracing::warn!(error = %err, "reconcile error");
    Action::requeue(Duration::from_secs(30))
}

pub fn ready_condition(condition_type: &str, ready: bool, message: Option<String>) -> Condition {
    Condition {
        condition_type: condition_type.to_string(),
        status: if ready { "True" } else { "False" }.into(),
        reason: None,
        message,
        last_transition_time: Some(Timestamp::now().to_string()),
    }
}

pub fn set_observed_generation(generation: i64) -> i64 {
    generation
}

pub async fn run_with_finalizer<K, ApplyFut, CleanupFut>(
    obj: Arc<K>,
    ctx: Arc<OperatorContext>,
    apply: impl FnOnce(Arc<K>, Arc<OperatorContext>) -> ApplyFut,
    cleanup: impl FnOnce(Arc<K>, Arc<OperatorContext>) -> CleanupFut,
) -> Result<Action, ReconcileError>
where
    K: Resource<Scope = kube::core::NamespaceResourceScope>
        + Clone
        + serde::de::DeserializeOwned
        + serde::Serialize
        + std::fmt::Debug
        + Send
        + Sync
        + 'static,
    K::DynamicType: Default,
    ApplyFut: std::future::Future<Output = Result<Action, ReconcileError>>,
    CleanupFut: std::future::Future<Output = Result<Action, ReconcileError>>,
{
    let ns = obj
        .namespace()
        .unwrap_or_else(|| ctx.operator_namespace.clone());
    let api: Api<K> = Api::namespaced(ctx.client.clone(), &ns);
    let ctx_for_finalizer = ctx.clone();
    finalizer(&api, FINALIZER, obj, move |event| {
        let ctx = ctx_for_finalizer.clone();
        async move {
            match event {
                Event::Apply(obj) => apply(obj, ctx.clone()).await,
                Event::Cleanup(obj) => cleanup(obj, ctx).await,
            }
        }
    })
    .await
    .map_err(map_finalizer_error)
}

pub async fn run_with_cluster_finalizer<K, ApplyFut, CleanupFut>(
    obj: Arc<K>,
    ctx: Arc<OperatorContext>,
    apply: impl FnOnce(Arc<K>, Arc<OperatorContext>) -> ApplyFut,
    cleanup: impl FnOnce(Arc<K>, Arc<OperatorContext>) -> CleanupFut,
) -> Result<Action, ReconcileError>
where
    K: Resource<Scope = kube::core::ClusterResourceScope>
        + Clone
        + serde::de::DeserializeOwned
        + serde::Serialize
        + std::fmt::Debug
        + Send
        + Sync
        + 'static,
    K::DynamicType: Default,
    ApplyFut: std::future::Future<Output = Result<Action, ReconcileError>>,
    CleanupFut: std::future::Future<Output = Result<Action, ReconcileError>>,
{
    let api: Api<K> = Api::all(ctx.client.clone());
    let ctx_for_finalizer = ctx.clone();
    finalizer(&api, FINALIZER, obj, move |event| {
        let ctx = ctx_for_finalizer.clone();
        async move {
            match event {
                Event::Apply(obj) => apply(obj, ctx.clone()).await,
                Event::Cleanup(obj) => cleanup(obj, ctx).await,
            }
        }
    })
    .await
    .map_err(map_finalizer_error)
}

pub async fn patch_status<K>(
    client: Client,
    namespace: Option<&str>,
    name: &str,
    status: &impl Serialize,
) -> anyhow::Result<()>
where
    K: Resource<Scope = kube::core::NamespaceResourceScope>
        + Clone
        + serde::de::DeserializeOwned
        + std::fmt::Debug,
    K::DynamicType: Default,
{
    let ns = namespace.ok_or_else(|| {
        anyhow::anyhow!("namespace required for namespaced resource status patch")
    })?;
    let api: Api<K> = Api::namespaced(client, ns);
    let patch = serde_json::json!({ "status": status });
    api.patch_status(name, &PatchParams::default(), &Patch::Merge(&patch))
        .await?;
    Ok(())
}

pub async fn patch_cluster_status<K>(
    client: Client,
    name: &str,
    status: &impl Serialize,
) -> anyhow::Result<()>
where
    K: Resource<Scope = kube::core::ClusterResourceScope>
        + Clone
        + serde::de::DeserializeOwned
        + std::fmt::Debug,
    K::DynamicType: Default,
{
    let api: Api<K> = Api::all(client);
    let patch = serde_json::json!({ "status": status });
    api.patch_status(name, &PatchParams::default(), &Patch::Merge(&patch))
        .await?;
    Ok(())
}

pub async fn load_proxy_class(
    ctx: &OperatorContext,
    name: Option<&str>,
) -> anyhow::Result<Option<TunnetProxyClass>> {
    let Some(name) = name else {
        return Ok(None);
    };
    let api: Api<TunnetProxyClass> = Api::all(ctx.client.clone());
    match api.get(name).await {
        Ok(pc) => Ok(Some(pc)),
        Err(kube::Error::Api(e)) if e.is_not_found() => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub async fn reconcile_node_workload(
    ctx: &OperatorContext,
    creds: &AuthCredentials,
    workload: &NodeWorkloadSpec,
    network_id: Uuid,
    kind: &str,
    labels: Option<&std::collections::HashMap<String, String>>,
    tags: Option<&[String]>,
) -> anyhow::Result<Vec<EnrolledNode>> {
    use tunnet_core::{ManagedState, PersistedState};

    let mut nodes = Vec::new();
    for ordinal in 0..workload.replicas {
        let hostname = if workload.replicas == 1 {
            workload.name.clone()
        } else {
            format!("{}-{}", workload.name, ordinal)
        };
        let secret_name = resources::node_secret_name(&workload.name, ordinal);

        // Reuse an existing identity Secret - re-enrolling every reconcile burns
        // mesh IPs and restarts pods (status patches re-trigger the controller).
        let node = if let Some(mut existing) =
            resources::load_node_secret(&ctx.client, &workload.namespace, &secret_name).await?
        {
            let needs_url_refresh = match &existing.persisted {
                PersistedState::Managed(ManagedState { control_url, .. }) => {
                    control_url != &creds.control_url
                }
                _ => true,
            };
            if needs_url_refresh {
                existing.persisted = PersistedState::Managed(ManagedState {
                    control_url: creds.control_url.clone(),
                    network_name: existing.network_name.clone(),
                    network_id: existing.network_id,
                    organization_id: existing.organization_id.clone(),
                    enrolled_at: Timestamp::now(),
                    management_url: None,
                    dashboard_url: None,
                    local_ui: Default::default(),
                });
                resources::upsert_node_secret(
                    ctx,
                    &workload.namespace,
                    &secret_name,
                    &existing,
                    workload.labels.clone(),
                )
                .await?;
            }
            if existing.hostname.is_empty() {
                existing.hostname = hostname;
            }
            existing
        } else {
            let node =
                enroll::enroll_node(ctx, creds, network_id, &hostname, kind, labels, tags).await?;
            resources::upsert_node_secret(
                ctx,
                &workload.namespace,
                &secret_name,
                &node,
                workload.labels.clone(),
            )
            .await?;
            node
        };
        nodes.push(node);
    }
    resources::upsert_statefulset(ctx, workload).await?;
    Ok(nodes)
}

/// Remove a workload and the nodes enrolled for it.
///
/// Each node Secret is deleted only after its node is deregistered: it holds the
/// endpoint ID a retry needs.
pub async fn cleanup_node_workload(
    client: &Client,
    creds: &AuthCredentials,
    namespace: &str,
    workload_name: &str,
    replicas: u32,
) -> anyhow::Result<()> {
    resources::delete_statefulset(
        client,
        namespace,
        &resources::statefulset_name(workload_name),
    )
    .await?;
    for ordinal in 0..replicas {
        let secret_name = resources::node_secret_name(workload_name, ordinal);
        let Some(node) = resources::load_node_secret(client, namespace, &secret_name).await? else {
            continue;
        };
        enroll::deregister_node(creds, node.network_id, &node.endpoint_id).await?;
        resources::delete_secret(client, namespace, &secret_name).await?;
    }
    Ok(())
}

pub fn workload_labels(name: &str, component: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        (
            "app.kubernetes.io/managed-by".into(),
            "tunnet-operator".into(),
        ),
        ("tunnet.io/workload".into(), name.into()),
        ("tunnet.io/component".into(), component.into()),
    ])
}

pub async fn load_credentials_for_crd(
    ctx: &OperatorContext,
    auth_secret_ref: Option<&crate::crds::AuthSecretRef>,
    control_url: Option<&str>,
    management_url: Option<&str>,
) -> anyhow::Result<AuthCredentials> {
    auth::load_auth_credentials(ctx, auth_secret_ref, control_url, management_url).await
}

pub fn nodes_from_status(
    endpoint_ids: &[(Uuid, String, String, String)],
) -> Vec<crate::crds::NodeStatus> {
    endpoint_ids
        .iter()
        .enumerate()
        .map(
            |(i, (_net, endpoint_id, hostname, mesh_ip))| crate::crds::NodeStatus {
                ordinal: Some(i as i32),
                hostname: hostname.clone(),
                endpoint_id: endpoint_id.clone(),
                mesh_ip: mesh_ip.clone(),
            },
        )
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use axum::body::Bytes;
    use axum::http::{Method, StatusCode, Uri};
    use axum::response::IntoResponse;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use serde_json::{Value, json};
    use tunnet_core::{AgentIdentity, ManagedState, PersistedState};

    use super::*;

    const NODE_SECRET: &str = "/api/v1/namespaces/apps/secrets/tni-apps-web-node-0";
    const STATEFULSET: &str = "/apis/apps/v1/namespaces/apps/statefulsets/tni-apps-web";
    const SDK_NODES: &str = "/api/v1/organizations/org/sdk-nodes";

    type Requests = Arc<Mutex<Vec<(Method, String, Value)>>>;

    fn node_secret(network_id: Uuid, endpoint_id: &str) -> Value {
        let state = PersistedState::Managed(ManagedState {
            control_url: "https://control.example".into(),
            network_name: "production".into(),
            network_id,
            organization_id: "org".into(),
            enrolled_at: Timestamp::UNIX_EPOCH,
            management_url: None,
            dashboard_url: None,
            local_ui: Default::default(),
        });
        let identity = AgentIdentity::from_bytes([7; 32]);
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": "tni-apps-web-node-0" },
            "data": {
                "identity.hex": BASE64.encode(hex::encode(identity.secret_bytes)),
                "state.json": BASE64.encode(serde_json::to_vec(&state).unwrap()),
                "endpointId": BASE64.encode(endpoint_id),
            },
        })
    }

    /// Serve the Kubernetes and management APIs and run the cleanup of `tni-apps-web`.
    async fn clean_up(
        secret: Option<Value>,
        deregister_status: StatusCode,
    ) -> (anyhow::Result<()>, Vec<(Method, String, Value)>) {
        let requests = Requests::default();
        let seen = requests.clone();
        let app = axum::Router::new().fallback(move |method: Method, uri: Uri, body: Bytes| {
            let path = uri.path().to_string();
            let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
            seen.lock()
                .unwrap()
                .push((method.clone(), path.clone(), body));
            let not_found = json!({
                "kind": "Status", "apiVersion": "v1", "status": "Failure",
                "reason": "NotFound", "message": "not found", "code": 404,
            });
            let (status, reply) = match (method, path.as_str(), &secret) {
                (Method::GET, NODE_SECRET, Some(secret)) => (StatusCode::OK, secret.clone()),
                (Method::DELETE, NODE_SECRET | STATEFULSET, _) => (
                    StatusCode::OK,
                    json!({ "kind": "Status", "apiVersion": "v1", "status": "Success" }),
                ),
                (Method::DELETE, SDK_NODES, _) => (deregister_status, json!({ "deleted": 1 })),
                _ => (StatusCode::NOT_FOUND, not_found),
            };
            async move { (status, axum::Json(reply)).into_response() }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });

        let client = Client::try_from(kube::Config::new(url.parse().unwrap())).unwrap();
        let creds = AuthCredentials {
            api_key: "key".into(),
            org_id: "org".into(),
            control_url: url.clone(),
            management_url: url,
        };
        let result = cleanup_node_workload(&client, &creds, "apps", "tni-apps-web", 1).await;
        let requests = std::mem::take(&mut *requests.lock().unwrap());
        (result, requests)
    }

    fn run<T>(test: impl Future<Output = T>) -> T {
        let _ = rustls::crypto::ring::default_provider().install_default();
        // SAFETY: set before the runtime starts; every test writes the same value.
        unsafe { std::env::set_var("TUNNET_ALLOW_PRIVATE_CONTROL_ENDPOINTS", "1") };
        tokio::runtime::Runtime::new().unwrap().block_on(test)
    }

    fn deletes(requests: &[(Method, String, Value)]) -> Vec<&str> {
        requests
            .iter()
            .filter(|(method, ..)| method == Method::DELETE)
            .map(|(_, path, _)| path.as_str())
            .collect()
    }

    #[test]
    fn cleanup_deregisters_the_enrolled_endpoint_before_deleting_its_secret() {
        let network_id = Uuid::from_u128(1);
        let (result, requests) = run(clean_up(
            Some(node_secret(network_id, "endpoint")),
            StatusCode::OK,
        ));

        result.expect("cleanup");
        assert_eq!(deletes(&requests), [STATEFULSET, SDK_NODES, NODE_SECRET]);
        let (.., body) = requests
            .iter()
            .find(|(_, path, _)| path == SDK_NODES)
            .unwrap();
        assert_eq!(
            body,
            &json!({ "items": [{ "networkId": network_id, "endpointId": "endpoint" }] })
        );
    }

    #[test]
    fn cleanup_keeps_the_secret_when_deregistration_fails() {
        let (result, requests) = run(clean_up(
            Some(node_secret(Uuid::from_u128(1), "endpoint")),
            StatusCode::INTERNAL_SERVER_ERROR,
        ));

        assert!(result.is_err());
        assert_eq!(deletes(&requests), [STATEFULSET, SDK_NODES]);
    }

    #[test]
    fn cleanup_succeeds_when_no_node_was_enrolled() {
        let (result, requests) = run(clean_up(None, StatusCode::OK));

        result.expect("cleanup");
        assert_eq!(deletes(&requests), [STATEFULSET]);
    }
}
