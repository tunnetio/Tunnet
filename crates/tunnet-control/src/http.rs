use axum::body::Body;
use axum::extract::{ConnectInfo, FromRequest, State, WebSocketUpgrade};
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use serde_json::json;
use std::collections::BTreeSet;
use std::net::SocketAddr;
use tower_http::trace::TraceLayer;
use tunnet_common::{
    EndpointSnapshot, EnrollRequest, EnrollResponse, EnrollStatusRequest, EnrollStatusResponse,
    PollRequest, RegisterRequest,
};

use crate::auth::{AuthError, authenticate};
use crate::state::SharedState;
use crate::ws::run_ws;

pub async fn serve(state: SharedState) -> anyhow::Result<()> {
    let public = Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/v1/enroll", post(enroll_handler))
        .route("/v1/enroll/status", post(enroll_status_handler))
        .route("/v1/register", post(register_handler))
        .route("/v1/poll", post(poll_handler))
        .route(
            "/v1/device/labels",
            get(crate::device_handlers::get_device_labels_handler),
        )
        .route(
            "/v1/device/labels",
            patch(crate::device_handlers::patch_device_labels_handler),
        )
        .route(
            "/v1/device/tags",
            get(crate::device_handlers::get_device_tags_handler),
        )
        .route(
            "/v1/device/tags",
            patch(crate::device_handlers::patch_device_tags_handler),
        )
        .route(
            "/v1/device/expiry",
            patch(crate::device_handlers::patch_device_expiry_handler),
        )
        .route("/v1/ws", get(ws_handler))
        .route(
            "/v1/edge/register",
            post(crate::tunnels::edge_register_handler),
        )
        .route(
            "/v1/edge/heartbeat",
            post(crate::tunnels::edge_heartbeat_handler),
        )
        .route(
            "/v1/edge/traffic",
            post(crate::tunnels::edge_traffic_handler),
        )
        .route("/v1/edge/usage", post(crate::tunnels::edge_usage_handler))
        .route(
            "/v1/connectivity-relay/register",
            post(crate::connectivity_relay::connectivity_relay_register_handler),
        )
        .route(
            "/v1/connectivity-relay/heartbeat",
            post(crate::connectivity_relay::connectivity_relay_heartbeat_handler),
        )
        .route(
            "/v1/connectivity-relay/usage",
            post(crate::connectivity_relay::connectivity_relay_usage_handler),
        )
        .route("/v1/tunnels", post(crate::tunnels::create_tunnel_handler))
        .route(
            "/v1/tunnels/ready",
            post(crate::tunnels::tunnel_ready_handler),
        )
        .route(
            "/v1/tunnels/stopped",
            post(crate::tunnels::tunnel_stopped_handler),
        )
        .route(
            "/v1/tunnels/failed",
            post(crate::tunnels::tunnel_failed_handler),
        )
        .route(
            "/v1/subnet-routes",
            post(crate::tunnels::create_subnet_route_handler),
        )
        .route(
            "/v1/ssh-recordings",
            post(crate::ssh::upload_ssh_recording_handler),
        )
        .route(
            "/v1/ssh-sessions",
            get(crate::ssh::list_ssh_sessions_handler),
        )
        .route(
            "/v1/ssh-recordings/list",
            get(crate::ssh::list_ssh_recordings_handler),
        )
        .route(
            "/v1/ssh-recordings/{session_id}/cast",
            get(crate::ssh::get_ssh_recording_cast_handler),
        )
        .route(
            "/v1/ssh/auth/evaluate",
            post(crate::ssh_auth::evaluate_ssh_auth_handler),
        )
        .route(
            "/v1/ssh/auth/poll",
            post(crate::ssh_auth::poll_ssh_auth_handler),
        )
        .route(
            "/v1/ssh/auth/verify",
            post(crate::ssh_auth::verify_ssh_auth_handler),
        )
        .with_state(state.clone())
        .layer(TraceLayer::new_for_http());

    let internal = Router::new()
        .route("/metrics", get(metrics_handler))
        .route("/ready", get(ready_handler))
        .with_state(state.clone());

    let public_listener = tokio::net::TcpListener::bind(&state.args.bind).await?;
    let internal_listener = tokio::net::TcpListener::bind(&state.args.internal_bind).await?;

    tracing::info!(bind = %state.args.bind, internal = %state.args.internal_bind, "listening");

    let public_srv = axum::serve(
        public_listener,
        public.into_make_service_with_connect_info::<SocketAddr>(),
    );
    let internal_srv = axum::serve(internal_listener, internal);

    tokio::try_join!(public_srv, internal_srv)?;
    Ok(())
}

// ---------- helpers ----------

fn err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({ "error": msg }))).into_response()
}

// ---------- enroll ----------

const DEFAULT_NETWORK_NAME: &str = "default";
const DEFAULT_NETWORK_CIDR: &str = "10.7.0.0/24";
const DEFAULT_NETWORK_MTU: i32 = 1280;

/// `EnrollRequest` of the pinned Core release has no `tags` yet.
#[derive(serde::Deserialize)]
struct EnrollBody {
    #[serde(flatten)]
    enroll: EnrollRequest,
    #[serde(default)]
    tags: Vec<String>,
}

async fn enroll_handler(
    State(state): State<SharedState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(body): Json<EnrollBody>,
) -> Response {
    let outcome = enroll_inner(&state, body.enroll, &body.tags, Some(addr.ip())).await;
    match outcome {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err((code, msg)) => {
            state.metrics.http_request("enroll", code.as_str());
            tracing::warn!(status = %code, error = %msg, "enrollment failed");
            err(code, &msg)
        }
    }
}

async fn enroll_status_handler(
    State(state): State<SharedState>,
    Json(req): Json<EnrollStatusRequest>,
) -> Response {
    match enroll_status_inner(&state, req).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err((code, msg)) => err(code, &msg),
    }
}

async fn enroll_inner(
    state: &SharedState,
    req: EnrollRequest,
    tags: &[String],
    public_ip: Option<std::net::IpAddr>,
) -> Result<EnrollResponse, (StatusCode, String)> {
    tunnet_common::validate_endpoint_id(&req.endpoint_id)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid endpoint_id".into()))?;
    if req.hostname.len() > 253 {
        return Err((StatusCode::BAD_REQUEST, "hostname too long".into()));
    }

    if let Some(meta) = &req.metadata
        && meta.get("direct_upgrade").is_some()
    {
        tracing::info!(
            endpoint_id = %req.endpoint_id,
            "direct → managed upgrade enroll"
        );
    }

    let token = req
        .enrollment_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty());
    let org_slug = req
        .organization_slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let requested_tags = normalize_requested_tags(tags)?;

    let (organization_id, network_id, membership_status, tags, requested_tags) =
        match (token, org_slug) {
            (Some(token), None) => {
                let (org_id, net_id, token_tags) = lookup_enrollment_token(state, token).await?;
                let tags = tags_from_token(token_tags, requested_tags)?;
                (org_id, net_id, "active".to_string(), tags, Vec::new())
            }
            (None, Some(slug)) => {
                let (org_id, net_id, status) = resolve_quick_enroll(state, slug, &req).await?;
                (org_id, net_id, status, Vec::new(), requested_tags)
            }
            (Some(_), Some(_)) => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "provide either enrollment_token or organization_slug, not both".into(),
                ));
            }
            (None, None) => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "enrollment_token or organization_slug is required".into(),
                ));
            }
        };

    let device_type = req
        .metadata
        .as_ref()
        .and_then(|m| m.get("kind"))
        .and_then(|k| k.as_str())
        .unwrap_or("agent")
        .to_string();

    let expires_in = crate::device_handlers::resolve_enroll_expires_in(
        &state.pool,
        &organization_id,
        req.expires_in.as_deref(),
    )
    .await?;

    let resp = crate::register::register_device(
        &state.pool,
        &state.policy_key,
        &state.audit,
        crate::register::RegisterDeviceParams {
            endpoint_id: req.endpoint_id.clone(),
            organization_id: organization_id.clone(),
            network_id,
            hostname: req.hostname.clone(),
            os: req.os.clone(),
            agent_version: req.agent_version.clone(),
            device_type,
            metadata: req.metadata.clone(),
            labels: req.labels.clone(),
            expires_in,
            public_ip,
            membership_status,
            tags,
            requested_tags,
            enrollment_token_hash: token.map(crate::token_hash::hash_token),
        },
    )
    .await?;

    state.metrics.http_request("enroll", "200");
    Ok(resp)
}

/// Most tags that a node may request.
const MAX_REQUESTED_TAGS: usize = 32;

fn normalize_requested_tags(raw: &[String]) -> Result<Vec<String>, (StatusCode, String)> {
    let tags: BTreeSet<String> = raw
        .iter()
        .map(|tag| crate::device_handlers::normalize_tag_name(tag))
        .filter(|tag| !tag.is_empty())
        .collect();
    if tags.len() > MAX_REQUESTED_TAGS {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("at most {MAX_REQUESTED_TAGS} tags can be requested"),
        ));
    }
    if let Some(tag) = tags.iter().find(|tag| !is_tag_name(tag)) {
        return Err((StatusCode::BAD_REQUEST, format!("invalid tag: {tag:?}")));
    }
    Ok(tags.into_iter().collect())
}

/// The rule of `tagNameSchema` in the management API.
fn is_tag_name(tag: &str) -> bool {
    let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    tag.len() <= 64
        && tag.starts_with(plain)
        && tag.chars().all(|c| plain(c) || c == '-' || c == '_')
}

/// The tags a node gets from its token: those it requests, or else all of them.
fn tags_from_token(
    token_tags: Vec<String>,
    requested: Vec<String>,
) -> Result<Vec<String>, (StatusCode, String)> {
    if requested.is_empty() {
        return Ok(token_tags);
    }
    if let Some(tag) = requested.iter().find(|tag| !token_tags.contains(tag)) {
        return Err((
            StatusCode::FORBIDDEN,
            format!("the enrollment token does not allow tag: {tag}"),
        ));
    }
    Ok(requested)
}

async fn lookup_enrollment_token(
    state: &SharedState,
    token: &str,
) -> Result<(String, uuid::Uuid, Vec<String>), (StatusCode, String)> {
    let token_hash = crate::token_hash::hash_token(token);

    let row: Option<(String, uuid::Uuid, Option<Vec<String>>)> = sqlx::query_as(
        "SELECT n.organization_id, et.network_id, et.tags \
         FROM enrollment_tokens et \
         JOIN networks n ON n.id = et.network_id \
         WHERE et.token_hash = $1 \
           AND et.used_at IS NULL AND et.expires_at > now() \
         ",
    )
    .bind(&token_hash)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("db: {e}")))?;

    let (organization_id, network_id, tags) = row.ok_or_else(|| {
        state.metrics.auth_failure("bad_enroll_token");
        (
            StatusCode::UNAUTHORIZED,
            "invalid or expired enrollment token".into(),
        )
    })?;

    Ok((organization_id, network_id, tags.unwrap_or_default()))
}

async fn resolve_quick_enroll(
    state: &SharedState,
    slug: &str,
    req: &EnrollRequest,
) -> Result<(String, uuid::Uuid, String), (StatusCode, String)> {
    if slug.len() > 128 {
        return Err((StatusCode::BAD_REQUEST, "organization_slug too long".into()));
    }

    let org: Option<(String, bool)> =
        sqlx::query_as("SELECT id, quick_enroll_enabled FROM organization WHERE slug = $1")
            .bind(slug)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("db: {e}")))?;

    let (organization_id, quick_enroll_enabled) = org.ok_or_else(|| {
        state.metrics.auth_failure("bad_quick_enroll");
        (StatusCode::NOT_FOUND, "organization not found".into())
    })?;

    if !quick_enroll_enabled {
        return Err((
            StatusCode::FORBIDDEN,
            "quick enroll is disabled for this organization".into(),
        ));
    }

    let network_id = resolve_quick_enroll_network(state, &organization_id, req).await?;
    Ok((organization_id, network_id, "pending".to_string()))
}

async fn resolve_quick_enroll_network(
    state: &SharedState,
    organization_id: &str,
    req: &EnrollRequest,
) -> Result<uuid::Uuid, (StatusCode, String)> {
    if let Some(network_id) = req.network_id {
        let exists: Option<(uuid::Uuid,)> =
            sqlx::query_as("SELECT id FROM networks WHERE id = $1 AND organization_id = $2")
                .bind(network_id)
                .bind(organization_id)
                .fetch_optional(&state.pool)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("db: {e}")))?;
        return exists
            .map(|(id,)| id)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "network not found".into()));
    }

    let name = req
        .network_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_NETWORK_NAME);

    if let Some((id,)) = sqlx::query_as::<_, (uuid::Uuid,)>(
        "SELECT id FROM networks WHERE organization_id = $1 AND name = $2",
    )
    .bind(organization_id)
    .bind(name)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("db: {e}")))?
    {
        return Ok(id);
    }

    if name != DEFAULT_NETWORK_NAME {
        return Err((StatusCode::NOT_FOUND, "network not found".into()));
    }

    ensure_default_network(&state.pool, organization_id).await
}

async fn ensure_default_network(
    pool: &sqlx::PgPool,
    organization_id: &str,
) -> Result<uuid::Uuid, (StatusCode, String)> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("db: {e}")))?;

    let existing: Option<(uuid::Uuid,)> = sqlx::query_as(
        "SELECT id FROM networks WHERE organization_id = $1 AND name = $2 FOR UPDATE",
    )
    .bind(organization_id)
    .bind(DEFAULT_NETWORK_NAME)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("db: {e}")))?;

    if let Some((id,)) = existing {
        tx.commit()
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("db: {e}")))?;
        return Ok(id);
    }

    let (id,): (uuid::Uuid,) = sqlx::query_as(
        "INSERT INTO networks (organization_id, name, cidr, mtu) \
         VALUES ($1, $2, $3::cidr, $4) \
         RETURNING id",
    )
    .bind(organization_id)
    .bind(DEFAULT_NETWORK_NAME)
    .bind(DEFAULT_NETWORK_CIDR)
    .bind(DEFAULT_NETWORK_MTU)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("db: {e}")))?;

    tx.commit()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("db: {e}")))?;

    Ok(id)
}

async fn enroll_status_inner(
    state: &SharedState,
    req: EnrollStatusRequest,
) -> Result<EnrollStatusResponse, (StatusCode, String)> {
    tunnet_common::validate_endpoint_id(&req.endpoint_id)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid endpoint_id".into()))?;

    let row: Option<(String, String, String)> = sqlx::query_as(
        "SELECT d.organization_id, n.name, nm.status \
         FROM network_memberships nm \
         JOIN devices d ON d.endpoint_id = nm.endpoint_id \
         JOIN networks n ON n.id = nm.network_id \
         WHERE nm.endpoint_id = $1 AND nm.network_id = $2",
    )
    .bind(&req.endpoint_id)
    .bind(req.network_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("db: {e}")))?;

    let Some((organization_id, network_name, status)) = row else {
        return Ok(EnrollStatusResponse::Rejected);
    };

    match status.as_str() {
        "pending" => Ok(EnrollStatusResponse::Pending {
            organization_id,
            network_id: req.network_id,
            network_name,
        }),
        "active" => {
            let snapshot = crate::snapshot::build_endpoint_snapshot(
                &state.pool,
                &state.policy_key,
                &req.endpoint_id,
            )
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("snapshot: {e}")))?;
            Ok(EnrollStatusResponse::Active {
                organization_id,
                network_id: req.network_id,
                network_name,
                snapshot: Box::new(snapshot),
            })
        }
        "suspended" => Err((
            StatusCode::FORBIDDEN,
            "device membership is suspended".into(),
        )),
        "expired" => Err((
            StatusCode::FORBIDDEN,
            "device expired; re-enroll required".into(),
        )),
        _ => Ok(EnrollStatusResponse::Rejected),
    }
}

async fn register_handler(State(state): State<SharedState>, req: Request<Body>) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().as_str().to_string();
    let auth = match authenticate(&state, req, &method, &path).await {
        Ok(a) => a,
        Err(AuthError(c, m)) => return err(c, m),
    };
    let parsed: RegisterRequest = match serde_json::from_slice(&auth.body) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid json"),
    };
    if parsed.endpoint_id != auth.endpoint_id {
        return err(StatusCode::BAD_REQUEST, "endpoint_id mismatch");
    }

    let _ = sqlx::query(crate::device_expiry_sql::SLIDE_ON_REGISTER)
        .bind(&auth.endpoint_id)
        .execute(&state.pool)
        .await;

    let metadata = parsed.metadata.unwrap_or_else(|| {
        serde_json::json!({
            "hostname": parsed.hostname,
            "agentVersion": parsed.agent_version,
            "reportedAt": jiff::Timestamp::now().to_string(),
        })
    });
    let pool = state.pool.clone();
    let endpoint_id = auth.endpoint_id.clone();
    let hostname = parsed.hostname.clone();
    let agent_version = parsed.agent_version.clone();
    tokio::spawn(async move {
        if let Err(e) = crate::device_metadata::merge_device_metadata(
            &pool,
            &endpoint_id,
            &hostname,
            &agent_version,
            "",
            metadata,
        )
        .await
        {
            tracing::warn!(endpoint_id = %endpoint_id, error = %e, "metadata update failed");
        }
    });

    let snap = match crate::snapshot::build_endpoint_snapshot(
        &state.pool,
        &state.policy_key,
        &auth.endpoint_id,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &format!("snapshot: {e}")),
    };

    state.metrics.http_request("register", "200");
    (StatusCode::OK, Json(snap)).into_response()
}

async fn poll_handler(State(state): State<SharedState>, req: Request<Body>) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().as_str().to_string();
    let auth = match authenticate(&state, req, &method, &path).await {
        Ok(a) => a,
        Err(AuthError(c, m)) => return err(c, m),
    };
    let parsed: PollRequest = match serde_json::from_slice(&auth.body) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid json"),
    };
    if parsed.endpoint_id != auth.endpoint_id {
        return err(StatusCode::BAD_REQUEST, "endpoint_id mismatch");
    }

    let _ = sqlx::query(crate::device_expiry_sql::SLIDE_ON_REGISTER)
        .bind(&auth.endpoint_id)
        .execute(&state.pool)
        .await;

    let snap: EndpointSnapshot = match crate::snapshot::build_endpoint_snapshot(
        &state.pool,
        &state.policy_key,
        &auth.endpoint_id,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &format!("snapshot: {e}")),
    };

    state.metrics.http_request("poll", "200");
    (StatusCode::OK, Json(snap)).into_response()
}

async fn ws_handler(
    State(state): State<SharedState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request<Body>,
) -> Response {
    let path = "/v1/ws".to_string();
    let method = "GET".to_string();

    let headers = req.headers().clone();
    let endpoint_id = match headers
        .get(tunnet_common::HDR_ENDPOINT_ID)
        .and_then(|v| v.to_str().ok())
    {
        Some(v) => v.to_string(),
        None => return err(StatusCode::UNAUTHORIZED, "missing X-Endpoint-Id"),
    };
    let ts: i64 = match headers
        .get(tunnet_common::HDR_TIMESTAMP)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
    {
        Some(t) => t,
        None => return err(StatusCode::UNAUTHORIZED, "missing X-Timestamp"),
    };
    let sig = match headers
        .get(tunnet_common::HDR_SIGNATURE)
        .and_then(|v| v.to_str().ok())
    {
        Some(s) => s.to_string(),
        None => return err(StatusCode::UNAUTHORIZED, "missing X-Endpoint-Signature"),
    };

    if (jiff::Timestamp::now().as_second() - ts).abs() > tunnet_common::MAX_SKEW_SECS {
        return err(StatusCode::UNAUTHORIZED, "stale timestamp");
    }
    let vk = match tunnet_common::signing::verifying_key_from_hex(&endpoint_id) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "invalid pubkey"),
    };
    if tunnet_common::signing::verify(&vk, &method, &path, ts, &[], &sig).is_err() {
        return err(StatusCode::UNAUTHORIZED, "bad signature");
    }

    let device: Option<String> =
        match sqlx::query_scalar("SELECT organization_id FROM devices WHERE endpoint_id = $1")
            .bind(&endpoint_id)
            .fetch_optional(&state.pool)
            .await
        {
            Ok(r) => r,
            Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &format!("db: {e}")),
        };
    let organization_id = match device {
        Some(d) => d,
        None => return err(StatusCode::UNAUTHORIZED, "unknown device"),
    };

    match crate::device_expiry::is_device_expired(&state.pool, &endpoint_id).await {
        Ok(true) => {
            return err(StatusCode::FORBIDDEN, "device expired; re-enroll required");
        }
        Ok(false) => {}
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &format!("db: {e}")),
    }

    let network_ids: Vec<uuid::Uuid> = match sqlx::query_scalar(
        "SELECT network_id FROM network_memberships WHERE endpoint_id = $1 AND status = 'active'",
    )
    .bind(&endpoint_id)
    .fetch_all(&state.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, &format!("db: {e}")),
    };
    if network_ids.is_empty() {
        return err(StatusCode::UNAUTHORIZED, "unknown device");
    }

    // Perform the actual upgrade.
    let upgrade = match WebSocketUpgrade::from_request(req, &state).await {
        Ok(u) => u,
        Err(e) => return e.into_response(),
    };

    upgrade.on_upgrade(move |socket| async move {
        run_ws(
            state,
            socket,
            endpoint_id,
            organization_id,
            network_ids,
            Some(addr.ip()),
        )
        .await;
    })
}

async fn metrics_handler(State(state): State<SharedState>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4")],
        state.metrics.render(),
    )
}

async fn ready_handler(State(state): State<SharedState>) -> impl IntoResponse {
    // Cheap ping to DB.
    let ok = sqlx::query("SELECT 1").execute(&state.pool).await.is_ok();
    if ok {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "db down")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn requested_tags_are_normalized_and_checked() {
        let requested = normalize_requested_tags(&tags(&["tag:Camera", " camera ", "", "edge"]));
        assert_eq!(requested.unwrap(), ["camera", "edge"]);
        for bad in ["-camera", "a b", "ñ"] {
            assert!(normalize_requested_tags(&tags(&[bad])).is_err(), "{bad}");
        }
        let many: Vec<String> = (0..=MAX_REQUESTED_TAGS).map(|n| n.to_string()).collect();
        assert!(normalize_requested_tags(&many).is_err());
    }

    #[test]
    fn a_token_gives_only_its_own_tags() {
        let token = || tags(&["camera", "edge"]);
        assert_eq!(tags_from_token(token(), vec![]).unwrap(), token());
        assert_eq!(tags_from_token(token(), tags(&["edge"])).unwrap(), ["edge"]);
        let (status, _) = tags_from_token(token(), tags(&["edge", "admin"])).unwrap_err();
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[test]
    fn an_enroll_body_has_optional_tags() {
        let body = |extra: serde_json::Value| {
            let mut body = json!({
                "endpoint_id": "e", "hostname": "h", "os": "linux", "agent_version": "1",
            });
            body.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            serde_json::from_value::<EnrollBody>(body).unwrap()
        };
        assert!(body(json!({})).tags.is_empty());
        let with_tags = body(json!({ "tags": ["camera"], "organization_slug": "acme" }));
        assert_eq!(with_tags.tags, ["camera"]);
        assert_eq!(with_tags.enroll.organization_slug.as_deref(), Some("acme"));
    }
}
