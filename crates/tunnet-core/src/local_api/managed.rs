//! Local API handlers that talk to the control plane (Managed mode only).

use anyhow::Context;
use tunnet_common::local_api::permissions::{
    DATA_PLANE_WRITE, EVENTS_READ, SERVE, STATUS_READ, TUNNEL,
};
use tunnet_common::local_api::{
    ApiError, ApiErrorCode, ControlPlaneStatusInfo, NetworkSummary, SshRecordingInfo,
    SshSessionInfo, TunnelInfo,
};

use super::handlers::{api_err, firewall_stats_for_network, iroh_relay_status};

use super::state::LocalApiState;

pub(crate) async fn advertise_subnet_route(
    state: &LocalApiState,
    cidr: &str,
    description: Option<String>,
) -> anyhow::Result<String> {
    let managed = state.node.persisted.require_managed()?;
    let client = crate::control::SignedClient::new(
        managed.control_url.clone(),
        state.node.endpoint_id_hex(),
        state.node.identity.signing_key.clone(),
    )?;
    client
        .create_subnet_route(cidr, description.as_deref())
        .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn start_edge_tunnel(
    state: &LocalApiState,
    port: u16,
    protocol: &str,
    edge: Option<&str>,
    subdomain: Option<&str>,
    inspect: bool,
    inspect_addr: Option<&str>,
) -> anyhow::Result<TunnelInfo> {
    let managed = state.node.persisted.require_managed()?;
    let client = crate::control::SignedClient::new(
        managed.control_url.clone(),
        state.node.endpoint_id_hex(),
        state.node.identity.signing_key.clone(),
    )?;

    let created = client
        .create_tunnel(port, protocol, subdomain, edge)
        .await
        .context("control plane create tunnel")?;

    match state
        .tunnels
        .start(
            created.tunnel_id.clone(),
            &created.edge_endpoint_id,
            &created.subdomain,
            &created.public_hostname,
            created.local_port,
            &created.protocol,
            &created.auth_token,
            created.redirect_rules,
            None,
            inspect,
            inspect_addr,
        )
        .await
    {
        Ok(info) => {
            if let Err(e) = client.tunnel_ready(&created.tunnel_id).await {
                tracing::warn!(?e, "tunnel ready report failed");
            }
            Ok(info)
        }
        Err(e) => {
            let _ = client
                .tunnel_failed(&created.tunnel_id, &e.to_string())
                .await;
            Err(e)
        }
    }
}

pub(crate) async fn report_tunnel_stopped(
    state: &LocalApiState,
    tunnel_id: &str,
) -> anyhow::Result<()> {
    let Ok(managed) = state.node.persisted.require_managed() else {
        return Ok(());
    };
    let client = crate::control::SignedClient::new(
        managed.control_url.clone(),
        state.node.endpoint_id_hex(),
        state.node.identity.signing_key.clone(),
    )?;
    if let Err(e) = client.tunnel_stopped(tunnel_id).await {
        tracing::warn!(?e, "tunnel stopped report failed");
    }
    Ok(())
}

pub(crate) async fn list_ssh_sessions(
    state: &LocalApiState,
    limit: u32,
    status: Option<&str>,
) -> anyhow::Result<Vec<SshSessionInfo>> {
    let raw = state
        .node
        .require_signed()?
        .list_ssh_sessions(limit, status)
        .await
        .context("list ssh sessions from control plane")?;
    let sessions = raw
        .get("sessions")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut out = Vec::with_capacity(sessions.len());
    for s in sessions {
        out.push(SshSessionInfo {
            id: s
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            src_endpoint_id: s
                .get("srcEndpointId")
                .or_else(|| s.get("src_endpoint_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            dst_endpoint_id: s
                .get("dstEndpointId")
                .or_else(|| s.get("dst_endpoint_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            src_hostname: s
                .get("srcHostname")
                .or_else(|| s.get("src_hostname"))
                .and_then(|v| v.as_str())
                .map(str::to_string),
            dst_hostname: s
                .get("dstHostname")
                .or_else(|| s.get("dst_hostname"))
                .and_then(|v| v.as_str())
                .map(str::to_string),
            target_user: s
                .get("targetUser")
                .or_else(|| s.get("target_user"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            status: s
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            recorded: s.get("recorded").and_then(|v| v.as_bool()).unwrap_or(false),
            started_at: s
                .get("startedAt")
                .or_else(|| s.get("started_at"))
                .map(|v| v.to_string().trim_matches('"').to_string())
                .unwrap_or_default(),
            duration_ms: s
                .get("durationMs")
                .or_else(|| s.get("duration_ms"))
                .and_then(|v| v.as_u64()),
        });
    }
    Ok(out)
}

pub(crate) async fn list_ssh_recordings(
    state: &LocalApiState,
    limit: u32,
) -> anyhow::Result<Vec<SshRecordingInfo>> {
    let raw = state
        .node
        .require_signed()?
        .list_ssh_recordings(limit)
        .await
        .context("list ssh recordings from control plane")?;
    let recordings = raw
        .get("recordings")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut out = Vec::with_capacity(recordings.len());
    for r in recordings {
        out.push(SshRecordingInfo {
            session_id: r
                .get("sessionId")
                .or_else(|| r.get("session_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            src_hostname: r
                .get("srcHostname")
                .or_else(|| r.get("src_hostname"))
                .and_then(|v| v.as_str())
                .map(str::to_string),
            dst_hostname: r
                .get("dstHostname")
                .or_else(|| r.get("dst_hostname"))
                .and_then(|v| v.as_str())
                .map(str::to_string),
            target_user: r
                .get("targetUser")
                .or_else(|| r.get("target_user"))
                .and_then(|v| v.as_str())
                .map(str::to_string),
            byte_size: r
                .get("byteSize")
                .or_else(|| r.get("byte_size"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            created_at: r
                .get("createdAt")
                .or_else(|| r.get("created_at"))
                .map(|v| v.to_string().trim_matches('"').to_string())
                .unwrap_or_default(),
            content_sha256: r
                .get("contentSha256")
                .or_else(|| r.get("content_sha256"))
                .and_then(|v| v.as_str())
                .map(str::to_string),
        });
    }
    Ok(out)
}

pub(crate) async fn get_ssh_cast(
    state: &LocalApiState,
    session_id: &str,
) -> anyhow::Result<(String, String, String)> {
    let raw = state
        .node
        .require_signed()?
        .get_ssh_recording_cast(session_id)
        .await
        .context("fetch ssh recording cast")?;
    let cast_text = raw
        .get("castText")
        .or_else(|| raw.get("cast_text"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("cast missing"))?
        .to_string();
    let content_sha256 = raw
        .get("contentSha256")
        .or_else(|| raw.get("content_sha256"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let sid = raw
        .get("sessionId")
        .or_else(|| raw.get("session_id"))
        .and_then(|v| v.as_str())
        .unwrap_or(session_id)
        .to_string();
    Ok((sid, cast_text, content_sha256))
}

pub(crate) async fn poll_ssh_auth(
    state: &LocalApiState,
    challenge_token: &str,
) -> anyhow::Result<(String, Option<String>)> {
    let raw = state
        .node
        .require_signed()?
        .poll_ssh_auth(challenge_token)
        .await
        .context("poll ssh auth")?;
    let status = raw
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("failed")
        .to_string();
    let proof_token = raw
        .get("proofToken")
        .or_else(|| raw.get("proof_token"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    Ok((status, proof_token))
}

pub(crate) fn control_plane_status(state: &LocalApiState) -> Option<ControlPlaneStatusInfo> {
    state.node.control_link.as_ref().map(|link| {
        let s = link.snapshot();
        ControlPlaneStatusInfo {
            url: s.url,
            connected: s.connected,
            connected_for_secs: s.connected_for_secs,
            last_change_secs_ago: s.last_change_secs_ago,
            reconnects: s.reconnects,
            last_error: s.last_error,
        }
    })
}

/// Summary of the Managed network, or `None` when this node is not Managed.
pub(crate) fn network_summary(
    state: &LocalApiState,
    network_id: uuid::Uuid,
    (peers_total, peers_online): (usize, usize),
    (expires_at, expires_in_secs): (Option<String>, Option<u64>),
    control: Option<ControlPlaneStatusInfo>,
) -> Option<Result<NetworkSummary, ApiError>> {
    let managed = state.node.persisted.as_managed()?;
    if managed.network_id != network_id {
        return Some(Err(api_err(
            ApiErrorCode::NotFound,
            format!("network {network_id} not found"),
        )));
    }
    let (firewall_drops, conntrack_entries) = firewall_stats_for_network(state, network_id);
    Some(Ok(NetworkSummary {
        network_id: network_id.to_string(),
        network_name: managed.network_name.clone(),
        mode: "managed".into(),
        ip: state.node.self_ipv4.to_string(),
        role: "managed".into(),
        peers_total,
        peers_online,
        organization_id: Some(managed.organization_id.clone()),
        control_url: Some(managed.control_url.clone()),
        management_url: managed.management_url.clone(),
        dashboard_url: managed.dashboard_url.clone(),
        firewall_drops,
        conntrack_entries,
        relay_status: iroh_relay_status(&state.node.endpoint),
        expires_at,
        expires_in_secs,
        keep_alive: Some(state.node.tunnel_pool.keep_alive_global()),
        control,
    }))
}

/// Restrict Local API permissions to the control plane's local UI policy.
pub(crate) fn apply_local_ui_policy(state: &LocalApiState, permissions: &mut Vec<String>) {
    let Some(managed) = state.node.persisted.as_managed() else {
        return;
    };
    let ui = &managed.local_ui;
    if !ui.enabled {
        permissions.retain(|p| p == STATUS_READ || p == EVENTS_READ);
        return;
    }
    if !ui.allow_disconnect {
        permissions.retain(|p| p != DATA_PLANE_WRITE);
    }
    if !ui.allow_serve {
        permissions.retain(|p| p != SERVE);
    }
    if !ui.allow_tunnel {
        permissions.retain(|p| p != TUNNEL);
    }
}
