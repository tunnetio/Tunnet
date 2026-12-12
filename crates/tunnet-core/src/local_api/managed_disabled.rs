//! Stand-ins for [`managed`](self) when built without the `managed` feature:
//! every control-plane operation reports that Managed mode is unavailable.

use tunnet_common::local_api::{
    ApiError, ControlPlaneStatusInfo, NetworkSummary, SshRecordingInfo, SshSessionInfo, TunnelInfo,
};

use super::state::LocalApiState;

const UNAVAILABLE: &str = "this operation requires Managed mode, which this build does not include";

pub(crate) async fn advertise_subnet_route(
    _state: &LocalApiState,
    _cidr: &str,
    _description: Option<String>,
) -> anyhow::Result<String> {
    anyhow::bail!(UNAVAILABLE)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn start_edge_tunnel(
    _state: &LocalApiState,
    _port: u16,
    _protocol: &str,
    _edge: Option<&str>,
    _subdomain: Option<&str>,
    _inspect: bool,
    _inspect_addr: Option<&str>,
) -> anyhow::Result<TunnelInfo> {
    anyhow::bail!(UNAVAILABLE)
}

pub(crate) async fn report_tunnel_stopped(
    _state: &LocalApiState,
    _tunnel_id: &str,
) -> anyhow::Result<()> {
    Ok(())
}

pub(crate) async fn list_ssh_sessions(
    _state: &LocalApiState,
    _limit: u32,
    _status: Option<&str>,
) -> anyhow::Result<Vec<SshSessionInfo>> {
    anyhow::bail!(UNAVAILABLE)
}

pub(crate) async fn list_ssh_recordings(
    _state: &LocalApiState,
    _limit: u32,
) -> anyhow::Result<Vec<SshRecordingInfo>> {
    anyhow::bail!(UNAVAILABLE)
}

pub(crate) async fn get_ssh_cast(
    _state: &LocalApiState,
    _session_id: &str,
) -> anyhow::Result<(String, String, String)> {
    anyhow::bail!(UNAVAILABLE)
}

pub(crate) async fn poll_ssh_auth(
    _state: &LocalApiState,
    _challenge_token: &str,
) -> anyhow::Result<(String, Option<String>)> {
    anyhow::bail!(UNAVAILABLE)
}

pub(crate) fn control_plane_status(_state: &LocalApiState) -> Option<ControlPlaneStatusInfo> {
    None
}

pub(crate) fn network_summary(
    _state: &LocalApiState,
    _network_id: uuid::Uuid,
    _peers: (usize, usize),
    _expiry: (Option<String>, Option<u64>),
    _control: Option<ControlPlaneStatusInfo>,
) -> Option<Result<NetworkSummary, ApiError>> {
    None
}

pub(crate) fn apply_local_ui_policy(_state: &LocalApiState, _permissions: &mut [String]) {}
