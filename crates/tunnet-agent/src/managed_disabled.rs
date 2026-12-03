//! Stand-in for [`managed`](self) in builds without the `managed` feature.
//!
//! [`ControlClient`] is uninhabited: every `Option<ControlClient>` is `None`,
//! and the control-plane branches that match on it compile to nothing.

use tunnet_core::CoreNode;

#[cfg(feature = "ssh")]
#[derive(Clone, Debug)]
pub(crate) enum ControlClient {}

#[cfg(feature = "ssh")]
#[allow(dead_code)]
impl ControlClient {
    pub(crate) async fn verify_ssh_auth(
        &self,
        _peer_endpoint_id: &str,
        _check_period_secs: u64,
        _auth_token: Option<&str>,
    ) -> anyhow::Result<serde_json::Value> {
        match *self {}
    }

    pub(crate) async fn evaluate_ssh_auth(
        &self,
        _peer_endpoint_id: &str,
        _check_period_secs: u64,
    ) -> anyhow::Result<serde_json::Value> {
        match *self {}
    }

    pub(crate) async fn upload_ssh_recording(
        &self,
        _session_id: &str,
        _cast_text: &str,
        _content_sha256: &str,
    ) -> anyhow::Result<()> {
        match *self {}
    }
}

#[cfg(feature = "ssh")]
pub(crate) fn control_client(_node: &CoreNode) -> Option<ControlClient> {
    None
}

pub(crate) async fn apply_self_tags(_node: &CoreNode, _wanted: &[String]) {}

#[cfg(feature = "ssh")]
pub(crate) fn publish_ssh_host_key(_node: &CoreNode, _hostname: &str, _pubkey: &str) {}
