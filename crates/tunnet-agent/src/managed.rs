//! Agent hooks into the control plane (Managed mode).
//!
//! The rest of the agent reaches the control plane only through this module,
//! so a build without the `managed` feature swaps in `managed_disabled.rs`.

use tunnet_core::CoreNode;

/// Signed control-plane client shared with SSH and the recorder.
#[cfg(feature = "ssh")]
pub(crate) type ControlClient = tunnet_core::SignedClient;

#[cfg(feature = "ssh")]
pub(crate) fn control_client(node: &CoreNode) -> Option<ControlClient> {
    node.signed.clone()
}

/// Ask the control plane to apply the tags `tunnet.toml` wants for this device.
pub(crate) async fn apply_self_tags(node: &CoreNode, wanted: &[String]) {
    let Ok(managed) = node.persisted.require_managed() else {
        return;
    };
    match tunnet_core::control::SignedClient::new(
        managed.control_url.clone(),
        node.endpoint_id_hex(),
        node.identity.signing_key.clone(),
    ) {
        Ok(client) => {
            if let Err(e) = client.patch_device_tags(wanted, &[]).await {
                tracing::warn!(?e, "failed to apply tunnet.toml self tags");
            }
        }
        Err(e) => tracing::warn!(?e, "signed client for self tags"),
    }
}

/// Register the SSH host key with the control plane (background, best-effort).
#[cfg(feature = "ssh")]
pub(crate) fn publish_ssh_host_key(node: &CoreNode, hostname: &str, pubkey: &str) {
    let Some(signed) = node.signed.clone() else {
        return;
    };
    let hostname = hostname.to_string();
    let pubkey = pubkey.to_string();
    tokio::spawn(async move {
        let mut meta =
            tunnet_core::control::basic_metadata(&hostname, env!("CARGO_PKG_VERSION"), "agent");
        if let Some(obj) = meta.as_object_mut() {
            obj.insert("sshHostKey".into(), serde_json::Value::String(pubkey));
        }
        match signed
            .register(&hostname, env!("CARGO_PKG_VERSION"), Some(meta))
            .await
        {
            Ok(_) => tracing::info!("published SSH host key to control plane"),
            Err(e) => tracing::warn!(?e, "failed to publish SSH host key"),
        }
    });
}
