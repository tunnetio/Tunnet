//! Managed-mode commands: enrollment, login, device metadata, posture,
//! policy, and the Direct-to-Managed upgrade.

use std::collections::HashMap;

use anyhow::Context;
use clap::Args;
use tunnet_client::TunnetClient;
use tunnet_common::local_api::{
    AuthLoginRequest, DeviceExpiryRequest, DeviceLabelDeleteRequest, DeviceLabelRequest,
    DeviceTagAddRequest, DeviceTagRemoveRequest, LocalEnrollRequest, NetworkUpgradeRequest,
};

use crate::cmds::ipc_or_err;

#[derive(Args, Debug)]
pub struct EnrollArgs {
    #[arg(
        long,
        env = "CONTROL_PLANE_URL",
        default_value = "http://127.0.0.1:8080"
    )]
    pub control_url: String,
    #[arg(long, env = "TUNNET_ENROLL_TOKEN", conflicts_with = "org")]
    pub token: Option<String>,
    #[arg(long, env = "TUNNET_ORG_SLUG", conflicts_with = "token")]
    pub org: Option<String>,
    #[arg(long, env = "TUNNET_NETWORK")]
    pub network: Option<String>,
    #[arg(long, env = "TUNNET_HOSTNAME")]
    pub hostname: Option<String>,
    #[arg(long, default_value_t = 600)]
    pub wait_secs: u64,
    #[arg(long, env = "TUNNET_LABELS", conflicts_with = "labels_json")]
    pub labels: Option<String>,
    #[arg(long, env = "TUNNET_LABELS_JSON", conflicts_with = "labels")]
    pub labels_json: Option<String>,
    #[arg(long, env = "TUNNET_EXPIRES_IN")]
    pub expires_in: Option<String>,
    #[arg(long, env = "TUNNET_NO_ENCRYPT_STATE")]
    pub no_encrypt_state: bool,
    #[arg(long, env = "TUNNET_MANAGEMENT_URL")]
    pub management_url: Option<String>,
    #[arg(long, env = "TUNNET_DASHBOARD_URL")]
    pub dashboard_url: Option<String>,
}

#[derive(Args, Debug)]
pub struct LoginArgs {
    #[arg(long, env = "MANAGEMENT_URL")]
    pub management_url: Option<String>,
    #[arg(long, env = "TUNNET_STATE_DIR")]
    pub state_dir: Option<String>,
}

#[derive(Args, Debug)]
pub struct LogoutArgs {
    #[arg(long, env = "TUNNET_STATE_DIR")]
    pub state_dir: Option<String>,
}

#[derive(Args, Debug)]
pub struct UpgradeArgs {
    #[arg(
        long,
        env = "CONTROL_PLANE_URL",
        default_value = "http://127.0.0.1:8080"
    )]
    pub control_url: String,
    #[arg(long, env = "TUNNET_ENROLL_TOKEN")]
    pub token: Option<String>,
}

pub async fn run_enroll(args: EnrollArgs, state_dir: Option<&str>) -> anyhow::Result<()> {
    let client = crate::cmds::ensure_daemon_running(state_dir, "enroll").await?;
    tunnet_service::ensure_admin()?;
    let labels = parse_labels(&args)?;
    let body = LocalEnrollRequest {
        control_url: args.control_url,
        token: args.token,
        org: args.org,
        network: args.network,
        hostname: args.hostname,
        wait_secs: args.wait_secs,
        labels,
        expires_in: args.expires_in,
        no_encrypt_state: args.no_encrypt_state,
        management_url: args.management_url,
        dashboard_url: args.dashboard_url,
    };
    let resp = client.enroll(&body).await?;
    println!("{}", resp.message);
    wait_for_managed_network_ready(90).await?;
    Ok(())
}

async fn wait_for_managed_network_ready(secs: u64) -> anyhow::Result<()> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(secs);
    let client = TunnetClient::connect();
    let mut last_error = None;
    while tokio::time::Instant::now() < deadline {
        match client.node().await {
            Ok(node) if node.data_plane_up && !node.networks.is_empty() => return Ok(()),
            Ok(_) => {}
            Err(error) => last_error = Some(error),
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    Err(last_error
        .unwrap_or_else(|| anyhow::anyhow!("daemon did not make the enrolled network ready")))
    .context(format!(
        "enrolled state did not become network-ready within {secs}s"
    ))
}

pub async fn run_login(args: LoginArgs, state_dir: Option<&str>) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir.or(args.state_dir.as_deref())).await?;
    let body = AuthLoginRequest {
        management_url: args.management_url,
    };
    let resp = client.auth_login(&body).await?;
    println!("{}", resp.message);
    Ok(())
}

pub async fn run_logout(args: LogoutArgs, state_dir: Option<&str>) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir.or(args.state_dir.as_deref())).await?;
    let resp = client.auth_logout().await?;
    println!("{}", resp.message);
    Ok(())
}

pub async fn run_upgrade(args: UpgradeArgs, state_dir: Option<&str>) -> anyhow::Result<()> {
    tunnet_service::ensure_admin()?;
    let client = ipc_or_err(state_dir).await?;
    let body = NetworkUpgradeRequest {
        control_url: args.control_url,
        token: args.token,
    };
    let resp = client.network_upgrade(&body).await?;
    println!("{}", resp.message);
    Ok(())
}

pub async fn device_labels_set(pairs: &[String], state_dir: Option<&str>) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let labels = parse_label_pairs(pairs)?;
    let resp = client
        .device_labels_set(&DeviceLabelRequest { labels })
        .await?;
    println!("{}", resp.message);
    Ok(())
}

pub async fn device_labels_delete(key: &str, state_dir: Option<&str>) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let resp = client
        .device_labels_delete(&DeviceLabelDeleteRequest {
            key: key.to_string(),
        })
        .await?;
    println!("{}", resp.message);
    Ok(())
}

pub async fn device_tags_add(tag: &str, state_dir: Option<&str>) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let resp = client
        .device_tags_add(&DeviceTagAddRequest {
            tag: tag.to_string(),
        })
        .await?;
    println!("{}", resp.message);
    Ok(())
}

pub async fn device_tags_remove(tag: &str, state_dir: Option<&str>) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let resp = client
        .device_tags_remove(&DeviceTagRemoveRequest {
            tag: tag.to_string(),
        })
        .await?;
    println!("{}", resp.message);
    Ok(())
}

pub async fn device_expiry(duration: &str, state_dir: Option<&str>) -> anyhow::Result<()> {
    let client = ipc_or_err(state_dir).await?;
    let resp = client
        .device_expiry(&DeviceExpiryRequest {
            duration: duration.to_string(),
        })
        .await?;
    println!("{}", resp.message);
    Ok(())
}

fn parse_labels(args: &EnrollArgs) -> anyhow::Result<Option<HashMap<String, String>>> {
    match (&args.labels, &args.labels_json) {
        (Some(csv), None) => Ok(Some(parse_label_csv(csv)?)),
        (None, Some(json)) => Ok(Some(parse_labels_json(json)?)),
        (None, None) => Ok(None),
        _ => unreachable!("clap conflicts_with"),
    }
}

fn parse_label_csv(csv: &str) -> anyhow::Result<HashMap<String, String>> {
    let mut out = HashMap::new();
    for part in csv.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (k, v) = part
            .split_once('=')
            .with_context(|| format!("invalid label pair {part:?} (expected key=value)"))?;
        out.insert(k.trim().to_string(), v.trim().to_string());
    }
    Ok(out)
}

fn parse_labels_json(json: &str) -> anyhow::Result<HashMap<String, String>> {
    serde_json::from_str(json).context("parse labels JSON")
}

fn parse_label_pairs(pairs: &[String]) -> anyhow::Result<HashMap<String, String>> {
    let mut out = HashMap::new();
    for p in pairs {
        let (k, v) = p
            .split_once('=')
            .with_context(|| format!("invalid label {p:?} (expected key=value)"))?;
        out.insert(k.to_string(), v.to_string());
    }
    Ok(out)
}
