//! [`BootstrapOps`] implementation for the running agent daemon.

use async_trait::async_trait;
use tunnet_common::local_api::{
    ApiError, CoreUpdateStatus, NetworkCreateRequest, NetworkJoinRequest, NetworkLeaveRequest,
    OkResponse, ResetRequest, UpdateRequest, ValidateConfigRequest,
};
use tunnet_core::StatePaths;
use tunnet_core::local_api::bootstrap::{BootstrapOps, map_error, ok};

pub struct AgentBootstrapOps {
    pub(crate) paths: StatePaths,
    updater: std::sync::Arc<crate::core_update::CoreUpdater>,
    handle: Option<crate::runtime::AgentHandle>,
}

impl AgentBootstrapOps {
    pub fn new(
        paths: StatePaths,
        events: tokio::sync::broadcast::Sender<tunnet_common::local_api::LocalEvent>,
    ) -> Self {
        let updater = crate::core_update::CoreUpdater::shared(paths.clone(), events);
        Self {
            paths,
            updater,
            handle: None,
        }
    }

    pub fn with_handle(mut self, handle: crate::runtime::AgentHandle) -> Self {
        self.handle = Some(handle);
        self
    }

    pub(crate) fn require_handle(&self) -> Result<&crate::runtime::AgentHandle, ApiError> {
        self.handle
            .as_ref()
            .ok_or_else(|| map_error("embedded runtime handle is missing"))
    }

    pub(crate) async fn activate_if_idle(&self) -> Result<(), ApiError> {
        let handle = self.require_handle()?;
        if handle.snapshot().await.lifecycle == crate::runtime::AgentLifecycle::Idle {
            handle
                .activate_persisted()
                .await
                .map_err(|e| map_error(format!("{e:#}")))?;
        }
        Ok(())
    }

    pub(crate) fn state_dir(&self) -> Option<String> {
        Some(self.paths.root().to_string_lossy().into_owned())
    }
}

#[async_trait]
impl BootstrapOps for AgentBootstrapOps {
    async fn network_create(&self, req: NetworkCreateRequest) -> Result<OkResponse, ApiError> {
        let handle = self.require_handle()?;
        handle
            .create(crate::runtime::CreateRequest {
                hostname: req.hostname,
                open: req.open,
                network_name: req.network_name,
                secret: req.secret,
                cidr: req.cidr,
                no_encrypt_state: req.no_encrypt_state,
            })
            .await
            .map_err(|e| map_error(format!("{e:#}")))?;
        Ok(ok("direct network created"))
    }

    async fn network_join(&self, req: NetworkJoinRequest) -> Result<OkResponse, ApiError> {
        let handle = self.require_handle()?;
        handle
            .join(crate::runtime::JoinRequest {
                invite_code: req.invite_code,
                hostname: req.hostname,
                auto_accept_firewall: req.auto_accept_firewall,
                no_encrypt_state: req.no_encrypt_state,
            })
            .await
            .map_err(|e| map_error(format!("{e:#}")))?;
        Ok(ok("joined direct network"))
    }

    async fn network_leave(&self, req: NetworkLeaveRequest) -> Result<OkResponse, ApiError> {
        let args = crate::cmds_direct::LeaveArgs {
            network: req.network,
            name: req.name,
        };
        crate::cmds_direct::run_leave(args, self.state_dir().as_deref())
            .await
            .map_err(map_error)?;
        Ok(ok("left direct network"))
    }

    async fn reset(&self, req: ResetRequest) -> Result<OkResponse, ApiError> {
        let args = crate::cli::ResetArgs { yes: req.yes };
        crate::cli::run_reset(args, self.state_dir().as_deref())
            .await
            .map_err(map_error)?;
        Ok(ok(if req.yes {
            "state wiped"
        } else {
            "confirmation required; set yes=true to wipe"
        }))
    }

    async fn validate_config(&self, req: ValidateConfigRequest) -> Result<OkResponse, ApiError> {
        use std::path::Path;
        use tunnet_core::TunnetConfig;

        let cfg = if let Some(contents) = &req.contents {
            tunnet_core::agent_config::parse_toml(contents)
                .map_err(|e| map_error(format!("parse config: {e}")))?
        } else if let Some(path) = &req.path {
            TunnetConfig::load_path(Path::new(path)).map_err(map_error)?
        } else {
            TunnetConfig::ensure(&self.paths).map_err(map_error)?
        };

        match cfg.validate() {
            Ok(()) => Ok(ok("tunnet.toml: ok")),
            Err(errs) => Err(map_error(format!(
                "{} validation error(s): {}",
                errs.len(),
                errs.join("; ")
            ))),
        }
    }

    async fn update_check(&self) -> Result<CoreUpdateStatus, ApiError> {
        self.updater.check().await.map_err(map_error)
    }

    async fn update(&self, req: UpdateRequest) -> Result<CoreUpdateStatus, ApiError> {
        if req.version.is_some() {
            return Err(map_error(
                "specific Core versions are not accepted by the stable update channel",
            ));
        }
        self.updater
            .stage_and_activate(req.force)
            .await
            .map_err(map_error)
    }

    fn observe_mesh(&self) -> Option<tunnet_core::local_api::MeshObservation> {
        self.handle.as_ref().map(|h| h.observe_mesh())
    }
}
