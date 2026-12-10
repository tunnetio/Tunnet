//! Client methods for the Managed-mode Local API endpoints.

use tunnet_common::local_api::{
    AuthLoginRequest, DeviceExpiryRequest, DeviceLabelDeleteRequest, DeviceLabelPatchRequest,
    DeviceLabelRequest, DeviceTagAddRequest, DeviceTagRemoveRequest, JsonPayload,
    LocalEnrollRequest, NetworkUpgradeRequest, OkResponse, PolicyOpRequest, PostureCheckRequest,
};

use crate::client::{EmptyBody, TunnetClient};

impl TunnetClient {
    pub async fn enroll(&self, body: &LocalEnrollRequest) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/enroll", body).await
    }

    pub async fn network_upgrade(
        &self,
        body: &NetworkUpgradeRequest,
    ) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/networks/upgrade", body).await
    }

    pub async fn auth_login(&self, body: &AuthLoginRequest) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/auth/login", body).await
    }

    pub async fn auth_logout(&self) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/auth/logout", &EmptyBody {}).await
    }

    pub async fn device_labels_set(&self, body: &DeviceLabelRequest) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/device/labels", body).await
    }

    pub async fn device_labels_patch(
        &self,
        body: &DeviceLabelPatchRequest,
    ) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/device/labels/patch", body).await
    }

    pub async fn device_labels_delete(
        &self,
        body: &DeviceLabelDeleteRequest,
    ) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/device/labels/delete", body).await
    }

    pub async fn device_tags_add(&self, body: &DeviceTagAddRequest) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/device/tags", body).await
    }

    pub async fn device_tags_remove(
        &self,
        body: &DeviceTagRemoveRequest,
    ) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/device/tags/remove", body).await
    }

    pub async fn device_expiry(&self, body: &DeviceExpiryRequest) -> anyhow::Result<OkResponse> {
        self.post_json("/v1/device/expiry", body).await
    }

    pub async fn posture_status(&self) -> anyhow::Result<JsonPayload> {
        self.get_json("/v1/posture").await
    }

    pub async fn posture_check(&self, body: &PostureCheckRequest) -> anyhow::Result<JsonPayload> {
        self.post_json("/v1/posture/check", body).await
    }

    pub async fn policy_op(&self, body: &PolicyOpRequest) -> anyhow::Result<JsonPayload> {
        self.post_json("/v1/policy", body).await
    }

    pub async fn device_info(&self) -> anyhow::Result<JsonPayload> {
        self.get_json("/v1/device").await
    }
}
