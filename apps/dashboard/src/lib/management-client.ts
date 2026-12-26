import {
  type ApproveDeviceBody,
  apiKeyListResponse,
  approveDeviceBody,
  approveDeviceResponse,
  auditListResponse,
  type BulkAssignDeviceTagsBody,
  bulkAssignDeviceTagsBody,
  type CreateApiKeyBody,
  type CreateEdgeBody,
  type CreateEnrollmentTokenBody,
  type CreateHostnameRouteBody,
  type CreateNetworkBody,
  type CreatePolicyBody,
  type CreateRelayBody,
  type CreateServeBody,
  type CreateSshPolicyBody,
  type CreateSubnetRouteBody,
  type CreateTagDefinitionBody,
  type CreateTunnelBody,
  type CreateTunnelRoutingRuleBody,
  createApiKeyBody,
  createApiKeyResponse,
  createEdgeBody,
  createEdgeResponse,
  createEnrollmentTokenBody,
  createEnrollmentTokenResponse,
  createHostnameRouteBody,
  createNetworkBody,
  createPolicyBody,
  createRelayBody,
  createRelayResponse,
  createServeBody,
  createServeResponse,
  createSshPolicyBody,
  createSubnetRouteBody,
  createTagDefinitionBody,
  createTunnelBody,
  createTunnelResponse,
  createTunnelRoutingRuleBody,
  type DeleteDeviceItem,
  deleteDevicesBody,
  deleteDevicesResponse,
  deviceAddressesResponse,
  deviceDetailSchema,
  deviceEffectiveConfigResponse,
  deviceListResponse,
  deviceSshAuthSchema,
  deviceTagsSchema,
  edgeHealthResponse,
  edgeListResponse,
  edgeSchema,
  endpointSendSettingsSchema,
  enrollmentTokenListResponse,
  fileTransferListResponse,
  fileTransferSchema,
  hostnameRouteListResponse,
  hostnameRouteSchema,
  internalCaSchema,
  kubernetesHubResponse,
  networkListResponse,
  networkMetricsResponse,
  networkSchema,
  organizationSettingsResponse,
  organizationSsoProviderSchema,
  organizationTunnelSettingsSchema,
  type PatchDeviceBody,
  type PatchDeviceLabelsBody,
  type PatchDeviceMembershipBody,
  type PatchDeviceTagsBody,
  type PatchEdgeBody,
  type PatchHostnameRouteBody,
  type PatchNetworkBody,
  type PatchOrganizationSettingsBody,
  type PatchOrganizationTunnelSettingsBody,
  type PatchPolicyBody,
  type PatchRelayBody,
  type PatchServeBody,
  type PatchSshPolicyBody,
  type PatchSubnetRouteBody,
  type PatchTagDefinitionBody,
  type PatchTunnelBody,
  type PatchTunnelRoutingRuleBody,
  type PolicyDriftRequest,
  type PutDeviceTagsBody,
  patchDeviceBody,
  patchDeviceLabelsBody,
  patchDeviceMembershipBody,
  patchDeviceTagsBody,
  patchEdgeBody,
  patchHostnameRouteBody,
  patchNetworkBody,
  patchOrganizationSettingsBody,
  patchOrganizationTunnelSettingsBody,
  patchPolicyBody,
  patchRelayBody,
  patchServeBody,
  patchSshPolicyBody,
  patchSubnetRouteBody,
  patchTagDefinitionBody,
  patchTunnelBody,
  patchTunnelRoutingRuleBody,
  policyDocumentFormatSchema,
  policyDriftRequest,
  policyDriftResponse,
  policyHistoryResponse,
  policyListResponse,
  policySchema,
  putDeviceTagsBody,
  rejectDeviceResponse,
  relayHealthResponse,
  relayListResponse,
  relaySchema,
  rotateInternalCaResponse,
  serveListResponse,
  servePeersResponse,
  serveSchema,
  sshPolicyListResponse,
  sshPolicySchema,
  sshRecordingCastResponse,
  subnetRouteListResponse,
  subnetRouteSchema,
  tagDefinitionListResponse,
  topologyResponse,
  tunnelListResponse,
  tunnelRoutingRuleListResponse,
  tunnelRoutingRuleSchema,
  tunnelSchema,
  tunnelTrafficListResponse,
  type UpdateSendSettingsBody,
  type UpsertOrganizationSsoProviderBody,
  updateSendSettingsBody,
  upsertOrganizationSsoProviderBody,
} from "@tunnet/api/management";
import type { z } from "zod";
import { z as zod } from "zod";

import { getManagementApiUrl } from "@/lib/env";
import {
  type CreatePostureBody,
  type CreatePostureIntegrationBody,
  createPostureDefinitionBody as createPostureBodySchema,
  createPostureIntegrationBody as createPostureIntegrationBodySchema,
  listDevicePostureResponse as devicePostureResponseSchema,
  postureStatusResponse as devicePostureStatusSchema,
  normalizeCompliance,
  type PatchCustomPostureAttributeBody,
  type PatchPostureSettingsBody,
  patchCustomPostureBody as patchCustomPostureAttributeBodySchema,
  patchPostureOrgSettingsBody as patchPostureSettingsBodySchema,
  complianceOverviewResponse as postureComplianceSchema,
  postureDefinitionListResponse as postureDefinitionListResponseSchema,
  postureDefinitionSchema,
  postureIntegrationListResponse as postureIntegrationListResponseSchema,
  postureIntegrationSchema,
  postureIntegrationSyncResponse,
  postureOrgSettingsResponse as postureSettingsResponseSchema,
  type UpdatePostureBody,
  type UpdatePostureIntegrationBody,
  updatePostureDefinitionBody as updatePostureBodySchema,
  updatePostureIntegrationBody as updatePostureIntegrationBodySchema,
} from "@/lib/posture-types";

const edgeDetailResponse = zod.object({ edge: edgeSchema });
const relayDetailResponse = zod.object({ relay: relaySchema });
const tunnelDetailResponse = zod.object({ tunnel: tunnelSchema });
const serveDetailResponse = zod.object({ serve: serveSchema });
const tunnelSettingsResponse = zod.object({
  settings: organizationTunnelSettingsSchema,
});
const orgSettingsResponse = organizationSettingsResponse;
const ssoSettingsResponse = zod.object({
  provider: organizationSsoProviderSchema.nullable(),
});
const routingRuleDetailResponse = zod.object({
  routingRule: tunnelRoutingRuleSchema,
});

export class ManagementApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
    this.name = "ManagementApiError";
  }
}

async function parseApiResponse<T>(
  response: Response,
  schema?: z.ZodType<T>,
): Promise<T> {
  if (!response.ok) {
    const body = (await response.json().catch(() => null)) as {
      error?: string;
    } | null;
    throw new ManagementApiError(
      body?.error ?? response.statusText,
      response.status,
    );
  }

  if (response.status === 204) {
    return undefined as T;
  }

  const data: unknown = await response.json();
  if (!schema) return data as T;

  const parsed = schema.safeParse(data);
  if (!parsed.success) {
    throw new ManagementApiError(
      `Invalid API response: ${parsed.error.message}`,
      500,
    );
  }
  return parsed.data;
}

async function request<T>(
  orgId: string,
  path: string,
  init: RequestInit = {},
  schema?: z.ZodType<T>,
): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  headers.set("X-Organization-Id", orgId);

  const response = await fetch(`${getManagementApiUrl()}/api/v1${path}`, {
    ...init,
    credentials: "include",
    headers,
  });

  return parseApiResponse(response, schema);
}

/** Deployment-scoped Cloud admin API (no organization header). */
async function cloudRequest<T>(
  path: string,
  init: RequestInit = {},
  schema?: z.ZodType<T>,
): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const response = await fetch(`${getManagementApiUrl()}/api/v1${path}`, {
    ...init,
    credentials: "include",
    headers,
  });

  return parseApiResponse(response, schema);
}

export function createManagementClient(orgId: string) {
  const org = (path: string) => `/organizations/${orgId}${path}`;

  return {
    listNetworks: () =>
      request(orgId, org("/networks"), {}, networkListResponse),

    getNetwork: (networkId: string) =>
      request(orgId, org(`/networks/${networkId}`), {}, networkSchema),

    createNetwork: (body: CreateNetworkBody) =>
      request(
        orgId,
        org("/networks"),
        { method: "POST", body: JSON.stringify(createNetworkBody.parse(body)) },
        networkSchema,
      ),

    updateNetwork: (networkId: string, body: PatchNetworkBody) =>
      request(
        orgId,
        org(`/networks/${networkId}`),
        {
          method: "PATCH",
          body: JSON.stringify(patchNetworkBody.parse(body)),
        },
        networkSchema,
      ),

    deleteNetwork: (networkId: string) =>
      request<{ ok: boolean }>(orgId, org(`/networks/${networkId}`), {
        method: "DELETE",
      }),

    listDevices: (networkId: string) =>
      request(
        orgId,
        org(`/networks/${networkId}/devices`),
        {},
        deviceListResponse,
      ),

    updateDeviceMembership: (
      networkId: string,
      endpointId: string,
      body: PatchDeviceMembershipBody,
    ) =>
      request(
        orgId,
        org(`/networks/${networkId}/devices/${endpointId}`),
        {
          method: "PATCH",
          body: JSON.stringify(patchDeviceMembershipBody.parse(body)),
        },
        deviceListResponse.shape.devices.element,
      ),

    approveDevice: (
      networkId: string,
      endpointId: string,
      body: ApproveDeviceBody,
    ) =>
      request(
        orgId,
        org(`/networks/${networkId}/devices/${endpointId}/approve`),
        {
          method: "POST",
          body: JSON.stringify(approveDeviceBody.parse(body)),
        },
        approveDeviceResponse,
      ),

    rejectDevice: (networkId: string, endpointId: string) =>
      request(
        orgId,
        org(`/networks/${networkId}/devices/${endpointId}/reject`),
        { method: "POST" },
        rejectDeviceResponse,
      ),

    getDevice: (endpointId: string) =>
      request(orgId, org(`/devices/${endpointId}`), {}, deviceDetailSchema),

    getDeviceEffectiveConfig: (endpointId: string) =>
      request(
        orgId,
        org(`/devices/${endpointId}/config`),
        {},
        deviceEffectiveConfigResponse,
      ),

    updateDevice: (endpointId: string, body: PatchDeviceBody) =>
      request(
        orgId,
        org(`/devices/${endpointId}`),
        {
          method: "PATCH",
          body: JSON.stringify(patchDeviceBody.parse(body)),
        },
        deviceDetailSchema,
      ),

    patchDeviceLabels: (endpointId: string, body: PatchDeviceLabelsBody) =>
      request(
        orgId,
        org(`/devices/${endpointId}/labels`),
        {
          method: "PATCH",
          body: JSON.stringify(patchDeviceLabelsBody.parse(body)),
        },
        deviceDetailSchema,
      ),

    deleteDevice: (networkId: string, endpointId: string) =>
      request<{ ok: boolean }>(
        orgId,
        org(`/networks/${networkId}/devices/${endpointId}`),
        { method: "DELETE" },
      ),

    deleteDevices: (items: DeleteDeviceItem[]) =>
      request(
        orgId,
        org("/devices"),
        {
          method: "DELETE",
          body: JSON.stringify(deleteDevicesBody.parse({ items })),
        },
        deleteDevicesResponse,
      ),

    listPolicies: (networkId: string) =>
      request(
        orgId,
        org(`/networks/${networkId}/policies`),
        {},
        policyListResponse,
      ),

    listOrganizationPolicies: () =>
      request(orgId, org(`/policies`), {}, policyListResponse),

    createPolicy: (networkId: string, body: CreatePolicyBody) =>
      request(
        orgId,
        org(`/networks/${networkId}/policies`),
        {
          method: "POST",
          body: JSON.stringify(createPolicyBody.parse(body)),
        },
        policySchema,
      ),

    createOrganizationPolicy: (body: CreatePolicyBody) =>
      request(
        orgId,
        org(`/policies`),
        {
          method: "POST",
          body: JSON.stringify(createPolicyBody.parse(body)),
        },
        policySchema,
      ),

    updatePolicy: (
      networkId: string,
      policyId: string,
      body: PatchPolicyBody,
    ) =>
      request(
        orgId,
        org(`/networks/${networkId}/policies/${policyId}`),
        {
          method: "PATCH",
          body: JSON.stringify(patchPolicyBody.parse(body)),
        },
        policySchema,
      ),

    updateOrganizationPolicy: (policyId: string, body: PatchPolicyBody) =>
      request(
        orgId,
        org(`/policies/${policyId}`),
        {
          method: "PATCH",
          body: JSON.stringify(patchPolicyBody.parse(body)),
        },
        policySchema,
      ),

    deletePolicy: (networkId: string, policyId: string) =>
      request<{ ok: boolean }>(
        orgId,
        org(`/networks/${networkId}/policies/${policyId}`),
        { method: "DELETE" },
      ),

    deleteOrganizationPolicy: (policyId: string) =>
      request<{ ok: boolean }>(orgId, org(`/policies/${policyId}`), {
        method: "DELETE",
      }),

    listTagDefinitions: () =>
      request(orgId, org("/tag-definitions"), {}, tagDefinitionListResponse),

    createTagDefinition: (body: CreateTagDefinitionBody) =>
      request(orgId, org("/tag-definitions"), {
        method: "POST",
        body: JSON.stringify(createTagDefinitionBody.parse(body)),
      }),

    patchTagDefinition: (id: string, body: PatchTagDefinitionBody) =>
      request(orgId, org(`/tag-definitions/${id}`), {
        method: "PATCH",
        body: JSON.stringify(patchTagDefinitionBody.parse(body)),
      }),

    deleteTagDefinition: (id: string) =>
      request<{ deleted: boolean }>(orgId, org(`/tag-definitions/${id}`), {
        method: "DELETE",
      }),

    listPolicyHistory: () =>
      request(orgId, org("/policy/history"), {}, policyHistoryResponse),

    getDeviceTags: (endpointId: string) =>
      request(orgId, org(`/devices/${endpointId}/tags`), {}, deviceTagsSchema),

    patchDeviceTags: (endpointId: string, body: PatchDeviceTagsBody) =>
      request(
        orgId,
        org(`/devices/${endpointId}/tags`),
        {
          method: "PATCH",
          body: JSON.stringify(patchDeviceTagsBody.parse(body)),
        },
        deviceTagsSchema,
      ),

    putDeviceTags: (endpointId: string, body: PutDeviceTagsBody) =>
      request(
        orgId,
        org(`/devices/${endpointId}/tags`),
        {
          method: "PUT",
          body: JSON.stringify(putDeviceTagsBody.parse(body)),
        },
        deviceTagsSchema,
      ),

    bulkAssignDeviceTags: (body: BulkAssignDeviceTagsBody) =>
      request(orgId, org("/devices/tags/bulk"), {
        method: "POST",
        body: JSON.stringify(bulkAssignDeviceTagsBody.parse(body)),
      }),

    getPolicyExport: async (
      format: "json" | "hcl" | "yaml" = "json",
    ): Promise<string> => {
      const parsedFormat = policyDocumentFormatSchema.parse(format);
      const headers = new Headers();
      headers.set("X-Organization-Id", orgId);
      const response = await fetch(
        `${getManagementApiUrl()}/api/v1${org(
          `/policy/export?format=${encodeURIComponent(parsedFormat)}`,
        )}`,
        { credentials: "include", headers },
      );
      if (!response.ok) {
        const body = (await response.json().catch(() => null)) as {
          error?: string;
        } | null;
        throw new ManagementApiError(
          body?.error ?? response.statusText,
          response.status,
        );
      }
      return response.text();
    },

    checkPolicyDrift: (body: PolicyDriftRequest) =>
      request(
        orgId,
        org("/policy/drift"),
        {
          method: "POST",
          body: JSON.stringify(policyDriftRequest.parse(body)),
        },
        policyDriftResponse,
      ),

    listSshPolicies: (networkId: string) =>
      request(
        orgId,
        org(`/networks/${networkId}/ssh-policies`),
        {},
        sshPolicyListResponse,
      ),

    createSshPolicy: (networkId: string, body: CreateSshPolicyBody) =>
      request(
        orgId,
        org(`/networks/${networkId}/ssh-policies`),
        {
          method: "POST",
          body: JSON.stringify(createSshPolicyBody.parse(body)),
        },
        sshPolicySchema,
      ),

    updateSshPolicy: (
      networkId: string,
      policyId: string,
      body: PatchSshPolicyBody,
    ) =>
      request(
        orgId,
        org(`/networks/${networkId}/ssh-policies/${policyId}`),
        {
          method: "PATCH",
          body: JSON.stringify(patchSshPolicyBody.parse(body)),
        },
        sshPolicySchema,
      ),

    deleteSshPolicy: (networkId: string, policyId: string) =>
      request<{ ok: boolean }>(
        orgId,
        org(`/networks/${networkId}/ssh-policies/${policyId}`),
        { method: "DELETE" },
      ),

    getDeviceSshAuth: (endpointId: string) =>
      request(
        orgId,
        org(`/devices/${endpointId}/ssh-auth`),
        {},
        deviceSshAuthSchema,
      ),

    getSsoSettings: () =>
      request(orgId, org("/sso-settings"), {}, ssoSettingsResponse),

    upsertSsoSettings: (body: UpsertOrganizationSsoProviderBody) =>
      request(
        orgId,
        org("/sso-settings"),
        {
          method: "PUT",
          body: JSON.stringify(upsertOrganizationSsoProviderBody.parse(body)),
        },
        ssoSettingsResponse,
      ),

    deleteSsoSettings: () =>
      request<{ ok: boolean }>(orgId, org("/sso-settings"), {
        method: "DELETE",
      }),

    listSubnetRoutes: (networkId: string) =>
      request(
        orgId,
        org(`/networks/${networkId}/routes`),
        {},
        subnetRouteListResponse,
      ),

    createSubnetRoute: (networkId: string, body: CreateSubnetRouteBody) =>
      request(
        orgId,
        org(`/networks/${networkId}/routes`),
        {
          method: "POST",
          body: JSON.stringify(createSubnetRouteBody.parse(body)),
        },
        subnetRouteSchema,
      ),

    updateSubnetRoute: (
      networkId: string,
      routeId: string,
      body: PatchSubnetRouteBody,
    ) =>
      request(
        orgId,
        org(`/networks/${networkId}/routes/${routeId}`),
        {
          method: "PATCH",
          body: JSON.stringify(patchSubnetRouteBody.parse(body)),
        },
        subnetRouteSchema,
      ),

    deleteSubnetRoute: (networkId: string, routeId: string) =>
      request<{ ok: boolean }>(
        orgId,
        org(`/networks/${networkId}/routes/${routeId}`),
        { method: "DELETE" },
      ),

    listHostnameRoutes: (networkId: string) =>
      request(
        orgId,
        org(`/networks/${networkId}/hostname-routes`),
        {},
        hostnameRouteListResponse,
      ),

    createHostnameRoute: (networkId: string, body: CreateHostnameRouteBody) =>
      request(
        orgId,
        org(`/networks/${networkId}/hostname-routes`),
        {
          method: "POST",
          body: JSON.stringify(createHostnameRouteBody.parse(body)),
        },
        hostnameRouteSchema,
      ),

    updateHostnameRoute: (
      networkId: string,
      routeId: string,
      body: PatchHostnameRouteBody,
    ) =>
      request(
        orgId,
        org(`/networks/${networkId}/hostname-routes/${routeId}`),
        {
          method: "PATCH",
          body: JSON.stringify(patchHostnameRouteBody.parse(body)),
        },
        hostnameRouteSchema,
      ),

    deleteHostnameRoute: (networkId: string, routeId: string) =>
      request<{ ok: boolean }>(
        orgId,
        org(`/networks/${networkId}/hostname-routes/${routeId}`),
        { method: "DELETE" },
      ),

    listEnrollmentTokens: (networkId: string) =>
      request(
        orgId,
        org(`/networks/${networkId}/enrollment-tokens`),
        {},
        enrollmentTokenListResponse,
      ),

    createEnrollmentToken: (
      networkId: string,
      body: CreateEnrollmentTokenBody = { ttlMinutes: 15 },
    ) =>
      request(
        orgId,
        org(`/networks/${networkId}/enrollment-tokens`),
        {
          method: "POST",
          body: JSON.stringify(createEnrollmentTokenBody.parse(body)),
        },
        createEnrollmentTokenResponse,
      ),

    revokeEnrollmentToken: (networkId: string, tokenHash: string) =>
      request<{ ok: boolean }>(
        orgId,
        org(`/networks/${networkId}/enrollment-tokens/${tokenHash}`),
        { method: "DELETE" },
      ),

    listApiKeys: () => request(orgId, org("/api-keys"), {}, apiKeyListResponse),

    createApiKey: (body: CreateApiKeyBody) =>
      request(
        orgId,
        org("/api-keys"),
        {
          method: "POST",
          body: JSON.stringify(createApiKeyBody.parse(body)),
        },
        createApiKeyResponse,
      ),

    revokeApiKey: (keyId: string) =>
      request<{ ok: boolean }>(orgId, org(`/api-keys/${keyId}`), {
        method: "DELETE",
      }),

    listAuditLog: (cursor?: number, limit = 50) => {
      const params = new URLSearchParams({ limit: String(limit) });
      if (cursor !== undefined) params.set("cursor", String(cursor));
      return request(
        orgId,
        org(`/audit-log?${params.toString()}`),
        {},
        auditListResponse,
      );
    },

    getDeviceAddresses: (endpointId: string) =>
      request(
        orgId,
        org(`/devices/${endpointId}/addresses`),
        {},
        deviceAddressesResponse,
      ),

    getTopology: (networkId: string) =>
      request(
        orgId,
        org(`/networks/${networkId}/topology`),
        {},
        topologyResponse,
      ),

    getKubernetes: () =>
      request(orgId, org("/kubernetes"), {}, kubernetesHubResponse),

    getNetworkMetrics: (networkId: string) =>
      request(
        orgId,
        org(`/networks/${networkId}/metrics`),
        {},
        networkMetricsResponse,
      ),

    listEdges: () => request(orgId, org("/edges"), {}, edgeListResponse),

    getEdge: (edgeId: string) =>
      request(orgId, org(`/edges/${edgeId}`), {}, edgeDetailResponse),

    createEdge: (body: CreateEdgeBody) =>
      request(
        orgId,
        org("/edges"),
        { method: "POST", body: JSON.stringify(createEdgeBody.parse(body)) },
        createEdgeResponse,
      ),

    updateEdge: (edgeId: string, body: PatchEdgeBody) =>
      request(
        orgId,
        org(`/edges/${edgeId}`),
        {
          method: "PATCH",
          body: JSON.stringify(patchEdgeBody.parse(body)),
        },
        edgeDetailResponse,
      ),

    deleteEdge: (edgeId: string) =>
      request<{ ok: boolean }>(orgId, org(`/edges/${edgeId}`), {
        method: "DELETE",
      }),

    /** Org-scoped connectivity relays (mesh), distinct from Edges (public ingress). */
    listConnectivityRelays: () =>
      request(orgId, org("/relays"), {}, relayListResponse),

    getConnectivityRelay: (relayId: string) =>
      request(orgId, org(`/relays/${relayId}`), {}, relayDetailResponse),

    createOrgRelay: (body: CreateRelayBody) =>
      request(
        orgId,
        org("/relays"),
        { method: "POST", body: JSON.stringify(createRelayBody.parse(body)) },
        createRelayResponse,
      ),

    updateOrgRelay: (relayId: string, body: PatchRelayBody) =>
      request(
        orgId,
        org(`/relays/${relayId}`),
        {
          method: "PATCH",
          body: JSON.stringify(patchRelayBody.parse(body)),
        },
        relayDetailResponse,
      ),

    deleteOrgRelay: (relayId: string) =>
      request<{ ok: boolean }>(orgId, org(`/relays/${relayId}`), {
        method: "DELETE",
      }),

    getOrgRelayHealth: (relayId: string, limit = 100) =>
      request(
        orgId,
        org(`/relays/${relayId}/health?limit=${limit}`),
        {},
        relayHealthResponse,
      ),

    listTunnels: (networkId: string) =>
      request(
        orgId,
        org(`/networks/${networkId}/tunnels`),
        {},
        tunnelListResponse,
      ),

    getTunnel: (networkId: string, tunnelId: string) =>
      request(
        orgId,
        org(`/networks/${networkId}/tunnels/${tunnelId}`),
        {},
        tunnelDetailResponse,
      ),

    createTunnel: (networkId: string, body: CreateTunnelBody) =>
      request(
        orgId,
        org(`/networks/${networkId}/tunnels`),
        {
          method: "POST",
          body: JSON.stringify(createTunnelBody.parse(body)),
        },
        createTunnelResponse,
      ),

    updateTunnel: (
      networkId: string,
      tunnelId: string,
      body: PatchTunnelBody,
    ) =>
      request(
        orgId,
        org(`/networks/${networkId}/tunnels/${tunnelId}`),
        {
          method: "PATCH",
          body: JSON.stringify(patchTunnelBody.parse(body)),
        },
        tunnelDetailResponse,
      ),

    deleteTunnel: (networkId: string, tunnelId: string) =>
      request<{ ok: boolean }>(
        orgId,
        org(`/networks/${networkId}/tunnels/${tunnelId}`),
        { method: "DELETE" },
      ),

    listTunnelRoutingRules: (networkId: string, tunnelId: string) =>
      request(
        orgId,
        org(`/networks/${networkId}/tunnels/${tunnelId}/routing-rules`),
        {},
        tunnelRoutingRuleListResponse,
      ),

    createTunnelRoutingRule: (
      networkId: string,
      tunnelId: string,
      body: CreateTunnelRoutingRuleBody,
    ) =>
      request(
        orgId,
        org(`/networks/${networkId}/tunnels/${tunnelId}/routing-rules`),
        {
          method: "POST",
          body: JSON.stringify(createTunnelRoutingRuleBody.parse(body)),
        },
        routingRuleDetailResponse,
      ),

    updateTunnelRoutingRule: (
      networkId: string,
      tunnelId: string,
      ruleId: string,
      body: PatchTunnelRoutingRuleBody,
    ) =>
      request(
        orgId,
        org(
          `/networks/${networkId}/tunnels/${tunnelId}/routing-rules/${ruleId}`,
        ),
        {
          method: "PATCH",
          body: JSON.stringify(patchTunnelRoutingRuleBody.parse(body)),
        },
        routingRuleDetailResponse,
      ),

    deleteTunnelRoutingRule: (
      networkId: string,
      tunnelId: string,
      ruleId: string,
    ) =>
      request<{ ok: boolean }>(
        orgId,
        org(
          `/networks/${networkId}/tunnels/${tunnelId}/routing-rules/${ruleId}`,
        ),
        { method: "DELETE" },
      ),

    listTunnelTraffic: (networkId: string, tunnelId: string, limit = 100) =>
      request(
        orgId,
        org(
          `/networks/${networkId}/tunnels/${tunnelId}/traffic?limit=${limit}`,
        ),
        {},
        tunnelTrafficListResponse,
      ),

    listServes: (networkId: string) =>
      request(
        orgId,
        org(`/networks/${networkId}/serves`),
        {},
        serveListResponse,
      ),

    getServe: (networkId: string, serveId: string) =>
      request(
        orgId,
        org(`/networks/${networkId}/serves/${serveId}`),
        {},
        serveDetailResponse,
      ),

    listServePeers: (networkId: string, serveId: string) =>
      request(
        orgId,
        org(`/networks/${networkId}/serves/${serveId}/peers`),
        {},
        servePeersResponse,
      ),

    createServe: (networkId: string, body: CreateServeBody) =>
      request(
        orgId,
        org(`/networks/${networkId}/serves`),
        {
          method: "POST",
          body: JSON.stringify(createServeBody.parse(body)),
        },
        createServeResponse,
      ),

    updateServe: (networkId: string, serveId: string, body: PatchServeBody) =>
      request(
        orgId,
        org(`/networks/${networkId}/serves/${serveId}`),
        {
          method: "PATCH",
          body: JSON.stringify(patchServeBody.parse(body)),
        },
        serveDetailResponse,
      ),

    deleteServe: (networkId: string, serveId: string) =>
      request<{ ok: boolean }>(
        orgId,
        org(`/networks/${networkId}/serves/${serveId}`),
        { method: "DELETE" },
      ),

    getEdgeHealth: (edgeId: string, limit = 100) =>
      request(
        orgId,
        org(`/edges/${edgeId}/health?limit=${limit}`),
        {},
        edgeHealthResponse,
      ),

    getInternalCa: () =>
      request(orgId, org("/internal-ca"), {}, internalCaSchema),

    rotateInternalCa: () =>
      request(
        orgId,
        org("/internal-ca/rotate"),
        { method: "POST" },
        rotateInternalCaResponse,
      ),

    getTunnelSettings: () =>
      request(orgId, org("/tunnel-settings"), {}, tunnelSettingsResponse),

    updateTunnelSettings: (body: PatchOrganizationTunnelSettingsBody) =>
      request(
        orgId,
        org("/tunnel-settings"),
        {
          method: "PATCH",
          body: JSON.stringify(patchOrganizationTunnelSettingsBody.parse(body)),
        },
        tunnelSettingsResponse,
      ),

    getOrgSettings: () =>
      request(orgId, org("/settings"), {}, orgSettingsResponse),

    updateOrgSettings: (body: PatchOrganizationSettingsBody) =>
      request(
        orgId,
        org("/settings"),
        {
          method: "PATCH",
          body: JSON.stringify(patchOrganizationSettingsBody.parse(body)),
        },
        orgSettingsResponse,
      ),

    listSshSessions: (opts?: { status?: string; limit?: number }) => {
      const params = new URLSearchParams();
      if (opts?.status) params.set("status", opts.status);
      if (opts?.limit) params.set("limit", String(opts.limit));
      const qs = params.toString();
      return request(
        orgId,
        org(`/ssh-sessions${qs ? `?${qs}` : ""}`),
        {},
        sshSessionListResponse,
      );
    },

    listSshRecordings: (limit = 50) =>
      request(
        orgId,
        org(`/ssh-recordings?limit=${limit}`),
        {},
        sshRecordingListResponse,
      ),

    getSshRecording: (sessionId: string) =>
      request(
        orgId,
        org(`/ssh-sessions/${sessionId}/recording`),
        {},
        sshRecordingCastResponse,
      ),

    killSshSession: (sessionId: string) =>
      request(orgId, org(`/ssh-sessions/${sessionId}/kill`), {
        method: "POST",
      }),

    listTransfers: (opts?: { status?: string; limit?: number }) => {
      const params = new URLSearchParams();
      if (opts?.status) params.set("status", opts.status);
      if (opts?.limit) params.set("limit", String(opts.limit));
      const qs = params.toString();
      return request(
        orgId,
        org(`/transfers${qs ? `?${qs}` : ""}`),
        {},
        fileTransferListResponse,
      );
    },

    getTransfer: (transferId: string) =>
      request(orgId, org(`/transfers/${transferId}`), {}, fileTransferSchema),

    acceptTransfer: (transferId: string, endpointId: string) =>
      request(orgId, org(`/transfers/${transferId}/accept`), {
        method: "POST",
        body: JSON.stringify({ endpointId }),
      }),

    rejectTransfer: (transferId: string, endpointId: string, reason?: string) =>
      request(orgId, org(`/transfers/${transferId}/reject`), {
        method: "POST",
        body: JSON.stringify({ endpointId, reason }),
      }),

    getSendSettings: (endpointId: string) =>
      request(
        orgId,
        org(`/endpoints/${endpointId}/send-settings`),
        {},
        endpointSendSettingsSchema,
      ),

    updateSendSettings: (endpointId: string, body: UpdateSendSettingsBody) =>
      request(
        orgId,
        org(`/endpoints/${endpointId}/send-settings`),
        {
          method: "PUT",
          body: JSON.stringify(updateSendSettingsBody.parse(body)),
        },
        endpointSendSettingsSchema,
      ),

    createUser: (body: {
      email: string;
      password: string;
      name: string;
      role?: "member" | "admin";
    }) =>
      request(orgId, org("/users"), {
        method: "POST",
        body: JSON.stringify(body),
      }) as Promise<{
        id: string;
        email: string;
        name: string;
        role: string;
      }>,

    getDevicePosture: (endpointId: string) =>
      request(
        orgId,
        org(`/devices/${endpointId}/posture`),
        {},
        devicePostureResponseSchema,
      ),

    getDevicePostureStatus: (endpointId: string) =>
      request(
        orgId,
        org(`/devices/${endpointId}/posture/status`),
        {},
        devicePostureStatusSchema,
      ),

    recheckDevicePosture: (endpointId: string) =>
      request(orgId, org(`/devices/${endpointId}/posture/recheck`), {
        method: "POST",
      }),

    patchCustomPostureAttribute: (
      endpointId: string,
      key: string,
      body: PatchCustomPostureAttributeBody,
    ) =>
      request(
        orgId,
        org(`/devices/${endpointId}/posture/custom/${encodeURIComponent(key)}`),
        {
          method: "PATCH",
          body: JSON.stringify(
            patchCustomPostureAttributeBodySchema.parse(body),
          ),
        },
        devicePostureResponseSchema,
      ),

    deleteCustomPostureAttribute: (endpointId: string, key: string) =>
      request(
        orgId,
        org(`/devices/${endpointId}/posture/custom/${encodeURIComponent(key)}`),
        { method: "DELETE" },
      ),

    listPostures: (networkId?: string) =>
      request(
        orgId,
        org(
          `/postures${networkId ? `?networkId=${encodeURIComponent(networkId)}` : ""}`,
        ),
        {},
        postureDefinitionListResponseSchema,
      ),

    createPosture: (body: CreatePostureBody) =>
      request(
        orgId,
        org("/postures"),
        {
          method: "POST",
          body: JSON.stringify(createPostureBodySchema.parse(body)),
        },
        postureDefinitionSchema,
      ),

    updatePosture: (
      name: string,
      body: UpdatePostureBody,
      networkId?: string | null,
    ) =>
      request(
        orgId,
        org(
          `/postures/${encodeURIComponent(name)}${
            networkId ? `?networkId=${encodeURIComponent(networkId)}` : ""
          }`,
        ),
        {
          method: "PUT",
          body: JSON.stringify(updatePostureBodySchema.parse(body)),
        },
        postureDefinitionSchema,
      ),

    deletePosture: (name: string, networkId?: string | null) =>
      request<{ ok: boolean }>(
        orgId,
        org(
          `/postures/${encodeURIComponent(name)}${
            networkId ? `?networkId=${encodeURIComponent(networkId)}` : ""
          }`,
        ),
        { method: "DELETE" },
      ),

    getPostureCompliance: async () => {
      const raw = await request(
        orgId,
        org("/posture/compliance"),
        {},
        postureComplianceSchema,
      );
      return normalizeCompliance(raw);
    },

    listPostureIntegrations: () =>
      request(
        orgId,
        org("/posture/integrations"),
        {},
        postureIntegrationListResponseSchema,
      ),

    createPostureIntegration: (body: CreatePostureIntegrationBody) =>
      request(
        orgId,
        org("/posture/integrations"),
        {
          method: "POST",
          body: JSON.stringify(createPostureIntegrationBodySchema.parse(body)),
        },
        postureIntegrationSchema,
      ),

    updatePostureIntegration: (
      integrationId: string,
      body: UpdatePostureIntegrationBody,
    ) =>
      request(
        orgId,
        org(`/posture/integrations/${integrationId}`),
        {
          method: "PUT",
          body: JSON.stringify(updatePostureIntegrationBodySchema.parse(body)),
        },
        postureIntegrationSchema,
      ),

    deletePostureIntegration: (integrationId: string) =>
      request<{ ok: boolean }>(
        orgId,
        org(`/posture/integrations/${integrationId}`),
        { method: "DELETE" },
      ),

    syncPostureIntegration: (integrationId: string) =>
      request(
        orgId,
        org(`/posture/integrations/${integrationId}/sync`),
        { method: "POST" },
        postureIntegrationSyncResponse,
      ),

    getPostureSettings: (networkId?: string) =>
      request(
        orgId,
        org(
          `/posture/settings${
            networkId ? `?networkId=${encodeURIComponent(networkId)}` : ""
          }`,
        ),
        {},
        postureSettingsResponseSchema,
      ),

    updatePostureSettings: (
      body: PatchPostureSettingsBody,
      networkId?: string | null,
    ) =>
      request(
        orgId,
        org("/posture/settings"),
        {
          method: "PATCH",
          body: JSON.stringify(
            patchPostureSettingsBodySchema.parse({
              ...body,
              ...(networkId !== undefined ? { networkId } : {}),
            }),
          ),
        },
        postureSettingsResponseSchema,
      ),
  };
}

export type ManagementClient = ReturnType<typeof createManagementClient>;

/** Cloud administration client for deployment-wide infrastructure. */
export function createCloudAdminClient() {
  return {
    cloudListRelays: () => cloudRequest("/cloud/relays", {}, relayListResponse),

    cloudGetRelay: (relayId: string) =>
      cloudRequest(`/cloud/relays/${relayId}`, {}, relayDetailResponse),

    cloudCreateRelay: (body: CreateRelayBody) =>
      cloudRequest(
        "/cloud/relays",
        { method: "POST", body: JSON.stringify(createRelayBody.parse(body)) },
        createRelayResponse,
      ),

    cloudPatchRelay: (relayId: string, body: PatchRelayBody) =>
      cloudRequest(
        `/cloud/relays/${relayId}`,
        {
          method: "PATCH",
          body: JSON.stringify(patchRelayBody.parse(body)),
        },
        relayDetailResponse,
      ),

    cloudDeleteRelay: (relayId: string) =>
      cloudRequest<{ ok: boolean }>(`/cloud/relays/${relayId}`, {
        method: "DELETE",
      }),

    cloudGetRelayHealth: (relayId: string, limit = 100) =>
      cloudRequest(
        `/cloud/relays/${relayId}/health?limit=${limit}`,
        {},
        relayHealthResponse,
      ),
  };
}

export type CloudAdminClient = ReturnType<typeof createCloudAdminClient>;
