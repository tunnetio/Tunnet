import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { randomBytes, randomUUID } from "node:crypto";
import { createDb, schema } from "@tunnet/db";
import { and, eq, inArray } from "drizzle-orm";

import { resolveTestEnv, waitForServices } from "./helpers/env.ts";
import { insertApiKey } from "./helpers/fixtures.ts";

const env = await resolveTestEnv();
const servicesReady = env ? await waitForServices(env) : false;

describe.skipIf(!env || !servicesReady)("SDK node deletion", () => {
  if (!env) return;
  const db = createDb(env.databaseUrl);
  const { managementUrl, orgId } = env;
  const networkId = randomUUID();
  const endpointIds: string[] = [];
  let apiKey: { id: string; secret: string };

  beforeAll(async () => {
    await db.insert(schema.networks).values({
      id: networkId,
      organizationId: orgId,
      name: `sdk-test-delete-${networkId.slice(0, 8)}`,
      cidr: "10.79.0.0/24",
    });
    apiKey = await insertApiKey(db, {
      organizationId: orgId,
      name: "sdk-test-manage",
      scopes: ["sdk:manage"],
      networkIds: [networkId],
    });
  });

  afterAll(async () => {
    await db
      .delete(schema.devices)
      .where(inArray(schema.devices.endpointId, endpointIds));
    await db.delete(schema.networks).where(eq(schema.networks.id, networkId));
    if (apiKey) {
      await db.delete(schema.apiKeys).where(eq(schema.apiKeys.id, apiKey.id));
    }
  });

  async function createNode(assignedIp: string): Promise<string> {
    const endpointId = randomBytes(32).toString("hex");
    endpointIds.push(endpointId);
    await db.insert(schema.devices).values({
      endpointId,
      organizationId: orgId,
      tenantIpv6: `fd00::${randomBytes(2).toString("hex")}:${randomBytes(2).toString("hex")}`,
      type: "sdk",
    });
    await db
      .insert(schema.networkMemberships)
      .values({ endpointId, networkId, assignedIp });
    return endpointId;
  }

  async function deleteNodes(endpointIds: string[]) {
    const response = await fetch(
      `${managementUrl}/api/v1/organizations/${orgId}/sdk-nodes`,
      {
        method: "DELETE",
        headers: {
          Authorization: `Bearer ${apiKey.secret}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          items: endpointIds.map((id) => ({ networkId, endpointId: id })),
        }),
      },
    );
    return { status: response.status, body: await response.text() };
  }

  test("ignores nodes that are already gone and removes the others", async () => {
    const endpointId = await createNode("10.79.0.2");
    const missing = randomBytes(32).toString("hex");

    const first = await deleteNodes([missing, endpointId]);
    expect(first.status).toBe(200);
    expect(JSON.parse(first.body)).toEqual({ ok: true, deleted: 1 });
    const devices = await db
      .select()
      .from(schema.devices)
      .where(eq(schema.devices.endpointId, endpointId));
    expect(devices).toHaveLength(0);

    const repeated = await deleteNodes([endpointId]);
    expect(repeated.status).toBe(200);
    expect(JSON.parse(repeated.body)).toEqual({ ok: true, deleted: 0 });
  });

  test("ignores a node that is removed while the request runs", async () => {
    const endpointId = await createNode("10.79.0.3");

    const response = await db.transaction(async (tx) => {
      await tx
        .delete(schema.networkMemberships)
        .where(
          and(
            eq(schema.networkMemberships.networkId, networkId),
            eq(schema.networkMemberships.endpointId, endpointId),
          ),
        );
      const pending = deleteNodes([endpointId]);
      // Let the request reach the uncommitted removal.
      await Bun.sleep(500);
      return { pending };
    });

    const { status, body } = await response.pending;
    expect(status).toBe(200);
    expect(JSON.parse(body)).toEqual({ ok: true, deleted: 0 });
  });
});
