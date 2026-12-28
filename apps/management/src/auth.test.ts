import { expect, mock, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { orgRoles } from "@tunnet/api/auth";
import { TAG_ASSIGN_SCOPE } from "@tunnet/api/management";
import {
  oauthClientAssertion,
  oauthClientResource,
  oauthResource,
} from "@tunnet/db/schema";
import { getTableColumns, getTableName, type SQL } from "drizzle-orm";
import { PgDialect } from "drizzle-orm/pg-core";

for (const table of [
  oauthResource,
  oauthClientResource,
  oauthClientAssertion,
]) {
  test(`${getTableName(table)} has a required string primary key without a default`, () => {
    expect(getTableColumns(table).id).toMatchObject({
      name: "id",
      dataType: "string",
      primary: true,
      notNull: true,
      hasDefault: false,
    });
  });
}

test("production auth initializes and handles unauthenticated requests", async () => {
  const stateDir = await mkdtemp(join(tmpdir(), "tunnet-auth-test-"));
  try {
    const child = Bun.spawn(
      [
        process.execPath,
        "--eval",
        `
          const management = await import("./auth.ts");
          const license = await management.initAuth();
          try {
            const session = await management.auth.handler(new Request("http://localhost:3000/api/auth/get-session"));
            const organizations = await management.auth.handler(new Request("http://localhost:3000/api/auth/organization/list"));
            console.log(JSON.stringify({
              session: { status: session.status, body: await session.json() },
              organizations: { status: organizations.status, body: await organizations.json() },
            }));
          } finally {
            license.stop();
          }
        `,
      ],
      {
        cwd: import.meta.dir,
        env: {
          NODE_ENV: "production",
          DATABASE_URL: "postgres://test:test@127.0.0.1:1/tunnet_auth_test",
          BETTER_AUTH_SECRET: "tunnet-auth-regression-test-secret-32-chars",
          MANAGEMENT_URL: "http://localhost:3000",
          DASHBOARD_URL: "http://localhost:5173",
          TUNNET_STATE_DIR: stateDir,
        },
        stdout: "pipe",
        stderr: "pipe",
        timeout: 10_000,
      },
    );
    const [stdout, stderr, exitCode] = await Promise.all([
      new Response(child.stdout).text(),
      new Response(child.stderr).text(),
      child.exited,
    ]);
    expect({ exitCode, stderr }).toMatchObject({ exitCode: 0 });
    expect(JSON.parse(stdout.trim().split("\n").at(-1) ?? "")).toMatchObject({
      session: { status: 200, body: null },
      organizations: { status: 401, body: { code: "UNAUTHORIZED" } },
    });
  } finally {
    await rm(stateDir, { recursive: true, force: true });
  }
}, 15_000);

test("built-in roles keep the rights that no longer come from their names", () => {
  const roles = Object.entries(orgRoles);
  const having = (permissions: Record<string, string[]>) =>
    roles
      .filter(([, role]) => role.authorize(permissions as never).success)
      .map(([name]) => name);
  expect(having({ tag: ["assign"] })).toEqual(["owner", "admin"]);
  expect(having({ organization: ["delete"] })).toEqual(["owner"]);
});

test("assigning any tag takes the permission, whatever the role is called", async () => {
  let success = true;
  const hasPermission = mock(async () => ({ success }));
  mock.module("./auth", () => ({
    auth: { api: { hasPermission } },
    license: {},
  }));
  process.env.DATABASE_URL ??= "postgres://test:test@127.0.0.1:1/unused";
  const { getTagActor } = await import("./api/v1/middleware/tag-auth");
  const headers = new Headers({ cookie: "session" });
  const actor = (memberRole: string) =>
    getTagActor({
      authContext: {
        user: { id: "u", name: "n", email: "e@example.com" },
        session: { id: "s" },
        organizationId: "o",
        memberRole,
      },
      apiKeyAuth: null,
      headers,
    });

  expect((await actor("superadmin")).canAssignAnyTag).toBe(true);
  expect(hasPermission).toHaveBeenLastCalledWith({
    headers,
    body: { organizationId: "o", permissions: { tag: ["assign"] } },
  });
  success = false;
  expect((await actor("admin")).canAssignAnyTag).toBe(false);
});

test("device tags can be set with an API key that has the assign scope", async () => {
  process.env.DATABASE_URL ??= "postgres://test:test@127.0.0.1:1/unused";
  let key = { organizationId: "o", scopes: [TAG_ASSIGN_SCOPE] };
  const apiKeys = await import("./lib/api-key-auth");
  mock.module("./lib/api-key-auth", () => ({
    ...apiKeys,
    verifyApiKeySecret: async () => ({ id: "k", networkIds: null, ...key }),
  }));
  mock.module("./lib/db", () => ({
    db: {
      query: {
        devices: { findFirst: async () => undefined },
        tagDefinitions: { findMany: async () => [] },
      },
    },
  }));
  mock.module("./auth", () => ({
    auth: { api: { getSession: async () => null } },
    license: {},
  }));
  const { devicesRoutes } = await import("./api/v1/devices");
  const statuses = async (headers: Record<string, string>) => {
    const tags = { add: ["a"], remove: [] };
    const requests = [
      ["PATCH", "e/tags", tags],
      ["PUT", "e/tags", { tags: ["a"] }],
      ["POST", "tags/bulk", { ...tags, endpointIds: ["e".repeat(64)] }],
    ] as const;
    return Promise.all(
      requests.map(async ([method, path, body]) => {
        const response = await devicesRoutes.handle(
          new Request(`http://localhost/organizations/o/devices/${path}`, {
            method,
            headers: { "content-type": "application/json", ...headers },
            body: JSON.stringify(body),
          }),
        );
        return response.status;
      }),
    );
  };
  const bearer = { authorization: "Bearer key" };

  // Past the guard and the actor: there is no such device, and no such tag.
  expect(await statuses(bearer)).toEqual([404, 404, 400]);
  expect(await statuses({})).toEqual([401, 401, 401]);
  key = { organizationId: "o", scopes: [] };
  expect(await statuses(bearer)).toEqual([403, 403, 403]);
  key = { organizationId: "other", scopes: [TAG_ASSIGN_SCOPE] };
  expect(await statuses(bearer)).toEqual([403, 403, 403]);
});

test("replacing device tags takes the right to the tags it removes", async () => {
  process.env.DATABASE_URL ??= "postgres://test:test@127.0.0.1:1/unused";
  let owner = "user:other";
  let canAssignAny = false;
  const deleted: unknown[][] = [];
  const query = {
    devices: { findFirst: async () => ({ endpointId: "e" }) },
    deviceTags: { findMany: async () => [{ tag: "a" }] },
    tagDefinitions: {
      findFirst: async () => ({ name: "a", owners: [owner] }),
    },
  };
  const tx = {
    query,
    delete: () => ({
      where: async (condition: SQL) => {
        deleted.push(new PgDialect().sqlToQuery(condition).params);
      },
    }),
  };
  mock.module("./lib/db", () => ({
    db: {
      query,
      transaction: (run: (conn: typeof tx) => Promise<unknown>) => run(tx),
    },
  }));
  const audit = await import("./lib/audit");
  mock.module("./lib/audit", () => ({ ...audit, writeAudit: async () => {} }));
  const notify = await import("./lib/notify");
  mock.module("./lib/notify", () => ({
    ...notify,
    bumpOrgAndNotify: async () => {},
  }));
  mock.module("./auth", () => ({
    auth: {
      api: {
        getSession: async () => ({
          user: { id: "u", name: "n", email: "e@example.com" },
          session: { id: "s", activeOrganizationId: "o" },
        }),
        getActiveMember: async () => ({ organizationId: "o", role: "member" }),
        hasPermission: async () => ({ success: canAssignAny }),
      },
    },
    license: {},
  }));
  const { devicesRoutes } = await import("./api/v1/devices");
  const removeAll = async () => {
    const response = await devicesRoutes.handle(
      new Request("http://localhost/organizations/o/devices/e/tags", {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ tags: [] }),
      }),
    );
    return response.status;
  };

  expect(await removeAll()).toBe(403);
  expect(deleted).toEqual([]);
  owner = "user:u";
  expect(await removeAll()).toBe(200);
  // By name: one that somebody adds after the check is not removed with them.
  expect(deleted).toEqual([["e", "a"]]);
  owner = "user:other";
  canAssignAny = true;
  expect(await removeAll()).toBe(200);
});
