# Environment Variables

Complete reference for environment variables used by Tunnet components.

## Service URL bindings

These three URLs are the only service bindings you need to configure. Set them in the repository root `.env` for local development.

| Variable | Description | Example |
| ---------- | ------------- | --------- |
| `DASHBOARD_URL` | Dashboard origin (CORS, OAuth redirects, SSH browser auth) | `http://localhost:5173` |
| `MANAGEMENT_URL` | Management API public URL (auth, REST API, CLI login) | `http://localhost:3000` |
| `CONTROL_PLANE_URL` | Control plane URL (agent enroll, edge register) | `http://localhost:8080` |
| `BETTER_AUTH_COOKIE_DOMAIN` | Optional shared parent domain for dashboard/management auth cookies | `example.com` |

The management server derives the control plane admin API URL from `CONTROL_PLANE_URL` (same host, port `9091`).

## Secrets

| Variable | Description | Example |
| ---------- | ------------- | --------- |
| `DATABASE_URL` | PostgreSQL connection string | `postgres://user:pass@localhost:5432/tunnet` |
| `BETTER_AUTH_SECRET` | Auth signing secret (32+ chars) | `a-long-random-string-at-least-32-characters` |
| `TUNNET_SERVICE_SECRET` | Internal API shared secret (management ↔ control) | `a-long-random-string-at-least-32-characters` |
| `TUNNET_AUDIT_HMAC_KEY` | Audit integrity key (32+ chars) | `another-long-random-string-at-least-32-chars` |
| `TUNNET_CA_ENCRYPTION_KEY` | Encrypts the organization CA private keys used by Tunnet Serve. Control and management must share it; changing it makes stored CA keys unreadable. 32 bytes as 64 hex characters (`openssl rand -hex 32`), or as padded standard base64 | `<64 hex characters>` |
| `TUNNET_LICENSE` | Optional commercial license certificate | `/etc/tunnet/license.json` |
| `TUNNET_SSO_TRUSTED_ORIGINS` | Management: comma-separated origins (wildcards allowed) trusted for SSO. Needed to add the first provider of an IdP, since the issuer and every endpoint in its discovery document must be trusted. Like the origins of saved providers, they are also trusted as sign-in redirect targets, so list exact hosts | `https://accounts.google.com,https://oauth2.googleapis.com,https://openidconnect.googleapis.com,https://www.googleapis.com` |

## Agent (`tunnet`)

| Variable | Description | Example |
| ---------- | ------------- | --------- |
| `TUNNET_STATE_DIR` | Agent state directory | `~/.local/state/tunnet` |
| `CONTROL_PLANE_URL` | Control plane URL (`--control-url`) | `http://127.0.0.1:8080` |
| `MANAGEMENT_URL` | Management API URL (`tunnet login`) | `http://localhost:3000` |
| `TUNNET_ALLOW_PRIVATE_CONTROL_ENDPOINTS` | Allow private or loopback control and management URLs. Set only in an explicitly trusted self-hosted deployment. | `1` |
| `TUNNET_ENROLL_TOKEN` | Enrollment token | `eyJ...` |
| `TUNNET_ORG_SLUG` | Organization slug (quick enroll) | `my-company` |
| `TUNNET_HOSTNAME` | Machine hostname | `api-prod` |
| `TUNNET_IFNAME` | TUN interface name | `tunnet0` |
| `TUNNET_POLL_SECS` | Snapshot poll interval | `30` |
| `TUNNET_METRICS_BIND` | Prometheus metrics bind | `127.0.0.1:9100` |
| `TUNNET_DISABLE_GOSSIP` | Disable gossip | `true` |
| `TUNNET_RECORDER` | Enable SSH recording | `true` |
| `TUNNET_JSON_LOGS` | JSON log format | `true` |

Tunnet rejects private, loopback, link-local, and DNS-rebinding control or management endpoints by default. This prevents a local API request from turning the privileged agent into a network proxy. Local development and private self-hosted deployments must set `TUNNET_ALLOW_PRIVATE_CONTROL_ENDPOINTS=1` in the agent service environment. Redirects are never followed.

## Control plane

| Variable | Description | Default |
| ---------- | ------------- | --------- |
| `TUNNET_BIND` | Public API bind address | `0.0.0.0:8080` |
| `TUNNET_ADMIN_BIND` | Internal admin API bind | `127.0.0.1:9091` |
| `TUNNET_INTERNAL_BIND` | Metrics/ready bind | `127.0.0.1:9090` |
| `TUNNET_LICENSE` | Commercial license certificate (inline JSON, file path, or HTTPS URL). Unlocks Cloud/Enterprise features when valid. | - (Community) |
| `TUNNET_AUDIT_HMAC_KEY` | Secret used to protect the audit integrity chain (32+ characters, required for Managed) | - |
| `TUNNET_CA_ENCRYPTION_KEY` | Key for the organization CA private keys (32 bytes as 64 hex characters (`openssl rand -hex 32`), or as padded standard base64). Must match management. Without it (or with an invalid value), control replays no Serves (HTTPS or TCP) to reconnecting agents | - |
| `TUNNET_AUDIT_STREAM_WEBHOOK_URL` | Optional HTTP endpoint that receives batched audit events as JSON | - |
| `TUNNET_AUDIT_STREAM_WEBHOOK_HEADERS` | Optional comma-separated `Header:Value` pairs for the webhook | - |
| `TUNNET_AUDIT_BUFFER_SIZE` | In-memory audit buffer capacity before drop | `8192` |
| `TUNNET_AUDIT_BATCH_SIZE` | Max events flushed together | `500` |
| `TUNNET_AUDIT_FLUSH_INTERVAL_MS` | Max flush interval in milliseconds | `1000` |

See [Audit Logs](/guide/concepts/audit-logs) for how the trail works in the dashboard and how to verify integrity.
