# Quick Start - Managed Mode

Managed mode is Tunnet's full-featured deployment with a control plane, dashboard, SSO, access policies, and organization management. This is the mode for teams and organizations.

## 0. Install the agent

On every machine that will join the mesh make sure to install the agent first: [Installation](/guide/installation).

## 1. Set up the infrastructure

Create a `.env` file in the repository root:

```bash
DATABASE_URL=postgres://user:pass@localhost:5432/tunnet
BETTER_AUTH_SECRET=a-long-random-string-at-least-32-characters
DASHBOARD_URL=http://localhost:5173
MANAGEMENT_URL=http://localhost:3000
CONTROL_PLANE_URL=http://127.0.0.1:8080
TUNNET_ALLOW_PRIVATE_CONTROL_ENDPOINTS=1
TUNNET_SERVICE_SECRET=a-long-random-string-at-least-32-characters
TUNNET_CA_ENCRYPTION_KEY=<output of openssl rand -hex 32>
```

Make it private (`chmod 600 .env`) and back `TUNNET_CA_ENCRYPTION_KEY` up with the database: a new key can't read the Serve CA keys already stored, so never generate one for an existing database. See [Docker](/self-hosting/docker).

## 2. Start the stack

```bash
# Terminal 1 - Control plane (agents connect on :8080)
./target/release/tunnet-control

# Terminal 2 - Management API (:3000)
bun run management:start

# Terminal 3 - Dashboard (:5173)
bun run dash:build
bun run dash:preview
```

## 3. Create an organization

Open the dashboard at `http://localhost:5173`, create an account, and create your first organization. A default network is created automatically.

## 4. Generate an enrollment token

Navigate to **Networks → Enrollment** (or **Machines → Add machine**) and generate an enrollment token.

## 5. Enroll a machine

On the machine you want to add:

```bash
sudo tunnet enroll \
  --control-url http://your-control-host:8080 \
  --token YOUR_ENROLLMENT_TOKEN
```

The machine gets an internal IP and joins the network.

## 6. Start the agent

```bash
sudo tunnet service start
```

This starts `tunnetd` as an OS service, creates the `tunnet0` virtual interface, connects to peers, and starts handling traffic. For a foreground process instead, run `sudo tunnetd`. After enrollment, the service often reloads automatically if it was already running.

## 7. Verify

```bash
tunnet status --peers
tunnet ping other-machine
```

From another enrolled machine, you can now `ping`, `curl`, or SSH using the mesh IP or hostname:

```bash
tunnet ssh other-machine
ssh user@other-machine.tunnet
```
