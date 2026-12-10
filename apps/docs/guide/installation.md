# Installation

Install the Tunnet agent on every machine you want on the mesh.

<InstallPicker compact />

## What to do next

**Join a managed network** (control plane + dashboard):

```bash
sudo tunnet enroll --control-url http://your-host:8080 --token YOUR_TOKEN
sudo tunnet service start
```

**Or start a Direct network** (no server):

```bash
sudo tunnet create --name my-net --secret "a-strong-passphrase"
sudo tunnet service start
```

See [Quick Start (Managed)](/guide/quickstart-managed) or [Quick Start (Direct)](/guide/quickstart-direct).

Agent config lands in `tunnet.toml` next to sealed secrets in the state directory. See [Configuration](/guide/configuration).

## Options

Pin a version:

```bash
curl -fsSL https://get.tunnet.io/linux | sh -s -- --version v0.3.0
```

```powershell
irm https://get.tunnet.io/windows -OutFile install.ps1
.\install.ps1 -Version v0.3.0
```

Skip the service unit:

```bash
curl -fsSL https://get.tunnet.io/linux | sh -s -- --no-service
```

```powershell
irm https://get.tunnet.io/windows -OutFile install.ps1
.\install.ps1 -NoService
```

## Updating

```bash
tunnet update --check
sudo tunnet update
```

`tunnet update --check` does not need root. Installing the update does (`sudo` on Linux/macOS, an elevated prompt on Windows). The daemon must be running for the install step.

For unattended upgrades, enable `[update]` in `tunnet.toml` (see [tunnet update](/cli/update)).

## Building from source

If you are developing Tunnet or self-hosting the full stack from a checkout:

```bash
git clone https://github.com/tunnetio/Tunnet.git
cd Tunnet
cargo build --release
```

Binaries land in `target/release/`. For the management API and dashboard, also run `bun install` and see [Self-Hosting](/self-hosting/).

### Direct-only build

Managed mode (enrollment with a control plane, `tunnet login`, device labels and tags, posture, policy) is a cargo feature that is on by default. To build `tunnetd` and `tunnet` for Direct mode only:

```bash
cargo build --release -p tunnet-agent --no-default-features --features daemon-base,host-dns
cargo build --release -p tunnet-cli --no-default-features
```

Drop `host-dns` if the daemon should leave the host resolver configuration alone. A Direct-only daemon refuses to start on a machine that is enrolled in a Managed network; run `tunnet reset --yes` first.

## Platform notes

- **Linux** - root (or `CAP_NET_ADMIN`) for the TUN interface.
- **macOS** - admin privileges for the TUN interface.
- **Windows** - Administrator privileges.
- **Containers / CI** - pass `--no-encrypt-state` (or `TUNNET_NO_ENCRYPT_STATE=1`) if platform secret sealing is unavailable.
