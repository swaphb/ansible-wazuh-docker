# ansible-wazuh-docker

## TL;DR

> This repository deploys single-node Wazuh v5.0.0 in containers on a Proxmox LXC or a standard Linux VM using Ansible Core (`ansible.builtin.*` only, zero Galaxy collections). It supports Debian or Ubuntu (Docker, UFW, `docker-user`) and RHEL-family hosts (Podman or Docker CE, firewalld, `nftables` or `host-input`), with independent toggles for Traefik v3 LAN ingress, Pangolin Newt remote ingress, a Tailscale sidecar, Arcane Agent over Pangolin CLI, and automated Pocket ID OIDC bootstrap.

---

## Architecture

All containers join one private bridge network (`wazuh-net`). When Traefik, Newt, or Tailscale handles ingress, Wazuh containers publish zero host ports. When Traefik is enabled, only Traefik publishes host ports (`443/tcp`, `1517/tcp`, `1514/tcp`, `1515/tcp`, and optional `80/tcp` or `55000/tcp`), and per-port `DOCKER-USER` or `nftables` rules restrict them to `wazuh_firewall_service_from`.

```mermaid
flowchart LR
  subgraph Remote["Remote and overlay access (zero host ports)"]
    Laptop["Remote clients and agents"] -->|"Pangolin tunnel"| Newt["fosrl/newt"]
    TSClients["Tailnet clients and agents"] -->|"MagicDNS TLS and TCP"| Tailscale["tailscale sidecar"]
    ArcaneMgr["Arcane Manager"] <-->|"Zero-trust tunnel"| PangolinCLI["fosrl/pangolin-cli"]
  end

  subgraph LAN["Home LAN (filtered by DOCKER-USER or nftables)"]
    LANClients["LAN hosts and agents"] -->|"443, 1517, 1514, 1515"| Traefik["Traefik v3"]
  end

  subgraph DockerNet["Private bridge: wazuh-net"]
    Traefik --> Dashboard["wazuh.dashboard :443"]
    Traefik --> Manager["wazuh.manager :1517 :1514 :1515"]
    Newt --> Dashboard
    Newt --> Manager
    Tailscale --> Dashboard
    Tailscale --> Manager
    Dashboard <--> Indexer["wazuh.indexer :9200"]
    Manager <--> Indexer
  end

  subgraph Management["Host management (zero host ports)"]
    PangolinCLI ---|"service:arcane-pangolin-client"| ArcaneAgent["getarcaneapp/agent"]
  end
```

## Supported operating systems and engines

| OS family | Default engine | Overrides | Host firewall | Default ingress backend |
|---|---|---|---|---|
| Debian, Ubuntu | Docker (`docker.io`) | None | UFW | `docker-user` (opt-in `nftables`) |
| RHEL, Rocky, Alma, CentOS Stream, Fedora | Rootful Podman | `wazuh_podman_rootless: true`, or `wazuh_container_engine: docker` | firewalld | `nftables` (`host-input` when rootless) |

## Proxmox LXC prerequisites

When `wazuh_lxc_mode` is `true` (the default), the container shares the Proxmox VE host kernel and runs under unprivileged LXC capability and rlimit ceilings. Configure the Proxmox VE host and LXC container before running `make bootstrap`.

### Recommended LXC sizing

- **CPU:** 4+ vCPUs
- **RAM:** 8 GB minimum; 16 to 32 GB recommended for Wazuh v5.0.0 with Threat Intelligence IOC feeds (set `wazuh_indexer_heap_size: "4g"` on 16+ GB hosts to avoid OpenSearch circuit breaker 429s during IOC sync)
- **Disk:** 50+ GB (Wazuh Indexer indices and Threat Intel feeds grow over time)
- **Privilege:** Unprivileged LXC (`unprivileged: 1`)

### Host and container settings (run on the Proxmox VE host)

1. **Set `vm.max_map_count` on the Proxmox VE host** so `wazuh.indexer` (OpenSearch) can start. An unprivileged LXC cannot modify this kernel sysctl from inside:

   ```bash
   printf 'vm.max_map_count=262144\n' > /etc/sysctl.d/99-wazuh.conf
   sysctl --system
   ```

2. **Enable container features for Docker or Podman:**
   - **Debian/Ubuntu (Docker) or RHEL-family (rootful Podman):**

     ```bash
     pct set <CTID> --features nesting=1,keyctl=1
     ```

   - **RHEL-family (rootless Podman):** add `fuse=1` for `fuse-overlayfs` and ensure the container has valid `subuid`/`subgid` ranges:

     ```bash
     pct set <CTID> --features nesting=1,keyctl=1,fuse=1
     ```

3. **Pass `/dev/net/tun` into the LXC container** when using kernel TUN devices (required for `wazuh_arcane_agent_network_mode: "pangolin"` or `wazuh_tailscale_enabled: true` with `wazuh_tailscale_userspace: false`; not required for Newt, userspace Tailscale, or standalone Arcane Agent):

   ```bash
   pct set <CTID> --dev0 /dev/net/tun
   ```

   On older Proxmox VE versions without `--dev0`, add these lines to `/etc/pve/lxc/<CTID>.conf`:

   ```ini
   lxc.cgroup2.devices.allow: c 10:200 rwm
   lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file
   ```

4. **Restart the LXC container** after applying `pct set` changes so features and `/dev/net/tun` take effect:

   ```bash
   pct reboot <CTID>
   ```

### LXC vs VM / bare-metal differences

| Behavior | Proxmox LXC (`wazuh_lxc_mode: true`) | VM / bare metal (`wazuh_lxc_mode: false`) |
|---|---|---|
| `vm.max_map_count=262144` | Set on the Proxmox VE host | Configured automatically by Ansible (`/etc/sysctl.d/99-wazuh.conf`) |
| `memlock` ulimit | Omitted (`bootstrap.memory_lock: "false"`) | Set to `-1` (`bootstrap.memory_lock: "true"`) |
| `nofile` ulimit (`wazuh.manager`) | Capped at `65536` (avoids LXC `rlimit type 7: operation not permitted`) | Set to `655360` |
| Storage driver | Requires `nesting=1` (and `fuse=1` for rootless Podman); verify Docker uses `overlay2` or `fuse-overlayfs`, not `vfs` | Native `overlay2` / `overlay` |
| Firewall / ingress | Requires host kernel `iptables`/`nftables` modules (present on standard PVE hosts) | Native host kernel |

## Quick start

1. Enter the Nix development shell so `ansible`, `python3` (with `pyyaml` and `jinja2`), `gitleaks`, `make`, and `openssl` are in your `PATH`:

   ```bash
   nix develop
   ```

2. Copy the example inventory and group variables files:

   ```bash
   cp inventory/hosts.yml.example inventory/hosts.yml
   cp group_vars/wazuh.yml.example group_vars/wazuh.yml
   ```

3. Edit `inventory/hosts.yml` with the target host IP and SSH port.

4. Edit `group_vars/wazuh.yml` to set your `wazuh_agent_sans`, LAN CIDRs (`wazuh_firewall_ssh_from`, `wazuh_firewall_service_from`), and feature toggles. Encrypt secrets with `ansible-vault encrypt_string` or encrypt `group_vars/wazuh.yml` with `ansible-vault encrypt`.

5. Run the first deployment as `root` to create the `wazuh` admin user, install the container engine, configure the firewall, generate certificates, and start Wazuh:

   ```bash
   make bootstrap VAULT=1
   ```

6. Run subsequent updates as the `wazuh` user:

   ```bash
   make deploy VAULT=1
   ```

## Deploying on an existing Docker or Podman host

You can deploy the Wazuh stack onto a server that is already provisioned and running Docker or Podman without letting the role reinstall the container engine or overwrite existing host configuration.

### Option 1: Disable host-provisioning toggles in `group_vars/wazuh.yml`

```yaml
wazuh_install_engine: false            # Keep your existing Docker or Podman installation
wazuh_lxc_mode: false                  # Set false for VMs or bare-metal hosts
wazuh_user: your-existing-sudo-user    # Existing admin user on the host

# Optional: disable host management you already handle elsewhere
wazuh_fail2ban_enabled: false
wazuh_unattended_upgrades_enabled: false
wazuh_firewall_enabled: false
```

Run the deployment using your existing user:

```bash
make deploy ANSIBLE_USER=your-existing-sudo-user VAULT=1
```

### Option 2: Run only the Wazuh stack tags

To leave user management, engine setup, hardening, and firewall rules completely untouched:

```bash
make deploy ANSIBLE_USER=your-existing-sudo-user VAULT=1 EXTRA_ARGS="--tags wazuh,oidc"
```

Or skip specific phases:

```bash
make deploy ANSIBLE_USER=your-existing-sudo-user VAULT=1 EXTRA_ARGS="--skip-tags user,engine,hardening,firewall"
```

### Caveats when reusing an existing host

| Decision | Caveat and what you must manage yourself |
|---|---|
| `wazuh_install_engine: false` (or `--skip-tags engine`) | Docker must provide the `docker compose` plugin on `PATH`. Podman is supported on RedHat-family hosts only, must have its API socket running, and must have Compose installed at `/usr/local/bin/docker-compose`. Storage driver (`overlay2`), daemon settings, and log rotation remain your responsibility. |
| Reusing `wazuh_user` or `--skip-tags user` | Without `--skip-tags user`, `user.yml` ensures `wazuh_user` exists and writes a sudoers drop-in. With `--skip-tags user`, `wazuh_user` must already exist with sudo privileges (pass `EXTRA_ARGS="--ask-become-pass ..."` if sudo requires a password). |
| `wazuh_firewall_enabled: false` (or `--skip-tags firewall`) | Under rootful Docker and rootful Podman, published host ports cross the kernel `FORWARD` chain after DNAT and bypass host `INPUT` rules (`ufw` or `firewalld`). If you publish ports (Traefik or direct mode) with firewall management disabled, you must enforce your own `DOCKER-USER` or `nftables` source restrictions. To avoid publishing any host ports on a shared server, set `wazuh_traefik_enabled: false` and use Pangolin Newt or the Tailscale sidecar instead. |
| Leaving `wazuh_firewall_enabled: true` | The role configures UFW (Debian) or firewalld (RHEL-family) plus `DOCKER-USER` or `table inet wazuh_ingress`, and refuses to run if both UFW and firewalld are active. Review `wazuh_firewall_ssh_from`, `wazuh_firewall_service_from`, and `wazuh_firewall_rules` so existing services on the host are not blocked. |
| Shared host port conflicts | When `wazuh_traefik_enabled: true`, Traefik binds ports `443`, `1517`, `1514`, and `1515` (plus `80` if HTTP redirect is enabled). If another reverse proxy already owns port `443`, disable Traefik (`wazuh_traefik_enabled: false`) and use Newt, Tailscale, or loopback binds (`wazuh_bind_address: "127.0.0.1"`) behind your existing proxy. |
| `wazuh_fail2ban_enabled: false` / `wazuh_unattended_upgrades_enabled: false` | SSH brute-force protection and automatic OS security updates are skipped and remain your responsibility. |
| `vm.max_map_count=262144` | Wazuh Indexer (OpenSearch) requires `vm.max_map_count=262144` regardless of which tags you skip. When `wazuh_lxc_mode: false`, the `wazuh` tasks set it automatically; on Proxmox LXC (`wazuh_lxc_mode: true`), it must be set on the Proxmox VE host. |

## Feature toggles

Every ingress and management component toggles independently in `group_vars/wazuh.yml`. All defaults live in [roles/wazuh/defaults/main.yml](/roles/wazuh/defaults/main.yml).

| Variable | Default | Purpose |
|---|---|---|
| `wazuh_lxc_mode` | `true` | Adapts `ulimits` and `vm.max_map_count` handling for Proxmox LXC (`false` for VMs). |
| `wazuh_traefik_enabled` | `true` | Runs Traefik v3 on `wazuh-net` for LAN HTTPS and agent TCP routing (`443`, `1517`, `1514`, `1515`). |
| `wazuh_traefik_tls_mode` | `dns01` | Terminates HTTPS with Let's Encrypt DNS-01 (`dns01`) or passes TLS directly to `wazuh.dashboard` (`passthrough`). |
| `wazuh_newt_enabled` | `true` | Runs `fosrl/newt` on `wazuh-net` with zero host ports for remote access through Pangolin. |
| `wazuh_tailscale_enabled` | `false` | Runs a Tailscale sidecar using `tailscale serve` for HTTPS and optional agent TCP forwarding (`1517`, `1514`, `1515`). |
| `wazuh_arcane_agent_enabled` | `false` | Runs `getarcaneapp/agent` with zero host ports using `wazuh_arcane_agent_network_mode`. |
| `wazuh_arcane_agent_network_mode` | `pangolin` | Selects Arcane Agent networking: `pangolin` (`service:arcane-pangolin-client`), `tailscale` (`service:tailscale`, requires kernel-mode Tailscale), or `standalone` (`wazuh-net`). |
| `wazuh_oidc_enabled` | `false` | Configures OpenSearch Security and Wazuh Dashboard for OIDC login. |
| `wazuh_pocketid_bootstrap_enabled` | `false` | Creates the Wazuh OIDC client in Pocket ID over its REST API and persists credentials in `/opt/wazuh/secrets/oidc-client.json`. |

> [!NOTE]
> Wazuh v5.0.0 agents connect and enroll over `1517/tcp` using `remoted.pem`. List every hostname and IP address that agents dial in `wazuh_agent_sans` before first bootstrap so the generated certificate includes the required Subject Alternative Names. Ports `1514/tcp` and `1515/tcp` remain open for Wazuh v4.x agents.

## OIDC authentication (any provider or Pocket ID auto-bootstrap)

Wazuh Dashboard and Indexer support any standard OpenID Connect (OIDC) provider (Authentik, Keycloak, Authelia, Okta, Entra ID, Google, Pocket ID, and others). OpenSearch Dashboards supports one `opensearch_security.openid.base_redirect_url`. If you access Wazuh from both your LAN (Traefik) and remotely (Pangolin Newt), use split-horizon DNS so both paths serve the same FQDN.

### Option A: Any standard OIDC provider

Set `wazuh_oidc_enabled: true`, keep `wazuh_pocketid_bootstrap_enabled: false`, and supply your provider's discovery URL and client credentials in `group_vars/wazuh.yml`:

```yaml
wazuh_oidc_enabled: true
wazuh_pocketid_bootstrap_enabled: false
wazuh_oidc_connect_url: "https://idp.example.com/.well-known/openid-configuration"
wazuh_oidc_client_id: "wazuh"
wazuh_oidc_client_secret: !vault |
  $ANSIBLE_VAULT;1.1;AES256
  ...
wazuh_oidc_base_redirect_url: "https://wazuh.example.com"
wazuh_oidc_subject_key: "preferred_username"
wazuh_oidc_roles_key: "groups"
wazuh_oidc_scopes: "openid profile email groups"
wazuh_oidc_admin_groups:
  - "wazuh-admins"
wazuh_oidc_readonly_groups: []
wazuh_oidc_allow_basic_auth: true
```

Configure the redirect URI in your identity provider to `<wazuh_oidc_base_redirect_url>/auth/openid/login`.

### Option B: Pocket ID automated bootstrap

If you use Pocket ID, you can let the role create and persist the OIDC client automatically via Pocket ID's REST API:

```yaml
wazuh_oidc_enabled: true
wazuh_pocketid_bootstrap_enabled: true
wazuh_pocketid_url: "https://id.example.com"
wazuh_pocketid_api_key: !vault |
  $ANSIBLE_VAULT;1.1;AES256
  ...
wazuh_oidc_base_redirect_url: "https://wazuh.example.com"
wazuh_oidc_admin_groups:
  - "wazuh-admins"
wazuh_oidc_allow_basic_auth: true
```

### Applying OIDC changes

Run either `make deploy VAULT=1` or the standalone OIDC target:

```bash
make bootstrap-oidc VAULT=1
```

When `wazuh_pocketid_bootstrap_enabled` is `true`, the role creates (or reuses) the Pocket ID OIDC client and stores its ID and secret in `/opt/wazuh/secrets/oidc-client.json` (`0600`). For all OIDC providers, the role renders OpenSearch Security and Dashboard configs, recreates affected containers when those files change, runs `securityadmin.sh` against `wazuh-indexer-security`, and maps OpenSearch `all_access` and `readall` roles to Wazuh Manager RBAC (`administrator` and `readonly`) so `run_as: true` works for OIDC users. Keep `wazuh_oidc_allow_basic_auth: true` so the local `admin` account remains available for break-glass access.

## Firewall and ingress backend migration

Published container ports under rootful Docker and rootful Podman cross the kernel `FORWARD` chain after DNAT, so host `INPUT` firewall rules do not filter them. This role enforces per-publication source CIDRs in `DOCKER-USER` (default on Debian) or in an owned `table inet wazuh_ingress` nftables policy (default on RHEL-family hosts and opt-in on Debian).

> [!WARNING]
> Changing `wazuh_ingress_backend` on a deployed host (for example moving a Debian host from `docker-user` to `nftables`) fails by default to prevent leaving duplicate or missing filters. To migrate a live host, set `wazuh_ingress_backend_migrate: true` for one run. The role installs and verifies the new backend's live kernel state before removing the old backend, then you can remove the migration flag on the next run.

## Verification

Run the local validation suite before you commit or open a pull request:

```bash
make lint
python3 scripts/validate-compose-variants.py --require-nix
python3 scripts/validate-service-images.py
python3 scripts/update-service-pins.py
```

Run the live published-port audit against a deployed host to detect unregistered external container ports, or update only host firewall and container ingress rules:

```bash
make firewall VAULT=1
make audit VAULT=1
```
