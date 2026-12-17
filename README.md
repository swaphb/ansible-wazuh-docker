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

When `wazuh_lxc_mode` is `true` (the default), configure two settings on the Proxmox VE host before you run Ansible because an unprivileged LXC container cannot modify them from inside.

1. Set `vm.max_map_count` to at least `262144` on the Proxmox VE host so `wazuh.indexer` can start:

   ```bash
   printf 'vm.max_map_count=262144\n' > /etc/sysctl.d/99-wazuh.conf
   sysctl --system
   ```

2. Enable container nesting and keyctl on the LXC container (add `fuse=1` if you plan to run rootless Podman on RHEL-family hosts):

   ```bash
   pct set <CTID> --features nesting=1,keyctl=1
   ```

3. Pass `/dev/net/tun` into the LXC container if you enable `wazuh_arcane_agent_enabled` or if you enable `wazuh_tailscale_enabled` with `wazuh_tailscale_userspace: false`:

   ```bash
   pct set <CTID> --dev0 /dev/net/tun
   ```

When `wazuh_lxc_mode` is `false` (for standard VMs and bare-metal hosts), the role writes `/etc/sysctl.d/99-wazuh.conf` and applies `sysctl --system` automatically.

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

## Feature toggles

Every ingress and management component toggles independently in `group_vars/wazuh.yml`. All defaults live in [roles/wazuh/defaults/main.yml](/roles/wazuh/defaults/main.yml).

| Variable | Default | Purpose |
|---|---|---|
| `wazuh_lxc_mode` | `true` | Adapts `ulimits` and `vm.max_map_count` handling for Proxmox LXC (`false` for VMs). |
| `wazuh_traefik_enabled` | `true` | Runs Traefik v3 on `wazuh-net` for LAN HTTPS and agent TCP routing (`443`, `1517`, `1514`, `1515`). |
| `wazuh_traefik_tls_mode` | `dns01` | Terminates HTTPS with Let's Encrypt DNS-01 (`dns01`) or passes TLS directly to `wazuh.dashboard` (`passthrough`). |
| `wazuh_newt_enabled` | `true` | Runs `fosrl/newt` on `wazuh-net` with zero host ports for remote access through Pangolin. |
| `wazuh_tailscale_enabled` | `false` | Runs a Tailscale sidecar using `tailscale serve` for HTTPS and optional agent TCP forwarding (`1517`, `1514`, `1515`). |
| `wazuh_arcane_agent_enabled` | `false` | Runs `getarcaneapp/agent` attached to `fosrl/pangolin-cli` (`network_mode: service:arcane-pangolin-client`) with zero host ports. |
| `wazuh_oidc_enabled` | `false` | Configures OpenSearch Security and Wazuh Dashboard for OIDC login. |
| `wazuh_pocketid_bootstrap_enabled` | `false` | Creates the Wazuh OIDC client in Pocket ID over its REST API and persists credentials in `/opt/wazuh/secrets/oidc-client.json`. |

> [!NOTE]
> Wazuh v5.0.0 agents connect and enroll over `1517/tcp` using `remoted.pem`. List every hostname and IP address that agents dial in `wazuh_agent_sans` before first bootstrap so the generated certificate includes the required Subject Alternative Names. Ports `1514/tcp` and `1515/tcp` remain open for Wazuh v4.x agents.

## Pocket ID OIDC bootstrap

OpenSearch Dashboards supports one `opensearch_security.openid.base_redirect_url`. If you access Wazuh from both your LAN (Traefik) and remotely (Pangolin Newt), use split-horizon DNS so both paths serve the same FQDN.

1. Set the OIDC and Pocket ID variables in `group_vars/wazuh.yml`:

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

2. Run either `make deploy VAULT=1` or the standalone OIDC target:

   ```bash
   make bootstrap-oidc VAULT=1
   ```

The role creates the OIDC client in Pocket ID on the first run, stores its ID and secret in `/opt/wazuh/secrets/oidc-client.json` (`0600`), renders OpenSearch Security and Dashboard configs, and runs `securityadmin.sh` inside `wazuh.indexer` only when those files change. Subsequent runs reuse `/opt/wazuh/secrets/oidc-client.json` without rotating the client secret. Keep `wazuh_oidc_allow_basic_auth: true` so the local `admin` account remains available for break-glass access.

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

Run the live published-port audit against a deployed host to detect unregistered external container ports:

```bash
make audit VAULT=1
```
