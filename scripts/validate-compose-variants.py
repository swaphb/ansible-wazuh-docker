#!/usr/bin/env python3
"""Validate YAML files, Ansible syntax, rendered templates across variants, and Nix flake."""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys
from typing import Any

import jinja2
import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
ROLE_DIR = REPO_ROOT / "roles" / "wazuh"
TEMPLATES_DIR = ROLE_DIR / "templates"
DEFAULTS_FILE = ROLE_DIR / "defaults" / "main.yml"


class AnsibleSafeLoader(yaml.SafeLoader):
    """YAML SafeLoader that accepts Ansible's !unsafe and !vault tags."""


def _construct_raw_scalar(loader: yaml.Loader, node: yaml.Node) -> str:
    return loader.construct_scalar(node)


AnsibleSafeLoader.add_constructor("!unsafe", _construct_raw_scalar)
AnsibleSafeLoader.add_constructor("!vault", _construct_raw_scalar)


def load_yaml(path: pathlib.Path) -> Any:
    return yaml.load(path.read_text(encoding="utf-8"), Loader=AnsibleSafeLoader)


def build_jinja_env() -> jinja2.Environment:
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(TEMPLATES_DIR)),
        undefined=jinja2.StrictUndefined,
        keep_trailing_newline=True,
    )
    env.filters["to_json"] = lambda v: json.dumps(v)
    env.tests["search"] = lambda v, pat: re.search(pat, str(v)) is not None
    return env


def is_fully_qualified_image(image: str) -> bool:
    first = image.split("/", 1)[0]
    return "/" in image and ("." in first or ":" in first or first == "localhost")


def build_ingress_ports(ctx: dict[str, Any]) -> list[dict[str, Any]]:
    traefik = bool(ctx["wazuh_traefik_enabled"])
    newt = bool(ctx["wazuh_newt_enabled"])
    tailscale = bool(ctx["wazuh_tailscale_enabled"])
    publish_port = bool(ctx["wazuh_publish_port"])

    # Hybrid Traefik + Newt/Tailscale behavior:
    # - Traefik enabled -> publish ports on Traefik
    # - Overlay-only (Newt or Tailscale without Traefik) -> zero host ports
    # - Direct-only -> publish ports on wazuh.dashboard / wazuh.manager
    if not publish_port:
        return []
    if not traefik and (newt or tailscale):
        return []

    allow_svc = bool(ctx["wazuh_firewall_allow_svc_port"])
    bind = ctx["wazuh_bind_address"] if allow_svc else "127.0.0.1"
    allow_from = list(ctx["wazuh_firewall_service_from"]) if allow_svc else []

    raw_ports = [
        {"name": "dashboard", "port": 443, "internal_port": 443, "proto": "tcp"},
        {"name": "agent_v5", "port": 1517, "internal_port": 1517, "proto": "tcp"},
        {"name": "agent_v4", "port": 1514, "internal_port": 1514, "proto": "tcp"},
        {"name": "agent_v4_enroll", "port": 1515, "internal_port": 1515, "proto": "tcp"},
    ]
    if traefik and ctx.get("wazuh_traefik_enable_http_redirect"):
        raw_ports.append({"name": "http_redirect", "port": 80, "internal_port": 80, "proto": "tcp"})
    if traefik and ctx.get("wazuh_traefik_expose_api"):
        raw_ports.append({"name": "api", "port": 55000, "internal_port": 55000, "proto": "tcp"})

    normalized: list[dict[str, Any]] = []
    for p in raw_ports:
        key = f"{p['proto']}|{p['port']}|{bind}".encode("utf-8")
        pid = hashlib.sha1(key).hexdigest()[:6]
        external = bind not in ("127.0.0.1", "::1")
        normalized.append(
            {
                **p,
                "bind": bind,
                "allow_from": allow_from,
                "id": pid,
                "external": external,
            }
        )
    return normalized


def validate_all_yaml_files(errors: list[str]) -> int:
    count = 0
    for pattern in ("*.yml", "*.yaml"):
        for path in sorted(REPO_ROOT.rglob(pattern)):
            if ".git" in path.parts:
                continue
            count += 1
            try:
                load_yaml(path)
            except yaml.YAMLError as exc:
                errors.append(f"Invalid YAML in {path.relative_to(REPO_ROOT)}: {exc}")
    return count


def validate_ansible_syntax(errors: list[str]) -> None:
    ansible_playbook = shutil.which("ansible-playbook")
    if not ansible_playbook:
        errors.append("ansible-playbook not found in PATH")
        return
    result = subprocess.run(
        [
            ansible_playbook,
            "--syntax-check",
            "-i",
            str(REPO_ROOT / "inventory" / "hosts.yml.example"),
            str(REPO_ROOT / "site.yml"),
        ],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
    )
    if result.returncode != 0:
        errors.append(
            f"ansible-playbook --syntax-check failed:\n{result.stdout}\n{result.stderr}"
        )


def validate_variants(errors: list[str]) -> int:
    base_defaults = load_yaml(DEFAULTS_FILE)
    env = build_jinja_env()

    variants: list[tuple[str, dict[str, Any]]] = [
        (
            "lxc-debian-docker-full-dns01-oidc",
            {
                "ansible_facts": {"os_family": "Debian"},
                "wazuh_lxc_mode": True,
                "wazuh_container_engine": "docker",
                "wazuh_podman_rootless": False,
                "wazuh_traefik_enabled": True,
                "wazuh_traefik_tls_mode": "dns01",
                "wazuh_traefik_acme_email": "admin@example.com",
                "wazuh_traefik_dns_env": {"CF_DNS_API_TOKEN": "dummy"},
                "wazuh_newt_enabled": True,
                "wazuh_tailscale_enabled": True,
                "wazuh_tailscale_userspace": False,
                "wazuh_tailscale_expose_agents": True,
                "wazuh_arcane_agent_enabled": True,
                "wazuh_oidc_enabled": True,
                "wazuh_oidc_allow_basic_auth": True,
                "wazuh_pocketid_url": "https://id.example.com",
                "wazuh_oidc_client_id": "client-123",
                "wazuh_oidc_client_secret": "REPLACE_ME",
                "wazuh_firewall_allow_svc_port": True,
                "wazuh_bind_address": "0.0.0.0",
                "wazuh_firewall_service_from": ["192.168.1.0/24"],
            },
        ),
        (
            "vm-redhat-podman-rootful-passthrough-oidc-only",
            {
                "ansible_facts": {"os_family": "RedHat"},
                "wazuh_lxc_mode": False,
                "wazuh_container_engine": "podman",
                "wazuh_podman_rootless": False,
                "wazuh_traefik_enabled": True,
                "wazuh_traefik_tls_mode": "passthrough",
                "wazuh_traefik_enable_http_redirect": True,
                "wazuh_traefik_expose_api": True,
                "wazuh_newt_enabled": True,
                "wazuh_tailscale_enabled": True,
                "wazuh_tailscale_userspace": True,
                "wazuh_tailscale_expose_agents": True,
                "wazuh_arcane_agent_enabled": True,
                "wazuh_oidc_enabled": True,
                "wazuh_oidc_allow_basic_auth": False,
                "wazuh_oidc_connect_url": "https://id.example.com/.well-known/openid-configuration",
                "wazuh_oidc_client_id": "client-789",
                "wazuh_oidc_client_secret": "REPLACE_ME",
                "wazuh_firewall_allow_svc_port": True,
                "wazuh_bind_address": "10.0.0.5",
                "wazuh_firewall_service_from": ["10.0.0.0/24"],
            },
        ),
        (
            "lxc-redhat-podman-rootless-traefik-tailscale-userspace",
            {
                "ansible_facts": {"os_family": "RedHat"},
                "wazuh_lxc_mode": True,
                "wazuh_container_engine": "podman",
                "wazuh_podman_rootless": True,
                "wazuh_traefik_enabled": True,
                "wazuh_traefik_tls_mode": "dns01",
                "wazuh_traefik_acme_email": "admin@example.com",
                "wazuh_traefik_dns_env": {"CF_DNS_API_TOKEN": "dummy"},
                "wazuh_newt_enabled": False,
                "wazuh_tailscale_enabled": True,
                "wazuh_tailscale_userspace": True,
                "wazuh_arcane_agent_enabled": False,
                "wazuh_oidc_enabled": False,
                "wazuh_firewall_allow_svc_port": True,
                "wazuh_bind_address": "0.0.0.0",
                "wazuh_firewall_service_from": ["192.168.10.0/24"],
            },
        ),
        (
            "lxc-debian-docker-newt-only",
            {
                "ansible_facts": {"os_family": "Debian"},
                "wazuh_lxc_mode": True,
                "wazuh_container_engine": "docker",
                "wazuh_podman_rootless": False,
                "wazuh_traefik_enabled": False,
                "wazuh_newt_enabled": True,
                "wazuh_tailscale_enabled": False,
                "wazuh_arcane_agent_enabled": False,
                "wazuh_oidc_enabled": False,
                "wazuh_firewall_allow_svc_port": True,
                "wazuh_bind_address": "0.0.0.0",
                "wazuh_firewall_service_from": ["192.168.1.0/24"],
            },
        ),
        (
            "vm-redhat-podman-tailscale-only",
            {
                "ansible_facts": {"os_family": "RedHat"},
                "wazuh_lxc_mode": False,
                "wazuh_container_engine": "podman",
                "wazuh_podman_rootless": False,
                "wazuh_traefik_enabled": False,
                "wazuh_newt_enabled": False,
                "wazuh_tailscale_enabled": True,
                "wazuh_tailscale_userspace": False,
                "wazuh_tailscale_expose_agents": False,
                "wazuh_arcane_agent_enabled": False,
                "wazuh_oidc_enabled": False,
                "wazuh_firewall_allow_svc_port": False,
            },
        ),
        (
            "lxc-debian-docker-direct-only",
            {
                "ansible_facts": {"os_family": "Debian"},
                "wazuh_lxc_mode": True,
                "wazuh_container_engine": "docker",
                "wazuh_podman_rootless": False,
                "wazuh_traefik_enabled": False,
                "wazuh_newt_enabled": False,
                "wazuh_tailscale_enabled": False,
                "wazuh_arcane_agent_enabled": False,
                "wazuh_oidc_enabled": False,
                "wazuh_firewall_allow_svc_port": True,
                "wazuh_bind_address": "0.0.0.0",
                "wazuh_firewall_service_from": ["192.168.1.0/24"],
            },
        ),
        (
            "vm-debian-docker-direct-loopback",
            {
                "ansible_facts": {"os_family": "Debian"},
                "wazuh_lxc_mode": False,
                "wazuh_container_engine": "docker",
                "wazuh_podman_rootless": False,
                "wazuh_traefik_enabled": False,
                "wazuh_newt_enabled": False,
                "wazuh_tailscale_enabled": False,
                "wazuh_arcane_agent_enabled": False,
                "wazuh_oidc_enabled": False,
                "wazuh_firewall_allow_svc_port": False,
            },
        ),
    ]

    for name, overrides in variants:
        ctx = dict(base_defaults)
        ctx.update(overrides)
        ctx["wazuh_restart_policy"] = "always" if ctx["wazuh_container_engine"] == "podman" else "unless-stopped"
        ctx["wazuh_oidc_base_redirect_url"] = f"https://{ctx['wazuh_traefik_domain']}"
        ctx["wazuh_ingress_ports"] = build_ingress_ports(ctx)

        # 1. compose.yml.j2
        try:
            rendered_compose = env.get_template("compose.yml.j2").render(**ctx)
            compose = yaml.safe_load(rendered_compose)
        except Exception as exc:
            errors.append(f"[{name}] compose.yml.j2 render/parse error: {exc}")
            continue

        services = compose.get("services", {})
        expected_restart = ctx["wazuh_restart_policy"]
        for svc_name, svc_def in services.items():
            image = svc_def.get("image", "")
            if not is_fully_qualified_image(image):
                errors.append(f"[{name}] {svc_name} image '{image}' is not fully qualified")
            if svc_def.get("restart") != expected_restart:
                errors.append(
                    f"[{name}] {svc_name} restart={svc_def.get('restart')!r}, expected {expected_restart!r}"
                )

        # Check LXC vs VM memlock ulimit
        indexer_ulimits = services["wazuh.indexer"].get("ulimits", {})
        if ctx["wazuh_lxc_mode"] and "memlock" in indexer_ulimits:
            errors.append(f"[{name}] LXC mode must omit memlock ulimit")
        if not ctx["wazuh_lxc_mode"] and "memlock" not in indexer_ulimits:
            errors.append(f"[{name}] VM mode must set memlock ulimit")

        # Check port publishing invariants
        if ctx["wazuh_traefik_enabled"]:
            if not services.get("traefik", {}).get("ports"):
                errors.append(f"[{name}] traefik enabled but published zero ports")
            for zero_svc in ("wazuh.indexer", "wazuh.manager", "wazuh.dashboard", "newt", "tailscale", "arcane-pangolin-client", "arcane-agent"):
                if zero_svc in services and services[zero_svc].get("ports"):
                    errors.append(f"[{name}] {zero_svc} must publish zero host ports when traefik is enabled")
        elif ctx["wazuh_newt_enabled"] or ctx["wazuh_tailscale_enabled"]:
            for svc_name, svc_def in services.items():
                if svc_def.get("ports"):
                    errors.append(f"[{name}] {svc_name} must publish zero host ports in overlay-only mode")
        else:
            if services["wazuh.indexer"].get("ports"):
                errors.append(f"[{name}] wazuh.indexer must never publish host ports")
            if not services["wazuh.dashboard"].get("ports"):
                errors.append(f"[{name}] direct-only mode expected ports on wazuh.dashboard")
            if not services["wazuh.manager"].get("ports"):
                errors.append(f"[{name}] direct-only mode expected ports on wazuh.manager")

        # Check Arcane Agent invariants
        if ctx["wazuh_arcane_agent_enabled"]:
            agent = services.get("arcane-agent", {})
            if agent.get("network_mode") != "service:arcane-pangolin-client":
                errors.append(f"[{name}] arcane-agent must use network_mode: service:arcane-pangolin-client")
            expected_sock = "/var/run/docker.sock" if ctx["wazuh_container_engine"] == "docker" else "/run/podman/podman.sock"
            if not any(expected_sock in v for v in agent.get("volumes", [])):
                errors.append(f"[{name}] arcane-agent missing expected socket mount {expected_sock}")

        # 2. Traefik templates
        if ctx["wazuh_traefik_enabled"]:
            try:
                t_static = yaml.safe_load(env.get_template("traefik.yml.j2").render(**ctx))
                t_dynamic = yaml.safe_load(env.get_template("traefik-wazuh.yml.j2").render(**ctx))
            except Exception as exc:
                errors.append(f"[{name}] traefik template render/parse error: {exc}")
            else:
                if ctx["wazuh_traefik_tls_mode"] == "dns01":
                    if "certificatesResolvers" not in t_static:
                        errors.append(f"[{name}] dns01 mode missing certificatesResolvers in traefik.yml")
                    if "http" not in t_dynamic:
                        errors.append(f"[{name}] dns01 mode missing http router in traefik-wazuh.yml")
                elif ctx["wazuh_traefik_tls_mode"] == "passthrough":
                    if "certificatesResolvers" in t_static:
                        errors.append(f"[{name}] passthrough mode should not define certificatesResolvers")
                    if "wazuh-dashboard" not in t_dynamic.get("tcp", {}).get("routers", {}):
                        errors.append(f"[{name}] passthrough mode missing tcp router for wazuh-dashboard")

        # 3. Tailscale serve template
        if ctx["wazuh_tailscale_enabled"]:
            try:
                ts_cfg = json.loads(env.get_template("tailscale-serve.json.j2").render(**ctx))
            except Exception as exc:
                errors.append(f"[{name}] tailscale-serve.json.j2 render/parse error: {exc}")
            else:
                if "443" not in ts_cfg.get("TCP", {}):
                    errors.append(f"[{name}] tailscale-serve.json missing TCP 443")
                if ctx["wazuh_tailscale_expose_agents"] and "1517" not in ts_cfg.get("TCP", {}):
                    errors.append(f"[{name}] tailscale-serve.json missing TCP 1517 when expose_agents=true")
                if not ctx["wazuh_tailscale_expose_agents"] and "1517" in ts_cfg.get("TCP", {}):
                    errors.append(f"[{name}] tailscale-serve.json exposed TCP 1517 when expose_agents=false")

        # 4. nftables ingress template
        try:
            nft_rendered = env.get_template("ingress.nft.j2").render(**ctx)
        except Exception as exc:
            errors.append(f"[{name}] ingress.nft.j2 render error: {exc}")
        else:
            if f"table inet {ctx['wazuh_nft_table']}" not in nft_rendered:
                errors.append(f"[{name}] ingress.nft.j2 missing table inet {ctx['wazuh_nft_table']}")
            if any(p["external"] for p in ctx["wazuh_ingress_ports"]) and "ct status dnat" not in nft_rendered:
                errors.append(f"[{name}] ingress.nft.j2 missing 'ct status dnat' rule for external ports")

        # 5. OIDC templates
        if ctx["wazuh_oidc_enabled"]:
            try:
                sec_cfg = yaml.safe_load(env.get_template("opensearch-security-config.yml.j2").render(**ctx))
                dash_cfg = yaml.safe_load(env.get_template("opensearch-dashboards.yml.j2").render(**ctx))
            except Exception as exc:
                errors.append(f"[{name}] OIDC template render/parse error: {exc}")
            else:
                authc = sec_cfg.get("config", {}).get("dynamic", {}).get("authc", {})
                if "openid_auth_domain" not in authc:
                    errors.append(f"[{name}] opensearch-security-config.yml missing openid_auth_domain")
                if not dash_cfg.get("opensearch_security.openid.connect_url"):
                    errors.append(f"[{name}] opensearch-dashboards.yml missing openid.connect_url")

    return len(variants)


def validate_nix_flake(require_nix: bool, errors: list[str]) -> None:
    nix_bin = shutil.which("nix")
    if not nix_bin:
        if require_nix:
            errors.append("--require-nix set, but 'nix' was not found in PATH")
        else:
            print("  [skip] nix not found in PATH; skipping 'nix flake check'")
        return

    result = subprocess.run(
        [nix_bin, "flake", "check", "--no-build", "--all-systems"],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
    )
    if result.returncode != 0:
        errors.append(f"nix flake check failed:\n{result.stdout}\n{result.stderr}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate repository YAML, Ansible syntax, Compose variants, and Nix flake.")
    parser.add_argument("--require-nix", action="store_true", help="Fail if nix is not available.")
    args = parser.parse_args()

    errors: list[str] = []
    yaml_count = validate_all_yaml_files(errors)
    validate_ansible_syntax(errors)
    variant_count = validate_variants(errors)
    validate_nix_flake(args.require_nix, errors)

    if errors:
        print("Validation FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"Validation passed: {yaml_count} YAML files, Ansible syntax check, "
        f"{variant_count} template variant matrices"
        + (", and Nix flake check." if shutil.which("nix") else ".")
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
