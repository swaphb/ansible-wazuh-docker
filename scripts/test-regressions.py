#!/usr/bin/env python3
"""Regression test suite for ansible-wazuh-docker.

Covers:
1. Gitleaks 8.25+ schema invariants and canary leak/clean regression matrix.
2. DOCKER-USER IPv4/IPv6 per-publication chain isolation and fail-closed policy.
3. nftables ingress table and fail-closed systemd unit invariants.
4. firewalld rich-rule translation edge cases.
5. Role security invariants (no_log on secret tasks, no svc_ leftovers, no Traefik docker.sock, OIDC mapping).
"""

from __future__ import annotations

import base64
import hashlib
import json
import pathlib
import re
import secrets
import shutil
import string
import subprocess
import sys
import tempfile
import unittest
from typing import Any

import jinja2
import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
ROLE_DIR = REPO_ROOT / "roles" / "wazuh"
TEMPLATES_DIR = ROLE_DIR / "templates"
GITLEAKS_CONFIG = REPO_ROOT / ".gitleaks.toml"


def _jinja_env() -> jinja2.Environment:
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(TEMPLATES_DIR)),
        undefined=jinja2.StrictUndefined,
        keep_trailing_newline=True,
    )
    env.filters["to_json"] = lambda v: json.dumps(v)
    env.filters["b64decode"] = lambda v: base64.b64decode(v).decode("utf-8")
    env.tests["search"] = lambda v, pat: re.search(pat, str(v)) is not None
    return env


def _pub(name: str, port: int, bind: str, allow_from: list[str], proto: str = "tcp") -> dict[str, Any]:
    pid = hashlib.sha1(f"{proto}/{port}/{bind}".encode("utf-8")).hexdigest()[:6]
    return {
        "name": name,
        "port": port,
        "internal_port": port,
        "proto": proto,
        "bind": bind,
        "allow_from": allow_from,
        "external": bind not in ("127.0.0.1", "::1"),
        "id": pid,
    }


def _random_token(length: int = 36) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


class GitleaksRegressionTests(unittest.TestCase):
    def test_schema_uses_v825_array_syntax_and_no_broad_path_allowlists(self) -> None:
        text = GITLEAKS_CONFIG.read_text(encoding="utf-8")
        self.assertIn("useDefault = true", text)
        self.assertNotRegex(text, r"(?m)^\[allowlist\]\s*$", "Use [[allowlists]] (8.25+ schema)")
        self.assertNotRegex(text, r"(?m)^\s*\[rules\.allowlist\]\s*$", "Use [[rules.allowlists]] (8.25+ schema)")
        self.assertNotIn(r"\.example$", text.split("[[rules.allowlists]]")[-1], "Do not path-allowlist .example files")
        self.assertNotIn("^scripts/", text, "Do not path-allowlist scripts/")

    def test_canary_matrix_catches_leaks_and_passes_narrow_allowlists(self) -> None:
        gitleaks = shutil.which("gitleaks")
        if not gitleaks:
            self.fail("gitleaks binary must be on PATH to run canary regression tests")

        rand = _random_token(32)
        canaries: list[tuple[str, str, str]] = [
            # plaintext-yaml-secret: real leak in group_vars and in .example
            ("leak", "group_vars/wazuh.yml", f"wazuh_newt_secret: {rand}\n"),
            ("leak", "group_vars/wazuh.yml.example", f"wazuh_pocketid_api_key: {rand}\n"),
            ("leak", "group_vars/wazuh.yml", f"wazuh_indexer_admin_password: hunter2hunter2\n"),
            # plaintext-yaml-secret: clean placeholders & vault references
            ("clean", "group_vars/wazuh.yml.example", "wazuh_newt_secret: REPLACE_ME\n"),
            ("clean", "group_vars/wazuh.yml", 'wazuh_newt_secret: "{{ vault_newt_secret }}"\n'),
            ("clean", "group_vars/wazuh.yml", "wazuh_newt_secret: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  616263\n"),
            # unencrypted-ansible-vault
            ("leak", "group_vars/vault.yml", "vault_wazuh_admin_password: short\n"),
            ("clean", "group_vars/vault.yml", "$ANSIBLE_VAULT;1.1;AES256\n61626364656667686970717273747576\n"),
            # dotenv-secret
            ("leak", ".env", f"CF_DNS_API_TOKEN={rand}\n"),
            ("leak", ".env.example", "WAZUH_INDEXER_ADMIN_PASSWORD=hunter2hunter2\n"),
            ("clean", ".env.example", "CF_DNS_API_TOKEN=REPLACE_ME\nWAZUH_INDEXER_ADMIN_PASSWORD=<your-password>\n"),
            # local-secret-store (backstop against git add -f)
            ("leak", "secrets/indexer.env", "anything\n"),
            ("leak", ".vault-pass", "x\n"),
            ("leak", "config/traefik/letsencrypt/acme.json", "{}\n"),
            ("leak", "oidc-client.json", "{}\n"),
            ("leak", "newt-config.json", "{}\n"),
            # tailscale-auth-key (including in README.md and .example)
            ("leak", "README.md", f"authkey: tskey-auth-{rand}\n"),
            ("leak", "group_vars/wazuh.yml.example", f"wazuh_tailscale_authkey: tskey-auth-{rand}\n"),
            ("clean", "group_vars/wazuh.yml.example", "wazuh_tailscale_authkey: tskey-auth-example-REPLACE_ME\n"),
            # arcane-agent-token
            ("leak", "group_vars/wazuh.yml.example", f"wazuh_arcane_agent_token: arc_etkn_{rand}\n"),
            ("clean", "group_vars/wazuh.yml.example", "wazuh_arcane_agent_token: arc_etkn_example_placeholder\n"),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            for idx, (expect, rel_path, content) in enumerate(canaries, 1):
                case_dir = pathlib.Path(tmp) / f"case-{idx}"
                target = case_dir / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")

                proc = subprocess.run(
                    [
                        gitleaks,
                        "dir",
                        "--no-banner",
                        "--redact",
                        "--exit-code",
                        "1",
                        "--log-level",
                        "error",
                        "--config",
                        str(GITLEAKS_CONFIG),
                        ".",
                    ],
                    cwd=case_dir,
                    capture_output=True,
                    text=True,
                )
                self.assertIn(proc.returncode, (0, 1), f"gitleaks error on canary {idx} ({rel_path}): {proc.stderr}")
                got = "clean" if proc.returncode == 0 else "leak"
                self.assertEqual(
                    got,
                    expect,
                    f"Canary #{idx} ({rel_path}) expected {expect!r}, got {got!r}",
                )


class FirewallIngressRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.env = _jinja_env()

    def test_docker_user_per_publication_isolation_and_ipv6_separation(self) -> None:
        p_lan = _pub("dash_lan", 443, "192.168.1.10", ["192.168.1.0/24"])
        p_mgmt = _pub("dash_mgmt", 443, "10.0.0.10", [])
        p_wild = _pub("agent_v5", 1517, "0.0.0.0", ["192.168.1.0/24"])
        p_v6 = _pub("dash_v6", 443, "fd00::10", ["fd00::/64"])

        self.assertNotEqual(p_lan["id"], p_mgmt["id"], "Same port on different binds must get distinct IDs")
        for p in (p_lan, p_mgmt, p_wild, p_v6):
            self.assertLessEqual(len(f"SVC-WAZUH-{p['id']}"), 28, "iptables chain name exceeds 28 chars")

        ctx = {
            "wazuh_name": "wazuh",
            "wazuh_fw_chain": "SVC-WAZUH",
            "wazuh_ingress_ports": [p_lan, p_mgmt, p_wild, p_v6],
        }

        rules4 = self.env.get_template("docker-user-svc.rules.j2").render(**ctx)
        jump4 = self.env.get_template("docker-user-svc.jump.j2").render(**ctx)
        rules6 = self.env.get_template("docker-user-svc.rules6.j2").render(**ctx)
        jump6 = self.env.get_template("docker-user-svc.jump6.j2").render(**ctx)

        # Distinct chains for same port on different binds
        self.assertIn(f":SVC-WAZUH-{p_lan['id']} - [0:0]", rules4)
        self.assertIn(f":SVC-WAZUH-{p_mgmt['id']} - [0:0]", rules4)
        # Empty allow_from chain has no -s RETURN rule (fail-closed DROP)
        mgmt_lines = [l for l in rules4.splitlines() if f"SVC-WAZUH-{p_mgmt['id']}" in l]
        self.assertFalse(any(" -s " in l for l in mgmt_lines), "Empty allow_from must not render any -s RETURN")
        self.assertTrue(any(l.endswith("-j DROP") for l in mgmt_lines), "Chain must end with DROP")

        # Wildcard omits --ctorigdst; specific bind includes it; all require --ctstate DNAT
        self.assertIn(f"--ctstate DNAT --ctorigdstport 443 --ctorigdst 192.168.1.10", jump4)
        self.assertNotIn("--ctorigdst 0.0.0.0", jump4)
        self.assertIn("--ctstate DNAT --ctorigdstport 1517 -m comment --comment docker-user-registry:wazuh", jump4)

        # IPv4/IPv6 strict separation
        self.assertNotIn("fd00::10", rules4)
        self.assertNotIn("fd00::10", jump4)
        self.assertIn(f":SVC-WAZUH-{p_v6['id']} - [0:0]", rules6)
        self.assertIn("-s fd00::/64 -j RETURN", rules6)
        self.assertIn("--ctorigdst fd00::10", jump6)
        self.assertNotIn("192.168.1.10", rules6)

        # Registry includes final tagged RETURN
        reg = self.env.get_template("docker-user-registry.j2").render(
            wazuh_docker_user_fragments={
                "results": [
                    {
                        "item": {"path": "/etc/ufw/docker-user.d/wazuh.rules"},
                        "content": base64.b64encode(rules4.encode()).decode(),
                    },
                    {
                        "item": {"path": "/etc/ufw/docker-user.d/wazuh.jump"},
                        "content": base64.b64encode(jump4.encode()).decode(),
                    },
                ]
            }
        )
        self.assertIn("-A DOCKER-USER -m comment --comment docker-user-registry:final -j RETURN", reg)

    def test_nftables_table_and_fail_closed_systemd_unit(self) -> None:
        p_allow = _pub("dash", 443, "10.0.0.5", ["10.0.0.0/24"])
        p_deny = _pub("agent", 1517, "0.0.0.0", [])
        p_v6 = _pub("dash_v6", 443, "::", ["fd00::/64"])

        nft = self.env.get_template("ingress.nft.j2").render(
            wazuh_name="wazuh",
            wazuh_nft_table="wazuh_ingress",
            wazuh_ingress_ports=[p_allow, p_deny, p_v6],
        )
        self.assertIn("table inet wazuh_ingress", nft)
        self.assertIn(f"elements = {{ 10.0.0.0/24 }}", nft)
        self.assertIn(f"ct original ip daddr 10.0.0.5 ct state new ip saddr != @a_{p_allow['id']} counter drop", nft)
        self.assertIn(f"ct original proto-dst 1517 ct state new ip saddr != @a_{p_deny['id']} counter drop", nft)
        self.assertNotIn("ct original ip daddr 0.0.0.0", nft)
        self.assertIn(f"type ipv6_addr", nft)
        self.assertIn(f"ct original proto-dst 443 ct state new ip6 saddr != @a_{p_v6['id']} counter drop", nft)

        unit = self.env.get_template("ingress.service.j2").render(wazuh_name="wazuh")
        self.assertIn("Before=docker.service podman-restart.service", unit)
        self.assertIn("ExecStart=", unit)
        self.assertIn("ExecReload=", unit)
        self.assertIn("/run/wazuh-ingress.loaded", unit)
        self.assertNotIn("ExecStop=", unit, "ingress.service must have no ExecStop so reloads/restarts never drop filtering")

    def test_firewalld_rich_rules_translation(self) -> None:
        tmpl = self.env.get_template("firewalld-rich-rules.j2")

        # proto: any with port range splits into tcp + udp with dash range
        out = json.loads(
            tmpl.render(
                wazuh_rule={"rule": "limit", "port": "8000:8010", "proto": "any", "from_ip": "192.168.1.0/24"},
                wazuh_firewalld_zone_effective="public",
            )
        )
        self.assertEqual(len(out), 2)
        self.assertIn('port="8000-8010" protocol="tcp" accept limit value="6/m"', out[0]["value"])
        self.assertIn('port="8000-8010" protocol="udp" accept limit value="6/m"', out[1]["value"])

        # IPv6 family detection
        out6 = json.loads(
            tmpl.render(
                wazuh_rule={"rule": "deny", "port": 443, "proto": "tcp", "from_ip": "2001:db8::/32"},
                wazuh_firewalld_zone_effective="public",
            )
        )
        self.assertEqual(len(out6), 1)
        self.assertIn('family="ipv6"', out6[0]["value"])
        self.assertTrue(out6[0]["value"].endswith(" drop"))


class RoleSecurityInvariantTests(unittest.TestCase):
    def test_no_svc_template_leftovers(self) -> None:
        for path in sorted(ROLE_DIR.rglob("*")):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(
                text,
                r"\bsvc_[a-z0-9_]+\b",
                f"Found unreplaced svc_* placeholder in {path.relative_to(REPO_ROOT)}",
            )

    def _iter_leaf_tasks(self, nodes: Any) -> list[dict[str, Any]]:
        leaves: list[dict[str, Any]] = []
        if isinstance(nodes, list):
            for item in nodes:
                if not isinstance(item, dict):
                    continue
                if any(k in item for k in ("block", "rescue", "always")):
                    for k in ("block", "rescue", "always"):
                        if k in item:
                            leaves.extend(self._iter_leaf_tasks(item[k]))
                else:
                    leaves.append(item)
        return leaves

    def test_secret_tasks_enforce_no_log(self) -> None:
        for task_file in (ROLE_DIR / "tasks" / "wazuh.yml", ROLE_DIR / "tasks" / "oidc.yml"):
            raw_tasks = yaml.safe_load(task_file.read_text(encoding="utf-8"))
            for task in self._iter_leaf_tasks(raw_tasks):
                serialized = json.dumps(task)
                touches_secret = (
                    "/secrets/" in serialized
                    or "opensearch_dashboards.yml" in serialized
                    or "ansible.builtin.uri" in task
                )
                is_dir_only = (
                    "ansible.builtin.file" in task
                    and isinstance(task["ansible.builtin.file"], dict)
                    and task["ansible.builtin.file"].get("state") == "directory"
                )
                is_stat_only = "ansible.builtin.stat" in task
                if touches_secret and not is_dir_only and not is_stat_only:
                    self.assertTrue(
                        task.get("no_log") is True,
                        f"{task_file.name}: task {task.get('name')!r} handles secrets without no_log: true",
                    )

    def test_traefik_never_mounts_container_socket(self) -> None:
        compose_src = (TEMPLATES_DIR / "compose.yml.j2").read_text(encoding="utf-8")
        # Extract traefik service block
        m = re.search(r"  traefik:\n(.*?)(?=\n\{% endif %\})", compose_src, re.DOTALL)
        self.assertIsNotNone(m, "traefik service block not found in compose.yml.j2")
        traefik_block = m.group(1)
        self.assertNotIn("docker.sock", traefik_block, "Traefik must not mount docker.sock")
        self.assertNotIn("podman.sock", traefik_block, "Traefik must not mount podman.sock")

    def test_oidc_roles_mapping_renders_admin_and_readonly_groups(self) -> None:
        env = _jinja_env()
        rendered = env.get_template("opensearch-roles-mapping.yml.j2").render(
            wazuh_oidc_admin_groups=["wazuh-admins", "secops"],
            wazuh_oidc_readonly_groups=["auditors"],
        )
        data = yaml.safe_load(rendered)
        self.assertIn("wazuh-admins", data["all_access"]["backend_roles"])
        self.assertIn("secops", data["all_access"]["backend_roles"])
        self.assertIn("auditors", data["readall"]["backend_roles"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
