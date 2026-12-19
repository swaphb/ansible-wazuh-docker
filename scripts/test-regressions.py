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
import http.server
import json
import os
import pathlib
import pwd
import re
import secrets
import shutil
import ssl
import string
import subprocess
import sys
import tempfile
import textwrap
import threading
import unittest
import urllib.parse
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
            ("leak", "indexer.env", f"WAZUH_INDEXER_ADMIN_PASSWORD={rand}\n"),
            ("clean", ".env.example", "CF_DNS_API_TOKEN=REPLACE_ME\nWAZUH_INDEXER_ADMIN_PASSWORD=<your-password>\n"),
            ("clean", "indexer.env.example", "WAZUH_INDEXER_ADMIN_PASSWORD=REPLACE_ME\n"),
            # local-secret-store (backstop against git add -f)
            ("leak", "secrets/indexer.env", "anything\n"),
            ("leak", ".vault-pass", "x\n"),
            ("leak", "config/traefik/letsencrypt/acme.json", "{}\n"),
            ("leak", "oidc-client.json", "{}\n"),
            ("leak", "newt-config.json", "{}\n"),
            ("leak", "authd.pass", "some-enrollment-password\n"),
            ("leak", "client.keys", "001 agent any deadbeef\n"),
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
    def test_no_nested_list_cli_in_argv(self) -> None:
        nested_re = re.compile(r'^\s*-\s*["\']?\{\{\s*wazuh_(?:container_cli|compose_cmd)\s*\}\}["\']?\s*$', re.MULTILINE)
        for path in sorted((ROLE_DIR / "tasks").glob("*.yml")):
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(
                text,
                nested_re,
                f"{path.name}: concatenate wazuh_container_cli/wazuh_compose_cmd via '+ [...]' instead of nesting in argv list",
            )

    def test_no_deprecated_top_level_ansible_facts(self) -> None:
        deprecated_re = re.compile(
            r"(?:\bansible_(?:os_family|distribution(?:_major_version)?|architecture|pkg_mgr|selinux)\b|(?<!['\"])getent_passwd\[)"
        )
        for path in sorted(ROLE_DIR.rglob("*")):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(
                text,
                deprecated_re,
                f"Use ansible_facts['...'] instead of deprecated top-level fact in {path.relative_to(REPO_ROOT)}",
            )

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

    def test_inline_pki_script_generates_and_is_idempotent(self) -> None:
        tasks = yaml.safe_load((ROLE_DIR / "tasks" / "wazuh.yml").read_text(encoding="utf-8"))
        pki_task = next(
            (t for t in tasks if isinstance(t, dict) and t.get("name") == "Idempotently generate OpenSSL PKI for Wazuh v5.0.0"),
            None,
        )
        self.assertIsNotNone(pki_task, "PKI generation task not found in tasks/wazuh.yml")
        script = pki_task["ansible.builtin.command"]["argv"][2]
        compile(script, "wazuh-pki-inline", "exec")

        with tempfile.TemporaryDirectory() as tmp:
            env = {
                **os.environ,
                "WAZUH_CERTS_DIR": tmp,
                "WAZUH_AGENT_SANS_JSON": json.dumps(
                    ["DNS:wazuh.lan.example.com", "wazuh.lan.example.com", "IP:192.0.2.10", "192.0.2.11"]
                ),
                "WAZUH_API_SANS_JSON": json.dumps(["DNS:api.example.com"]),
            }
            first = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, check=True)
            self.assertEqual(first.stdout.strip(), "CHANGED")
            second = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, check=True)
            self.assertEqual(second.stdout.strip(), "OK")

            remoted_cert = pathlib.Path(tmp) / "wazuh.manager-remoted.pem"
            self.assertTrue(remoted_cert.exists())
            text = subprocess.run(
                ["openssl", "x509", "-in", str(remoted_cert), "-noout", "-text"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertIn("DNS:wazuh.lan.example.com", text)
            self.assertNotIn("DNS:DNS:", text)
            self.assertIn("IP Address:192.0.2.10", text)
            self.assertIn("IP Address:192.0.2.11", text)

    def test_inline_credentials_script_writes_v5_keys(self) -> None:
        tasks = yaml.safe_load((ROLE_DIR / "tasks" / "wazuh.yml").read_text(encoding="utf-8"))
        cred_task = next(
            (t for t in tasks if isinstance(t, dict) and "credential" in str(t.get("name", "")).lower() and "ansible.builtin.command" in t),
            None,
        )
        self.assertIsNotNone(cred_task, "Wazuh credential generation task not found in tasks/wazuh.yml")
        script = cred_task["ansible.builtin.command"]["argv"][2]
        with tempfile.TemporaryDirectory() as tmp:
            env = {**os.environ, "WAZUH_SECRETS_DIR": tmp}
            first = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, check=True)
            self.assertEqual(first.stdout.strip(), "CHANGED")
            second = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, check=True)
            self.assertEqual(second.stdout.strip(), "OK")

            indexer = (pathlib.Path(tmp) / "indexer.env").read_text(encoding="utf-8")
            manager = (pathlib.Path(tmp) / "manager.env").read_text(encoding="utf-8")
            dashboard = (pathlib.Path(tmp) / "dashboard.env").read_text(encoding="utf-8")
            for key in ("WAZUH_INDEXER_ADMIN_PASSWORD=", "WAZUH_INDEXER_KIBANASERVER_PASSWORD=", "WAZUH_INDEXER_MANAGER_PASSWORD="):
                self.assertIn(key, indexer)
            for key in ("WAZUH_INDEXER_MANAGER_PASSWORD=", "WAZUH_MANAGER_API_PASSWORD=", "WAZUH_MANAGER_WUI_PASSWORD="):
                self.assertIn(key, manager)
            for key in ("WAZUH_INDEXER_KIBANASERVER_PASSWORD=", "WAZUH_MANAGER_WUI_PASSWORD="):
                self.assertIn(key, dashboard)

            allowed = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.,_+:@%^=~-")
            for env_text in (indexer, manager, dashboard):
                for line in env_text.splitlines():
                    _, value = line.split("=", 1)
                    self.assertTrue(12 <= len(value) <= 64)
                    self.assertTrue(set(value).issubset(allowed), f"Disallowed chars in generated password: {value}")

            # Legacy non-compliant passwords (e.g. containing !, *, ?) must be regenerated automatically.
            (pathlib.Path(tmp) / "indexer.env").write_text(
                "WAZUH_INDEXER_ADMIN_PASSWORD=BadPassword!123\n"
                "WAZUH_INDEXER_KIBANASERVER_PASSWORD=BadPassword*123\n"
                "WAZUH_INDEXER_MANAGER_PASSWORD=BadPassword?123\n",
                encoding="utf-8",
            )
            regen = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, check=True)
            self.assertEqual(regen.stdout.strip(), "CHANGED")
            regenerated_indexer = (pathlib.Path(tmp) / "indexer.env").read_text(encoding="utf-8")
            self.assertNotIn("BadPassword", regenerated_indexer)

    @staticmethod
    def _make_test_ca_and_leaf(
        tmp_dir: pathlib.Path,
        prefix: str,
        san: str,
    ) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
        ca_key = tmp_dir / f"{prefix}-ca-key.pem"
        ca_cert = tmp_dir / f"{prefix}-ca.pem"
        leaf_key = tmp_dir / f"{prefix}-leaf-key.pem"
        leaf_csr = tmp_dir / f"{prefix}-leaf.csr"
        leaf_cert = tmp_dir / f"{prefix}-leaf.pem"
        ext_file = tmp_dir / f"{prefix}-ext.cnf"

        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(ca_key), "-out", str(ca_cert),
                "-days", "1", "-subj", f"/CN={prefix}-ca",
            ],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                "openssl", "req", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(leaf_key), "-out", str(leaf_csr),
                "-subj", "/CN=wazuh.manager",
            ],
            check=True,
            capture_output=True,
        )
        ext_file.write_text(
            f"subjectAltName={san}\n"
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n",
            encoding="utf-8",
        )
        subprocess.run(
            [
                "openssl", "x509", "-req",
                "-in", str(leaf_csr),
                "-CA", str(ca_cert), "-CAkey", str(ca_key), "-CAcreateserial",
                "-out", str(leaf_cert), "-days", "1",
                "-extfile", str(ext_file),
            ],
            check=True,
            capture_output=True,
        )
        return ca_cert, leaf_cert, leaf_key

    def test_oidc_manager_rbac_script_verifies_tls_and_is_idempotent(self) -> None:
        oidc_path = ROLE_DIR / "tasks" / "oidc.yml"
        oidc_text = oidc_path.read_text(encoding="utf-8")
        self.assertNotIn(
            "_create_unverified_context",
            oidc_text,
            "oidc.yml must verify Wazuh Manager TLS certificates before sending admin credentials",
        )

        tasks = self._iter_leaf_tasks(yaml.safe_load(oidc_text))
        rbac_task = next(
            (t for t in tasks if t.get("name") == "Idempotently map OpenSearch Security OIDC roles to Wazuh Manager RBAC"),
            None,
        )
        self.assertIsNotNone(rbac_task, "RBAC sync task not found in tasks/oidc.yml")
        self.assertIn("WAZUH_CA_CERT", str(rbac_task.get("environment", "")))
        script = rbac_task["vars"]["wazuh_oidc_manager_rbac_script"]
        compile(script, "wazuh-oidc-rbac-inline", "exec")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            test_pw = _random_token(24)
            env_file = tmp_dir / "manager.env"
            env_file.write_text(f"WAZUH_MANAGER_API_PASSWORD={test_pw}\n", encoding="utf-8")

            trusted_ca, trusted_cert, trusted_key = self._make_test_ca_and_leaf(
                tmp_dir, "trusted", "DNS:wazuh.manager"
            )
            _, untrusted_cert, untrusted_key = self._make_test_ca_and_leaf(
                tmp_dir, "untrusted", "DNS:wazuh.manager"
            )

            class QuietHTTPSServer(http.server.HTTPServer):
                def handle_error(self, request: Any, client_address: Any) -> None:
                    pass

            # 1. Untrusted certificate must fail TLS verification BEFORE sending any HTTP request
            untrusted_requests: list[tuple[str, str]] = []

            class UntrustedHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: Any) -> None:
                    pass

                def do_POST(self) -> None:
                    untrusted_requests.append(("POST", self.path))
                    self.send_response(200)
                    self.end_headers()

                def do_GET(self) -> None:
                    untrusted_requests.append(("GET", self.path))
                    self.send_response(200)
                    self.end_headers()

            untrusted_server = QuietHTTPSServer(("127.0.0.1", 0), UntrustedHandler)
            untrusted_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            untrusted_ctx.load_cert_chain(certfile=str(untrusted_cert), keyfile=str(untrusted_key))
            untrusted_server.socket = untrusted_ctx.wrap_socket(untrusted_server.socket, server_side=True)
            untrusted_thread = threading.Thread(target=untrusted_server.serve_forever, daemon=True)
            untrusted_thread.start()
            try:
                untrusted_port = untrusted_server.server_address[1]
                bad_env = {
                    **os.environ,
                    "WAZUH_MANAGER_IP": "127.0.0.1",
                    "WAZUH_MANAGER_PORT": str(untrusted_port),
                    "WAZUH_CA_CERT": str(trusted_ca),
                    "WAZUH_MANAGER_ENV": str(env_file),
                }
                bad_run = subprocess.run(
                    [sys.executable, "-c", script],
                    env=bad_env,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(bad_run.returncode, 0, "Script must fail on untrusted TLS certificate")
                self.assertRegex(
                    bad_run.stderr,
                    r"CERTIFICATE_VERIFY_FAILED|SSLCertVerificationError",
                    f"Expected TLS verification error, got: {bad_run.stderr}",
                )
                self.assertEqual(
                    untrusted_requests,
                    [],
                    "Credentials/HTTP requests must never be sent to an unverified server",
                )
            finally:
                untrusted_server.shutdown()
                untrusted_server.server_close()
                untrusted_thread.join(timeout=5)

            # 2. Trusted CA + SAN DNS:wazuh.manager succeeds over 127.0.0.1 and is idempotent
            expected_basic = "Basic " + base64.b64encode(f"wazuh:{test_pw}".encode("utf-8")).decode("ascii")
            test_token = _random_token(24)
            rules_by_id: dict[int, dict[str, Any]] = {}
            next_rule_id = [100]

            class MockWazuhManagerHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: Any) -> None:
                    pass

                def _send_json(self, code: int, payload: Any) -> None:
                    raw = json.dumps(payload).encode("utf-8")
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

                def do_GET(self) -> None:
                    parsed = urllib.parse.urlsplit(self.path)
                    if self.headers.get("Authorization") != f"Bearer {test_token}":
                        self.send_response(401)
                        self.end_headers()
                        return
                    if parsed.path == "/security/rules":
                        self._send_json(200, {"data": {"affected_items": list(rules_by_id.values())}})
                        return
                    self.send_response(404)
                    self.end_headers()

                def do_POST(self) -> None:
                    parsed = urllib.parse.urlsplit(self.path)
                    length = int(self.headers.get("Content-Length", "0"))
                    body = self.rfile.read(length).decode("utf-8") if length else ""

                    if parsed.path == "/security/user/authenticate":
                        if self.headers.get("Authorization") != expected_basic:
                            self.send_response(401)
                            self.end_headers()
                            return
                        raw = test_token.encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "text/plain")
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)
                        return

                    if self.headers.get("Authorization") != f"Bearer {test_token}":
                        self.send_response(401)
                        self.end_headers()
                        return

                    if parsed.path == "/security/rules":
                        req_json = json.loads(body)
                        rid = next_rule_id[0]
                        next_rule_id[0] += 1
                        item = {
                            "id": rid,
                            "name": req_json["name"],
                            "rule": req_json["rule"],
                            "roles": [],
                        }
                        rules_by_id[rid] = item
                        self._send_json(200, {"data": {"affected_items": [item]}})
                        return

                    m = re.fullmatch(r"/security/roles/(\d+)/rules", parsed.path)
                    if m:
                        role_id = int(m.group(1))
                        qs = urllib.parse.parse_qs(parsed.query)
                        for rid_str in qs.get("rule_ids", []):
                            for part in rid_str.split(","):
                                rid = int(part)
                                if role_id not in rules_by_id[rid]["roles"]:
                                    rules_by_id[rid]["roles"].append(role_id)
                        self._send_json(200, {"data": {"affected_items": []}})
                        return

                    self.send_response(404)
                    self.end_headers()

            trusted_server = QuietHTTPSServer(("127.0.0.1", 0), MockWazuhManagerHandler)
            trusted_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            trusted_ctx.load_cert_chain(certfile=str(trusted_cert), keyfile=str(trusted_key))
            trusted_server.socket = trusted_ctx.wrap_socket(trusted_server.socket, server_side=True)
            trusted_thread = threading.Thread(target=trusted_server.serve_forever, daemon=True)
            trusted_thread.start()
            try:
                trusted_port = trusted_server.server_address[1]
                good_env = {
                    **os.environ,
                    "WAZUH_MANAGER_IP": "127.0.0.1",
                    "WAZUH_MANAGER_PORT": str(trusted_port),
                    "WAZUH_CA_CERT": str(trusted_ca),
                    "WAZUH_MANAGER_ENV": str(env_file),
                }
                first = subprocess.run(
                    [sys.executable, "-c", script],
                    env=good_env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(first.stdout.strip(), "CHANGED")

                second = subprocess.run(
                    [sys.executable, "-c", script],
                    env=good_env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(second.stdout.strip(), "OK")

                by_name = {r["name"]: r for r in rules_by_id.values()}
                self.assertIn("oidc_all_access_admin", by_name)
                self.assertIn("oidc_readall_readonly", by_name)
                self.assertEqual(by_name["oidc_all_access_admin"]["roles"], [1])
                self.assertEqual(by_name["oidc_readall_readonly"]["roles"], [2])
            finally:
                trusted_server.shutdown()
                trusted_server.server_close()
                trusted_thread.join(timeout=5)

    def test_oidc_config_changes_force_recreate_containers_without_unsafe_writes(self) -> None:
        oidc_path = ROLE_DIR / "tasks" / "oidc.yml"
        tasks = self._iter_leaf_tasks(yaml.safe_load(oidc_path.read_text(encoding="utf-8")))

        # 1. No unsafe_writes on OIDC template tasks
        template_tasks = [t for t in tasks if "ansible.builtin.template" in t]
        self.assertGreaterEqual(len(template_tasks), 3)
        for t in template_tasks:
            self.assertNotIn(
                "unsafe_writes",
                t["ansible.builtin.template"],
                f"OIDC template task {t.get('name')!r} must not rely on unsafe_writes",
            )

        # 2. Sticky set_fact preserves config-change booleans across Pass 1 and Pass 2
        sticky_fact_idx = None
        for idx, t in enumerate(tasks):
            sf = t.get("ansible.builtin.set_fact")
            if not isinstance(sf, dict):
                continue
            if "wazuh_oidc_indexer_config_changed" in sf and "wazuh_oidc_dashboard_config_changed" in sf:
                idx_expr = str(sf["wazuh_oidc_indexer_config_changed"])
                dash_expr = str(sf["wazuh_oidc_dashboard_config_changed"])
                self.assertIn("wazuh_oidc_indexer_config_changed", idx_expr)
                self.assertIn("wazuh_oidc_security_config.changed", idx_expr)
                self.assertIn("wazuh_oidc_roles_mapping.changed", idx_expr)
                self.assertIn("wazuh_oidc_dashboard_config_changed", dash_expr)
                self.assertIn("wazuh_oidc_dashboards_config.changed", dash_expr)
                sticky_fact_idx = idx
                break
        self.assertIsNotNone(
            sticky_fact_idx,
            "Expected set_fact task accumulating wazuh_oidc_indexer_config_changed and wazuh_oidc_dashboard_config_changed",
        )

        # 3. Indexer --force-recreate + inspect + readiness wait occur BEFORE securityadmin.sh tasks
        indexer_recreate_idx = None
        indexer_inspect_idx = None
        indexer_wait_idx = None
        securityadmin_indices: list[int] = []

        for idx, t in enumerate(tasks):
            cmd = t.get("ansible.builtin.command", {})
            argv_str = str(cmd.get("argv", "")) if isinstance(cmd, dict) else ""
            when_str = str(t.get("when", ""))

            if (
                "--force-recreate" in argv_str
                and "wazuh.indexer" in argv_str
                and "wazuh_oidc_indexer_config_changed" in when_str
            ):
                indexer_recreate_idx = idx

            if (
                "inspect" in argv_str
                and "-indexer" in argv_str
                and "wazuh_oidc_indexer_config_changed" in when_str
            ):
                indexer_inspect_idx = idx

            if (
                "until" in t
                and ":9200" in argv_str
                and "wazuh_oidc_indexer_config_changed" in when_str
            ):
                indexer_wait_idx = idx

            if "securityadmin.sh" in argv_str:
                securityadmin_indices.append(idx)

        self.assertIsNotNone(indexer_recreate_idx, "Expected --force-recreate task for wazuh.indexer gated on wazuh_oidc_indexer_config_changed")
        self.assertIsNotNone(indexer_inspect_idx, "Expected inspect task for recreated wazuh.indexer gated on wazuh_oidc_indexer_config_changed")
        self.assertIsNotNone(indexer_wait_idx, "Expected readiness wait task for recreated wazuh.indexer gated on wazuh_oidc_indexer_config_changed")
        self.assertTrue(securityadmin_indices, "Expected securityadmin.sh tasks in oidc.yml")
        self.assertLess(sticky_fact_idx, indexer_recreate_idx)
        self.assertLess(
            indexer_recreate_idx,
            indexer_inspect_idx,
            "wazuh.indexer must be recreated before inspecting its recreated IP",
        )
        self.assertLess(
            indexer_inspect_idx,
            indexer_wait_idx,
            "wazuh.indexer recreated IP must be inspected before waiting for readiness",
        )
        self.assertLess(
            indexer_wait_idx,
            min(securityadmin_indices),
            "wazuh.indexer readiness wait must complete before securityadmin.sh runs",
        )

        # 4. Dashboard --force-recreate replaces restart and uses sticky boolean
        dashboard_recreate_tasks = []
        for t in tasks:
            cmd = t.get("ansible.builtin.command", {})
            argv_str = str(cmd.get("argv", "")) if isinstance(cmd, dict) else ""
            when_str = str(t.get("when", ""))
            self.assertFalse(
                "restart" in argv_str and "dashboard" in argv_str,
                f"Dashboard task {t.get('name')!r} must use --force-recreate instead of restart",
            )
            if (
                "--force-recreate" in argv_str
                and "wazuh.dashboard" in argv_str
                and "wazuh_oidc_dashboard_config_changed" in when_str
            ):
                dashboard_recreate_tasks.append(t)

        self.assertEqual(
            len(dashboard_recreate_tasks),
            1,
            "Expected a --force-recreate task for wazuh.dashboard gated on wazuh_oidc_dashboard_config_changed",
        )

    def test_oidc_two_pass_deployment_recreates_containers_when_config_changes(self) -> None:
        ansible_playbook = shutil.which("ansible-playbook")
        if not ansible_playbook:
            self.fail("ansible-playbook binary must be on PATH to run OIDC two-pass regression test")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = pathlib.Path(tmp)
            base_dir = tmp_dir / "wazuh"
            sec_dir = base_dir / "config" / "wazuh_indexer" / "opensearch-security"
            dash_dir = base_dir / "config" / "wazuh_dashboard"
            certs_dir = base_dir / "config" / "certs"
            secrets_dir = base_dir / "secrets"
            for d in (sec_dir, dash_dir, certs_dir, secrets_dir):
                d.mkdir(parents=True, exist_ok=True)

            # Pre-populate existing OIDC files that differ from what the templates will render
            (sec_dir / "config.yml").write_text("# stale config\n", encoding="utf-8")
            (sec_dir / "roles_mapping.yml").write_text("# stale roles mapping\n", encoding="utf-8")
            (dash_dir / "opensearch_dashboards.yml").write_text("# stale dashboards config\n", encoding="utf-8")
            (base_dir / "compose.yml").write_text("services: {}\n", encoding="utf-8")

            test_pw = _random_token(24)
            (secrets_dir / "manager.env").write_text(
                f"WAZUH_MANAGER_API_PASSWORD={test_pw}\n",
                encoding="utf-8",
            )

            trusted_ca, trusted_cert, trusted_key = self._make_test_ca_and_leaf(
                tmp_dir, "oidc-two-pass", "DNS:wazuh.manager"
            )
            shutil.copyfile(trusted_ca, certs_dir / "root-ca.pem")

            # Fake bin shims (docker, curl, sudo) + python interpreter shim that avoids non-root chown failures
            fake_bin = tmp_dir / "bin"
            fake_bin.mkdir(parents=True, exist_ok=True)
            docker_log = tmp_dir / "docker.log"
            docker_log.write_text("", encoding="utf-8")

            fake_docker = fake_bin / "docker"
            fake_docker.write_text(
                "#!/bin/sh\n"
                f'printf "%s\\n" "$*" >> "{docker_log}"\n'
                'if [ "$1" = "inspect" ]; then\n'
                '  printf "127.0.0.1\\n"\n'
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake_docker.chmod(0o755)

            fake_curl = fake_bin / "curl"
            fake_curl.write_text(
                "#!/bin/sh\n"
                'printf "200"\n'
                "exit 0\n",
                encoding="utf-8",
            )
            fake_curl.chmod(0o755)

            fake_sudo = fake_bin / "sudo"
            fake_sudo.write_text(
                "#!/bin/sh\n"
                "while [ $# -gt 0 ]; do\n"
                '  case "$1" in\n'
                "    -u|-p|-g|-C) shift 2 ;;\n"
                "    --) shift; break ;;\n"
                "    -*) shift ;;\n"
                "    *) break ;;\n"
                "  esac\n"
                "done\n"
                'exec "$@"\n',
                encoding="utf-8",
            )
            fake_sudo.chmod(0o755)

            pyshim_dir = tmp_dir / "pyshim"
            pyshim_dir.mkdir(parents=True, exist_ok=True)
            (pyshim_dir / "sitecustomize.py").write_text(
                "import builtins\n"
                "import sys\n"
                "_orig_import = builtins.__import__\n"
                "def _hooked_import(name, globals=None, locals=None, fromlist=(), level=0):\n"
                "    mod = _orig_import(name, globals, locals, fromlist, level)\n"
                "    if name == 'ansible.module_utils.basic' or (\n"
                "        name == 'ansible.module_utils' and fromlist and 'basic' in fromlist\n"
                "    ):\n"
                "        basic = sys.modules.get('ansible.module_utils.basic')\n"
                "        if basic is not None and hasattr(basic, 'AnsibleModule'):\n"
                "            basic.AnsibleModule.set_owner_if_different = (\n"
                "                lambda self, path, owner, changed, diff=None, expand=True: changed\n"
                "            )\n"
                "            basic.AnsibleModule.set_group_if_different = (\n"
                "                lambda self, path, group, changed, diff=None, expand=True: changed\n"
                "            )\n"
                "    return mod\n"
                "builtins.__import__ = _hooked_import\n",
                encoding="utf-8",
            )
            fake_python = fake_bin / "ansible-test-python"
            fake_python.write_text(
                "#!/bin/sh\n"
                f'export PYTHONPATH="{pyshim_dir}${{PYTHONPATH:+:$PYTHONPATH}}"\n'
                f'exec "{sys.executable}" "$@"\n',
                encoding="utf-8",
            )
            fake_python.chmod(0o755)

            # Local mock HTTPS Wazuh Manager server signed by temp root-ca.pem (SAN DNS:wazuh.manager)
            expected_basic = "Basic " + base64.b64encode(f"wazuh:{test_pw}".encode("utf-8")).decode("ascii")
            test_token = _random_token(24)
            rules_by_id: dict[int, dict[str, Any]] = {}
            next_rule_id = [200]

            class QuietHTTPSServer(http.server.HTTPServer):
                def handle_error(self, request: Any, client_address: Any) -> None:
                    pass

            class MockManagerHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: Any) -> None:
                    pass

                def _send_json(self, code: int, payload: Any) -> None:
                    raw = json.dumps(payload).encode("utf-8")
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

                def do_GET(self) -> None:
                    parsed = urllib.parse.urlsplit(self.path)
                    if self.headers.get("Authorization") != f"Bearer {test_token}":
                        self.send_response(401)
                        self.end_headers()
                        return
                    if parsed.path == "/security/rules":
                        self._send_json(200, {"data": {"affected_items": list(rules_by_id.values())}})
                        return
                    self.send_response(404)
                    self.end_headers()

                def do_POST(self) -> None:
                    parsed = urllib.parse.urlsplit(self.path)
                    length = int(self.headers.get("Content-Length", "0"))
                    body = self.rfile.read(length).decode("utf-8") if length else ""
                    if parsed.path == "/security/user/authenticate":
                        if self.headers.get("Authorization") != expected_basic:
                            self.send_response(401)
                            self.end_headers()
                            return
                        raw = test_token.encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "text/plain")
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)
                        return
                    if self.headers.get("Authorization") != f"Bearer {test_token}":
                        self.send_response(401)
                        self.end_headers()
                        return
                    if parsed.path == "/security/rules":
                        req_json = json.loads(body)
                        rid = next_rule_id[0]
                        next_rule_id[0] += 1
                        item = {
                            "id": rid,
                            "name": req_json["name"],
                            "rule": req_json["rule"],
                            "roles": [],
                        }
                        rules_by_id[rid] = item
                        self._send_json(200, {"data": {"affected_items": [item]}})
                        return
                    m = re.fullmatch(r"/security/roles/(\d+)/rules", parsed.path)
                    if m:
                        role_id = int(m.group(1))
                        qs = urllib.parse.parse_qs(parsed.query)
                        for rid_str in qs.get("rule_ids", []):
                            for part in rid_str.split(","):
                                rid = int(part)
                                if role_id not in rules_by_id[rid]["roles"]:
                                    rules_by_id[rid]["roles"].append(role_id)
                        self._send_json(200, {"data": {"affected_items": []}})
                        return
                    self.send_response(404)
                    self.end_headers()

            server = QuietHTTPSServer(("127.0.0.1", 0), MockManagerHandler)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(trusted_cert), keyfile=str(trusted_key))
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                mock_port = server.server_address[1]
                test_path = f"{fake_bin}:{os.environ.get('PATH', '')}"
                inventory = tmp_dir / "inventory.ini"
                inventory.write_text(
                    f"localhost ansible_connection=local ansible_python_interpreter={fake_python} "
                    f"ansible_become_exe={fake_sudo}\n",
                    encoding="utf-8",
                )

                playbook = tmp_dir / "oidc-two-pass.yml"
                playbook.write_text(
                    yaml.safe_dump(
                        [
                            {
                                "name": "Test two-pass OIDC deployment",
                                "hosts": "localhost",
                                "connection": "local",
                                "gather_facts": False,
                                "become": False,
                                "vars": {
                                    "wazuh_name": "wazuh",
                                    "wazuh_base_dir": str(base_dir),
                                    "wazuh_engine_user": pwd.getpwuid(os.getuid()).pw_name,
                                    "wazuh_podman_rootless": False,
                                    "wazuh_container_cli": ["docker"],
                                    "wazuh_compose_cmd": ["docker", "compose"],
                                    "wazuh_inspect_ip_format": "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                                    "wazuh_engine_env": {
                                        "PATH": test_path,
                                        "WAZUH_MANAGER_PORT": str(mock_port),
                                    },
                                    "wazuh_oidc_enabled": True,
                                    "wazuh_pocketid_bootstrap_enabled": False,
                                    "wazuh_oidc_connect_url": "https://id.example.test/.well-known/openid-configuration",
                                    "wazuh_oidc_base_redirect_url": "https://wazuh.example.test",
                                    "wazuh_oidc_client_id": "test-wazuh-client",
                                    "wazuh_oidc_client_secret": _random_token(24),
                                    "wazuh_oidc_admin_groups": ["wazuh-admins"],
                                    "wazuh_oidc_readonly_groups": ["wazuh-readonly"],
                                },
                                "tasks": [
                                    {
                                        "name": "Pass 1 (pre-compose render)",
                                        "ansible.builtin.include_role": {
                                            "name": "wazuh",
                                            "tasks_from": "oidc.yml",
                                        },
                                        "vars": {
                                            "wazuh_oidc_apply_securityadmin": False,
                                        },
                                    },
                                    {
                                        "name": "Assert Pass 1 template change state",
                                        "ansible.builtin.assert": {
                                            "that": [
                                                "(wazuh_oidc_security_config.changed | bool) == (expect_config_change | bool)",
                                                "(wazuh_oidc_roles_mapping.changed | bool) == (expect_config_change | bool)",
                                                "(wazuh_oidc_dashboards_config.changed | bool) == (expect_config_change | bool)",
                                                "(wazuh_oidc_indexer_config_changed | bool) == (expect_config_change | bool)",
                                                "(wazuh_oidc_dashboard_config_changed | bool) == (expect_config_change | bool)",
                                            ]
                                        },
                                    },
                                    {
                                        "name": "Pass 2 (post-compose apply)",
                                        "ansible.builtin.include_role": {
                                            "name": "wazuh",
                                            "tasks_from": "oidc.yml",
                                        },
                                        "vars": {
                                            "wazuh_oidc_apply_securityadmin": True,
                                        },
                                    },
                                    {
                                        "name": "Assert Pass 2 templates unchanged and sticky facts preserved",
                                        "ansible.builtin.assert": {
                                            "that": [
                                                "not (wazuh_oidc_security_config.changed | bool)",
                                                "not (wazuh_oidc_roles_mapping.changed | bool)",
                                                "not (wazuh_oidc_dashboards_config.changed | bool)",
                                                "(wazuh_oidc_indexer_config_changed | bool) == (expect_config_change | bool)",
                                                "(wazuh_oidc_dashboard_config_changed | bool) == (expect_config_change | bool)",
                                            ]
                                        },
                                    },
                                ],
                            }
                        ],
                        sort_keys=False,
                    ),
                    encoding="utf-8",
                )

                run_env = {
                    **os.environ,
                    "PATH": test_path,
                    "ANSIBLE_CONFIG": str(REPO_ROOT / "ansible.cfg"),
                    "ANSIBLE_ROLES_PATH": str(REPO_ROOT / "roles"),
                    "ANSIBLE_LOCAL_TEMP": str(tmp_dir / "ansible-tmp"),
                }

                # Run 1 (Pass 1 changes configs, Pass 2 sees changed=false on templates but must still recreate)
                run1 = subprocess.run(
                    [
                        ansible_playbook,
                        "-i",
                        str(inventory),
                        "-e",
                        "expect_config_change=true",
                        str(playbook),
                    ],
                    cwd=REPO_ROOT,
                    env=run_env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(
                    run1.returncode,
                    0,
                    f"Two-pass OIDC playbook failed on changed config run:\nSTDOUT:\n{run1.stdout}\nSTDERR:\n{run1.stderr}",
                )

                log1 = [line for line in docker_log.read_text(encoding="utf-8").splitlines() if line.strip()]
                indexer_recreate_cmd = f"compose -f {base_dir}/compose.yml up -d --force-recreate --no-deps wazuh.indexer"
                dashboard_recreate_cmd = f"compose -f {base_dir}/compose.yml up -d --force-recreate --no-deps wazuh.dashboard"

                self.assertIn(
                    indexer_recreate_cmd,
                    log1,
                    f"Expected wazuh.indexer --force-recreate in Pass 2; docker log was:\n{log1}",
                )
                self.assertIn(
                    dashboard_recreate_cmd,
                    log1,
                    f"Expected wazuh.dashboard --force-recreate in Pass 2; docker log was:\n{log1}",
                )

                indexer_recreate_pos = log1.index(indexer_recreate_cmd)
                sec_config_positions = [
                    i for i, line in enumerate(log1) if "securityadmin.sh" in line and "-t config" in line
                ]
                sec_roles_positions = [
                    i for i, line in enumerate(log1) if "securityadmin.sh" in line and "-t rolesmapping" in line
                ]
                self.assertEqual(len(sec_config_positions), 1, f"Expected 1 securityadmin -t config call; log:\n{log1}")
                self.assertEqual(len(sec_roles_positions), 1, f"Expected 1 securityadmin -t rolesmapping call; log:\n{log1}")
                self.assertLess(
                    indexer_recreate_pos,
                    sec_config_positions[0],
                    "wazuh.indexer must be recreated before securityadmin.sh -t config",
                )
                self.assertLess(
                    indexer_recreate_pos,
                    sec_roles_positions[0],
                    "wazuh.indexer must be recreated before securityadmin.sh -t rolesmapping",
                )

                # Run 2 (Subsequent deployment with NO config changes: no recreates, no securityadmin.sh)
                docker_log.write_text("", encoding="utf-8")
                run2 = subprocess.run(
                    [
                        ansible_playbook,
                        "-i",
                        str(inventory),
                        "-e",
                        "expect_config_change=false",
                        str(playbook),
                    ],
                    cwd=REPO_ROOT,
                    env=run_env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(
                    run2.returncode,
                    0,
                    f"Two-pass OIDC playbook failed on no-change run:\nSTDOUT:\n{run2.stdout}\nSTDERR:\n{run2.stderr}",
                )

                log2 = [line for line in docker_log.read_text(encoding="utf-8").splitlines() if line.strip()]
                self.assertFalse(
                    any("--force-recreate" in line for line in log2),
                    f"Unchanged OIDC config must not recreate containers; docker log was:\n{log2}",
                )
                self.assertFalse(
                    any("securityadmin.sh" in line for line in log2),
                    f"Unchanged OIDC config must not re-run securityadmin.sh; docker log was:\n{log2}",
                )
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)

    def test_arcane_agent_network_modes_render_pangolin_tailscale_and_standalone(self) -> None:
        env = jinja2.Environment(
            loader=jinja2.FileSystemLoader(str(TEMPLATES_DIR)),
            undefined=jinja2.StrictUndefined,
            trim_blocks=True,
            lstrip_blocks=False,
        )
        env.filters["to_json"] = json.dumps
        tmpl = env.get_template("compose.yml.j2")
        base_ctx = {
            "wazuh_name": "wazuh",
            "wazuh_version": "5.0.0",
            "wazuh_restart_policy": "unless-stopped",
            "wazuh_indexer_heap_size": "2g",
            "wazuh_lxc_mode": True,
            "wazuh_oidc_enabled": False,
            "wazuh_traefik_enabled": False,
            "wazuh_newt_enabled": False,
            "wazuh_tailscale_enabled": True,
            "wazuh_tailscale_version": "v1.106.7",
            "wazuh_tailscale_hostname": "wazuh",
            "wazuh_tailscale_userspace": True,
            "wazuh_tailscale_extra_args": "",
            "wazuh_arcane_agent_enabled": True,
            "wazuh_arcane_agent_version": "v3.3.1",
            "wazuh_pangolin_cli_version": "0.24.3",
            "wazuh_container_engine": "docker",
            "wazuh_podman_rootless": False,
            "wazuh_user_uid": "1000",
            "wazuh_ingress_ports": [],
        }

        # 1. pangolin mode: includes arcane-pangolin-client + service:arcane-pangolin-client
        pangolin_doc = yaml.safe_load(tmpl.render(**base_ctx, wazuh_arcane_agent_network_mode="pangolin"))
        self.assertIn("arcane-pangolin-client", pangolin_doc["services"])
        self.assertEqual(pangolin_doc["services"]["arcane-agent"]["network_mode"], "service:arcane-pangolin-client")
        self.assertNotIn("networks", pangolin_doc["services"]["arcane-agent"])

        # 2. tailscale mode: no arcane-pangolin-client, shares service:tailscale (requires kernel mode)
        ts_doc = yaml.safe_load(
            tmpl.render(**{**base_ctx, "wazuh_tailscale_userspace": False}, wazuh_arcane_agent_network_mode="tailscale")
        )
        self.assertNotIn("arcane-pangolin-client", ts_doc["services"])
        self.assertEqual(ts_doc["services"]["arcane-agent"]["network_mode"], "service:tailscale")
        self.assertEqual(ts_doc["services"]["arcane-agent"]["depends_on"], ["tailscale"])
        self.assertNotIn("networks", ts_doc["services"]["arcane-agent"])

        # 3. standalone mode: no arcane-pangolin-client, attaches directly to wazuh-net
        standalone_ctx = dict(base_ctx, wazuh_tailscale_enabled=False, wazuh_arcane_agent_network_mode="standalone")
        standalone_doc = yaml.safe_load(tmpl.render(**standalone_ctx))
        self.assertNotIn("arcane-pangolin-client", standalone_doc["services"])
        self.assertNotIn("tailscale", standalone_doc["services"])
        self.assertNotIn("network_mode", standalone_doc["services"]["arcane-agent"])
        self.assertEqual(standalone_doc["services"]["arcane-agent"]["networks"], ["wazuh-net"])

    def test_arcane_tun_and_tailscale_userspace_assertions(self) -> None:
        env = jinja2.Environment(undefined=jinja2.StrictUndefined)
        env.filters["bool"] = lambda v: bool(v)

        # 1. /dev/net/tun checks in tasks/wazuh.yml skip standalone Arcane & userspace Tailscale,
        #    and trigger for pangolin Arcane or kernel-mode Tailscale.
        wazuh_tasks = yaml.safe_load((ROLE_DIR / "tasks" / "wazuh.yml").read_text(encoding="utf-8"))
        tun_tasks = [t for t in wazuh_tasks if isinstance(t, dict) and "/dev/net/tun" in str(t.get("name", ""))]
        self.assertEqual(len(tun_tasks), 2, "Expected stat + assert tasks for /dev/net/tun in tasks/wazuh.yml")

        cases = [
            # (arcane_enabled, arcane_mode, ts_enabled, ts_userspace, expect_tun_check)
            (True, "standalone", False, False, False),
            (True, "standalone", True, True, False),
            (False, "pangolin", True, True, False),
            (True, "pangolin", False, False, True),
            (True, "tailscale", True, False, True),
            (False, "pangolin", True, False, True),
        ]
        for task in tun_tasks:
            expr = env.compile_expression(str(task["when"]))
            for a_en, a_mode, ts_en, ts_user, expected in cases:
                got = bool(
                    expr(
                        wazuh_arcane_agent_enabled=a_en,
                        wazuh_arcane_agent_network_mode=a_mode,
                        wazuh_tailscale_enabled=ts_en,
                        wazuh_tailscale_userspace=ts_user,
                    )
                )
                self.assertEqual(
                    got,
                    expected,
                    f"TUN guard {task['name']!r} wrong for {(a_en, a_mode, ts_en, ts_user)}",
                )

        # 2. tasks/main.yml rejects Arcane tailscale mode when wazuh_tailscale_userspace is True.
        main_tasks = yaml.safe_load((ROLE_DIR / "tasks" / "main.yml").read_text(encoding="utf-8"))
        arcane_assert = next(
            (t for t in main_tasks if isinstance(t, dict) and "Arcane Agent" in str(t.get("name", ""))),
            None,
        )
        self.assertIsNotNone(arcane_assert, "Arcane Agent assertion task not found in tasks/main.yml")
        conditions = arcane_assert["ansible.builtin.assert"]["that"]

        def eval_all(ctx: dict[str, Any]) -> bool:
            return all(bool(env.compile_expression(str(c))(**ctx)) for c in conditions)

        base_arcane = {
            "wazuh_arcane_agent_token": "tok-123",
            "wazuh_arcane_agent_transport": "auto",
            "wazuh_pangolin_client_endpoint": "",
            "wazuh_pangolin_client_id": "",
            "wazuh_pangolin_client_secret": "",
        }
        self.assertFalse(
            eval_all({**base_arcane, "wazuh_arcane_agent_network_mode": "tailscale", "wazuh_tailscale_enabled": True, "wazuh_tailscale_userspace": True}),
            "Arcane tailscale mode must be rejected when wazuh_tailscale_userspace is True",
        )
        self.assertTrue(
            eval_all({**base_arcane, "wazuh_arcane_agent_network_mode": "tailscale", "wazuh_tailscale_enabled": True, "wazuh_tailscale_userspace": False}),
            "Arcane tailscale mode must pass when kernel-mode Tailscale is enabled",
        )
        self.assertTrue(
            eval_all({**base_arcane, "wazuh_arcane_agent_network_mode": "standalone", "wazuh_tailscale_enabled": False, "wazuh_tailscale_userspace": True}),
            "Arcane standalone mode must pass without Pangolin or Tailscale",
        )

    def test_tagged_entrypoints_propagate_tags_to_included_tasks(self) -> None:
        """Dynamic include_tasks must propagate tags via apply.tags so --tags firewall / wazuh,oidc execute children."""
        # 1. Static guard: every include_tasks in main.yml and wazuh.yml must define apply.tags.
        def iter_includes(tasks: list[Any], inherited_tags: set[str] | None = None):
            inherited = set(inherited_tags or set())
            for task in tasks:
                if not isinstance(task, dict):
                    continue
                task_tags = inherited | set(task.get("tags", []) if isinstance(task.get("tags"), list) else ([task["tags"]] if task.get("tags") else []))
                if "block" in task and isinstance(task["block"], list):
                    yield from iter_includes(task["block"], task_tags)
                if "ansible.builtin.include_tasks" in task:
                    yield task, task_tags

        for rel in ("tasks/main.yml", "tasks/wazuh.yml"):
            parsed = yaml.safe_load((ROLE_DIR / rel).read_text(encoding="utf-8"))
            includes = list(iter_includes(parsed))
            self.assertGreater(len(includes), 0, f"Expected include_tasks entries in {rel}")
            for task, expected_tags in includes:
                spec = task["ansible.builtin.include_tasks"]
                self.assertIsInstance(
                    spec,
                    dict,
                    f"{rel}: include_tasks {task.get('name')!r} must use dict form with apply.tags",
                )
                apply_tags = set((spec.get("apply") or {}).get("tags") or [])
                self.assertTrue(
                    expected_tags.issubset(apply_tags),
                    f"{rel}: include_tasks {task.get('name')!r} apply.tags {apply_tags} missing {expected_tags - apply_tags}",
                )

        # 2. Execution guard: run real ansible-playbook against real roles/wazuh/tasks/main.yml
        #    with untagged sentinel child task files and assert --tags firewall and --tags wazuh,oidc execute them.
        ansible_playbook = shutil.which("ansible-playbook")
        self.assertIsNotNone(ansible_playbook, "ansible-playbook must be available on PATH for tag regression tests")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            role_path = tmp_path / "roles" / "wazuh"
            (role_path / "tasks").mkdir(parents=True)
            (role_path / "defaults").mkdir(parents=True)
            (role_path / "defaults" / "main.yml").symlink_to(ROLE_DIR / "defaults" / "main.yml")
            (role_path / "tasks" / "main.yml").symlink_to(ROLE_DIR / "tasks" / "main.yml")

            marker_file = tmp_path / "executed.log"
            for child in (
                "user.yml",
                "engine_docker.yml",
                "engine_podman.yml",
                "selinux.yml",
                "hardening.yml",
                "firewall_ufw.yml",
                "firewall_firewalld.yml",
                "ingress_docker_user.yml",
                "ingress_nftables.yml",
                "wazuh.yml",
                "oidc.yml",
                "audit.yml",
            ):
                child_name = child[:-4]
                (role_path / "tasks" / child).write_text(
                    textwrap.dedent(
                        f"""\
                        ---
                        - name: Record untagged child execution for {child_name}
                          ansible.builtin.lineinfile:
                            path: "{{{{ tag_marker_file }}}}"
                            line: "{child_name}"
                            create: true
                            mode: "0644"
                        """
                    ),
                    encoding="utf-8",
                )

            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            systemctl_stub = bin_dir / "systemctl"
            systemctl_stub.write_text("#!/bin/sh\nexit 3\n", encoding="utf-8")
            systemctl_stub.chmod(0o755)

            getent_stub = bin_dir / "getent"
            getent_stub.write_text(
                f"#!/bin/sh\nprintf '%s:x:%s:%s::/tmp:/bin/sh\\n' \"$2\" '{os.getuid()}' '{os.getgid()}'\n",
                encoding="utf-8",
            )
            getent_stub.chmod(0o755)

            inventory = tmp_path / "hosts.ini"
            inventory.write_text("localhost ansible_connection=local\n", encoding="utf-8")

            current_user = pwd.getpwuid(os.getuid()).pw_name
            playbook = tmp_path / "site.yml"
            playbook.write_text(
                textwrap.dedent(
                    f"""\
                    ---
                    - hosts: localhost
                      gather_facts: false
                      become: false
                      vars:
                        ansible_facts:
                          os_family: Debian
                          selinux:
                            status: disabled
                          getent_passwd:
                            "{current_user}":
                              - "x"
                              - "{os.getuid()}"
                              - "{os.getgid()}"
                              - ""
                              - "/tmp"
                              - "/bin/sh"
                        tag_marker_file: "{marker_file}"
                        wazuh_user: "{current_user}"
                        wazuh_container_engine: docker
                        wazuh_firewall_backend: ufw
                        wazuh_ingress_backend: docker-user
                        wazuh_firewall_enabled: true
                        wazuh_traefik_enabled: false
                        wazuh_newt_enabled: false
                        wazuh_tailscale_enabled: false
                        wazuh_arcane_agent_enabled: false
                        wazuh_oidc_enabled: true
                        wazuh_pocketid_bootstrap_enabled: false
                        wazuh_oidc_base_redirect_url: "https://wazuh.example.com"
                        wazuh_oidc_connect_url: "https://idp.example.com/.well-known/openid-configuration"
                        wazuh_oidc_client_id: "wazuh"
                        wazuh_oidc_client_secret: "secret"
                      roles:
                        - wazuh
                    """
                ),
                encoding="utf-8",
            )

            run_env = os.environ.copy()
            run_env["PATH"] = f"{bin_dir}:{run_env.get('PATH', '')}"
            run_env["ANSIBLE_ROLES_PATH"] = str(tmp_path / "roles")
            run_env["ANSIBLE_CONFIG"] = str(REPO_ROOT / "ansible.cfg")

            for tag_arg, expected_markers, forbidden_markers in (
                ("firewall", {"firewall_ufw", "ingress_docker_user"}, {"wazuh", "oidc", "user", "audit"}),
                ("wazuh,oidc", {"wazuh", "oidc"}, {"firewall_ufw", "ingress_docker_user", "user", "audit"}),
                ("user", {"user"}, {"firewall_ufw", "wazuh", "oidc", "audit"}),
                ("audit", {"audit"}, {"firewall_ufw", "wazuh", "oidc", "user"}),
            ):
                if marker_file.exists():
                    marker_file.unlink()
                res = subprocess.run(
                    [ansible_playbook, "-i", str(inventory), "--tags", tag_arg, str(playbook)],
                    cwd=REPO_ROOT,
                    env=run_env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(
                    res.returncode,
                    0,
                    f"Tag-filtered run --tags {tag_arg} failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
                )
                executed = set(marker_file.read_text(encoding="utf-8").splitlines()) if marker_file.exists() else set()
                self.assertTrue(
                    expected_markers.issubset(executed),
                    f"--tags {tag_arg} did not execute expected children {expected_markers}; got {executed}",
                )
                self.assertTrue(
                    executed.isdisjoint(forbidden_markers),
                    f"--tags {tag_arg} unexpectedly executed {executed & forbidden_markers}",
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
