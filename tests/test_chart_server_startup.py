"""
End-to-end verification suite ensuring `charts/secure-mcp` renders cleanly across all
topologies AND starts `../secure-mcp/server.py` properly using the exact rendered
Kubernetes Deployment command, environment variables, ConfigMaps, and TLS Secrets.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple
import unittest
import urllib.request

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
CHART_DIR = REPO_ROOT / "charts" / "secure-mcp"
SERVER_REPO = next(
    (
        p.resolve()
        for p in (REPO_ROOT.parent / "secure-mcp-community", REPO_ROOT.parent / "secure-mcp")
        if p.is_dir()
    ),
    (REPO_ROOT.parent / "secure-mcp-community").resolve(),
)
VENV_PYTHON = next(
    (
        Path(os.path.abspath(p))
        for p in (
            SERVER_REPO / ".venv" / "bin" / "python",
            REPO_ROOT.parent / "secure-mcp" / ".venv" / "bin" / "python",
        )
        if p.is_file()
    ),
    SERVER_REPO / ".venv" / "bin" / "python",
)
COMMUNITY_DOCKER_IMAGE = "nmeric1/secure-mcp:0.1.0"


def _has_local_docker_image(image_ref: str) -> bool:
    if not shutil.which("docker"):
        return False
    res = subprocess.run(
        ["docker", "image", "inspect", image_ref],
        capture_output=True,
        text=True,
    )
    return res.returncode == 0


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _write_secure_secrets_file(tmp_dir: Path) -> Path:
    """Writes a 0600 YAML secrets file containing base64/URI-special characters (/, +, =, @, :, #)."""
    sec_file = tmp_dir / "secrets.yaml"
    sec_file.write_text(
        yaml.safe_dump(
            {
                "credentials": {
                    "files": {
                        "observabilityCachePassword": "obs/p@ss+w0rd=1#2:3",
                        "rateLimitCachePassword": "rl/p@ss+w0rd=4#5:6",
                        "postgresPassword": "pg/p@ss+w0rd=7#8:9",
                        "mongodbRootPassword": "mg/p@ss+w0rd=a#b:c",
                        "toolsRedisPassword": "rd/p@ss+w0rd=d#e:f",
                        "vaultRootToken": "vlt/tok+base64=xyz",
                        "oauthClientId": "helm-oauth-cid",
                        "oauthClientSecret": "helm/oauth+csec=secret",
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    os.chmod(sec_file, 0o600)
    return sec_file


def _render_manifests(
    set_args: Optional[List[str]] = None,
    *,
    set_json_args: Optional[List[str]] = None,
    with_secrets: bool = True,
) -> List[Dict[str, Any]]:
    with tempfile.TemporaryDirectory() as tmp:
        cmd = ["helm", "template", "secure-mcp", str(CHART_DIR), "--namespace", "mcp-prod"]
        if with_secrets:
            sec_file = _write_secure_secrets_file(Path(tmp))
            cmd.extend(["-f", str(sec_file)])
        for item in set_args or []:
            cmd.extend(["--set", item])
        for jitem in set_json_args or []:
            cmd.extend(["--set-json", jitem])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
        return [doc for doc in yaml.safe_load_all(proc.stdout) if isinstance(doc, dict)]


def _by_kind_name(docs: List[Dict[str, Any]]) -> Dict[Tuple[str, str], Dict[str, Any]]:
    return {(d["kind"], d["metadata"]["name"]): d for d in docs}


def _env_dict(container: Dict[str, Any]) -> Dict[str, Any]:
    return {
        e["name"]: (e["value"] if "value" in e else e.get("valueFrom"))
        for e in container.get("env", [])
    }


def _materialize_pod_runtime(
    docs: List[Dict[str, Any]],
    work_dir: Path,
) -> Tuple[List[str], Dict[str, str], Dict[str, Any], Path]:
    """
    Materializes rendered Kubernetes Secrets and ConfigMaps to `work_dir`, rewrites
    `/etc/secure-mcp` mount paths to `work_dir`, resolves `secretKeyRef` env vars,
    and returns `(command_argv, proc_env, srv_container_spec, ca_cert_path)`.
    """
    kn = _by_kind_name(docs)
    deploy = kn[("Deployment", "secure-mcp")]
    srv_container = deploy["spec"]["template"]["spec"]["containers"][0]

    secrets_by_name: Dict[str, Dict[str, bytes]] = {}
    for (kind, name), doc in kn.items():
        if kind == "Secret":
            secrets_by_name[name] = {
                k: base64.b64decode(v) for k, v in (doc.get("data") or {}).items()
            }

    etc_dir = work_dir / "etc-secure-mcp"
    etc_dir.mkdir(parents=True, exist_ok=True)
    tls_dir = etc_dir / "tls"
    tls_dir.mkdir(parents=True, exist_ok=True)

    if ("ConfigMap", "secure-mcp-config") in kn:
        cm_data = kn[("ConfigMap", "secure-mcp-config")].get("data") or {}
        for fname, content in cm_data.items():
            (etc_dir / fname).write_text(content, encoding="utf-8")

    ca_cert_path = tls_dir / "ca.crt"
    if "secure-mcp-server-tls" in secrets_by_name:
        for fname, raw_bytes in secrets_by_name["secure-mcp-server-tls"].items():
            target = tls_dir / fname
            target.write_bytes(raw_bytes)
            if fname.endswith(".key"):
                os.chmod(target, 0o600)

    def _rewrite_mounts(val: str) -> str:
        return val.replace("/etc/secure-mcp-tls", str(tls_dir)).replace(
            "/etc/secure-mcp", str(etc_dir)
        )

    proc_env = dict(os.environ)
    # Point PATH so `python3` in Deployment `command` resolves cleanly
    if VENV_PYTHON.is_file():
        proc_env["PATH"] = f"{VENV_PYTHON.parent}:{proc_env.get('PATH', '')}"

    for entry in srv_container.get("env", []):
        ename = entry["name"]
        if "value" in entry:
            proc_env[ename] = _rewrite_mounts(str(entry["value"]))
        elif "valueFrom" in entry and "secretKeyRef" in entry["valueFrom"]:
            ref = entry["valueFrom"]["secretKeyRef"]
            sec_data = secrets_by_name.get(ref["name"], {})
            if ref["key"] in sec_data:
                proc_env[ename] = sec_data[ref["key"]].decode("utf-8")
            elif not ref.get("optional"):
                raise KeyError(f"Missing required secret {ref['name']}[{ref['key']}]")

    raw_cmd = list(srv_container.get("command") or []) + list(srv_container.get("args") or [])
    cmd = [_rewrite_mounts(part) for part in raw_cmd]
    return cmd, proc_env, srv_container, ca_cert_path


@unittest.skipUnless(shutil.which("helm"), "helm CLI is required")
class TestSeparatedHelmChartAndServerStartup(unittest.TestCase):
    """Validates chart rendering, edge cases, and live `../secure-mcp` server startup."""

    def test_01_helm_lint_across_all_supported_topologies(self) -> None:
        topologies = [
            [],
            ["toolsDatabase.type=mongodb", "vault.mode=dev", "ingress.enabled=true"],
            [
                "toolsDatabase.type=redis",
                "observabilityCache.provider=valkey",
                "rateLimitCache.provider=valkey",
            ],
            ["toolsDatabase.type=json", "toolsDatabase.deploy=false"],
            [
                "toolsDatabase.type=firestore",
                "toolsDatabase.deploy=false",
                "toolsDatabase.firestore.projectId=my-firestore-proj",
            ],
            ["toolsDatabase.type=memory", "toolsDatabase.deploy=false", "tls.clientAuth=true"],
            [
                "vault.enabled=false",
                "secretManager.provider=gcp",
                "secretManager.projectId=my-gcp-proj",
            ],
        ]
        with tempfile.TemporaryDirectory() as tmp:
            sec_file = _write_secure_secrets_file(Path(tmp))
            for flags in topologies:
                cmd = ["helm", "lint", str(CHART_DIR), "-f", str(sec_file)]
                for f in flags:
                    cmd.extend(["--set", f])
                res = subprocess.run(cmd, capture_output=True, text=True)
                self.assertEqual(
                    res.returncode,
                    0,
                    msg=f"helm lint failed for {flags}:\n{res.stdout}\n{res.stderr}",
                )

    def test_02_deployment_overrides_broken_uv_run_and_orders_urls_before_secrets(self) -> None:
        docs = _render_manifests()
        kn = _by_kind_name(docs)
        pod_spec = kn[("Deployment", "secure-mcp")]["spec"]["template"]["spec"]
        srv = pod_spec["containers"][0]

        self.assertEqual(srv["image"], COMMUNITY_DOCKER_IMAGE)
        self.assertEqual(pod_spec.get("securityContext", {}).get("fsGroup"), 10001)

        # Must ALWAYS set command (even in default fileContent/existingSecret mode) and NEVER use `uv run server.py`
        self.assertIn("command", srv)
        joined_cmd = " ".join(srv["command"])
        self.assertNotIn('"uv", "run", "server.py"', joined_cmd)
        self.assertIn(".venv", joined_cmd)
        self.assertIn("src/server.py", joined_cmd)
        self.assertIn("os.execv(target_py", joined_cmd)

        # URL env vars must precede secretKeyRef password env vars so kubelet never injects raw unencoded passwords
        env_names = [e["name"] for e in srv["env"]]
        self.assertLess(env_names.index("RATE_LIMIT_CACHE_URL"), env_names.index("RATE_LIMIT_CACHE_PASSWORD"))
        self.assertLess(env_names.index("OBSERVABILITY_REDIS_URL"), env_names.index("OBSERVABILITY_CACHE_PASSWORD"))
        self.assertLess(env_names.index("POSTGRES_DSN"), env_names.index("TOOLS_POSTGRES_PASSWORD"))

    def test_03_json_mode_default_empty_renders_configmap_and_gcp_and_vault_auth_modes(self) -> None:
        # 1. toolsDatabase.type=json with default empty toolsJson=[] MUST render tools.json in ConfigMap
        json_docs = _render_manifests(["toolsDatabase.type=json", "toolsDatabase.deploy=false"])
        json_kn = _by_kind_name(json_docs)
        self.assertIn(("ConfigMap", "secure-mcp-config"), json_kn)
        parsed_tools = json.loads(json_kn[("ConfigMap", "secure-mcp-config")]["data"]["tools.json"])
        self.assertEqual(parsed_tools, {"tools": []})

        # 2. GCP Secret Manager mode must NOT inject SECRET_MANAGER_KEY=VAULT_TOKEN (preserves Workload Identity / ADC)
        gcp_docs = _render_manifests(
            [
                "vault.enabled=false",
                "secretManager.provider=gcp",
                "secretManager.projectId=demo-gcp-project",
                "secretManager.clientSecretSecret=oauth-csec",
            ]
        )
        gcp_env = _env_dict(
            _by_kind_name(gcp_docs)[("Deployment", "secure-mcp")]["spec"]["template"]["spec"]["containers"][0]
        )
        self.assertEqual(gcp_env["SECRET_MANAGER_PROVIDER"], "gcp")
        self.assertNotIn("SECRET_MANAGER_KEY", gcp_env)

        # 2b. Firestore registry + GCP SA file + schemaControl=false
        fs_docs = _render_manifests(
            [
                "vault.enabled=false",
                "server.schemaControl=false",
                "toolsDatabase.type=firestore",
                "toolsDatabase.deploy=false",
                "toolsDatabase.firestore.projectId=fs-proj",
                "toolsDatabase.firestore.collection=custom_tools",
                "secretManager.provider=google_secret_manager",
                "secretManager.gcpCredentialsFile=/var/secrets/gcp/sa.json",
            ]
        )
        fs_env = _env_dict(
            _by_kind_name(fs_docs)[("Deployment", "secure-mcp")]["spec"]["template"]["spec"]["containers"][0]
        )
        self.assertEqual(fs_env["REGISTRY_SOURCE"], "firestore")
        self.assertEqual(fs_env["GOOGLE_CLOUD_PROJECT"], "fs-proj")
        self.assertEqual(fs_env["FIRESTORE_COLLECTION"], "custom_tools")
        self.assertEqual(fs_env["SCHEMA_CONTROL_ENABLED"], "false")
        self.assertEqual(fs_env["SECRET_MANAGER_PROVIDER"], "gcp")
        self.assertEqual(fs_env["SECRET_MANAGER_KEY"], "/var/secrets/gcp/sa.json")

        # 3. Vault AppRole mode (without static vaultRootToken) uses approle in fetch-vault-secrets
        ar_docs = _render_manifests(
            [
                "credentials.files.vaultRootToken=",
                "vault.enabled=false",
                "secretManager.provider=vault",
                "secretManager.externalVaultAddr=https://vault.example.internal:8200",
                "secretManager.approleExistingSecret=my-approle-sec",
                "secretManager.clientSecretSecret=mcp/oauth#client_secret",
            ]
        )
        ar_pod = _by_kind_name(ar_docs)[("Deployment", "secure-mcp")]["spec"]["template"]["spec"]
        fetch_ic = [ic for ic in ar_pod["initContainers"] if ic["name"] == "fetch-vault-secrets"][0]
        fetch_script = " ".join(fetch_ic["command"])
        self.assertIn("role_id=", fetch_script)
        self.assertNotIn('|| [ "$?" -eq 2 ]', fetch_script)

    @unittest.skipUnless(
        SERVER_REPO.is_dir() and VENV_PYTHON.is_file(),
        "../secure-mcp repository with .venv is required for live startup test",
    )
    def test_04_live_https_server_startup_from_rendered_helm_chart_json_registry(self) -> None:
        port = _find_free_port()
        seed_tools = [
            {
                "identity": {
                    "name": "get_health_echo",
                    "description": "Test tool loaded from Helm ConfigMap tools.json",
                    "version": "1.0.0",
                },
                "connection": {
                    "method": "GET",
                    "url": "https://localhost/v1/echo",
                    "auth_mechanism": "token",
                },
            }
        ]
        docs = _render_manifests(
            set_args=[
                f"server.port={port}",
                "server.host=127.0.0.1",
                "server.mockMode=true",
                "toolsDatabase.type=json",
                "toolsDatabase.deploy=false",
                "rateLimitCache.enabled=false",
                "observabilityCache.enabled=false",
                "vault.enabled=false",
            ],
            set_json_args=[f"server.toolsJson={json.dumps(seed_tools)}"],
        )

        with tempfile.TemporaryDirectory() as tmp:
            cmd, proc_env, _, ca_cert_path = _materialize_pod_runtime(docs, Path(tmp))
            proc = subprocess.Popen(
                cmd,
                cwd=str(SERVER_REPO),
                env=proc_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                ssl_ctx = ssl.create_default_context(cafile=str(ca_cert_path))
                ready_payload: Optional[Dict[str, Any]] = None
                for _ in range(80):
                    if proc.poll() is not None:
                        out, err = proc.communicate(timeout=5)
                        self.fail(
                            f"secure-mcp exited prematurely (code={proc.returncode}):\nSTDOUT:\n{out}\nSTDERR:\n{err}"
                        )
                    try:
                        with urllib.request.urlopen(
                            f"https://localhost:{port}/readyz", context=ssl_ctx, timeout=2
                        ) as resp:
                            if resp.status == 200:
                                ready_payload = json.loads(resp.read().decode("utf-8"))
                                break
                    except Exception:
                        time.sleep(0.1)

                self.assertIsNotNone(ready_payload, "Timed out waiting for HTTPS /readyz on started server")
                assert ready_payload is not None
                self.assertEqual(ready_payload["status"], "ready")
                self.assertTrue(ready_payload["tls_enabled"])
                self.assertEqual(ready_payload["registry_source"], "json")
                self.assertEqual(ready_payload["loaded_tools"], 1)

                # Verify /healthz over HTTPS
                with urllib.request.urlopen(
                    f"https://localhost:{port}/healthz", context=ssl_ctx, timeout=2
                ) as h_resp:
                    self.assertEqual(h_resp.status, 200)
                    self.assertEqual(json.loads(h_resp.read().decode("utf-8"))["status"], "ok")

                # Verify MCP initialize JSON-RPC handshake over /mcp
                mcp_init_req = urllib.request.Request(
                    f"https://localhost:{port}/mcp",
                    data=json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": "2024-11-05",
                                "capabilities": {},
                                "clientInfo": {"name": "helm-startup-test", "version": "1.0.0"},
                            },
                        }
                    ).encode("utf-8"),
                    headers={
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                    },
                    method="POST",
                )
                with urllib.request.urlopen(mcp_init_req, context=ssl_ctx, timeout=5) as m_resp:
                    self.assertEqual(m_resp.status, 200)
                    body_text = m_resp.read().decode("utf-8")
                    self.assertIn("Universal API Proxy", body_text)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    @unittest.skipUnless(
        SERVER_REPO.is_dir() and VENV_PYTHON.is_file(),
        "../secure-mcp repository with .venv is required for live mTLS startup test",
    )
    def test_05_live_mtls_server_startup_and_rendered_exec_probes_succeed(self) -> None:
        port = _find_free_port()
        docs = _render_manifests(
            set_args=[
                f"server.port={port}",
                "server.host=127.0.0.1",
                "tls.clientAuth=true",
                "toolsDatabase.type=json",
                "toolsDatabase.deploy=false",
                "rateLimitCache.enabled=false",
                "observabilityCache.enabled=false",
                "vault.enabled=false",
            ]
        )

        with tempfile.TemporaryDirectory() as tmp:
            work_dir = Path(tmp)
            cmd, proc_env, srv_container, ca_cert_path = _materialize_pod_runtime(docs, work_dir)
            tls_dir = ca_cert_path.parent

            # Probes must be converted from httpGet to mTLS-aware exec probes when tls.clientAuth=true
            self.assertIn("exec", srv_container["livenessProbe"])
            self.assertIn("exec", srv_container["readinessProbe"])

            probe_cmd_liveness = [
                part.replace("/etc/secure-mcp-tls", str(tls_dir))
                for part in srv_container["livenessProbe"]["exec"]["command"]
            ]
            probe_cmd_readiness = [
                part.replace("/etc/secure-mcp-tls", str(tls_dir))
                for part in srv_container["readinessProbe"]["exec"]["command"]
            ]

            proc = subprocess.Popen(
                cmd,
                cwd=str(SERVER_REPO),
                env=proc_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                probe_ok = False
                for _ in range(80):
                    if proc.poll() is not None:
                        out, err = proc.communicate(timeout=5)
                        self.fail(
                            f"mTLS server exited prematurely (code={proc.returncode}):\nSTDOUT:\n{out}\nSTDERR:\n{err}"
                        )
                    r_res = subprocess.run(
                        probe_cmd_readiness, env=proc_env, capture_output=True, text=True
                    )
                    if r_res.returncode == 0:
                        probe_ok = True
                        break
                    time.sleep(0.1)

                self.assertTrue(probe_ok, "Rendered readinessProbe exec command failed on live mTLS server")

                l_res = subprocess.run(
                    probe_cmd_liveness, env=proc_env, capture_output=True, text=True
                )
                self.assertEqual(l_res.returncode, 0, msg=f"Liveness probe failed: {l_res.stderr}")

                # Client WITHOUT a client certificate MUST be rejected by mTLS listener
                no_client_cert_ctx = ssl.create_default_context(cafile=str(ca_cert_path))
                with self.assertRaises(Exception):
                    urllib.request.urlopen(
                        f"https://127.0.0.1:{port}/readyz", context=no_client_cert_ctx, timeout=2
                    )
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    @unittest.skipUnless(shutil.which("kustomize"), "kustomize CLI is required")
    def test_06_kustomization_hydrates_cleanly_for_gke_config_sync(self) -> None:
        proc = subprocess.run(
            ["kustomize", "build", "--enable-helm", str(REPO_ROOT)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            proc.returncode,
            0,
            msg=f"kustomize build --enable-helm failed:\n{proc.stdout}\n{proc.stderr}",
        )
        docs = [doc for doc in yaml.safe_load_all(proc.stdout) if isinstance(doc, dict)]
        self.assertGreaterEqual(len(docs), 10)
        for doc in docs:
            self.assertIn("apiVersion", doc)
            self.assertIn("kind", doc)
            self.assertEqual(doc["metadata"].get("namespace"), "mcp-prod")

    def test_07_tls_certs_chart_and_bootstrap_scripts_verify_x509_sans(self) -> None:
        certs_chart = REPO_ROOT / "charts" / "secure-mcp-certs"
        gen_script = CHART_DIR / "scripts" / "generate-tls-certs.sh"
        boot_script = CHART_DIR / "scripts" / "bootstrap-secrets.sh"

        expected_tls_secrets = {
            "secure-mcp-ca-tls",
            "secure-mcp-server-tls",
            "secure-mcp-rate-limit-cache-tls",
            "secure-mcp-observability-cache-tls",
            "secure-mcp-tools-db-tls",
            "secure-mcp-vault-tls",
        }

        # 1. Standalone `charts/secure-mcp-certs` in `secrets` and `cert-manager` modes
        sec_res = subprocess.run(
            ["helm", "template", "secure-mcp-certs", str(certs_chart), "--namespace", "mcp-prod"],
            capture_output=True,
            text=True,
            check=True,
        )
        sec_docs = [d for d in yaml.safe_load_all(sec_res.stdout) if isinstance(d, dict)]
        self.assertEqual({d["metadata"]["name"] for d in sec_docs}, expected_tls_secrets)
        db_sec = [d for d in sec_docs if d["metadata"]["name"] == "secure-mcp-tools-db-tls"][0]
        self.assertIn("combined.pem", db_sec["data"])

        cm_res = subprocess.run(
            [
                "helm",
                "template",
                "secure-mcp-certs",
                str(certs_chart),
                "--namespace",
                "mcp-prod",
                "--set",
                "mode=cert-manager",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        cm_docs = [d for d in yaml.safe_load_all(cm_res.stdout) if isinstance(d, dict)]
        cm_kinds = {(d["kind"], d["metadata"]["name"]) for d in cm_docs}
        self.assertIn(("Issuer", "secure-mcp-ca-issuer"), cm_kinds)
        self.assertIn(("Certificate", "secure-mcp-server-tls"), cm_kinds)

        # 2. Integrated `tls.certManager.enabled=true` in `charts/secure-mcp`
        inline_cm_docs = _render_manifests(
            ["tls.autoGenerate=false", "tls.certManager.enabled=true"]
        )
        inline_cm_kinds = {(d["kind"], d["metadata"]["name"]) for d in inline_cm_docs}
        self.assertIn(("Issuer", "secure-mcp-ca-issuer"), inline_cm_kinds)
        self.assertIn(("Certificate", "secure-mcp-vault-tls"), inline_cm_kinds)

        # 3. `generate-tls-certs.sh --method openssl --dry-run` cryptographic & SAN verification
        openssl_res = subprocess.run(
            [str(gen_script), "--method", "openssl", "--namespace", "mcp-prod", "--dry-run"],
            capture_output=True,
            text=True,
            check=True,
        )
        openssl_docs = [d for d in yaml.safe_load_all(openssl_res.stdout) if isinstance(d, dict)]
        by_name = {d["metadata"]["name"]: d for d in openssl_docs}
        self.assertEqual(set(by_name.keys()), expected_tls_secrets)

        with tempfile.TemporaryDirectory() as tmp:
            ca_path = Path(tmp) / "ca.crt"
            srv_path = Path(tmp) / "srv.crt"
            ca_path.write_bytes(base64.b64decode(by_name["secure-mcp-ca-tls"]["data"]["ca.crt"]))
            srv_path.write_bytes(
                base64.b64decode(by_name["secure-mcp-server-tls"]["data"]["tls.crt"])
            )
            verify = subprocess.run(
                ["openssl", "verify", "-CAfile", str(ca_path), str(srv_path)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(verify.returncode, 0, msg=verify.stderr)
            x509_txt = subprocess.run(
                ["openssl", "x509", "-in", str(srv_path), "-noout", "-text"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            self.assertIn("DNS:secure-mcp.mcp-prod.svc.cluster.local", x509_txt)
            self.assertIn("IP Address:127.0.0.1", x509_txt)

        # 4. `bootstrap-secrets.sh --dry-run --with-oauth` emits all auth + TLS Secrets
        boot_res = subprocess.run(
            [str(boot_script), "--namespace", "mcp-prod", "--with-oauth", "--dry-run"],
            capture_output=True,
            text=True,
            check=True,
        )
        boot_docs = [d for d in yaml.safe_load_all(boot_res.stdout) if isinstance(d, dict)]
        boot_names = {d["metadata"]["name"] for d in boot_docs}
        self.assertTrue(expected_tls_secrets.issubset(boot_names))
        self.assertTrue(
            {
                "mcp-obs-secret",
                "mcp-rl-secret",
                "mcp-pg-secret",
                "mcp-vault-secret",
                "mcp-oauth-secret",
            }.issubset(boot_names)
        )

    def test_08_vault_statefulset_avoids_duplicate_config_and_readonly_chown(self) -> None:
        for mode in ("standalone", "dev"):
            docs = _render_manifests([f"vault.mode={mode}"])
            kn = _by_kind_name(docs)
            sts = kn[("StatefulSet", "secure-mcp-vault")]
            pod_spec = sts["spec"]["template"]["spec"]
            self.assertEqual(pod_spec.get("securityContext", {}).get("fsGroup"), 1000)

            vault_ctr = pod_spec["containers"][0]
            mounts = {m["name"]: m["mountPath"] for m in vault_ctr["volumeMounts"]}
            # Must NEVER mount ConfigMap onto /vault/config (docker-entrypoint.sh both chowns it
            # and auto-passes -config=/vault/config, causing duplicate listener port 8200 crash)
            self.assertEqual(mounts["config"], "/vault/userconfig")
            self.assertIn("-config=/vault/userconfig/vault.hcl", vault_ctr["args"])
            self.assertNotIn("-config=/vault/config/vault.hcl", vault_ctr["args"])

            venv = _env_dict(vault_ctr)
            self.assertEqual(venv.get("SKIP_CHOWN"), "true")
            self.assertEqual(venv.get("SKIP_SETCAP"), "true")

    @unittest.skipUnless(
        _has_local_docker_image(COMMUNITY_DOCKER_IMAGE),
        f"Local Docker image {COMMUNITY_DOCKER_IMAGE} is required for live container startup test",
    )
    def test_09_live_community_docker_image_startup_with_runtime_secrets_and_tls(self) -> None:
        host_port = _find_free_port()
        seed_tools = [
            {
                "identity": {
                    "name": "docker_community_echo",
                    "description": "Tool loaded inside nmeric1/secure-mcp container",
                    "version": "1.0.0",
                },
                "connection": {
                    "method": "GET",
                    "url": "https://localhost/v1/echo",
                    "auth_mechanism": "token",
                },
            }
        ]
        # Also include `"host": "127.0.0.1"` inside serverConfig to verify the chart enforces
        # `server.host=0.0.0.0` so Docker port publishing and Kubernetes probes remain reachable.
        server_cfg = {"host": "127.0.0.1", "scope": "read write"}
        docs = _render_manifests(
            set_args=[
                "server.port=8000",
                "server.host=0.0.0.0",
                "server.mockMode=true",
                "toolsDatabase.type=json",
                "toolsDatabase.deploy=false",
                "rateLimitCache.enabled=false",
                "observabilityCache.enabled=false",
                "vault.enabled=false",
            ],
            set_json_args=[
                f"server.toolsJson={json.dumps(seed_tools)}",
                f"server.serverConfig={json.dumps(server_cfg)}",
            ],
        )

        kn = _by_kind_name(docs)
        srv_ctr = kn[("Deployment", "secure-mcp")]["spec"]["template"]["spec"]["containers"][0]
        rendered_image = srv_ctr["image"]
        self.assertEqual(rendered_image, COMMUNITY_DOCKER_IMAGE)

        secrets_by_name: Dict[str, Dict[str, bytes]] = {
            name: {k: base64.b64decode(v) for k, v in (doc.get("data") or {}).items()}
            for (kind, name), doc in kn.items()
            if kind == "Secret"
        }

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            os.chmod(tmp_path, 0o755)
            cfg_dir = tmp_path / "config"
            tls_dir = tmp_path / "tls"
            cfg_dir.mkdir(parents=True, exist_ok=True)
            tls_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(cfg_dir, 0o755)
            os.chmod(tls_dir, 0o755)

            for fname, content in (kn[("ConfigMap", "secure-mcp-config")].get("data") or {}).items():
                fpath = cfg_dir / fname
                fpath.write_text(content, encoding="utf-8")
                os.chmod(fpath, 0o644)

            for fname, raw_bytes in secrets_by_name["secure-mcp-server-tls"].items():
                fpath = tls_dir / fname
                fpath.write_bytes(raw_bytes)
                os.chmod(fpath, 0o644)

            ca_cert_path = tls_dir / "ca.crt"
            container_name = f"helm-test-mcp-{host_port}"
            docker_cmd: List[str] = [
                "docker",
                "run",
                "--rm",
                "--name",
                container_name,
                "-p",
                f"127.0.0.1:{host_port}:8000",
                "-v",
                f"{cfg_dir}:/etc/secure-mcp:ro",
                "-v",
                f"{tls_dir}:/etc/secure-mcp-tls:ro",
            ]
            for entry in srv_ctr.get("env", []):
                ename = entry["name"]
                if "value" in entry:
                    docker_cmd.extend(["-e", f"{ename}={entry['value']}"])
                elif "valueFrom" in entry and "secretKeyRef" in entry["valueFrom"]:
                    ref = entry["valueFrom"]["secretKeyRef"]
                    sec_data = secrets_by_name.get(ref["name"], {})
                    if ref["key"] in sec_data:
                        docker_cmd.extend(["-e", f"{ename}={sec_data[ref['key']].decode('utf-8')}"])
                    elif not ref.get("optional"):
                        raise KeyError(f"Missing required secret {ref['name']}[{ref['key']}]")

            raw_cmd = list(srv_ctr.get("command") or [])
            raw_args = list(srv_ctr.get("args") or [])
            if raw_cmd:
                docker_cmd.extend(["--entrypoint", raw_cmd[0]])
            docker_cmd.append(rendered_image)
            if len(raw_cmd) > 1:
                docker_cmd.extend(raw_cmd[1:])
            docker_cmd.extend(raw_args)

            proc = subprocess.Popen(
                docker_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                ssl_ctx = ssl.create_default_context(cafile=str(ca_cert_path))
                ready_payload: Optional[Dict[str, Any]] = None
                for _ in range(100):
                    if proc.poll() is not None:
                        out, err = proc.communicate(timeout=5)
                        self.fail(
                            f"Docker container exited prematurely (code={proc.returncode}):\nSTDOUT:\n{out}\nSTDERR:\n{err}"
                        )
                    try:
                        with urllib.request.urlopen(
                            f"https://localhost:{host_port}/readyz", context=ssl_ctx, timeout=2
                        ) as resp:
                            if resp.status == 200:
                                ready_payload = json.loads(resp.read().decode("utf-8"))
                                break
                    except Exception:
                        time.sleep(0.1)

                self.assertIsNotNone(
                    ready_payload, "Timed out waiting for HTTPS /readyz on nmeric1/secure-mcp container"
                )
                assert ready_payload is not None
                self.assertEqual(ready_payload["status"], "ready")
                self.assertTrue(ready_payload["tls_enabled"])
                self.assertEqual(ready_payload["registry_source"], "json")
                self.assertEqual(ready_payload["loaded_tools"], 1)

                mcp_init_req = urllib.request.Request(
                    f"https://localhost:{host_port}/mcp",
                    data=json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {
                                "protocolVersion": "2024-11-05",
                                "capabilities": {},
                                "clientInfo": {"name": "helm-docker-test", "version": "1.0.0"},
                            },
                        }
                    ).encode("utf-8"),
                    headers={
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                    },
                    method="POST",
                )
                with urllib.request.urlopen(mcp_init_req, context=ssl_ctx, timeout=5) as m_resp:
                    self.assertEqual(m_resp.status, 200)
                    self.assertIn("Universal API Proxy", m_resp.read().decode("utf-8"))
            finally:
                subprocess.run(["docker", "rm", "-f", container_name], capture_output=True)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()


if __name__ == "__main__":
    unittest.main()
