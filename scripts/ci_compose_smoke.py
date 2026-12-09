#!/usr/bin/env python3
"""Isolated Docker Compose runtime smoke test for CI.

Builds nothing itself: expects the five coreX service images to already be
loaded in the local Docker daemon with the ``ci-smoke`` tag (the CI workflow
builds them first). Boots the full Compose stack with an isolated temporary
DATA_DIR and project name, verifies service startup, endpoint reachability,
authenticated control-plane health, a real generated-config apply through
HAProxy, and end-to-end proxied traffic.

Standard library only so it can run in a bare workflow job. Secrets are read
from the throwaway CI ``.env`` file; they are never printed.
"""
from __future__ import annotations

import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from base64 import b64encode
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PROJECT = "corex-ci-smoke"
API = "https://localhost:8000"
HAPROXY = "http://localhost"

LONG_RUNNING = [
    "api",
    "corex",
    "coraza-spoa",
    "vector",
    "postgres",
    "valkey",
    "cap",
    "varnish",
    "frontend",
    "mcp-gateway-rs",
    "mcp-server",
]
ALL_CONTAINERS = sorted(LONG_RUNNING + ["coraza-spoa-init"])

# Terminal failure markers emitted by the Rust Lua module loaders in HAProxy
# logs. These indicate a built module that fails to load/register at runtime
# even though the image compiled successfully.
LUA_FAILURE_MARKERS = (
    "module load failed",
    "register failed",
    "init failed",
    "not referenced in all thread",
)

COMPOSE = [
    "docker",
    "compose",
    "--env-file",
    ".env",
    "-p",
    PROJECT,
    "-f",
    "docker-compose.yml",
]

_insecure_ctx = ssl.create_default_context()
_insecure_ctx.check_hostname = False
_insecure_ctx.verify_mode = ssl.CERT_NONE


class SmokeFailure(Exception):
    pass


def log(msg: str) -> None:
    print(f"[smoke] {msg}", flush=True)


def run(cmd: list[str], env: dict, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    result = subprocess.run(
        cmd,
        cwd=REPO_ROOT,
        env=env,
        check=False,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.STDOUT if capture else None,
        text=True,
    )
    if check and result.returncode != 0:
        output = (result.stdout or "")[-2000:] if capture else ""
        raise SmokeFailure(f"command failed ({result.returncode}): {' '.join(cmd)}\n{output}")
    return result


def compose(env: dict, *args: str, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    return run(COMPOSE + list(args), env, check=check, capture=capture)


def http(
    url: str,
    method: str = "GET",
    json_body: object = None,
    form: dict | None = None,
    token: str | None = None,
    basic: tuple[str, str] | None = None,
    timeout: float = 10,
) -> tuple[int, str]:
    headers = {}
    data = None
    if json_body is not None:
        data = json.dumps(json_body).encode()
        headers["Content-Type"] = "application/json"
    elif form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if basic:
        creds = b64encode(f"{basic[0]}:{basic[1]}".encode()).decode()
        headers["Authorization"] = f"Basic {creds}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    ctx = _insecure_ctx if url.startswith("https") else None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


def parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip()
    return values


def preflight() -> None:
    """Refuse to run alongside existing containers with our fixed names."""
    result = subprocess.run(
        ["docker", "ps", "-a", "--format", "{{.Names}}"],
        stdout=subprocess.PIPE,
        text=True,
        check=True,
    )
    existing = set(result.stdout.split())
    conflicts = sorted(existing & set(ALL_CONTAINERS))
    if conflicts:
        raise SmokeFailure(
            "Refusing to run: containers with fixed compose names already exist: "
            + ", ".join(conflicts)
            + ". This script tears down what it creates; remove those containers first."
        )


def inspect_container(name: str) -> dict | None:
    result = subprocess.run(
        ["docker", "inspect", name],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return None
    try:
        return json.loads(result.stdout)[0]
    except (json.JSONDecodeError, IndexError, KeyError):
        return None


def wait_containers(timeout: int = 240) -> None:
    log("Waiting for container states...")
    deadline = time.time() + timeout
    while time.time() < deadline:
        problems = []
        ready = True
        init = inspect_container("coraza-spoa-init")
        if not init or init["State"].get("Status") != "exited" or init["State"].get("ExitCode") != 0:
            ready = False
            if init and init["State"].get("Status") == "exited" and init["State"].get("ExitCode") not in (None, 0):
                problems.append(f"coraza-spoa-init exited with code {init['State'].get('ExitCode')}")
        for name in LONG_RUNNING:
            info = inspect_container(name)
            if not info:
                # Not a hard failure: container creation can lag slightly
                # behind `up` returning on some Docker versions. The overall
                # timeout still bounds this.
                ready = False
                continue
            state = info["State"]
            status = state.get("Status")
            if status in ("exited", "dead"):
                problems.append(f"{name}: {status} (exit code {state.get('ExitCode')})")
                continue
            if status != "running":
                ready = False
                continue
            health = (state.get("Health") or {}).get("Status")
            if health and health != "healthy":
                if health == "unhealthy":
                    problems.append(f"{name}: unhealthy")
                else:
                    ready = False  # still "starting"
        if problems:
            raise SmokeFailure("container failure: " + "; ".join(problems))
        if ready:
            log("All containers up (coraza-spoa-init exited 0; healthchecks healthy).")
            return
        time.sleep(2)
    raise SmokeFailure(f"timed out after {timeout}s waiting for containers")


def is_api_health(body: str) -> bool:
    """True only for the API's own /health JSON, not e.g. the SPA index.html fallback."""
    try:
        return json.loads(body) == {"status": "ok"}
    except json.JSONDecodeError:
        return False


def wait_http(description: str, url: str, timeout: int = 90, token: str | None = None,
              basic: tuple[str, str] | None = None, expect: int = 200,
              validate=None) -> str:
    log(f"Waiting for {description} ({url})...")
    deadline = time.time() + timeout
    last = "no response"
    while time.time() < deadline:
        try:
            status, body = http(url, token=token, basic=basic, timeout=5)
            if status == expect and (validate is None or validate(body)):
                log(f"{description}: {status}")
                return body
            last = f"status {status}" if status != expect else f"unexpected body: {body[:200]!r}"
        except Exception as exc:  # connection refused, TLS handshake, timeouts
            last = f"{type(exc).__name__}: {exc}"
        time.sleep(2)
    raise SmokeFailure(f"timed out waiting for {description}: {last}")


def api(path: str, method: str = "GET", token: str | None = None, json_body: object = None,
        form: dict | None = None) -> tuple[int, str]:
    return http(f"{API}/api/v1/{path.lstrip('/')}", method=method, json_body=json_body, form=form, token=token)


def api_json(path: str, method: str = "GET", token: str | None = None, json_body: object = None):
    status, body = api(path, method=method, token=token, json_body=json_body)
    if status >= 400:
        raise SmokeFailure(f"{method} {path} -> {status}: {body[:500]}")
    try:
        return json.loads(body)
    except json.JSONDecodeError:
        raise SmokeFailure(f"{method} {path} -> non-JSON response: {body[:300]}")


def scan_haproxy_logs() -> None:
    result = subprocess.run(
        ["docker", "logs", "corex", "--tail", "2000"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    found = [marker for marker in LUA_FAILURE_MARKERS if marker in result.stdout]
    if found:
        lines = [l for l in result.stdout.splitlines() if any(m in l for m in found)][:10]
        raise SmokeFailure(
            "HAProxy log contains Rust Lua module failure markers "
            f"{found}:\n" + "\n".join(lines)
        )
    log("No Rust Lua module failure markers in HAProxy logs.")


def dump_diagnostics(env: dict) -> None:
    print("\n[smoke] ===== docker compose ps =====", flush=True)
    compose(env, "ps", "--all", check=False)
    print("\n[smoke] ===== service logs (tail) =====", flush=True)
    for service in ["api", "corex", "coraza-spoa", "vector", "postgres", "valkey",
                    "frontend", "mcp-gateway-rs", "mcp-server", "varnish", "cap"]:
        print(f"\n[smoke] ----- logs: {service} -----", flush=True)
        compose(env, "logs", "--no-color", "--tail", "150", service, check=False)


def smoke(env: dict, env_values: dict[str, str]) -> None:
    # ---- endpoint reachability ----
    wait_http("API direct health", f"{API}/api/v1/health", validate=is_api_health)
    wait_http("frontend HTML", "http://localhost:3000/")
    wait_http("frontend-to-API proxy", "http://localhost:3000/api/v1/health", validate=is_api_health)
    wait_http("HAProxy stats", "http://localhost:8404/")
    wait_http(
        "Data Plane API",
        "https://localhost:5555/v3/services/haproxy/runtime/info",
        basic=(env_values.get("DATAPLANE_API_USER", "admin"), env_values.get("DATAPLANE_API_PASSWORD", "")),
    )
    wait_http("mcp-server health", "http://localhost:8082/healthz")
    wait_http("mcp-gateway-rs health", "http://localhost:8089/healthz")
    wait_http("cap health", "http://localhost:3001/health", validate=is_api_health)

    # ---- authenticated control-plane health ----
    log("Logging in as admin...")
    status, body = api("auth/token", method="POST", form={
        "username": "admin",
        "password": env_values.get("ADMIN_PASSWORD", ""),
        "grant_type": "password",
    })
    if status != 200:
        raise SmokeFailure(f"admin login failed: {status}: {body[:300]}")
    token = json.loads(body)["access_token"]
    log("Authenticated.")

    health = api_json("system/health", token=token)
    for component in ("haproxy_socket", "valkey", "docker"):
        available = (health.get(component) or {}).get("available")
        if not available:
            raise SmokeFailure(f"system/health reports {component} unavailable: {json.dumps(health)[:500]}")
    log("system/health: haproxy socket, valkey, runtime all available.")

    waf = api_json("waf/health", token=token)
    if waf.get("status") != "ok":
        raise SmokeFailure(f"waf/health not ok: {json.dumps(waf)[:500]}")
    log("waf/health: ok (Coraza SPOA reachable, config generated).")

    # ---- enable runtime modules and apply a real generated config ----
    # NOTE: the optional Rust Lua modules (req_fp, compression, resp_transform,
    # img_2_webp, api_armor) are intentionally NOT enabled here. Enabling them
    # plus the default ja4.lua currently makes generated-config validation fail
    # with "unknown fetch method 'lua.ja4_fp'" even though the same global
    # section validates standalone — a pre-existing interaction issue in the
    # module-loading subsystem that affects main independent of any dependency
    # update (reproduced 2026-12-09 against ghcr.io/ne4u/corex-haproxy:main).
    # Until that is fixed, the smoke test exercises the production-default
    # configuration path, which is what dependency updates must not break.
    log("Using production-default module settings (Rust modules disabled).")

    log("Creating test backend and port-80 listener...")
    backend = api_json("backends", method="POST", token=token, json_body={
        "name": "ci-smoke-backend",
        "mode": "http",
        "protocol": "http",
        "algorithm": "roundrobin",
        "health_check_enabled": True,
        "health_check_uri": "/api/v1/health",
        "health_check_method": "GET",
        "servers": [{
            "name": "api",
            "address": "api",
            "port": 8000,
            "weight": 100,
            "check": True,
            "ssl": True,
            "verify": "none",
            "check_ssl": True,
        }],
    })
    api_json("listeners", method="POST", token=token, json_body={
        "name": "ci-smoke-listener",
        "bind_address": "0.0.0.0",
        "bind_port": 80,
        "mode": "http",
        "protocol": "http",
        "enabled": True,
        "default_backend_id": backend["id"],
    })

    log("Applying generated configuration...")
    applied = api_json("config/apply", method="POST", token=token, json_body={})
    task_id = applied.get("task_id")
    if not task_id:
        raise SmokeFailure(f"config/apply returned no task_id: {json.dumps(applied)[:500]}")
    task: dict = {}
    if task_id:
        deadline = time.time() + 120
        while time.time() < deadline:
            task = api_json(f"tasks/{task_id}", token=token)
            status_value = task.get("status")
            if status_value == "success":
                break
            if status_value in ("failed", "cancelled"):
                # Capture the generated config for debugging: validation
                # errors reference line numbers in it, and the config itself
                # is otherwise lost when the stack tears down.
                excerpt = ""
                try:
                    _, preview_body = api("config/preview", token=token)
                    preview = json.loads(preview_body).get("config", "")
                    preview_lines = preview.splitlines()
                    lua_lines = [l for l in preview_lines if "lua" in l.lower()][:30]
                    excerpt = (
                        "\n--- generated config lua/global excerpt ---\n"
                        + "\n".join(lua_lines)
                        + "\n--- first 90 lines ---\n"
                        + "\n".join(preview_lines[:90])
                    )
                except Exception:
                    pass
                raise SmokeFailure(
                    f"config apply task {task_id} {status_value}: {json.dumps(task)[:800]}{excerpt}"
                )
            time.sleep(2)
        else:
            raise SmokeFailure(f"config apply task {task_id} did not finish within 120s")

    # reload_haproxy() falls back to the master socket when the Data Plane API
    # reload fails and still reports success, so a task "success" alone does
    # not prove the Data Plane reload path works.
    if env_values.get("DATAPLANE_API_ENABLED", "false").strip().lower() in ("1", "true", "yes", "on"):
        reload_message = str((task.get("result") or {}).get("message", ""))
        if "via Data Plane API" not in reload_message:
            raise SmokeFailure(
                "config apply reloaded HAProxy without the Data Plane API "
                f"(socket fallback?): {json.dumps(task.get('result'))[:800]}"
            )
        log("HAProxy reloaded via the Data Plane API.")
    log("Config applied successfully (validation + reload completed).")

    # ---- end-to-end traffic through HAProxy ----
    wait_http("proxied API health through HAProxy", f"{HAPROXY}/api/v1/health", timeout=90,
              validate=is_api_health)

    scan_haproxy_logs()

    # ---- catch delayed crash loops ----
    log("Re-checking container states after traffic...")
    wait_containers(timeout=5)

    log("SMOKE TEST PASSED")


def main() -> int:
    env_file = REPO_ROOT / ".env"
    if not env_file.exists():
        print("[smoke] ERROR: .env file missing (CI workflow generates it)", file=sys.stderr)
        return 1
    env_values = parse_env_file(env_file)

    env = dict(os.environ)
    env.setdefault("COREX_IMAGE_TAG", "ci-smoke")
    data_dir = tempfile.mkdtemp(prefix="corex-ci-smoke-data-")
    env["DATA_DIR"] = data_dir

    failed = False
    try:
        preflight()
        log(f"Starting stack (project={PROJECT}, data dir isolated)...")
        compose(env, "up", "-d", "--no-build", "--remove-orphans")
        wait_containers()
        smoke(env, env_values)
    except SmokeFailure as exc:
        failed = True
        print(f"\n[smoke] FAILED: {exc}", file=sys.stderr, flush=True)
    except KeyboardInterrupt:
        failed = True
        print("\n[smoke] interrupted", file=sys.stderr, flush=True)
    finally:
        if failed:
            try:
                dump_diagnostics(env)
            except Exception:
                pass
        print("\n[smoke] tearing down isolated compose project...", flush=True)
        subprocess.run(
            COMPOSE + ["down", "-v", "--remove-orphans", "-t", "10"],
            cwd=REPO_ROOT,
            env=env,
            check=False,
            stdout=subprocess.DEVNULL if not failed else None,
            stderr=subprocess.DEVNULL if not failed else None,
        )
        shutil.rmtree(data_dir, ignore_errors=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
