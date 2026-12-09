#!/usr/bin/env python3
"""Classify changed files into the container images their content affects.

The script is intentionally dependency-free so it can run in a minimal
workflow job before any Python project tooling is installed. It writes dynamic
matrix outputs consumed by ci.yml and publish-images.yml.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass


@dataclass(frozen=True)
class ContainerImage:
    key: str
    image: str
    context: str
    dockerfile: str

    def matrix_entry(self) -> dict[str, str]:
        return {
            "name": self.key,
            "image": self.image,
            "context": self.context,
            "file": self.dockerfile,
        }


IMAGES = (
    ContainerImage("api", "corex-api", ".", "backend/Dockerfile"),
    ContainerImage("frontend", "corex-frontend", "frontend", "frontend/Dockerfile"),
    ContainerImage("corex", "corex-haproxy", ".", "haproxy/Dockerfile"),
    ContainerImage("mcp-gateway-rs", "corex-mcp-gateway-rs", "mcp-gateway-rs", "mcp-gateway-rs/Dockerfile"),
    ContainerImage("mcp-server", "corex-mcp-server", ".", "mcp-server/Dockerfile"),
)
IMAGE_BY_KEY = {image.key: image for image in IMAGES}
ROOT_CONTEXT_IMAGE_KEYS = {"api", "corex", "mcp-server"}
ZERO_SHA = "0" * 40
SHA_RE = re.compile(r"[0-9a-fA-F]{40}\Z")

HAPROXY_MODULE_TREES = (
    "geoip2",
    "compression",
    "resp_transform",
    "api-armor",
    "img_2_webp",
    "req_fp",
)
HAPROXY_EXACT_INPUTS = {
    "haproxy/Dockerfile",
    "haproxy/entrypoint.sh",
    "haproxy/keepalived_notify.sh",
    "haproxy/lua/ja4.lua",
    "haproxy/lua/acme.lua",
    "haproxy/lua/risk_score.lua",
    "haproxy/lua/captcha_ctx.lua",
}
HAPROXY_MODULE_NON_INPUTS = {"README.md", "LICENSE", ".gitignore"}

FRONTEND_EXACT_EXCLUDES = {
    ".env",
    ".env.example",
    ".git",
    ".gitignore",
    "README.md",
    "vitest.config.ts",
    "src/test-setup.ts",
    "src/vitest-globals.d.ts",
}
FRONTEND_DIRECTORY_EXCLUDES = (
    "node_modules",
    "dist",
    ".git",
    "src/pages/__tests__",
)


def valid_sha(value: object) -> bool:
    return isinstance(value, str) and bool(SHA_RE.fullmatch(value))


def is_under(path: str, directory: str) -> bool:
    return path == directory or path.startswith(f"{directory}/")


def root_context_excluded(path: str) -> bool:
    """Approximate the root .dockerignore rules relevant to copied inputs."""
    parts = path.split("/")
    basename = parts[-1]
    if any(part in {"__pycache__", "__tests__", "target"} for part in parts):
        return True
    if ".test." in basename or ".spec." in basename:
        return True
    if basename.endswith((".pyc", ".pyo")):
        return True
    return False


def is_api_input(path: str) -> bool:
    if path in {"backend/Dockerfile", "backend/entrypoint.sh", "requirements.txt"}:
        return True
    if root_context_excluded(path):
        return False
    return any(path.startswith(prefix) for prefix in ("backend/app/", "shared/", "mcp-gateway/"))


def is_frontend_input(path: str) -> bool:
    if not path.startswith("frontend/"):
        return False
    rel = path.removeprefix("frontend/")
    if rel in {"Dockerfile", ".dockerignore"}:
        return True
    if rel in FRONTEND_EXACT_EXCLUDES:
        return False
    if any(is_under(rel, directory) for directory in FRONTEND_DIRECTORY_EXCLUDES):
        return False
    if rel.startswith("src/") and ".test." in rel.rsplit("/", 1)[-1]:
        return False
    return True


def haproxy_module_input(path: str) -> bool:
    for tree in HAPROXY_MODULE_TREES:
        prefix = f"haproxy/{tree}/"
        if not path.startswith(prefix):
            continue
        if root_context_excluded(path):
            return False
        rel = path.removeprefix(prefix)
        parts = rel.split("/")
        if rel in HAPROXY_MODULE_NON_INPUTS:
            return False
        if parts[0] == "tests":
            return False
        if tree == "req_fp" and parts[0] == "lua":
            return False
        return True
    return False


def is_corex_input(path: str) -> bool:
    return path in HAPROXY_EXACT_INPUTS or haproxy_module_input(path)


def is_mcp_gateway_rs_input(path: str) -> bool:
    if not path.startswith("mcp-gateway-rs/"):
        return False
    rel = path.removeprefix("mcp-gateway-rs/")
    if rel in {"Dockerfile", ".dockerignore"}:
        return True
    if is_under(rel, "target") or is_under(rel, ".claude") or is_under(rel, ".devin"):
        return False
    if "/" not in rel and rel.endswith(".md"):
        return False
    return True


def is_mcp_server_input(path: str) -> bool:
    return path.startswith("mcp-server/") and not root_context_excluded(path)


def is_pipeline_input(path: str, workflow: str) -> bool:
    if path == "scripts/container_image_matrix.py":
        return True
    if workflow == "ci" and path == ".github/workflows/ci.yml":
        return True
    if workflow == "publish" and path == ".github/workflows/publish-images.yml":
        return True
    return False


def impacted_images(changed_files: list[str] | None, workflow: str) -> list[str]:
    """Return impacted image keys in stable IMAGES order.

    changed_files=None means the comparison was unavailable or intentionally
    disabled (for example workflow_dispatch), so fail closed to all images.
    """
    if changed_files is None:
        return [image.key for image in IMAGES]

    impacted: set[str] = set()
    for raw_path in changed_files:
        path = raw_path.removeprefix("./")
        if not path:
            continue
        if is_pipeline_input(path, workflow):
            impacted.update(IMAGE_BY_KEY)
        if path == ".dockerignore":
            impacted.update(ROOT_CONTEXT_IMAGE_KEYS)
        if is_api_input(path):
            impacted.add("api")
        if is_frontend_input(path):
            impacted.add("frontend")
        if is_corex_input(path):
            impacted.add("corex")
        if is_mcp_gateway_rs_input(path):
            impacted.add("mcp-gateway-rs")
        if is_mcp_server_input(path):
            impacted.add("mcp-server")

    return [image.key for image in IMAGES if image.key in impacted]


def matrix_rows(impacted_keys: list[str]) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    impacted = set(impacted_keys)
    build_rows = [image.matrix_entry() for image in IMAGES if image.key in impacted]
    publish_rows = []
    for image in IMAGES:
        row = image.matrix_entry()
        row["action"] = "build" if image.key in impacted else "copy"
        publish_rows.append(row)
    return build_rows, publish_rows


def read_event_payload() -> dict:
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    if not event_path:
        return {}
    try:
        with open(event_path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, json.JSONDecodeError):
        return {}


def ensure_commit(sha: str) -> None:
    if subprocess.run(
        ["git", "cat-file", "-e", f"{sha}^{{commit}}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    ).returncode == 0:
        return
    subprocess.run(
        ["git", "fetch", "--no-tags", "--depth=1", "origin", sha],
        check=True,
        capture_output=True,
        text=True,
    )


def comparison_base(event_name: str, payload: dict) -> str | None:
    if event_name == "push":
        return payload.get("before")
    if event_name == "pull_request":
        pull_request = payload.get("pull_request") or {}
        base = pull_request.get("base") or {}
        return base.get("sha")
    return None


def changed_files_from_git(event_name: str, payload: dict, head_sha: str) -> list[str] | None:
    """Return changed paths, or None to fail closed to all images."""
    base_sha = comparison_base(event_name, payload)
    if event_name not in {"push", "pull_request"}:
        return None
    if not valid_sha(base_sha) or base_sha.lower() == ZERO_SHA or not valid_sha(head_sha):
        return None

    assert base_sha is not None
    try:
        ensure_commit(base_sha)
        ensure_commit(head_sha)
        result = subprocess.run(
            ["git", "diff", "--name-only", "-z", "--no-renames", base_sha, head_sha],
            check=True,
            capture_output=True,
        )
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.decode("utf-8", errors="replace").strip() if isinstance(exc.stderr, bytes) else ""
        print(f"Unable to diff container inputs ({stderr}); selecting all images.", file=sys.stderr)
        return None

    names = result.stdout.decode("utf-8", errors="surrogateescape").split("\0")
    return [name for name in names if name]


def compact_json(value: object) -> str:
    return json.dumps(value, separators=(",", ":"))


def write_outputs(
    impacted_keys: list[str],
    build_rows: list[dict[str, str]],
    publish_rows: list[dict[str, str]],
    head_sha: str,
    previous_sha: str | None,
) -> None:
    lines = [
        f"any={'true' if impacted_keys else 'false'}",
        f"build_matrix={compact_json(build_rows)}",
        f"publish_matrix={compact_json(publish_rows)}",
        f"short_sha={head_sha[:12] if valid_sha(head_sha) else ''}",
        f"previous_short_sha={previous_sha[:12] if valid_sha(previous_sha) else ''}",
    ]
    output_path = os.environ.get("GITHUB_OUTPUT")
    if output_path:
        with open(output_path, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    else:
        print("\n".join(lines))


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate path-aware container image matrices.")
    parser.add_argument("--workflow", choices=("ci", "publish"), required=True)
    args = parser.parse_args()

    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    head_sha = os.environ.get("GITHUB_SHA", "")
    payload = read_event_payload()
    changed_files = changed_files_from_git(event_name, payload, head_sha)
    impacted_keys = impacted_images(changed_files, args.workflow)
    build_rows, publish_rows = matrix_rows(impacted_keys)

    copied_keys = [row["name"] for row in publish_rows if row["action"] == "copy"]
    print(f"Impacted container images: {', '.join(impacted_keys) if impacted_keys else 'none'}")
    print(f"Copy-forward container images: {', '.join(copied_keys) if copied_keys else 'none'}")

    write_outputs(impacted_keys, build_rows, publish_rows, head_sha, comparison_base(event_name, payload))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
