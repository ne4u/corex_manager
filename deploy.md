# coreX Manager Deploy

`deploy.py` deploys the project to a remote Linux Docker host, Docker Swarm cluster, or Kubernetes cluster using `rsync`, `docker compose`, `docker stack`, and `helm`. It uses **selective rebuilds** — only rebuilding and redeploying services whose files changed since the last deploy.

For installing or updating directly on a Linux Docker host, use the on-host
`install.sh` installer described below. Use `deploy.py` when deploying from a
workstation to a remote machine or when deploying to Kubernetes.

## On-host install/update script

`install.sh` is an idempotent Bash installer/updater for Docker Compose and
Docker Swarm. It tracks the `main` branch by default, resolves that branch to
an immutable commit, downloads the source archive for that commit, pulls the
prebuilt multi-arch container images that CI published for that exact commit
(or builds them locally when no prebuilt image exists), and starts the
selected target.

The curl command only downloads the script. Inspect it before running it; do
not pipe it directly into a shell:

```bash
curl -fsSL https://raw.githubusercontent.com/ne4u/corex_manager/main/install.sh -o corex-install.sh
chmod +x corex-install.sh
sudo ./corex-install.sh install --target compose
```

To update later, preferably download the current installer again and run:

```bash
sudo ./corex-install.sh update
```

If no command is supplied, the script auto-detects `install` vs `update` from
the installation root. Installer state, a host-owned `.env`, a `current`
symlink, or an existing release tree all count as a previous installation; in
that case the script prints that it found an existing installation and runs an
update automatically. `upgrade` is accepted as an alias for `update`. When a
custom `--path` was used for the original installation, pass the same `--path`
again so the installer can find that state. `status` shows the saved commit,
target, release path, and basic service status:

```bash
sudo ./corex-install.sh status
```

`uninstall` removes the deployment and installation data after an explicit
confirmation; see [Uninstalling](#uninstalling) before running it.

### Initial `.env` creation

On a fresh install the installer creates `/opt/corex_manager/.env` (or the
equivalent path when `--path` is used) before any container starts. Operators
do not need to copy `.env.example` manually. The generated file is mode `0600`
and includes strong random values for empty security-sensitive settings such
as `SECRET_KEY`, `POSTGRES_PASSWORD`, `VALKEY_PASSWORD`,
`DATAPLANE_API_PASSWORD`, `CAP_ADMIN_KEY`, and the MCP secrets/tokens.

If `ADMIN_PASSWORD` was not supplied in the environment, the installer writes
a generated admin password to `<install-root>/initial-admin-password`, also
mode `0600`. Retrieve it after installation, change the password in the UI,
and remove the file:

```bash
sudo cat /opt/corex_manager/initial-admin-password
```

Existing `.env` files are never overwritten. Updates preserve existing values
and append newly introduced active keys from the new `.env.example` with their
example defaults. Existing secrets are not rotated automatically. In
particular, the installer never changes an existing `POSTGRES_PASSWORD`
because PostgreSQL ignores that variable after database initialization and a
mismatch would break the API connection.

### Installation layout

The installer uses immutable release directories and a `current` symlink:

```text
/opt/corex_manager/
  .env                         # persistent host-owned configuration
  data/                        # persistent runtime data
  backups/                     # pre-update backups
  releases/<timestamp>-<sha>/  # immutable source trees
  current -> releases/...      # active source tree
  .corex-install-state         # target/ref/commit/release state
  corex-install.sh             # canonical installer copy
```

Fresh installs write an absolute `DATA_DIR` such as
`/opt/corex_manager/data`, so runtime state does not move when the active
source release changes. Existing legacy installations that used a relative
`DATA_DIR=./data` are migrated in place by rewriting only that path to the
existing absolute data directory; data itself is not moved.

### Missing operating-system prerequisites

Before downloading or deploying, the installer checks for required commands
such as `curl`, `tar`, `sed`, `awk`, `gzip` when backups are needed, `docker`,
and the Docker Compose plugin for Compose targets. If anything is missing, it
detects the operating system from `/etc/os-release` (or macOS) and prints the
package-manager command to install the missing prerequisites, for example:

```text
Detected OS: Ubuntu 24.04 LTS (ubuntu)
Install missing OS packages with:
  sudo apt-get update
  sudo apt-get install -y curl gawk docker.io docker-compose-v2
```

Supported package-manager families include apt, dnf/yum, apk, pacman, zypper,
and Homebrew. The installer prints the commands but does not install packages
or modify OS configuration itself. Docker package names and repository
availability vary by distribution; for production Linux hosts, prefer Docker
CE with the official Compose plugin when the distribution packages are old or
unavailable.

### Docker Compose behavior

For `--target compose` the installer:

1. checks whether CI published prebuilt images for the resolved commit
   (`ghcr.io/ne4u/corex-*` at the commit's 12-character short SHA, multi-arch
   amd64+arm64),
2. validates the compose configuration,
3. when prebuilt images exist: pulls all images (prebuilt coreX images plus
   external `postgres`, `valkey`, `coraza-spoa`, `vector`, `varnish`, `cap`,
   and `busybox`) and skips the local build entirely,
4. when no prebuilt image exists for the commit (for example a pull request
   or feature-branch `--ref`): falls back to pulling external images and
   building the API, HAProxy/corex, frontend, MCP gateway, and MCP server
   images locally with `--pull`,
5. runs `docker compose up -d --remove-orphans`,
6. waits for `https://127.0.0.1:8000/api/v1/health` and checks for unexpectedly
   exited services, and
7. for main-branch Compose deployments, retags the local `corex-*:main` aliases
   to the deployed commit-tagged images so those aliases cannot continue
   pointing at older local content.

Because the compose services carry both `image:` and `build:` in
`docker-compose.yml`, locally built images are tagged with the same
registry-style names the prebuilt path uses, so both paths deploy uniformly.
The installer also writes the resolved `COREX_IMAGE_REGISTRY` and
`COREX_IMAGE_TAG` values to the managed `.env`, so manually running Compose
from a release directory uses the same pinned images instead of falling back
to the moving `main` tags. Override `COREX_IMAGE_REGISTRY` when mirroring the
prebuilt images into your own registry.

When `HA_ENABLED=true` in `.env`, the installer automatically uses both
`docker-compose.yml` and `docker-compose.ha.yml`.

### Image cleanup

After a successful Compose or Swarm deployment, the installer removes
superseded commit-SHA image tags that belong neither to the active deployment
nor to retained release trees. Cleanup is limited to the coreX service image
repositories selected for that deployment. Tags still referenced by a container
are left in place, and failed removals only produce warnings rather than
failing the update. Use `--skip-image-prune` to disable this cleanup.

### Docker Swarm behavior

For `--target swarm`, run the installer on a Swarm manager. Swarm must already
be initialized. When prebuilt images exist for the resolved commit, the
installer deploys the registry-hosted images directly — no local build at
all — and passes the matching `SWARM_*_IMAGE` values to
`docker stack deploy`. Because every Swarm node can pull from GHCR, this
works on multi-node Swarms without any additional registry:

```bash
sudo ./corex-install.sh install --target swarm --stack-name corex
```

When no prebuilt image exists for the commit, the installer builds
commit-tagged images locally instead. Local images only exist on the node
that built them, so a multi-node Swarm then requires a registry workers can
pull from:

```bash
sudo ./corex-install.sh install \
  --target swarm \
  --registry registry.example.com \
  --stack-name corex
```

Passing `--registry` always builds and pushes to your own registry (for
example when mirroring is policy), even when prebuilt images are available.
The installer refuses local-only images on multi-node Swarms unless
`--allow-local-multi-node` is explicitly supplied. Registry credentials must
already be available through `docker login`.

### Updates, backups, and rollback cautions

Every update creates a new release directory. If the build or pull fails
before deployment, the previous `current` release remains active. Re-running
the same update is safe. Prebuilt images are pinned to the exact commit SHA,
so base-image security updates flow in through new commits on `main` (CI
republishes on every push). When running a local build — the fallback path or
`--build-local` — external images are pulled and local images built with
`--pull` so mutable base-image security updates are picked up. Use
`--no-cache` for a slower, more thorough rebuild of OS packages in image
layers.

Before an update, the installer copies `.env` and installer state to
`backups/<timestamp>/`. When a local PostgreSQL container is present it also
attempts a gzipped logical `pg_dump`. If the dump fails, the update aborts;
use `--skip-backup` only when you have another current backup. Full `data/`
backup remains an operator responsibility.

Database migrations are forward-only. Retained release directories make source
inspection and manual recovery easier, but they do not provide automatic
rollback after a database migration has run. Restore the database backup as
well if you need to return to an earlier version.

### Uninstalling

`uninstall` is destructive and irreversible. It removes the Docker deployment,
named volumes, `.env`, generated secrets, backups, certificates, persistent
data, release trees, installer state, and the installation root. Take a backup
first if any database content, certificates, or configuration must be preserved:

```bash
sudo ./corex-install.sh uninstall
```

The command prompts for the exact word `uninstall` before removing anything.
For automation, `--yes` bypasses that prompt:

```bash
sudo ./corex-install.sh uninstall --yes
```

When a custom `--path` was used for installation, pass the same `--path` to
uninstall. The command uses the saved Compose/Swarm target and Swarm stack name
when available. It runs entirely from local state and release files; it does
not resolve a Git ref, download a source archive, or probe prebuilt image
manifests. If no installation is detected at the selected path, it exits as a
no-op and never deletes an unrecognized directory.

For Compose installations, uninstall runs `docker compose down -v --remove-orphans`
using the active release (including `docker-compose.ha.yml`
when HA is enabled). This removes Compose containers, networks, and named
volumes. For Swarm installations, it runs `docker stack rm`, waits for
stack-labeled resources to disappear, and removes local Docker volumes labeled
with the stack namespace.

After Docker cleanup succeeds, uninstall deletes the configured `DATA_DIR` when
it is outside the installation root, then deletes the installation root itself.
The configured paths are shown before confirmation. Safety checks reject empty,
root, newline-containing, and well-known system paths. Symlinked installation
roots and data directories are refused rather than partially removed. Docker
cleanup or volume removal failures abort the uninstall before host files are
deleted.

Docker images and operating-system packages are not removed. Images may be
shared with other containers or installations, and OS packages are host-level
dependencies. Remove them manually if desired.

Multi-node Swarm caveat: Docker volumes and host-path data are local to each
Swarm node. Running uninstall on a manager removes the stack and cleans the
local node's volumes and installation root, but it cannot delete files or
volumes from remote worker nodes; clean those nodes separately if tasks were
scheduled there.

### Installer options

| Option | Description | Default |
|--------|-------------|---------|
| `--target compose\|swarm` | Deployment target | `compose` for new installs; saved target for updates |
| `--path DIR` | Installation root | `/opt/corex_manager` |
| `--ref REF` | Branch, tag, or commit to install | `main` |
| `--stack-name NAME` | Swarm stack name | `corex` |
| `--registry REGISTRY` | Registry prefix for Swarm images; forces build + push to your registry | prebuilt GHCR images |
| `--image-tag TAG` | Override the image tag | 12-char short commit SHA |
| `--keep-releases N` | Prior release trees to retain | `5` |
| `--build-local` | Always build images locally, even when prebuilt images exist | disabled |
| `--skip-build` | Redeploy staged source without rebuilding | disabled |
| `--no-cache` | Disable Docker build cache | disabled |
| `--skip-backup` | Skip pre-update backup | disabled |
| `--skip-health-check` | Do not wait for API health | disabled |
| `--skip-image-prune` | Keep superseded commit-SHA image tags after deployment | disabled |
| `--no-deploy` | Stage files/env only; primarily for tests | disabled |
| `--yes` | Skip the uninstall confirmation prompt | disabled |

`COREX_REF` and `COREX_INSTALL_DIR` can be used instead of `--ref` and
`--path`. `COREX_COMMIT` and `COREX_ARCHIVE_URL` are advanced testing or
air-gapped overrides and are not needed for normal installations.
`COREX_IMAGE_REGISTRY` overrides the prebuilt image registry namespace
(default `ghcr.io/ne4u`) for mirrored or air-gapped environments.

### CI image publishing

`.github/workflows/publish-images.yml` builds all five coreX service images
for `linux/amd64` and `linux/arm64` on every push to `main` and pushes them to
GHCR with two tags: the commit's 12-character short SHA (immutable — this is
what the installer pins) and the moving `main` tag. Images carry SLSA build
provenance attestations. A retention job prunes SHA-tagged versions beyond
the newest 20 per package; `main` is never pruned.

The packages are auto-created on first push and inherit the public
visibility of the repository (verified 2026-12-08: anonymous
`docker manifest inspect` works with no manual step). If a package ever ends
up private — for example after a visibility change or a manual push — open
its settings page on GitHub and flip it back to public, or installers will
silently use the local-build fallback.

## Dependency update automation

The repository uses self-hosted Renovate (`.github/workflows/renovate.yml` and
`renovate.json`) to open dependency update pull requests. Coverage includes
Python requirements, npm, Cargo, Dockerfiles, Docker Compose/Swarm image
references, Helm image references, GitHub Actions, and repository-specific
pins such as acme.sh, HAProxy Data Plane API, and Cap widget CDN versions.
Updates are grouped by ecosystem, delayed by a minimum release age, and never
auto-merged.

Updates Renovate classifies as breaking (major bumps, and `0.x` minor bumps in
ecosystems such as Cargo) are held in the Dependency Dashboard issue until a
maintainer approves them there, and their PRs carry a note explaining the
classification. This classification is only a review heuristic — it is not
proof of breakage. The authoritative project-specific breakage signal is CI.

CI in `.github/workflows/ci.yml` runs backend/frontend/Rust tests and checks,
installer structural tests, compose validation, and Docker image builds. On
Renovate PRs, main pushes, and manual runs it additionally runs a **Compose
runtime smoke test** (`compose-smoke` job, orchestrated by
`scripts/ci_compose_smoke.py`): the full stack is built as single-arch
`linux/amd64` images, started in isolation with throwaway CI-only secrets, and
verified end to end — service startup and healthchecks, API/frontend/HAProxy
stats/Data Plane/MCP endpoints, authenticated system and WAF health, a real
generated-config apply (migrations, `haproxy -c` validation, Data Plane
reload, Coraza/Vector config generation, ja4/acme/risk-score Lua loading),
and live traffic proxied through HAProxy. All of these are aggregated into
the single `CI complete` check, which is the only status branch protection
needs to
require before dependency PRs are merged.

Known smoke-test coverage limits: GeoIP database loading requires a MaxMind
license key and is not exercised; CAPTCHA widget CDN URLs are not fetched;
`mcp-gateway-rs` starts unconfigured (`configured=false` is expected); and
the optional Rust Lua modules (req_fp, compression, resp_transform,
img_2_webp, api_armor) are not enabled because
enabling them currently breaks generated-config validation on main — a
pre-existing issue independent of any dependency update.

For CI to start automatically on Renovate-created PRs, create a PAT or GitHub
App token with contents and pull-request write access and store it as the
`RENOVATE_TOKEN` Actions secret. The workflow falls back to `GITHUB_TOKEN`,
but PR checks then require manual approval. Also enable "Allow GitHub Actions
to create and approve pull requests" in the repository or organization Actions
settings. The workflow runs weekly and can also be started manually with
`workflow_dispatch`.

## Deployment Targets

| Target | Description |
|--------|-------------|
| `docker` (default) | rsync + `docker compose build/up` on a remote host |
| `swarm` | rsync + build images + `docker stack deploy` on a Swarm cluster |
| `k8s-remote` | rsync + build images on remote + load into k8s + `helm upgrade` on remote |
| `k8s-cluster` | build images locally + load into local cluster + `helm upgrade` locally |

All targets share the same selective-rebuild change detection via the deploy manifest.

## What it does

1. **Collects credentials** for the remote host.
2. **Creates the remote path** if it does not exist.
3. **Detects Docker access** on the remote host (direct, passwordless `sudo`, or `sudo` with a password).
4. **Computes local file hashes** (SHA-256) for all project files.
5. **Downloads the deploy manifest** (`.deploy-manifest.json`) from the remote host to compare against local hashes.
6. **Detects changed files** by comparing local hashes against the manifest.
7. **Maps changed files to services** using a hardcoded service→path mapping (see below).
8. **Rsyncs the project** to the remote path, excluding local artifacts (see below).
9. **Ensures `.env` exists** on the remote by copying from `.env.example` if missing.
10. **Builds and/or restarts only the affected services** (see behavior below).
11. **Uploads the updated manifest** to the remote for the next deploy's change detection.

## Selective rebuild behavior

The script only rebuilds/restarts services whose files changed. The mapping is:

| Service | Rebuild (image) when these change | Restart only when these change |
|---------|----------------------------------|-------------------------------|
| `api` | `backend/Dockerfile`, `requirements.txt`, `backend/entrypoint.sh` | `backend/app/` (bind-mounted at runtime) |
| `corex` | `haproxy/` (Dockerfile, Rust modules, lua scripts, entrypoint) | — |
| `frontend` | `frontend/` (Dockerfile, src, nginx.conf, entrypoint) | — |
| `coraza-spoa-init` | — (no build) | `coraza-spoa/` (bind-mounted init.sh + config) |
| `coraza-spoa` | — (prebuilt image) | Restarted when coraza-spoa-init is recreated |
| `valkey`, `cap`, `varnish`, `vector` | — (prebuilt images, no project files) | — |

### Special cases

- **`docker-compose.yml` or `.env` changes** → full redeploy (all services, `docker compose up -d`).
- **`backend/app/` changes** → `docker compose restart api` only (~5s). No image rebuild needed because `backend/app/` is bind-mounted into the container.
- **`coraza-spoa/` changes** → `docker compose up -d --force-recreate coraza-spoa-init` then `docker compose restart coraza-spoa`.
- **No changes** → `docker compose up -d` (ensures all containers are running, no rebuilds).
- **No manifest** (first deploy or manifest deleted) → full deploy (rebuild all buildable services).

### Build cache

The script uses Docker's layer cache (no `--no-cache`). Unchanged layers (e.g., `pip install`, `npm ci`, `cargo build`) are reused, making incremental builds fast. Use `--force-rebuild` to force a rebuild when needed.

## Deploy manifest

A `.deploy-manifest.json` file is stored on the remote host after each successful deploy. It contains SHA-256 hashes of all synced files and the deploy timestamp. On the next deploy, local hashes are compared against the manifest to detect changes.

If the manifest is missing (first deploy, manual cleanup), the script falls back to a full deploy.

## Rsync excludes

The following are excluded from rsync:
- `.git`, `.env`, `.venv`, `node_modules`
- `frontend/dist`
- Test files (`__tests__`, `*.test.*`, `*.spec.*`, `backend/tests`, `frontend/vitest.config.ts`, etc.)
- `data/`, `certs/` (runtime-managed)
- `.deploy-manifest.json` (managed by the deploy script)
- Dev-only files (`AGENTS.md`, `deploy.py`, `deploy.md`, `TODO.md`, `docs/`, `.devin/`)

## Requirements

**Local:**
- `python3`
- `ssh`
- `rsync`
- `sshpass`

**Remote:**
- Docker with the Compose plugin
- User can run `docker` directly, with passwordless `sudo`, or with `sudo` that accepts a password

## Usage

```bash
# Interactive deploy (prompts for host, user, passwords)
python3 deploy.py

# Non-interactive with flags
python3 deploy.py --host 1.2.3.4 --user admin --remote-path /opt/corex_manager -y

# Preview what would be rebuilt/restarted (no changes made)
python3 deploy.py --dry-run

# Force rebuild of a specific service (ignoring change detection)
python3 deploy.py --force-rebuild corex

# Force rebuild of all buildable services
python3 deploy.py --force-rebuild all

# Force rebuild multiple services
python3 deploy.py --force-rebuild corex --force-rebuild frontend
```

## Options

| Option | Description | Default |
|--------|-------------|---------|
| `--host` | Remote host IP or hostname | Prompt |
| `--user` | Remote SSH user | Prompt |
| `--password` | SSH password | Prompt |
| `--sudo-password` | Sudo password (defaults to SSH password) | Prompt (defaults to SSH password) |
| `--remote-path` | Directory on the remote host to deploy into | `/opt/corex_manager` |
| `--yes`, `-y` | Skip confirmation prompts | `False` |
| `--dry-run` | Show what would be rebuilt/restarted without making changes | `False` |
| `--force-rebuild` | Force rebuild of a service (e.g., `--force-rebuild corex`). Use `all` for all buildable services. Can be specified multiple times. | — |

## Docker Swarm deployment

The `--target swarm` mode deploys via `docker stack deploy` using the `docker-swarm.yml` stack file. This is the recommended HA deployment for Docker environments — Swarm's ingress routing mesh provides VIP load balancing and automatic failover without keepalived.

### Prerequisites

1. Docker Swarm must be initialized on the remote host:
   ```bash
   docker swarm init  # on the manager node
   docker swarm join --token <token> <manager-ip>:2377  # on worker nodes
   ```
2. Images must be available on all Swarm nodes. Either:
   - Use a container registry (`--registry registry.example.com`), or
   - Manually `docker save`/`docker load` images on each node

### Swarm deploy (single-node Swarm)

```bash
python3 deploy.py --target swarm \
  --host 1.2.3.4 --user admin
```

### Swarm deploy with HA (multi-node Swarm + registry)

```bash
# Set HA_ENABLED=true in .env first, then:
python3 deploy.py --target swarm \
  --host 1.2.3.4 --user admin \
  --stack-name corex \
  --registry registry.example.com \
  --image-tag v1.0
```

### Swarm HA behavior

When `HA_ENABLED=true` + `SWARM_MODE=true`:
- **HAProxy**: 2 replicas, Swarm ingress mesh provides the VIP (no keepalived)
- **Coraza SPOA**: 2 replicas, load-balanced by HAProxy
- **Valkey**: primary + replica + 3 Sentinels for quorum failover
- **Stick-table sync**: HAProxy peers connect via `tasks.corex` DNS (dnsrr endpoint mode)
- **No keepalived**: Swarm's routing mesh handles failover

### Swarm-specific options

| Option | Description | Default |
|--------|-------------|---------|
| `--target swarm` | Use Docker Swarm deploy flow | — |
| `--stack-name` | Swarm stack name | `corex` |
| `--registry` | Container registry URL for multi-node image distribution | — |
| `--image-tag` | Docker image tag for rebuilt images | `latest` |

### Managing the Swarm stack

```bash
docker stack services corex       # list services
docker stack ps corex             # list tasks
docker service logs corex_api     # view logs
docker stack rm corex             # remove the stack
```

## Kubernetes deployment

The `--target k8s-cluster` and `--target k8s-remote` modes deploy via the Helm chart in `k8s/charts/corex-manager/`. See `k8s/README.md` for full architecture details.

### k8s-cluster (local cluster — kind/minikube/docker-desktop)

```bash
# Build images, load into local cluster, helm upgrade
python3 deploy.py --target k8s-cluster \
  --release-name corex \
  --namespace corex \
  --values-file my-values.yaml
```

### k8s-remote (remote cluster via SSH)

```bash
# rsync to remote, build on remote, load into remote cluster, helm upgrade on remote
python3 deploy.py --target k8s-remote \
  --host 1.2.3.4 --user admin \
  --release-name corex \
  --namespace corex \
  --values-file my-values.yaml
```

### Kubernetes-specific options

| Option | Description | Default |
|--------|-------------|---------|
| `--target` | Deployment target: `docker`, `swarm`, `k8s-remote`, `k8s-cluster` | `docker` |
| `--release-name` | Helm release name | `corex` |
| `--namespace` | Kubernetes namespace | `corex` |
| `--values-file` | Path to Helm values.yaml override | — |
| `--image-tag` | Docker image tag for rebuilt images | `latest` |

## Access after deploy

After a successful deployment the services are available at:

- **Frontend:** `http://<host>:3000`
- **API:** `http://<host>:8000`
- **HAProxy:** `http://<host>:80` / `https://<host>:443`
- **HAProxy Stats:** `http://<host>:8404`
- **Captcha:** `http://<host>:3001`

## MCP Gateway + coreX Manager MCP Server

The stack includes an optional MCP gateway (policy/DLP/guardrails proxy) and the coreX Manager MCP server (exposes the control plane as MCP tools).

### Enabling

1. Set in `.env`:
   ```
   MCP_GATEWAY_ENABLED=true
   MCP_SECRETS_KEY=<python -c "import secrets; print(secrets.token_urlsafe(32))">
   MCP_SELF_REGISTER=true
   COREX_MCP_TOKEN=<python -c "import secrets; print(secrets.token_urlsafe(32))">
   MCP_SERVICE_TOKEN=<python -c "import secrets; print(secrets.token_urlsafe(32))">
   ```
2. Rebuild: `python scripts/deploy.py --force-rebuild mcp-gateway,mcp-server`
3. The backend auto-registers the mcp-server into the gateway on startup.

### Access after deploy

- **MCP Gateway:** `http://<host>:8081/mcp` (tools appear as `corex-manager__*`)
- **MCP Server (direct):** `http://<host>:8082/mcp` (bare tool names; requires `Authorization: Bearer <COREX_MCP_TOKEN>`)

### Connecting AI CLI agents

See `docs/mcp-skill.md` for install snippets for Devin CLI, Claude Code, Cursor, Windsurf, and Continue.

## Migration from HAProxy Manager

If you have an existing deployment from before the `coreX Manager` rename, perform these steps after pulling the renamed code:

1. **Update `.env`**: add or change `HAPROXY_CONTAINER_NAME=corex` (was `haproxy` or unset). Without this, log retrieval and config validation via Docker SDK will fail (it looks for a container named `haproxy` that no longer exists).
2. **Stop the stack**: `docker compose down` (volumes `haproxy-data` and `haproxy-run` are preserved by name — all data survives).
3. **Rebuild and start**: `docker compose up -d --build` (containers are recreated on the new `corex-net` network; the `corex` container gets a `haproxy` network alias so internal DNS references like `DATAPLANE_API_URL=https://haproxy:5555/v3` still resolve).
4. **Optional cleanup**: remove the orphaned old network and container:
   ```bash
   docker network rm <project>_haproxy-net   # e.g. haproxy_manager_haproxy-net
   docker rm haproxy                         # old container (if not auto-removed)
   ```
   Only do this after confirming the new stack works.
5. **Update external scripts**: any scripts referencing `docker logs haproxy`, `docker restart haproxy`, or `deploy.py --force-rebuild haproxy` should use `corex` instead.

> **Fresh deployments** need no migration — the defaults are already set to `corex`.
