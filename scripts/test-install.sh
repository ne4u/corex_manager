#!/usr/bin/env bash
# Structural tests for install.sh. These tests use a local source archive and
# --no-deploy, so Docker is not required.

set -euo pipefail
IFS=$'\n\t'

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
TMP_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/corex-install-test.XXXXXX")
# Some macOS versions expose TMPDIR with a trailing slash; normalize so exact
# path assertions match install.sh's normalized DATA_DIR.
TMP_ROOT=$(printf '%s' "$TMP_ROOT" | sed 's#//*#/#g')
TEST_COMMIT="0123456789abcdef0123456789abcdef01234567"
ARCHIVE="$TMP_ROOT/corex-source.tar.gz"

cleanup() {
    rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

assert_file() {
    [ -f "$1" ] || fail "expected file to exist: $1"
}

assert_dir() {
    [ -d "$1" ] || fail "expected directory to exist: $1"
}

assert_symlink() {
    [ -L "$1" ] || fail "expected symlink to exist: $1"
}

assert_nonempty_env() {
    local key="$1" file="$2" value
    value=$(sed -n -E "s/^[[:space:]]*${key}=(.*)$/\1/p" "$file" | tail -n 1)
    [ -n "$value" ] || fail "expected non-empty $key in $file"
}

assert_env_value() {
    local key="$1" expected="$2" file="$3" actual
    actual=$(sed -n -E "s/^[[:space:]]*${key}=(.*)$/\1/p" "$file" | tail -n 1)
    # Values with spaces/special characters are dotenv-quoted by install.sh.
    actual=${actual%\"}
    actual=${actual#\"}
    [ "$actual" = "$expected" ] || fail "expected $key=$expected in $file, got $actual"
}

assert_no_env_key() {
    local key="$1" file="$2"
    if grep -q -E "^[[:space:]]*${key}=" "$file"; then
        fail "did not expect $key in $file"
    fi
}

file_mode() {
    stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"
}

run_installer() {
    env \
        COREX_COMMIT="$TEST_COMMIT" \
        COREX_ARCHIVE_URL="file://$ARCHIVE" \
        "$REPO_ROOT/install.sh" "$@"
}

make_archive() {
    tar -czf "$ARCHIVE" \
        --exclude='./.git' \
        --exclude='./.env' \
        --exclude='./.env.bak' \
        --exclude='./data' \
        --exclude='./certs' \
        --exclude='./frontend/node_modules' \
        --exclude='./frontend/dist' \
        --exclude='./__pycache__' \
        --exclude='./backend/__pycache__' \
        --exclude='./backend/app/__pycache__' \
        --exclude='./.pytest_cache' \
        --exclude='./.ruff_cache' \
        --exclude='./*/target' \
        --exclude='./haproxy/*/target' \
        --exclude='./mcp-gateway-rs/target' \
        -C "$REPO_ROOT" .
    [ -s "$ARCHIVE" ] || fail "fixture archive was not created"
}

test_fresh_install() {
    local install_dir="$TMP_ROOT/install-one" env_file release_env current_target mode secret_before

    run_installer --path "$install_dir" --target compose --no-deploy >/tmp/corex-install-test-install.log 2>&1 || {
        cat /tmp/corex-install-test-install.log >&2
        fail "fresh install failed"
    }

    env_file="$install_dir/.env"
    assert_file "$env_file"
    assert_dir "$install_dir/data"
    assert_dir "$install_dir/releases"
    assert_symlink "$install_dir/current"
    assert_file "$install_dir/.corex-install-state"
    assert_file "$install_dir/corex-install.sh"
    assert_file "$install_dir/initial-admin-password"
    grep -q 'No existing coreX installation detected' /tmp/corex-install-test-install.log \
        || fail "fresh auto-install detection message was not printed"

    mode=$(file_mode "$env_file")
    [ "$mode" = "600" ] || fail "expected .env mode 600, got $mode"

    assert_env_value DATA_DIR "$install_dir/data" "$env_file"
    for key in \
        SECRET_KEY POSTGRES_PASSWORD VALKEY_PASSWORD DATAPLANE_API_PASSWORD \
        CAP_ADMIN_KEY MCP_SECRETS_KEY COREX_MCP_TOKEN MCP_SERVICE_TOKEN VECTOR_SECRETS_KEY ADMIN_PASSWORD
    do
        assert_nonempty_env "$key" "$env_file"
    done

    current_target=$(readlink "$install_dir/current")
    case "$current_target" in
        "$install_dir"/releases/*) ;;
        *) fail "current symlink points at unexpected target: $current_target" ;;
    esac
    release_env="$current_target/.env"
    assert_symlink "$release_env"

    grep -q "COMMIT=$TEST_COMMIT" "$install_dir/.corex-install-state" \
        || fail "state file does not contain the expected commit"

    secret_before=$(sed -n -E 's/^SECRET_KEY=(.*)$/\1/p' "$env_file" | tail -n 1)
    printf '%s' "$secret_before" >"$TMP_ROOT/secret-before"
}

test_update_preserves_env() {
    local install_dir="$TMP_ROOT/install-one" env_file secret_before secret_after

    env_file="$install_dir/.env"
    printf 'CUSTOM_INSTALLER_TEST=preserve-me\n' >>"$env_file"

    # Remove one stock key so the update merge path has something to restore.
    awk '$0 !~ /^RATE_LIMIT_REQUESTS=/' "$env_file" >"$TMP_ROOT/env-trimmed"
    cat "$TMP_ROOT/env-trimmed" >"$env_file"
    assert_no_env_key RATE_LIMIT_REQUESTS "$env_file"

    run_installer update --path "$install_dir" --no-deploy >/tmp/corex-install-test-update.log 2>&1 || {
        cat /tmp/corex-install-test-update.log >&2
        fail "update failed"
    }

    assert_env_value CUSTOM_INSTALLER_TEST preserve-me "$env_file"
    assert_nonempty_env RATE_LIMIT_REQUESTS "$env_file"

    secret_before=$(cat "$TMP_ROOT/secret-before")
    secret_after=$(sed -n -E 's/^SECRET_KEY=(.*)$/\1/p' "$env_file" | tail -n 1)
    [ "$secret_before" = "$secret_after" ] || fail "update changed SECRET_KEY"
}


test_auto_detects_existing_install_as_update() {
    local install_dir="$TMP_ROOT/install-one"

    run_installer --path "$install_dir" --no-deploy >/tmp/corex-install-test-auto-update.log 2>&1 || {
        cat /tmp/corex-install-test-auto-update.log >&2
        fail "auto-detected update failed"
    }

    grep -q 'Existing coreX installation detected' /tmp/corex-install-test-auto-update.log \
        || fail "existing installation auto-detection message was not printed"
    grep -q 'coreX Manager update completed' /tmp/corex-install-test-auto-update.log \
        || fail "auto-detected command did not complete as an update"
}

test_upgrade_alias() {
    local install_dir="$TMP_ROOT/install-one"

    run_installer upgrade --path "$install_dir" --no-deploy >/tmp/corex-install-test-upgrade.log 2>&1 || {
        cat /tmp/corex-install-test-upgrade.log >&2
        fail "upgrade alias failed"
    }

    grep -q 'coreX Manager update completed' /tmp/corex-install-test-upgrade.log \
        || fail "upgrade alias did not complete as an update"
}

test_missing_requirement_reports_os_package_command() {
    local bin_dir="$TMP_ROOT/missing-bin" cmd rc log_file="$TMP_ROOT/missing-requirement.log"
    mkdir -p "$bin_dir"
    for cmd in curl tar sed uname; do
        ln -s "$(command -v "$cmd")" "$bin_dir/$cmd" || fail "unable to link $cmd"
    done

    set +e
    PATH="$bin_dir" /bin/bash "$REPO_ROOT/install.sh" --path "$TMP_ROOT/missing-req-install" --no-deploy \
        >"$log_file" 2>&1
    rc=$?
    set -e

    [ "$rc" -ne 0 ] || fail "installer unexpectedly succeeded with awk missing"
    grep -q 'missing required prerequisite(s): awk' "$log_file" \
        || fail "missing awk was not reported"
    grep -q 'Detected OS:' "$log_file" || fail "detected OS was not reported"
    grep -q 'install' "$log_file" || fail "package install command was not reported"
}

test_legacy_env_migration() {
    local install_dir="$TMP_ROOT/install-legacy" env_file

    mkdir -p "$install_dir"
    cat >"$install_dir/.env" <<'EOF'
DATA_DIR=./data
SECRET_KEY=legacy-secret
POSTGRES_PASSWORD=legacy-postgres
ADMIN_PASSWORD=legacy-admin
CUSTOM_LEGACY_KEY=legacy-custom
EOF

    run_installer --path "$install_dir" --target compose --no-deploy >/tmp/corex-install-test-legacy.log 2>&1 || {
        cat /tmp/corex-install-test-legacy.log >&2
        fail "legacy install migration failed"
    }

    env_file="$install_dir/.env"
    assert_env_value DATA_DIR "$install_dir/data" "$env_file"
    assert_env_value SECRET_KEY legacy-secret "$env_file"
    assert_env_value POSTGRES_PASSWORD legacy-postgres "$env_file"
    assert_env_value ADMIN_PASSWORD legacy-admin "$env_file"
    assert_env_value CUSTOM_LEGACY_KEY legacy-custom "$env_file"
    assert_nonempty_env RATE_LIMIT_REQUESTS "$env_file"
    grep -q 'Existing coreX installation detected' /tmp/corex-install-test-legacy.log \
        || fail "legacy .env was not detected as an existing installation"
}

# ---------------------------------------------------------------------------
# Docker shim integration tests
#
# A fake `docker` binary is prepended to PATH so full deploy-mode installer
# runs can be tested without a Docker daemon. The shim logs every invocation
# (plus the image pinning env vars the installer injects) to $DOCKER_SHIM_LOG
# and simulates prebuilt manifest presence via $DOCKER_SHIM_MANIFEST_OK.
# ---------------------------------------------------------------------------

make_docker_shim() {
    local shim_dir="$1"
    mkdir -p "$shim_dir"
    cat >"$shim_dir/docker" <<'SHIM'
#!/usr/bin/env bash
{
    printf 'docker'
    printf ' %s' "$@"
    if [ "${1:-}" = "compose" ] && [ -n "${COREX_IMAGE_TAG:-}" ]; then
        printf ' [tag=%s registry=%s]' "$COREX_IMAGE_TAG" "${COREX_IMAGE_REGISTRY:-}"
    fi
    if [ "${1:-}" = "stack" ] && [ -n "${SWARM_API_IMAGE:-}" ]; then
        printf ' [api-image=%s]' "$SWARM_API_IMAGE"
    fi
    printf '\n'
} >>"${DOCKER_SHIM_LOG:?DOCKER_SHIM_LOG is not set}"

case "${1:-}" in
    info)
        # swarm_check_prerequisites parses this as the Swarm local node state.
        printf 'active\n'
        exit 0
        ;;
    manifest)
        if [ "${DOCKER_SHIM_MANIFEST_OK:-1}" = "1" ]; then
            printf '{"schemaVersion": 2}\n'
            exit 0
        fi
        printf 'no such manifest\n' >&2
        exit 1
        ;;
esac
exit 0
SHIM
    chmod +x "$shim_dir/docker"

    # Log curl invocations and simulate a healthy local API. Non-health curl
    # calls (notably the file:// source-archive download) delegate to the real
    # curl binary captured by run_installer_with_shim before PATH is shimmed.
    cat >"$shim_dir/curl" <<'SHIM'
#!/usr/bin/env bash
curl_log="${DOCKER_SHIM_LOG:?DOCKER_SHIM_LOG is not set}.curl"
{
    printf 'curl'
    printf ' %s' "$@"
    printf '\n'
} >>"$curl_log"

for arg in "$@"; do
    case "$arg" in
        https://127.0.0.1:8000/*)
            printf '{"status":"ok"}\n'
            exit 0
            ;;
    esac
done

exec "${COREX_REAL_CURL:?COREX_REAL_CURL is not set}" "$@"
SHIM
    chmod +x "$shim_dir/curl"
}

# Run install.sh as a child process with the shimmed PATH and fixture env.
# Returns the installer's exit code without triggering the caller's set -e.
run_installer_with_shim() {
    local shim_dir="$1" shim_log="$2" manifest_ok="$3"
    shift 3
    local saved_path="$PATH" rc real_curl
    real_curl=$(command -v curl) || fail "curl is required for installer shim tests"
    export COREX_REAL_CURL="$real_curl"
    export PATH="$shim_dir:$PATH"
    export DOCKER_SHIM_LOG="$shim_log" DOCKER_SHIM_MANIFEST_OK="$manifest_ok"
    env COREX_COMMIT="${COMMIT_OVERRIDE:-$TEST_COMMIT}" COREX_ARCHIVE_URL="file://$ARCHIVE" \
        "$REPO_ROOT/install.sh" "$@" && rc=0 || rc=$?
    export PATH="$saved_path"
    unset DOCKER_SHIM_LOG DOCKER_SHIM_MANIFEST_OK COREX_REAL_CURL
    return "$rc"
}

# The prebuilt image tag is the 12-char short SHA of the resolved commit.
TEST_SHORT_SHA=$(printf '%s' "$TEST_COMMIT" | cut -c1-12)

test_prebuilt_pulls_instead_of_building() {
    local install_dir="$TMP_ROOT/install-prebuilt" shim_dir="$TMP_ROOT/shim-prebuilt" \
        shim_log="$TMP_ROOT/shim-prebuilt.log" run_log="$TMP_ROOT/prebuilt-install.log" rc

    make_docker_shim "$shim_dir"
    : >"$shim_log"

    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        install --path "$install_dir" --target compose --skip-health-check \
        >"$run_log" 2>&1 && rc=0 || rc=$?

    if [ "$rc" -ne 0 ]; then
        cat "$run_log" >&2
        fail "prebuilt install run failed"
    fi

    grep -q 'Prebuilt images found for this commit' "$run_log" \
        || fail "prebuilt detection message missing"
    grep -q "manifest inspect ghcr.io/ne4u/corex-api:$TEST_SHORT_SHA" "$shim_log" \
        || fail "installer did not probe the prebuilt manifest for the commit tag"
    grep -q -E '^docker compose .* pull \[tag='"$TEST_SHORT_SHA"' registry=ghcr\.io/ne4u\]$' "$shim_log" \
        || fail "compose pull with pinned image env not found in shim log"
    if grep -q -E '^docker compose .* build' "$shim_log"; then
        fail "compose build ran even though prebuilt images were available"
    fi
}

test_health_check_uses_versioned_api_endpoint() {
    local install_dir="$TMP_ROOT/install-health-check" shim_dir="$TMP_ROOT/shim-health-check" \
        shim_log="$TMP_ROOT/shim-health-check.log" run_log="$TMP_ROOT/health-check-install.log" \
        curl_log rc

    make_docker_shim "$shim_dir"
    : >"$shim_log"

    # Deliberately do not pass --skip-health-check: the curl shim simulates the
    # API and records the exact URL the installer probes.
    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        install --path "$install_dir" --target compose \
        >"$run_log" 2>&1 && rc=0 || rc=$?

    if [ "$rc" -ne 0 ]; then
        cat "$run_log" >&2
        fail "health-check install run failed"
    fi

    curl_log="$shim_log.curl"
    assert_file "$curl_log"
    grep -q 'https://127\.0\.0\.1:8000/api/v1/health' "$curl_log" \
        || fail "installer did not probe the versioned API health endpoint"
    if grep -q 'https://127\.0\.0\.1:8000/health' "$curl_log"; then
        fail "installer probed the nonexistent unversioned /health endpoint"
    fi
    grep -q 'API is healthy\.' "$run_log" \
        || fail "installer did not report a successful API health check"
}

test_missing_prebuilt_falls_back_to_build() {
    local install_dir="$TMP_ROOT/install-fallback" shim_dir="$TMP_ROOT/shim-fallback" \
        shim_log="$TMP_ROOT/shim-fallback.log" run_log="$TMP_ROOT/fallback-install.log" rc

    make_docker_shim "$shim_dir"
    : >"$shim_log"

    run_installer_with_shim "$shim_dir" "$shim_log" 0 \
        install --path "$install_dir" --target compose --skip-health-check \
        >"$run_log" 2>&1 && rc=0 || rc=$?

    if [ "$rc" -ne 0 ]; then
        cat "$run_log" >&2
        fail "fallback install run failed"
    fi

    grep -q 'falling back to local build' "$run_log" \
        || fail "fallback message missing"
    grep -q -E '^docker compose .* build' "$shim_log" \
        || fail "compose build did not run in fallback mode"
}

test_build_local_forces_build() {
    local install_dir="$TMP_ROOT/install-build-local" shim_dir="$TMP_ROOT/shim-build-local" \
        shim_log="$TMP_ROOT/shim-build-local.log" run_log="$TMP_ROOT/build-local-install.log" rc

    make_docker_shim "$shim_dir"
    : >"$shim_log"

    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        install --path "$install_dir" --target compose --skip-health-check --build-local \
        >"$run_log" 2>&1 && rc=0 || rc=$?

    if [ "$rc" -ne 0 ]; then
        cat "$run_log" >&2
        fail "--build-local install run failed"
    fi

    grep -q -E '^docker compose .* build' "$shim_log" \
        || fail "compose build did not run with --build-local"
    if grep -q 'manifest inspect' "$shim_log"; then
        fail "prebuilt detection should be skipped entirely with --build-local"
    fi
}

test_swarm_prebuilt_deploys_ghcr_refs() {
    local install_dir="$TMP_ROOT/install-swarm-prebuilt" shim_dir="$TMP_ROOT/shim-swarm" \
        shim_log="$TMP_ROOT/shim-swarm.log" run_log="$TMP_ROOT/swarm-install.log" rc

    make_docker_shim "$shim_dir"
    : >"$shim_log"

    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        install --path "$install_dir" --target swarm --skip-health-check \
        >"$run_log" 2>&1 && rc=0 || rc=$?

    if [ "$rc" -ne 0 ]; then
        cat "$run_log" >&2
        fail "swarm prebuilt install run failed"
    fi

    grep -q 'Using prebuilt images' "$run_log" \
        || fail "swarm prebuilt message missing"
    grep -q "api-image=ghcr.io/ne4u/corex-api:$TEST_SHORT_SHA" "$shim_log" \
        || fail "swarm deploy did not use the prebuilt GHCR image ref"
    if grep -q -E '^docker build' "$shim_log"; then
        fail "swarm built images locally even though prebuilt images were available"
    fi
}

test_skip_build_pins_previous_commit_tag() {
    local install_dir="$TMP_ROOT/install-skip-build" shim_dir="$TMP_ROOT/shim-skip-build"         shim_log="$TMP_ROOT/shim-skip-build.log" run_log="$TMP_ROOT/skip-build-update.log" rc
    local new_commit="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

    make_docker_shim "$shim_dir"
    : >"$shim_log"

    # Initial install at TEST_COMMIT, then update to a different commit with
    # --skip-build. No images are built or pulled for the new commit, so the
    # compose invocations must pin the original commit's tag — those are the
    # only images guaranteed to exist locally.
    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        install --path "$install_dir" --target compose --skip-health-check \
        >"$TMP_ROOT/skip-build-install.log" 2>&1 && rc=0 || rc=$?
    [ "$rc" -eq 0 ] || { cat "$TMP_ROOT/skip-build-install.log" >&2; fail "initial install failed"; }

    : >"$shim_log"
    COMMIT_OVERRIDE="$new_commit" run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        update --path "$install_dir" --target compose --skip-health-check --skip-build \
        >"$run_log" 2>&1 && rc=0 || rc=$?
    unset COMMIT_OVERRIDE

    if [ "$rc" -ne 0 ]; then
        cat "$run_log" >&2
        fail "--skip-build update run failed"
    fi

    grep -q -E '^docker compose .* up .* \[tag='"$TEST_SHORT_SHA"' ' "$shim_log" \
        || fail "--skip-build update did not pin the previously deployed commit tag"
    if grep -q 'manifest inspect' "$shim_log"; then
        fail "prebuilt detection should not run with --skip-build"
    fi
}

make_archive
test_fresh_install
test_update_preserves_env
test_auto_detects_existing_install_as_update
test_upgrade_alias
test_missing_requirement_reports_os_package_command
test_legacy_env_migration
test_prebuilt_pulls_instead_of_building
test_health_check_uses_versioned_api_endpoint
test_missing_prebuilt_falls_back_to_build
test_build_local_forces_build
test_swarm_prebuilt_deploys_ghcr_refs
test_skip_build_pins_previous_commit_tag

printf 'install.sh structural tests passed\n'
