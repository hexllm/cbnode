#!/usr/bin/env bash
set -Eeuo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

APP_NAME="cbnode"
INSTALL_ROOT="/etc/cbnode"
BACKUP_DIR="${INSTALL_ROOT}/backups"
CONFIG_FILE="${INSTALL_ROOT}/config.yml"
CREDENTIALS_FILE="${INSTALL_ROOT}/credentials.env"
BINARY_PATH="/usr/local/bin/cbnode"
SERVICE_NAME="cbnode.service"
SERVICE_PATH="/etc/systemd/system/${SERVICE_NAME}"
INSTALLER_COPY_PATH="${INSTALL_ROOT}/install.sh"
DEFAULT_HEALTH_PORT=65530
DEFAULT_ACTION="install"
DEFAULT_RELEASE_VERSION="latest"
DEFAULT_DOWNLOAD_BASE="https://github.com/hexllm/cbnode/releases"
GITHUB_REPO="hexllm/cbnode"
GITHUB_API_BASE="https://api.github.com/repos/${GITHUB_REPO}"
HOST_LOCK_PATH="${CB_HOST_LOCK:-/run/cbnode-maintenance.lock}"

ACTION="${DEFAULT_ACTION}"
PANEL_URL=""
TOKEN=""
GH_TOKEN_ARG=""
GH_TOKEN_VALUE=""
MACHINE_ID=""
RELEASE_VERSION="${DEFAULT_RELEASE_VERSION}"
HEALTH_PORT="${DEFAULT_HEALTH_PORT}"
HEALTH_PORT_SET=0
HEALTH_ENABLED=1
RUNTIME_GOMEMLIMIT=""
RUNTIME_GOGC=""
BINARY_SOURCE=""
CBNODE_DOWNLOADED=0
REFRESH_BINARY_ONLY=0
PURGE=0
YES=0
ARCH=""
OS=""
DOWNLOAD_URL=""
TMP_DIR=""
BACKUP_PATH=""
BACKUP_READY=0
HAD_BINARY=0
HAD_CONFIG=0
HAD_CREDENTIALS=0
HAD_SERVICE=0
SERVICE_EXISTED=0
SERVICE_TOUCHED=0
CLEANUP_DONE=0

log_info()  { echo -e "${GREEN}[INFO]${NC} $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }
log_step()  { echo -e "${CYAN}[STEP]${NC} ${BOLD}$1${NC}"; }

cleanup_tmp() {
    if [ "$CLEANUP_DONE" -eq 1 ]; then
        return
    fi
    CLEANUP_DONE=1
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}

load_health_port_from_config() {
    local cfg_path="$1"
    if [ ! -f "$cfg_path" ]; then
        return
    fi
    local parsed
    parsed=$(grep -m1 -E '^[[:space:]]*health_port:' "$cfg_path" 2>/dev/null \
        | sed -E 's/^[^:]+:[[:space:]]*//' | tr -cd '0-9' || true)
    if [ -z "$parsed" ]; then
        # Config default is 0 (disabled) when the key is absent.
        HEALTH_ENABLED=0
        return
    fi
    if [ "$parsed" -ge 0 ] 2>/dev/null; then
        HEALTH_PORT="$parsed"
        if [ "$HEALTH_PORT" -eq 0 ]; then
            HEALTH_ENABLED=0
        else
            HEALTH_ENABLED=1
        fi
    fi
}

rollback_install() {
    log_warn "Rolling back installation"
    # A first install may already have written and started the unit. Stop and
    # disable this run's unit before restoring or deleting files so rollback
    # cannot leave a process running from a removed/replaced binary.
    if [ "$SERVICE_TOUCHED" -eq 1 ] && [ "$SERVICE_EXISTED" -eq 0 ]; then
        systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
        systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi
    # Only a fully staged backup (BACKUP_READY=1) may be used for restore.
    # Without it, never delete a file that existed before this install: the
    # original is still in place (or the backup did not finish, so removing it
    # would destroy the only copy). Cleanup is limited to files this run created.
    if [ -n "$BACKUP_PATH" ] && [ "$BACKUP_READY" -eq 1 ] && [ -d "$BACKUP_PATH" ]; then
        if [ -f "$BACKUP_PATH/cbnode" ]; then
            install -m 755 "$BACKUP_PATH/cbnode" "$BINARY_PATH"
        elif [ "$HAD_BINARY" -eq 0 ]; then
            rm -f "$BINARY_PATH"
        fi
        if [ -f "$BACKUP_PATH/config.yml" ]; then
            install -m 600 "$BACKUP_PATH/config.yml" "$CONFIG_FILE"
        elif [ "$HAD_CONFIG" -eq 0 ]; then
            rm -f "$CONFIG_FILE"
        fi
        if [ -f "$BACKUP_PATH/credentials.env" ]; then
            install -m 600 "$BACKUP_PATH/credentials.env" "$CREDENTIALS_FILE"
        elif [ "$HAD_CREDENTIALS" -eq 0 ]; then
            rm -f "$CREDENTIALS_FILE"
        fi
        if [ -f "$BACKUP_PATH/${SERVICE_NAME}" ]; then
            install -m 644 "$BACKUP_PATH/${SERVICE_NAME}" "$SERVICE_PATH"
        elif [ "$HAD_SERVICE" -eq 0 ]; then
            rm -f "$SERVICE_PATH"
        fi
    else
        if [ "$HAD_BINARY" -eq 0 ]; then rm -f "$BINARY_PATH"; fi
        if [ "$HAD_CONFIG" -eq 0 ]; then rm -f "$CONFIG_FILE"; fi
        if [ "$HAD_CREDENTIALS" -eq 0 ]; then rm -f "$CREDENTIALS_FILE"; fi
        if [ "$HAD_SERVICE" -eq 0 ]; then rm -f "$SERVICE_PATH"; fi
    fi
    load_health_port_from_config "$CONFIG_FILE"
    systemctl daemon-reload || true
    if [ "$SERVICE_EXISTED" -eq 1 ] || [ -f "$SERVICE_PATH" ]; then
        systemctl reset-failed "$SERVICE_NAME" >/dev/null 2>&1 || true
        systemctl restart "$SERVICE_NAME" >/dev/null 2>&1 || true
        if ! wait_for_health; then
            log_error "Rollback completed but restored service did not become healthy"
            show_recent_logs
            return 1
        fi
    else
        systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi
    if [ "$SERVICE_TOUCHED" -eq 1 ] && [ "$SERVICE_EXISTED" -eq 0 ] && systemctl is-active "$SERVICE_NAME" >/dev/null 2>&1; then
        log_warn "Rollback warning: ${SERVICE_NAME} is still active after cleanup"
    fi
    log_warn "Rollback complete"
}

on_error() {
    local exit_code=$?
    local line_no=${1:-unknown}
    if [ "$exit_code" -ne 0 ]; then
        log_error "Install failed at line ${line_no} (exit=${exit_code})"
        if [ -n "$BACKUP_PATH" ]; then
            rollback_install || true
        fi
    fi
    cleanup_tmp
    exit "$exit_code"
}
trap 'on_error $LINENO' ERR
trap cleanup_tmp EXIT

usage() {
    cat <<'HELP'

  cbnode Installer (single-machine Machine mode)

  ACTIONS:
    install      Install or update the binary and restart the service (default)
    uninstall    Remove the service and binary (config kept unless --purge)

  INSTALL OPTIONS:
    --panel, -a        Panel URL
    --machine-id       Machine ID (positive integer)
    --token, -t        Machine token (written to credentials.env as MACHINE_TOKEN)
    --version          Release version or latest (default: latest)
    --gh-token         Optional GitHub token to raise API rate limits
                       (falls back to GITHUB_TOKEN / GH_TOKEN env vars)
    --health-port      Local health port (default: 65530, use 0 to disable)
    --gomemlimit       Runtime GOMEMLIMIT value, e.g. 256MiB
    --gogc             Runtime GOGC value, e.g. 50
    --binary           Use a local cbnode binary path instead of downloading

  UNINSTALL OPTIONS:
    --purge            Also delete /etc/cbnode
    --yes, -y          Non-interactive confirmation for destructive operations

  Re-running install with --version vX.Y.Z and no --panel/--machine-id/--token
  keeps the existing /etc/cbnode/config.yml and only replaces the binary and
  restarts the service (useful for emergency rollback after losing access).

  NOTE: hexllm/cbnode is a public GitHub repository; no token is required to
  download release assets. Optionally pass --gh-token xxx (or export
  GITHUB_TOKEN / GH_TOKEN) to raise GitHub API rate limits.

  EXAMPLES (run as root, or prefix bash with sudo):
    bash install.sh --panel https://panel.example.com --machine-id 1 --token MACHINE_TOKEN --yes
    bash install.sh --version v1.2.3
    bash install.sh uninstall --purge --yes

HELP
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            install|uninstall)
                ACTION="$1"
                shift
                ;;
            --panel|-a)
                PANEL_URL="$2"
                shift 2
                ;;
            --token|-t)
                TOKEN="$2"
                shift 2
                ;;
            --machine-id)
                MACHINE_ID="$2"
                shift 2
                ;;
            --gh-token)
                GH_TOKEN_ARG="$2"
                shift 2
                ;;
            --version)
                RELEASE_VERSION="$2"
                shift 2
                ;;
            --health-port)
                HEALTH_PORT="$2"
                HEALTH_PORT_SET=1
                shift 2
                ;;
            --gomemlimit)
                RUNTIME_GOMEMLIMIT="$2"
                shift 2
                ;;
            --gogc)
                RUNTIME_GOGC="$2"
                shift 2
                ;;
            --binary)
                BINARY_SOURCE="$2"
                shift 2
                ;;
            --purge)
                PURGE=1
                shift
                ;;
            --yes|-y)
                YES=1
                shift
                ;;
            --help|-h)
                usage
                exit 0
                ;;
            *)
                log_error "Unknown argument: $1"
                usage
                exit 1
                ;;
        esac
    done

    case "$ACTION" in
        install|uninstall) ;;
        *)
            log_error "Unknown action: $ACTION"
            usage
            exit 1
            ;;
    esac
}

check_root() {
    if [ "$(id -u)" -ne 0 ]; then
        log_error "Please run as root or with sudo"
        exit 1
    fi
}

detect_arch() {
    local raw
    raw=$(uname -m)
    case "$raw" in
        x86_64|amd64) ARCH="amd64" ;;
        aarch64|arm64) ARCH="arm64" ;;
        *)
            log_error "Unsupported architecture: $raw"
            exit 1
            ;;
    esac
}

detect_os() {
    if [ -f /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        OS="${ID:-unknown}"
    else
        OS="unknown"
    fi
}

ensure_systemd() {
    if ! command -v systemctl >/dev/null 2>&1; then
        log_error "systemd is required for this installer"
        exit 1
    fi
    if [ ! -d /run/systemd/system ]; then
        log_error "This host does not appear to be running systemd"
        exit 1
    fi
}

# acquire_host_lock serializes this installer with in-process Agent Ops
# maintenance actions. FD 9 stays open for the rest of the script so the lock is
# held until exit. CB_HOST_LOCK overrides the default path for testing.
acquire_host_lock() {
    if ! command -v flock >/dev/null 2>&1; then
        log_error "flock is required to serialize host maintenance (install util-linux)"
        exit 1
    fi
    # The lock file lives in world-traversable /run; keep it root-only so a
    # local user cannot open the same inode and hold LOCK_EX to block all
    # maintenance (flock allows LOCK_EX on a read-only descriptor).
    if ! touch "$HOST_LOCK_PATH"; then
        log_error "Cannot create host maintenance lock: ${HOST_LOCK_PATH}"
        exit 1
    fi
    chmod 600 "$HOST_LOCK_PATH" 2>/dev/null || true
    if ! exec 9>"$HOST_LOCK_PATH"; then
        log_error "Cannot open host maintenance lock: ${HOST_LOCK_PATH}"
        exit 1
    fi
    if ! flock -n 9; then
        log_error "Another cbnode maintenance operation is running on this host (lock: ${HOST_LOCK_PATH})"
        exit 1
    fi
}

run_with_retry() {
    local attempts="$1"
    local delay="$2"
    shift 2
    local i=1
    while [ "$i" -le "$attempts" ]; do
        if "$@"; then
            return 0
        fi
        if [ "$i" -lt "$attempts" ]; then
            log_warn "Command failed, retrying in ${delay}s: $*"
            sleep "$delay"
        fi
        i=$((i + 1))
    done
    return 1
}

install_dependencies() {
    case "$OS" in
        ubuntu|debian)
            DEBIAN_FRONTEND=noninteractive run_with_retry 10 3 apt-get update -qq
            DEBIAN_FRONTEND=noninteractive run_with_retry 10 3 apt-get install -y -qq curl ca-certificates >/dev/null 2>&1
            ;;
        centos|rhel|rocky|almalinux|fedora)
            if command -v dnf >/dev/null 2>&1; then
                run_with_retry 5 3 dnf install -y -q curl ca-certificates >/dev/null 2>&1
            else
                run_with_retry 5 3 yum install -y -q curl ca-certificates >/dev/null 2>&1
            fi
            ;;
        *)
            log_warn "OS ${OS} is not in the official support set; continuing best-effort"
            ;;
    esac
}

ensure_dirs() {
    mkdir -p "$INSTALL_ROOT" "$BACKUP_DIR" "${INSTALL_ROOT}/certs"
    chmod 700 "$INSTALL_ROOT"
}

validate_positive_int() {
    local label="$1"
    local value="$2"
    if ! [[ "$value" =~ ^[0-9]+$ ]] || [ "$value" -le 0 ]; then
        log_error "${label} must be a positive integer, got: ${value}"
        exit 1
    fi
}

# validate_no_control_chars <label> <value>: reject newlines and other control
# characters before they are interpolated into YAML / credentials files.
validate_no_control_chars() {
    local label="$1"
    local value="$2"
    if [[ "$value" == *[[:cntrl:]]* ]]; then
        log_error "${label} must not contain newlines or control characters"
        exit 1
    fi
}

# yaml_escape <value>: escape a value for a YAML double-quoted scalar.
yaml_escape() {
    local value="$1"
    value="${value//\\/\\\\}"
    value="${value//\"/\\\"}"
    printf '%s' "$value"
}

validate_install_request() {
    validate_no_control_chars "Panel URL" "$PANEL_URL"
    validate_no_control_chars "Machine token" "$TOKEN"
    validate_no_control_chars "GOMEMLIMIT" "$RUNTIME_GOMEMLIMIT"

    # Emergency/rollback path: an existing flat config is enough when no
    # deployment arguments were supplied.
    if [ -z "$PANEL_URL" ] && [ -z "$MACHINE_ID" ] && [ -z "$TOKEN" ] && [ -f "$CONFIG_FILE" ]; then
        REFRESH_BINARY_ONLY=1
        load_health_port_from_config "$CONFIG_FILE"
        if [ "$HEALTH_PORT_SET" -eq 1 ]; then
            log_warn "--health-port is ignored when refreshing with the existing config"
        fi
    else
        if [ -z "$PANEL_URL" ]; then
            log_error "Panel URL is required (--panel/-a)"
            exit 1
        fi
        if [ -z "$MACHINE_ID" ]; then
            log_error "Machine ID is required (--machine-id)"
            exit 1
        fi
        if [ -z "$TOKEN" ]; then
            log_error "Machine token is required (--token/-t)"
            exit 1
        fi
        validate_positive_int "Machine ID" "$MACHINE_ID"
        if ! [[ "$HEALTH_PORT" =~ ^[0-9]+$ ]]; then
            log_error "health-port must be a non-negative integer"
            exit 1
        fi
        if [ "$HEALTH_PORT" -gt 65535 ]; then
            log_error "health-port must be between 0 and 65535"
            exit 1
        fi
        if [ "$HEALTH_PORT" -eq 0 ]; then
            HEALTH_ENABLED=0
        else
            HEALTH_ENABLED=1
        fi
    fi

    if [ -n "$RUNTIME_GOGC" ] && { ! [[ "$RUNTIME_GOGC" =~ ^[0-9]+$ ]] || [ "$RUNTIME_GOGC" -le 0 ]; }; then
        log_error "--gogc must be a positive integer"
        exit 1
    fi
}

select_binary_source() {
    # Only an explicit --binary uses a local file; anything else is downloaded
    # and SHA256-verified so a stale ./cbnode cannot be silently installed.
    if [ -n "$BINARY_SOURCE" ]; then
        if [ ! -f "$BINARY_SOURCE" ]; then
            log_error "Binary source not found: $BINARY_SOURCE"
            exit 1
        fi
        echo "$BINARY_SOURCE"
        return
    fi
    echo ""
}

resolve_download_url() {
    local artifact="$1"
    if [ "$RELEASE_VERSION" = "latest" ]; then
        DOWNLOAD_URL="${DEFAULT_DOWNLOAD_BASE}/latest/download/${artifact}"
    else
        DOWNLOAD_URL="${DEFAULT_DOWNLOAD_BASE}/download/${RELEASE_VERSION}/${artifact}"
    fi
}

# resolve_github_token picks an optional GitHub token (rate-limit headroom):
# --gh-token flag > GITHUB_TOKEN env > GH_TOKEN env.
resolve_github_token() {
    if [ -n "$GH_TOKEN_ARG" ]; then
        GH_TOKEN_VALUE="$GH_TOKEN_ARG"
    elif [ -n "${GITHUB_TOKEN:-}" ]; then
        GH_TOKEN_VALUE="$GITHUB_TOKEN"
    else
        GH_TOKEN_VALUE="${GH_TOKEN:-}"
    fi
}

# github_release_json <version>: fetch release metadata via the GitHub API.
github_release_json() {
    local version="$1" api_url
    if [ "$version" = "latest" ]; then
        api_url="${GITHUB_API_BASE}/releases/latest"
    else
        api_url="${GITHUB_API_BASE}/releases/tags/${version}"
    fi
    printf 'header = "Authorization: Bearer %s"\n' "$GH_TOKEN_VALUE" \
        | curl -fsSL --connect-timeout 15 --max-time 120 --config - \
            -H "Accept: application/vnd.github+json" \
            "$api_url"
}

# github_asset_id <release-json> <artifact-name>: extract the numeric asset id.
github_asset_id() {
    printf '%s' "$1" \
        | { grep -oE '"(id|name)"[[:space:]]*:[[:space:]]*("[^"]*"|[0-9]+)' || true; } \
        | awk -v want="$2" '
            /^"id"/   { id = $0; sub(/^"id"[[:space:]]*:[[:space:]]*/, "", id) }
            /^"name"/ {
                n = $0
                sub(/^"name"[[:space:]]*:[[:space:]]*"/, "", n)
                sub(/"$/, "", n)
                if (n == want && found == "") { found = id }
            }
            END { if (found != "") print found }
        '
}

# download_release_asset <artifact> <dest>: token-aware release download.
download_release_asset() {
    local artifact="$1" dest="$2"
    if [ -n "$GH_TOKEN_VALUE" ]; then
        local release_json asset_id
        if ! release_json=$(github_release_json "$RELEASE_VERSION"); then
            log_error "Failed to query release '${RELEASE_VERSION}' via GitHub API; check that GITHUB_TOKEN/GH_TOKEN/--gh-token is valid for ${GITHUB_REPO} and the release exists"
            exit 1
        fi
        asset_id=$(github_asset_id "$release_json" "$artifact")
        if [ -z "$asset_id" ]; then
            log_error "Asset '${artifact}' not found in release '${RELEASE_VERSION}'"
            exit 1
        fi
        log_step "Downloading ${artifact} via GitHub API (asset ${asset_id})"
        if ! printf 'header = "Authorization: Bearer %s"\n' "$GH_TOKEN_VALUE" \
            | curl -fsSL --connect-timeout 15 --max-time 120 --config - \
                -H "Accept: application/octet-stream" \
                "${GITHUB_API_BASE}/releases/assets/${asset_id}" -o "$dest"; then
            log_error "Failed to download ${artifact} via GitHub API"
            exit 1
        fi
    else
        resolve_download_url "$artifact"
        log_step "Downloading ${artifact}: ${DOWNLOAD_URL}"
        local http_code
        http_code=$(curl -sSL --connect-timeout 15 --max-time 120 -w '%{http_code}' -o "$dest" "$DOWNLOAD_URL") || true
        if [ "$http_code" != "200" ]; then
            rm -f "$dest"
            case "$http_code" in
                401|403|404)
                    log_error "Download failed (HTTP ${http_code}). The release '${RELEASE_VERSION}' may not exist yet, or GitHub rate-limited this host; optionally set GITHUB_TOKEN/GH_TOKEN or pass --gh-token TOKEN"
                    ;;
                *)
                    log_error "Failed to download ${artifact} from ${DOWNLOAD_URL} (HTTP ${http_code})"
                    ;;
            esac
            exit 1
        fi
    fi
}

stage_binary() {
    local staged="$TMP_DIR/cbnode"
    local local_src
    local_src=$(select_binary_source)
    if [ -n "$local_src" ]; then
        log_step "Using local binary: ${local_src}"
        cp "$local_src" "$staged"
    else
        download_release_asset "cbnode-linux-${ARCH}" "$staged"
        CBNODE_DOWNLOADED=1
    fi
}

# verify_sha256 <artifact> <file>: compare the staged file's SHA256 against the
# matching entry in the downloaded checksums.txt (standard sha256sum format).
verify_sha256() {
    local artifact="$1" file="$2" expected actual
    expected=$(awk -v a="$artifact" '{ n=$2; sub(/^\*/,"",n); if (n==a) print $1 }' "$TMP_DIR/checksums.txt" | head -1)
    if [ -z "$expected" ]; then
        log_error "checksums.txt has no entry for ${artifact}"
        exit 1
    fi
    actual=$(sha256sum "$file" | awk '{print $1}')
    if [ "$actual" != "$expected" ]; then
        log_error "SHA256 mismatch for ${artifact}: got ${actual}, want ${expected}"
        exit 1
    fi
    log_info "Checksum OK: ${artifact}"
}

# verify_staged_binary enforces SHA256 verification for downloaded releases
# (local --binary sources are exempt), then chmod +x and runs a version smoke.
verify_staged_binary() {
    if [ "$CBNODE_DOWNLOADED" -eq 1 ]; then
        if ! command -v sha256sum >/dev/null 2>&1; then
            log_error "sha256sum is required to verify release checksums"
            exit 1
        fi
        log_step "Verifying release SHA256 checksum"
        download_release_asset "checksums.txt" "$TMP_DIR/checksums.txt"
        verify_sha256 "cbnode-linux-${ARCH}" "$TMP_DIR/cbnode"
    fi

    chmod +x "$TMP_DIR/cbnode"
    if ! "$TMP_DIR/cbnode" -v >/dev/null 2>&1; then
        log_error "Staged cbnode binary failed version check"
        exit 1
    fi
}

render_config() {
    {
        cat <<EOF_CONFIG
# cbnode single-machine Machine mode configuration
panel:
  url: "$(yaml_escape "$PANEL_URL")"
machine:
  machine_id: ${MACHINE_ID}
  token_env: MACHINE_TOKEN
kernel:
  type: singbox
  config_dir: ${INSTALL_ROOT}
  log_level: warn
log:
  level: info
  output: stdout
health_port: ${HEALTH_PORT}
EOF_CONFIG

        local want_runtime=0
        [ -n "$RUNTIME_GOMEMLIMIT" ] && want_runtime=1
        if [[ "$RUNTIME_GOGC" =~ ^[0-9]+$ ]] && [ "$RUNTIME_GOGC" -gt 0 ]; then
            want_runtime=1
        fi
        if [ "$want_runtime" -eq 1 ]; then
            echo "runtime:"
            if [ -n "$RUNTIME_GOMEMLIMIT" ]; then
                echo "  gomemlimit: \"$(yaml_escape "$RUNTIME_GOMEMLIMIT")\""
            fi
            if [[ "$RUNTIME_GOGC" =~ ^[0-9]+$ ]] && [ "$RUNTIME_GOGC" -gt 0 ]; then
                echo "  gogc: ${RUNTIME_GOGC}"
            fi
        fi
    } > "$TMP_DIR/config.yml"
}

render_credentials() {
    printf 'MACHINE_TOKEN=%s\n' "$TOKEN" > "$TMP_DIR/credentials.env"
    chmod 600 "$TMP_DIR/credentials.env"
}

render_service() {
    cat >"$TMP_DIR/${SERVICE_NAME}" <<EOF_UNIT
[Unit]
Description=cbnode (CloudBox machine node backend)
Documentation=https://github.com/hexllm/cbnode
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
WorkingDirectory=${INSTALL_ROOT}
EnvironmentFile=-${CREDENTIALS_FILE}
ExecStart=${BINARY_PATH} -c ${CONFIG_FILE}
Restart=always
RestartSec=3
LimitNOFILE=1048576
NoNewPrivileges=true
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF_UNIT
}

backup_existing_state() {
    # Record what existed BEFORE any copy so rollback can distinguish files this
    # install created from originals that must never be deleted.
    HAD_BINARY=0
    HAD_CONFIG=0
    HAD_CREDENTIALS=0
    HAD_SERVICE=0
    if [ -f "$BINARY_PATH" ]; then HAD_BINARY=1; fi
    if [ -f "$CONFIG_FILE" ]; then HAD_CONFIG=1; fi
    if [ -f "$CREDENTIALS_FILE" ]; then HAD_CREDENTIALS=1; fi
    if [ -f "$SERVICE_PATH" ]; then HAD_SERVICE=1; fi
    SERVICE_EXISTED="$HAD_SERVICE"

    BACKUP_READY=0
    local staging="${BACKUP_DIR}/.tmp-$$"
    rm -rf "$staging"
    mkdir -p "$staging"

    # Stage every copy first; mv into the final path only after all succeed so a
    # partial backup can never masquerade as a complete one.
    if [ "$HAD_BINARY" -eq 1 ]; then
        if ! cp "$BINARY_PATH" "$staging/cbnode"; then
            rm -rf "$staging"
            return 1
        fi
    fi
    if [ "$HAD_CONFIG" -eq 1 ]; then
        if ! cp "$CONFIG_FILE" "$staging/config.yml"; then
            rm -rf "$staging"
            return 1
        fi
    fi
    if [ "$HAD_CREDENTIALS" -eq 1 ]; then
        if ! cp "$CREDENTIALS_FILE" "$staging/credentials.env"; then
            rm -rf "$staging"
            return 1
        fi
    fi
    if [ "$HAD_SERVICE" -eq 1 ]; then
        if ! cp "$SERVICE_PATH" "$staging/${SERVICE_NAME}"; then
            rm -rf "$staging"
            return 1
        fi
    fi

    BACKUP_PATH="${BACKUP_DIR}/$(date +%Y%m%d-%H%M%S)"
    if [ -e "$BACKUP_PATH" ]; then
        BACKUP_PATH="${BACKUP_PATH}-$$"
    fi
    if ! mv "$staging" "$BACKUP_PATH"; then
        rm -rf "$staging"
        return 1
    fi
    BACKUP_READY=1
}

stop_existing_service() {
    if [ -f "$SERVICE_PATH" ] || systemctl is-active "$SERVICE_NAME" >/dev/null 2>&1; then
        systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi
}

install_staged_files() {
    # A binary-only refresh must keep the existing unit, credentials and
    # enablement state. Refuse when there is no unit to keep.
    if [ "$REFRESH_BINARY_ONLY" -eq 1 ] && [ ! -f "$SERVICE_PATH" ]; then
        log_error "binary refresh requires an installed unit: ${SERVICE_PATH}"
        return 1
    fi
    # From here on this run owns the unit/binary paths; a later failure must
    # stop what it started even on a first install.
    SERVICE_TOUCHED=1
    stop_existing_service
    install -m 755 "$TMP_DIR/cbnode" "$BINARY_PATH"
    if [ "$REFRESH_BINARY_ONLY" -eq 0 ]; then
        install -m 600 "$TMP_DIR/config.yml" "$CONFIG_FILE"
        install -m 600 "$TMP_DIR/credentials.env" "$CREDENTIALS_FILE"
    else
        log_info "Refreshing binary only; existing config and credentials kept"
    fi
    case "$0" in
        *install.sh)
            if [ -f "$0" ]; then
                install -m 755 "$0" "$INSTALLER_COPY_PATH"
            fi
            ;;
    esac
    if [ "$REFRESH_BINARY_ONLY" -eq 0 ]; then
        install -m 644 "$TMP_DIR/${SERVICE_NAME}" "$SERVICE_PATH"
    else
        log_info "Refreshing binary only; existing systemd unit kept"
    fi
    systemctl daemon-reload
    if [ "$REFRESH_BINARY_ONLY" -eq 0 ]; then
        systemctl enable "$SERVICE_NAME" > /dev/null 2>&1
    fi
}

wait_for_health() {
    if ! systemctl is-active "$SERVICE_NAME" >/dev/null 2>&1; then
        return 1
    fi
    if [ "$HEALTH_ENABLED" -eq 0 ]; then
        return 0
    fi
    local attempt=0
    local max_attempts=30
    while [ "$attempt" -lt "$max_attempts" ]; do
        if ! systemctl is-active "$SERVICE_NAME" >/dev/null 2>&1; then
            return 1
        fi
        if curl -fsS "http://127.0.0.1:${HEALTH_PORT}/healthz" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
        attempt=$((attempt + 1))
    done
    return 1
}

show_recent_logs() {
    if command -v journalctl >/dev/null 2>&1; then
        journalctl -u "$SERVICE_NAME" -n 30 --no-pager || true
    fi
}

# panel_inventory_is_json_object <file>: lightweight JSON-object shape check.
# Avoids a jq dependency: the first and last non-space characters must be
# '{' and '}'. This is deliberately conservative so an HTML challenge page or a
# non-object JSON array is rejected before looking for the "nodes" key.
panel_inventory_is_json_object() {
    local body="$1" first last
    [ -s "$body" ] || return 1
    first=$(LC_ALL=C awk '{
        line = $0
        gsub(/\r/, "", line)
        sub(/^[[:space:]]+/, "", line)
        if (line != "") { print substr(line, 1, 1); exit }
    }' "$body")
    last=$(LC_ALL=C awk '{
        line = $0
        gsub(/\r/, "", line)
        sub(/^[[:space:]]+/, "", line)
        sub(/[[:space:]]+$/, "", line)
        if (line != "") last = substr(line, length(line), 1)
    } END { print last }' "$body")
    [ "$first" = "{" ] && [ "$last" = "}" ]
}

# check_panel_inventory proves the panel accepted this machine's credentials by
# requesting the machine node inventory. /healthz only proves the local process
# is alive; it can return 200 before machine auth and inventory sync happen.
#
# Success requires a 2xx JSON object containing a "nodes" key; an empty array
# ({"nodes":[]}) is valid. Retries are limited to network errors and HTTP
# 5xx/429. Credential rejections (401/403/422) and malformed/challenge
# responses fail immediately.
check_panel_inventory() {
    if [ "${REFRESH_BINARY_ONLY:-0}" -eq 1 ]; then
        return 0
    fi
    if [ -z "${PANEL_URL:-}" ] || [ -z "${TOKEN:-}" ] || [ -z "${MACHINE_ID:-}" ]; then
        return 0
    fi
    if ! [[ "$MACHINE_ID" =~ ^[0-9]+$ ]] || [ "$MACHINE_ID" -le 0 ]; then
        log_error "Panel inventory check aborted: MACHINE_ID must be a positive integer"
        return 1
    fi

    local url="${PANEL_URL%/}/api/v2/server/machine/nodes"
    local max_attempts="${READY_MAX_ATTEMPTS:-15}"
    local interval="${READY_INTERVAL_SECONDS:-2}"
    local body http_code curl_rc attempt=1
    local last_error=""

    if ! [[ "$max_attempts" =~ ^[1-9][0-9]*$ ]]; then
        max_attempts=15
    fi
    if ! [[ "$interval" =~ ^[0-9]+$ ]]; then
        interval=2
    fi

    if ! body=$(mktemp); then
        log_error "Panel inventory check failed: cannot create temporary response file"
        return 1
    fi

    while [ "$attempt" -le "$max_attempts" ]; do
        http_code=""
        curl_rc=0
        # Feed the JSON body through stdin (--data-binary @-) so the machine
        # token never appears in the local process list. Do not print this
        # command; stderr is discarded so curl/panel errors cannot echo it.
        http_code=$(printf '{"token":"%s","machine_id":%s}' "$TOKEN" "$MACHINE_ID" | \
            curl -sS --max-time 10 -o "$body" -w '%{http_code}' \
                -X POST \
                -H 'Content-Type: application/json' \
                --data-binary @- \
                "$url" 2>/dev/null) || curl_rc=$?

        if [ "$curl_rc" -ne 0 ]; then
            last_error="network error (curl exit code ${curl_rc})"
        elif [ "$http_code" -ge 200 ] 2>/dev/null && [ "$http_code" -lt 300 ]; then
            if ! panel_inventory_is_json_object "$body"; then
                rm -f "$body"
                log_error "Panel inventory check failed: HTTP ${http_code} response body is not a JSON object (possible Cloudflare challenge/WAF page)"
                log_error "Check the panel address (${PANEL_URL}) and add a Cloudflare Bot Fight Mode / WAF skip rule for /api/v2/server/"
                return 1
            fi
            if ! grep -Eq '"nodes"[[:space:]]*:[[:space:]]*\[' "$body"; then
                rm -f "$body"
                log_error "Panel inventory check failed: HTTP ${http_code} JSON response has no \"nodes\" array (possible Cloudflare challenge/WAF rewrite)"
                log_error "Check the panel address (${PANEL_URL}) and add a Cloudflare Bot Fight Mode / WAF skip rule for /api/v2/server/"
                return 1
            fi
            rm -f "$body"
            log_info "Panel accepted machine credentials and returned the node inventory"
            return 0
        elif [ "$http_code" = "401" ] || [ "$http_code" = "403" ] || [ "$http_code" = "422" ]; then
            rm -f "$body"
            log_error "Panel inventory check failed: HTTP ${http_code} - panel rejected the machine credentials"
            log_error "Verify --token and --machine-id (${MACHINE_ID}); the panel must accept this machine before installation can succeed"
            return 1
        elif [ "$http_code" = "429" ] || { [ "$http_code" -ge 500 ] 2>/dev/null && [ "$http_code" -le 599 ]; }; then
            last_error="HTTP ${http_code}"
        else
            rm -f "$body"
            log_error "Panel inventory check failed: unexpected HTTP ${http_code} from ${url}"
            log_error "Check the panel address and that /api/v2/server/ is not blocked by a proxy or Cloudflare challenge"
            return 1
        fi

        if [ "$attempt" -lt "$max_attempts" ]; then
            log_warn "Panel inventory attempt ${attempt}/${max_attempts} failed (${last_error}); retrying in ${interval}s"
            sleep "$interval"
        fi
        attempt=$((attempt + 1))
    done

    rm -f "$body"
    log_error "Panel inventory check failed after ${max_attempts} attempts (${last_error}): panel unreachable"
    log_error "Check the panel address (${PANEL_URL}) and that the panel API is reachable at /api/v2/server/"
    return 1
}

start_service() {
    if systemctl is-enabled "$SERVICE_NAME" >/dev/null 2>&1; then
        systemctl restart "$SERVICE_NAME"
    else
        systemctl start "$SERVICE_NAME"
    fi
    if ! wait_for_health; then
        log_error "Service failed health check"
        show_recent_logs
        return 1
    fi
    # Liveness alone is not readiness: the panel may still reject this machine's
    # token or answer with a challenge page. Fail here so on_error rolls back.
    if ! check_panel_inventory; then
        log_error "Panel inventory probe failed after the service became healthy"
        show_recent_logs
        return 1
    fi
}

perform_install() {
    validate_install_request
    TMP_DIR=$(mktemp -d)
    ensure_dirs
    stage_binary
    verify_staged_binary
    if [ "$REFRESH_BINARY_ONLY" -eq 1 ]; then
        render_service
    else
        render_config
        render_credentials
        render_service
    fi
    backup_existing_state
    install_staged_files
    start_service

    log_info "Installation succeeded"
    log_info "Service: ${SERVICE_NAME}"
    log_info "Config: ${CONFIG_FILE}"
    log_info "Credentials: ${CREDENTIALS_FILE}"
    if [ "$HEALTH_ENABLED" -eq 1 ]; then
        log_info "Health: http://127.0.0.1:${HEALTH_PORT}/healthz"
    fi
}

confirm_uninstall() {
    if [ "$YES" -eq 1 ]; then
        return
    fi
    echo
    read -r -p "Proceed with uninstall? [y/N]: " answer
    if ! [[ "$answer" =~ ^[Yy]$ ]]; then
        log_warn "Uninstall cancelled"
        exit 0
    fi
}

perform_uninstall() {
    confirm_uninstall
    if [ -f "$SERVICE_PATH" ]; then
        systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
        systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
        rm -f "$SERVICE_PATH"
        systemctl daemon-reload || true
    fi
    rm -f "$BINARY_PATH"
    if [ "$PURGE" -eq 1 ]; then
        rm -rf "$INSTALL_ROOT"
        log_info "Removed ${INSTALL_ROOT}"
    else
        log_info "Config preserved under ${INSTALL_ROOT}"
    fi
    log_info "Uninstall complete"
}

main() {
    parse_args "$@"
    resolve_github_token

    check_root
    ensure_systemd
    acquire_host_lock

    case "$ACTION" in
        install)
            detect_arch
            detect_os
            install_dependencies
            perform_install
            ;;
        uninstall)
            # Uninstall must not run apt-get or any dependency install.
            perform_uninstall
            ;;
    esac
}

if [ "${CB_INSTALL_LIB_ONLY:-0}" != "1" ]; then
    main "$@"
fi
