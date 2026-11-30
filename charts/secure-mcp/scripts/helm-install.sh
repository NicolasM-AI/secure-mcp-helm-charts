#!/usr/bin/env bash
# Zero-cleartext Helm installer / renderer for secure-mcp.
# Passes all passwords exclusively through:
#   1. A secure file (--secrets-file /path/to/secrets.yaml or --password-dir /path/to/dir)
#   2. Host environment variables (--from-env, streamed over stdin `-f -` so nothing hits disk or `ps` argv)
#   3. HashiCorp Vault (--from-vault <vault-url> [--vault-role <role>] [--vault-agent-inject])
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHART_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

ACTION="install"
RELEASE_NAME="secure-mcp"
NAMESPACE=""
SECRETS_FILE=""
PASSWORD_DIR=""
FROM_ENV="false"
VAULT_URL=""
VAULT_ROLE="secure-mcp"
VAULT_MOUNT="secret"
VAULT_AGENT_INJECT="false"
ALLOW_PERMISSIVE_FILE="false"
EXTRA_HELM_ARGS=()

usage() {
  cat <<'EOF'
Usage:
  helm-install.sh [options] [-- <extra helm flags>]

Modes (choose at least one):
  --secrets-file <path>      Restricted (0600) YAML values file containing credentials
  --password-dir <dir>       Directory of individual secret files passed via `helm --set-file`
  --from-env                 Read credentials from host MCP_* environment variables via stdin (`-f -`)
  --from-vault <vault-url>   Resolve credentials from HashiCorp Vault (zero K8s password Secrets)

Vault Options:
  --vault-role <role>        Vault Kubernetes auth role (default: secure-mcp)
  --vault-mount <mount>      Vault KV mount path (default: secret)
  --vault-agent-inject       Use Vault Agent Injector annotations instead of initContainer

General Options:
  --release <name>           Helm release name (default: secure-mcp)
  --namespace, -n <ns>       Kubernetes namespace
  --template                 Render manifests with `helm template` instead of `helm upgrade --install`
  --allow-permissive-file    Skip 0600/0400 permission check on --secrets-file
  --help, -h                 Show this help message

Supported Host Environment Variables (--from-env):
  MCP_OBSERVABILITY_CACHE_PASSWORD
  MCP_RATE_LIMIT_CACHE_PASSWORD
  MCP_POSTGRES_PASSWORD
  MCP_MONGODB_ROOT_PASSWORD
  MCP_TOOLS_REDIS_PASSWORD
  MCP_VAULT_ROOT_TOKEN
  MCP_OAUTH_CLIENT_ID
  MCP_OAUTH_CLIENT_SECRET
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --release)
      RELEASE_NAME="$2"
      shift 2
      ;;
    --namespace|-n)
      NAMESPACE="$2"
      shift 2
      ;;
    --secrets-file)
      SECRETS_FILE="$2"
      shift 2
      ;;
    --password-dir)
      PASSWORD_DIR="$2"
      shift 2
      ;;
    --from-env)
      FROM_ENV="true"
      shift
      ;;
    --from-vault)
      VAULT_URL="$2"
      shift 2
      ;;
    --vault-role)
      VAULT_ROLE="$2"
      shift 2
      ;;
    --vault-mount)
      VAULT_MOUNT="$2"
      shift 2
      ;;
    --vault-agent-inject)
      VAULT_AGENT_INJECT="true"
      shift
      ;;
    --template)
      ACTION="template"
      shift
      ;;
    --allow-permissive-file)
      ALLOW_PERMISSIVE_FILE="true"
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    --)
      shift
      EXTRA_HELM_ARGS+=("$@")
      break
      ;;
    *)
      EXTRA_HELM_ARGS+=("$1")
      shift
      ;;
  esac
done

# Guard against accidental clear-text --set / --set-string password arguments
for ((i = 0; i < ${#EXTRA_HELM_ARGS[@]}; i++)); do
  arg="${EXTRA_HELM_ARGS[$i]}"
  val=""
  if [[ "$arg" == "--set" || "$arg" == "--set-string" || "$arg" == "--set-literal" ]]; then
    if (( i + 1 < ${#EXTRA_HELM_ARGS[@]} )); then
      val="${EXTRA_HELM_ARGS[$((i + 1))]}"
    fi
  elif [[ "$arg" == --set=* || "$arg" == --set-string=* || "$arg" == --set-literal=* ]]; then
    val="${arg#*=}"
  fi
  if [[ -n "$val" ]] && [[ "$val" =~ (password|Password|rootToken|clientSecret|FileContent)= ]]; then
    echo "Error: Clear-text secret argument detected in '$arg $val'." >&2
    echo "Pass secrets only via --secrets-file, --password-dir (--set-file), --from-env, or --from-vault." >&2
    exit 1
  fi
done

if [[ -z "$SECRETS_FILE" && -z "$PASSWORD_DIR" && "$FROM_ENV" != "true" && -z "$VAULT_URL" ]]; then
  echo "Error: Must specify at least one credential source (--secrets-file, --password-dir, --from-env, or --from-vault)." >&2
  usage >&2
  exit 1
fi

HELM_CMD=(helm)
if [[ "$ACTION" == "template" ]]; then
  HELM_CMD+=(template "$RELEASE_NAME" "$CHART_DIR")
else
  HELM_CMD+=(upgrade --install "$RELEASE_NAME" "$CHART_DIR")
fi

if [[ -n "$NAMESPACE" ]]; then
  HELM_CMD+=(--namespace "$NAMESPACE")
fi

if [[ -n "$SECRETS_FILE" ]]; then
  if [[ ! -f "$SECRETS_FILE" ]]; then
    echo "Error: Secrets file not found: $SECRETS_FILE" >&2
    exit 1
  fi
  if [[ "$ALLOW_PERMISSIVE_FILE" != "true" ]]; then
    perms="$(stat -c '%a' "$SECRETS_FILE" 2>/dev/null || stat -f '%Lp' "$SECRETS_FILE")"
    group_other="${perms: -2}"
    if [[ "$group_other" != "00" ]]; then
      echo "Error: Secrets file '$SECRETS_FILE' has overly permissive mode ($perms); expected 0600 or 0400." >&2
      exit 1
    fi
  fi
  HELM_CMD+=(-f "$SECRETS_FILE")
fi

if [[ -n "$PASSWORD_DIR" ]]; then
  if [[ ! -d "$PASSWORD_DIR" ]]; then
    echo "Error: Password directory not found: $PASSWORD_DIR" >&2
    exit 1
  fi
  declare -A FILE_KEYS=(
    ["observability-cache-password"]="credentials.files.observabilityCachePassword"
    ["rate-limit-cache-password"]="credentials.files.rateLimitCachePassword"
    ["postgres-password"]="credentials.files.postgresPassword"
    ["mongodb-root-password"]="credentials.files.mongodbRootPassword"
    ["tools-redis-password"]="credentials.files.toolsRedisPassword"
    ["vault-root-token"]="credentials.files.vaultRootToken"
    ["oauth-client-id"]="credentials.files.oauthClientId"
    ["oauth-client-secret"]="credentials.files.oauthClientSecret"
  )
  for fname in "${!FILE_KEYS[@]}"; do
    if [[ -f "${PASSWORD_DIR}/${fname}" ]]; then
      HELM_CMD+=(--set-file "${FILE_KEYS[$fname]}=${PASSWORD_DIR}/${fname}")
    fi
  done
fi

if [[ -n "$VAULT_URL" ]]; then
  HELM_CMD+=(
    --set "vault.enabled=false"
    --set "credentials.source=vault"
    --set "credentials.vault.enabled=true"
    --set "credentials.vault.address=${VAULT_URL}"
    --set "credentials.vault.role=${VAULT_ROLE}"
    --set "credentials.vault.mountPoint=${VAULT_MOUNT}"
    --set "credentials.vault.agentInject=${VAULT_AGENT_INJECT}"
    --set "credentials.vault.secrets.observabilityCachePassword=${MCP_VAULT_OBSERVABILITY_SECRET:-secure-mcp/observability-cache#password}"
    --set "credentials.vault.secrets.rateLimitCachePassword=${MCP_VAULT_RATELIMIT_SECRET:-secure-mcp/rate-limit-cache#password}"
    --set "credentials.vault.secrets.postgresPassword=${MCP_VAULT_POSTGRES_SECRET:-secure-mcp/postgres#password}"
    --set "credentials.vault.secrets.mongodbRootPassword=${MCP_VAULT_MONGODB_SECRET:-secure-mcp/mongodb#password}"
    --set "credentials.vault.secrets.toolsRedisPassword=${MCP_VAULT_TOOLS_REDIS_SECRET:-secure-mcp/tools-redis#password}"
  )
  if [[ -n "${MCP_VAULT_OAUTH_CLIENT_ID_SECRET:-}" ]]; then
    HELM_CMD+=(--set "credentials.vault.secrets.oauthClientId=${MCP_VAULT_OAUTH_CLIENT_ID_SECRET}")
  fi
  if [[ -n "${MCP_VAULT_OAUTH_CLIENT_SECRET_SECRET:-}" ]]; then
    HELM_CMD+=(--set "credentials.vault.secrets.oauthClientSecret=${MCP_VAULT_OAUTH_CLIENT_SECRET_SECRET}")
  fi
fi

if [[ ${#EXTRA_HELM_ARGS[@]} -gt 0 ]]; then
  HELM_CMD+=("${EXTRA_HELM_ARGS[@]}")
fi

if [[ "$FROM_ENV" == "true" ]]; then
  python3 -c '
import json, os, sys
mapping = {
    "oauthClientId": "MCP_OAUTH_CLIENT_ID",
    "oauthClientSecret": "MCP_OAUTH_CLIENT_SECRET",
    "observabilityCachePassword": "MCP_OBSERVABILITY_CACHE_PASSWORD",
    "rateLimitCachePassword": "MCP_RATE_LIMIT_CACHE_PASSWORD",
    "postgresPassword": "MCP_POSTGRES_PASSWORD",
    "mongodbRootPassword": "MCP_MONGODB_ROOT_PASSWORD",
    "toolsRedisPassword": "MCP_TOOLS_REDIS_PASSWORD",
    "vaultRootToken": "MCP_VAULT_ROOT_TOKEN",
}
files = {k: os.environ[env] for k, env in mapping.items() if os.environ.get(env)}
sys.stdout.write(json.dumps({"credentials": {"files": files}}))
' | "${HELM_CMD[@]}" -f -
else
  "${HELM_CMD[@]}"
fi
