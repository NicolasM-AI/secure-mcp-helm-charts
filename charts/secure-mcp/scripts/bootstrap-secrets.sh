#!/usr/bin/env bash
# One-shot bootstrap script for `secure-mcp` GitOps / Config Sync deployments (`kustomization.yaml`).
# Safely provisions in memory (zero clear-text files on disk):
#   1. The 4 pre-existing component credential Secrets (`mcp-obs-secret`, `mcp-rl-secret`,
#      `mcp-pg-secret`, `mcp-vault-secret`, plus optional `mcp-oauth-secret`).
#   2. The 6 TLS PKI Secrets (`secure-mcp-ca-tls` + 5 signed component TLS Secrets) via `generate-tls-certs.sh`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

NAMESPACE="mcp-prod"
RELEASE_NAME="secure-mcp"
TLS_METHOD="openssl"
DB_TYPE="postgres"
SKIP_TLS="false"
SKIP_AUTH="false"
WITH_OAUTH="false"
DRY_RUN="false"
OUTPUT_FILE=""
FORCE="false"

usage() {
  cat <<'EOF'
Usage:
  bootstrap-secrets.sh [options]

Options:
  --namespace, -n <ns>                  Target Kubernetes namespace (default: mcp-prod)
  --release <name>                      Target release fullname prefix (default: secure-mcp)
  --tls-method <openssl|helm|cert-manager>
                                        TLS provisioning method passed to generate-tls-certs.sh (default: openssl)
  --db-type <postgres|mongodb|redis>    Tools database type (default: postgres)
  --with-oauth                          Also create `mcp-oauth-secret` (`client-id` & `client-secret`)
  --skip-tls                            Only create credential Secrets; skip TLS certificate generation
  --skip-auth                           Only create TLS Secrets; skip credential Secret generation
  --dry-run                             Print rendered Secret manifests to stdout without applying
  --output, -o <path>                   Write rendered Secret manifests to <path> (mode 0600; implies --dry-run)
  --force                               Overwrite existing Secrets in the cluster
  --help, -h                            Show this help message

Optional Host Environment Variables (if unset, strong random 32-byte secrets are generated via openssl):
  MCP_OBSERVABILITY_CACHE_PASSWORD
  MCP_RATE_LIMIT_CACHE_PASSWORD
  MCP_POSTGRES_PASSWORD
  MCP_VAULT_ROOT_TOKEN
  MCP_OAUTH_CLIENT_ID
  MCP_OAUTH_CLIENT_SECRET
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --namespace|-n)
      NAMESPACE="$2"
      shift 2
      ;;
    --release)
      RELEASE_NAME="$2"
      shift 2
      ;;
    --tls-method)
      TLS_METHOD="$2"
      shift 2
      ;;
    --db-type)
      DB_TYPE="$2"
      shift 2
      ;;
    --with-oauth)
      WITH_OAUTH="true"
      shift
      ;;
    --skip-tls)
      SKIP_TLS="true"
      shift
      ;;
    --skip-auth)
      SKIP_AUTH="true"
      shift
      ;;
    --dry-run)
      DRY_RUN="true"
      shift
      ;;
    --output|-o)
      OUTPUT_FILE="$2"
      DRY_RUN="true"
      shift 2
      ;;
    --force)
      FORCE="true"
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "Error: Unknown argument '$1'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

random_secret() {
  openssl rand -base64 32 | tr -d '\r\n'
}

b64_inline() {
  printf '%s' "$1" | base64 | tr -d '\r\n'
}

TMP_DIR="$(mktemp -d)"
trap "rm -rf '$TMP_DIR'" EXIT
chmod 0700 "$TMP_DIR"
COMBINED_OUT="$TMP_DIR/bootstrap.yaml"
: > "$COMBINED_OUT"
chmod 0600 "$COMBINED_OUT"

append_auth_secret_1key() {
  local sec_name="$1"
  local key_name="$2"
  local raw_val="$3"

  if [[ "$DRY_RUN" != "true" && "$FORCE" != "true" ]]; then
    if kubectl -n "$NAMESPACE" get secret "$sec_name" >/dev/null 2>&1; then
      echo "Skipping existing credential Secret '${sec_name}' in namespace '${NAMESPACE}' (pass --force to overwrite)." >&2
      return 0
    fi
  fi

  local encoded
  encoded="$(b64_inline "$raw_val")"
  cat >> "$COMBINED_OUT" <<EOF
---
apiVersion: v1
kind: Secret
metadata:
  name: ${sec_name}
  namespace: ${NAMESPACE}
  labels:
    app.kubernetes.io/name: secure-mcp
    app.kubernetes.io/instance: ${RELEASE_NAME}
type: Opaque
data:
  ${key_name}: "${encoded}"
EOF
}

if [[ "$SKIP_AUTH" != "true" ]]; then
  OBS_PASS="${MCP_OBSERVABILITY_CACHE_PASSWORD:-$(random_secret)}"
  RL_PASS="${MCP_RATE_LIMIT_CACHE_PASSWORD:-$(random_secret)}"
  PG_PASS="${MCP_POSTGRES_PASSWORD:-$(random_secret)}"
  VAULT_TOK="${MCP_VAULT_ROOT_TOKEN:-$(random_secret)}"

  append_auth_secret_1key "mcp-obs-secret"   "observability-cache-password" "$OBS_PASS"
  append_auth_secret_1key "mcp-rl-secret"    "cache-password"               "$RL_PASS"
  append_auth_secret_1key "mcp-pg-secret"    "postgres-password"            "$PG_PASS"
  append_auth_secret_1key "mcp-vault-secret" "vault-token"                  "$VAULT_TOK"

  if [[ "$WITH_OAUTH" == "true" ]]; then
    if [[ "$DRY_RUN" == "true" || "$FORCE" == "true" ]] || ! kubectl -n "$NAMESPACE" get secret "mcp-oauth-secret" >/dev/null 2>&1; then
      CID_B64="$(b64_inline "${MCP_OAUTH_CLIENT_ID:-secure-mcp-client}")"
      CSEC_B64="$(b64_inline "${MCP_OAUTH_CLIENT_SECRET:-$(random_secret)}")"
      cat >> "$COMBINED_OUT" <<EOF
---
apiVersion: v1
kind: Secret
metadata:
  name: mcp-oauth-secret
  namespace: ${NAMESPACE}
  labels:
    app.kubernetes.io/name: secure-mcp
    app.kubernetes.io/instance: ${RELEASE_NAME}
type: Opaque
data:
  client-id: "${CID_B64}"
  client-secret: "${CSEC_B64}"
EOF
    else
      echo "Skipping existing credential Secret 'mcp-oauth-secret' in namespace '${NAMESPACE}'." >&2
    fi
  fi
fi

if [[ "$DRY_RUN" == "true" ]]; then
  if [[ "$SKIP_TLS" != "true" ]]; then
    TLS_ARGS=(
      --method "$TLS_METHOD"
      --namespace "$NAMESPACE"
      --release "$RELEASE_NAME"
      --db-type "$DB_TYPE"
      --dry-run
    )
    "${SCRIPT_DIR}/generate-tls-certs.sh" "${TLS_ARGS[@]}" >> "$COMBINED_OUT"
  fi

  if [[ -n "$OUTPUT_FILE" && "$OUTPUT_FILE" != "-" ]]; then
    install -m 0600 "$COMBINED_OUT" "$OUTPUT_FILE"
    echo "Wrote bootstrap manifests to $OUTPUT_FILE (mode 0600)." >&2
  else
    cat "$COMBINED_OUT"
  fi
else
  kubectl create namespace "$NAMESPACE" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  if [[ -s "$COMBINED_OUT" ]]; then
    kubectl apply -n "$NAMESPACE" -f "$COMBINED_OUT"
  fi
  if [[ "$SKIP_TLS" != "true" ]]; then
    TLS_ARGS=(
      --method "$TLS_METHOD"
      --namespace "$NAMESPACE"
      --release "$RELEASE_NAME"
      --db-type "$DB_TYPE"
    )
    if [[ "$FORCE" == "true" ]]; then
      TLS_ARGS+=(--force)
    fi
    "${SCRIPT_DIR}/generate-tls-certs.sh" "${TLS_ARGS[@]}"
  fi
fi
