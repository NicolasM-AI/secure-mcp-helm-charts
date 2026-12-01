#!/usr/bin/env bash
# Generates and applies (or renders) the Cluster CA and per-component TLS Secrets
# required by `secure-mcp` when `tls.autoGenerate=false` (e.g., GitOps / Config Sync).
#
# Supported methods:
#   --method openssl       (default) Generates X.509 CA + SAN leaf certs in a 0700 temp dir via openssl
#   --method helm          Renders TLS Secrets via the standalone `charts/secure-mcp-certs` Helm chart
#   --method cert-manager  Renders cert-manager.io/v1 Issuers & Certificates via `charts/secure-mcp-certs`
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
CERTS_CHART_DIR="${REPO_ROOT}/charts/secure-mcp-certs"

METHOD="openssl"
NAMESPACE="mcp-prod"
RELEASE_NAME="secure-mcp"
DB_TYPE="postgres"
CA_DAYS=3650
CERT_DAYS=365
DRY_RUN="false"
OUTPUT_FILE=""
FORCE="false"
INGRESS_HOSTS=("secure-mcp.local")
CUSTOM_HOSTS_SET="false"

usage() {
  cat <<'EOF'
Usage:
  generate-tls-certs.sh [options]

Options:
  --method <openssl|helm|cert-manager>  Certificate generation backend (default: openssl)
  --namespace, -n <ns>                  Target Kubernetes namespace (default: mcp-prod)
  --release <name>                      Target release fullname prefix (default: secure-mcp)
  --db-type <postgres|mongodb|redis>    Tools database type for DNS SANs (default: postgres)
  --ingress-host <hostname>             Server Ingress DNS SAN (repeatable; default: secure-mcp.local)
  --ca-days <days>                      CA certificate validity in days (default: 3650)
  --cert-days <days>                    Leaf certificate validity in days (default: 365)
  --dry-run                             Print rendered Kubernetes YAML to stdout instead of applying
  --output, -o <path>                   Write rendered Kubernetes YAML to <path> (implies --dry-run)
  --force                               Overwrite existing TLS Secrets in the cluster
  --help, -h                            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --method)
      METHOD="$2"
      shift 2
      ;;
    --namespace|-n)
      NAMESPACE="$2"
      shift 2
      ;;
    --release)
      RELEASE_NAME="$2"
      shift 2
      ;;
    --db-type)
      DB_TYPE="$2"
      shift 2
      ;;
    --ingress-host)
      if [[ "$CUSTOM_HOSTS_SET" == "false" ]]; then
        INGRESS_HOSTS=()
        CUSTOM_HOSTS_SET="true"
      fi
      INGRESS_HOSTS+=("$2")
      shift 2
      ;;
    --ca-days)
      CA_DAYS="$2"
      shift 2
      ;;
    --cert-days)
      CERT_DAYS="$2"
      shift 2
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

case "${DB_TYPE,,}" in
  postgres|postgre|postgresql)
    DB_TYPE_NORM="postgres"
    DB_SVC="${RELEASE_NAME}-tools-postgres"
    ;;
  mongodb|mongo)
    DB_TYPE_NORM="mongodb"
    DB_SVC="${RELEASE_NAME}-tools-mongodb"
    ;;
  redis)
    DB_TYPE_NORM="redis"
    DB_SVC="${RELEASE_NAME}-tools-redis"
    ;;
  *)
    echo "Error: Unsupported --db-type '$DB_TYPE' (expected postgres, mongodb, or redis)." >&2
    exit 1
    ;;
esac

emit_or_apply() {
  if [[ -n "$OUTPUT_FILE" && "$OUTPUT_FILE" != "-" ]]; then
    install -m 0600 /dev/null "$OUTPUT_FILE"
    cat > "$OUTPUT_FILE"
    echo "Wrote TLS manifests to $OUTPUT_FILE (mode 0600)." >&2
  elif [[ "$DRY_RUN" == "true" ]]; then
    cat
  else
    kubectl create namespace "$NAMESPACE" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
    kubectl apply -n "$NAMESPACE" -f -
  fi
}

render_via_helm() {
  local chart_mode="$1"
  if ! command -v helm >/dev/null 2>&1; then
    echo "Error: 'helm' CLI is required for --method ${METHOD}." >&2
    exit 1
  fi
  local helm_args=(
    template "${RELEASE_NAME}-certs" "$CERTS_CHART_DIR"
    --namespace "$NAMESPACE"
    --set "targetFullname=${RELEASE_NAME}"
    --set "mode=${chart_mode}"
    --set "caValidityDays=${CA_DAYS}"
    --set "certValidityDays=${CERT_DAYS}"
    --set "components.toolsDatabase.type=${DB_TYPE_NORM}"
  )
  local idx=0
  for h in "${INGRESS_HOSTS[@]}"; do
    helm_args+=(--set "components.server.extraDnsNames[${idx}]=${h}")
    idx=$((idx + 1))
  done

  if [[ "$DRY_RUN" != "true" && "$FORCE" != "true" && "$chart_mode" == "secrets" ]]; then
    if kubectl -n "$NAMESPACE" get secret "${RELEASE_NAME}-ca-tls" >/dev/null 2>&1; then
      echo "Info: Using 'helm upgrade --install' to preserve existing TLS Secrets in namespace '${NAMESPACE}'." >&2
      kubectl create namespace "$NAMESPACE" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
      helm upgrade --install "${RELEASE_NAME}-certs" "$CERTS_CHART_DIR" \
        --namespace "$NAMESPACE" \
        --set "targetFullname=${RELEASE_NAME}" \
        --set "mode=secrets" \
        --set "caValidityDays=${CA_DAYS}" \
        --set "certValidityDays=${CERT_DAYS}" \
        --set "components.toolsDatabase.type=${DB_TYPE_NORM}"
      return 0
    fi
  fi

  helm "${helm_args[@]}" | emit_or_apply
}

render_via_openssl() {
  if ! command -v openssl >/dev/null 2>&1; then
    echo "Error: 'openssl' CLI is required for --method openssl." >&2
    exit 1
  fi

  local tmp_dir
  tmp_dir="$(mktemp -d)"
  # Clean up ephemeral key material on exit
  trap "rm -rf '$tmp_dir'" EXIT
  chmod 0700 "$tmp_dir"

  local ca_sec="${RELEASE_NAME}-ca-tls"
  local have_cluster_ca="false"

  # Reuse existing Cluster CA from Kubernetes when applying incrementally without --force
  if [[ "$DRY_RUN" != "true" && "$FORCE" != "true" ]]; then
    if kubectl -n "$NAMESPACE" get secret "$ca_sec" >/dev/null 2>&1; then
      kubectl -n "$NAMESPACE" get secret "$ca_sec" -o jsonpath='{.data.ca\.crt}' | base64 -d > "$tmp_dir/ca.crt"
      kubectl -n "$NAMESPACE" get secret "$ca_sec" -o jsonpath='{.data.tls\.key}' | base64 -d > "$tmp_dir/ca.key"
      chmod 0600 "$tmp_dir/ca.key"
      have_cluster_ca="true"
    fi
  fi

  if [[ "$have_cluster_ca" != "true" ]]; then
    openssl req -x509 -newkey rsa:4096 -nodes -days "$CA_DAYS" -sha256 \
      -subj "/CN=${RELEASE_NAME}-cluster-ca" \
      -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -keyout "$tmp_dir/ca.key" -out "$tmp_dir/ca.crt" 2>/dev/null
    chmod 0600 "$tmp_dir/ca.key"
  fi

  local ca_b64 key_b64
  ca_b64="$(base64 < "$tmp_dir/ca.crt" | tr -d '\r\n')"
  key_b64="$(base64 < "$tmp_dir/ca.key" | tr -d '\r\n')"

  local manifest_out="$tmp_dir/manifests.yaml"
  : > "$manifest_out"
  chmod 0600 "$manifest_out"

  if [[ "$have_cluster_ca" != "true" ]]; then
    cat >> "$manifest_out" <<EOF
---
apiVersion: v1
kind: Secret
metadata:
  name: ${ca_sec}
  namespace: ${NAMESPACE}
  labels:
    app.kubernetes.io/name: secure-mcp
    app.kubernetes.io/instance: ${RELEASE_NAME}
    app.kubernetes.io/component: tls-ca
type: Opaque
data:
  ca.crt: "${ca_b64}"
  tls.crt: "${ca_b64}"
  tls.key: "${key_b64}"
EOF
  fi

  build_leaf_secret() {
    local sec_name="$1"
    local svc_name="$2"
    local component_label="$3"
    local include_combined="$4"
    shift 4
    local extra_hosts=("$@")

    if [[ "$DRY_RUN" != "true" && "$FORCE" != "true" ]]; then
      if kubectl -n "$NAMESPACE" get secret "$sec_name" >/dev/null 2>&1; then
        echo "Skipping existing TLS Secret '${sec_name}' in namespace '${NAMESPACE}' (pass --force to overwrite)." >&2
        return 0
      fi
    fi

    local san="DNS:${svc_name},DNS:${svc_name}.${NAMESPACE},DNS:${svc_name}.${NAMESPACE}.svc,DNS:${svc_name}.${NAMESPACE}.svc.cluster.local,DNS:localhost"
    for eh in "${extra_hosts[@]}"; do
      if [[ -n "$eh" ]]; then
        san="${san},DNS:${eh}"
      fi
    done
    san="${san},IP:127.0.0.1"

    cat > "$tmp_dir/${sec_name}.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=${san}
EOF

    openssl req -newkey rsa:2048 -nodes \
      -subj "/CN=${svc_name}" \
      -keyout "$tmp_dir/${sec_name}.key" \
      -out "$tmp_dir/${sec_name}.csr" 2>/dev/null

    openssl x509 -req -in "$tmp_dir/${sec_name}.csr" \
      -CA "$tmp_dir/ca.crt" -CAkey "$tmp_dir/ca.key" -CAcreateserial \
      -out "$tmp_dir/${sec_name}.crt" -days "$CERT_DAYS" -sha256 \
      -extfile "$tmp_dir/${sec_name}.ext" 2>/dev/null

    local leaf_crt_b64 leaf_key_b64
    leaf_crt_b64="$(base64 < "$tmp_dir/${sec_name}.crt" | tr -d '\r\n')"
    leaf_key_b64="$(base64 < "$tmp_dir/${sec_name}.key" | tr -d '\r\n')"

    cat >> "$manifest_out" <<EOF
---
apiVersion: v1
kind: Secret
metadata:
  name: ${sec_name}
  namespace: ${NAMESPACE}
  labels:
    app.kubernetes.io/name: secure-mcp
    app.kubernetes.io/instance: ${RELEASE_NAME}
    app.kubernetes.io/component: ${component_label}
type: kubernetes.io/tls
data:
  tls.crt: "${leaf_crt_b64}"
  tls.key: "${leaf_key_b64}"
  ca.crt: "${ca_b64}"
EOF

    if [[ "$include_combined" == "true" ]]; then
      local combined_b64
      combined_b64="$(cat "$tmp_dir/${sec_name}.crt" "$tmp_dir/${sec_name}.key" | base64 | tr -d '\r\n')"
      cat >> "$manifest_out" <<EOF
  combined.pem: "${combined_b64}"
EOF
    fi
  }

  build_leaf_secret "${RELEASE_NAME}-server-tls"              "${RELEASE_NAME}"                      "server"              "false" "${INGRESS_HOSTS[@]}"
  build_leaf_secret "${RELEASE_NAME}-rate-limit-cache-tls"    "${RELEASE_NAME}-rate-limit-cache"     "rate-limit-cache"    "false"
  build_leaf_secret "${RELEASE_NAME}-observability-cache-tls" "${RELEASE_NAME}-observability-cache"  "observability-cache" "false"
  build_leaf_secret "${RELEASE_NAME}-tools-db-tls"            "${DB_SVC}"                            "tools-db-tls"        "true"
  build_leaf_secret "${RELEASE_NAME}-vault-tls"               "${RELEASE_NAME}-vault"                "vault"               "false"

  if [[ -s "$manifest_out" ]]; then
    cat "$manifest_out" | emit_or_apply
  else
    echo "All TLS Secrets already exist in namespace '${NAMESPACE}'." >&2
  fi
}

case "${METHOD}" in
  openssl)
    render_via_openssl
    ;;
  helm)
    render_via_helm "secrets"
    ;;
  cert-manager)
    render_via_helm "cert-manager"
    ;;
  *)
    echo "Error: Invalid --method '$METHOD' (expected openssl, helm, or cert-manager)." >&2
    exit 1
    ;;
esac
