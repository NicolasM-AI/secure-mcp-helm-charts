# Secure MCP Certs Helm Chart (`secure-mcp-certs`)

Dedicated PKI and TLS certificate chart for `secure-mcp` deployments where `tls.autoGenerate=false` (such as GitOps / Config Sync via `kustomization.yaml`).

Provisions the 6 Kubernetes TLS Secrets expected by `secure-mcp`:
- `secure-mcp-ca-tls`
- `secure-mcp-server-tls`
- `secure-mcp-rate-limit-cache-tls`
- `secure-mcp-observability-cache-tls`
- `secure-mcp-tools-db-tls`
- `secure-mcp-vault-tls`

## Usage

### Option 1: Direct Kubernetes TLS Secrets (`mode=secrets`, default — no `cert-manager` required)

```bash
helm upgrade --install secure-mcp-certs ./charts/secure-mcp-certs \
  --namespace mcp-prod \
  --create-namespace
```

Existing cluster Secrets are automatically preserved across `helm upgrade` via `lookup`, and annotated with `"helm.sh/resource-policy": keep` by default.

### Option 2: Automated Lifecycle with `cert-manager` (`mode=cert-manager`)

Requires `cert-manager` (`v1.x`) installed on the cluster (on **GKE Autopilot**, install `cert-manager` via Helm with `--set crds.enabled=true --set global.leaderElection.namespace=cert-manager` rather than static `cert-manager.yaml`):

```bash
helm upgrade --install secure-mcp-certs ./charts/secure-mcp-certs \
  --namespace mcp-prod \
  --create-namespace \
  --set mode=cert-manager
```
