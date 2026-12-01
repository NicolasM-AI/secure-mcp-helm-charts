# Secure MCP Helm Chart

Helm chart for deploying the **Secure MCP — Universal API Proxy & Tool Registry** server on Kubernetes with **zero clear-text passwords** and **end-to-end TLS 1.2+ / HTTPS encryption** across all components:

1. **Zero-Cleartext Credential Enforcement (`credentials.*`)**: No password, token, or client secret is stored in clear text in `values.yaml`, ConfigMaps, pod specs, or `stringData`. All credentials **must** be supplied at install time via:
   - **Secure files**: `helm install --set-file credentials.files.<key>=/path/to/file`, `helm install -f /secure/secrets.yaml` (`chmod 0600`), `./charts/secure-mcp/scripts/helm-install.sh --secrets-file` / `--password-dir`, or container-mounted secret files (`credentials.filePaths.*` / `*.auth.*File`).
   - **Environment variables**: Pod environment variable names (`credentials.env.*` / `*.auth.*Env`, injected via `existingSecret` or `extraEnvFrom`), or host environment variables streamed securely over `stdin` (`-f -`) via `./charts/secure-mcp/scripts/helm-install.sh --from-env`.
   - **HashiCorp Vault**: `credentials.vault.enabled=true` (supports both **Vault Agent Injector** `/vault/secrets/*` annotations and **agentless Vault initContainers** writing strictly to RAM `emptyDir: { medium: Memory }` `/run/mcp-secrets/*`, with zero Kubernetes password `Secret`s).
2. **End-to-End TLS / HTTPS (`tls.enabled=true`)**: Automatically provisions a Cluster CA and signed X.509 certificates (with DNS & IP SANs) via `templates/tls.yaml` (or mounts your own `existingSecret`s) securing:
   - Clients / Ingress $\leftrightarrow$ `secure-mcp` Server (`HTTPS` + backend TLS re-encryption)
   - `secure-mcp` Server $\leftrightarrow$ Rate-Limiting Cache (`rediss://` / `valkeys://` + `ssl_ca_certs`)
   - `secure-mcp` Server $\leftrightarrow$ Separate Observability Cache (`rediss://` / `valkeys://` + `ssl_ca_certs`)
   - `secure-mcp` Server $\leftrightarrow$ Tools Database (PostgreSQL `sslmode=verify-full` + `hostssl`, MongoDB `requireTLS`, or Redis `--tls-port`)
   - `secure-mcp` Server $\leftrightarrow$ HashiCorp Vault (`https://` + `VAULT_CACERT`)
3. **Separate Observability Cache Pod (`observabilityCache`)**: Dedicated **Redis** (`redis:7.4-alpine`) or **Valkey** (`valkey/valkey:8.0-alpine`) StatefulSet + Service exclusively for observability telemetry (`OBSERVABILITY_REDIS_URL`).
4. **Rate-Limiting Cache Pod (`rateLimitCache`)**: **Redis** or **Valkey** distributed `throttled-py` cache for gateway rate limiting and throttling.
5. **Tools Database Pod (`toolsDatabase`)**: **PostgreSQL** (`pgvector/pgvector:pg17` with **`pgvector` enabled** by default), **MongoDB** (`mongo:8.0`), or **Redis** (`redis:7.4-alpine`) for `ToolRegistry` storage.
6. **Secret Manager Pod (`vault`)**: **HashiCorp Vault** (`hashicorp/vault:1.18`, in `dev` or persistent `standalone` mode) over HTTPS with zero-cleartext token references (`SECRET_MANAGER_KEY=VAULT_TOKEN`).

---

## Installing with Zero Clear-Text Passwords

### Option 1: Pass Credentials via Secure Files (`--set-file`, `-f`, or Mounted Files)

Using individual `0600` secret files with `helm install --set-file`:

```bash
helm install secure-mcp ./charts/secure-mcp \
  --set-file credentials.files.observabilityCachePassword=/etc/mcp-secrets/observability-cache-password \
  --set-file credentials.files.rateLimitCachePassword=/etc/mcp-secrets/rate-limit-cache-password \
  --set-file credentials.files.postgresPassword=/etc/mcp-secrets/postgres-password \
  --set-file credentials.files.vaultRootToken=/etc/mcp-secrets/vault-root-token \
  --set-file credentials.files.oauthClientId=/etc/mcp-secrets/oauth-client-id \
  --set-file credentials.files.oauthClientSecret=/etc/mcp-secrets/oauth-client-secret \
  --set server.apiBaseUrl="https://api.example.com" \
  --set server.tokenUrl="https://api.example.com/oauth2/token"
```

Or using a restricted (`chmod 0600`) YAML secrets file outside version control:

```bash
./charts/secure-mcp/scripts/helm-install.sh \
  --release secure-mcp \
  --namespace mcp-prod \
  --secrets-file /etc/mcp-secrets/secrets.yaml
```

Or referencing pre-mounted secret files inside containers (e.g., CSI Secret Store / Secret volume):

```bash
helm install secure-mcp ./charts/secure-mcp \
  --set credentials.source=file \
  --set credentials.filePaths.observabilityCachePassword=/run/secrets/obs-password \
  --set credentials.filePaths.rateLimitCachePassword=/run/secrets/ratelimit-password \
  --set credentials.filePaths.postgresPassword=/run/secrets/postgres-password \
  --set credentials.filePaths.vaultRootToken=/run/secrets/vault-token
```

### Option 2: Pass Credentials via Environment Variables

Stream host environment variables securely over `stdin` (`-f -`, never touching disk or exposing values in `ps` process arguments):

```bash
export MCP_OBSERVABILITY_CACHE_PASSWORD="..."
export MCP_RATE_LIMIT_CACHE_PASSWORD="..."
export MCP_POSTGRES_PASSWORD="..."
export MCP_VAULT_ROOT_TOKEN="..."
export MCP_OAUTH_CLIENT_ID="..."
export MCP_OAUTH_CLIENT_SECRET="..."

./charts/secure-mcp/scripts/helm-install.sh --from-env --release secure-mcp --namespace mcp-prod
```

Or reference in-pod environment variable names (populated via `existingSecret` or `extraEnvFrom`):

```bash
helm install secure-mcp ./charts/secure-mcp \
  --set credentials.source=env \
  --set credentials.env.observabilityCachePassword=OBS_CACHE_PASS \
  --set credentials.env.rateLimitCachePassword=RL_CACHE_PASS \
  --set credentials.env.postgresPassword=PG_SECRET_PASS \
  --set credentials.env.vaultRootToken=VAULT_ACCESS_TOKEN \
  --set-json 'server.extraEnvFrom=[{"secretRef":{"name":"mcp-env-secrets"}}]' \
  --set-json 'observabilityCache.extraEnvFrom=[{"secretRef":{"name":"mcp-env-secrets"}}]' \
  --set-json 'rateLimitCache.extraEnvFrom=[{"secretRef":{"name":"mcp-env-secrets"}}]' \
  --set-json 'toolsDatabase.postgres.extraEnvFrom=[{"secretRef":{"name":"mcp-env-secrets"}}]'
```

### Option 3: Pass Credentials via HashiCorp Vault

Resolve all passwords directly from HashiCorp Vault (either via an in-memory `/run/mcp-secrets/*` `fetch-vault-secrets` initContainer or via Vault Agent Injector annotations `--vault-agent-inject` at `/vault/secrets/*`, creating **zero** Kubernetes password `Secret`s):

```bash
helm install secure-mcp ./charts/secure-mcp \
  --set vault.enabled=false \
  --set credentials.source=vault \
  --set credentials.vault.enabled=true \
  --set credentials.vault.address="https://vault.corp.internal:8200" \
  --set credentials.vault.authMethod="kubernetes" \
  --set credentials.vault.role="secure-mcp" \
  --set credentials.vault.secrets.observabilityCachePassword="secure-mcp/observability-cache#password" \
  --set credentials.vault.secrets.rateLimitCachePassword="secure-mcp/rate-limit-cache#password" \
  --set credentials.vault.secrets.postgresPassword="secure-mcp/postgres#password" \
  --set credentials.vault.secrets.oauthClientId="secure-mcp/oauth#client_id" \
  --set credentials.vault.secrets.oauthClientSecret="secure-mcp/oauth#client_secret"
```

---

## Deploying on GKE with Config Delivery / Config Sync (`tls.autoGenerate=false`)

1. **Configure `gcloud` & fetch GKE cluster credentials:**
   ```bash
   gcloud config set project PROJECT_ID
   gcloud container clusters get-credentials CLUSTER_NAME --location=REGION --project=PROJECT_ID
   ```
2. **Install `cert-manager` (`v1.21.3`, GKE Autopilot & Standard compatible):**
   ```bash
   helm upgrade --install cert-manager oci://quay.io/jetstack/charts/cert-manager \
     --version v1.21.3 \
     --namespace cert-manager \
     --create-namespace \
     --set crds.enabled=true \
     --set global.leaderElection.namespace=cert-manager
   kubectl wait --for=condition=Available deployment --all -n cert-manager --timeout=120s
   ```
3. **Create and apply `app-secrets.yaml` in the target workload namespace (`mcp-prod`):**
   ```bash
   # Generates base64 credential Secrets + cert-manager Issuers/Certificates (chmod 0600, gitignored)
   ./charts/secure-mcp/scripts/bootstrap-secrets.sh \
     --namespace mcp-prod \
     --tls-method cert-manager \
     --output app-secrets.yaml

   kubectl create namespace mcp-prod --dry-run=client -o yaml | kubectl apply -f -
   kubectl apply -f app-secrets.yaml -n mcp-prod
   ```
4. **Create `git-creds` in `config-management-system` (for private Git access):**
   ```bash
   kubectl create namespace config-management-system --dry-run=client -o yaml | kubectl apply -f -
   kubectl create secret generic git-creds \
     --namespace=config-management-system \
     --from-literal=username=USERNAME \
     --from-literal=token=GITHUB_PAT
   ```
5. **Deploy the package with Config Delivery** (pointing to repository root `/` where [`kustomization.yaml`](../../kustomization.yaml) hydrates the chart):
   - Via **GKE Console** (**Kubernetes Engine $\rightarrow$ Config $\rightarrow$ Deploy package**, auth `Token` $\rightarrow$ `git-creds`), or
   - Via **Config Delivery CLI**: `gcloud container fleet packages create secure-mcp --source=fleet-package.yaml --location=REGION --project=PROJECT_ID --quiet`, or
   - Via **`RootSync`** (`configsync.gke.io/v1beta1`) in `config-management-system` referencing `secretRef.name: git-creds`.

   *(See [Mode 5 in `documentation.md`](../../documentation.md#mode-5-deploying-on-gke-with-config-delivery--config-sync) for full manifests and alternatives using `generate-tls-certs.sh` or `charts/secure-mcp-certs`.)*

---

## Packaging & Linting

```bash
helm lint ./charts/secure-mcp -f /etc/mcp-secrets/secrets.yaml
./charts/secure-mcp/scripts/helm-install.sh --from-vault https://vault.corp.internal:8200 --template
helm package ./charts/secure-mcp
```
