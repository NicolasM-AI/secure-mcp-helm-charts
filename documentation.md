# Secure MCP Helm Charts — Documentation

Comprehensive reference and operational guide for the **Secure MCP** Kubernetes Helm chart (`charts/secure-mcp`, chart version `0.1.0`, appVersion `0.1.0`).

The `secure-mcp` chart deploys the **Secure MCP — Universal API Proxy & Tool Registry** server alongside optional in-cluster backing services (Rate-Limiting Cache, dedicated Observability Cache, Tools Database with vector search, and HashiCorp Vault), enforcing **zero clear-text credentials** and **end-to-end TLS 1.2+ / HTTPS encryption** by default.

---

## Table of Contents

1. [Repository Structure](#1-repository-structure)
2. [Architecture & Topology](#2-architecture--topology)
3. [Prerequisites & Cluster Compatibility](#3-prerequisites--cluster-compatibility)
   - [3.1 Version & Core Cluster Requirements](#31-version--core-cluster-requirements)
   - [3.2 StorageClass Matrix by Cloud Provider & Local Environment](#32-storageclass-matrix-by-cloud-provider--local-environment)
   - [3.3 Ingress Controller Requirements & Routing](#33-ingress-controller-requirements--routing)
   - [3.4 Host Tooling](#34-host-tooling)
4. [Zero-Cleartext Credential Enforcement](#4-zero-cleartext-credential-enforcement)
5. [Installation & Credential Delivery Modes](#5-installation--credential-delivery-modes)
   - [Quick Start: Deploy in Under 2 Minutes](#quick-start-deploy-in-under-2-minutes)
   - [Using `scripts/helm-install.sh`](#using-scriptshelm-installsh)
   - [Mode 1: Secure Files (`--set-file`, `-f`, or Mounted Volumes)](#mode-1-secure-files---set-file--f-or-mounted-volumes)
   - [Mode 2: Environment Variables (`--from-env` or In-Pod Env Refs)](#mode-2-environment-variables---from-env-or-in-pod-env-refs)
   - [Mode 3: Pre-Existing Kubernetes Secrets](#mode-3-pre-existing-kubernetes-secrets)
   - [Mode 4: HashiCorp Vault (Zero Kubernetes Password Secrets)](#mode-4-hashicorp-vault-zero-kubernetes-password-secrets)
   - [Mode 5: Deploying on GKE with Config Delivery / Config Sync](#mode-5-deploying-on-gke-with-config-delivery--config-sync)
   - [Mode 6: Cluster-Specific Deployment Recipes (Kind/Minikube, GKE, EKS, AKS)](#mode-6-cluster-specific-deployment-recipes)
6. [End-to-End TLS / HTTPS & mTLS](#6-end-to-end-tls--https--mtls)
7. [Component Configuration Guide](#7-component-configuration-guide)
   - [Secure MCP Server (`server.*`)](#71-secure-mcp-server-server)
   - [Rate-Limiting Cache (`rateLimitCache.*`)](#72-rate-limiting-cache-ratelimitcache)
   - [Separate Observability Cache (`observability.*` & `observabilityCache.*`)](#73-separate-observability-cache-observability--observabilitycache)
   - [Tools Database (`toolsDatabase.*`)](#74-tools-database-toolsdatabase)
   - [HashiCorp Vault & Secret Manager (`vault.*` & `secretManager.*`)](#75-hashicorp-vault--secret-manager-vault--secretmanager)
   - [Networking, Autoscaling & High Availability](#76-networking-autoscaling--high-availability)
8. [Configuration Values Reference](#8-configuration-values-reference)
9. [Day-2 Operations, Linting & Troubleshooting](#9-day-2-operations-linting--troubleshooting)

---

## 1. Repository Structure

```text
secure-mcp-helm-charts/
├── documentation.md                        # Full chart documentation (this file)
├── kustomization.yaml                      # GitOps / GKE Config Sync Kustomize entrypoint
└── charts/
    ├── secure-mcp-certs/                   # Dedicated TLS PKI & cert-manager Helm chart
    │   ├── Chart.yaml
    │   ├── README.md
    │   ├── values.yaml
    │   ├── values.schema.json
    │   └── templates/
    │       ├── _helpers.tpl
    │       ├── secrets.yaml                # Direct Kubernetes TLS Secrets (mode=secrets)
    │       ├── cert-manager.yaml           # cert-manager Issuers & Certificates (mode=cert-manager)
    │       └── NOTES.txt
    └── secure-mcp/
        ├── Chart.yaml                      # Chart metadata (apiVersion v2, v0.1.0)
        ├── README.md                       # Quick-start guide
        ├── values.yaml                     # Default configuration (zero clear-text secrets)
        ├── values.schema.json              # JSON Schema validation for Helm values
        ├── scripts/
        │   ├── helm-install.sh             # Zero-cleartext installer & template helper
        │   ├── generate-tls-certs.sh       # TLS certificate generator (openssl, helm, or cert-manager)
        │   └── bootstrap-secrets.sh        # One-shot auth + TLS Secret bootstrapper for GitOps
        └── templates/
            ├── _helpers.tpl                # Naming, URL builders, credential resolvers & security guards
            ├── NOTES.txt                   # Post-install topology & connection summary (redacted URLs)
            ├── configmap.yaml              # Optional JSON configs & static tools.json
            ├── secret.yaml                 # Optional base64-encoded OAuth Secret (when using --set-file)
            ├── tls.yaml                    # Auto-generated Cluster CA & per-component TLS Secrets
            ├── cert-manager.yaml           # Optional cert-manager Issuers & Certificates
            ├── serviceaccount.yaml         # Dedicated Kubernetes ServiceAccount
            ├── deployment.yaml             # Secure MCP server Deployment & runtime secret resolver
            ├── service.yaml                # Secure MCP server Service
            ├── ingress.yaml                # Ingress with HTTPS backend re-encryption annotations
            ├── hpa.yaml                    # HorizontalPodAutoscaler (autoscaling/v2)
            ├── pdb.yaml                    # PodDisruptionBudget (policy/v1)
            ├── rate-limit-cache.yaml       # Redis / Valkey StatefulSet & Service for rate limiting
            ├── observability-cache.yaml    # Dedicated Redis / Valkey StatefulSet & Service for telemetry
            ├── tools-db-postgres.yaml      # PostgreSQL 17 + pgvector StatefulSet, Service & init SQL
            ├── tools-db-mongodb.yaml       # MongoDB 8.0 StatefulSet, Service & init JS
            ├── tools-db-redis.yaml         # Redis 7.4 StatefulSet, Service & postStart tool seeder
            └── vault.yaml                  # HashiCorp Vault 1.18 StatefulSet, Service & HCL ConfigMap
```

---

## 2. Architecture & Topology

By default, a single release deploys a self-contained, fully TLS-encrypted stack:

```mermaid
flowchart LR
    Client["MCP Client"] -->|"HTTPS (TLS 1.2+ / optional mTLS)"| Ingress["Ingress / Service (:8000)"]
    Ingress -->|"HTTPS"| Server["Secure MCP Server\n(Deployment)"]

    Server -->|"rediss:// or valkeys:// (:6379)"| RLCache["Rate-Limiting Cache\nRedis 7.4 / Valkey 8.0\n(StatefulSet)"]
    Server -->|"rediss:// or valkeys:// (:6379)"| ObsCache["Observability Cache\nRedis 7.4 / Valkey 8.0\n(StatefulSet)"]
    Server -->|"SSL verify-full (:5432)\nrequireTLS (:27017)\nrediss:// (:6379)"| ToolsDB["Tools Database\nPostgreSQL+pgvector / MongoDB / Redis\n(StatefulSet)"]
    Server -->|"https:// (:8200)"| Vault["HashiCorp Vault 1.18\nStandalone / Dev\n(StatefulSet)"]
```

### Startup & Runtime Flow

1. **Template-Time Security Validation**: Before any Kubernetes manifest is emitted, `_helpers.tpl` and `values.schema.json` verify that no clear-text password fields exist, all environment variable references are valid POSIX identifiers, connection strings contain no literal passwords, and every enabled stateful component has a valid credential source.
2. **Dependency Readiness (`wait-for-dependencies` initContainer)**: When `waitForDependencies.enabled=true` (default), a lightweight `busybox:1.37` initContainer waits for TCP readiness on all in-cluster backing services (`rate-limit-cache`, `observability-cache`, `toolsDatabase`, and `vault`) before starting the server container.
3. **Vault Secret Retrieval (Optional)**:
   - **Agentless mode (`credentials.vault.agentInject=false`, default)**: A `fetch-vault-secrets` initContainer authenticates to Vault (`kubernetes`, `approle`, or `token`) over HTTPS and writes secrets strictly to an in-memory tmpfs volume (`emptyDir: { medium: Memory }` mounted at `/run/mcp-secrets/*`) with `0444` permissions and `umask 0077`.
   - **Injector mode (`credentials.vault.agentInject=true`)**: Renders `vault.hashicorp.com/agent-inject-*` pod annotations so HashiCorp Vault Agent Sidecar renders secrets into `/vault/secrets/*`.
4. **Runtime Bootstrap, CA Trust Merging & Direct Virtualenv Execution**: Whenever `server.command` is not overridden, the server container executes a lightweight Python bootstrap before replacing PID 1 with `/app/.venv/bin/python server.py` via `os.execv` (bypassing `uv run server.py` PEP 723 isolated script resolution so all `pyproject.toml` dependencies are loaded offline):
   - Reads secret files (`*_FILE`) or indirect env var pointers (`*_ENV`) into process environment variables.
   - URL-encodes (`urllib.parse.quote`) and interpolates `$(ENV_VAR)` placeholders (as well as kubelet-expanded credentials) inside `RATE_LIMIT_CACHE_URL`, `OBSERVABILITY_REDIS_URL`, `POSTGRES_DSN`, `MONGO_URI`, and `REDIS_URL` so special characters (`/`, `+`, `=`, `@`, `:`, `#`) in passwords never break DSN/URI parsing.
   - Merges the Cluster CA (and any custom Vault CA) with system Root CAs into `/tmp/secure-mcp-ca-bundle.crt` so both internal TLS services and public HTTPS endpoints verify cleanly, while preserving strict Cluster-CA client verification when `tls.clientAuth=true`.
   - Verifies backing database readiness (`postgres` table existence, `mongodb` ping, or `redis` ping) when `waitForDependencies.enabled=true` before starting `server.py`.

---

## 3. Prerequisites & Cluster Compatibility

### 3.1 Version & Core Cluster Requirements

- **Kubernetes**: `1.23+` (compatible with `1.23` through `1.32+`). The chart utilizes modern API versions:
  - `apps/v1` (`Deployment`, `StatefulSet`)
  - `networking.k8s.io/v1` (`Ingress`)
  - `autoscaling/v2` (`HorizontalPodAutoscaler`)
  - `policy/v1` (`PodDisruptionBudget`)
- **Helm**: `3.8+` or `4.x`.
- **RBAC**: Standard cluster permissions to create ServiceAccounts, ConfigMaps, Secrets, Services, Deployments, and StatefulSets in the target namespace.
- **Pod Security Standards (PSS)**: Workloads are configured to comply with the **Restricted** Pod Security Standard where feasible:
  - Non-root user (`runAsUser: 10001`, `runAsGroup: 10001`, `fsGroup: 10001`).
  - Read-only root filesystem where supported.
  - Dropped Linux capabilities (`drop: ["ALL"]`).

### 3.2 StorageClass Matrix by Cloud Provider & Local Environment

Deploying stateful components (`toolsDatabase.postgres`, `toolsDatabase.mongodb`, `toolsDatabase.redis`, or `vault` in `standalone` mode) requires a Kubernetes `StorageClass` capable of provisioning `ReadWriteOnce` persistent volumes:

| Cluster Environment | Default StorageClass | Storage Notes & Action Items |
| :--- | :--- | :--- |
| **Local (Kind)** | `standard` (rancher.io/local-path) | Works out of the box. No configuration needed. |
| **Local (Minikube)** | `standard` (k8s.io/minikube-hostpath) | Works out of the box with standard addon `storage-provisioner`. |
| **Local (k3s / k3d)** | `local-path` | Enabled by default via Rancher Local Path Provisioner. |
| **Google Cloud GKE (Standard)** | `standard-rwo` (Compute Engine persistent disk) | Configured by default. |
| **Google Cloud GKE (Autopilot)** | `standard-rwo` | Configured by default. Resource requests/limits are automatically scaled to meet Autopilot minimums. |
| **Amazon Web Services (EKS)** | `gp2` or `gp3` | **Requires AWS EBS CSI Driver**: AWS EKS does not bundle an in-tree provisioner in modern versions (`1.23+`). Install the `aws-ebs-csi-driver` add-on before installing persistent stateful workloads. |
| **Microsoft Azure (AKS)** | `managed-csi` or `default` | Configured by default via Azure Disk CSI driver. |
| **Custom / Bare Metal** | Explicit `storageClass` | Set `toolsDatabase.postgres.persistence.storageClass`, `rateLimitCache.persistence.storageClass`, and `vault.persistence.storageClass` to your storage class name (e.g. `nfs-client`, `longhorn`, `ceph-rbd`). |

### 3.3 Ingress Controller Requirements & Routing

When exposing Secure MCP externally via `ingress.enabled=true`:

- **NGINX Ingress Controller (`ingressClassName: "nginx"`)**:
  - The chart automatically injects `nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"` when `tls.enabled=true`.
  - Supports streaming HTTP (`server.transport="streamable-http"`) and SSE (`server.transport="sse"`). Disable proxy buffering for streaming:
    ```yaml
    ingress:
      annotations:
        nginx.ingress.kubernetes.io/proxy-buffering: "off"
        nginx.ingress.kubernetes.io/proxy-read-timeout: "3600"
    ```
- **Traefik Ingress Controller (`ingressClassName: "traefik"`)**:
  - The chart automatically injects `traefik.ingress.kubernetes.io/service.serversscheme: "https"`.
- **GKE Managed Ingress (`ingressClassName: "gce"`)**:
  - Requires a `FrontendConfig` or `BackendConfig` to configure backend HTTPS protocol checks (`cloud.google.com/backend-config`).
- **AWS Load Balancer Controller (`ingressClassName: "alb"`)**:
  - Requires `alb.ingress.kubernetes.io/backend-protocol: "HTTPS"`.

### 3.4 Host Tooling

- **Required**: `kubectl`, `helm` (`v3.8+`), and standard shell utilities (`bash`, `openssl`).
- **Optional**:
  - `python3` with standard library (`urllib.parse`, `json`) when using `./charts/secure-mcp/scripts/helm-install.sh --from-env`.
  - `cert-manager` (`v1.x`) if automating TLS certificate issuance via `cert-manager.io/v1`. On **GKE Autopilot**, install `cert-manager` via Helm setting `global.leaderElection.namespace=cert-manager`.
  - HashiCorp Vault Agent Injector webhook installed in the cluster if setting `credentials.vault.agentInject=true`.

---

## 4. Zero-Cleartext Credential Enforcement

`secure-mcp` enforces a strict **Zero-Cleartext Policy** across four layers:

1. **No Default Passwords**: `values.yaml` contains zero fallback passwords or tokens. Deploying an authenticated component without supplying a credential fails immediately at `helm template` / `helm install` time with actionable remediation instructions.
2. **Forbidden Clear-Text Value Keys**: Setting any of the following keys causes `secure-mcp.validateNoCleartextPasswords` to abort rendering:
   - `server.oauth.clientSecret`
   - `observabilityCache.auth.password`
   - `rateLimitCache.auth.password`
   - `toolsDatabase.postgres.auth.password`
   - `toolsDatabase.mongodb.auth.rootPassword`
   - `toolsDatabase.redis.auth.password`
   - `vault.auth.rootToken`
   - `vault.seedSecrets` (use `vault.seedSecretsExistingSecret` instead)
   - `client_secret` inside `server.serverConfig` (top-level, `oauth.client_secret`, or `auth.client_secret`)
3. **Connection URL Password Guard**: `observabilityCache.externalUrl`, `rateLimitCache.externalUrl`, `toolsDatabase.postgres.externalDsn`, `toolsDatabase.mongodb.externalUri`, and `toolsDatabase.redis.externalUrl` reject literal `scheme://user:password@host` strings. Always use `$(ENV_VAR)` placeholders (e.g., `rediss://:$(OBSERVABILITY_CACHE_PASSWORD)@redis.internal:6379/0`).
4. **POSIX Identifier Schema Validation**: Both `values.schema.json` and `secure-mcp.normalizeEnvVarName` validate all `credentials.env.*`, `*Env`, and `secretManager.keyEnvVar` values against `^[A-Za-z_][A-Za-z0-9_]*$` (accepting `VAR`, `$VAR`, or `${VAR}`), preventing raw secrets from accidentally being placed in environment-name fields.
5. **CLI Guardrails in `helm-install.sh`**: Rejects `--set`, `--set-string`, and `--set-literal` flags targeting `*password*`, `*Password*`, `*rootToken*`, `*clientSecret*`, or `*FileContent*`, and enforces `0600` or `0400` permissions on `--secrets-file`.
6. **Base64-Only Kubernetes Secrets**: Whenever `--set-file` / `credentials.files.*` is used, Secrets are emitted exclusively under `data:` with `b64enc` (never `stringData:`).

### Credential Resolution Policy (`credentials.source`)

| `credentials.source` | Allowed Credential Inputs |
| :--- | :--- |
| `"auto"` *(default)* | Per-component precedence: `vault` $\rightarrow$ `file` (mounted path) $\rightarrow$ `env` $\rightarrow$ `existingSecret` $\rightarrow$ `fileContent` (`--set-file`) |
| `"file"` | Mounted container file paths (`credentials.filePaths.*` / `*.auth.*File`) or `--set-file` contents (`credentials.files.*` / `*.auth.*FileContent`) |
| `"env"` | Container environment variable names (`credentials.env.*` / `*.auth.*Env`) or `existingSecret` |
| `"vault"` | HashiCorp Vault secret references (`credentials.vault.secrets.*` / `*.auth.vaultSecret`) |
| `"existingSecret"` | Pre-existing Kubernetes `Secret` names (`*.existingSecret`) |

### Master Credential Mapping Table

| Component Credential | Required By Default? | `credentials.files.*` (`--set-file`) | `credentials.filePaths.*` (Mounted File) | `credentials.env.*` (Env Var Name) | `credentials.vault.secrets.*` (`<path>#<field>`) | `--password-dir` Filename | `--from-env` Host Variable |
| :--- | :---: | :--- | :--- | :--- | :--- | :--- | :--- |
| **Observability Cache** | Yes | `observabilityCachePassword` | `observabilityCachePassword` | `observabilityCachePassword` *(default: `OBSERVABILITY_CACHE_PASSWORD`)* | `observabilityCachePassword` *(default field: `password`)* | `observability-cache-password` | `MCP_OBSERVABILITY_CACHE_PASSWORD` |
| **Rate-Limit Cache** | Yes | `rateLimitCachePassword` | `rateLimitCachePassword` | `rateLimitCachePassword` *(default: `RATE_LIMIT_CACHE_PASSWORD`)* | `rateLimitCachePassword` *(default field: `password`)* | `rate-limit-cache-password` | `MCP_RATE_LIMIT_CACHE_PASSWORD` |
| **PostgreSQL Tools DB** | Yes (`type=postgres`) | `postgresPassword` | `postgresPassword` | `postgresPassword` *(default: `TOOLS_POSTGRES_PASSWORD`)* | `postgresPassword` *(default field: `password`)* | `postgres-password` | `MCP_POSTGRES_PASSWORD` |
| **MongoDB Tools DB** | When `type=mongodb` | `mongodbRootPassword` | `mongodbRootPassword` | `mongodbRootPassword` *(default: `TOOLS_MONGODB_PASSWORD`)* | `mongodbRootPassword` *(default field: `password`)* | `mongodb-root-password` | `MCP_MONGODB_ROOT_PASSWORD` |
| **Redis Tools DB** | When `type=redis` | `toolsRedisPassword` | `toolsRedisPassword` | `toolsRedisPassword` *(default: `TOOLS_REDIS_PASSWORD`)* | `toolsRedisPassword` *(default field: `password`)* | `tools-redis-password` | `MCP_TOOLS_REDIS_PASSWORD` |
| **Vault Token** | Yes *(unless K8s/AppRole auth)* | `vaultRootToken` | `vaultRootToken` | `vaultRootToken` *(default: `VAULT_TOKEN`)* | N/A *(use `secretManager.k8sRole` or AppRole)* | `vault-root-token` | `MCP_VAULT_ROOT_TOKEN` |
| **OAuth2 Client ID** | Optional | `oauthClientId` | `oauthClientId` | `oauthClientId` *(default: `CLIENT_ID`)* | `oauthClientId` *(default field: `client_id`)* | `oauth-client-id` | `MCP_OAUTH_CLIENT_ID` |
| **OAuth2 Client Secret** | Optional | `oauthClientSecret` | `oauthClientSecret` | `oauthClientSecret` *(default: `CLIENT_SECRET`)* | `oauthClientSecret` *(default field: `client_secret`)* | `oauth-client-secret` | `MCP_OAUTH_CLIENT_SECRET` |

---

## 5. Installation & Credential Delivery Modes

### Quick Start: Deploy in Under 2 Minutes

Because Secure MCP strictly forbids default clear-text credentials, deploying to any Kubernetes cluster requires providing credentials for enabled components. You can achieve this in under 2 minutes using either of the two turnkey workflows below:

#### Option 1: Turnkey Automatic Deployment (`helm-install.sh --from-env`)

Streams 32-byte cryptographically secure random passwords over standard input (`helm -f -`) directly into the cluster, creating a self-contained, TLS-encrypted stack:

```bash
# 1. Deploy the chart to your cluster
./charts/secure-mcp/scripts/helm-install.sh \
  --from-env \
  --release secure-mcp \
  --namespace mcp-prod \
  -- --create-namespace

# 2. Forward port 8000
kubectl -n mcp-prod port-forward svc/secure-mcp 8000:8000 &

# 3. Test HTTPS endpoint with auto-generated Cluster CA
kubectl -n mcp-prod get secret secure-mcp-ca-tls -o jsonpath='{.data.ca\.crt}' | base64 -d > /tmp/mcp-ca.crt
curl --cacert /tmp/mcp-ca.crt https://localhost:8000/healthz
```

#### Option 2: Pre-Provisioned Secrets Bootstrapper (`bootstrap-secrets.sh`)

Ideal for GitOps engines, CI/CD pipelines, or clusters where Secrets are decoupled from Helm releases:

```bash
# 1. Provision the 4 required credential Secrets and 6 TLS PKI Secrets into mcp-prod
./charts/secure-mcp/scripts/bootstrap-secrets.sh \
  --namespace mcp-prod \
  --release secure-mcp

# 2. Deploy the chart referencing those pre-existing Secrets
helm upgrade --install secure-mcp ./charts/secure-mcp \
  --namespace mcp-prod \
  --set credentials.source=existingSecret \
  --set observabilityCache.auth.existingSecret=mcp-obs-secret \
  --set observabilityCache.auth.existingSecretPasswordKey=observability-cache-password \
  --set rateLimitCache.auth.existingSecret=mcp-rl-secret \
  --set rateLimitCache.auth.existingSecretPasswordKey=cache-password \
  --set toolsDatabase.postgres.auth.existingSecret=mcp-pg-secret \
  --set toolsDatabase.postgres.auth.existingSecretPasswordKey=postgres-password \
  --set vault.auth.existingSecret=mcp-vault-secret \
  --set vault.auth.existingSecretTokenKey=vault-token
```

---

### Using `scripts/helm-install.sh`

The chart ships with `charts/secure-mcp/scripts/helm-install.sh` to streamline zero-cleartext deployments and manifest rendering.

```text
Usage:
  ./charts/secure-mcp/scripts/helm-install.sh [options] [-- <extra helm flags>]

Modes (choose at least one):
  --secrets-file <path>      Restricted (0600/0400) YAML values file containing credentials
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
  --help, -h                 Show help message
```

---

### Mode 1: Secure Files (`--set-file`, `-f`, or Mounted Volumes)

#### 1A. Individual Secret Files (`--set-file` or `--password-dir`)

Store each secret in a `0600` file outside version control:

```bash
install -d -m 0700 /etc/mcp-secrets
openssl rand -base64 32 > /etc/mcp-secrets/observability-cache-password
openssl rand -base64 32 > /etc/mcp-secrets/rate-limit-cache-password
openssl rand -base64 32 > /etc/mcp-secrets/postgres-password
openssl rand -base64 32 > /etc/mcp-secrets/vault-root-token
chmod 0600 /etc/mcp-secrets/*

./charts/secure-mcp/scripts/helm-install.sh \
  --release secure-mcp \
  --namespace mcp-prod \
  --password-dir /etc/mcp-secrets \
  -- --create-namespace \
  --set server.apiBaseUrl="https://api.example.com" \
  --set server.tokenUrl="https://api.example.com/oauth2/token"
```

Or directly with `helm install --set-file`:

```bash
helm upgrade --install secure-mcp ./charts/secure-mcp \
  --namespace mcp-prod --create-namespace \
  --set-file credentials.files.observabilityCachePassword=/etc/mcp-secrets/observability-cache-password \
  --set-file credentials.files.rateLimitCachePassword=/etc/mcp-secrets/rate-limit-cache-password \
  --set-file credentials.files.postgresPassword=/etc/mcp-secrets/postgres-password \
  --set-file credentials.files.vaultRootToken=/etc/mcp-secrets/vault-root-token \
  --set-file credentials.files.oauthClientId=/etc/mcp-secrets/oauth-client-id \
  --set-file credentials.files.oauthClientSecret=/etc/mcp-secrets/oauth-client-secret \
  --set server.apiBaseUrl="https://api.example.com" \
  --set server.tokenUrl="https://api.example.com/oauth2/token"
```

#### 1B. Restricted External YAML Values File (`--secrets-file`)

Create `/etc/mcp-secrets/secrets.yaml` with `chmod 0600`:

```yaml
credentials:
  source: file
  files:
    observabilityCachePassword: "<strong-random-secret>"
    rateLimitCachePassword: "<strong-random-secret>"
    postgresPassword: "<strong-random-secret>"
    vaultRootToken: "<vault-token>"
    oauthClientId: "<oauth-client-id>"
    oauthClientSecret: "<oauth-client-secret>"
```

Install:

```bash
chmod 0600 /etc/mcp-secrets/secrets.yaml
./charts/secure-mcp/scripts/helm-install.sh \
  --release secure-mcp \
  --namespace mcp-prod \
  --secrets-file /etc/mcp-secrets/secrets.yaml \
  -- --create-namespace
```

#### 1C. Pre-Mounted Container Secret Files (CSI Secret Store / Projected Volumes)

When volumes are mounted directly into pods (via `extraVolumes` / `extraVolumeMounts`, Secrets Store CSI Driver, etc.), no Kubernetes password `Secret` is created by the chart:

```bash
helm upgrade --install secure-mcp ./charts/secure-mcp \
  --namespace mcp-prod \
  --set credentials.source=file \
  --set credentials.filePaths.observabilityCachePassword=/run/secrets/obs-password \
  --set credentials.filePaths.rateLimitCachePassword=/run/secrets/ratelimit-password \
  --set credentials.filePaths.postgresPassword=/run/secrets/postgres-password \
  --set credentials.filePaths.vaultRootToken=/run/secrets/vault-token
```

*(Ensure the corresponding volume is attached to both `server` and each respective backing pod via `*.extraVolumes` and `*.extraVolumeMounts`.)*

---

### Mode 2: Environment Variables (`--from-env` or In-Pod Env Refs)

#### 2A. Host Environment Variables Streamed via `stdin` (`--from-env`)

Streams JSON values to `helm ... -f -` over standard input so secrets never touch disk and never appear in `ps` command-line arguments:

```bash
export MCP_OBSERVABILITY_CACHE_PASSWORD="$(openssl rand -base64 32)"
export MCP_RATE_LIMIT_CACHE_PASSWORD="$(openssl rand -base64 32)"
export MCP_POSTGRES_PASSWORD="$(openssl rand -base64 32)"
export MCP_VAULT_ROOT_TOKEN="$(openssl rand -base64 32)"
export MCP_OAUTH_CLIENT_ID="my-client-id"
export MCP_OAUTH_CLIENT_SECRET="my-client-secret"

./charts/secure-mcp/scripts/helm-install.sh \
  --from-env \
  --release secure-mcp \
  --namespace mcp-prod \
  -- --create-namespace
```

#### 2B. In-Pod Environment Variable Names (`credentials.source=env`)

Pass environment variable **identifiers** (populated at runtime via `extraEnvFrom`, `existingSecret`, or external operator injection):

```bash
helm upgrade --install secure-mcp ./charts/secure-mcp \
  --namespace mcp-prod \
  --set credentials.source=env \
  --set credentials.env.observabilityCachePassword=OBS_CACHE_PASS \
  --set credentials.env.rateLimitCachePassword=RL_CACHE_PASS \
  --set credentials.env.postgresPassword=PG_SECRET_PASS \
  --set credentials.env.vaultRootToken=VAULT_ACCESS_TOKEN \
  --set-json 'server.extraEnvFrom=[{"secretRef":{"name":"mcp-env-secrets"}}]' \
  --set-json 'observabilityCache.extraEnvFrom=[{"secretRef":{"name":"mcp-env-secrets"}}]' \
  --set-json 'rateLimitCache.extraEnvFrom=[{"secretRef":{"name":"mcp-env-secrets"}}]' \
  --set-json 'toolsDatabase.postgres.extraEnvFrom=[{"secretRef":{"name":"mcp-env-secrets"}}]' \
  --set-json 'vault.extraEnvFrom=[{"secretRef":{"name":"mcp-env-secrets"}}]'
```

---

### Mode 3: Pre-Existing Kubernetes Secrets

Reference Secrets already managed in your namespace (e.g., provisioned by External Secrets Operator or SealedSecrets):

```bash
helm upgrade --install secure-mcp ./charts/secure-mcp \
  --namespace mcp-prod \
  --set credentials.source=existingSecret \
  --set observabilityCache.auth.existingSecret=mcp-obs-secret \
  --set observabilityCache.auth.existingSecretPasswordKey=observability-cache-password \
  --set rateLimitCache.auth.existingSecret=mcp-rl-secret \
  --set rateLimitCache.auth.existingSecretPasswordKey=cache-password \
  --set toolsDatabase.postgres.auth.existingSecret=mcp-pg-secret \
  --set toolsDatabase.postgres.auth.existingSecretPasswordKey=postgres-password \
  --set vault.auth.existingSecret=mcp-vault-secret \
  --set vault.auth.existingSecretTokenKey=vault-token \
  --set server.oauth.existingSecret=mcp-oauth-secret \
  --set server.oauth.clientIdKey=client-id \
  --set server.oauth.clientSecretKey=client-secret
```

---

### Mode 4: HashiCorp Vault (Zero Kubernetes Password Secrets)

When `credentials.vault.enabled=true`, component passwords and OAuth credentials are fetched directly from HashiCorp Vault KV (v1 or v2), creating **zero** Kubernetes password `Secret` resources.

#### 4A. Agentless InitContainer (`credentials.vault.agentInject=false`, Default)

Fetches secrets into a RAM-backed `emptyDir: { medium: Memory }` at `/run/mcp-secrets/*`:

```bash
./charts/secure-mcp/scripts/helm-install.sh \
  --from-vault https://vault.corp.internal:8200 \
  --vault-role secure-mcp \
  --vault-mount secret \
  --release secure-mcp \
  --namespace mcp-prod
```

Or with explicit `helm upgrade --install`:

```bash
helm upgrade --install secure-mcp ./charts/secure-mcp \
  --namespace mcp-prod \
  --set vault.enabled=false \
  --set credentials.source=vault \
  --set credentials.vault.enabled=true \
  --set credentials.vault.address="https://vault.corp.internal:8200" \
  --set credentials.vault.authMethod="kubernetes" \
  --set credentials.vault.role="secure-mcp" \
  --set credentials.vault.tlsSecretName="corp-vault-ca" \
  --set credentials.vault.secrets.observabilityCachePassword="secure-mcp/observability-cache#password" \
  --set credentials.vault.secrets.rateLimitCachePassword="secure-mcp/rate-limit-cache#password" \
  --set credentials.vault.secrets.postgresPassword="secure-mcp/postgres#password" \
  --set credentials.vault.secrets.oauthClientId="secure-mcp/oauth#client_id" \
  --set credentials.vault.secrets.oauthClientSecret="secure-mcp/oauth#client_secret"
```

Supported `credentials.vault.authMethod` values:
- `"kubernetes"` *(default)*: Authenticates using the pod's mounted ServiceAccount JWT against `auth/<authMount>/login` with `role=<credentials.vault.role>`.
- `"approle"`: Authenticates using `role-id` and `secret-id` read from `credentials.vault.approleExistingSecret` (or `secretManager.approleExistingSecret`).
- `"token"`: Authenticates using a token supplied via `credentials.vault.tokenExistingSecret`, `tokenFile`, or `tokenEnv`.

#### 4B. Vault Agent Sidecar Injector (`credentials.vault.agentInject=true`)

```bash
./charts/secure-mcp/scripts/helm-install.sh \
  --from-vault https://vault.corp.internal:8200 \
  --vault-role secure-mcp \
  --vault-agent-inject \
  --release secure-mcp \
  --namespace mcp-prod
```

When `agentInject=true`, the chart annotates each pod (`vault.hashicorp.com/agent-inject: "true"`, `agent-inject-secret-*`, `agent-inject-template-*`) so secrets are rendered into `/vault/secrets/<secretFileName>` with `0444` permissions.

---

### Mode 5: Deploying on GKE with Config Delivery / Config Sync

This repository includes a root [`kustomization.yaml`](./kustomization.yaml) (`helmGlobals.chartHome: charts`) so **GKE Config Delivery** and **Config Sync** (`hydration-controller`) automatically inflate `charts/secure-mcp` with Helm rather than parsing raw `Chart.yaml` / template files directly (which otherwise causes `KNV2001: Object 'Kind' is missing`).

#### Step 1: Configure `gcloud` Project & Cluster Credentials

```bash
gcloud config set project PROJECT_ID

gcloud container clusters get-credentials CLUSTER_NAME \
  --location=REGION \
  --project=PROJECT_ID
```

#### Step 2: Install `cert-manager` on the GKE Cluster

Install `cert-manager` (`v1.21.3`) via Helm with `global.leaderElection.namespace=cert-manager` (required on **GKE Autopilot**, where `kube-system` is protected by GKE Warden and static `cert-manager.yaml` fails leader election, leaving the webhook `caBundle` empty):

```bash
helm upgrade --install cert-manager oci://quay.io/jetstack/charts/cert-manager \
  --version v1.21.3 \
  --namespace cert-manager \
  --create-namespace \
  --set crds.enabled=true \
  --set global.leaderElection.namespace=cert-manager

kubectl wait --for=condition=Available deployment --all \
  --namespace=cert-manager \
  --timeout=120s
```

Verify that `cert-manager-cainjector` has injected the CA bundle into the validating webhook (output should be non-zero, e.g. `> 1000`):

```bash
kubectl get validatingwebhookconfiguration cert-manager-webhook \
  -o jsonpath='{.webhooks[0].clientConfig.caBundle}' | wc -c
```

#### Step 3: Create and Apply `app-secrets.yaml` in the Application Namespace

Because [`kustomization.yaml`](./kustomization.yaml) enforces zero clear-text credentials in Git (`credentials.source: existingSecret`) and disables per-sync TLS regeneration (`tls.autoGenerate: false`), create `app-secrets.yaml` outside version control and apply it to your target workload namespace (`mcp-prod` by default in `kustomization.yaml`).

**Option A — Generate `app-secrets.yaml` (Auth Secrets + `cert-manager` TLS Certificates) via `bootstrap-secrets.sh`:**

```bash
./charts/secure-mcp/scripts/bootstrap-secrets.sh \
  --namespace mcp-prod \
  --tls-method cert-manager \
  --output app-secrets.yaml
```

**Option B — Manual `app-secrets.yaml` Manifest (Base64-Encoded `data` Only):**

```yaml
# app-secrets.yaml (chmod 0600 — never commit to Git)
apiVersion: v1
kind: Secret
metadata:
  name: mcp-obs-secret
type: Opaque
data:
  observability-cache-password: "<BASE64_ENCODED_PASSWORD>"
---
apiVersion: v1
kind: Secret
metadata:
  name: mcp-rl-secret
type: Opaque
data:
  cache-password: "<BASE64_ENCODED_PASSWORD>"
---
apiVersion: v1
kind: Secret
metadata:
  name: mcp-pg-secret
type: Opaque
data:
  postgres-password: "<BASE64_ENCODED_PASSWORD>"
---
apiVersion: v1
kind: Secret
metadata:
  name: mcp-vault-secret
type: Opaque
data:
  vault-token: "<BASE64_ENCODED_VAULT_TOKEN>"
```

*(If creating `app-secrets.yaml` manually without `bootstrap-secrets.sh`, also install the `cert-manager` PKI resources so the 6 TLS Secrets are issued: `helm upgrade --install secure-mcp-certs ./charts/secure-mcp-certs -n mcp-prod --create-namespace --set mode=cert-manager`.)*

Apply `app-secrets.yaml` into the workload namespace (`NAMESPACE`, default `mcp-prod`):

```bash
kubectl create namespace mcp-prod --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f app-secrets.yaml -n mcp-prod
```

#### Step 4: Create `git-creds` in `config-management-system`

When syncing from a private GitHub repository via Config Sync, create the `git-creds` Secret in the `config-management-system` namespace using your GitHub username and Personal Access Token (`GITHUB_PAT`):

```bash
kubectl create namespace config-management-system --dry-run=client -o yaml | kubectl apply -f -

kubectl create secret generic git-creds \
  --namespace=config-management-system \
  --from-literal=username=USERNAME \
  --from-literal=token=GITHUB_PAT
```

#### Step 5: Deploy the Package with Config Delivery

Choose any of the GKE Config Delivery / Config Sync deployment workflows below:

**5A. GKE Console (Config Delivery / Config Sync "Deploy package"):**
1. In Google Cloud Console, go to **Kubernetes Engine $\rightarrow$ Config** (**Config Delivery** or **Config Sync**) and click **Deploy package**.
2. Select your target cluster (`CLUSTER_NAME`) and choose **Git** as the source.
3. Set the **Repository URL** (e.g., `https://github.com/<ORG>/secure-mcp-helm-charts.git`), **Branch** (`master`), and **Directory** (`/` — where [`kustomization.yaml`](./kustomization.yaml) resides).
4. Set **Authentication** to **Token** and select the `git-creds` Secret in `config-management-system`.

**5B. Config Delivery CLI (`FleetPackage`):**
1. Define `fleet-package.yaml` referencing your Cloud Build / Developer Connect repository connection:
   ```yaml
   resourceBundleSelector:
     cloudBuildRepository:
       name: projects/PROJECT_ID/locations/REGION/connections/CONNECTION_NAME/repositories/REPO_NAME
       tag: v0.1.0
     serviceAccount: projects/PROJECT_ID/serviceAccounts/CD_SA_NAME@PROJECT_ID.iam.gserviceaccount.com
   target:
     fleet:
       project: projects/PROJECT_ID
   ```
2. Create the Fleet Package rollout:
   ```bash
   gcloud container fleet packages create secure-mcp \
     --source=fleet-package.yaml \
     --location=REGION \
     --project=PROJECT_ID \
     --quiet
   ```

**5C. Declarative `RootSync` Manifest (`git-creds` Token Auth):**
```yaml
# root-sync.yaml
apiVersion: configsync.gke.io/v1beta1
kind: RootSync
metadata:
  name: secure-mcp-sync
  namespace: config-management-system
spec:
  sourceFormat: unstructured
  sourceType: git
  git:
    repo: https://github.com/<ORG>/secure-mcp-helm-charts.git
    branch: master
    dir: "."
    auth: token
    secretRef:
      name: git-creds
```
```bash
kubectl apply -f root-sync.yaml
```

---

### Mode 6: Cluster-Specific Deployment Recipes

#### 6.1 Local Development Clusters (Kind, Minikube, k3s)

For local development or testing with Minikube, Kind, k3s, or Docker Desktop:

1. **Verify Default StorageClass**:
   Local clusters usually provision storage automatically (`standard` on Kind/Minikube, `local-path` on k3s):
   ```bash
   kubectl get storageclass
   ```
2. **Deploy the Complete Stack**:
   ```bash
   ./charts/secure-mcp/scripts/helm-install.sh \
     --from-env \
     --release secure-mcp \
     --namespace mcp-dev \
     -- --create-namespace
   ```
3. **Verify Health via Port Forwarding**:
   ```bash
   # Forward port 8000
   kubectl -n mcp-dev port-forward svc/secure-mcp 8000:8000 &

   # Extract auto-generated Cluster CA certificate
   kubectl -n mcp-dev get secret secure-mcp-ca-tls -o jsonpath='{.data.ca\.crt}' | base64 -d > /tmp/mcp-ca.crt

   # Query healthz endpoint over HTTPS
   curl --cacert /tmp/mcp-ca.crt https://localhost:8000/healthz
   ```

#### 6.2 Google Kubernetes Engine (GKE Autopilot & GKE Standard)

##### Key GKE Autopilot Considerations:
- **`cert-manager` on Autopilot**: GKE Autopilot Warden protects the `kube-system` namespace. If you install `cert-manager`, you **must** configure `global.leaderElection.namespace=cert-manager`. Do not use static `cert-manager.yaml` manifests that default to `kube-system`.
- **Resource Requests and Limits**: On Autopilot, resource limits are automatically adjusted to match resource requests. The default chart values (`requests: 100m / 256Mi`) are compatible with Autopilot minimum container requirements.

##### Installation Steps:
```bash
# 1. Connect to your GKE cluster
gcloud container clusters get-credentials CLUSTER_NAME --region REGION --project PROJECT_ID

# 2. (Optional) Install cert-manager with Autopilot compatibility
helm upgrade --install cert-manager oci://quay.io/jetstack/charts/cert-manager \
  --version v1.21.3 \
  --namespace cert-manager \
  --create-namespace \
  --set crds.enabled=true \
  --set global.leaderElection.namespace=cert-manager

# 3. Deploy Secure MCP
./charts/secure-mcp/scripts/helm-install.sh \
  --from-env \
  --release secure-mcp \
  --namespace mcp-prod \
  -- --create-namespace
```

##### GKE Ingress & BackendConfig (Cloud HTTP(S) Load Balancing):
When using GKE Managed Ingress (`ingressClassName: "gce"`), create a `BackendConfig` to inform the Google Cloud Load Balancer that the pod communicates via HTTPS:
```yaml
apiVersion: cloud.google.com/v1
kind: BackendConfig
metadata:
  name: secure-mcp-backend-config
  namespace: mcp-prod
spec:
  healthCheck:
    type: HTTPS
    requestPath: /healthz
    port: 8000
```
Annotate the `Service` in your values:
```yaml
service:
  annotations:
    cloud.google.com/backend-config: '{"default": "secure-mcp-backend-config"}'
```

#### 6.3 Amazon Elastic Kubernetes Service (AWS EKS)

##### 1. Install AWS EBS CSI Driver
AWS EKS clusters (Kubernetes 1.23+) do not include an in-tree volume provisioner. Install the AWS EBS CSI driver addon before deploying persistent storage:
```bash
aws eks create-addon \
  --cluster-name <CLUSTER_NAME> \
  --addon-name aws-ebs-csi-driver \
  --service-account-role-arn arn:aws:iam::<ACCOUNT_ID>:role/AmazonEKS_EBS_CSI_DriverRole
```

##### 2. Deploy Secure MCP with `gp3` StorageClass
```bash
./charts/secure-mcp/scripts/helm-install.sh \
  --from-env \
  --release secure-mcp \
  --namespace mcp-prod \
  -- --create-namespace \
  --set toolsDatabase.postgres.persistence.storageClass="gp3" \
  --set rateLimitCache.persistence.storageClass="gp3" \
  --set observabilityCache.persistence.storageClass="gp3" \
  --set vault.persistence.storageClass="gp3"
```

##### 3. Expose via AWS Load Balancer Controller (ALB)
```yaml
ingress:
  enabled: true
  className: alb
  annotations:
    alb.ingress.kubernetes.io/scheme: internet-facing
    alb.ingress.kubernetes.io/target-type: ip
    alb.ingress.kubernetes.io/backend-protocol: HTTPS
    alb.ingress.kubernetes.io/healthcheck-path: /healthz
    alb.ingress.kubernetes.io/healthcheck-protocol: HTTPS
    alb.ingress.kubernetes.io/listen-ports: '[{"HTTPS": 443}]'
```

#### 6.4 Microsoft Azure Kubernetes Service (Azure AKS)

##### 1. Storage Configuration
Azure AKS automatically registers `managed-csi` (Azure Managed Disk) as the default `StorageClass`.

##### 2. Deploy Secure MCP
```bash
./charts/secure-mcp/scripts/helm-install.sh \
  --from-env \
  --release secure-mcp \
  --namespace mcp-prod \
  -- --create-namespace \
  --set toolsDatabase.postgres.persistence.storageClass="managed-csi"
```

##### 3. Workload Identity & Azure Key Vault
If using Azure Key Vault via Secrets Store CSI Driver, pass the projected volume paths using `credentials.source=file` and `credentials.filePaths.*`:
```bash
helm upgrade --install secure-mcp ./charts/secure-mcp \
  --namespace mcp-prod \
  --set credentials.source=file \
  --set credentials.filePaths.postgresPassword=/mnt/secrets-store/postgres-password \
  --set credentials.filePaths.rateLimitCachePassword=/mnt/secrets-store/cache-password \
  --set credentials.filePaths.observabilityCachePassword=/mnt/secrets-store/obs-password \
  --set credentials.filePaths.vaultRootToken=/mnt/secrets-store/vault-token
```

---

## 6. End-to-End TLS / HTTPS & mTLS

When `tls.enabled=true` *(default)*, all traffic across the release is encrypted:

| Link | Protocol / Enforcement | Server / Client Verification |
| :--- | :--- | :--- |
| **Ingress $\rightarrow$ Server** | `HTTPS` (`backend-protocol: HTTPS` / `serversscheme: https`) | Auto-configured NGINX & Traefik annotations + Ingress TLS secret |
| **Kubelet Probes $\rightarrow$ Server** | `HTTPS` (`/healthz`, `/readyz`) | Automatic `scheme: HTTPS` override on HTTP probes |
| **Server $\rightarrow$ Rate-Limit Cache** | `rediss://` or `valkeys://` (`--port 0 --tls-port 6379`) | `?ssl_ca_certs=/etc/secure-mcp-tls/ca.crt&ssl_cert_reqs=required` |
| **Server $\rightarrow$ Observability Cache** | `rediss://` or `valkeys://` (`--port 0 --tls-port 6379`) | `?ssl_ca_certs=/etc/secure-mcp-tls/ca.crt&ssl_cert_reqs=required` |
| **Server $\rightarrow$ PostgreSQL** | TLSv1.2+ (`ssl=on`, `pg_hba.conf` `hostssl ... scram-sha-256`, `hostnossl ... reject`) | `?sslmode=verify-full&sslrootcert=/etc/secure-mcp-tls/ca.crt` |
| **Server $\rightarrow$ MongoDB** | `--tlsMode requireTLS` (`combined.pem`) | `&tls=true&tlsCAFile=/etc/secure-mcp-tls/ca.crt` |
| **Server $\rightarrow$ Redis Tools DB** | `rediss://` (`--port 0 --tls-port 6379`) | `?ssl_ca_certs=/etc/secure-mcp-tls/ca.crt&ssl_cert_reqs=required` |
| **Server $\rightarrow$ HashiCorp Vault** | `https://` (`tls_min_version = "tls12"`) | `VAULT_CACERT=/etc/secure-mcp-tls/ca.crt` |

### Automatic PKI vs. Bring-Your-Own Certificates (cert-manager)

- **Auto-Generated Cluster CA (`tls.autoGenerate=true`, default)**: `templates/tls.yaml` generates an ephemeral Cluster CA (`<fullname>-ca-tls`, valid `3650` days) and signed X.509 leaf certificates (`365` days) with DNS SANs (`<svc>`, `<svc>.<ns>`, `<svc>.<ns>.svc`, `<svc>.<ns>.svc.cluster.local`, `localhost`, plus `ingress.hosts` for the server) and IP SAN `127.0.0.1`.
  > **Production Note**: Because Helm's `genCA` / `genSignedCert` functions generate new keys on every `helm upgrade`, production deployments that perform frequent Helm upgrades should supply persistent certificates (e.g., managed by **cert-manager**) via `tls.*ExistingSecret` and set `tls.autoGenerate=false`.
- **Bring-Your-Own TLS Secrets / GitOps Bootstrap (`tls.autoGenerate=false`)**:
  Provide pre-existing Secrets containing `tls.crt`, `tls.key`, and `ca.crt`:
  - `tls.caExistingSecret` (must contain `ca.crt`)
  - `tls.serverExistingSecret`
  - `tls.rateLimitCacheExistingSecret`
  - `tls.observabilityCacheExistingSecret`
  - `tls.toolsDatabaseExistingSecret` *(Note: when `toolsDatabase.type="mongodb"`, this Secret must also contain `combined.pem` concatenating `tls.crt` and `tls.key`)*
  - `tls.vaultExistingSecret`

  You can provision all persistent TLS (and zero-cleartext credential) Secrets using the bundled scripts or the standalone `charts/secure-mcp-certs` chart:
  ```bash
  # 1. Provision both auth Secrets and TLS Secrets for GitOps / Config Sync (`mcp-prod`)
  ./charts/secure-mcp/scripts/bootstrap-secrets.sh --namespace mcp-prod

  # 2. Provision only the 6 TLS Secrets (via openssl, helm, or cert-manager)
  ./charts/secure-mcp/scripts/generate-tls-certs.sh --namespace mcp-prod --method openssl

  # 3. Or install the standalone `secure-mcp-certs` Helm chart (`mode=secrets` or `mode=cert-manager`)
  helm upgrade --install secure-mcp-certs ./charts/secure-mcp-certs --namespace mcp-prod --create-namespace
  ```
- **Native `cert-manager` Integration (`tls.certManager.enabled=true`)**: When `tls.autoGenerate=false` and `cert-manager` is installed on the cluster, setting `tls.certManager.enabled=true` renders `cert-manager.io/v1` `Issuer` and `Certificate` resources directly.
- **Mutual TLS (`tls.clientAuth=true`)**: Sets `TLS_CLIENT_AUTH="true"` on the `secure-mcp` server listener so clients must present a certificate signed by `ca.crt`.

---

## 7. Component Configuration Guide

### 7.1 Secure MCP Server (`server.*`)

- **Transports (`server.transport`)**:
  - `"streamable-http"` *(default)*: Exposes MCP over HTTP/HTTPS at `/mcp`.
  - `"sse"`: Exposes Server-Sent Events transport at `/sse`.
  - `"stdio"`: Disables HTTP liveness/readiness probes for stdio-based invocation.
- **Declarative JSON ConfigMaps (`/etc/secure-mcp/`)**:
  Populating any of the dictionaries below automatically mounts `<fullname>-config` at `/etc/secure-mcp`, sets the corresponding environment variable, and adds a `checksum/config` pod annotation to trigger zero-downtime rolling restarts on config changes:
  - `server.gatewayConfig` $\rightarrow$ `/etc/secure-mcp/gateway_config.json` (`GATEWAY_CONFIG`)
  - `server.frontendAuthConfig` $\rightarrow$ `/etc/secure-mcp/frontend_auth_config.json` (`FRONTEND_AUTH_CONFIG`)
  - `server.agentOnboardingConfig` $\rightarrow$ `/etc/secure-mcp/agent_onboarding_config.json` (`AGENT_ONBOARDING_CONFIG`)
  - `server.serverConfig` $\rightarrow$ `/etc/secure-mcp/server_config.json` (`SERVER_CONFIG`)
  - `server.toolsJson` *(when `toolsDatabase.type="json"`)* $\rightarrow$ `/etc/secure-mcp/tools.json` (`TOOLS_PATH`)

---

### 7.2 Rate-Limiting Cache (`rateLimitCache.*`)

Provides distributed gateway rate limiting and throttling (`RATE_LIMIT_CACHE_URL`):

- **In-Cluster Pod (`rateLimitCache.enabled=true`, default)**: Deploys a single-replica `StatefulSet` running either:
  - `provider: "redis"` *(default)* $\rightarrow$ `redis:7.4-alpine`
  - `provider: "valkey"` $\rightarrow$ `valkey/valkey:8.0-alpine`
- **External Cache (`rateLimitCache.enabled=false` + `rateLimitCache.externalUrl`)**:
  ```yaml
  rateLimitCache:
    enabled: false
    externalUrl: "rediss://:$(RATE_LIMIT_CACHE_PASSWORD)@redis-ratelimit.internal:6379/0"
  ```
- **In-Memory Fallback**: Set `rateLimitCache.enabled=false` and leave `externalUrl: ""` to fall back to in-process `MemoryStore`.

---

### 7.3 Separate Observability Cache (`observability.*` & `observabilityCache.*`)

Isolates observability telemetry (`OBSERVABILITY_REDIS_URL`) from rate-limiting traffic:

- **Dedicated Pod (Default)**: Automatically deployed when `observability.enabled=true`, `observabilityCache.enabled=true`, and `observabilityCache.externalUrl == ""`. Supports `"redis"` (`redis:7.4-alpine`) or `"valkey"` (`valkey/valkey:8.0-alpine`).
- **External Cache**: Set `observabilityCache.externalUrl` (e.g., `"rediss://:$(OBSERVABILITY_CACHE_PASSWORD)@obs-redis.internal:6379/0"`), which automatically skips deploying the in-cluster observability StatefulSet.
- **In-Memory Observability**: Set `observability.enabled=true` and `observabilityCache.enabled=false` (with empty `externalUrl`).
- **Disable Observability**: Set `observability.enabled=false`.

---

### 7.4 Tools Database (`toolsDatabase.*`)

Configured via `toolsDatabase.type` (`REGISTRY_SOURCE`) and `toolsDatabase.deploy`:

#### Option A: PostgreSQL 17 + `pgvector` (`type: "postgres"`, Default)
- **Image**: `pgvector/pgvector:pg17` with persistent `8Gi` PVC enabled by default.
- **Schema & Indexes (`01-init-tools.sql`)**:
  - Enables `CREATE EXTENSION IF NOT EXISTS vector;` when `pgvector.enabled=true` *(default)*.
  - Creates table `tools` (`id SERIAL PRIMARY KEY`, stored generated unique `name` from `definition->'identity'->>'name'`, `definition JSONB NOT NULL`, `embedding vector(1536)`, `created_at`, `updated_at`).
  - Creates a `GIN` index on `definition` and a vector index (`hnsw` by default, or `ivfflat`, or `none`) using `vector_cosine_ops`.
  - Pre-populates `toolsDatabase.postgres.seedTools` via idempotent `ON CONFLICT (name) DO UPDATE` upserts and runs optional `extraInitSql`.
- **TLS Hardening (`00-enforce-ssl.sh`)**: Rewrites `pg_hba.conf` to enforce `hostssl ... scram-sha-256` and explicitly `reject` `hostnossl` connections when `tls.enabled=true`.

#### Option B: MongoDB 8.0 (`type: "mongodb"`)
- **Image**: `mongo:8.0` with persistent `8Gi` PVC enabled by default.
- **Initialization (`01-init-tools.js`)**: Creates target database (`mcp`) and collection (`tools`), builds a unique sparse index on `identity.name`, and upserts any entries in `toolsDatabase.mongodb.seedTools`.

#### Option C: Redis 7.4 (`type: "redis"`)
- **Image**: `redis:7.4-alpine` with persistent `4Gi` PVC (`--appendonly yes`) enabled by default.
- **Seeding**: If `toolsDatabase.redis.seedTools` is non-empty, mounts `tools.json` and loads it into the configured Redis database and `collection` key via a container `postStart` lifecycle hook.

#### Option D: Static JSON (`type: "json"`) or In-Memory (`type: "memory"`)
- Set `toolsDatabase.deploy=false` and `toolsDatabase.type="json"` (providing tool definitions in `server.toolsJson` or mounting a file at `server.toolsPath`) or `toolsDatabase.type="memory"`.

#### Using an External Database
Set `toolsDatabase.deploy=false` and supply the connection string with `$(ENV_VAR)` interpolation:

```yaml
toolsDatabase:
  type: postgres
  deploy: false
  postgres:
    externalDsn: "postgresql://mcp:$(TOOLS_POSTGRES_PASSWORD)@pg.corp.internal:5432/mcp?sslmode=verify-full"
```

---

### 7.5 HashiCorp Vault & Secret Manager (`vault.*` & `secretManager.*`)

#### In-Cluster HashiCorp Vault (`vault.enabled=true`, Default)
- **`vault.mode: "standalone"` *(default)***:
  - Runs `hashicorp/vault:1.18` backed by file storage (`/vault/data`). Enable `vault.persistence.enabled=true` to persist encrypted storage across pod restarts.
  - Requires standard one-time initialization and unsealing after first install:
    ```bash
    kubectl -n <ns> exec -it <fullname>-vault-0 -- vault operator init
    kubectl -n <ns> exec -it <fullname>-vault-0 -- vault operator unseal
    ```
  - Liveness and readiness probes allow `204` (`sealedcode=204&uninitcode=204`) in `standalone` mode so the pod stays reachable for initialization/unsealing.
- **`vault.mode: "dev"`**:
  - Auto-initialized, in-memory dev server using the supplied `vaultRootToken`.
  - Supports seeding initial KV secrets from a pre-existing Kubernetes Secret (`vault.seedSecretsExistingSecret`), where each key in the Secret (`<name>.json`) is written to `<mountPoint>/<name>` via a `postStart` hook.

#### External Secret Manager (`vault.enabled=false`)
- **External HashiCorp Vault**: Set `secretManager.provider="vault"`, `secretManager.externalVaultAddr="https://vault.corp.internal:8200"`, and authenticate via Kubernetes role (`secretManager.k8sRole`), AppRole (`secretManager.approleExistingSecret`), or token env var (`secretManager.keyEnvVar`).
- **Google Cloud Secret Manager**: Set `vault.enabled=false`, `secretManager.provider="gcp"`, `secretManager.projectId="<gcp-project-id>"`, `secretManager.clientIdSecret`, and `secretManager.clientSecretSecret` (combining with GKE Workload Identity annotations on `serviceAccount.annotations`).
- **Disable Secret Manager**: Set `vault.enabled=false` and `secretManager.provider="none"`.

---

### 7.6 Networking, Autoscaling & High Availability

- **Ingress (`ingress.*`)**: When `ingress.enabled=true` and `tls.enabled=true`, automatically injects `nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"` and `traefik.ingress.kubernetes.io/service.serversscheme: "https"`, and defaults Ingress TLS termination to `<fullname>-server-tls` if `ingress.tls` is not explicitly specified.
- **Horizontal Pod Autoscaler (`autoscaling.*`)**: Enabling `autoscaling.enabled=true` omits static `spec.replicas` on the Server `Deployment` and provisions an `autoscaling/v2` `HorizontalPodAutoscaler` scaling between `minReplicas` and `maxReplicas` on CPU and/or memory utilization.
- **Pod Disruption Budget (`pdb.*`)**: Enabling `pdb.enabled=true` provisions a `policy/v1` `PodDisruptionBudget` (`minAvailable` or `maxUnavailable`) protecting the Server `Deployment` during voluntary node disruptions.

---

## 8. Configuration Values Reference

### Global & Workload Settings

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `replicaCount` | `int` | `1` | Number of `secure-mcp` server replicas (ignored when `autoscaling.enabled=true`) |
| `image.repository` | `string` | `"nmeric1/secure-mcp"` | Server container image repository |
| `image.pullPolicy` | `string` | `"IfNotPresent"` | Server image pull policy |
| `image.tag` | `string` | `""` | Overrides image tag (defaults to `.Chart.AppVersion`, `"0.1.0"`) |
| `imagePullSecrets` | `list` | `[]` | Image pull secret references applied to all deployed pods |
| `nameOverride` | `string` | `""` | Partial chart name override |
| `fullnameOverride` | `string` | `""` | Full resource name override |
| `serviceAccount.create` | `bool` | `true` | Create a dedicated Kubernetes `ServiceAccount` |
| `serviceAccount.automount` | `bool` | `true` | Automount ServiceAccount API credentials |
| `serviceAccount.annotations` | `object` | `{}` | Annotations for `ServiceAccount` (e.g., GKE Workload Identity / AWS IRSA) |
| `serviceAccount.name` | `string` | `""` | Explicit ServiceAccount name (defaults to `<fullname>`) |
| `podAnnotations` | `object` | `{}` | Extra annotations on server pods |
| `podLabels` | `object` | `{}` | Extra labels on server pods |
| `podSecurityContext` | `object` | `{fsGroup: 10001}` | Server pod-level security context (aligns volume group permissions with non-root `mcp` user `10001:10001`) |
| `securityContext` | `object` | `{}` | Server container-level security context |
| `service.type` | `string` | `"ClusterIP"` | Server Kubernetes `Service` type (`ClusterIP`, `NodePort`, `LoadBalancer`) |
| `service.port` | `int` | `8000` | Server Service TCP port |
| `service.nodePort` | `int/null` | `null` | Optional explicit `nodePort` when `service.type` is `NodePort` or `LoadBalancer` |
| `service.annotations` | `object` | `{}` | Server Service annotations |
| `ingress.enabled` | `bool` | `false` | Enable Kubernetes `Ingress` |
| `ingress.className` | `string` | `""` | `ingressClassName` (e.g., `"nginx"`, `"traefik"`) |
| `ingress.annotations` | `object` | `{}` | Custom Ingress annotations |
| `ingress.hosts` | `list` | `[{host: "secure-mcp.local", paths: [{path: "/", pathType: "Prefix"}]}]` | Ingress virtual host and path routing rules |
| `ingress.tls` | `list` | `[]` | Explicit Ingress TLS config (auto-populated from server TLS secret when empty and `tls.enabled=true`) |
| `livenessProbe` | `object` | `HTTP GET /healthz` | Server liveness probe (auto-switched to `HTTPS` when `tls.enabled=true`) |
| `readinessProbe` | `object` | `HTTP GET /readyz` | Server readiness probe (auto-switched to `HTTPS` when `tls.enabled=true`) |
| `resources` | `object` | `requests: 100m/256Mi, limits: 1/512Mi` | Server CPU & memory requests/limits |
| `autoscaling.enabled` | `bool` | `false` | Enable `HorizontalPodAutoscaler` |
| `autoscaling.minReplicas` | `int` | `1` | Minimum server replicas |
| `autoscaling.maxReplicas` | `int` | `5` | Maximum server replicas |
| `autoscaling.targetCPUUtilizationPercentage` | `int/null` | `80` | Target CPU utilization percentage |
| `autoscaling.targetMemoryUtilizationPercentage` | `int/null` | `null` | Target memory utilization percentage |
| `pdb.enabled` | `bool` | `false` | Enable `PodDisruptionBudget` |
| `pdb.minAvailable` | `int/string/null` | `1` | Minimum available server pods during disruptions |
| `pdb.maxUnavailable` | `int/string/null` | `null` | Maximum unavailable server pods during disruptions |
| `waitForDependencies.enabled` | `bool` | `true` | Run TCP readiness initContainer before starting server |
| `waitForDependencies.maxAttempts` | `int` | `60` | Max TCP poll attempts (`2s` sleep between attempts) |
| `waitForDependencies.image` | `object` | `busybox:1.37` | Image used for `wait-for-dependencies` initContainer |
| `nodeSelector` / `tolerations` / `affinity` | `object/list` | `{}` / `[]` / `{}` | Server pod scheduling constraints |

### Credentials & TLS (`credentials.*`, `tls.*`)

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `credentials.source` | `string` | `"auto"` | Enforced secret delivery mode: `"auto"`, `"file"`, `"env"`, `"vault"`, or `"existingSecret"` |
| `credentials.files.*` | `object` | `""` | Secret contents loaded via `--set-file` or restricted `-f` YAML (rendered as base64 `Secret.data`) |
| `credentials.filePaths.*` | `object` | `""` | Pre-mounted secret file paths inside containers |
| `credentials.env.*` | `object` | `""` | Container environment variable **names** holding credentials |
| `credentials.vault.enabled` | `bool` | `false` | Enable Vault credential resolution for components |
| `credentials.vault.address` | `string` | `""` | External Vault URL (defaults to in-cluster Vault URL when `vault.enabled=true`) |
| `credentials.vault.agentInject` | `bool` | `false` | Use Vault Agent Injector annotations (`/vault/secrets/*`) instead of initContainer (`/run/mcp-secrets/*`) |
| `credentials.vault.authMethod` | `string` | `"kubernetes"` | Vault auth method: `"kubernetes"`, `"token"`, or `"approle"` |
| `credentials.vault.role` | `string` | `"secure-mcp"` | Vault Kubernetes auth role |
| `credentials.vault.authMount` | `string` | `"kubernetes"` | Vault auth mount path |
| `credentials.vault.namespace` | `string` | `""` | Vault Enterprise / HCP namespace |
| `credentials.vault.mountPoint` | `string` | `"secret"` | Vault KV engine mount path |
| `credentials.vault.kvVersion` | `int` | `2` | Vault KV engine version (`1` or `2`) |
| `credentials.vault.tlsSecretName` | `string` | `""` | K8s Secret containing `ca.crt` to verify external Vault TLS |
| `credentials.vault.tlsSkipVerify` | `bool` | `false` | Skip TLS verification when connecting to Vault (not recommended for production) |
| `credentials.vault.tokenExistingSecret` / `tokenFile` / `tokenEnv` | `string` | `""` | Token source when `authMethod="token"` |
| `credentials.vault.approleExistingSecret` | `string` | `""` | K8s Secret with `role-id` & `secret-id` when `authMethod="approle"` |
| `credentials.vault.secrets.*` | `object` | `""` | Per-component Vault `<path>#<field>` references |
| `tls.enabled` | `bool` | `true` | Enable end-to-end TLS/HTTPS across all components |
| `tls.autoGenerate` | `bool` | `true` | Auto-generate Cluster CA and signed component certificates |
| `tls.certValidityDays` | `int` | `365` | Validity (days) for auto-generated leaf certificates |
| `tls.caValidityDays` | `int` | `3650` | Validity (days) for auto-generated Cluster CA |
| `tls.clientAuth` | `bool` | `false` | Require mutual TLS (mTLS) client certificates on the server listener |
| `tls.*ExistingSecret` | `string` | `""` | Pre-existing TLS Secrets (`caExistingSecret`, `serverExistingSecret`, `rateLimitCacheExistingSecret`, `observabilityCacheExistingSecret`, `toolsDatabaseExistingSecret`, `vaultExistingSecret`) |

### Server Configuration (`server.*`)

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `server.transport` | `string` | `"streamable-http"` | MCP transport: `"streamable-http"`, `"sse"`, or `"stdio"` |
| `server.host` | `string` | `"0.0.0.0"` | Server bind address (`HOST`) |
| `server.port` | `int` | `8000` | Server listen port (`PORT`) |
| `server.apiBaseUrl` | `string` | `"https://localhost"` | Upstream API base URL (`API_BASE_URL`) |
| `server.tokenUrl` | `string` | `"https://localhost"` | Upstream OAuth2 token endpoint (`TOKEN_URL`) |
| `server.scope` | `string` | `"default"` | Default OAuth2 scope (`SCOPE`) |
| `server.mockMode` | `bool` | `false` | Enable mock upstream responses (`MOCK_MODE`) |
| `server.oauth.*` | `object` | `""` | Component-specific OAuth2 credential overrides (`existingSecret`, `clientIdKey`, `clientSecretKey`, `*File`, `*Env`, `vault*Secret`) |
| `server.gatewayConfig` | `object` | `{}` | Rendered to `/etc/secure-mcp/gateway_config.json` |
| `server.frontendAuthConfig` | `object` | `{}` | Rendered to `/etc/secure-mcp/frontend_auth_config.json` |
| `server.agentOnboardingConfig` | `object` | `{}` | Rendered to `/etc/secure-mcp/agent_onboarding_config.json` |
| `server.serverConfig` | `object` | `{}` | Rendered to `/etc/secure-mcp/server_config.json` |
| `server.toolsPath` | `string` | `"/etc/secure-mcp/tools.json"` | Path to JSON tools file when `toolsDatabase.type="json"` |
| `server.toolsJson` | `list/object` | `[]` | Tool definitions rendered into ConfigMap `tools.json` when `toolsDatabase.type="json"` |
| `server.command` / `extraArgs` | `list` | `[]` | Override container entrypoint command or append CLI arguments |
| `server.extraEnv` / `extraEnvFrom` | `list` | `[]` | Additional environment variables or `envFrom` sources |
| `server.extraVolumes` / `extraVolumeMounts` | `list` | `[]` | Additional volumes and volume mounts |

### Caches, Tools Database & Vault (`observabilityCache.*`, `rateLimitCache.*`, `toolsDatabase.*`, `vault.*`, `secretManager.*`)

| Section / Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `observability.enabled` | `bool` | `true` | Enable server observability subsystem (`OBSERVABILITY_ENABLED`) |
| `observabilityCache.enabled` | `bool` | `true` | Deploy dedicated Redis/Valkey pod when `observability.enabled=true` and `externalUrl==""` |
| `observabilityCache.provider` | `string` | `"redis"` | `"redis"` (`redis:7.4-alpine`) or `"valkey"` (`valkey/valkey:8.0-alpine`) |
| `observabilityCache.externalUrl` | `string` | `""` | External Redis/Valkey URL (use `$(ENV_VAR)` for password) |
| `observabilityCache.persistence.enabled` | `bool` | `false` | Persist observability cache (`4Gi` PVC, `--appendonly yes`) |
| `rateLimitCache.enabled` | `bool` | `true` | Deploy dedicated Redis/Valkey pod for gateway rate limiting |
| `rateLimitCache.provider` | `string` | `"redis"` | `"redis"` (`redis:7.4-alpine`) or `"valkey"` (`valkey/valkey:8.0-alpine`) |
| `rateLimitCache.externalUrl` | `string` | `""` | External rate-limit cache URL when `enabled=false` |
| `rateLimitCache.persistence.enabled` | `bool` | `false` | Persist rate-limit cache (`2Gi` PVC, `--appendonly yes`) |
| `toolsDatabase.type` | `string` | `"postgres"` | `"postgres"`, `"mongodb"`, `"redis"`, `"json"`, or `"memory"` |
| `toolsDatabase.deploy` | `bool` | `true` | Deploy in-cluster StatefulSet for `postgres`, `mongodb`, or `redis` |
| `toolsDatabase.postgres.image` | `object` | `pgvector/pgvector:pg17` | PostgreSQL + pgvector container image |
| `toolsDatabase.postgres.pgvector` | `object` | `{enabled: true, dimensions: 1536, indexType: "hnsw", distanceOps: "vector_cosine_ops"}` | Vector column & HNSW/IVFFlat index settings |
| `toolsDatabase.postgres.seedTools` | `list` | `[]` | Tool dictionaries seeded into PostgreSQL on database initialization |
| `toolsDatabase.postgres.persistence` | `object` | `{enabled: true, size: "8Gi"}` | PostgreSQL PVC settings |
| `toolsDatabase.mongodb.image` | `object` | `mongo:8.0` | MongoDB container image |
| `toolsDatabase.mongodb.seedTools` | `list` | `[]` | Tool dictionaries upserted into MongoDB at init |
| `toolsDatabase.mongodb.persistence` | `object` | `{enabled: true, size: "8Gi"}` | MongoDB PVC settings |
| `toolsDatabase.redis.image` | `object` | `redis:7.4-alpine` | Redis tools database container image |
| `toolsDatabase.redis.seedTools` | `list` | `[]` | Tool dictionaries seeded into Redis via `postStart` hook |
| `toolsDatabase.redis.persistence` | `object` | `{enabled: true, size: "4Gi"}` | Redis tools DB PVC settings |
| `vault.enabled` | `bool` | `true` | Deploy in-cluster HashiCorp Vault StatefulSet |
| `vault.mode` | `string` | `"standalone"` | `"standalone"` (file storage) or `"dev"` (auto-unsealed in-memory dev server) |
| `vault.image` | `object` | `hashicorp/vault:1.18` | HashiCorp Vault container image |
| `vault.seedSecretsExistingSecret` | `string` | `""` | Existing K8s Secret seeded into Vault KV in `dev` mode |
| `vault.persistence` | `object` | `{enabled: false, size: "4Gi"}` | Vault `/vault/data` PVC settings |
| `secretManager.provider` | `string` | `""` *(auto `"vault"`)* | `"vault"`, `"gcp"`, or `"none"` |
| `secretManager.externalVaultAddr` | `string` | `""` | External Vault address when `vault.enabled=false` |
| `secretManager.keyEnvVar` | `string` | `"VAULT_TOKEN"` | Env var name holding Vault token (`SECRET_MANAGER_KEY`) |
| `secretManager.k8sRole` | `string` | `""` | Vault Kubernetes ServiceAccount auth role (`VAULT_K8S_ROLE`) |
| `secretManager.approleExistingSecret` | `string` | `""` | Existing K8s Secret with `role-id` and `secret-id` |
| `secretManager.projectId` | `string` | `""` | GCP Project ID (`provider="gcp"`) or Vault secret path prefix |
| `secretManager.clientIdSecret` / `clientSecretSecret` | `string` | `""` | Secret names in Vault / GCP Secret Manager (`<secret>#<field>`) |

---

## 9. Day-2 Operations, Linting & Troubleshooting

### Linting, Dry-Run Rendering & Packaging

Because zero-cleartext validation runs during `helm lint` and `helm template`, always supply a credential source when linting or rendering manifests:

```bash
# Lint with a restricted secrets file
helm lint ./charts/secure-mcp -f /etc/mcp-secrets/secrets.yaml

# Dry-run render manifests using Vault references (no local secrets needed)
./charts/secure-mcp/scripts/helm-install.sh \
  --from-vault https://vault.corp.internal:8200 \
  --template > /tmp/rendered-manifests.yaml

# Package chart archive
helm package ./charts/secure-mcp
```

### Connecting Locally & Verifying Health

After installation, port-forward the service to inspect endpoints:

```bash
kubectl --namespace mcp-prod port-forward svc/secure-mcp 8000:8000
```

Extract the Cluster CA certificate (when `tls.autoGenerate=true`) to verify HTTPS endpoints with `curl`:

```bash
kubectl --namespace mcp-prod get secret secure-mcp-ca-tls \
  -o jsonpath='{.data.ca\.crt}' | base64 -d > /tmp/mcp-ca.crt

curl --cacert /tmp/mcp-ca.crt https://localhost:8000/healthz
curl --cacert /tmp/mcp-ca.crt https://localhost:8000/readyz
curl --cacert /tmp/mcp-ca.crt https://localhost:8000/observability/system
```

### Uninstalling & Cleaning Up PVCs

```bash
helm uninstall secure-mcp --namespace mcp-prod

# Kubernetes retains StatefulSet PersistentVolumeClaims on uninstall by design.
# Explicitly delete PVCs only if you intend to permanently destroy persisted data:
kubectl --namespace mcp-prod delete pvc -l app.kubernetes.io/instance=secure-mcp
```

### Troubleshooting Common Errors

| Symptom / Error Message | Cause | Resolution |
| :--- | :--- | :--- |
| `Missing required credential for '<component>' (credentials.source=...)` | No credential was provided for an enabled component with `auth.enabled=true`. | Pass credentials via `--set-file`, `--secrets-file`, `--from-env`, `existingSecret`, or `credentials.vault.*`. |
| `Clear-text '<field>' is forbidden` | A forbidden raw password value or URL userinfo password was supplied in values or `--set`. | Remove the raw value and use `credentials.files.*` (`--set-file`), `credentials.env.*`, `existingSecret`, or `$(ENV_VAR)` in external URLs. |
| `Invalid environment variable name '...'` / JSON Schema validation failure | A clear-text password (containing special characters) was passed into `credentials.env.*` or `*Env`. | `credentials.env.*` expects an identifier like `MCP_POSTGRES_PASSWORD`, while the secret value itself is injected via `extraEnvFrom` or `existingSecret`. |
| `Timed out waiting for <service> at <host>:<port>` in `wait-for-dependencies` | Backing StatefulSet pod is pending (e.g., unbound PVC, image pull error, or missing Secret). | Run `kubectl -n <ns> get pods,pvc,events` to inspect why the backing StatefulSet pod has not started. |
| Vault returns `503` / sealed in `standalone` mode | `vault.mode="standalone"` starts uninitialized and sealed on first boot. | Initialize and unseal Vault (`vault operator init` + `vault operator unseal`), or use `vault.mode="dev"` for ephemeral non-production testing. |
| `secure-mcp-vault-0` `CrashLoopBackOff` (`chown: /vault/config: Read-only file system` / `listen tcp4 0.0.0.0:8200: bind: address already in use`) | Mounting a read-only ConfigMap directly onto `/vault/config` causes `hashicorp/vault`'s `docker-entrypoint.sh` to attempt `chown` on the read-only mount and auto-load `-config=/vault/config` alongside `-config=.../vault.hcl` (registering duplicate `:8200` listeners). | Fixed in `templates/vault.yaml` by mounting `vault.hcl` at `/vault/userconfig` with `SKIP_CHOWN=true` and `SKIP_SETCAP=true`; pull/sync the latest chart revision so Config Sync updates `secure-mcp-vault`. |
| `TLS handshake errors after helm upgrade` | `tls.autoGenerate=true` rotates `genCA` / `genSignedCert` Secrets on upgrade while StatefulSet pods still hold previous certs in memory. | Restart StatefulSet pods (`kubectl rollout restart statefulset -l app.kubernetes.io/instance=secure-mcp`) or configure persistent `cert-manager` Secrets via `tls.*ExistingSecret` with `tls.autoGenerate=false`. |
| `failed calling webhook "webhook.cert-manager.io": ... x509: certificate signed by unknown authority` | Static `cert-manager.yaml` sets `--leader-election-namespace=kube-system`, which GKE Autopilot Warden blocks (`managed-namespaces-limitation`), preventing `cert-manager-cainjector` from populating the webhook `caBundle`. | Delete static `cert-manager.yaml` and install `cert-manager` via Helm with `--set crds.enabled=true --set global.leaderElection.namespace=cert-manager` (see [Mode 5, Step 2](#step-2-install-cert-manager-on-the-gke-cluster)). |
| `KNV2001: Object 'Kind' is missing in ... Chart.yaml` | GKE Config Sync / Config Delivery scanned `charts/secure-mcp/Chart.yaml` directly without running Kustomize/Helm hydration. | Point Config Sync `spec.git.dir` to `/` (where root [`kustomization.yaml`](./kustomization.yaml) triggers `hydration-controller`), never directly to `charts/secure-mcp`. |
