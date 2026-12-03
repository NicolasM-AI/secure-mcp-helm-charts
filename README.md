# Secure MCP Helm Charts

[![Kubernetes Version](https://img.shields.io/badge/kubernetes-1.23%2B-blue.svg)](https://kubernetes.io/)
[![Helm Version](https://img.shields.io/badge/helm-3.8%2B%20%7C%204.x-brightgreen.svg)](https://helm.sh/)
[![Security](https://img.shields.io/badge/security-zero--cleartext-red.svg)](./documentation.md#4-zero-cleartext-credential-enforcement)
[![TLS](https://img.shields.io/badge/tls-1.2%2B%20%7C%20mTLS-success.svg)](./documentation.md#6-end-to-end-tls--https--mtls)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

Production-ready Kubernetes Helm charts and GitOps bundles for deploying **Secure MCP — Universal API Proxy & Tool Registry** for the [Model Context Protocol (MCP)](https://modelcontextprotocol.io/).

Engineered from the ground up with **strict zero clear-text credentials** and **automatic end-to-end TLS 1.2+ / HTTPS encryption**, this repository provides enterprise-grade orchestration for Secure MCP server pods and optional in-cluster backing microservices.

---

## Table of Contents

- [Overview & Architecture](#overview--architecture)
- [Key Features](#key-features)
- [Repository Structure](#repository-structure)
- [Prerequisites & Cluster Compatibility](#prerequisites--cluster-compatibility)
- [Quick Start (Install in under 2 minutes)](#quick-start-install-in-under-2-minutes)
  - [Option A: One-Shot Automatic Install (Fastest)](#option-a-one-shot-automatic-install-fastest)
  - [Option B: GitOps & Pre-Provisioned Secrets (`bootstrap-secrets.sh`)](#option-b-gitops--pre-provisioned-secrets-bootstrap-secretssh)
  - [Option C: Pure Helm with Individual Secret Files (`--set-file`)](#option-c-pure-helm-with-individual-secret-files---set-file)
- [Cluster-Specific Installation Guides](#cluster-specific-installation-guides)
  - [1. Local Clusters (Kind / Minikube / k3s)](#1-local-clusters-kind--minikube--k3s)
  - [2. Google Kubernetes Engine (GKE Autopilot & Standard)](#2-google-kubernetes-engine-gke-autopilot--standard)
  - [3. Amazon EKS](#3-amazon-eks)
  - [4. Microsoft Azure AKS](#4-microsoft-azure-aks)
- [Credential Delivery Modes](#credential-delivery-modes)
- [TLS & Certificate Management](#tls--certificate-management)
- [Verifying Your Deployment](#verifying-your-deployment)
- [Day-2 Operations & Maintenance](#day-2-operations--maintenance)
- [Comprehensive Documentation](#comprehensive-documentation)

---

## Overview & Architecture

Secure MCP acts as a secure, authenticated, rate-limited gateway between MCP clients (such as Claude Desktop, IDE extensions, or custom LLM agents) and upstream tools, APIs, and microservices.

A standard deployment includes the Secure MCP server alongside optional, hardened in-cluster backing services:

```mermaid
flowchart LR
    Client["MCP Client\n(Claude / Cursor / Agents)"] -->|"HTTPS (TLS 1.2+ / mTLS)\nport :8000"| Ingress["Ingress / Gateway\n(TLS Re-encryption)"]
    Ingress -->|"HTTPS"| Server["Secure MCP Server\n(Universal API Proxy & Tool Registry)"]

    Server -->|"rediss:// or valkeys:// (:6379)\n(TLS + CA verification)"| RLCache["Rate-Limiting Cache\nRedis 7.4 / Valkey 8.0\n(StatefulSet)"]
    Server -->|"rediss:// or valkeys:// (:6379)\n(TLS + CA verification)"| ObsCache["Observability Cache\nRedis 7.4 / Valkey 8.0\n(StatefulSet)"]
    Server -->|"SSL verify-full (:5432)\nrequireTLS (:27017)\nrediss:// (:6379)"| ToolsDB["Tools Database\nPostgreSQL+pgvector / MongoDB / Redis\n(StatefulSet)"]
    Server -->|"https:// (:8200)\n(TLS + CA verification)"| Vault["HashiCorp Vault 1.18\n(StatefulSet)"]
```

---

## Key Features

- **Strict Zero Clear-Text Policy**:
  - `values.yaml` contains **no default passwords or tokens**.
  - Helm rendering and linting immediately block if clear-text passwords, tokens, or URL userinfo credentials (`user:pass@host`) are detected.
  - Credentials are delivered exclusively through secure files, host environment variables piped over `stdin`, Kubernetes Secrets, or HashiCorp Vault.
- **End-to-End TLS 1.2+ & mTLS Everywhere**:
  - Auto-provisions an in-cluster X.509 Certificate Authority (CA) and signed leaf certificates for all components (Server, Caches, Database, Vault).
  - Supports native **cert-manager** (`cert-manager.io/v1`) integration, pre-existing TLS Secrets, or client certificate verification (mTLS).
- **Dedicated Observability & Rate-Limiting Caches**:
  - Dedicated Redis or Valkey StatefulSets for isolated telemetry caching (`OBSERVABILITY_REDIS_URL`) and distributed rate limiting (`RATE_LIMIT_CACHE_URL`).
- **Flexible Tool Registry Backends**:
  - **PostgreSQL 17 + pgvector**: Native vector embeddings (`vector(1536)`), HNSW / IVFFlat cosine search, and JSONB tool definitions.
  - **MongoDB 8.0**: Document-based tool storage with index initialization.
  - **Redis 7.4**: Fast in-memory key-value tool catalog with automated seeding.
  - **External Databases**: Bring your own managed Cloud SQL, RDS, Atlas, or ElastiCache.
- **HashiCorp Vault Integration**:
  - Deploy in-cluster Vault or integrate with an external corporate Vault (supporting both agentless in-memory RAM disk initContainers and Vault Agent Sidecar Injectors).
- **Production Hardened & GitOps Ready**:
  - Non-root user (`10001:10001`), read-only root filesystems, resource limits, readiness/liveness probes, HorizontalPodAutoscaler (HPA), and PodDisruptionBudget (PDB).
  - Native Kustomize / GKE Config Sync / ArgoCD / Flux support via root `kustomization.yaml`.

---

## Repository Structure

```text
secure-mcp-helm-charts/
├── README.md                               # This file
├── documentation.md                        # Comprehensive 900+ line technical reference & architecture guide
├── kustomization.yaml                      # Kustomize entrypoint for GKE Config Sync & GitOps
└── charts/
    ├── secure-mcp/                         # Main chart (Server + Caches + Database + Vault)
    │   ├── Chart.yaml
    │   ├── values.yaml                     # Default values (zero clear-text secrets)
    │   ├── values.schema.json              # Strict JSON Schema validation
    │   ├── scripts/
    │   │   ├── helm-install.sh             # Zero-cleartext install/render CLI helper
    │   │   ├── bootstrap-secrets.sh        # One-shot credential & TLS secret bootstrapper
    │   │   └── generate-tls-certs.sh       # Offline / GitOps TLS certificate generator
    │   └── templates/                      # Hardened Kubernetes workload & networking templates
    └── secure-mcp-certs/                   # Standalone PKI & TLS certificate chart
        ├── Chart.yaml
        ├── values.yaml
        └── templates/                      # cert-manager or direct Secret templates
```

---

## Prerequisites & Cluster Compatibility

Before installing, ensure you have:

1. **Kubernetes Cluster `1.23+`** (Compatible with Kubernetes `1.23` through `1.32+`).
2. **Helm `3.8+` or `4.x`** installed locally (`helm version`).
3. **Default StorageClass** (required for persistent stateful components: PostgreSQL, MongoDB, Redis, or Vault):
   ```bash
   kubectl get storageclass
   ```
   *(Ensure one StorageClass is marked `(default)` or configure `*.persistence.storageClass` in your values).*
4. **Host Tools**: `kubectl`, `openssl`, and `bash`.

### Cluster Compatibility Matrix

| Environment | Supported | Notes |
| :--- | :---: | :--- |
| **Local (Kind, Minikube, k3s, Colima)** | ✅ | Works out of the box with default StorageClass (e.g. `standard` / `local-path`). |
| **GKE Standard** | ✅ | Fully supported with `standard-rwo` storage and GKE Ingress / NGINX. |
| **GKE Autopilot** | ✅ | Fully supported. When using `cert-manager`, set `global.leaderElection.namespace=cert-manager`. |
| **AWS EKS** | ✅ | Requires **AWS EBS CSI Driver** installed for `gp2` / `gp3` storage claims. |
| **Azure AKS** | ✅ | Fully supported using default `managed-csi` StorageClass. |
| **OpenShift / Tanzu** | ✅ | Compatible with custom SCC / PodSecurityStandards (`RunAsUser: 10001`). |

---

## Quick Start (Install in under 2 minutes)

Because Secure MCP strictly forbids clear-text passwords in `values.yaml`, choose one of the simple workflows below to install on any Kubernetes cluster:

### Option A: One-Shot Automatic Install (Fastest)

The bundled helper script [`helm-install.sh`](./charts/secure-mcp/scripts/helm-install.sh) generates strong cryptographic credentials in memory, pipes them securely to Helm via `stdin` (`-f -`), and installs the chart immediately:

```bash
# 1. Clone the repository
git clone https://github.com/nmeric1/secure-mcp-helm-charts.git
cd secure-mcp-helm-charts

# 2. Deploy to the 'mcp-prod' namespace (creates namespace and auto-generates TLS certificates)
./charts/secure-mcp/scripts/helm-install.sh \
  --from-env \
  --release secure-mcp \
  --namespace mcp-prod \
  -- --create-namespace
```

> **What just happened?**
> - Generated 32-byte cryptographic random passwords for Observability Cache, Rate-Limit Cache, PostgreSQL, and Vault.
> - Passed them over standard input to `helm upgrade --install` (nothing written to disk, no secrets visible in process list `ps aux`).
> - Helm deployed the Secure MCP Server, PostgreSQL 17 (`pgvector`), Rate-Limiting Redis, Observability Redis, and Vault over end-to-end TLS!

---

### Option B: GitOps & Pre-Provisioned Secrets (`bootstrap-secrets.sh`)

Ideal for production clusters, CI/CD pipelines, and GitOps engines (ArgoCD, Flux, GKE Config Sync):

```bash
# 1. Provision Kubernetes Secrets directly into the cluster
./charts/secure-mcp/scripts/bootstrap-secrets.sh \
  --namespace mcp-prod \
  --release secure-mcp

# 2. Install the Helm chart referencing the pre-existing Secrets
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

### Option C: Pure Helm with Individual Secret Files (`--set-file`)

If you prefer standard native Helm commands with file-based secret isolation:

```bash
# 1. Create a secure local directory (chmod 0700)
install -d -m 0700 /tmp/mcp-secrets
openssl rand -base64 32 > /tmp/mcp-secrets/obs.pass
openssl rand -base64 32 > /tmp/mcp-secrets/rl.pass
openssl rand -base64 32 > /tmp/mcp-secrets/pg.pass
openssl rand -base64 32 > /tmp/mcp-secrets/vault.token
chmod 0600 /tmp/mcp-secrets/*

# 2. Install with Helm --set-file
helm upgrade --install secure-mcp ./charts/secure-mcp \
  --namespace mcp-prod \
  --create-namespace \
  --set-file credentials.files.observabilityCachePassword=/tmp/mcp-secrets/obs.pass \
  --set-file credentials.files.rateLimitCachePassword=/tmp/mcp-secrets/rl.pass \
  --set-file credentials.files.postgresPassword=/tmp/mcp-secrets/pg.pass \
  --set-file credentials.files.vaultRootToken=/tmp/mcp-secrets/vault.token

# 3. Clean up the temporary secret files
rm -rf /tmp/mcp-secrets
```

---

## Cluster-Specific Installation Guides

### 1. Local Clusters (Kind / Minikube / k3s)

For local development or testing with Minikube, Kind, or k3s:

```bash
# Verify your local cluster has a default StorageClass
kubectl get storageclass

# Deploy in seconds
./charts/secure-mcp/scripts/helm-install.sh \
  --from-env \
  --release secure-mcp \
  --namespace mcp-dev \
  -- --create-namespace

# Forward port 8000 to your host
kubectl -n mcp-dev port-forward svc/secure-mcp 8000:8000
```

Access the health check from another terminal:
```bash
# Extract the auto-generated Cluster CA certificate
kubectl -n mcp-dev get secret secure-mcp-ca-tls -o jsonpath='{.data.ca\.crt}' | base64 -d > /tmp/mcp-ca.crt

# Test HTTPS endpoint
curl --cacert /tmp/mcp-ca.crt https://localhost:8000/healthz
```

---

### 2. Google Kubernetes Engine (GKE Autopilot & Standard)

#### Prerequisites & `cert-manager` on GKE Autopilot

On **GKE Autopilot**, `kube-system` is protected by GKE Warden. If using `cert-manager`, install it with Helm setting `global.leaderElection.namespace=cert-manager`:

```bash
helm upgrade --install cert-manager oci://quay.io/jetstack/charts/cert-manager \
  --version v1.21.3 \
  --namespace cert-manager \
  --create-namespace \
  --set crds.enabled=true \
  --set global.leaderElection.namespace=cert-manager

kubectl wait --for=condition=Available deployment --all -n cert-manager --timeout=120s
```

#### Deploying via GKE Config Delivery / Config Sync

This repository contains a root [`kustomization.yaml`](./kustomization.yaml) designed for deterministic GitOps sync:

1. **Bootstrap Secrets on GKE:**
   ```bash
   ./charts/secure-mcp/scripts/bootstrap-secrets.sh \
     --namespace mcp-prod \
     --tls-method cert-manager
   ```

2. **Configure Config Sync (`RootSync`):**
   ```yaml
   apiVersion: configsync.gke.io/v1beta1
   kind: RootSync
   metadata:
     name: secure-mcp-sync
     namespace: config-management-system
   spec:
     sourceFormat: unstructured
     sourceType: git
     git:
       repo: https://github.com/nmeric1/secure-mcp-helm-charts.git
       branch: master
       dir: "." # Root directory containing kustomization.yaml
       auth: token
       secretRef:
         name: git-creds
   ```

*(See [Mode 5 in documentation.md](./documentation.md#mode-5-deploying-on-gke-with-config-delivery--config-sync) for detailed step-by-step instructions).*

---

### 3. Amazon EKS

1. **Enable the AWS EBS CSI Driver** (required for persistent volumes like PostgreSQL and Redis):
   ```bash
   aws eks create-addon \
     --cluster-name <CLUSTER_NAME> \
     --addon-name aws-ebs-csi-driver
   ```

2. **Deploy with `gp3` StorageClass**:
   ```bash
   ./charts/secure-mcp/scripts/helm-install.sh \
     --from-env \
     --release secure-mcp \
     --namespace mcp-prod \
     -- --create-namespace \
     --set toolsDatabase.postgres.persistence.storageClass="gp3" \
     --set rateLimitCache.persistence.storageClass="gp3" \
     --set observabilityCache.persistence.storageClass="gp3"
   ```

3. **Ingress with AWS Load Balancer Controller (ALB)**:
   ```yaml
   ingress:
     enabled: true
     className: alb
     annotations:
       alb.ingress.kubernetes.io/scheme: internet-facing
       alb.ingress.kubernetes.io/target-type: ip
       alb.ingress.kubernetes.io/backend-protocol: HTTPS
   ```

---

### 4. Microsoft Azure AKS

1. Azure AKS comes with `managed-csi` StorageClass by default.
2. Deploy directly:
   ```bash
   ./charts/secure-mcp/scripts/helm-install.sh \
     --from-env \
     --release secure-mcp \
     --namespace mcp-prod \
     -- --create-namespace \
     --set toolsDatabase.postgres.persistence.storageClass="managed-csi"
   ```

---

## Credential Delivery Modes

Secure MCP offers five flexible methods to supply credentials while preserving zero clear-text in Git:

| Mode | Command / Flag | Use Case |
| :--- | :--- | :--- |
| **1. Secure Files** | `--secrets-file <file>` or `--password-dir <dir>` | Dedicated secure bastion host or local dev with 0600 secret files. |
| **2. Host Environment** | `--from-env` (reads `MCP_*` variables) | CI/CD pipelines (GitHub Actions, GitLab CI, Cloud Build). Streamed via `stdin`. |
| **3. Pre-Existing Secrets** | `credentials.source=existingSecret` | External Secrets Operator, SealedSecrets, Vault Agent, or manual GitOps bootstrap. |
| **4. HashiCorp Vault** | `credentials.source=vault` | Zero Kubernetes password secrets; fetched directly from Vault into in-memory tmpfs. |
| **5. CSI Secret Store** | `credentials.source=file` + `filePaths` | AWS Secrets Manager, Azure Key Vault, or GCP Secret Manager CSI Driver. |

Detailed examples and parameter references are in [Section 5 of documentation.md](./documentation.md#5-installation--credential-delivery-modes).

---

## TLS & Certificate Management

End-to-end TLS is **enabled by default** (`tls.enabled=true`).

- **Auto-Generated PKI (Default)**: Helm automatically generates a 10-year Cluster CA and signed component leaf certificates with appropriate DNS Subject Alternative Names (SANs) for all internal services.
- **Automated `cert-manager`**:
  Install `cert-manager` and deploy the helper chart:
  ```bash
  helm upgrade --install secure-mcp-certs ./charts/secure-mcp-certs \
    --namespace mcp-prod --create-namespace \
    --set mode=cert-manager
  ```
  Or enable inline cert-manager resources in the main chart with `tls.autoGenerate=false` and `tls.certManager.enabled=true`.
- **Pre-Existing Certificates**:
  Set `tls.autoGenerate=false` and supply secret names: `tls.caExistingSecret`, `tls.serverExistingSecret`, `tls.rateLimitCacheExistingSecret`, `tls.observabilityCacheExistingSecret`, `tls.toolsDatabaseExistingSecret`, and `tls.vaultExistingSecret`.

---

## Verifying Your Deployment

Check all pods, services, and PVCs:

```bash
kubectl get pods,svc,pvc -n mcp-prod
```

Expected output:
```text
NAME                                  READY   STATUS    RESTARTS   AGE
pod/secure-mcp-7d4bf6488d-abcde       1/1     Running   0          2m
pod/secure-mcp-rate-limit-cache-0     1/1     Running   0          2m
pod/secure-mcp-observability-cache-0  1/1     Running   0          2m
pod/secure-mcp-tools-db-postgres-0    1/1     Running   0          2m
pod/secure-mcp-vault-0                1/1     Running   0          2m
```

### Test Connectivity via Port Forward

```bash
# 1. Forward the Secure MCP Server port
kubectl -n mcp-prod port-forward svc/secure-mcp 8000:8000 &

# 2. Extract Cluster CA
kubectl -n mcp-prod get secret secure-mcp-ca-tls -o jsonpath='{.data.ca\.crt}' | base64 -d > /tmp/mcp-ca.crt

# 3. Test liveness and readiness probes
curl --cacert /tmp/mcp-ca.crt https://localhost:8000/healthz
curl --cacert /tmp/mcp-ca.crt https://localhost:8000/readyz

# 4. Check system telemetry
curl --cacert /tmp/mcp-ca.crt https://localhost:8000/observability/system
```

---

## Day-2 Operations & Maintenance

### In-Cluster Vault Initialization (Standalone Mode)

When using in-cluster Vault in `mode: "standalone"` (default), initialize and unseal it after first deployment:

```bash
kubectl -n mcp-prod exec -it secure-mcp-vault-0 -- vault operator init
kubectl -n mcp-prod exec -it secure-mcp-vault-0 -- vault operator unseal <UNSEAL_KEY>
```
*(Alternatively, set `vault.mode="dev"` for non-production environments to have Vault auto-initialized and auto-unsealed).*

### Upgrades

Upgrading values or changing container versions:

```bash
./charts/secure-mcp/scripts/helm-install.sh \
  --from-env \
  --release secure-mcp \
  --namespace mcp-prod \
  -- --reuse-values \
  --set image.tag="v0.2.0"
```

### Uninstallation & Storage Cleanup

```bash
helm uninstall secure-mcp -n mcp-prod

# Kubernetes intentionally preserves PersistentVolumeClaims (PVCs) on uninstall to avoid accidental data loss.
# Delete PVCs only if you want to permanently delete all persisted database and cache data:
kubectl -n mcp-prod delete pvc -l app.kubernetes.io/instance=secure-mcp
```

---

## Comprehensive Documentation

For complete technical details, reference tables, and advanced configuration options, see:

- 📖 **[Full Chart Documentation (documentation.md)](./documentation.md)**:
  - Deep-dive into template rendering and runtime bootstrap architecture.
  - Full configuration parameters table (100+ parameters).
  - Advanced Ingress, HPA, and PDB setups.
  - Multi-tenant OAuth2 and Gateway configuration.
  - Comprehensive troubleshooting guide.
- 🔐 **[`secure-mcp` Chart Reference (charts/secure-mcp/README.md)](./charts/secure-mcp/README.md)**
- 📜 **[`secure-mcp-certs` PKI Chart Reference (charts/secure-mcp-certs/README.md)](./charts/secure-mcp-certs/README.md)**

---

## License

This project is licensed under the MIT License - see the [LICENSE](./LICENSE) file for details.
