{{/*
Expand the name of the chart.
*/}}
{{- define "secure-mcp.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
*/}}
{{- define "secure-mcp.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "secure-mcp.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common chart labels (without component-specific label)
*/}}
{{- define "secure-mcp.commonLabels" -}}
helm.sh/chart: {{ include "secure-mcp.chart" . }}
app.kubernetes.io/name: {{ include "secure-mcp.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Common labels (for server resources)
*/}}
{{- define "secure-mcp.labels" -}}
{{ include "secure-mcp.commonLabels" . }}
app.kubernetes.io/component: server
{{- end }}

{{/*
Server selector labels
*/}}
{{- define "secure-mcp.selectorLabels" -}}
app.kubernetes.io/name: {{ include "secure-mcp.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: server
{{- end }}

{{/*
Create the name of the service account to use
*/}}
{{- define "secure-mcp.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "secure-mcp.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Server secret name
*/}}
{{- define "secure-mcp.serverSecretName" -}}
{{- if .Values.server.oauth.existingSecret }}
{{- .Values.server.oauth.existingSecret }}
{{- else }}
{{- printf "%s-server" (include "secure-mcp.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{/* =========================================================================
   TLS / HTTPS Secret Name Helpers
   ========================================================================= */}}

{{- define "secure-mcp.tls.caSecretName" -}}
{{- if .Values.tls.caExistingSecret -}}
{{- .Values.tls.caExistingSecret -}}
{{- else -}}
{{- printf "%s-ca-tls" (include "secure-mcp.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{- define "secure-mcp.tls.serverSecretName" -}}
{{- if .Values.tls.serverExistingSecret -}}
{{- .Values.tls.serverExistingSecret -}}
{{- else -}}
{{- printf "%s-server-tls" (include "secure-mcp.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{- define "secure-mcp.tls.rateLimitCacheSecretName" -}}
{{- if .Values.tls.rateLimitCacheExistingSecret -}}
{{- .Values.tls.rateLimitCacheExistingSecret -}}
{{- else -}}
{{- printf "%s-rate-limit-cache-tls" (include "secure-mcp.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{- define "secure-mcp.tls.observabilityCacheSecretName" -}}
{{- if .Values.tls.observabilityCacheExistingSecret -}}
{{- .Values.tls.observabilityCacheExistingSecret -}}
{{- else -}}
{{- printf "%s-observability-cache-tls" (include "secure-mcp.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{- define "secure-mcp.tls.toolsDbSecretName" -}}
{{- if .Values.tls.toolsDatabaseExistingSecret -}}
{{- .Values.tls.toolsDatabaseExistingSecret -}}
{{- else -}}
{{- printf "%s-tools-db-tls" (include "secure-mcp.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{- define "secure-mcp.tls.vaultSecretName" -}}
{{- if .Values.tls.vaultExistingSecret -}}
{{- .Values.tls.vaultExistingSecret -}}
{{- else -}}
{{- printf "%s-vault-tls" (include "secure-mcp.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{/* =========================================================================
   Zero-Cleartext Credential Resolution & Vault Injection Helpers
   ========================================================================= */}}

{{/*
Normalize and validate an environment variable name (accepts "VAR", "$VAR", or "${VAR}").
Fails if the value is not a valid POSIX environment variable identifier (preventing raw clear-text passwords).
*/}}
{{- define "secure-mcp.normalizeEnvVarName" -}}
{{- $raw := trim (default "" .value) -}}
{{- if $raw -}}
{{- $clean := $raw -}}
{{- if and (hasPrefix "${" $clean) (hasSuffix "}" $clean) -}}
{{- $clean = substr 2 (sub (len $clean) 1) $clean | trim -}}
{{- else if hasPrefix "$" $clean -}}
{{- $clean = trimPrefix "$" $clean | trim -}}
{{- end -}}
{{- if not (regexMatch "^[A-Za-z_][A-Za-z0-9_]*$" $clean) -}}
{{- fail (printf "Invalid environment variable name '%s' in '%s': expected an environment variable identifier (e.g. 'MCP_SECRET_VAR'), never a clear-text password." $raw .label) -}}
{{- end -}}
{{- $clean -}}
{{- end -}}
{{- end }}

{{/*
Validate that a connection URL/DSN/URI does not embed a literal clear-text password in userinfo.
Allows $(ENV_VAR) Kubernetes variable interpolation placeholders.
*/}}
{{- define "secure-mcp.assertNoCleartextUrlPassword" -}}
{{- $url := trim (default "" .url) -}}
{{- if $url -}}
{{- if and (regexMatch "^[a-zA-Z][a-zA-Z0-9+.-]*://[^/@]*:[^/@]+@" $url) (not (regexMatch "^[a-zA-Z][a-zA-Z0-9+.-]*://[^/@]*:\\$\\([A-Za-z_][A-Za-z0-9_]*\\)@" $url)) -}}
{{- fail (printf "Clear-text password detected in '%s'. Never embed literal passwords in URLs/DSNs; use $(ENV_VAR) interpolation with a secure file, environment variable, existingSecret, or Vault." .label) -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
Redact any userinfo from a URL before printing in NOTES.txt.
*/}}
{{- define "secure-mcp.redactUrl" -}}
{{- regexReplaceAll "^([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@]+@" (default "" .) "${1}***@" -}}
{{- end }}

{{/*
Effective Vault URL used by credentials.vault (falls back to in-cluster Vault or secretManager.externalVaultAddr).
*/}}
{{- define "secure-mcp.credentials.vault.address" -}}
{{- $cv := default (dict) .Values.credentials.vault -}}
{{- if $cv.address -}}
{{- trimSuffix "/" $cv.address -}}
{{- else -}}
{{- trimSuffix "/" (include "secure-mcp.vault.addr" .) -}}
{{- end -}}
{{- end }}

{{/*
Parse a Vault secret reference "<path>#<field>" (stripping optional "<mount>/data/" or "<mount>/" prefix).
*/}}
{{- define "secure-mcp.parseVaultRef" -}}
{{- $raw := trim (default "" .ref) -}}
{{- $mount := trimAll "/" (default "secret" .mountPoint) -}}
{{- $defField := default "password" .defaultField -}}
{{- $parts := splitList "#" $raw -}}
{{- $rawPath := trimAll "/" (index $parts 0) -}}
{{- $field := $defField -}}
{{- if and (gt (len $parts) 1) (index $parts 1) -}}
{{- $field = trim (index $parts 1) -}}
{{- end -}}
{{- $dataPrefix := printf "%s/data/" $mount -}}
{{- $mountPrefix := printf "%s/" $mount -}}
{{- $cleanPath := $rawPath -}}
{{- if hasPrefix $dataPrefix $cleanPath -}}
{{- $cleanPath = trimPrefix $dataPrefix $cleanPath -}}
{{- else if hasPrefix $mountPrefix $cleanPath -}}
{{- $cleanPath = trimPrefix $mountPrefix $cleanPath -}}
{{- end -}}
{{- mustToJson (dict "path" $cleanPath "field" $field) -}}
{{- end }}

{{/*
Generic credential resolver returning JSON:
{
  "mode": "vault" | "file" | "env" | "existingSecret" | "fileContent" | "none",
  "filePath": "<container file path when mode is vault or file>",
  "envVar": "<container env var name>",
  "vaultPath": "<vault secret path>",
  "vaultField": "<vault field key>",
  "secretFileName": "<secret file basename>"
}
*/}}
{{- define "secure-mcp.resolveCredential" -}}
{{- $root := .root -}}
{{- $credsCfg := default (dict) $root.Values.credentials -}}
{{- $sourcePolicy := default "auto" $credsCfg.source -}}
{{- if not (has $sourcePolicy (list "auto" "file" "env" "vault" "existingSecret")) -}}
{{- fail (printf "Invalid credentials.source '%s': expected 'auto', 'file', 'env', 'vault', or 'existingSecret'." $sourcePolicy) -}}
{{- end -}}
{{- $cv := default (dict) $credsCfg.vault -}}
{{- $mount := default (default "secret" $root.Values.vault.mountPoint) $cv.mountPoint -}}
{{- $vaultRef := trim (default "" .vaultRef) -}}
{{- $filePath := trim (default "" .filePath) -}}
{{- $envName := include "secure-mcp.normalizeEnvVarName" (dict "value" .envName "label" .envLabel) -}}
{{- $existingSecret := trim (default "" .existingSecret) -}}
{{- $fileContent := default "" .fileContent | trimSuffix "\n" | trimSuffix "\r" -}}
{{- $mode := "none" -}}
{{- if eq $sourcePolicy "vault" -}}
  {{- if $vaultRef -}}{{- $mode = "vault" -}}{{- end -}}
{{- else if eq $sourcePolicy "file" -}}
  {{- if $filePath -}}{{- $mode = "file" -}}
  {{- else if $fileContent -}}{{- $mode = "fileContent" -}}{{- end -}}
{{- else if eq $sourcePolicy "env" -}}
  {{- if $envName -}}{{- $mode = "env" -}}
  {{- else if $existingSecret -}}{{- $mode = "existingSecret" -}}{{- end -}}
{{- else if eq $sourcePolicy "existingSecret" -}}
  {{- if $existingSecret -}}{{- $mode = "existingSecret" -}}{{- end -}}
{{- else -}}
  {{- if $vaultRef -}}{{- $mode = "vault" -}}
  {{- else if $filePath -}}{{- $mode = "file" -}}
  {{- else if $envName -}}{{- $mode = "env" -}}
  {{- else if $existingSecret -}}{{- $mode = "existingSecret" -}}
  {{- else if $fileContent -}}{{- $mode = "fileContent" -}}{{- end -}}
{{- end -}}
{{- if and .required (eq $mode "none") -}}
{{- fail (printf "Missing required credential for '%s' (credentials.source=%s). No clear-text default password exists. Pass it when running helm via:\n  1. Secure file:          --set-file %s=/path/to/secret  (or -f /secure/secrets.yaml, or mounted %s=/run/secrets/...)\n  2. Environment variable: --set %s=ENV_VAR_NAME  (with existingSecret / extraEnvFrom, or scripts/helm-install.sh --from-env)\n  3. Pre-existing Secret:  --set %s=my-k8s-secret\n  4. HashiCorp Vault:      --set credentials.vault.enabled=true --set %s=path/to/secret#%s" .component $sourcePolicy .fileContentKey .filePathKey .envKey .existingSecretKey .vaultKey (default "password" .defaultVaultField)) -}}
{{- end -}}
{{- $effFilePath := "" -}}
{{- $vaultPath := "" -}}
{{- $vaultField := default "password" .defaultVaultField -}}
{{- if eq $mode "vault" -}}
  {{- $vAddr := include "secure-mcp.credentials.vault.address" $root -}}
  {{- if not $vAddr -}}
    {{- fail (printf "Vault credential '%s' configured for '%s', but no Vault address is set. Provide credentials.vault.address, secretManager.externalVaultAddr, or vault.enabled=true." $vaultRef .component) -}}
  {{- end -}}
  {{- $parsed := fromJson (include "secure-mcp.parseVaultRef" (dict "ref" $vaultRef "defaultField" $vaultField "mountPoint" $mount)) -}}
  {{- $vaultPath = $parsed.path -}}
  {{- $vaultField = $parsed.field -}}
  {{- if $cv.agentInject -}}
    {{- $effFilePath = printf "/vault/secrets/%s" .secretFileName -}}
  {{- else -}}
    {{- $effFilePath = printf "/run/mcp-secrets/%s" .secretFileName -}}
  {{- end -}}
{{- else if eq $mode "file" -}}
  {{- $effFilePath = $filePath -}}
{{- end -}}
{{- $effEnvVar := default .defaultEnvVar $envName -}}
{{- mustToJson (dict "mode" $mode "filePath" $effFilePath "envVar" $effEnvVar "vaultPath" $vaultPath "vaultField" $vaultField "secretFileName" .secretFileName "fileContent" $fileContent) -}}
{{- end }}

{{/*
Per-component credential resolvers
*/}}
{{- define "secure-mcp.cred.observabilityCache" -}}
{{- $creds := default (dict) .Values.credentials -}}
{{- $files := default (dict) $creds.files -}}
{{- $paths := default (dict) $creds.filePaths -}}
{{- $envs := default (dict) $creds.env -}}
{{- $vlt := default (dict) (default (dict) $creds.vault).secrets -}}
{{- $deployObs := ne (include "secure-mcp.observabilityCache.shouldDeploy" .) "" -}}
{{- $auth := .Values.observabilityCache.auth -}}
{{- include "secure-mcp.resolveCredential" (dict
  "root" .
  "component" "observabilityCache"
  "required" (and $deployObs $auth.enabled)
  "vaultRef" (coalesce $auth.vaultSecret $vlt.observabilityCachePassword)
  "defaultVaultField" "password"
  "secretFileName" "observability-cache-password"
  "filePath" (coalesce $auth.passwordFile $paths.observabilityCachePassword)
  "envName" (coalesce $auth.passwordEnv $envs.observabilityCachePassword)
  "envLabel" "observabilityCache.auth.passwordEnv"
  "defaultEnvVar" "OBSERVABILITY_CACHE_PASSWORD"
  "existingSecret" $auth.existingSecret
  "fileContent" (coalesce $auth.passwordFileContent $files.observabilityCachePassword)
  "fileContentKey" "credentials.files.observabilityCachePassword"
  "filePathKey" "observabilityCache.auth.passwordFile"
  "envKey" "credentials.env.observabilityCachePassword"
  "existingSecretKey" "observabilityCache.auth.existingSecret"
  "vaultKey" "credentials.vault.secrets.observabilityCachePassword"
) -}}
{{- end }}

{{- define "secure-mcp.cred.rateLimitCache" -}}
{{- $creds := default (dict) .Values.credentials -}}
{{- $files := default (dict) $creds.files -}}
{{- $paths := default (dict) $creds.filePaths -}}
{{- $envs := default (dict) $creds.env -}}
{{- $vlt := default (dict) (default (dict) $creds.vault).secrets -}}
{{- $auth := .Values.rateLimitCache.auth -}}
{{- include "secure-mcp.resolveCredential" (dict
  "root" .
  "component" "rateLimitCache"
  "required" (and .Values.rateLimitCache.enabled $auth.enabled)
  "vaultRef" (coalesce $auth.vaultSecret $vlt.rateLimitCachePassword)
  "defaultVaultField" "password"
  "secretFileName" "rate-limit-cache-password"
  "filePath" (coalesce $auth.passwordFile $paths.rateLimitCachePassword)
  "envName" (coalesce $auth.passwordEnv $envs.rateLimitCachePassword)
  "envLabel" "rateLimitCache.auth.passwordEnv"
  "defaultEnvVar" "RATE_LIMIT_CACHE_PASSWORD"
  "existingSecret" $auth.existingSecret
  "fileContent" (coalesce $auth.passwordFileContent $files.rateLimitCachePassword)
  "fileContentKey" "credentials.files.rateLimitCachePassword"
  "filePathKey" "rateLimitCache.auth.passwordFile"
  "envKey" "credentials.env.rateLimitCachePassword"
  "existingSecretKey" "rateLimitCache.auth.existingSecret"
  "vaultKey" "credentials.vault.secrets.rateLimitCachePassword"
) -}}
{{- end }}

{{- define "secure-mcp.cred.postgres" -}}
{{- $creds := default (dict) .Values.credentials -}}
{{- $files := default (dict) $creds.files -}}
{{- $paths := default (dict) $creds.filePaths -}}
{{- $envs := default (dict) $creds.env -}}
{{- $vlt := default (dict) (default (dict) $creds.vault).secrets -}}
{{- $dbType := include "secure-mcp.toolsDb.type" . -}}
{{- $auth := .Values.toolsDatabase.postgres.auth -}}
{{- include "secure-mcp.resolveCredential" (dict
  "root" .
  "component" "toolsDatabase.postgres"
  "required" (and .Values.toolsDatabase.deploy (eq $dbType "postgres"))
  "vaultRef" (coalesce $auth.vaultSecret $vlt.postgresPassword)
  "defaultVaultField" "password"
  "secretFileName" "tools-postgres-password"
  "filePath" (coalesce $auth.passwordFile $paths.postgresPassword)
  "envName" (coalesce $auth.passwordEnv $envs.postgresPassword)
  "envLabel" "toolsDatabase.postgres.auth.passwordEnv"
  "defaultEnvVar" "TOOLS_POSTGRES_PASSWORD"
  "existingSecret" $auth.existingSecret
  "fileContent" (coalesce $auth.passwordFileContent $files.postgresPassword)
  "fileContentKey" "credentials.files.postgresPassword"
  "filePathKey" "toolsDatabase.postgres.auth.passwordFile"
  "envKey" "credentials.env.postgresPassword"
  "existingSecretKey" "toolsDatabase.postgres.auth.existingSecret"
  "vaultKey" "credentials.vault.secrets.postgresPassword"
) -}}
{{- end }}

{{- define "secure-mcp.cred.mongodb" -}}
{{- $creds := default (dict) .Values.credentials -}}
{{- $files := default (dict) $creds.files -}}
{{- $paths := default (dict) $creds.filePaths -}}
{{- $envs := default (dict) $creds.env -}}
{{- $vlt := default (dict) (default (dict) $creds.vault).secrets -}}
{{- $dbType := include "secure-mcp.toolsDb.type" . -}}
{{- $auth := .Values.toolsDatabase.mongodb.auth -}}
{{- include "secure-mcp.resolveCredential" (dict
  "root" .
  "component" "toolsDatabase.mongodb"
  "required" (and .Values.toolsDatabase.deploy (eq $dbType "mongodb") $auth.enabled)
  "vaultRef" (coalesce $auth.vaultSecret $vlt.mongodbRootPassword)
  "defaultVaultField" "password"
  "secretFileName" "tools-mongodb-password"
  "filePath" (coalesce $auth.rootPasswordFile $paths.mongodbRootPassword)
  "envName" (coalesce $auth.rootPasswordEnv $envs.mongodbRootPassword)
  "envLabel" "toolsDatabase.mongodb.auth.rootPasswordEnv"
  "defaultEnvVar" "TOOLS_MONGODB_PASSWORD"
  "existingSecret" $auth.existingSecret
  "fileContent" (coalesce $auth.rootPasswordFileContent $files.mongodbRootPassword)
  "fileContentKey" "credentials.files.mongodbRootPassword"
  "filePathKey" "toolsDatabase.mongodb.auth.rootPasswordFile"
  "envKey" "credentials.env.mongodbRootPassword"
  "existingSecretKey" "toolsDatabase.mongodb.auth.existingSecret"
  "vaultKey" "credentials.vault.secrets.mongodbRootPassword"
) -}}
{{- end }}

{{- define "secure-mcp.cred.toolsRedis" -}}
{{- $creds := default (dict) .Values.credentials -}}
{{- $files := default (dict) $creds.files -}}
{{- $paths := default (dict) $creds.filePaths -}}
{{- $envs := default (dict) $creds.env -}}
{{- $vlt := default (dict) (default (dict) $creds.vault).secrets -}}
{{- $dbType := include "secure-mcp.toolsDb.type" . -}}
{{- $auth := .Values.toolsDatabase.redis.auth -}}
{{- include "secure-mcp.resolveCredential" (dict
  "root" .
  "component" "toolsDatabase.redis"
  "required" (and .Values.toolsDatabase.deploy (eq $dbType "redis") $auth.enabled)
  "vaultRef" (coalesce $auth.vaultSecret $vlt.toolsRedisPassword)
  "defaultVaultField" "password"
  "secretFileName" "tools-redis-password"
  "filePath" (coalesce $auth.passwordFile $paths.toolsRedisPassword)
  "envName" (coalesce $auth.passwordEnv $envs.toolsRedisPassword)
  "envLabel" "toolsDatabase.redis.auth.passwordEnv"
  "defaultEnvVar" "TOOLS_REDIS_PASSWORD"
  "existingSecret" $auth.existingSecret
  "fileContent" (coalesce $auth.passwordFileContent $files.toolsRedisPassword)
  "fileContentKey" "credentials.files.toolsRedisPassword"
  "filePathKey" "toolsDatabase.redis.auth.passwordFile"
  "envKey" "credentials.env.toolsRedisPassword"
  "existingSecretKey" "toolsDatabase.redis.auth.existingSecret"
  "vaultKey" "credentials.vault.secrets.toolsRedisPassword"
) -}}
{{- end }}

{{- define "secure-mcp.cred.vaultToken" -}}
{{- $creds := default (dict) .Values.credentials -}}
{{- $files := default (dict) $creds.files -}}
{{- $paths := default (dict) $creds.filePaths -}}
{{- $envs := default (dict) $creds.env -}}
{{- $cv := default (dict) $creds.vault -}}
{{- $auth := .Values.vault.auth -}}
{{- $mode := lower (default "standalone" .Values.vault.mode) -}}
{{- $smProvider := include "secure-mcp.secretManager.provider" . -}}
{{- $hasAltVaultAuth := or (not (empty .Values.secretManager.k8sRole)) (not (empty .Values.secretManager.approleExistingSecret)) (and $cv.enabled (ne (default "kubernetes" $cv.authMethod) "token")) -}}
{{- $needDevToken := and .Values.vault.enabled (eq $mode "dev") -}}
{{- $needSmToken := and (eq $smProvider "vault") (not $hasAltVaultAuth) -}}
{{- $keyEnv := include "secure-mcp.normalizeEnvVarName" (dict "value" (default "VAULT_TOKEN" .Values.secretManager.keyEnvVar) "label" "secretManager.keyEnvVar") -}}
{{- include "secure-mcp.resolveCredential" (dict
  "root" .
  "component" "vault.auth"
  "required" (or $needDevToken $needSmToken)
  "vaultRef" ""
  "defaultVaultField" "token"
  "secretFileName" "vault-token"
  "filePath" (coalesce $auth.rootTokenFile $paths.vaultRootToken $cv.tokenFile)
  "envName" (coalesce $auth.rootTokenEnv $envs.vaultRootToken $cv.tokenEnv)
  "envLabel" "vault.auth.rootTokenEnv"
  "defaultEnvVar" $keyEnv
  "existingSecret" (coalesce $auth.existingSecret $cv.tokenExistingSecret)
  "fileContent" (coalesce $auth.rootTokenFileContent $files.vaultRootToken)
  "fileContentKey" "credentials.files.vaultRootToken"
  "filePathKey" "vault.auth.rootTokenFile"
  "envKey" "credentials.env.vaultRootToken"
  "existingSecretKey" "vault.auth.existingSecret"
  "vaultKey" "secretManager.k8sRole"
) -}}
{{- end }}

{{- define "secure-mcp.cred.oauthClientId" -}}
{{- $creds := default (dict) .Values.credentials -}}
{{- $files := default (dict) $creds.files -}}
{{- $paths := default (dict) $creds.filePaths -}}
{{- $envs := default (dict) $creds.env -}}
{{- $vlt := default (dict) (default (dict) $creds.vault).secrets -}}
{{- $oa := .Values.server.oauth -}}
{{- include "secure-mcp.resolveCredential" (dict
  "root" .
  "component" "server.oauth.clientId"
  "required" false
  "vaultRef" (coalesce $oa.vaultClientIdSecret $vlt.oauthClientId)
  "defaultVaultField" "client_id"
  "secretFileName" "oauth-client-id"
  "filePath" (coalesce $oa.clientIdFile $paths.oauthClientId)
  "envName" (coalesce $oa.clientIdEnv $envs.oauthClientId)
  "envLabel" "server.oauth.clientIdEnv"
  "defaultEnvVar" "CLIENT_ID"
  "existingSecret" $oa.existingSecret
  "fileContent" (coalesce $oa.clientIdFileContent $files.oauthClientId)
  "fileContentKey" "credentials.files.oauthClientId"
  "filePathKey" "server.oauth.clientIdFile"
  "envKey" "credentials.env.oauthClientId"
  "existingSecretKey" "server.oauth.existingSecret"
  "vaultKey" "credentials.vault.secrets.oauthClientId"
) -}}
{{- end }}

{{- define "secure-mcp.cred.oauthClientSecret" -}}
{{- $creds := default (dict) .Values.credentials -}}
{{- $files := default (dict) $creds.files -}}
{{- $paths := default (dict) $creds.filePaths -}}
{{- $envs := default (dict) $creds.env -}}
{{- $vlt := default (dict) (default (dict) $creds.vault).secrets -}}
{{- $oa := .Values.server.oauth -}}
{{- include "secure-mcp.resolveCredential" (dict
  "root" .
  "component" "server.oauth.clientSecret"
  "required" false
  "vaultRef" (coalesce $oa.vaultClientSecretSecret $vlt.oauthClientSecret)
  "defaultVaultField" "client_secret"
  "secretFileName" "oauth-client-secret"
  "filePath" (coalesce $oa.clientSecretFile $paths.oauthClientSecret)
  "envName" (coalesce $oa.clientSecretEnv $envs.oauthClientSecret)
  "envLabel" "server.oauth.clientSecretEnv"
  "defaultEnvVar" "CLIENT_SECRET"
  "existingSecret" $oa.existingSecret
  "fileContent" (coalesce $oa.clientSecretFileContent $files.oauthClientSecret)
  "fileContentKey" "credentials.files.oauthClientSecret"
  "filePathKey" "server.oauth.clientSecretFile"
  "envKey" "credentials.env.oauthClientSecret"
  "existingSecretKey" "server.oauth.existingSecret"
  "vaultKey" "credentials.vault.secrets.oauthClientSecret"
) -}}
{{- end }}

{{/*
Global validation guard rejecting any clear-text password fields, clear-text ConfigMap secrets,
clear-text URL passwords, invalid env var names, or missing required component credentials.
*/}}
{{- define "secure-mcp.validateNoCleartextPasswords" -}}
{{- if and (hasKey .Values.server.oauth "clientSecret") (not (empty (index .Values.server.oauth "clientSecret"))) -}}
{{- fail "Clear-text 'server.oauth.clientSecret' is forbidden. Pass OAuth client secrets via a secure file (--set-file credentials.files.oauthClientSecret=/path/to/file or server.oauth.clientSecretFile), environment variable (server.oauth.clientSecretEnv), existingSecret, or Vault (credentials.vault.secrets.oauthClientSecret / secretManager.clientSecretSecret)." -}}
{{- end -}}
{{- if and (hasKey .Values.observabilityCache.auth "password") (not (empty (index .Values.observabilityCache.auth "password"))) -}}
{{- fail "Clear-text 'observabilityCache.auth.password' is forbidden. Pass it via a secure file (--set-file credentials.files.observabilityCachePassword=/path/to/file or observabilityCache.auth.passwordFile), environment variable (observabilityCache.auth.passwordEnv), existingSecret, or Vault (credentials.vault.secrets.observabilityCachePassword)." -}}
{{- end -}}
{{- if and (hasKey .Values.rateLimitCache.auth "password") (not (empty (index .Values.rateLimitCache.auth "password"))) -}}
{{- fail "Clear-text 'rateLimitCache.auth.password' is forbidden. Pass it via a secure file (--set-file credentials.files.rateLimitCachePassword=/path/to/file or rateLimitCache.auth.passwordFile), environment variable (rateLimitCache.auth.passwordEnv), existingSecret, or Vault (credentials.vault.secrets.rateLimitCachePassword)." -}}
{{- end -}}
{{- if and (hasKey .Values.toolsDatabase.postgres.auth "password") (not (empty (index .Values.toolsDatabase.postgres.auth "password"))) -}}
{{- fail "Clear-text 'toolsDatabase.postgres.auth.password' is forbidden. Pass it via a secure file (--set-file credentials.files.postgresPassword=/path/to/file or toolsDatabase.postgres.auth.passwordFile), environment variable (toolsDatabase.postgres.auth.passwordEnv), existingSecret, or Vault (credentials.vault.secrets.postgresPassword)." -}}
{{- end -}}
{{- if and (hasKey .Values.toolsDatabase.mongodb.auth "rootPassword") (not (empty (index .Values.toolsDatabase.mongodb.auth "rootPassword"))) -}}
{{- fail "Clear-text 'toolsDatabase.mongodb.auth.rootPassword' is forbidden. Pass it via a secure file (--set-file credentials.files.mongodbRootPassword=/path/to/file or toolsDatabase.mongodb.auth.rootPasswordFile), environment variable (toolsDatabase.mongodb.auth.rootPasswordEnv), existingSecret, or Vault (credentials.vault.secrets.mongodbRootPassword)." -}}
{{- end -}}
{{- if and (hasKey .Values.toolsDatabase.redis.auth "password") (not (empty (index .Values.toolsDatabase.redis.auth "password"))) -}}
{{- fail "Clear-text 'toolsDatabase.redis.auth.password' is forbidden. Pass it via a secure file (--set-file credentials.files.toolsRedisPassword=/path/to/file or toolsDatabase.redis.auth.passwordFile), environment variable (toolsDatabase.redis.auth.passwordEnv), existingSecret, or Vault (credentials.vault.secrets.toolsRedisPassword)." -}}
{{- end -}}
{{- if and (hasKey .Values.vault.auth "rootToken") (not (empty (index .Values.vault.auth "rootToken"))) -}}
{{- fail "Clear-text 'vault.auth.rootToken' is forbidden. Pass it via a secure file (--set-file credentials.files.vaultRootToken=/path/to/file or vault.auth.rootTokenFile), environment variable (vault.auth.rootTokenEnv), existingSecret, or Vault Kubernetes/AppRole auth." -}}
{{- end -}}
{{- if and (hasKey .Values.vault "seedSecrets") (not (empty (index .Values.vault "seedSecrets"))) -}}
{{- fail "Clear-text 'vault.seedSecrets' in values is forbidden. Mount a Kubernetes Secret via 'vault.seedSecretsExistingSecret' instead." -}}
{{- end -}}
{{- $srvCfg := default (dict) .Values.server.serverConfig -}}
{{- if or (not (empty (index $srvCfg "client_secret"))) (not (empty (index (default (dict) (index $srvCfg "oauth")) "client_secret"))) (not (empty (index (default (dict) (index $srvCfg "auth")) "client_secret"))) -}}
{{- fail "Clear-text 'client_secret' inside 'server.serverConfig' ConfigMap is forbidden. Pass OAuth secrets via secure file, env var, existingSecret, or Vault." -}}
{{- end -}}
{{- $aoCfg := default (dict) .Values.server.agentOnboardingConfig -}}
{{- if not (empty (index $aoCfg "admin_api_key")) -}}
{{- fail "Clear-text 'admin_api_key' inside 'server.agentOnboardingConfig' ConfigMap is forbidden. Reference an environment variable via 'admin_api_key_env' or 'AGENT_ADMIN_API_KEY' instead." -}}
{{- end -}}
{{- include "secure-mcp.assertNoCleartextUrlPassword" (dict "url" .Values.observabilityCache.externalUrl "label" "observabilityCache.externalUrl") -}}
{{- include "secure-mcp.assertNoCleartextUrlPassword" (dict "url" .Values.rateLimitCache.externalUrl "label" "rateLimitCache.externalUrl") -}}
{{- include "secure-mcp.assertNoCleartextUrlPassword" (dict "url" .Values.toolsDatabase.postgres.externalDsn "label" "toolsDatabase.postgres.externalDsn") -}}
{{- include "secure-mcp.assertNoCleartextUrlPassword" (dict "url" .Values.toolsDatabase.mongodb.externalUri "label" "toolsDatabase.mongodb.externalUri") -}}
{{- include "secure-mcp.assertNoCleartextUrlPassword" (dict "url" .Values.toolsDatabase.redis.externalUrl "label" "toolsDatabase.redis.externalUrl") -}}
{{- $_ := include "secure-mcp.cred.observabilityCache" . -}}
{{- $_ := include "secure-mcp.cred.rateLimitCache" . -}}
{{- $_ := include "secure-mcp.cred.postgres" . -}}
{{- $_ := include "secure-mcp.cred.mongodb" . -}}
{{- $_ := include "secure-mcp.cred.toolsRedis" . -}}
{{- $_ := include "secure-mcp.cred.vaultToken" . -}}
{{- $_ := include "secure-mcp.cred.oauthClientId" . -}}
{{- $_ := include "secure-mcp.cred.oauthClientSecret" . -}}
{{- end }}

{{/*
HashiCorp Vault Agent Injector pod annotations for a list of resolved Vault credentials.
Expects: (dict "root" . "secrets" (list $cred1 $cred2 ...))
*/}}
{{- define "secure-mcp.vault.agentAnnotations" -}}
{{- $root := .root -}}
{{- $cv := default (dict) $root.Values.credentials.vault -}}
{{- $mount := trimAll "/" (default (default "secret" $root.Values.vault.mountPoint) $cv.mountPoint) -}}
{{- $kvVer := int (default (default 2 $root.Values.vault.kvVersion) $cv.kvVersion) -}}
{{- $vAddr := include "secure-mcp.credentials.vault.address" $root -}}
vault.hashicorp.com/agent-inject: "true"
vault.hashicorp.com/role: {{ default "secure-mcp" $cv.role | quote }}
vault.hashicorp.com/auth-path: {{ printf "auth/%s" (trimAll "/" (default "kubernetes" $cv.authMount)) | quote }}
{{- if $vAddr }}
vault.hashicorp.com/service: {{ $vAddr | quote }}
{{- end }}
{{- if $cv.namespace }}
vault.hashicorp.com/namespace: {{ $cv.namespace | quote }}
{{- end }}
{{- if $cv.tlsSkipVerify }}
vault.hashicorp.com/tls-skip-verify: "true"
{{- else if or $cv.tlsSecretName $root.Values.tls.enabled }}
vault.hashicorp.com/tls-secret: {{ default (include "secure-mcp.tls.caSecretName" $root) $cv.tlsSecretName | quote }}
vault.hashicorp.com/ca-cert: "/vault/tls/ca.crt"
{{- end }}
{{- range .secrets }}
{{- if eq .mode "vault" }}
{{- $fullPath := ternary (printf "%s/data/%s" $mount .vaultPath) (printf "%s/%s" $mount .vaultPath) (eq $kvVer 2) }}
{{- $dataExpr := ternary ".Data.data" ".Data" (eq $kvVer 2) }}
vault.hashicorp.com/agent-inject-secret-{{ .secretFileName }}: {{ $fullPath | quote }}
vault.hashicorp.com/agent-inject-perms-{{ .secretFileName }}: "0444"
vault.hashicorp.com/agent-inject-template-{{ .secretFileName }}: |
  {{ printf "{{- with secret %q -}}{{ index %s %q }}{{- end -}}" $fullPath $dataExpr .vaultField }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Determine whether configmap.yaml should render tools.json for JSON registry mode.
Renders tools.json when server.toolsJson is non-empty OR when toolsDatabase.type=="json"
uses the default /etc/secure-mcp/tools.json path without a custom volume mount overriding it.
*/}}
{{- define "secure-mcp.hasConfigMapToolsJson" -}}
{{- $dbType := include "secure-mcp.toolsDb.type" . -}}
{{- if eq $dbType "json" -}}
  {{- if not (empty .Values.server.toolsJson) -}}
true
  {{- else -}}
    {{- $toolsPath := default "/etc/secure-mcp/tools.json" .Values.server.toolsPath -}}
    {{- $customMounted := false -}}
    {{- range .Values.server.extraVolumeMounts -}}
      {{- if or (eq .mountPath "/etc/secure-mcp") (eq .mountPath $toolsPath) -}}
        {{- $customMounted = true -}}
      {{- end -}}
    {{- end -}}
    {{- if and (eq $toolsPath "/etc/secure-mcp/tools.json") (not $customMounted) -}}
true
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end }}

{{/*
Agentless Vault initContainer fetching secrets over HTTPS into an in-memory tmpfs volume (/run/mcp-secrets).
Expects: (dict "root" . "secrets" (list $cred1 ...) "exportTokenFile" true/false)
*/}}
{{- define "secure-mcp.vault.fetchInitContainer" -}}
{{- $root := .root -}}
{{- $cv := default (dict) $root.Values.credentials.vault -}}
{{- $v := $root.Values.vault -}}
{{- $mount := trimAll "/" (default (default "secret" $v.mountPoint) $cv.mountPoint) -}}
{{- $kvVer := int (default (default 2 $v.kvVersion) $cv.kvVersion) -}}
{{- $rawAuthMethod := default "kubernetes" $cv.authMethod -}}
{{- if and (not $cv.enabled) (not (empty $root.Values.secretManager.approleExistingSecret)) (empty $root.Values.secretManager.k8sRole) -}}
{{- $rawAuthMethod = "approle" -}}
{{- end -}}
{{- $authMethod := lower $rawAuthMethod -}}
{{- $effK8sRole := ternary (default "secure-mcp" (coalesce $cv.role $root.Values.secretManager.k8sRole)) (coalesce $root.Values.secretManager.k8sRole $cv.role "secure-mcp") (and (hasKey $cv "enabled") (eq (toString $cv.enabled) "true")) -}}
{{- $authMount := trimAll "/" (default (ternary "approle" "kubernetes" (eq $authMethod "approle")) $cv.authMount) -}}
{{- $vAddr := include "secure-mcp.credentials.vault.address" $root -}}
{{- $hasCa := and (not $cv.tlsSkipVerify) (or (not (empty $cv.tlsSecretName)) $root.Values.tls.enabled) -}}
{{- $tokCred := fromJson (include "secure-mcp.cred.vaultToken" $root) -}}
{{- $arSecret := coalesce $cv.approleExistingSecret $root.Values.secretManager.approleExistingSecret -}}
- name: fetch-vault-secrets
  image: "{{ $v.image.repository }}:{{ $v.image.tag }}"
  imagePullPolicy: {{ $v.image.pullPolicy }}
  env:
    - name: VAULT_ADDR
      value: {{ $vAddr | quote }}
    {{- if $cv.tlsSkipVerify }}
    - name: VAULT_SKIP_VERIFY
      value: "true"
    {{- else if $hasCa }}
    - name: VAULT_CACERT
      value: "/vault-ca/ca.crt"
    {{- end }}
    {{- if or $cv.namespace $v.namespace }}
    - name: VAULT_NAMESPACE
      value: {{ coalesce $cv.namespace $v.namespace | quote }}
    {{- end }}
    {{- if eq $authMethod "token" }}
    {{- if or (eq $tokCred.mode "existingSecret") (eq $tokCred.mode "fileContent") }}
    - name: VAULT_TOKEN
      valueFrom:
        secretKeyRef:
          name: {{ coalesce $cv.tokenExistingSecret (include "secure-mcp.vault.secretName" $root) }}
          key: {{ default (include "secure-mcp.vault.secretKey" $root) $cv.tokenExistingSecretKey }}
    {{- end }}
    {{- else if eq $authMethod "approle" }}
    {{- if not $arSecret }}
    {{- fail "Vault authMethod 'approle' requires credentials.vault.approleExistingSecret or secretManager.approleExistingSecret." -}}
    {{- end }}
    - name: VAULT_ROLE_ID
      valueFrom:
        secretKeyRef:
          name: {{ $arSecret }}
          key: {{ coalesce $cv.approleRoleIdKey $root.Values.secretManager.approleRoleIdKey "role-id" }}
    - name: VAULT_SECRET_ID
      valueFrom:
        secretKeyRef:
          name: {{ $arSecret }}
          key: {{ coalesce $cv.approleSecretIdKey $root.Values.secretManager.approleSecretIdKey "secret-id" }}
    {{- end }}
  {{- with $root.Values.server.extraEnvFrom }}
  envFrom:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  command:
    - sh
    - -c
    - |
      set -eu
      umask 0077
      {{- if $hasCa }}
      if [ -f /vault-ca/ca.crt ]; then
        cat /vault-ca/ca.crt > /run/mcp-secrets/.vault-ca-bundle.crt
        for sys_ca in /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem /etc/pki/tls/certs/ca-bundle.crt; do
          if [ -f "$sys_ca" ]; then
            printf '\n' >> /run/mcp-secrets/.vault-ca-bundle.crt
            cat "$sys_ca" >> /run/mcp-secrets/.vault-ca-bundle.crt
            break
          fi
        done
        chmod 0444 /run/mcp-secrets/.vault-ca-bundle.crt
        export VAULT_CACERT="/run/mcp-secrets/.vault-ca-bundle.crt"
      fi
      {{- end }}
      i=0
      until vault status >/dev/null 2>&1; do
        i=$((i + 1))
        if [ "$i" -ge 30 ]; then
          echo "Timed out waiting for initialized and unsealed Vault at ${VAULT_ADDR}" >&2
          exit 1
        fi
        sleep 2
      done
      {{- if eq $authMethod "kubernetes" }}
      SA_JWT="$(cat /var/run/secrets/kubernetes.io/serviceaccount/token)"
      VAULT_TOKEN="$(vault write -field=token "auth/{{ $authMount }}/login" role={{ $effK8sRole | quote }} jwt="$SA_JWT")"
      export VAULT_TOKEN
      {{- else if eq $authMethod "approle" }}
      VAULT_TOKEN="$(vault write -field=token "auth/{{ $authMount }}/login" role_id="$VAULT_ROLE_ID" secret_id="$VAULT_SECRET_ID")"
      export VAULT_TOKEN
      {{- else if and (eq $authMethod "token") (eq $tokCred.mode "file") }}
      VAULT_TOKEN="$(tr -d '\r\n' < {{ $tokCred.filePath | quote }})"
      export VAULT_TOKEN
      {{- else if and (eq $authMethod "token") (eq $tokCred.mode "env") }}
      {{ printf "VAULT_TOKEN=\"${%s}\"" $tokCred.envVar }}
      export VAULT_TOKEN
      {{- end }}
      {{- if .exportTokenFile }}
      printf '%s' "$VAULT_TOKEN" > /run/mcp-secrets/vault-token
      chmod 0444 /run/mcp-secrets/vault-token
      {{- end }}
      {{- range .secrets }}
      {{- if eq .mode "vault" }}
      {{- if eq $kvVer 2 }}
      vault kv get -mount={{ $mount | quote }} -field={{ .vaultField | quote }} {{ .vaultPath | quote }} | tr -d '\r\n' > "/run/mcp-secrets/{{ .secretFileName }}"
      {{- else }}
      vault read -field={{ .vaultField | quote }} "{{ $mount }}/{{ .vaultPath }}" | tr -d '\r\n' > "/run/mcp-secrets/{{ .secretFileName }}"
      {{- end }}
      chmod 0444 "/run/mcp-secrets/{{ .secretFileName }}"
      {{- end }}
      {{- end }}
  volumeMounts:
    - name: vault-runtime-secrets
      mountPath: /run/mcp-secrets
    {{- if $hasCa }}
    - name: vault-ca-tls
      mountPath: /vault-ca
      readOnly: true
    {{- end }}
{{- end }}

{{- define "secure-mcp.vault.runtimeVolumes" -}}
{{- $cv := default (dict) .Values.credentials.vault -}}
{{- $hasCa := and (not $cv.tlsSkipVerify) (or (not (empty $cv.tlsSecretName)) .Values.tls.enabled) -}}
- name: vault-runtime-secrets
  emptyDir:
    medium: Memory
{{- if $hasCa }}
- name: vault-ca-tls
  secret:
    secretName: {{ default (include "secure-mcp.tls.caSecretName" .) $cv.tlsSecretName }}
    items:
      - key: ca.crt
        path: ca.crt
{{- end }}
{{- end }}

{{/* =========================================================================
   Rate-Limiting Cache (Redis or Valkey) Helpers
   ========================================================================= */}}

{{- define "secure-mcp.rateLimitCache.provider" -}}
{{- $p := lower (default "valkey" .Values.rateLimitCache.provider) -}}
{{- if not (has $p (list "redis" "valkey")) -}}
{{- fail (printf "Invalid rateLimitCache.provider '%s': must be 'redis' or 'valkey'" .Values.rateLimitCache.provider) -}}
{{- end -}}
{{- $p -}}
{{- end }}

{{- define "secure-mcp.rateLimitCache.fullname" -}}
{{- printf "%s-rate-limit-cache" (include "secure-mcp.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "secure-mcp.rateLimitCache.selectorLabels" -}}
app.kubernetes.io/name: {{ include "secure-mcp.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: rate-limit-cache
{{- end }}

{{- define "secure-mcp.rateLimitCache.image" -}}
{{- $provider := include "secure-mcp.rateLimitCache.provider" . -}}
{{- if .Values.rateLimitCache.image.repository -}}
{{- printf "%s:%s" .Values.rateLimitCache.image.repository (default "latest" .Values.rateLimitCache.image.tag) -}}
{{- else if eq $provider "valkey" -}}
{{- printf "valkey/valkey:%s" (default "8.0-alpine" .Values.rateLimitCache.image.tag) -}}
{{- else -}}
{{- printf "redis:%s" (default "7.4-alpine" .Values.rateLimitCache.image.tag) -}}
{{- end -}}
{{- end }}

{{- define "secure-mcp.rateLimitCache.cli" -}}
{{- $provider := include "secure-mcp.rateLimitCache.provider" . -}}
{{- if eq $provider "valkey" -}}valkey-cli{{- else -}}redis-cli{{- end -}}
{{- end }}

{{- define "secure-mcp.rateLimitCache.serverBin" -}}
{{- $provider := include "secure-mcp.rateLimitCache.provider" . -}}
{{- if eq $provider "valkey" -}}valkey-server{{- else -}}redis-server{{- end -}}
{{- end }}

{{- define "secure-mcp.rateLimitCache.secretName" -}}
{{- if .Values.rateLimitCache.auth.existingSecret -}}
{{- .Values.rateLimitCache.auth.existingSecret -}}
{{- else -}}
{{- printf "%s-secret" (include "secure-mcp.rateLimitCache.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{- define "secure-mcp.rateLimitCache.secretKey" -}}
{{- default "cache-password" .Values.rateLimitCache.auth.existingSecretPasswordKey -}}
{{- end }}

{{- define "secure-mcp.rateLimitCache.url" -}}
{{- if .Values.rateLimitCache.enabled -}}
{{- $provider := include "secure-mcp.rateLimitCache.provider" . -}}
{{- $tlsOn := .Values.tls.enabled -}}
{{- $scheme := ternary (ternary "valkeys" "rediss" (eq $provider "valkey")) (ternary "valkey" "redis" (eq $provider "valkey")) $tlsOn -}}
{{- $host := include "secure-mcp.rateLimitCache.fullname" . -}}
{{- $port := int .Values.rateLimitCache.service.port -}}
{{- $db := int .Values.rateLimitCache.database -}}
{{- $tlsQuery := ternary "?ssl_ca_certs=/etc/secure-mcp-tls/ca.crt&ssl_cert_reqs=required" "" $tlsOn -}}
{{- if .Values.rateLimitCache.auth.enabled -}}
{{- $cred := fromJson (include "secure-mcp.cred.rateLimitCache" .) -}}
{{- printf "%s://:$(%s)@%s:%d/%d%s" $scheme $cred.envVar $host $port $db $tlsQuery -}}
{{- else -}}
{{- printf "%s://%s:%d/%d%s" $scheme $host $port $db $tlsQuery -}}
{{- end -}}
{{- else if .Values.rateLimitCache.externalUrl -}}
{{- .Values.rateLimitCache.externalUrl -}}
{{- end -}}
{{- end }}

{{/* =========================================================================
   Separate Observability Cache (Redis or Valkey) Helpers
   ========================================================================= */}}

{{- define "secure-mcp.observabilityCache.shouldDeploy" -}}
{{- if and .Values.observability.enabled .Values.observabilityCache.enabled (empty .Values.observabilityCache.externalUrl) -}}
true
{{- end -}}
{{- end }}

{{- define "secure-mcp.observabilityCache.provider" -}}
{{- $p := lower (default "redis" .Values.observabilityCache.provider) -}}
{{- if not (has $p (list "redis" "valkey")) -}}
{{- fail (printf "Invalid observabilityCache.provider '%s': must be 'redis' or 'valkey'" .Values.observabilityCache.provider) -}}
{{- end -}}
{{- $p -}}
{{- end }}

{{- define "secure-mcp.observabilityCache.fullname" -}}
{{- printf "%s-observability-cache" (include "secure-mcp.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "secure-mcp.observabilityCache.selectorLabels" -}}
app.kubernetes.io/name: {{ include "secure-mcp.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: observability-cache
{{- end }}

{{- define "secure-mcp.observabilityCache.image" -}}
{{- $provider := include "secure-mcp.observabilityCache.provider" . -}}
{{- if .Values.observabilityCache.image.repository -}}
{{- printf "%s:%s" .Values.observabilityCache.image.repository (default "latest" .Values.observabilityCache.image.tag) -}}
{{- else if eq $provider "valkey" -}}
{{- printf "valkey/valkey:%s" (default "8.0-alpine" .Values.observabilityCache.image.tag) -}}
{{- else -}}
{{- printf "redis:%s" (default "7.4-alpine" .Values.observabilityCache.image.tag) -}}
{{- end -}}
{{- end }}

{{- define "secure-mcp.observabilityCache.cli" -}}
{{- $provider := include "secure-mcp.observabilityCache.provider" . -}}
{{- if eq $provider "valkey" -}}valkey-cli{{- else -}}redis-cli{{- end -}}
{{- end }}

{{- define "secure-mcp.observabilityCache.serverBin" -}}
{{- $provider := include "secure-mcp.observabilityCache.provider" . -}}
{{- if eq $provider "valkey" -}}valkey-server{{- else -}}redis-server{{- end -}}
{{- end }}

{{- define "secure-mcp.observabilityCache.secretName" -}}
{{- if .Values.observabilityCache.auth.existingSecret -}}
{{- .Values.observabilityCache.auth.existingSecret -}}
{{- else -}}
{{- printf "%s-secret" (include "secure-mcp.observabilityCache.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{- define "secure-mcp.observabilityCache.secretKey" -}}
{{- default "observability-cache-password" .Values.observabilityCache.auth.existingSecretPasswordKey -}}
{{- end }}

{{- define "secure-mcp.observabilityCache.url" -}}
{{- if .Values.observability.enabled -}}
{{- if .Values.observabilityCache.externalUrl -}}
{{- .Values.observabilityCache.externalUrl -}}
{{- else if .Values.observabilityCache.enabled -}}
{{- $provider := include "secure-mcp.observabilityCache.provider" . -}}
{{- $tlsOn := .Values.tls.enabled -}}
{{- $scheme := ternary (ternary "valkeys" "rediss" (eq $provider "valkey")) (ternary "valkey" "redis" (eq $provider "valkey")) $tlsOn -}}
{{- $host := include "secure-mcp.observabilityCache.fullname" . -}}
{{- $port := int .Values.observabilityCache.service.port -}}
{{- $db := int .Values.observabilityCache.database -}}
{{- $tlsQuery := ternary "?ssl_ca_certs=/etc/secure-mcp-tls/ca.crt&ssl_cert_reqs=required" "" $tlsOn -}}
{{- if .Values.observabilityCache.auth.enabled -}}
{{- $cred := fromJson (include "secure-mcp.cred.observabilityCache" .) -}}
{{- printf "%s://:$(%s)@%s:%d/%d%s" $scheme $cred.envVar $host $port $db $tlsQuery -}}
{{- else -}}
{{- printf "%s://%s:%d/%d%s" $scheme $host $port $db $tlsQuery -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/* =========================================================================
   Tools Database (PostgreSQL+pgvector, MongoDB, Redis, JSON, Memory) Helpers
   ========================================================================= */}}

{{- define "secure-mcp.toolsDb.type" -}}
{{- $raw := lower (default "postgres" .Values.toolsDatabase.type) -}}
{{- if has $raw (list "postgres" "postgre" "postgresql") -}}
postgres
{{- else if has $raw (list "mongodb" "mongo") -}}
mongodb
{{- else if eq $raw "redis" -}}
redis
{{- else if eq $raw "firestore" -}}
firestore
{{- else if eq $raw "json" -}}
json
{{- else if eq $raw "memory" -}}
memory
{{- else -}}
{{- fail (printf "Invalid toolsDatabase.type '%s': expected 'postgres' ('postgre'), 'mongodb', 'redis', 'firestore', 'json', or 'memory'" .Values.toolsDatabase.type) -}}
{{- end -}}
{{- end }}

{{- define "secure-mcp.toolsDb.postgres.fullname" -}}
{{- printf "%s-tools-postgres" (include "secure-mcp.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "secure-mcp.toolsDb.postgres.selectorLabels" -}}
app.kubernetes.io/name: {{ include "secure-mcp.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: tools-postgres
{{- end }}

{{- define "secure-mcp.toolsDb.postgres.secretName" -}}
{{- if .Values.toolsDatabase.postgres.auth.existingSecret -}}
{{- .Values.toolsDatabase.postgres.auth.existingSecret -}}
{{- else -}}
{{- printf "%s-secret" (include "secure-mcp.toolsDb.postgres.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{- define "secure-mcp.toolsDb.postgres.secretKey" -}}
{{- default "postgres-password" .Values.toolsDatabase.postgres.auth.existingSecretPasswordKey -}}
{{- end }}

{{- define "secure-mcp.toolsDb.postgres.dsn" -}}
{{- if .Values.toolsDatabase.deploy -}}
{{- $host := include "secure-mcp.toolsDb.postgres.fullname" . -}}
{{- $port := int .Values.toolsDatabase.postgres.service.port -}}
{{- $user := .Values.toolsDatabase.postgres.auth.username -}}
{{- $db := .Values.toolsDatabase.postgres.auth.database -}}
{{- $tlsQuery := ternary "?sslmode=verify-full&sslrootcert=/etc/secure-mcp-tls/ca.crt" "" .Values.tls.enabled -}}
{{- $cred := fromJson (include "secure-mcp.cred.postgres" .) -}}
{{- printf "postgresql://%s:$(%s)@%s:%d/%s%s" $user $cred.envVar $host $port $db $tlsQuery -}}
{{- else -}}
{{- .Values.toolsDatabase.postgres.externalDsn -}}
{{- end -}}
{{- end }}

{{- define "secure-mcp.toolsDb.mongodb.fullname" -}}
{{- printf "%s-tools-mongodb" (include "secure-mcp.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "secure-mcp.toolsDb.mongodb.selectorLabels" -}}
app.kubernetes.io/name: {{ include "secure-mcp.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: tools-mongodb
{{- end }}

{{- define "secure-mcp.toolsDb.mongodb.secretName" -}}
{{- if .Values.toolsDatabase.mongodb.auth.existingSecret -}}
{{- .Values.toolsDatabase.mongodb.auth.existingSecret -}}
{{- else -}}
{{- printf "%s-secret" (include "secure-mcp.toolsDb.mongodb.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{- define "secure-mcp.toolsDb.mongodb.secretKey" -}}
{{- default "mongodb-root-password" .Values.toolsDatabase.mongodb.auth.existingSecretPasswordKey -}}
{{- end }}

{{- define "secure-mcp.toolsDb.mongodb.uri" -}}
{{- if .Values.toolsDatabase.deploy -}}
{{- $host := include "secure-mcp.toolsDb.mongodb.fullname" . -}}
{{- $port := int .Values.toolsDatabase.mongodb.service.port -}}
{{- if .Values.toolsDatabase.mongodb.auth.enabled -}}
{{- $user := .Values.toolsDatabase.mongodb.auth.rootUsername -}}
{{- $tlsSuffix := ternary "&tls=true&tlsCAFile=/etc/secure-mcp-tls/ca.crt" "" .Values.tls.enabled -}}
{{- $cred := fromJson (include "secure-mcp.cred.mongodb" .) -}}
{{- printf "mongodb://%s:$(%s)@%s:%d/?authSource=admin%s" $user $cred.envVar $host $port $tlsSuffix -}}
{{- else -}}
{{- $tlsSuffix := ternary "/?tls=true&tlsCAFile=/etc/secure-mcp-tls/ca.crt" "" .Values.tls.enabled -}}
{{- printf "mongodb://%s:%d%s" $host $port $tlsSuffix -}}
{{- end -}}
{{- else -}}
{{- .Values.toolsDatabase.mongodb.externalUri -}}
{{- end -}}
{{- end }}

{{- define "secure-mcp.toolsDb.redis.fullname" -}}
{{- printf "%s-tools-redis" (include "secure-mcp.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "secure-mcp.toolsDb.redis.selectorLabels" -}}
app.kubernetes.io/name: {{ include "secure-mcp.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: tools-redis
{{- end }}

{{- define "secure-mcp.toolsDb.redis.secretName" -}}
{{- if .Values.toolsDatabase.redis.auth.existingSecret -}}
{{- .Values.toolsDatabase.redis.auth.existingSecret -}}
{{- else -}}
{{- printf "%s-secret" (include "secure-mcp.toolsDb.redis.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{- define "secure-mcp.toolsDb.redis.secretKey" -}}
{{- default "redis-password" .Values.toolsDatabase.redis.auth.existingSecretPasswordKey -}}
{{- end }}

{{- define "secure-mcp.toolsDb.redis.url" -}}
{{- if .Values.toolsDatabase.deploy -}}
{{- $host := include "secure-mcp.toolsDb.redis.fullname" . -}}
{{- $port := int .Values.toolsDatabase.redis.service.port -}}
{{- $db := int .Values.toolsDatabase.redis.database -}}
{{- $scheme := ternary "rediss" "redis" .Values.tls.enabled -}}
{{- $tlsQuery := ternary "?ssl_ca_certs=/etc/secure-mcp-tls/ca.crt&ssl_cert_reqs=required" "" .Values.tls.enabled -}}
{{- if .Values.toolsDatabase.redis.auth.enabled -}}
{{- $cred := fromJson (include "secure-mcp.cred.toolsRedis" .) -}}
{{- printf "%s://:$(%s)@%s:%d/%d%s" $scheme $cred.envVar $host $port $db $tlsQuery -}}
{{- else -}}
{{- printf "%s://%s:%d/%d%s" $scheme $host $port $db $tlsQuery -}}
{{- end -}}
{{- else -}}
{{- .Values.toolsDatabase.redis.externalUrl -}}
{{- end -}}
{{- end }}

{{/* =========================================================================
   HashiCorp Vault Secret Manager Helpers
   ========================================================================= */}}

{{- define "secure-mcp.vault.fullname" -}}
{{- printf "%s-vault" (include "secure-mcp.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "secure-mcp.vault.selectorLabels" -}}
app.kubernetes.io/name: {{ include "secure-mcp.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: vault
{{- end }}

{{- define "secure-mcp.vault.secretName" -}}
{{- if .Values.vault.auth.existingSecret -}}
{{- .Values.vault.auth.existingSecret -}}
{{- else -}}
{{- printf "%s-secret" (include "secure-mcp.vault.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{- define "secure-mcp.vault.secretKey" -}}
{{- default "vault-token" .Values.vault.auth.existingSecretTokenKey -}}
{{- end }}

{{- define "secure-mcp.secretManager.provider" -}}
{{- if .Values.secretManager.provider -}}
{{- $p := lower (trim .Values.secretManager.provider) | replace " " "_" | replace "-" "_" -}}
{{- if has $p (list "gcp" "google" "google_secret_manager" "google_cloud_secret_manager" "gsm") -}}
gcp
{{- else if has $p (list "vault" "hashicorp" "hashicorp_vault" "hcv") -}}
vault
{{- else -}}
{{- $p -}}
{{- end -}}
{{- else if or .Values.vault.enabled ((default (dict) .Values.credentials.vault).enabled) -}}
vault
{{- else -}}
{{- "" -}}
{{- end -}}
{{- end }}

{{- define "secure-mcp.vault.addr" -}}
{{- if .Values.vault.enabled -}}
{{- $scheme := ternary "https" "http" .Values.tls.enabled -}}
{{- printf "%s://%s:%d" $scheme (include "secure-mcp.vault.fullname" .) (int .Values.vault.service.port) -}}
{{- else if .Values.secretManager.externalVaultAddr -}}
{{- .Values.secretManager.externalVaultAddr -}}
{{- else if (default (dict) .Values.credentials.vault).address -}}
{{- .Values.credentials.vault.address -}}
{{- end -}}
{{- end }}
