{{/*
Expand the name of the chart.
*/}}
{{- define "secure-mcp-certs.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Target prefix matching the `secure-mcp` release fullname.
*/}}
{{- define "secure-mcp-certs.targetFullname" -}}
{{- default "secure-mcp" .Values.targetFullname | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Chart label.
*/}}
{{- define "secure-mcp-certs.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "secure-mcp-certs.labels" -}}
helm.sh/chart: {{ include "secure-mcp-certs.chart" . }}
app.kubernetes.io/name: {{ include "secure-mcp-certs.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Normalize toolsDatabase.type.
*/}}
{{- define "secure-mcp-certs.toolsDbType" -}}
{{- $raw := lower (default "postgres" .Values.components.toolsDatabase.type) -}}
{{- if has $raw (list "postgres" "postgre" "postgresql") -}}
postgres
{{- else if has $raw (list "mongodb" "mongo") -}}
mongodb
{{- else if eq $raw "redis" -}}
redis
{{- else -}}
{{- fail (printf "Invalid components.toolsDatabase.type '%s': expected 'postgres', 'mongodb', or 'redis'" .Values.components.toolsDatabase.type) -}}
{{- end -}}
{{- end }}

{{/*
Secret names matching `charts/secure-mcp` and `kustomization.yaml`.
*/}}
{{- define "secure-mcp-certs.caSecretName" -}}
{{- default (printf "%s-ca-tls" (include "secure-mcp-certs.targetFullname" .)) .Values.secrets.ca | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "secure-mcp-certs.serverSecretName" -}}
{{- default (printf "%s-server-tls" (include "secure-mcp-certs.targetFullname" .)) .Values.secrets.server | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "secure-mcp-certs.rateLimitCacheSecretName" -}}
{{- default (printf "%s-rate-limit-cache-tls" (include "secure-mcp-certs.targetFullname" .)) .Values.secrets.rateLimitCache | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "secure-mcp-certs.observabilityCacheSecretName" -}}
{{- default (printf "%s-observability-cache-tls" (include "secure-mcp-certs.targetFullname" .)) .Values.secrets.observabilityCache | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "secure-mcp-certs.toolsDbSecretName" -}}
{{- default (printf "%s-tools-db-tls" (include "secure-mcp-certs.targetFullname" .)) .Values.secrets.toolsDatabase | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "secure-mcp-certs.vaultSecretName" -}}
{{- default (printf "%s-vault-tls" (include "secure-mcp-certs.targetFullname" .)) .Values.secrets.vault | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Tools database Service name.
*/}}
{{- define "secure-mcp-certs.toolsDbServiceName" -}}
{{- $prefix := include "secure-mcp-certs.targetFullname" . -}}
{{- $dbType := include "secure-mcp-certs.toolsDbType" . -}}
{{- if eq $dbType "postgres" -}}
{{- printf "%s-tools-postgres" $prefix | trunc 63 | trimSuffix "-" -}}
{{- else if eq $dbType "mongodb" -}}
{{- printf "%s-tools-mongodb" $prefix | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-tools-redis" $prefix | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{/*
Build DNS SAN list as JSON array for a given service (`svc`, `ns`, `extra`).
*/}}
{{- define "secure-mcp-certs.dnsNamesJson" -}}
{{- $svc := .svc -}}
{{- $ns := .ns -}}
{{- $names := list $svc (printf "%s.%s" $svc $ns) (printf "%s.%s.svc" $svc $ns) (printf "%s.%s.svc.cluster.local" $svc $ns) "localhost" -}}
{{- range (default (list) .extra) -}}
{{- if and . (not (has . $names)) -}}
{{- $names = append $names . -}}
{{- end -}}
{{- end -}}
{{- mustToJson $names -}}
{{- end }}
