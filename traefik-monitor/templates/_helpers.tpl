{{/*
Expand the name of the chart.
*/}}
{{- define "traefik-monitor.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "traefik-monitor.fullname" -}}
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

{{- define "traefik-monitor.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "traefik-monitor.labels" -}}
helm.sh/chart: {{ include "traefik-monitor.chart" . }}
{{ include "traefik-monitor.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "traefik-monitor.selectorLabels" -}}
app.kubernetes.io/name: {{ include "traefik-monitor.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "traefik-monitor.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "traefik-monitor.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "traefik-monitor.traefikNamespace" -}}
{{- default .Release.Namespace .Values.traefik.namespace }}
{{- end }}

{{- define "traefik-monitor.image" -}}
{{- $tag := default .Chart.AppVersion .Values.image.tag }}
{{- printf "%s:%s" .Values.image.repository $tag }}
{{- end }}

{{- define "traefik-monitor.authSecretName" -}}
{{- if .Values.auth.existingSecret }}
{{- .Values.auth.existingSecret }}
{{- else }}
{{- printf "%s-auth" (include "traefik-monitor.fullname" .) }}
{{- end }}
{{- end }}

{{- define "traefik-monitor.claimName" -}}
{{- if .Values.persistence.existingClaim }}
{{- .Values.persistence.existingClaim }}
{{- else }}
{{- printf "%s-data" (include "traefik-monitor.fullname" .) }}
{{- end }}
{{- end }}

{{- define "traefik-monitor.selfHost" -}}
{{- if .Values.traefik.selfHost }}
{{- .Values.traefik.selfHost }}
{{- else if .Values.ingress.host }}
{{- .Values.ingress.host }}
{{- end }}
{{- end }}
