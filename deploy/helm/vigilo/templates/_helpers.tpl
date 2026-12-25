{{- /*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
*/ -}}

{{- define "vigilo.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "vigilo.fullname" -}}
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

{{- define "vigilo.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "vigilo.selectorLabels" -}}
app.kubernetes.io/name: {{ include "vigilo.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "vigilo.labels" -}}
helm.sh/chart: {{ include "vigilo.chart" . }}
{{ include "vigilo.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "vigilo.image" -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) }}
{{- end }}

{{- define "vigilo.secretName" -}}
{{- if .Values.secret.create }}
{{- include "vigilo.fullname" . }}
{{- else }}
{{- required "existingSecret.name is required when secret.create is false" .Values.existingSecret.name }}
{{- end }}
{{- end }}

{{- define "vigilo.databaseUrlKey" -}}
{{- if .Values.secret.create }}
{{- print "DATABASE_URL" }}
{{- else }}
{{- .Values.existingSecret.databaseUrlKey }}
{{- end }}
{{- end }}

{{- define "vigilo.adminPasswordKey" -}}
{{- if .Values.secret.create }}
{{- print "ADMIN_PASSWORD" }}
{{- else }}
{{- .Values.existingSecret.adminPasswordKey }}
{{- end }}
{{- end }}
