{{/*
Expand the name of the chart.
*/}}
{{- define "kubelium-sensor.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Fully qualified app name, truncated to the 63-char DNS label limit.
*/}}
{{- define "kubelium-sensor.fullname" -}}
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
Chart name and version, for the standard helm.sh/chart label.
*/}}
{{- define "kubelium-sensor.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "kubelium-sensor.labels" -}}
helm.sh/chart: {{ include "kubelium-sensor.chart" . }}
{{ include "kubelium-sensor.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: kubelium
{{- end }}

{{/*
Selector labels. These MUST be stable across upgrades: changing them would
orphan running Pods, because a DaemonSet's selector is immutable.
*/}}
{{- define "kubelium-sensor.selectorLabels" -}}
app.kubernetes.io/name: {{ include "kubelium-sensor.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Service account name.
*/}}
{{- define "kubelium-sensor.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "kubelium-sensor.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Image reference.
*/}}
{{- define "kubelium-sensor.image" -}}
{{- printf "%s:%s" .Values.image.repository .Values.image.tag }}
{{- end }}

{{/*
Validate security-critical settings.

These are guardrails, not decoration: a chart that silently renders a
privileged or cluster-wide-watching sensor would be a security regression that
no reviewer notices in a large diff.
*/}}
{{- define "kubelium-sensor.validate" -}}
{{- if not .Values.hostPID }}
{{- fail "hostPID must be true: eBPF reports init-namespace PIDs, so /host/proc/<pid> would not match without host PID visibility." }}
{{- end }}
{{- if not .Values.hostMounts.procfs.enabled }}
{{- fail "hostMounts.procfs.enabled must be true: process resolution requires the host procfs." }}
{{- end }}
{{- if not .Values.config.kubernetes.nodeScoped }}
{{- fail "config.kubernetes.nodeScoped must be true: a per-node full-cluster Pod watch is not permitted." }}
{{- end }}
{{- if .Values.config.process.arguments }}
{{- fail "config.process.arguments must be false: process arguments are never collected." }}
{{- end }}
{{- if has "SYS_PTRACE" .Values.capabilities.add }}
{{- fail "SYS_PTRACE must not be granted: it permits ptrace-style inspection of other tenants' processes. Processes without an exec event report identityStatus=partial instead." }}
{{- end }}
{{- end }}
