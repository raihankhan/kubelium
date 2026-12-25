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
==============================================================================
Component helpers.

These exist so that every component's selector carries a `component` label and
therefore can never select another component's Pods.

`kubelium-sensor.selectorLabels` is name + instance ONLY. Reusing it for the
Deployments would make their selectors match the DaemonSet's Pods, so a Service
for graph-api would load-balance onto sensor Pods.

The sensor's own helpers are deliberately NOT renamed: a DaemonSet selector is
immutable, so changing it would orphan every running sensor Pod on upgrade.
==============================================================================
*/}}

{{/*
Component name: <release>-<component>, truncated to the DNS label limit.

Usage: {{ include "kubelium.componentName" (dict "root" $ "component" "graph-api") }}
*/}}
{{- define "kubelium.componentName" -}}
{{- printf "%s-%s" .root.Release.Name .component | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Component selector labels. ALWAYS includes `component`.
*/}}
{{- define "kubelium.componentSelectorLabels" -}}
app.kubernetes.io/name: kubelium
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{/*
Component common labels.
*/}}
{{- define "kubelium.componentLabels" -}}
helm.sh/chart: {{ include "kubelium-sensor.chart" .root }}
{{ include "kubelium.componentSelectorLabels" . }}
{{- if .root.Chart.AppVersion }}
app.kubernetes.io/version: {{ .root.Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
app.kubernetes.io/part-of: kubelium
{{- end }}

{{/*
Component image reference, honouring the global registry.

A digest is preferred when set: a tag is mutable, so a tag alone cannot
guarantee that the audited image is the one that runs.

Usage: {{ include "kubelium.componentImage" (dict "root" $ "spec" .Values.identity.image) }}
*/}}
{{- define "kubelium.componentImage" -}}
{{- $repo := .spec.repository -}}
{{- with .root.Values.global.imageRegistry -}}
{{- $repo = printf "%s/%s" (trimSuffix "/" .) $repo -}}
{{- end -}}
{{- if .spec.digest -}}
{{- printf "%s@%s" $repo .spec.digest -}}
{{- else -}}
{{- printf "%s:%s" $repo .spec.tag -}}
{{- end -}}
{{- end }}

{{/*
In-cluster DNS name of a component's Service.
*/}}
{{- define "kubelium.componentHost" -}}
{{- printf "%s.%s.svc" (include "kubelium.componentName" .) .root.Release.Namespace }}
{{- end }}

{{/*
DNS egress rule.

A podSelector on CoreDNS is used rather than an ipBlock on the kube-dns
ClusterIP, because ipBlock matches the POST-DNAT destination. A ClusterIP rule
therefore allows the Service VIP and blocks the real CoreDNS pod behind it, so
every name lookup fails -- which is how this was caught on a live cluster:
trace-ingest's identity mirror could not resolve the identity service and
graph-api timed out against an endpoint that was plainly reachable.

A namespaceSelector plus podSelector is the standard shape for reaching
kube-system DNS, and it works regardless of which CNI translates the VIP.
*/}}
{{- define "kubelium.dnsEgress" -}}
- to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: kube-system
      podSelector:
        matchLabels:
          k8s-app: kube-dns
  ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
{{- end }}

{{/*
Validate security-critical sensor settings.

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
{{- if .Values.config.kubernetes.enabled }}
{{- fail "config.kubernetes.enabled must be false: the sensor has no ClusterRole, so a watch would fail and every record would arrive unattributable. Identity resolution happens in the identity service." }}
{{- end }}
{{- if .Values.config.process.arguments }}
{{- fail "config.process.arguments must be false: process arguments are never collected." }}
{{- end }}
{{- if has "SYS_PTRACE" .Values.capabilities.add }}
{{- fail "SYS_PTRACE must not be granted: it permits ptrace-style inspection of other tenants' processes. Processes without an exec event report identityStatus=partial instead." }}
{{- end }}
{{- if eq .Values.config.export.mode "push" }}
{{- /*
  The endpoint is DERIVED from traceIngest when that component is enabled, so
  requiring it unconditionally would reject the default install. It is only
  genuinely required when nothing in the chart can supply it.
*/}}
{{- if and (not .Values.config.export.push.endpoint) (not .Values.traceIngest.enabled) }}
{{- fail "config.export.push.endpoint is required when export.mode is push and traceIngest.enabled is false: the chart has no in-cluster Service to derive it from." }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Validate the whole stack. Rendered once from a single template, so a bad value
fails the install instead of producing a partially-rendered release.
*/}}
{{- define "kubelium.validate" -}}
{{- include "kubelium-sensor.validate" . }}

{{- if .Values.identity.enabled }}
{{- if not .Values.identity.apiServerCIDR }}
{{- fail "identity.apiServerCIDR is required and has no default: the identity service's egress NetworkPolicy cannot be rendered without it, and a wrong default would silently break identity and look like a graph bug. Find it with: kubectl get node -o jsonpath='{.items[0].status.addresses[?(@.type==\"InternalIP\")].address}'" }}
{{- end }}
{{- end }}

{{- if and .Values.traceIngest.enabled (not .Values.traceIngest.tls.enabled) }}
{{- if not .Values.traceIngest.tls.allowPlaintext }}
{{- fail "traceIngest.tls.enabled is false and allowPlaintext is also false. Sensor records carry pod UIDs, executable paths and DNS names; shipping them in the clear hands an on-path attacker the map this product exists to protect. Either enable TLS or set allowPlaintext=true to accept the risk explicitly." }}
{{- end }}
{{- end }}

{{- if and .Values.traceIngest.enabled .Values.traceIngest.tls.enabled }}
{{- if not .Values.traceIngest.tls.secretName }}
{{- fail "traceIngest.tls.secretName is required when TLS is enabled. The chart deliberately does not generate a CA: a self-generated CA nobody audited is not a trust root." }}
{{- end }}
{{- end }}

{{- if and .Values.traceIngest.enabled .Values.traceIngest.geoip.enabled }}
{{- if not .Values.traceIngest.geoip.secretName }}
{{- fail "traceIngest.geoip.secretName is required when GeoIP is enabled. The chart does not ship a database: GeoLite2 is CC BY-SA 4.0, and ShareAlike would conflict with this project's Apache-2.0 licensing if the file were baked into an image. Create the Secret yourself with --from-file." }}
{{- end }}
{{- if and (not .Values.traceIngest.geoip.cityKey) (not .Values.traceIngest.geoip.asnKey) }}
{{- fail "traceIngest.geoip is enabled but both cityKey and asnKey are empty, so no database would be mounted and the deployment would silently behave as if enrichment were off. Set at least one, or disable geoip." }}
{{- end }}
{{- end }}

{{- end }}
