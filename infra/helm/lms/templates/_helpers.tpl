{{- define "lms.labels" -}}
app.kubernetes.io/name: lms
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .name }}
{{- end }}
{{- define "lms.image" -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end }}
{{- define "lms.egressPorts" -}}
{{- /* dış bağımlılıklara izin verilen portlar */ -}}
[5432, 6379, 9092, 9200, 9000, 443, 3310, 8428]
{{- end }}
