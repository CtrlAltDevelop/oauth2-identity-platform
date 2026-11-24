{{- define "idp.name" -}}{{ .Release.Name }}-idp{{- end -}}
{{- define "idp.labels" -}}
app.kubernetes.io/name: idp
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
