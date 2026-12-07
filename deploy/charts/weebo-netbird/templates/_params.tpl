{{/*
This operator's parameters for the kit's library chart (weebo-operator-lib,
see its README): everything templates/operator.yaml renders that is not a
value.
*/}}
{{- define "operator.params" -}}
group: netbird.weebo.io
versions: [v1alpha1]
# Every kind the operator watches (ClusterRole).
kinds:
  - netbirdinstances
  - netbirdlocalinstances
  - netbirdnamespacepolicies
  - netbirdaccountsettings
  - netbirdidentityproviders
  - netbirdgroups
  - netbirdsetupkeys
  - netbirdpolicies
  - netbirdroutes
  - netbirdnameservergroups
  - netbirdnetworks
# The namespaced kinds: what a team may manage (rbac.namespacedExample),
# and the watch Role's (watch.namespace).
namespacedKinds:
  - netbirdlocalinstances
  - netbirdsetupkeys
  - netbirdpolicies
  - netbirdroutes
  - netbirdnameservergroups
  - netbirdnetworks
# Sent to `/validate`: each kind's spec rules (the reconcilers' own), the
# NetbirdNamespacePolicy allow-list of the namespaced kinds (kinds, then
# groups, D7), a setup key's Vault targets, one NetbirdAccountSettings per
# instance, one NetbirdGroup per NetBird group name and server.
admitted:
  - netbirdaccountsettings
  - netbirdgroups
  - netbirdidentityproviders
  - netbirdsetupkeys
  - netbirdpolicies
  - netbirdroutes
  - netbirdnameservergroups
  - netbirdnetworks
# The operator's own environment variables.
env:
  - name: WEEBO_NETBIRD_MAX_INFLIGHT
    value: {{ .Values.netbirdMaxInflight | quote }}
egress:
  - comment: NetBird instances (management API).
    rules: {{ toJson .Values.networkPolicy.egress.netbird }}
# Alerts on the operator's own metrics, appended to the kit's.
alerts:
  # The token Ready ignores: renewal refused, failing or disabled
  # (TokenExpiringSoon/TokenRotationRefused advisories). min by: a standby
  # replica exports the same series from its warm watches.
  - alert: WeeboNetbirdTokenExpiringSoon
    expr: |
      min by (kind, netbird_instance) ({__name__=~"weebo_netbird_token_expiry_timestamp(_seconds)?", namespace={{ .Release.Namespace | quote }}, job={{ printf "%s-metrics" (include "weebo-operator.fullname" .) | quote }}})
        - time() < 14 * 86400
    for: 1h
    labels:
      severity: warning
    annotations:
      summary: {{`'NetBird token of {{ $labels.kind }} {{ $labels.netbird_instance }} expires in {{ $value | humanizeDuration }}'`}}
      description: The operator didn't renew it; read the instance's TokenRotationRefused or TokenExpiringSoon condition. Once it expires every CR bound to the instance stops reconciling (TokenRejected).
{{- $sel := printf "namespace=%q, job=%q" .Release.Namespace (printf "%s-metrics" (include "weebo-operator.fullname" .)) }}
{{- $requests := printf "{__name__=~\"weebo_netbird_netbird_requests(_total)*\", %s" $sel }}
  - alert: WeeboNetbirdNetbirdApiErrors
    expr: |
      sum by (operation) (rate({{ $requests }}, result=~"unavailable|rate_limited|error"}[15m]))
        /
      sum by (operation) (rate({{ $requests }}}[15m]))
        > 0.2
    for: 15m
    labels:
      severity: warning
    annotations:
      summary: {{`'NetBird API {{ $labels.operation }} failing ({{ $value | humanizePercentage }})'`}}
      description: NetBird is unreachable, rate-limiting the operator or answering errors; affected CRs report NetbirdUnavailable, RateLimited or RemoteError.
{{- end -}}
