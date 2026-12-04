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
# instance.
admitted:
  - netbirdaccountsettings
  - netbirdidentityproviders
  - netbirdsetupkeys
  - netbirdpolicies
  - netbirdroutes
  - netbirdnameservergroups
  - netbirdnetworks
# The operator's own environment variables.
env: []
egress:
  - comment: NetBird instances (management API).
    rules: {{ toJson .Values.networkPolicy.egress.netbird }}
# Alerts on the operator's own metrics, appended to the kit's.
alerts: []
{{- end -}}
