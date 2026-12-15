#!/usr/bin/env bash
# Render the chart's supported configuration paths and validate the manifests
# against the Kubernetes OpenAPI schema. `helm lint` checks templates, but it
# cannot tell us whether a template renders a field with the wrong type or in
# the wrong object.
#
# The profiles below cover each conditional chart path. The admin DN is set
# with --set-string because Helm otherwise treats its escaped commas as a
# value-list separator; the password is a disposable render-only fixture.
set -euo pipefail

cd "$(dirname "$0")/.."

# Validate against the oldest schema the chart has been held to and the newest
# Kubernetes minor the e2e kind clusters run (kind v0.33.0's default node image
# is v1.37.0); override with KUBERNETES_VERSIONS="x.y.z ..." to try others.
KUBERNETES_VERSIONS="${KUBERNETES_VERSIONS:-1.32.0 1.37.4}"
ADMIN_DN='cn=admin\,dc=example\,dc=org'
ADMIN_PASSWORD="schema-validation-not-a-secret"
# The UI session Secret is not generated in an offline render, so the ui profile
# passes a disposable render-only value (>= 32 bytes, the UI minimum).
SESSION_SECRET="schema-validation-session-secret-not-a-secret-0123"

need() {
	command -v "$1" >/dev/null 2>&1 || {
		echo "$1 is required; $2" >&2
		exit 2
	}
}

need helm "install Helm"
need kubeconform "install kubeconform"

validate() {
	local profile=$1
	shift

	local rendered kubernetes_version
	rendered=$(helm template "$profile" charts/ldapium \
		--set-string "ldap.adminDN=$ADMIN_DN" \
		--set-string "auth.adminPassword=$ADMIN_PASSWORD" \
		"$@")

	for kubernetes_version in $KUBERNETES_VERSIONS; do
		printf '%s\n' "$rendered" |
			kubeconform \
				-strict \
				-summary \
				-kubernetes-version "$kubernetes_version"
		printf 'PASS: %s (Kubernetes %s)\n' "$profile" "$kubernetes_version"
	done
}

validate defaults
validate paged-total --set-string ldap.limits.pagedTotal=unlimited
validate replicated --set replicaCount=3
validate tls --set tls.enabled=true --set-string tls.existingSecret=schema-validation-tls
validate ui --set ui.enabled=true --set-string "ui.session.secret=$SESSION_SECRET"
validate ui-idempotency --set ui.enabled=true --set-string "ui.session.secret=$SESSION_SECRET" --set ui.idempotency.enabled=true
validate ui-machine-auth --set ui.enabled=true --set-string "ui.session.secret=$SESSION_SECRET" \
	--set ui.trustedProxies=none --set ui.machineAuth.enabled=true \
	--set-string ui.machineAuth.issuerURL=https://sso.example.com/realms/example \
	--set-string ui.machineAuth.audience=ldapium-api \
	--set-json 'ui.machineAuth.allowedClients=[{"id":"svc","scopes":["directory.users.read"]}]' \
	--set-string 'ui.machineAuth.ldapBindDN=uid=machine\,ou=system\,dc=example\,dc=org' \
	--set-string ui.machineAuth.existingSecret=machine-ldap

# Dedicated identity: TLS, caller-owned identity credential, and mode env.
validate dedicated-identity --set replicaCount=3 --set replication.identity=dedicated --set replication.existingSecret=replication-identity --set tls.enabled=true --set tls.existingSecret=server-tls --set tls.caFile=/etc/openldap/tls/ca.crt
# Replication identity check CronJob, ConfigMap and NetworkPolicy rule (#375). The alert rule is a
# PrometheusRule CRD (no schema here): scripts/test/test-chart-replication-check.sh runs it through promtool.
validate replication-check --set replicaCount=3 --set replication.identity=dedicated --set replication.existingSecret=replication-identity --set tls.enabled=true --set tls.existingSecret=server-tls --set tls.caFile=/etc/openldap/tls/ca.crt \
	--set replication.check.enabled=true --set replication.check.image.repository=registry.example/ldapium-check --set-string replication.check.image.tag=1.0 --set replication.check.canary=true \
	--set networkPolicy.enabled=true
validate ui-machine-write --set ui.enabled=true --set-string "ui.session.secret=$SESSION_SECRET" \
	--set ui.idempotency.enabled=true \
	--set ui.trustedProxies=none --set ui.machineAuth.enabled=true \
	--set-string ui.machineAuth.issuerURL=https://sso.example.com/realms/example \
	--set-string ui.machineAuth.audience=ldapium-api \
	--set-json 'ui.machineAuth.allowedClients=[{"id":"svc","scopes":["directory.users.read"]}]' \
	--set-string 'ui.machineAuth.ldapBindDN=uid=machine\,ou=system\,dc=example\,dc=org' \
	--set-string ui.machineAuth.existingSecret=machine-ldap \
	--set ui.machineAuth.write.enabled=true \
	--set-string 'ui.machineAuth.write.data.bindDN=uid=w-data\,ou=system\,dc=example\,dc=org' \
	--set-string ui.machineAuth.write.data.existingSecret=machine-ldap-write \
	--set-json 'ui.machineAuth.write.subtrees=[{"client":"svc","dns":["ou=people,dc=example,dc=org"]}]' \
	--set-json 'ui.machineAuth.write.groups=[{"client":"svc","dns":["cn=team,ou=groups,dc=example,dc=org"]}]' \
	--set-json 'ui.machineAuth.write.privilegedGroups=["cn=admins,ou=groups,dc=example,dc=org"]'
