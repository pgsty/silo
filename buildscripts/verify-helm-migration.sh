#!/usr/bin/env bash

set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_dir="$(cd "${script_dir}/.." && pwd)"
baseline_commit="${HELM_LEGACY_COMMIT:-d88f46cce}"
helm_image="${HELM_IMAGE:-alpine/helm:3.18.6@sha256:c6d8088ddb279625a2e1ca3b08b22c18c946d1f65c8b810f28f1597435a1134c}"
work_dir="$(mktemp -d "${TMPDIR:-/tmp}/silo-helm.XXXXXX")"

cleanup() {
	rm -rf "${work_dir}"
}
trap cleanup EXIT

cd "${repo_dir}"
git cat-file -e "${baseline_commit}^{commit}"
git archive "${baseline_commit}" helm/minio | tar -x -C "${work_dir}"

if command -v helm >/dev/null 2>&1; then
	new_chart="${repo_dir}/helm/silo"
	old_chart="${work_dir}/helm/minio"
	output_dir="${work_dir}"
	helm_run() {
		helm "$@"
	}
else
	command -v docker >/dev/null 2>&1 || {
		echo "helm or docker is required" >&2
		exit 1
	}
	new_chart=/repo/helm/silo
	old_chart=/check/helm/minio
	output_dir=/check
	helm_run() {
		docker run --rm \
			-v "${repo_dir}:/repo:ro" \
			-v "${work_dir}:/check" \
			"${helm_image}" "$@"
	}
fi

expect_rendered() {
	local render="$1" expected
	shift
	for expected in "$@"; do
		grep -F -- "${expected}" "${render}" >/dev/null || {
			echo "${render} is missing: ${expected}" >&2
			exit 1
		}
	done
}

helm_run lint "${new_chart}"
helm_run template silo "${new_chart}" \
	--namespace silo \
	--set rootUser=silo-admin \
	--set rootPassword=test-password-123456 >"${work_dir}/default-distributed.yaml"
helm_run template silo "${new_chart}" \
	--namespace silo \
	--set mode=standalone \
	--set replicas=1 \
	--set persistence.enabled=false \
	--set rootUser=silo-admin \
	--set rootPassword=test-password-123456 >"${work_dir}/default-standalone.yaml"
if grep -Eq '^[[:space:]]+(liveness|readiness|startup)Probe:' "${work_dir}"/default-*.yaml; then
	echo "default workload unexpectedly enables a server probe" >&2
	exit 1
fi

# --reuse-values renders new templates with the old release's coalesced defaults.
# Passing -f old/values.yaml alone would fill missing keys with new defaults.
cp -R helm/silo "${work_dir}/reuse"
git show RELEASE.2026-11-12T00-00-00Z:helm/silo/values.yaml >"${work_dir}/reuse/values.yaml"

# Exercise the persisted standalone PVC, optional legacy values, and OIDC in both workloads.
cp buildscripts/helm-migration-guard/testdata/optional-values.yaml "${work_dir}/optional-values.yaml"
for mode in standalone distributed; do
	render="${work_dir}/${mode}.yaml"
	helm_run template silo-all "${new_chart}" --namespace silo \
		-f "${output_dir}/optional-values.yaml" --set "mode=${mode}" >"${render}"
	expect_rendered "${render}" \
		'createBucket chart-test "none" false "" false' \
		'startupProbe:' 'livenessProbe:' 'readinessProbe:' \
		'path: /minio/health/live' \
		'path: /minio/health/ready' \
		'scheme: HTTPS' \
		'periodSeconds: 30' \
		'failureThreshold: 60' \
		'name: "chart-oidc"' \
		'key: "discovery"' \
		'value: "https://console.example.test/oauth_callback"' \
		"rootPassword: \"$(printf '%s' 'literal-{{ .Release.Name }}' | base64)\""
	if grep -F -- 'name: MINIO_BROWSER_REDIRECT_URL' "${render}" >/dev/null; then
		echo "${mode} sets a browser redirect without a configured URL" >&2
		exit 1
	fi

	render="${work_dir}/${mode}-reuse.yaml"
	helm_run template silo-reuse "${output_dir}/reuse" --is-upgrade \
		--set "mode=${mode}" --set minioAPIPort=9443 \
		--set readinessProbe.enabled=true,startupProbe.enabled=true \
		--set customStartupProbe.tcpSocket.port=9444 >"${render}"
	expect_rendered "${render}" \
		'path: /minio/health/ready' 'port: 9443' 'scheme: HTTP' \
		'periodSeconds: 15' 'failureThreshold: 3' 'timeoutSeconds: 5' \
		'startupProbe:' 'tcpSocket:' 'port: 9444'
	if grep -Eq 'livenessProbe:|path: /minio/health/live' "${render}"; then
		echo "${mode} rendered a disabled or overridden built-in probe" >&2
		exit 1
	fi
done

# Existing values commonly address the historical myminio target. Render the
# custom-command path explicitly so both the new and compatibility aliases are
# protected by the release gate rather than only by a source-text assertion.
custom_render="${work_dir}/custom-command.yaml"
helm_run template silo-custom "${new_chart}" \
	--namespace silo \
	--set rootUser=silo-admin \
	--set rootPassword=test-password-123456 \
	--set-string 'customCommands[0].command=admin info myminio' \
	--show-only templates/configmap.yaml >"${custom_render}"
expect_rendered "${custom_render}" \
	'alias set mysilo' \
	'alias set myminio' \
	'runCommand admin info myminio'

# Verify NetworkPolicy keeps allowExternal=true open even if allowFrom is set,
# and permits Silo peer pods, post-job pods, client pods, and allowFrom when allowExternal=false.
np_open="${work_dir}/np-open.yaml"
helm_run template silo-np "${new_chart}" \
	--namespace silo \
	--set networkPolicy.enabled=true \
	--set networkPolicy.allowExternal=true \
	--set 'networkPolicy.allowFrom[0].namespaceSelector.matchLabels.name=prometheus' \
	--show-only templates/networkpolicy.yaml >"${np_open}"
if grep -Eq '^[[:space:]]+from:' "${np_open}"; then
	echo "allowExternal=true rendered a restrictive NetworkPolicy from block" >&2
	exit 1
fi

np_closed="${work_dir}/np-closed.yaml"
helm_run template silo-np "${new_chart}" \
	--namespace silo \
	--set networkPolicy.enabled=true \
	--set networkPolicy.allowExternal=false \
	--set 'networkPolicy.allowFrom[0].namespaceSelector.matchLabels.name=prometheus' \
	--show-only templates/networkpolicy.yaml >"${np_closed}"
expect_rendered "${np_closed}" \
	'app: silo' \
	'app: silo-job' \
	'silo-client: "true"' \
	'name: prometheus'

for external in true false; do
	helm_run template silo-np "${new_chart}" --namespace silo \
		--set nameOverride=storage,minioAPIPort=9443 \
		--set networkPolicy.enabled=true,networkPolicy.flavor=cilium \
		--set "networkPolicy.allowExternal=${external}" \
		--show-only templates/ciliumnetworkpolicy.yaml >"${work_dir}/cilium-${external}.yaml"
done
helm_run template silo-np "${new_chart}" \
	--set networkPolicy.enabled=true,networkPolicy.flavor=cilium \
	--set-json 'networkPolicy.egressEntities=[]' \
	--show-only templates/ciliumnetworkpolicy.yaml >"${work_dir}/cilium-no-egress.yaml"

policy_args=(--set 'policies[0].name=reader,postJob.containerSecurityContext.allowPrivilegeEscalation=false' \
	--set-string 'policies[0].statements[0].actions[0]=s3:GetObject' \
	--set-string 'policies[0].statements[0].resources[0]=arn:aws:s3:::archive/*')
helm_run template silo-job "${new_chart}" "${policy_args[@]}" \
	--show-only templates/post-job.yaml >"${work_dir}/policy-only.yaml"
helm_run template silo-job "${new_chart}" "${policy_args[@]}" \
	--set 'buckets[0].name=archive,users[0].accessKey=reader,users[0].secretKey=sample-password,users[0].policy=reader' \
	--set 'makeUserJob.securityContext.enabled=true,makeUserJob.containerSecurityContext.runAsNonRoot=true' \
	--show-only templates/post-job.yaml >"${work_dir}/policy-and-workers.yaml"
helm_run template silo-job "${new_chart}" \
	--set 'buckets[0].name=archive,makeBucketJob.containerSecurityContext.readOnlyRootFilesystem=true' \
	--show-only templates/post-job.yaml >"${work_dir}/worker-security-only.yaml"
cp buildscripts/helm-migration-guard/testdata/identity-values.yaml "${work_dir}/identity-values.yaml"
helm_run template silo-identity "${new_chart}" --namespace silo \
	-f "${output_dir}/identity-values.yaml" >"${work_dir}/identity.yaml"
SILO_HELM_RENDER_DIR="${work_dir}" go test ./buildscripts/helm-migration-guard -run '^TestRendered' -count=1

# Verify Prometheus Operator Probe places interval, scrapeTimeout, and bearerTokenSecret
# at the Probe spec level rather than nested inside spec.targets.staticConfig.
probe_render="${work_dir}/probe-private.yaml"
helm_run template silo-probe "${new_chart}" \
	--namespace silo \
	--set metrics.serviceMonitor.enabled=true \
	--set metrics.serviceMonitor.includeCluster=true \
	--set metrics.serviceMonitor.public=false \
	--set metrics.serviceMonitor.interval=30s \
	--set metrics.serviceMonitor.scrapeTimeout=10s \
	--show-only templates/servicemonitor.yaml >"${probe_render}"
expect_rendered "${probe_render}" \
	'kind: Probe' \
	'  interval: 30s' \
	'  scrapeTimeout: 10s' \
	'  bearerTokenSecret:' \
	'    name: silo-probe-prometheus'
if grep -Eq '^      (interval|scrapeTimeout|bearerTokenSecret):' "${probe_render}"; then
	echo "Probe spec fields are erroneously nested under staticConfig" >&2
	exit 1
fi

old_render="${work_dir}/legacy.yaml"
new_render="${work_dir}/candidate.yaml"
helm_run template my-release "${old_chart}" \
	--namespace my-namespace \
	--set rootUser=legacy-admin \
	--set rootPassword=legacy-password-123456 >"${old_render}"
helm_run template my-release "${new_chart}" \
	--namespace my-namespace \
	-f "${old_chart}/values.yaml" \
	--set rootUser=legacy-admin \
	--set rootPassword=legacy-password-123456 \
	--set nameOverride=minio \
	--set fullnameOverride=my-release-minio \
	--set serviceAccount.name=minio-sa \
	--set image.repository=pgsty/silo \
	--set mcImage.repository=pgsty/silo \
	--set-string image.tag=RELEASE.2026-08-04T00-00-00Z \
	--set-string mcImage.tag=RELEASE.2026-08-04T00-00-00Z >"${new_render}"

go run ./buildscripts/helm-migration-guard "${old_render}" "${new_render}"

# The templates deploy values.image.tag and values.mcImage.tag, not appVersion; a release must move all three.
chart_version="$(sed -n 's/^version: *//p' helm/silo/Chart.yaml)"
app_version="$(sed -n 's/^appVersion: *//p' helm/silo/Chart.yaml)"
image_tag="$(sed -n '/^image:/,/^[^ ]/s/^  tag: *//p' helm/silo/values.yaml)"
mc_image_tag="$(sed -n '/^mcImage:/,/^[^ ]/s/^  tag: *//p' helm/silo/values.yaml)"
if [ -z "${app_version}" ] || [ "${image_tag}" != "${app_version}" ] || [ "${mc_image_tag}" != "${app_version}" ]; then
	echo "helm/silo: image.tag '${image_tag}' and mcImage.tag '${mc_image_tag}' must equal appVersion '${app_version}'" >&2
	exit 1
fi
if [ -n "${RELEASE_TAG:-}" ] && { [ "${image_tag}" != "${RELEASE_TAG}" ] || [ "${mc_image_tag}" != "${RELEASE_TAG}" ]; }; then
	echo "helm/silo: image.tag '${image_tag}' and mcImage.tag '${mc_image_tag}' must equal RELEASE_TAG '${RELEASE_TAG}'" >&2
	exit 1
fi

helm_run package "${new_chart}" --destination "${output_dir}" >/dev/null
test -s "${work_dir}/silo-${chart_version}.tgz"
if find "${work_dir}" -maxdepth 1 -type f -name 'minio-*.tgz' | grep -q .; then
	echo "Helm packaging emitted a legacy MinIO chart name" >&2
	exit 1
fi

# Render the packaged chart under an alias, with values inherited from its parent.
cp -R buildscripts/helm-migration-guard/testdata/parent "${work_dir}/parent"
mkdir "${work_dir}/parent/charts"
cp "${work_dir}/silo-${chart_version}.tgz" "${work_dir}/parent/charts/"
helm_run template consumer "${output_dir}/parent" >"${work_dir}/parent.yaml"
expect_rendered "${work_dir}/parent.yaml" \
	'name: consumer-objects' \
	'storageClassName: "site-storage"' \
	'createBucket consumer-archive "none" false "" false'

echo "Silo Helm lint, render, legacy-upgrade, and package checks passed"
