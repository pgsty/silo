#!/usr/bin/env bash
set -euo pipefail

# The server and mcli can ship on different dates. The chart must deploy the
# server release and run its post-install jobs with the bundled mcli version.
cd "$(dirname "${BASH_SOURCE[0]}")/.."
app_version="$(sed -n 's/^appVersion: *//p' helm/silo/Chart.yaml)"
image_tag="$(sed -n '/^image:/,/^[^ ]/s/^  tag: *//p' helm/silo/values.yaml)"
mc_image_tag="$(sed -n '/^mcImage:/,/^[^ ]/s/^  tag: *//p' helm/silo/values.yaml)"
mc_version="$(sed -n 's/^ARG MC_VERSION=//p' Dockerfile.goreleaser)"
release='^RELEASE\.[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}Z$'

if [[ ! "${app_version}" =~ ${release} || "${image_tag}" != "${app_version}" || "${app_version}" != "${RELEASE_TAG:-${app_version}}" ]]; then
	echo "helm/silo: image.tag '${image_tag}' and appVersion '${app_version}' must match the Server release '${RELEASE_TAG:-${app_version}}'" >&2
	exit 1
fi
if [[ ! "${mc_version}" =~ ${release} || "${mc_image_tag}" != "${mc_version}" ]]; then
	echo "helm/silo: mcImage.tag '${mc_image_tag}' must match the pinned Dockerfile.goreleaser MC_VERSION '${mc_version}'" >&2
	exit 1
fi
