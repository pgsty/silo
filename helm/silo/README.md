# Silo Helm Chart

This chart installs Silo, an independently maintained, S3-compatible object
storage server, on Kubernetes. It supports standalone and distributed modes.
The chart and server are licensed under AGPL-3.0-or-later.

## Prerequisites

- Kubernetes 1.19 or later
- Helm 3 or 4
- A PersistentVolume provisioner unless `persistence.enabled=false`

## Install

For a new cluster, download the defaults from the public OCI registry with
Helm 3.8 or later. The default deployment uses 16 replicas. Review replica
count, drives, storage, resource requests and credentials before installation.
Use `existingSecret` for an existing Secret with `rootUser` and `rootPassword`.

```bash
helm show values oci://ghcr.io/pgsty/charts/silo --version 7.3.5 > silo-values.yaml
# Adjust silo-values.yaml for this cluster before running the next command.
helm install silo oci://ghcr.io/pgsty/charts/silo --version 7.3.5 \
  --namespace silo --create-namespace --values silo-values.yaml
```

From the source checkout:

```bash
helm install silo ./helm/silo \
  --namespace silo --create-namespace \
  --set rootUser=silo-admin \
  --set rootPassword='replace-with-a-long-random-secret'
```

For a disposable standalone installation:

```bash
helm install silo ./helm/silo \
  --namespace silo --create-namespace \
  --set mode=standalone \
  --set replicas=1 \
  --set persistence.enabled=false \
  --set resources.requests.memory=512Mi \
  --set rootUser=silo-admin \
  --set rootPassword='replace-with-a-long-random-secret'
```

The default server image is `docker.io/pgsty/silo` (which contains the `silo`
server, `mcli`, and an `mc` client compatibility symlink, without a `minio`
server binary). Post-install resource jobs use `mcImage` (`docker.io/pgsty/mc`)
by default. The job image follows the bundled mcli version, which can
have a different tag from the server. Use the two tags in the target
chart's values when updating a saved configuration.

## Compatibility contract

The product and delivery names are Silo, while established interfaces remain
compatible:

- `MINIO_*` environment variables and existing values keys are unchanged.
- `/minio/*` API and metrics routes are unchanged.
- `minio_*` Prometheus metrics and `x-minio-*` protocol headers are unchanged.
- Existing storage, including `.minio.sys`, is used without conversion.
- `nameOverride`, `fullnameOverride`, and `serviceAccount.name` can pin existing
  Kubernetes resource identities during an upgrade.

New installations default to Silo resource names and the `silo-sa` service
account.

## Upgrade an existing release

Do not upgrade an existing release without first pinning its current resource
names. Export the complete values and render the candidate chart offline:

```bash
helm get values my-release -n my-namespace -a > values.before-silo.yaml
SILO_TAG='<published-silo-release-tag>'
MCLI_TAG='<published-mcli-release-tag>'

helm template my-release ./helm/silo \
  -n my-namespace \
  -f values.before-silo.yaml \
  --set nameOverride=minio \
  --set fullnameOverride=my-existing-fullname \
  --set serviceAccount.name=minio-sa \
  --set image.repository=pgsty/silo \
  --set mcImage.repository=pgsty/mc \
  --set-string image.tag="${SILO_TAG}" \
  --set-string mcImage.tag="${MCLI_TAG}" \
  > rendered.silo.yaml
```

Compare the old and new manifests. Stop if the candidate changes immutable
selectors, StatefulSet or Service identity, PVC names, Secrets, or storage
mounts. Before changing the server version, follow the
[coordinated cutover procedure](https://silo.pgsty.com/operations/deployments/k8s-upgrade-minio-tenant-on-kubernetes/#cutover-20261216).
Pause writes and mirrors, drain batch jobs and ensure all old server pods
have stopped. Keep the PVCs. The default rolling update strategy can otherwise
mix binaries within the cluster. Upgrade the chart and images together:

```bash
SILO_TAG='<published-silo-release-tag>'
MCLI_TAG='<published-mcli-release-tag>'
helm upgrade my-release ./helm/silo \
  -n my-namespace \
  -f values.before-silo.yaml \
  --set nameOverride=minio \
  --set fullnameOverride=my-existing-fullname \
  --set serviceAccount.name=minio-sa \
  --set image.repository=pgsty/silo \
  --set mcImage.repository=pgsty/mc \
  --set-string image.tag="${SILO_TAG}" \
  --set-string mcImage.tag="${MCLI_TAG}"
```

Rollback is chart-level: use `helm rollback`, not an image-only downgrade. The
new chart invokes `silo server`; an old image does not provide that executable.
The new image accepts a legacy first argv token of `minio` only to support old
chart commands during the forward migration.

### Upgrading to chart 7.3.5

Chart `7.3.5` pins `pgsty/silo` and the `pgsty/mc` initialization jobs to
`RELEASE.2026-12-16T00-00-00Z`. If you use `helm upgrade --reuse-values`,
override both saved tags explicitly.

```bash
helm upgrade my-release oci://ghcr.io/pgsty/charts/silo --version 7.3.5 \
  --namespace my-namespace --reuse-values \
  --set-string image.tag=RELEASE.2026-12-16T00-00-00Z \
  --set-string mcImage.tag=RELEASE.2026-12-16T00-00-00Z
```

Follow the [20261216 upgrade checklist](https://silo.pgsty.com/release/silo/20261216/#upgrade).
Review expiration rules and quotas before starting the new pods. Verify the
initialization jobs, readiness and both old and new objects before resuming
traffic. Rebuild both inventories before resuming mirrors.

For upgrades spanning older releases, check the intervening
[release notes](https://silo.pgsty.com/release/silo/). Preserve the boundaries
for service-account changes, unfinished batch jobs, pool decommissioning and
restore requests described in the
[20261109](https://silo.pgsty.com/blog/release/silo-20261109/#upgrade) and
[20261112](https://silo.pgsty.com/release/silo/20261112/#upgrade) guides.

## Persistence and TLS

The default PersistentVolumeClaim mounts at `/export`. New claims use
`persistence.storageClass` or inherit `global.storageClass` from a parent chart.
Helm preserves the existing storage class during a connected upgrade when only
the parent supplies a default.

Use an existing claim with:

```bash
helm install silo ./helm/silo --set persistence.existingClaim=PVC_NAME
```

Create a TLS Secret containing `private.key` and `public.crt`, then set:

```bash
helm upgrade --install silo ./helm/silo \
  --set tls.enabled=true \
  --set tls.certSecret=silo-tls
```

Additional trusted CAs can be supplied through `trustedCertsSecret`.

Set `useFQDN: true` to use the existing `clusterDomain` in peer and provisioning
hostnames. Certificates must cover `<fullname>.<namespace>.svc.<clusterDomain>`
and the distributed peers `<fullname>-<ordinal>.<fullname>-svc.<namespace>.svc.<clusterDomain>`.
Changing peer addresses requires coordinated restarts. Short names remain the
default for compatibility. Provisioning scripts retain their existing TLS behavior.

Set `terminationGracePeriodSeconds` to configure the server Pod shutdown grace
period, `consoleService.enabled: false` to omit the Console Service (also disable
`consoleIngress`), and `postJob.ttlSecondsAfterFinished` for Job cleanup. Both
timeout settings accept zero; null preserves the Kubernetes default.

## Kubernetes health probes

Enable each probe independently for the server container in either mode.

```yaml
startupProbe:
  enabled: true
livenessProbe:
  enabled: true
readinessProbe:
  enabled: true
```

| Probe | Pod endpoint | Default action after consecutive failures |
| --- | --- | --- |
| Startup | `/minio/health/live` | Restart after 60 checks at 5-second intervals. The first success releases the liveness and readiness checks. |
| Liveness | `/minio/health/live` | Restart after 3 checks at 30-second intervals. A saturated request queue can fail this check. |
| Readiness | `/minio/health/ready` | Stop routing new Service traffic to the Pod after 3 checks at 15-second intervals. Resume traffic on recovery. |

Enable startup alongside liveness when a cold start may exceed the liveness
failure window. Built-in probes use `minioAPIPort` and switch to HTTPS with
`tls.enabled`.
Kubelet skips certificate verification for HTTPS probes. Liveness can succeed
during startup. Readiness waits for initial bucket and IAM loading, a thawed
service and the local connections required for storage and lock quorums. It
also checks the queue and configured KMS and etcd services. The distributed
headless Service publishes peer addresses during bootstrap. Enable readiness
for traffic routing. Verify signed S3 writes and reads through the application
endpoint before switching production traffic.
[Health check guide](https://silo.pgsty.com/operations/monitoring/healthcheck-probe/)

All three probes default to disabled, including on upgrades with `--reuse-values`
from charts that predate these settings. A chart version change updates the
Pod template checksums for the ConfigMap and Secret by default and can trigger
a rollout even with all probes disabled. Set timing fields on each probe, for
example `--set startupProbe.failureThreshold=120` for a ten-minute startup budget.
A nonempty `customStartupProbe`, `customLivenessProbe`, or `customReadinessProbe`
supplies the complete Kubernetes probe even when its built-in is disabled.
Custom probe fields are passed through literally.

## Existing Secrets and post-install resources

The chart treats `rootUser` and `rootPassword` as literal values. A parent chart
can opt into evaluating both as Helm templates with `tplRootCredentials: true`.

Set `existingSecret` to a Secret containing `rootUser` and `rootPassword`.
Buckets, users, policies, service accounts, and custom commands can be created
with the existing `buckets`, `users`, `policies`, `svcaccts`, and
`customCommands` values. The post-install job uses `mcli` through its `mc`
compatibility command. New custom commands should target `mysilo`; the legacy
`myminio` target remains registered so existing values continue to work.

## Configuration

See [values.yaml](./values.yaml) for the complete values surface and the
[Silo documentation](https://silo.pgsty.com/) for server operations.

To uninstall the chart:

```bash
helm uninstall silo -n silo
```

PersistentVolumeClaims may remain after uninstall; inspect them before any
manual deletion.
