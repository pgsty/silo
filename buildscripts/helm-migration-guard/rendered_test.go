// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func renderedSpec(t *testing.T, file string) map[string]any {
	t.Helper()
	dir := os.Getenv("SILO_HELM_RENDER_DIR")
	if dir == "" {
		t.Skip("run buildscripts/verify-helm-migration.sh to render the chart fixtures")
	}
	resources, err := readResources(filepath.Join(dir, file+".yaml"))
	if err != nil || len(resources) != 1 {
		t.Fatalf("%s: expected one resource, got %d, error %v", file, len(resources), err)
	}
	for _, r := range resources {
		return object(r.doc["spec"])
	}
	return nil
}

func wantFields(t *testing.T, field string, got any, expected string) {
	t.Helper()
	var want any
	if err := yaml.Unmarshal([]byte(expected), &want); err != nil {
		t.Fatal(err)
	}
	if err := same(t.Name(), field, want, got); err != nil {
		t.Fatal(err)
	}
}

func TestRenderedCiliumPolicy(t *testing.T) {
	for _, external := range []string{"true", "false"} {
		spec := renderedSpec(t, "cilium-"+external)
		wantFields(t, "endpointSelector", spec["endpointSelector"], "{matchLabels: {app: storage, release: silo-np}}")
		wantFields(t, "egress", spec["egress"], `
- toEndpoints: [{matchLabels: {app: storage, release: silo-np}}]
  toPorts: [{ports: [{port: "9443", protocol: TCP}]}]
- toEndpoints: [{matchLabels: {"k8s:io.kubernetes.pod.namespace": kube-system, "k8s:k8s-app": kube-dns}}]
  toPorts: [{ports: [{port: "53", protocol: UDP}, {port: "53", protocol: TCP}]}]
- toEntities: [kube-apiserver]`)
		ingress := list(spec["ingress"])
		if len(ingress) != 1 {
			t.Fatalf("unexpected ingress: %v", ingress)
		}
		rule := object(ingress[0])
		if external == "true" {
			if _, ok := rule["fromEndpoints"]; ok {
				t.Fatalf("unexpected ingress restriction: %v", rule)
			}
		} else {
			wantFields(t, "fromEndpoints", rule["fromEndpoints"], `
- matchLabels: {app: storage, release: silo-np}
- matchLabels: {app: storage-job, release: silo-np}
- matchLabels: {storage-client: "true"}`)
		}
	}
	if _, ok := renderedSpec(t, "cilium-no-egress")["egress"]; ok {
		t.Fatal("empty egressEntities selected egress enforcement")
	}
}

func TestRenderedPolicyJob(t *testing.T) {
	only := containers(object(at(renderedSpec(t, "policy-only"), "template", "spec")))
	mixed := containers(object(at(renderedSpec(t, "policy-and-workers"), "template", "spec")))
	wantFields(t, "policy-only workers", sortedKeys(only), "[containers:silo-make-policy]")
	wantFields(t, "policy and dependent workers", sortedKeys(mixed),
		"[containers:silo-make-bucket, containers:silo-make-user, initContainers:silo-make-policy]")
	worker := only["containers:silo-make-policy"]
	wantFields(t, "policy command", worker["command"], "[/bin/sh, /config/add-policy]")
	wantFields(t, "postJob container security context", worker["securityContext"], "{allowPrivilegeEscalation: false}")
	wantFields(t, "user container security context", mixed["containers:silo-make-user"]["securityContext"], "{runAsNonRoot: true}")
	if err := same(t.Name(), "policy container", worker, mixed["initContainers:silo-make-policy"]); err != nil {
		t.Fatal(err)
	}
	standalone := containers(object(at(renderedSpec(t, "worker-security-only"), "template", "spec")))
	wantFields(t, "standalone worker container security context", standalone["containers:silo-make-bucket"]["securityContext"], "{readOnlyRootFilesystem: true}")
}

func TestRenderedAdoption(t *testing.T) {
	dir := os.Getenv("SILO_HELM_RENDER_DIR")
	if dir == "" {
		t.Skip("run buildscripts/verify-helm-migration.sh to render the chart fixtures")
	}
	resources, err := readResources(filepath.Join(dir, "adopt.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	spec := func(key string) map[string]any {
		t.Helper()
		r, ok := resources[key]
		if !ok {
			t.Fatalf("missing %s in %v", key, sortedKeys(resources))
		}
		return object(r.doc["spec"])
	}
	selector := "{app.kubernetes.io/instance: objects, app.kubernetes.io/name: minio}"

	sts := spec("StatefulSet//objects")
	wantFields(t, "StatefulSet selector", sts["selector"], "{matchLabels: "+selector+"}")
	wantFields(t, "StatefulSet serviceName", sts["serviceName"], "objects-headless")
	labels := object(at(sts, "template", "metadata", "labels"))
	wantFields(t, "pod selector labels", map[string]any{
		"app.kubernetes.io/instance": labels["app.kubernetes.io/instance"],
		"app.kubernetes.io/name":     labels["app.kubernetes.io/name"],
		"app":                        labels["app"],
	}, "{app.kubernetes.io/instance: objects, app.kubernetes.io/name: minio, app: silo}")
	pod := object(at(sts, "template", "spec"))
	wantFields(t, "enableServiceLinks", pod["enableServiceLinks"], "false")
	var claims []any
	for _, claim := range list(sts["volumeClaimTemplates"]) {
		claims = append(claims, object(claim)["metadata"])
	}
	wantFields(t, "volumeClaimTemplates", claims, `
- {name: data-0, labels: {app.kubernetes.io/instance: objects}}
- {name: data-1, labels: {app.kubernetes.io/instance: objects}}`)
	server := containers(pod)["containers:silo"]
	var mounts []string
	for _, mount := range list(server["volumeMounts"]) {
		if name := text(object(mount)["name"]); strings.HasPrefix(name, "data-") {
			mounts = append(mounts, name+":"+text(object(mount)["mountPath"]))
		}
	}
	wantFields(t, "drive mounts", mounts, "[data-0:/bitnami/minio/data-0, data-1:/bitnami/minio/data-1]")
	if command := commandText(server); !strings.Contains(command, "http://objects-{0...3}.objects-headless.silo.svc/bitnami/minio/data-{0...1}") {
		t.Fatalf("server endpoints do not use the headless Service and claim mounts: %s", command)
	}

	wantFields(t, "headless Service selector", spec("Service//objects-headless")["selector"], selector)
	service := spec("Service//objects")
	wantFields(t, "Service selector", service["selector"], selector)
	wantFields(t, "Service internalTrafficPolicy", service["internalTrafficPolicy"], "Local")
	wantFields(t, "PodDisruptionBudget selector", spec("PodDisruptionBudget//objects")["selector"], "{matchLabels: "+selector+"}")
	policy := spec("NetworkPolicy//objects")
	wantFields(t, "NetworkPolicy podSelector", policy["podSelector"], "{matchLabels: "+selector+"}")
	wantFields(t, "NetworkPolicy peer selector", at(object(list(policy["ingress"])[0]), "from"), `
- podSelector: {matchLabels: `+selector+`}
- podSelector: {matchLabels: {app: silo-job, release: silo-adopt}}
- podSelector: {matchLabels: {silo-client: "true"}}`)
}
