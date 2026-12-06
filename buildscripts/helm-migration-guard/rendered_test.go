// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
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
