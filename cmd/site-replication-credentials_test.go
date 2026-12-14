// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/auth"
	"github.com/minio/mux"
)

type removalPeer struct {
	mu      sync.Mutex
	key     string
	calls   []string
	legacy  bool
	failAck bool
}

func (p *removalPeer) serve(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, op, _ := strings.Cut(r.URL.Path, "/site-replication/")
	p.calls = append(p.calls, op)
	switch op {
	case "peer/join":
		var req madmin.SRPeerJoinReq
		if p.legacy || parseJSONBody(r.Context(), r.Body, &req, p.key) != nil || req.SvcAcctAccessKey != siteReplicatorSvcAcc {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		p.key = req.SvcAcctSecretKey
	case "peer/idp-settings":
		if p.failAck {
			p.failAck = false
			w.WriteHeader(http.StatusConflict)
			return
		}
		_ = json.NewEncoder(w).Encode(srIAMSettings{ReplicatorRotation: !p.legacy})
	case "peer/remove":
		w.WriteHeader(http.StatusOK)
	case "remove":
		_ = json.NewEncoder(w).Encode(madmin.ReplicateRemoveStatus{Status: madmin.ReplicateRemoveStatusSuccess})
	default:
		http.NotFound(w, r)
	}
}

func (p *removalPeer) check(t *testing.T, key string, calls ...string) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.key != key || !slices.Equal(p.calls, calls) {
		t.Fatalf("account matches: %t, calls %v, want %v", p.key == key, p.calls, calls)
	}
}

type removalFixture struct {
	ctx         context.Context
	obj         ObjectLayer
	state       srState
	key, bucket string
	peers       map[string]*removalPeer
}

func newRemovalFixture(t *testing.T, names ...string) *removalFixture {
	t.Helper()
	ctx, _, obj := prepareIAMRevisionFixture(t)
	setObjectLayer(obj)
	c := &globalSiteReplicationSys
	previous, enabled := c.cloneState(), c.isEnabled()
	t.Cleanup(func() {
		c.Lock()
		c.state, c.enabled = previous, enabled
		c.Unlock()
		globalSiteReplicatorCred.Set("")
	})
	account, err := replicatorAccount(ctx, globalActiveCred.AccessKey, true)
	mustIAM(t, err)
	globalSiteReplicatorCred.Set(account.SecretKey)
	state := srState{
		Name: "local", ServiceAccountAccessKey: account.AccessKey, UpdatedAt: UTCNow(),
		Peers: map[string]madmin.PeerInfo{
			globalDeploymentID(): {DeploymentID: globalDeploymentID(), Name: "local", Endpoint: "http://local.invalid"},
		},
	}
	bucket := getRandomBucketName()
	mustIAM(t, obj.MakeBucket(ctx, bucket, MakeBucketOptions{}))
	peers := make(map[string]*removalPeer)
	var targets madmin.BucketTargets
	add := func(id, host, accessKey, secret string) {
		target := madmin.BucketTarget{
			DeploymentID: id, Endpoint: host, Type: madmin.ReplicationService,
			SourceBucket: bucket, TargetBucket: bucket,
			Credentials: &madmin.Credentials{AccessKey: accessKey, SecretKey: secret},
		}
		target.Arn = generateARN(&target, id)
		targets.Targets = append(targets.Targets, target)
	}
	add("independent", "independent.invalid", "independent", "independent-test-key")
	for _, id := range names {
		peer := &removalPeer{key: account.SecretKey}
		server := httptest.NewServer(replicationTestPeerHandler(peer.serve))
		t.Cleanup(server.Close)
		peers[id] = peer
		state.Peers[id] = madmin.PeerInfo{Name: id, DeploymentID: id, Endpoint: server.URL}
		add(id, server.Listener.Addr().String(), account.AccessKey, account.SecretKey)
	}
	data, err := json.Marshal(&targets)
	mustIAM(t, err)
	_, err = globalBucketMetadataSys.Update(ctx, bucket, bucketTargetsFile, data)
	mustIAM(t, err)
	globalBucketTargetSys.UpdateAllTargets(bucket, &targets)
	t.Cleanup(func() { globalBucketTargetSys.Delete(bucket) })
	state.bucketScope = state.newBucketScope()
	mustIAM(t, c.saveToDisk(ctx, state))
	return &removalFixture{ctx: ctx, obj: obj, state: state, key: account.SecretKey, bucket: bucket, peers: peers}
}

func (f *removalFixture) checkKeys(t *testing.T, want string, targets map[string]string) {
	t.Helper()
	key, err := globalIAMSys.store.loadSecretKey(f.ctx, siteReplicatorSvcAcc, svcUser)
	mustIAM(t, err)
	signing, err := getTokenSigningKey()
	mustIAM(t, err)
	cred, ok := globalIAMSys.store.GetUser(siteReplicatorSvcAcc)
	if !ok || key != want || signing != want || cred.Credentials.SecretKey != want {
		t.Fatal("persisted account, IAM cache and signing key must agree")
	}
	meta, err := globalBucketMetadataSys.GetConfigFromDisk(f.ctx, f.bucket)
	mustIAM(t, err)
	current, err := globalBucketTargetSys.ListBucketTargets(f.ctx, f.bucket)
	mustIAM(t, err)
	targets["independent"] = "independent-test-key"
	for _, cfg := range []*madmin.BucketTargets{meta.bucketTargetConfig, current} {
		got := make(map[string]string)
		for _, target := range cfg.Targets {
			got[target.DeploymentID] = target.Credentials.SecretKey
		}
		if !reflect.DeepEqual(got, targets) {
			t.Fatal("unexpected replication target membership or credentials")
		}
	}
}

func TestSiteReplicationRemoveRotatesSurvivors(t *testing.T) {
	f := newRemovalFixture(t, "b", "c")
	c := &globalSiteReplicationSys
	status, err := c.RemovePeerCluster(f.ctx, f.obj, madmin.SRRemoveReq{SiteNames: []string{"c"}})
	mustIAM(t, err)
	if status.Status != madmin.ReplicateRemoveStatusSuccess {
		t.Fatalf("remove: %+v", status)
	}
	mustIAM(t, c.loadFromDisk(f.ctx, f.obj))
	after := c.cloneState()
	delete(f.state.Peers, "c")
	if !reflect.DeepEqual(after.Peers, f.state.Peers) || after.bucketScope != srMembershipScope(f.state.bucketScope, f.state.Peers) {
		t.Fatal("unexpected membership or scope after reload")
	}
	key, err := getTokenSigningKey()
	mustIAM(t, err)
	if key == "" || key == f.key {
		t.Fatal("expected a new signing key")
	}
	f.checkKeys(t, key, map[string]string{"b": key})
	f.peers["b"].check(t, key, "peer/join", "peer/idp-settings", "peer/remove")
	f.peers["c"].check(t, f.key, "peer/remove")
}

func TestSiteReplicationRemoveRestoresOnFailure(t *testing.T) {
	f := newRemovalFixture(t, "b", "c", "d")
	f.peers["c"].mu.Lock()
	f.peers["c"].failAck = true
	f.peers["c"].mu.Unlock()
	c := &globalSiteReplicationSys
	if _, err := c.RemovePeerCluster(f.ctx, f.obj, madmin.SRRemoveReq{SiteNames: []string{"d"}}); err == nil {
		t.Fatal("removal requires all remaining peers to acknowledge the new account")
	}
	mustIAM(t, c.loadFromDisk(f.ctx, f.obj))
	if !reflect.DeepEqual(c.cloneState().Peers, f.state.Peers) || c.cloneState().bucketScope != f.state.bucketScope {
		t.Fatal("failed rotation changed membership")
	}
	f.checkKeys(t, f.key, map[string]string{"b": f.key, "c": f.key, "d": f.key})
	for _, id := range []string{"b", "c"} {
		f.peers[id].check(t, f.key, "peer/join", "peer/idp-settings", "peer/join", "peer/idp-settings")
	}
	f.peers["d"].check(t, f.key)
}

func TestSiteReplicationRotateOnly(t *testing.T) {
	f := newRemovalFixture(t, "b", "c")
	router := mux.NewRouter()
	registerAdminRouter(router, true)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	client, err := getAdminClient(server.URL, siteReplicatorSvcAcc, f.key)
	mustIAM(t, err)
	const next = "new-replication-test-key"
	req := madmin.SRPeerJoinReq{
		SvcAcctAccessKey: siteReplicatorSvcAcc, SvcAcctSecretKey: next,
		Peers: map[string]madmin.PeerInfo{"b": f.state.Peers["b"]},
	}
	mustIAM(t, client.SRPeerJoin(f.ctx, req))
	c := &globalSiteReplicationSys
	mustIAM(t, c.loadFromDisk(f.ctx, f.obj))
	state := c.cloneState()
	if !reflect.DeepEqual(state.Peers, f.state.Peers) || state.bucketScope != f.state.bucketScope || !state.UpdatedAt.Equal(f.state.UpdatedAt) {
		t.Fatal("rotation changed the site configuration")
	}
	f.checkKeys(t, next, map[string]string{"b": next, "c": f.key})
	globalSiteReplicatorCred.Set(f.key)
	mustIAM(t, globalIAMSys.LoadServiceAccount(f.ctx, siteReplicatorSvcAcc))
	f.checkKeys(t, next, map[string]string{"b": next, "c": f.key})
}

func TestSiteReplicationRemoveDelegates(t *testing.T) {
	f := newRemovalFixture(t, "b", "c")
	f.peers["b"].mu.Lock()
	f.peers["b"].legacy = true
	f.peers["b"].mu.Unlock()
	status, err := globalSiteReplicationSys.RemovePeerCluster(f.ctx, f.obj, madmin.SRRemoveReq{SiteNames: []string{"local"}})
	mustIAM(t, err)
	if status.Status != madmin.ReplicateRemoveStatusSuccess {
		t.Fatal("expected delegated removal status")
	}
	f.peers["b"].check(t, f.key, "peer/idp-settings")
	f.peers["c"].check(t, f.key, "peer/idp-settings", "remove")
}

func TestSiteReplicationRemoveNeedsCurrentCoordinator(t *testing.T) {
	f := newRemovalFixture(t, "b")
	f.peers["b"].mu.Lock()
	f.peers["b"].legacy = true
	f.peers["b"].mu.Unlock()
	if _, err := globalSiteReplicationSys.RemovePeerCluster(f.ctx, f.obj, madmin.SRRemoveReq{SiteNames: []string{"local"}}); err == nil {
		t.Fatal("delegated removal to a peer without rotation support")
	}
	f.peers["b"].check(t, f.key, "peer/idp-settings")
	f.checkKeys(t, f.key, map[string]string{"b": f.key})
}

func TestSiteReplicationRemoveEndsReplication(t *testing.T) {
	for _, name := range []string{"all", "last", "peer", "peer-last"} {
		t.Run(name, func(t *testing.T) {
			f := newRemovalFixture(t, "b")
			c := &globalSiteReplicationSys
			req := madmin.SRRemoveReq{SiteNames: []string{"b"}}
			switch name {
			case "all":
				req = madmin.SRRemoveReq{RemoveAll: true}
			case "peer":
				req.SiteNames = []string{"local"}
			}
			if strings.HasPrefix(name, "peer") {
				req.RequestingDepID = "b"
				mustIAM(t, c.InternalRemoveReq(f.ctx, f.obj, req))
			} else {
				status, err := c.RemovePeerCluster(f.ctx, f.obj, req)
				mustIAM(t, err)
				if status.Status != madmin.ReplicateRemoveStatusSuccess {
					t.Fatalf("remove: %+v", status)
				}
			}
			cfg, err := globalBucketMetadataSys.GetConfigFromDisk(f.ctx, f.bucket)
			mustIAM(t, err)
			if len(cfg.bucketTargetConfig.Targets) != 1 || cfg.bucketTargetConfig.Targets[0].DeploymentID != "independent" {
				t.Fatal("teardown must keep independent targets only")
			}
			if c.isEnabled() || globalSiteReplicatorCred.IsValid() {
				t.Fatal("replication or signing key still active")
			}
			if _, err := globalIAMSys.store.loadSecretKey(f.ctx, siteReplicatorSvcAcc, svcUser); !errors.Is(err, errNoSuchUser) {
				t.Fatalf("expected account deletion, got %v", err)
			}
		})
	}
}

func TestSiteReplicationReplicatorSetup(t *testing.T) {
	ctx, _, obj := prepareIAMRevisionFixture(t)
	setObjectLayer(obj)
	original, err := replicatorAccount(ctx, globalActiveCred.AccessKey, true)
	mustIAM(t, err)
	extended, err := replicatorAccount(ctx, globalActiveCred.AccessKey, false)
	mustIAM(t, err)
	if original.SecretKey != extended.SecretKey {
		t.Fatal("extending a group replaced the current account")
	}
	fresh, err := replicatorAccount(ctx, globalActiveCred.AccessKey, true)
	mustIAM(t, err)
	if fresh.SecretKey == original.SecretKey || fresh.SecretKey == "" {
		t.Fatal("new group reused an old account")
	}
}

func TestSiteReplicationReplicatorJoinRetry(t *testing.T) {
	f := newRemovalFixture(t, "b")
	c := &globalSiteReplicationSys
	req := madmin.SRPeerJoinReq{
		SvcAcctAccessKey: siteReplicatorSvcAcc, SvcAcctParent: globalActiveCred.AccessKey,
		Peers: f.state.Peers, UpdatedAt: UTCNow(),
	}
	if err := c.PeerJoinReq(f.ctx, req); !errors.Is(err, auth.ErrInvalidSecretKeyLength) {
		t.Fatalf("expected invalid key error, got %v", err)
	}
	f.checkKeys(t, f.key, map[string]string{"b": f.key})
	req.SvcAcctSecretKey = "updated-join-test-key"
	mustIAM(t, c.PeerJoinReq(f.ctx, req))
	mustIAM(t, c.PeerJoinReq(f.ctx, req))
	f.checkKeys(t, req.SvcAcctSecretKey, map[string]string{"b": req.SvcAcctSecretKey})
}

func TestSiteReplicationRotateStorageFailure(t *testing.T) {
	f := newRemovalFixture(t, "b", "c")
	store := globalIAMSys.store
	original := store.IAMStorageAPI
	store.IAMStorageAPI = &iamFailingCleanupStore{IAMStorageAPI: original, beforeCommit: true}
	t.Cleanup(func() { store.IAMStorageAPI = original })
	c := &globalSiteReplicationSys
	_, err := c.RemovePeerCluster(f.ctx, f.obj, madmin.SRRemoveReq{SiteNames: []string{"c"}})
	if !errors.Is(err, errIAMInjectedWrite) {
		t.Fatalf("expected failed account write, got %v", err)
	}
	f.checkKeys(t, f.key, map[string]string{"b": f.key, "c": f.key})
	f.peers["b"].check(t, f.key, "peer/join", "peer/idp-settings", "peer/join", "peer/idp-settings")
	f.peers["c"].check(t, f.key)
}
