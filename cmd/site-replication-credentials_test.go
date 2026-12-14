// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7/pkg/set"
	"github.com/minio/minio/internal/auth"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/mux"
)

type removalPeer struct {
	mu      sync.Mutex
	t       *testing.T
	id      string
	group   []string
	key     string
	calls   []string
	legacy  bool
	failAck bool
}

// Each loopback peer has its own test account. The server's ordinary
// signature verifier looks up the coordinator's account in global IAM.
func signedPeerRequest(r *http.Request, accessKey, secretKey string) bool {
	sig, code := parseSignV4(r.Header.Get(xhttp.Authorization), "", serviceS3)
	if code != ErrNone || sig.Credential.accessKey != accessKey {
		return false
	}
	headers, code := extractSignedHeaders(sig.SignedHeaders, r)
	at, err := time.Parse(iso8601Format, r.Header.Get(xhttp.AmzDate))
	if code != ErrNone || err != nil {
		return false
	}
	req := getCanonicalRequest(headers, r.Header.Get(xhttp.AmzContentSha256), r.URL.Query().Encode(), r.URL.Path, r.Method)
	scope := sig.Credential.scope
	key := getSigningKey(secretKey, scope.date, scope.region, serviceS3)
	return compareSignatureV4(sig.Signature, getSignature(key, getStringToSign(req, at, sig.Credential.getScope())))
}

func (p *removalPeer) serve(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, op, _ := strings.Cut(r.URL.Path, "/site-replication/")
	p.calls = append(p.calls, op)
	if !signedPeerRequest(r, siteReplicatorSvcAcc, p.key) {
		p.t.Errorf("%s: expected %s to use the peer's current account", p.id, op)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	switch op {
	case "peer/join":
		var req madmin.SRPeerJoinReq
		if p.legacy || parseJSONBody(r.Context(), r.Body, &req, p.key) != nil || req.SvcAcctAccessKey != siteReplicatorSvcAcc {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.SvcAcctParent != "" || !slices.Equal(slices.Sorted(maps.Keys(req.Peers)), p.group) {
			p.t.Errorf("%s: expected key-only update listing the other remaining members", p.id)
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
	// The last site is the departing one in the rotation tests.
	for _, id := range names {
		group := []string{globalDeploymentID()}
		for _, other := range names[:len(names)-1] {
			if other != id {
				group = append(group, other)
			}
		}
		slices.Sort(group)
		peer := &removalPeer{t: t, id: id, key: account.SecretKey, group: group}
		server := httptest.NewServer(replicationTestPeerHandler(peer.serve))
		t.Cleanup(server.Close)
		peers[id] = peer
		state.Peers[id] = madmin.PeerInfo{Name: id, DeploymentID: id, Endpoint: server.URL}
		add(id, server.Listener.Addr().String(), account.AccessKey, account.SecretKey)
		if id == names[len(names)-1] {
			// Independent replication can use the same endpoint.
			add("independent", server.Listener.Addr().String(), "independent", "independent-test-key")
		}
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
		// Resolve the ID from local state even when the sender has a stale address.
		Peers: map[string]madmin.PeerInfo{"b": {DeploymentID: "b", Endpoint: "http://old.invalid"}},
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
	// The local cache missed a notification, but storage still has the account.
	store := globalIAMSys.store
	cache := store.lock()
	delete(cache.iamUsersMap, siteReplicatorSvcAcc)
	store.unlock()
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

func TestSiteReplicationReplicatorOwnerRevocation(t *testing.T) {
	f := newGroupRefreshFixture(t)
	account, err := replicatorAccount(f.ctx, f.parent.AccessKey, true)
	mustIAM(t, err)
	at := UTCNow()
	newer := at.Add(time.Minute)
	_, err = f.sys.CreateUser(withIAMReplicationTime(f.ctx, newer), f.parent.AccessKey, madmin.AddOrUpdateUserReq{
		SecretKey: f.parent.SecretKey, Status: madmin.AccountEnabled,
	})
	mustIAM(t, err)
	for _, retained := range []bool{true, false} {
		if retained {
			mustIAM(t, applyIAMReplicationItem(f.ctx, iamReplicationItem{
				SRIAMItem:      madmin.SRIAMItem{Type: iamUserBoundaryType, UpdatedAt: newer},
				UserRevocation: &iamUserBoundary{User: f.parent.AccessKey, Before: at},
			}))
		} else {
			mustIAM(t, globalSiteReplicationSys.PeerIAMUserChangeHandler(f.ctx, &madmin.SRIAMUser{
				AccessKey: f.parent.AccessKey, IsDeleteReq: true,
			}, newer.Add(time.Minute)))
		}
		if _, ok := f.sys.store.GetUser(f.parent.AccessKey); ok != retained {
			t.Fatalf("unexpected parent state, retained=%t", retained)
		}
		cache := f.sys.store.rlock()
		cached, ok := cache.iamUsersMap[siteReplicatorSvcAcc]
		f.sys.store.runlock()
		key, err := f.sys.store.loadSecretKey(f.ctx, siteReplicatorSvcAcc, svcUser)
		mustIAM(t, err)
		if !ok || cached.Credentials.SecretKey != account.SecretKey || key != account.SecretKey {
			t.Fatalf("parent revocation changed the provisioned account, retained=%t", retained)
		}
		if _, ok := f.sys.store.GetUser(siteReplicatorSvcAcc); ok {
			t.Fatal("retaining the record must not defeat the parent's revocation")
		}
	}
}

func TestSiteReplicationReplicatorJoinRetry(t *testing.T) {
	f := newRemovalFixture(t, "b")
	c := &globalSiteReplicationSys
	req := madmin.SRPeerJoinReq{
		SvcAcctAccessKey: siteReplicatorSvcAcc, SvcAcctParent: globalActiveCred.AccessKey,
		Peers: f.state.Peers, UpdatedAt: UTCNow(),
	}
	if err := c.PeerJoinReq(f.ctx, req, globalActiveCred); !errors.Is(err, auth.ErrInvalidSecretKeyLength) {
		t.Fatalf("expected invalid key error, got %v", err)
	}
	f.checkKeys(t, f.key, map[string]string{"b": f.key})
	req.SvcAcctSecretKey = "updated-join-test-key"
	mustIAM(t, c.PeerJoinReq(f.ctx, req, globalActiveCred))
	mustIAM(t, c.PeerJoinReq(f.ctx, req, globalActiveCred))
	f.checkKeys(t, req.SvcAcctSecretKey, map[string]string{"b": req.SvcAcctSecretKey})
}

// Exercise the actual sender and its encrypted join requests. New sites
// use their own administrator, existing members use the shared account.
func TestSiteReplicationJoinRequests(t *testing.T) {
	ctx, _, obj := prepareIAMRevisionFixture(t)
	setObjectLayer(obj)
	t.Cleanup(func() { globalSiteReplicatorCred.Set("") })
	c := &SiteReplicationSys{}
	builtins, err := siteBuiltinPolicies(ctx)
	mustIAM(t, err)
	settings := srIAMSettings{IDPSettings: c.GetIDPSettings(ctx), Builtins: builtins}
	var mu sync.Mutex
	joins := make(map[string][]madmin.SRPeerJoinReq)
	site := func(id, name, user, password string) madmin.PeerSite {
		server := httptest.NewServer(replicationTestPeerHandler(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/":
				writeSuccessResponseXML(w, encodeResponse(generateListBucketsResponse(nil)))
			case strings.HasSuffix(r.URL.Path, "/info"):
				_ = json.NewEncoder(w).Encode(madmin.InfoMessage{DeploymentID: id})
			case strings.HasSuffix(r.URL.Path, "/peer/idp-settings"):
				_ = json.NewEncoder(w).Encode(settings)
			case strings.HasSuffix(r.URL.Path, "/peer/join"):
				mu.Lock()
				defer mu.Unlock()
				signer, secret := user, password
				if previous := joins[id]; len(previous) > 0 {
					signer, secret = previous[0].SvcAcctAccessKey, previous[0].SvcAcctSecretKey
				}
				var req madmin.SRPeerJoinReq
				if !signedPeerRequest(r, signer, secret) || parseJSONBody(r.Context(), r.Body, &req, secret) != nil {
					t.Errorf("%s: expected a join signed and encrypted by %s", name, signer)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if req.SvcAcctParent != user || req.SvcAcctAccessKey != siteReplicatorSvcAcc || req.Peers[id].Name != name {
					t.Errorf("%s: incorrect owner, account or membership", name)
				}
				joins[id] = append(joins[id], req)
			default:
				t.Errorf("unexpected request to %s: %s", name, r.URL.Path)
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(server.Close)
		return madmin.PeerSite{Name: name, Endpoint: server.URL, AccessKey: user, SecretKey: password}
	}
	local := site(globalDeploymentID(), "local", globalActiveCred.AccessKey, globalActiveCred.SecretKey)
	second := site("second", "second", "second-owner", "second-join-secret")
	third := site("third", "third", "third-owner", "third-join-secret")
	for _, sites := range [][]madmin.PeerSite{{local, second}, {local, second, third}} {
		status, err := c.AddPeerClusters(ctx, sites, madmin.SRAddOptions{})
		mustIAM(t, err)
		if !status.Success || status.InitialSyncErrorMessage != "" {
			t.Fatalf("join with %d sites failed: %s %s", len(sites), status.ErrDetail, status.InitialSyncErrorMessage)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(joins) != 2 || len(joins["second"]) != 2 || len(joins["third"]) != 1 {
		t.Fatal("expected two fresh joins and one extension")
	}
	original := joins["second"][0].SvcAcctSecretKey
	if original == "" || joins["second"][1].SvcAcctSecretKey != original || joins["third"][0].SvcAcctSecretKey != original {
		t.Fatal("extension must retain the group's original secret on every site")
	}
}

func TestSiteReplicationJoinOwner(t *testing.T) {
	f := newRemovalFixture(t, "b")
	c := &globalSiteReplicationSys
	owner := iamAdminUser(f.ctx, t, globalIAMSys, "joining-owner", "")
	req := madmin.SRPeerJoinReq{
		SvcAcctAccessKey: siteReplicatorSvcAcc, SvcAcctSecretKey: "fresh-join-test-key",
		SvcAcctParent: owner.AccessKey, Peers: f.state.Peers, UpdatedAt: UTCNow(),
	}

	// A retry by a different owner cannot replace an active account.
	if err := c.PeerJoinReq(f.ctx, req, owner); !errors.Is(err, errSRJoinOwner) {
		t.Fatalf("unexpected retry result: %v", err)
	}
	f.checkKeys(t, f.key, map[string]string{"b": f.key})

	// Reject a mismatched parent before cleaning up the previous group.
	mustIAM(t, c.saveToDisk(f.ctx, srState{}))
	if err := c.PeerJoinReq(f.ctx, req, globalActiveCred); !errors.Is(err, errSRJoinOwner) {
		t.Fatalf("unexpected join result: %v", err)
	}
	key, err := globalIAMSys.store.loadSecretKey(f.ctx, siteReplicatorSvcAcc, svcUser)
	mustIAM(t, err)
	if key != f.key || c.isEnabled() {
		t.Fatal("rejected join changed the old account or membership")
	}

	mustIAM(t, c.PeerJoinReq(f.ctx, req, owner))
	account, ok := globalIAMSys.store.GetUser(siteReplicatorSvcAcc)
	if !ok || account.Credentials.ParentUser != owner.AccessKey {
		t.Fatal("new account must belong to the joining user")
	}
	// Extending a group reuses the stored account, even when the site
	// configuration now names a different administrator.
	req.SvcAcctParent = globalActiveCred.AccessKey
	mustIAM(t, c.PeerJoinReq(f.ctx, req, account.Credentials))
	stored, err := loadIAMRevision(f.ctx, globalIAMSys.store, getUserIdentityPath(siteReplicatorSvcAcc, svcUser))
	mustIAM(t, err)
	if stored.Credentials.ParentUser != owner.AccessKey {
		t.Fatal("extension changed the account owner")
	}

	changed := req
	changed.SvcAcctSecretKey = "different-join-test-key"
	if err := c.PeerJoinReq(f.ctx, changed, account.Credentials); !errors.Is(err, errSRJoinOwner) {
		t.Fatalf("extension must not rotate the account: %v", err)
	}
	stale := account.Credentials
	stale.SecretKey = f.key
	if err := c.PeerJoinReq(f.ctx, req, stale); !errors.Is(err, errSRJoinOwner) {
		t.Fatalf("expected a current signing credential: %v", err)
	}
	f.checkKeys(t, req.SvcAcctSecretKey, map[string]string{"b": req.SvcAcctSecretKey})

	_, err = globalIAMSys.UpdateServiceAccount(f.ctx, siteReplicatorSvcAcc, updateServiceAccountOpts{status: auth.AccountOff})
	mustIAM(t, err)
	if err := c.PeerJoinReq(f.ctx, req, account.Credentials); !errors.Is(err, errSRJoinOwner) {
		t.Fatalf("extension must use an active account: %v", err)
	}
	mustIAM(t, globalIAMSys.DeleteServiceAccount(f.ctx, siteReplicatorSvcAcc, false))
	if err := c.PeerJoinReq(f.ctx, req, account.Credentials); !errors.Is(err, errSRJoinOwner) {
		t.Fatalf("extension must not create an account: %v", err)
	}
	if _, err := globalIAMSys.store.loadSecretKey(f.ctx, siteReplicatorSvcAcc, svcUser); !errors.Is(err, errNoSuchUser) {
		t.Fatalf("expected the account to remain absent, got %v", err)
	}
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

func TestSiteReplicationRotateMembershipChecks(t *testing.T) {
	f := newRemovalFixture(t, "b", "c")
	c := &globalSiteReplicationSys
	for _, tc := range []struct {
		name, caller string
		members      []string
		want         error
	}{
		{"other-account", "independent", []string{"b"}, errSRRequestorNotFound},
		{"no-members", siteReplicatorSvcAcc, nil, errInvalidArgument},
		{"includes-receiver", siteReplicatorSvcAcc, []string{"b", globalDeploymentID()}, errSRPeerNotFound},
		{"unknown-member", siteReplicatorSvcAcc, []string{"unknown"}, errSRPeerNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := madmin.SRPeerJoinReq{
				SvcAcctAccessKey: siteReplicatorSvcAcc, SvcAcctSecretKey: "replacement-test-key",
				Peers: make(map[string]madmin.PeerInfo),
			}
			for _, id := range tc.members {
				req.Peers[id] = madmin.PeerInfo{DeploymentID: id}
			}
			caller := auth.Credentials{AccessKey: tc.caller, SecretKey: f.key}
			if err := c.peerRotateReplicator(f.ctx, req, caller); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			f.checkKeys(t, f.key, map[string]string{"b": f.key, "c": f.key})
		})
	}
}

func TestSiteReplicationRemoveSelectsOwnedTargets(t *testing.T) {
	sys := &BucketTargetSys{targetsMap: map[string][]madmin.BucketTarget{
		"bucket": {
			{Arn: "incomplete", Endpoint: "peer.invalid", Type: madmin.ReplicationService},
			{Arn: "independent", Endpoint: "peer.invalid", Type: madmin.ReplicationService, Credentials: &madmin.Credentials{AccessKey: "independent"}},
			{Arn: "member", Endpoint: "peer.invalid", Type: madmin.ReplicationService, Credentials: &madmin.Credentials{AccessKey: siteReplicatorSvcAcc}},
		},
	}}
	destinations := set.NewStringSet()
	destinations.Add("http://peer.invalid")
	for _, self := range []bool{false, true} {
		got := sys.siteTargetsForRemoval(siteReplicatorSvcAcc, destinations, self)
		if !maps.Equal(got, map[string]string{"member": "bucket"}) {
			t.Fatalf("self=%v, unexpected targets %v", self, got)
		}
	}
}

// Simulate the first bucket being deleted between enumeration and the
// physical bucket check inside the locked metadata save.
type removalBucketLayer struct {
	ObjectLayer
	deleted, live string
}

func (o removalBucketLayer) ListBuckets(context.Context, BucketOptions) ([]BucketInfo, error) {
	return []BucketInfo{{Name: o.deleted}, {Name: o.live}}, nil
}

func (o removalBucketLayer) GetBucketInfo(ctx context.Context, bucket string, opts BucketOptions) (BucketInfo, error) {
	if bucket == o.deleted && opts.NoMetadata {
		return BucketInfo{}, BucketNotFound{Bucket: bucket}
	}
	return o.ObjectLayer.GetBucketInfo(ctx, bucket, opts)
}

func TestSiteReplicationRotateSkipsDeletedBucket(t *testing.T) {
	f := newRemovalFixture(t, "b", "c")
	obj := removalBucketLayer{ObjectLayer: f.obj, deleted: getRandomBucketName(), live: f.bucket}
	mustIAM(t, f.obj.MakeBucket(f.ctx, obj.deleted, MakeBucketOptions{}))
	targets, err := globalBucketTargetSys.ListBucketTargets(f.ctx, f.bucket)
	mustIAM(t, err)
	target := targets.Targets[0]
	target.SourceBucket, target.TargetBucket = obj.deleted, obj.deleted
	target.Arn = generateARN(&target, target.DeploymentID)
	data, err := json.Marshal(madmin.BucketTargets{Targets: []madmin.BucketTarget{target}})
	mustIAM(t, err)
	_, err = globalBucketMetadataSys.Update(f.ctx, obj.deleted, bucketTargetsFile, data)
	mustIAM(t, err)
	setObjectLayer(obj)
	defer setObjectLayer(f.obj)
	const next = "replacement-test-key"
	peers := map[string]madmin.PeerInfo{"b": f.state.Peers["b"]}
	mustIAM(t, replaceReplicatorSecret(f.ctx, peers, f.key, next))
	f.checkKeys(t, next, map[string]string{"b": next, "c": f.key})
	mustIAM(t, replaceReplicatorSecret(f.ctx, peers, next, f.key))
	f.checkKeys(t, f.key, map[string]string{"b": f.key, "c": f.key})
}

func TestSiteReplicationReplicatorJoinReloadsAccount(t *testing.T) {
	for _, event := range []string{"missed-deletion", "missed-update", "missing-entry"} {
		t.Run(event, func(t *testing.T) {
			f := newRemovalFixture(t, "b")
			sys := globalIAMSys
			stale, ok := sys.store.GetUser(siteReplicatorSvcAcc)
			if !ok {
				t.Fatal("missing initial account")
			}
			switch event {
			case "missed-deletion":
				mustIAM(t, sys.DeleteServiceAccount(f.ctx, siteReplicatorSvcAcc, false))
			case "missed-update":
				_, err := sys.UpdateServiceAccount(f.ctx, siteReplicatorSvcAcc, updateServiceAccountOpts{secretKey: "sibling-update-test-key"})
				mustIAM(t, err)
			}
			cache := sys.store.lock()
			if event == "missing-entry" {
				delete(cache.iamUsersMap, siteReplicatorSvcAcc)
			} else {
				cache.iamUsersMap[siteReplicatorSvcAcc] = stale
			}
			sys.store.unlock()

			req := madmin.SRPeerJoinReq{
				SvcAcctAccessKey: siteReplicatorSvcAcc, SvcAcctSecretKey: "retry-join-test-key",
				SvcAcctParent: globalActiveCred.AccessKey, Peers: f.state.Peers, UpdatedAt: UTCNow(),
			}
			mustIAM(t, globalSiteReplicationSys.PeerJoinReq(f.ctx, req, globalActiveCred))
			f.checkKeys(t, req.SvcAcctSecretKey, map[string]string{"b": req.SvcAcctSecretKey})
		})
	}
}

func TestSiteReplicationReplicatorFreshPeer(t *testing.T) {
	for _, event := range []string{"disabled-account", "deleted-parent", "missed-deletion"} {
		t.Run(event, func(t *testing.T) {
			f := newRemovalFixture(t, "b")
			c := &globalSiteReplicationSys
			// The previous group was disabled before account cleanup finished.
			mustIAM(t, c.saveToDisk(f.ctx, srState{}))
			sys := globalIAMSys
			oldParent := iamAdminUser(f.ctx, t, sys, "previous-site-owner", "")
			_, err := replicatorAccount(f.ctx, oldParent.AccessKey, true)
			mustIAM(t, err)
			switch event {
			case "disabled-account":
				_, err = sys.UpdateServiceAccount(f.ctx, siteReplicatorSvcAcc, updateServiceAccountOpts{status: auth.AccountOff})
				mustIAM(t, err)
			case "deleted-parent":
				// Leave an orphan on disk by deleting the parent on a node
				// without the child in its cache.
				cache := sys.store.lock()
				delete(cache.iamUsersMap, siteReplicatorSvcAcc)
				sys.store.unlock()
				mustIAM(t, sys.DeleteUser(f.ctx, oldParent.AccessKey, false))
				_, err = sys.store.loadSecretKey(f.ctx, siteReplicatorSvcAcc, svcUser)
				mustIAM(t, err)
			case "missed-deletion":
				stale, _ := sys.store.GetUser(siteReplicatorSvcAcc)
				mustIAM(t, sys.DeleteServiceAccount(f.ctx, siteReplicatorSvcAcc, false))
				cache := sys.store.lock()
				cache.iamUsersMap[siteReplicatorSvcAcc] = stale
				sys.store.unlock()
			}
			req := madmin.SRPeerJoinReq{
				SvcAcctAccessKey: siteReplicatorSvcAcc, SvcAcctSecretKey: "fresh-join-test-key",
				SvcAcctParent: globalActiveCred.AccessKey, Peers: f.state.Peers, UpdatedAt: UTCNow(),
			}
			mustIAM(t, c.PeerJoinReq(f.ctx, req, globalActiveCred))
			mustIAM(t, sys.LoadServiceAccount(f.ctx, siteReplicatorSvcAcc))
			account, ok := sys.store.GetUser(siteReplicatorSvcAcc)
			if !ok || account.Credentials.ParentUser != req.SvcAcctParent || account.Credentials.Status != auth.AccountOn {
				t.Fatal("fresh join must use the new owner and an enabled account")
			}
			f.checkKeys(t, req.SvcAcctSecretKey, map[string]string{"b": req.SvcAcctSecretKey})
		})
	}
}
