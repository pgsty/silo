// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/auth"
)

func TestIAMRevisionProtocolDoesNotFallBackToLegacy(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/minio/admin/v3/site-replication/peer/iam-revisions" {
			t.Errorf("unsafe fallback path: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"Code":"NotImplemented","Message":"old server"}`))
	}))
	defer server.Close()
	client, err := madmin.New(strings.TrimPrefix(server.URL, "http://"), "test-access", "valid-test-secret", false)
	mustIAM(t, err)
	_, err = executeIAMRevisionRequest(context.Background(), client, http.MethodPut, &iamRevisionBatch{Version: iamRevisionProtocol, Items: []iamReplicationItem{{SRIAMItem: madmin.SRIAMItem{Type: iamUserBoundaryType}, UserRevocation: &iamUserBoundary{User: "recreated", Before: UTCNow()}}}})
	if err == nil || requests.Load() != 1 {
		t.Fatalf("old peer must reject without fallback, err=%v requests=%d", err, requests.Load())
	}
}

type iamNoHealingScanStore struct{ IAMStorageAPI }

func (s *iamNoHealingScanStore) listIAMConfigPaths(context.Context) ([]string, error) {
	panic("healing must use the loaded revision index")
}

func TestIAMRevisionHealingAcknowledgements(t *testing.T) {
	for _, balanced := range []bool{false, true} {
		t.Run(fmt.Sprintf("load_balanced_%t", balanced), func(t *testing.T) { testIAMRevisionHealingAcknowledgements(t, balanced) })
	}
}

func testIAMRevisionHealingAcknowledgements(t *testing.T, balanced bool) {
	ctx, sys, _ := prepareIAMRevisionFixture(t)
	_, err := sys.CreateUser(ctx, "ack-sync", madmin.AddOrUpdateUserReq{SecretKey: "valid-sync-password", Status: madmin.AccountEnabled})
	mustIAM(t, err)
	for i := range maxIAMRevisionBatch*2 + 1 {
		at := UTCNow().Add(time.Duration(i) * time.Nanosecond)
		mustIAM(t, sys.store.saveIAMConfig(ctx, &UserIdentity{Version: 1, Deleted: true, UpdatedAt: at, RevokedBefore: at}, getUserIdentityPath(fmt.Sprintf("ack-%04d", i), regUser)))
	}
	sys.store.IAMStorageAPI = &iamNoHealingScanStore{IAMStorageAPI: sys.store.IAMStorageAPI}
	var mu sync.Mutex
	var puts, gets int
	var applied int
	instance := "boot-1"
	failSecondBatch := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/minio/health/live" {
			w.WriteHeader(http.StatusOK)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path != "/minio/admin/v3/site-replication/peer/iam-revisions" {
			t.Errorf("unexpected request: %s", r.URL.Path)
			w.WriteHeader(404)
			return
		}
		var failures []string
		if r.Method == http.MethodGet {
			gets++
		} else {
			puts++
			var batch iamRevisionBatch
			if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			if len(batch.Items) > maxIAMRevisionBatch {
				t.Error("batch exceeds limit")
			}
			if failSecondBatch && puts == 2 {
				failures = []string{"injected item error"}
			} else {
				applied += len(batch.Items)
			}
		}
		node := "node-1"
		if balanced {
			node = fmt.Sprintf("node-%d", (gets+puts)%2+1)
		}
		_ = json.NewEncoder(w).Encode(iamRevisionResponse{iamRevisionStatus: iamRevisionStatus{Version: iamRevisionProtocol, Node: node, Instance: node + instance, Digest: fmt.Sprintf("%d", applied)}, Errors: failures})
	}))
	defer server.Close()
	c := &SiteReplicationSys{enabled: true, state: srState{ServiceAccountAccessKey: "ack-sync", Peers: map[string]madmin.PeerInfo{globalDeploymentID(): {DeploymentID: globalDeploymentID(), Name: "local"}, "remote": {DeploymentID: "remote", Name: "remote", Endpoint: server.URL}}}}
	if err := c.healIAMDeletions(ctx); err == nil {
		t.Fatal("item failure was hidden")
	}
	mu.Lock()
	if puts != 3 || applied != maxIAMRevisionBatch+1 {
		t.Errorf("failed middle batch blocked later revocations: puts=%d applied=%d", puts, applied)
	}
	failSecondBatch = false
	applied++ // Unrelated remote mutation changes its digest.
	mu.Unlock()
	at := UTCNow()
	mustIAM(t, sys.store.saveIAMConfig(ctx, &UserIdentity{Version: 1, Deleted: true, UpdatedAt: at, RevokedBefore: at}, getUserIdentityPath("ack-new-local", regUser)))
	mustIAM(t, c.healIAMDeletions(ctx))
	mu.Lock()
	if puts != 5 {
		t.Errorf("did not resume at unacknowledged batch: puts=%d", puts)
	}
	mu.Unlock()
	mustIAM(t, c.healIAMDeletions(ctx))
	mu.Lock()
	if puts != 5 || gets != 3 {
		t.Errorf("converged records were replayed: puts=%d gets=%d", puts, gets)
	}
	instance = "boot-2"
	mu.Unlock()
	mustIAM(t, c.healIAMDeletions(ctx))
	mu.Lock()
	defer mu.Unlock()
	if puts != 8 {
		t.Fatalf("peer restart reused an old acknowledgement: puts=%d", puts)
	}
}

func TestIAMRevisionIndexRebuildsFromStorage(t *testing.T) {
	ctx, sys, obj := prepareIAMRevisionFixture(t)
	const user = "index-parent"
	req := madmin.AddOrUpdateUserReq{SecretKey: "valid-parent-password", Status: madmin.AccountEnabled}
	_, err := sys.CreateUser(ctx, user, req)
	mustIAM(t, err)
	mustIAM(t, sys.DeleteUser(ctx, user, false))
	before := sys.store.revisionIndex().snapshot()
	store := &IAMStoreSys{IAMStorageAPI: newIAMObjectStore(obj, MinIOUsersSysType)}
	mustIAM(t, store.LoadIAMCache(ctx, true))
	if iamRevisionDigest(before) != iamRevisionDigest(store.revisionIndex().snapshot()) {
		t.Fatal("ordinary IAM loading did not restore the deletion index")
	}
	_, err = store.AddUser(ctx, user, req)
	mustIAM(t, err)
	r := store.revisionIndex().get(getUserIdentityPath(user, regUser))
	if r.Deleted || r.RevokedBefore.IsZero() {
		t.Fatal("recreation discarded the retained boundary")
	}
	if r.Credentials.SecretKey != "" || r.Credentials.SessionToken != "" {
		t.Fatal("index retained credentials")
	}
}

func TestIAMPolicyDeleteWireRoundTrip(t *testing.T) {
	ctx, sys, _ := prepareIAMRevisionFixture(t)
	const name = "temporary-policy"
	p, err := sys.store.GetPolicy("readonly")
	mustIAM(t, err)
	written, err := sys.SetPolicy(ctx, name, p)
	mustIAM(t, err)
	stamp := written.Add(time.Second)
	wire := func(doc json.RawMessage) iamReplicationItem {
		t.Helper()
		item := iamReplicationItem{SRIAMItem: madmin.SRIAMItem{Type: madmin.SRIAMItemPolicy, Name: name, UpdatedAt: stamp, Policy: doc}}
		data, err := json.Marshal(iamRevisionBatch{Version: iamRevisionProtocol, Items: []iamReplicationItem{item}})
		mustIAM(t, err)
		var got iamRevisionBatch
		mustIAM(t, json.Unmarshal(data, &got))
		return got.Items[0]
	}
	if err := applyIAMReplicationItem(ctx, wire(json.RawMessage("null"))); err == nil {
		t.Fatal("explicit null must not erase a policy")
	}
	_, err = sys.store.GetPolicy(name)
	mustIAM(t, err)
	deleteItem := wire(nil)
	if iamDeletionPath(deleteItem.SRIAMItem) != getPolicyDocPath(name) {
		t.Fatal("lost policy deletion on the wire")
	}
	mustIAM(t, applyIAMReplicationItem(ctx, deleteItem))
	r, err := loadIAMRevision(ctx, sys.store, getPolicyDocPath(name))
	mustIAM(t, err)
	if !r.Deleted || !r.timestamp().Equal(stamp) {
		t.Fatal("lost policy tombstone")
	}
}

func TestIAMUserReplicationStatusSnapshot(t *testing.T) {
	ctx, sys, _ := prepareIAMRevisionFixture(t)
	const key = "snapshot-user"
	req := madmin.AddOrUpdateUserReq{SecretKey: "snapshot-user-secret", Status: madmin.AccountEnabled}
	_, err := sys.CreateUser(ctx, key, req)
	mustIAM(t, err)
	at, err := sys.SetUserStatus(ctx, key, madmin.AccountDisabled)
	mustIAM(t, err)

	edit := &madmin.SRIAMUser{AccessKey: key, UserReq: &madmin.AddOrUpdateUserReq{Status: madmin.AccountDisabled}}
	item, err := globalSiteReplicationSys.replicationItem(ctx, madmin.SRIAMItem{
		Type: madmin.SRIAMItemIAMUser, IAMUser: edit, UpdatedAt: at,
	})
	mustIAM(t, err)
	if edit.UserReq.SecretKey != "" {
		t.Fatal("building the snapshot changed the caller's status request")
	}
	if item.IAMUser == nil || item.IAMUser.UserReq == nil || item.IAMUser.UserReq.Status != madmin.AccountDisabled {
		t.Fatal("snapshot did not carry the disabled status")
	}

	// A new peer should need only the latest item.
	data, err := json.Marshal(item)
	mustIAM(t, err)
	var received iamReplicationItem
	mustIAM(t, json.Unmarshal(data, &received))
	peerCtx, peer, _ := prepareIAMRevisionFixture(t)
	mustIAM(t, applyIAMReplicationItem(peerCtx, received))
	u, ok := peer.store.GetUser(key)
	if !ok || u.Credentials.SecretKey != req.SecretKey || u.Credentials.Status != auth.AccountOff || !u.UpdatedAt.Equal(at) {
		t.Fatal("peer did not store the complete user at the status revision")
	}
}

func TestIAMUserReplicationCurrentRevision(t *testing.T) {
	f := newGroupRefreshFixture(t)
	key := f.parent.AccessKey
	at, err := f.sys.SetUserStatus(f.ctx, key, madmin.AccountDisabled)
	mustIAM(t, err)
	edit := madmin.SRIAMItem{
		Type: madmin.SRIAMItemIAMUser, UpdatedAt: at,
		IAMUser: &madmin.SRIAMUser{AccessKey: key, UserReq: &madmin.AddOrUpdateUserReq{Status: madmin.AccountDisabled}},
	}

	// Another node writes to the same store while the sender still has
	// the disabled user in its cache.
	other := f.sibling(t)
	mustIAM(t, other.DeleteUser(f.ctx, key, regUser))
	if _, err = globalSiteReplicationSys.replicationItem(f.ctx, edit); !errors.Is(err, errIAMStaleUpdate) {
		t.Fatalf("edit after deletion returned %v, want a stale update", err)
	}
	deleted, err := loadIAMRevision(f.ctx, other, getUserIdentityPath(key, regUser))
	mustIAM(t, err)
	req := madmin.AddOrUpdateUserReq{SecretKey: "snapshot-new-secret", Status: madmin.AccountEnabled}
	recreated, err := other.AddUser(f.ctx, key, req)
	mustIAM(t, err)

	item, err := globalSiteReplicationSys.replicationItem(f.ctx, edit)
	mustIAM(t, err)
	if item.IAMUser == nil || item.IAMUser.AccessKey != key || item.IAMUser.UserReq == nil || *item.IAMUser.UserReq != req {
		t.Fatal("snapshot did not carry the recreated user")
	}
	if !item.UpdatedAt.Equal(recreated) || deleted.RevokedBefore.IsZero() || !item.RevokedBefore.Equal(deleted.RevokedBefore) {
		t.Fatal("snapshot did not carry the recreated user's revision and revocation boundary")
	}
}

func TestIAMUserReplicationRequiresSecret(t *testing.T) {
	ctx, sys, _ := prepareIAMRevisionFixture(t)
	const key = "incomplete-user"
	u := newUserIdentity(auth.Credentials{AccessKey: key, Status: auth.AccountOn})
	mustIAM(t, sys.store.saveIAMConfig(ctx, &u, getUserIdentityPath(key, regUser)))
	_, err := globalSiteReplicationSys.replicationItem(ctx, madmin.SRIAMItem{
		Type: madmin.SRIAMItemIAMUser, IAMUser: &madmin.SRIAMUser{AccessKey: key}, UpdatedAt: u.UpdatedAt,
	})
	if !errors.Is(err, auth.ErrInvalidSecretKeyLength) {
		t.Fatalf("incomplete stored user returned %v, want invalid secret key length", err)
	}
}
