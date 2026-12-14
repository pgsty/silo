// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/grid"
	xnet "github.com/pgsty/silo-pkg/v3/net"
	"github.com/pgsty/silo-pkg/v3/policy"
	etcd "go.etcd.io/etcd/client/v3"
	"go.etcd.io/etcd/client/v3/namespace"
)

func prepareIAMRevisionFixture(t testing.TB, backend ...string) (context.Context, *IAMSys, ObjectLayer) {
	t.Helper()
	resetTestGlobals()
	ctx, cancel := context.WithCancel(context.Background())
	disks, err := getRandomDisks(1)
	mustIAM(t, err)
	obj, _, err := initObjectLayer(ctx, mustGetPoolEndpoints(0, disks...))
	mustIAM(t, err)
	initAllSubsystems(ctx)
	// Deliberately omit the periodic refresh goroutine. Fault injection can
	// replace this fixture's storage interface without racing initialization.
	var client *etcd.Client
	if len(backend) != 0 && backend[0] == "etcd" {
		endpoint := os.Getenv("SILO_TEST_IAM_REVOCATION_ETCD")
		if endpoint == "" {
			cancel()
			obj.Shutdown(context.Background())
			os.RemoveAll(disks[0])
			t.Skip("set SILO_TEST_IAM_REVOCATION_ETCD to a disposable etcd endpoint")
		}
		client, err = etcd.New(etcd.Config{Endpoints: strings.Split(endpoint, ","), DialTimeout: 5 * time.Second})
		mustIAM(t, err)
		prefix := fmt.Sprintf("/silo-boundary-test/%d/", time.Now().UnixNano())
		client.KV = namespace.NewKV(client.KV, prefix)
		client.Watcher = namespace.NewWatcher(client.Watcher, prefix)
		t.Cleanup(func() { client.Delete(context.Background(), "", etcd.WithPrefix()); client.Close() })
	}
	globalIAMSys.initStore(obj, client)
	mustIAM(t, globalIAMSys.Load(ctx, true))
	t.Cleanup(func() { cancel(); obj.Shutdown(context.Background()); os.RemoveAll(disks[0]); resetTestGlobals() })
	return ctx, globalIAMSys, obj
}

func mustIAM(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

var errIAMInjectedWrite = errors.New("injected IAM persistence failure")

type iamFailingCleanupStore struct {
	IAMStorageAPI
	parentPath   string
	beforeCommit bool
}

func (s *iamFailingCleanupStore) saveIAMConfig(ctx context.Context, item any, path string, opts ...options) error {
	if s.beforeCommit || path != s.parentPath {
		return errIAMInjectedWrite
	}
	return s.IAMStorageAPI.saveIAMConfig(ctx, item, path, opts...)
}

func TestIAMRevocationCommitBoundary(t *testing.T) {
	for _, before := range []bool{true, false} {
		name := "after_identity_commit"
		if before {
			name = "before_identity_commit"
		}
		t.Run(name, func(t *testing.T) {
			ctx, sys, obj := prepareIAMRevisionFixture(t)
			const user = "commit-boundary-user"
			origin := UTCNow().Add(-time.Hour)
			req := madmin.AddOrUpdateUserReq{SecretKey: "valid-test-password", Status: madmin.AccountEnabled}
			_, err := sys.CreateUser(withIAMReplicationTime(ctx, origin), user, req)
			mustIAM(t, err)
			_, err = sys.PolicyDBSet(withIAMReplicationTime(ctx, origin.Add(time.Minute)), user, "readwrite", regUser, false)
			mustIAM(t, err)
			_, err = sys.AddUsersToGroup(withIAMReplicationTime(ctx, origin.Add(time.Minute)), "commit-group", []string{user})
			mustIAM(t, err)
			_, err = sys.PolicyDBSet(ctx, "commit-group", "readwrite", regUser, true)
			mustIAM(t, err)
			child, _, err := sys.NewServiceAccount(withIAMReplicationTime(ctx, origin), user, nil, newServiceAccountOpts{accessKey: "commit-child", secretKey: "valid-child-password"})
			mustIAM(t, err)
			args := policy.Args{AccountName: user, Action: policy.GetObjectAction, BucketName: "bucket", ObjectName: "object"}
			if !sys.IsAllowed(args) {
				t.Fatal("fixture has no grant")
			}
			siblingStore := &IAMStoreSys{IAMStorageAPI: newIAMObjectStore(obj, MinIOUsersSysType)}
			mustIAM(t, siblingStore.LoadIAMCache(ctx, true))
			sibling := &IAMSys{store: siblingStore, usersSysType: MinIOUsersSysType}
			tg, err := grid.SetupTestGrid(2)
			mustIAM(t, err)
			defer tg.Cleanup()
			var notifications atomic.Int32
			mustIAM(t, deleteUserRPC.Register(tg.Managers[1], func(r *grid.MSS) (grid.NoPayload, *grid.RemoteErr) {
				notifications.Add(1)
				if err := sibling.LoadUserAfterDelete(ctx, r.Get(peerRESTUser)); err != nil {
					return grid.NoPayload{}, grid.NewRemoteErr(err)
				}
				return grid.NoPayload{}, nil
			}))
			host, err := xnet.ParseHost(strings.TrimPrefix(tg.Hosts[1], "http://"))
			mustIAM(t, err)
			globalNotificationSys = &NotificationSys{peerClients: []*peerRESTClient{{host: host, gridConn: func() *grid.Connection { return tg.Managers[0].Connection(tg.Hosts[1]) }}}}
			original := sys.store.IAMStorageAPI
			sys.store.IAMStorageAPI = &iamFailingCleanupStore{IAMStorageAPI: original, parentPath: getUserIdentityPath(user, regUser), beforeCommit: before}
			boundary := origin.Add(2 * time.Minute)
			err = sys.DeleteUser(withIAMReplicationTime(ctx, boundary), user, true)
			if !errors.Is(err, errIAMInjectedWrite) {
				t.Fatalf("expected write failure, got %v", err)
			}
			sys.store.IAMStorageAPI = original
			r, err := loadIAMRevision(ctx, original, getUserIdentityPath(user, regUser))
			mustIAM(t, err)
			if before {
				if r.Deleted || !sys.IsAllowed(args) || !sibling.IsAllowed(args) || notifications.Load() != 0 {
					t.Fatal("failure before commit changed the identity or grant")
				}
				return
			}
			if !r.Deleted || !r.RevokedBefore.Equal(boundary) {
				t.Fatal("cleanup failure lost durable revocation")
			}
			if sys.IsAllowed(args) || sibling.IsAllowed(args) || notifications.Load() != 1 {
				t.Fatal("cleanup failure retained old permission")
			}
			// Subsequent fixture writes need no additional RPC handlers.
			globalNotificationSys = &NotificationSys{}
			// Recreate after the partial cleanup. The old mapping, group member
			// and child still exist in storage; none may authorize this identity.
			_, err = sys.CreateUser(withIAMReplicationTime(ctx, origin.Add(3*time.Minute)), user, req)
			mustIAM(t, err)
			reloaded := &IAMStoreSys{IAMStorageAPI: newIAMObjectStore(obj, MinIOUsersSysType)}
			mustIAM(t, reloaded.LoadIAMCache(ctx, true))
			fresh := &IAMSys{store: reloaded, usersSysType: MinIOUsersSysType}
			if fresh.IsAllowed(args) {
				t.Fatal("cold reload restored partially cleaned-up grants")
			}
			if _, ok := reloaded.GetUser(child.AccessKey); ok {
				t.Fatal("cold reload restored the old child")
			}
			gd, err := reloaded.GetGroupDescription("commit-group")
			mustIAM(t, err)
			if len(gd.Members) != 0 {
				t.Fatalf("listing exposed a revoked group relation: %v", gd.Members)
			}
			_, err = sys.AddUsersToGroup(ctx, "commit-group", []string{user})
			mustIAM(t, err)
			if !sys.IsAllowed(args) {
				t.Fatal("explicit new group grant was not accepted")
			}
		})
	}
}

func TestIAMGroupGrantVersionsSurviveSnapshotsAndRecreation(t *testing.T) {
	ctx, sys, _ := prepareIAMRevisionFixture(t)
	origin := UTCNow().Add(-time.Hour)
	req := madmin.AddOrUpdateUserReq{SecretKey: "valid-test-password", Status: madmin.AccountEnabled}
	for _, user := range []string{"grant-alice", "grant-bob"} {
		_, err := sys.CreateUser(withIAMReplicationTime(ctx, origin), user, req)
		mustIAM(t, err)
	}
	grant := origin.Add(time.Minute)
	_, err := sys.AddUsersToGroup(withIAMReplicationTime(ctx, grant), "grant-group", []string{"grant-alice"})
	mustIAM(t, err)
	_, err = sys.PolicyDBSet(ctx, "grant-group", "readwrite", regUser, true)
	mustIAM(t, err)
	boundary := origin.Add(2 * time.Minute)
	mustIAM(t, sys.DeleteUser(withIAMReplicationTime(ctx, boundary), "grant-alice", false))
	_, err = sys.CreateUser(withIAMReplicationTime(ctx, origin.Add(3*time.Minute)), "grant-alice", req)
	mustIAM(t, err)
	_, err = sys.AddUsersToGroup(withIAMReplicationTime(ctx, origin.Add(4*time.Minute)), "grant-group", []string{"grant-bob"})
	mustIAM(t, err)
	_, err = sys.SetGroupStatus(withIAMReplicationTime(ctx, origin.Add(5*time.Minute)), "grant-group", true)
	mustIAM(t, err)
	var gi GroupInfo
	mustIAM(t, sys.store.loadIAMConfig(ctx, &gi, getGroupInfoPath("grant-group")))
	if !gi.MemberGrants["grant-alice"].Equal(grant) {
		t.Fatal("unrelated group edits refreshed an old grant")
	}
	args := policy.Args{AccountName: "grant-alice", Action: policy.GetObjectAction, BucketName: "bucket", ObjectName: "object"}
	for _, stale := range []time.Time{grant, boundary, {}} {
		item := iamReplicationItem{SRIAMItem: madmin.SRIAMItem{Type: madmin.SRIAMItemGroupInfo, UpdatedAt: origin.Add(6 * time.Minute), GroupInfo: &madmin.SRGroupInfo{UpdateReq: madmin.GroupAddRemove{Group: "grant-group", Members: []string{"grant-alice", "grant-bob"}}}}, GroupSnapshot: true, GroupGrants: map[string]time.Time{"grant-alice": stale, "grant-bob": origin.Add(4 * time.Minute)}}
		mustIAM(t, applyIAMReplicationItem(ctx, item))
		mustIAM(t, sys.store.LoadIAMCache(ctx, false))
		if sys.IsAllowed(args) {
			t.Fatalf("snapshot restored revoked grant %s", stale)
		}
		gd, err := sys.GetGroupDescription("grant-group")
		mustIAM(t, err)
		if len(gd.Members) != 1 || gd.Members[0] != "grant-bob" {
			t.Fatalf("inconsistent effective members: %v", gd.Members)
		}
	}
	// Only an explicit post-revocation grant restores access.
	freshAt, err := sys.AddUsersToGroup(ctx, "grant-group", []string{"grant-alice"})
	mustIAM(t, err)
	if !sys.IsAllowed(args) {
		t.Fatal("explicit regrant rejected")
	}
	mustIAM(t, sys.store.LoadIAMCache(ctx, false))
	mustIAM(t, sys.store.loadIAMConfig(ctx, &gi, getGroupInfoPath("grant-group")))
	if !gi.MemberGrants["grant-alice"].Equal(freshAt) {
		t.Fatal("new grant version was not persisted")
	}
	if !gi.MemberGrants["grant-bob"].Equal(origin.Add(4 * time.Minute)) {
		t.Fatal("regranting Alice changed Bob's grant")
	}
}

// A replicated group item without grant versions is a legacy snapshot: its
// members get no grant time, so a user revocation that arrives after it, even
// one older than the item, still removes them from the group.
func TestIAMGroupItemWithoutGrantsYieldsToLaterRevocation(t *testing.T) {
	ctx, sys, _ := prepareIAMRevisionFixture(t)
	origin := UTCNow().Add(-time.Hour)
	const user, group = "legacy-grant-user", "legacy-grant-group"
	req := madmin.AddOrUpdateUserReq{SecretKey: "valid-test-password", Status: madmin.AccountEnabled}
	_, err := sys.CreateUser(withIAMReplicationTime(ctx, origin), user, req)
	mustIAM(t, err)
	item := iamReplicationItem{SRIAMItem: madmin.SRIAMItem{Type: madmin.SRIAMItemGroupInfo, UpdatedAt: origin.Add(5 * time.Minute), GroupInfo: &madmin.SRGroupInfo{UpdateReq: madmin.GroupAddRemove{Group: group, Members: []string{user}}}}}
	mustIAM(t, applyIAMReplicationItem(ctx, item))
	_, err = sys.PolicyDBSet(ctx, group, "readwrite", regUser, true)
	mustIAM(t, err)
	args := policy.Args{AccountName: user, Action: policy.GetObjectAction, BucketName: "bucket", ObjectName: "object"}
	if !sys.IsAllowed(args) {
		t.Fatal("the legacy snapshot did not add the member")
	}
	// The older deletion arrives late; the user is then recreated.
	mustIAM(t, sys.DeleteUser(withIAMReplicationTime(ctx, origin.Add(2*time.Minute)), user, false))
	_, err = sys.CreateUser(withIAMReplicationTime(ctx, origin.Add(3*time.Minute)), user, req)
	mustIAM(t, err)
	mustIAM(t, sys.store.LoadIAMCache(ctx, false))
	if sys.IsAllowed(args) {
		t.Fatal("a legacy grant outranked a later-arriving revocation")
	}
	var gi GroupInfo
	mustIAM(t, sys.store.loadIAMConfig(ctx, &gi, getGroupInfoPath(group)))
	if at, ok := gi.MemberGrants[user]; !ok || !at.IsZero() {
		t.Fatalf("legacy member grant = %v (recorded %v), want the zero time", at, ok)
	}
}

func TestIAMGroupMemberRemovalOrdering(t *testing.T) {
	ctx, sys, _ := prepareIAMRevisionFixture(t)
	const group = "project-team"
	origin := UTCNow().Add(-time.Hour)
	removedAt := origin.Add(2 * time.Minute)
	newer := removedAt.Add(time.Minute)
	revision := newer.Add(time.Minute)

	// A group written by another node is initially absent from this cache.
	gi := newGroupInfo([]string{"early", "equal", "legacy", "later", "other"})
	for _, user := range gi.Members {
		iamAdminUser(withIAMReplicationTime(ctx, origin), t, sys, user, "")
	}
	gi.Status = statusDisabled
	gi.UpdatedAt = revision
	gi.MemberGrants = map[string]time.Time{
		"early": origin, "equal": removedAt, "later": newer, "other": origin,
	}
	mustIAM(t, sys.store.saveIAMConfig(ctx, &gi, getGroupInfoPath(group)))

	change := &madmin.SRGroupInfo{UpdateReq: madmin.GroupAddRemove{
		Group: group, IsRemove: true, Members: []string{"early", "equal", "legacy", "later"},
	}}
	want := []string{"later", "other"}
	for range 2 {
		// Delivery and replay must agree in both directions of the cache.
		mustIAM(t, globalSiteReplicationSys.PeerGroupInfoChangeHandler(ctx, change, removedAt))
		gd, err := sys.GetGroupDescription(group)
		mustIAM(t, err)
		if !slices.Equal(gd.Members, want) || gd.Status != statusDisabled || !gd.UpdatedAt.Equal(revision) {
			t.Fatalf("unexpected group after member removal: %+v", gd)
		}
		for _, user := range gi.Members {
			info, err := sys.store.GetUserInfo(user)
			mustIAM(t, err)
			if slices.Contains(info.MemberOf, group) != slices.Contains(want, user) {
				t.Fatalf("unexpected groups for %s: %v", user, info.MemberOf)
			}
		}
	}

	var stored GroupInfo
	mustIAM(t, sys.store.loadIAMConfig(ctx, &stored, getGroupInfoPath(group)))
	if !slices.Equal(stored.Members, want) || len(stored.MemberGrants) != len(want) ||
		!stored.MemberGrants["later"].Equal(newer) || !stored.MemberGrants["other"].Equal(origin) ||
		!stored.UpdatedAt.Equal(revision) || stored.Status != statusDisabled {
		t.Fatalf("unexpected persisted group: %+v", stored)
	}

	// A newer removal advances the revision and clears the cached membership.
	next := revision.Add(time.Minute)
	mustIAM(t, globalSiteReplicationSys.PeerGroupInfoChangeHandler(ctx, change, next))
	gd, err := sys.GetGroupDescription(group)
	mustIAM(t, err)
	info, err := sys.store.GetUserInfo("later")
	mustIAM(t, err)
	if !gd.UpdatedAt.Equal(next) || !slices.Equal(gd.Members, []string{"other"}) || len(info.MemberOf) != 0 {
		t.Fatalf("unexpected group after newer removal: %+v, memberships %v", gd, info.MemberOf)
	}
}

func TestIAMGroupMemberRemovalAcrossNodes(t *testing.T) {
	ctx, sys, obj := prepareIAMRevisionFixture(t)
	const group = "project-members"
	iamAdminUser(ctx, t, sys, "first", "")
	iamAdminUser(ctx, t, sys, "second", "")
	origin := UTCNow()
	_, err := sys.AddUsersToGroup(withIAMReplicationTime(ctx, origin), group, []string{"first"})
	mustIAM(t, err)

	// A sibling adds another member before the original node gets notified.
	sibling := &IAMStoreSys{IAMStorageAPI: newIAMObjectStore(obj, sys.usersSysType)}
	mustIAM(t, sibling.LoadIAMCache(ctx, true))
	revision := origin.Add(2 * time.Minute)
	_, err = sibling.AddUsersToGroup(withIAMReplicationTime(ctx, revision), group, []string{"second"})
	mustIAM(t, err)
	change := &madmin.SRGroupInfo{UpdateReq: madmin.GroupAddRemove{
		Group: group, IsRemove: true, Members: []string{"first"},
	}}
	mustIAM(t, globalSiteReplicationSys.PeerGroupInfoChangeHandler(ctx, change, origin.Add(time.Minute)))

	// The sibling must reload the change even at the same group revision.
	mustIAM(t, sibling.GroupNotificationHandler(ctx, group))
	for _, store := range []*IAMStoreSys{sys.store, sibling} {
		gd, err := store.GetGroupDescription(group)
		mustIAM(t, err)
		if !slices.Equal(gd.Members, []string{"second"}) || !gd.UpdatedAt.Equal(revision) {
			t.Fatalf("unexpected merged group: %+v", gd)
		}
		info, err := store.GetUserInfo("second")
		mustIAM(t, err)
		if !slices.Equal(info.MemberOf, []string{group}) {
			t.Fatalf("missing sibling membership: %v", info.MemberOf)
		}
	}

	// A local edit still validates users and advances a revision ahead of
	// the local clock without applying a peer timestamp check.
	if _, err := sys.RemoveUsersFromGroup(ctx, group, []string{"unknown"}); !errors.Is(err, errNoSuchUser) {
		t.Fatalf("local validation returned %v, want %v", err, errNoSuchUser)
	}
	at, err := sys.RemoveUsersFromGroup(ctx, group, []string{"second"})
	mustIAM(t, err)
	gd, err := sys.GetGroupDescription(group)
	mustIAM(t, err)
	if !at.After(revision) || !gd.UpdatedAt.Equal(at) || len(gd.Members) != 0 {
		t.Fatalf("unexpected group after local edit: %+v", gd)
	}
}

func TestIAMGroupRevocationCommitAndRecreation(t *testing.T) {
	for _, backend := range []string{"object", "etcd"} {
		t.Run(backend, func(t *testing.T) { testIAMGroupRevocationCommitAndRecreation(t, backend) })
	}
}

func testIAMGroupRevocationCommitAndRecreation(t *testing.T, backend string) {
	ctx, sys, obj := prepareIAMRevisionFixture(t, backend)
	origin := UTCNow().Add(-time.Hour)
	user, group := "group-boundary-user", "group-boundary"
	_, err := sys.CreateUser(withIAMReplicationTime(ctx, origin), user, madmin.AddOrUpdateUserReq{SecretKey: "valid-user-password", Status: madmin.AccountEnabled})
	mustIAM(t, err)
	grant, boundary := origin.Add(time.Minute), origin.Add(2*time.Minute)
	_, err = sys.AddUsersToGroup(withIAMReplicationTime(ctx, grant), group, []string{user})
	mustIAM(t, err)
	// A newer mapping must not veto the authoritative group deletion.
	_, err = sys.PolicyDBSet(withIAMReplicationTime(ctx, origin.Add(3*time.Minute)), group, "readwrite", regUser, true)
	mustIAM(t, err)
	_, err = sys.RemoveUsersFromGroup(withIAMReplicationTime(ctx, boundary), group, nil)
	mustIAM(t, err)
	r, err := loadIAMRevision(ctx, sys.store, getGroupInfoPath(group))
	mustIAM(t, err)
	if !r.Deleted || !r.RevokedBefore.Equal(boundary) {
		t.Fatal("newer mapping swallowed group deletion")
	}
	_, err = sys.AddUsersToGroup(withIAMReplicationTime(ctx, origin.Add(4*time.Minute)), group, nil)
	mustIAM(t, err)
	for _, at := range []time.Time{grant, boundary, {}} {
		item := iamReplicationItem{SRIAMItem: madmin.SRIAMItem{Type: madmin.SRIAMItemGroupInfo, UpdatedAt: origin.Add(5 * time.Minute), GroupInfo: &madmin.SRGroupInfo{UpdateReq: madmin.GroupAddRemove{Group: group, Members: []string{user}}}}, GroupSnapshot: true, GroupGrants: map[string]time.Time{user: at}}
		mustIAM(t, applyIAMReplicationItem(ctx, item))
		gd, err := sys.GetGroupDescription(group)
		mustIAM(t, err)
		if len(gd.Members) != 0 {
			t.Fatalf("group recreation restored grant %s", at)
		}
	}
	_, err = sys.AddUsersToGroup(ctx, group, []string{user})
	mustIAM(t, err)
	args := policy.Args{AccountName: user, Action: policy.GetObjectAction, BucketName: "bucket", ObjectName: "object"}
	if !sys.IsAllowed(args) {
		t.Fatal("explicit group regrant was rejected")
	}
	// The newer live snapshot may arrive before an older group deletion.
	lateBoundary := origin.Add(6 * time.Minute)
	_, err = sys.RemoveUsersFromGroup(withIAMReplicationTime(ctx, lateBoundary), group, nil)
	mustIAM(t, err)
	r, err = loadIAMRevision(ctx, sys.store, getGroupInfoPath(group))
	mustIAM(t, err)
	if r.Deleted || !r.RevokedBefore.Equal(lateBoundary) {
		t.Fatal("late deletion lost the live group's revocation boundary")
	}
	// The old mapping is now revoked; a new explicit mapping restores access.
	if sys.IsAllowed(args) {
		t.Fatal("late group boundary retained an old mapping")
	}
	_, err = sys.PolicyDBSet(ctx, group, "readwrite", regUser, true)
	mustIAM(t, err)
	store := &IAMStoreSys{IAMStorageAPI: newIAMObjectStore(obj, MinIOUsersSysType)}
	if es, ok := sys.store.IAMStorageAPI.(*IAMEtcdStore); ok {
		store.IAMStorageAPI = newIAMEtcdStore(es.client, MinIOUsersSysType)
	}
	mustIAM(t, store.LoadIAMCache(ctx, true))
	fresh := &IAMSys{store: store, usersSysType: MinIOUsersSysType}
	if !fresh.IsAllowed(args) {
		t.Fatal("reload lost explicit grants after a retained group boundary")
	}
	item, err := globalSiteReplicationSys.replicationItem(ctx, madmin.SRIAMItem{Type: madmin.SRIAMItemGroupInfo, GroupInfo: &madmin.SRGroupInfo{UpdateReq: madmin.GroupAddRemove{Group: group}}, UpdatedAt: r.timestamp()})
	mustIAM(t, err)
	if !item.RevokedBefore.Equal(lateBoundary) || !item.GroupGrants[user].After(lateBoundary) {
		t.Fatal("group snapshot lost revision metadata")
	}
}

func TestIAMParentRevocationSources(t *testing.T) {
	const name = "member"
	cache := newIamCache()
	service := newUserIdentity(auth.Credentials{
		AccessKey: name, ParentUser: "owner",
		Claims: map[string]any{iamPolicyClaimNameSA(): inheritedPolicyType},
	})
	service.RevokedBefore = time.Unix(200, 0).UTC()
	cache.iamUsersMap[name] = service
	if got := cache.userRevocation(name); !got.RevokedBefore.IsZero() {
		t.Fatalf("unexpected parent boundary %v", got.RevokedBefore)
	}

	before := service.RevokedBefore.Add(-time.Minute)
	cache.revisions = &iamRevisionIndex{parents: map[string]iamParentRevision{
		name: {before: before, deleted: true},
	}}
	if got := cache.userRevocation(name); !got.Deleted || !got.RevokedBefore.Equal(before) {
		t.Fatalf("lost indexed deletion at %v, got deleted=%t before=%v", before, got.Deleted, got.RevokedBefore)
	}

	cache.revisions.parents[name] = iamParentRevision{before: before}
	regular := newUserIdentity(auth.Credentials{AccessKey: name})
	regular.RevokedBefore = before.Add(time.Second)
	cache.iamUsersMap[name] = regular
	if got := cache.userRevocation(name); !got.RevokedBefore.Equal(regular.RevokedBefore) {
		t.Fatalf("expected newer regular user boundary %v, got %v", regular.RevokedBefore, got.RevokedBefore)
	}
}

func TestIAMParentPolicySources(t *testing.T) {
	const subject, issuer = "member", "https://idp.example"
	name := openIDParentUser(subject, issuer)
	claims := map[string]any{subClaim: subject, issClaim: issuer}
	backend := newIAMObjectStore(nil, MinIOUsersSysType)
	cache := backend.iamCache
	sys := &IAMSys{store: &IAMStoreSys{IAMStorageAPI: backend}}
	loader := cacheOnlyMappingLoader{IAMStoreSys: sys.store, missErr: errNoSuchPolicy}
	cache.iamGroupsMap["editors"] = newGroupInfo(nil)
	cache.iamGroupPolicyMap.Store("editors", newMappedPolicy("edit"))
	cache.iamSTSPolicyMap.Store(name, newMappedPolicy("read"))

	service := newUserIdentity(auth.Credentials{
		AccessKey: name, SecretKey: "service-secret", ParentUser: "owner",
		Claims: map[string]any{iamPolicyClaimNameSA(): inheritedPolicyType}, Groups: []string{"editors"},
	})
	for _, status := range []string{auth.AccountOn, auth.AccountOff} {
		service.Credentials.Status = status
		cache.iamUsersMap[name] = service
		got, err := sys.resolveMappedPolicyNames(cache, loader, name, true, nil, claims, false)
		mustIAM(t, err)
		if !slices.Equal(got, []string{"read"}) {
			t.Fatalf("virtual parent policies with service status %q = %v, want [read]", status, got)
		}
	}

	cache.iamSTSPolicyMap.Delete(name)
	if _, err := sys.resolveMappedPolicyNames(cache, loader, name, true, nil, nil, false); !errors.Is(err, errNoSuchPolicy) {
		t.Fatalf("service account alone cannot establish a parent, got %v", err)
	}

	regular := newUserIdentity(auth.Credentials{
		AccessKey: name, SecretKey: "regular-secret", Status: auth.AccountOn, Groups: []string{"editors"},
	})
	cache.iamUsersMap[name] = regular
	cache.iamSTSPolicyMap.Store(name, newMappedPolicy("external"))
	for _, derived := range []bool{false, true} {
		got, err := sys.resolveMappedPolicyNames(cache, loader, name, derived, nil, claims, false)
		mustIAM(t, err)
		if !slices.Equal(got, []string{"edit"}) {
			t.Fatalf("group-only regular user (derived=%t) policies = %v, want [edit]", derived, got)
		}
	}

	cache.iamUserPolicyMap.Store(name, newMappedPolicy("read"))
	got, err := sys.resolveMappedPolicyNames(cache, loader, name, true, nil, claims, false)
	mustIAM(t, err)
	slices.Sort(got)
	if !slices.Equal(got, []string{"edit", "read"}) {
		t.Fatalf("regular parent policies = %v, want [edit read]", got)
	}
	regular.Credentials.Status = auth.AccountOff
	cache.iamUsersMap[name] = regular
	if _, err := sys.resolveMappedPolicyNames(cache, loader, name, true, nil, claims, false); !errors.Is(err, errNoSuchPolicy) {
		t.Fatalf("expected disabled regular parent to be rejected, got %v", err)
	}
}

type iamUnavailableMappingStore struct{ IAMStorageAPI }

func (s iamUnavailableMappingStore) loadIAMConfig(ctx context.Context, item any, path string) error {
	if strings.HasPrefix(path, iamConfigPolicyDBSTSUsersPrefix) {
		return errErasureReadQuorum
	}
	return s.IAMStorageAPI.loadIAMConfig(ctx, item, path)
}

func TestIAMSTSParentNameReservation(t *testing.T) {
	for _, backend := range []string{"object", "etcd"} {
		t.Run(backend, func(t *testing.T) { testIAMSTSParentNameReservation(t, backend) })
	}
}

func testIAMSTSParentNameReservation(t *testing.T, backend string) {
	ctx, sys, obj := prepareIAMRevisionFixture(t, backend)
	const name = "mapped-parent"
	req := madmin.AddOrUpdateUserReq{SecretKey: "regular-user-password", Status: madmin.AccountEnabled}

	unavailable := &IAMStoreSys{IAMStorageAPI: iamUnavailableMappingStore{sys.store.IAMStorageAPI}}
	if _, err := unavailable.AddUser(ctx, name, req); !errors.Is(err, errErasureReadQuorum) {
		t.Fatalf("creating a user with unavailable mappings returned %v", err)
	}

	_, err := sys.PolicyDBSet(ctx, name, "readwrite", stsUser, false)
	mustIAM(t, err)

	newStore := func() *IAMStoreSys {
		if es, ok := sys.store.IAMStorageAPI.(*IAMEtcdStore); ok {
			return &IAMStoreSys{IAMStorageAPI: newIAMEtcdStore(es.client, MinIOUsersSysType)}
		}
		return &IAMStoreSys{IAMStorageAPI: newIAMObjectStore(obj, MinIOUsersSysType)}
	}
	cold := newStore()
	for _, store := range []*IAMStoreSys{sys.store, cold} {
		if _, err := store.AddUser(ctx, name, req); !errors.Is(err, errIAMActionNotAllowed) {
			t.Fatalf("creating a regular user with a reserved name returned %v", err)
		}
		if _, ok := store.GetUser(name); ok {
			t.Fatal("refused creation cached a user")
		}
		got, err := store.PolicyDBGet(name)
		mustIAM(t, err)
		if !slices.Equal(got, []string{"readwrite"}) {
			t.Fatalf("virtual parent policies = %v, want [readwrite]", got)
		}
	}

	if err := sys.store.loadIAMConfig(ctx, &UserIdentity{}, getUserIdentityPath(name, regUser)); !errors.Is(err, errConfigNotFound) {
		t.Fatalf("expected no stored user after refused creation, got %v", err)
	}

	// A peer snapshot may arrive before the mapping removal. Keep its
	// revision and apply only regular user policies on this site.
	at := UTCNow()
	if _, err := sys.store.AddUser(withIAMReplicationTime(ctx, at), name, req); !errors.Is(err, errIAMActionNotAllowed) {
		t.Fatalf("a local timestamp alone must not mark a peer write, got %v", err)
	}
	written, err := sys.store.AddUser(withPeerIAMCredential(ctx, at), name, req)
	mustIAM(t, err)
	if !written.Equal(at) {
		t.Fatalf("replicated revision = %v, want %v", written, at)
	}
	got, err := sys.PolicyDBGet(name)
	mustIAM(t, err)
	if len(got) != 0 {
		t.Fatalf("replicated regular user policies = %v, want none", got)
	}

	// Both records can coexist in older stores. An update must still work
	// on a node which has yet to cache the regular user.
	req.Status = madmin.AccountDisabled
	_, err = cold.AddUser(ctx, name, req)
	mustIAM(t, err)
	if u, ok := cold.GetUser(name); !ok || u.Credentials.Status != auth.AccountOff {
		t.Fatal("cold update did not disable the existing user")
	}
	req.Status = madmin.AccountEnabled
	_, err = sys.CreateUser(ctx, name, req)
	mustIAM(t, err)

	// The retained mapping predates the user tombstone and no longer
	// reserves this name when the regular user is recreated.
	mustIAM(t, sys.DeleteUser(ctx, name, false))
	_, err = sys.CreateUser(ctx, name, req)
	mustIAM(t, err)

	// Observe a removal on another node before cache refresh.
	const released = "released-parent"
	_, err = sys.PolicyDBSet(ctx, released, "readwrite", stsUser, false)
	mustIAM(t, err)
	_, err = cold.PolicyDBSet(ctx, released, "", stsUser, false)
	mustIAM(t, err)
	_, err = sys.CreateUser(ctx, released, req)
	mustIAM(t, err)

	t.Run("legacy user without revision or embedded key", func(t *testing.T) {
		const legacy = "legacy-member"
		path := getUserIdentityPath(legacy, regUser)
		record := map[string]any{
			"version":     1,
			"credentials": auth.Credentials{SecretKey: "legacy-user-password", Status: auth.AccountOn},
		}
		mustIAM(t, sys.store.saveIAMConfig(ctx, record, path))
		_, err := sys.PolicyDBSet(ctx, legacy, "readwrite", stsUser, false)
		mustIAM(t, err)

		node := newStore()
		_, err = node.AddUser(ctx, legacy, madmin.AddOrUpdateUserReq{SecretKey: "legacy-user-password", Status: madmin.AccountDisabled})
		mustIAM(t, err)
		var updated UserIdentity
		mustIAM(t, sys.store.loadIAMConfig(ctx, &updated, path))
		if updated.Credentials.Status != auth.AccountOff || updated.Credentials.AccessKey != legacy {
			t.Fatal("cold update did not persist the disabled legacy user under its original name")
		}
	})
}

// A committed revision is observable before all cached dependents have been
// cleaned up. Every authorization read must apply that boundary in this window.
func TestIAMCachedMappingHonorsCommittedRevision(t *testing.T) {
	ctx, sys, _ := prepareIAMRevisionFixture(t)
	origin := UTCNow().Add(-time.Hour)
	parent := "cached-external-parent"
	_, err := sys.PolicyDBSet(withIAMReplicationTime(ctx, origin), parent, "readwrite", stsUser, false)
	mustIAM(t, err)
	policies, err := sys.PolicyDBGet(parent)
	mustIAM(t, err)
	if len(policies) == 0 {
		t.Fatal("fixture has no STS-parent mapping")
	}
	mustIAM(t, sys.store.saveIAMConfig(ctx, &MappedPolicy{Version: 1, Deleted: true, UpdatedAt: origin.Add(time.Minute)}, getMappedPolicyPath(parent, stsUser, false)))
	policies, err = sys.PolicyDBGet(parent)
	mustIAM(t, err)
	if len(policies) != 0 {
		t.Fatal("cached STS mapping ignored its own namespace tombstone")
	}

	user, group := "cached-group-user", "cached-group"
	_, err = sys.CreateUser(withIAMReplicationTime(ctx, origin), user, madmin.AddOrUpdateUserReq{SecretKey: "valid-user-password", Status: madmin.AccountEnabled})
	mustIAM(t, err)
	grant := origin.Add(5 * time.Minute)
	_, err = sys.AddUsersToGroup(withIAMReplicationTime(ctx, grant), group, []string{user})
	mustIAM(t, err)
	_, err = sys.PolicyDBSet(withIAMReplicationTime(ctx, origin), group, "readwrite", regUser, true)
	mustIAM(t, err)
	args := policy.Args{AccountName: user, Action: policy.GetObjectAction, BucketName: "bucket", ObjectName: "object"}
	if !sys.IsAllowed(args) {
		t.Fatal("fixture has no group grant")
	}
	// A late deletion preserves the newer member grant but revokes the older
	// policy mapping. Simulate the interval before mapping cleanup completes.
	gi := GroupInfo{Version: 1, Status: statusEnabled, Members: []string{user}, MemberGrants: map[string]time.Time{user: grant}, UpdatedAt: grant, RevokedBefore: origin.Add(2 * time.Minute)}
	mustIAM(t, sys.store.saveIAMConfig(ctx, &gi, getGroupInfoPath(group)))
	if sys.IsAllowed(args) {
		t.Fatal("cached group mapping ignored the committed group boundary")
	}
	gd, err := sys.GetGroupDescription(group)
	mustIAM(t, err)
	if gd.Policy != "" {
		t.Fatal("group listing exposed a revoked mapping")
	}
}

func TestIAMPolicyChangesHonorCommittedRevision(t *testing.T) {
	ctx, sys, _ := prepareIAMRevisionFixture(t)
	store := sys.store
	const user, group = "mapping-user", "mapping-group"
	boundary := UTCNow().Add(-time.Hour)
	u := newUserIdentity(auth.Credentials{AccessKey: user, Status: auth.AccountOn})
	g := newGroupInfo(nil)
	u.RevokedBefore, g.RevokedBefore = boundary, boundary
	mustIAM(t, store.saveIAMConfig(ctx, &u, getUserIdentityPath(user, regUser)))
	mustIAM(t, store.saveIAMConfig(ctx, &g, getGroupInfoPath(group)))

	// Parent revisions are committed, but dependent cache cleanup is pending.
	old := MappedPolicy{Version: 1, Policies: "readonly,retired", UpdatedAt: boundary}
	cache := store.lock()
	cache.iamUsersMap[user] = u
	cache.iamGroupsMap[group] = g
	cache.iamUserPolicyMap.Store(user, old)
	cache.iamGroupPolicyMap.Store(group, old)
	store.unlock()

	mustIAM(t, store.PolicyNotificationHandler(ctx, "retired"))
	for _, tc := range []struct {
		name    string
		isGroup bool
	}{{user, false}, {group, true}} {
		t.Run(tc.name, func(t *testing.T) {
			if mp, ok := store.GetMappedPolicy(tc.name, tc.isGroup); ok {
				t.Fatalf("notification made revoked policies effective: %q", mp.Policies)
			}
			_, _, _, err := store.PolicyDBUpdate(ctx, tc.name, tc.isGroup, regUser, []string{"readonly"}, false)
			if !errors.Is(err, errNoPolicyToAttachOrDetach) {
				t.Fatalf("detach of a revoked policy should have no effect, got %v", err)
			}

			_, _, effective, err := store.PolicyDBUpdate(ctx, tc.name, tc.isGroup, regUser, []string{"writeonly"}, true)
			mustIAM(t, err)
			var saved MappedPolicy
			mustIAM(t, store.loadIAMConfig(ctx, &saved, getMappedPolicyPath(tc.name, regUser, tc.isGroup)))
			if !slices.Equal(effective, []string{"writeonly"}) || saved.Policies != "writeonly" {
				t.Fatalf("expected only the new policy, got effective %v, stored %q", effective, saved.Policies)
			}

			// A later explicit grant must retain the current mapping.
			_, _, effective, err = store.PolicyDBUpdate(ctx, tc.name, tc.isGroup, regUser, []string{"readonly"}, true)
			mustIAM(t, err)
			slices.Sort(effective)
			if !slices.Equal(effective, []string{"readonly", "writeonly"}) {
				t.Fatalf("unexpected policies after regrant: %v", effective)
			}
		})
	}
}

type (
	iamExpiryLockFailure struct {
		ObjectLayer
		path string
	}
	iamFailedExpiryLock struct{ RWLocker }
)

func (o *iamExpiryLockFailure) NewNSLock(bucket string, objects ...string) RWLocker {
	lock := o.ObjectLayer.NewNSLock(bucket, objects...)
	if bucket == minioMetaBucket && len(objects) == 1 && objects[0] == o.path+".revision-lock" {
		return &iamFailedExpiryLock{RWLocker: lock}
	}
	return lock
}

func (l *iamFailedExpiryLock) GetLock(context.Context, *dynamicTimeout) (LockContext, error) {
	return LockContext{}, errIAMInjectedWrite
}

func TestIAMExpiredCredentialCleanupDoesNotBlockLoading(t *testing.T) {
	ctx, sys, obj := prepareIAMRevisionFixture(t)
	_, err := sys.CreateUser(ctx, "healthy-user", madmin.AddOrUpdateUserReq{SecretKey: "healthy-user-password", Status: madmin.AccountEnabled})
	mustIAM(t, err)
	_, err = sys.PolicyDBSet(ctx, "healthy-user", "readwrite", regUser, false)
	mustIAM(t, err)
	c, _, err := sys.NewServiceAccount(ctx, "healthy-user", nil, newServiceAccountOpts{accessKey: "expired-service", secretKey: "expired-service-password"})
	mustIAM(t, err)
	c.Expiration = UTCNow().Add(-time.Hour)
	path := getUserIdentityPath(c.AccessKey, svcUser)
	mustIAM(t, sys.store.saveIAMConfig(ctx, &UserIdentity{Version: 1, Credentials: c, UpdatedAt: UTCNow()}, path))
	// A cold loader sees the existing version but cannot acquire the cleanup
	// write lock. Healthy users must still load; the expired one stays denied.
	fresh := &IAMStoreSys{IAMStorageAPI: newIAMObjectStore(&iamExpiryLockFailure{ObjectLayer: obj, path: path}, MinIOUsersSysType)}
	mustIAM(t, fresh.LoadIAMCache(ctx, true))
	if _, ok := fresh.GetUser("healthy-user"); !ok {
		t.Fatal("cleanup failure prevented healthy IAM state from loading")
	}
	if _, ok := fresh.GetUser(c.AccessKey); ok {
		t.Fatal("cleanup failure admitted an expired service account")
	}
	r, err := loadIAMRevision(ctx, fresh, path)
	mustIAM(t, err)
	if r.Deleted || !r.Credentials.IsExpired() {
		t.Fatal("failed cleanup lost the existing expired revision")
	}
}
