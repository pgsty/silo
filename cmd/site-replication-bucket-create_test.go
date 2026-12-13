// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
)

func TestSRCreateAfterDelete(t *testing.T) {
	ctx := t.Context()
	z := configPools(t, 4)
	b := getRandomBucketName()
	c := testBucketSite()
	var opts MakeBucketOptions
	if err := c.makeLocalBucket(ctx, z, b, &opts); err != nil {
		t.Fatal(err)
	}
	original := opts.CreatedAt
	if err := c.deleteSRBucket(ctx, z, b, nil, false); err != nil {
		t.Fatal(err)
	}
	d, err := readSRDelete(ctx, z, b)
	if err != nil || !d.Retry || !d.TargetCreatedAt.Equal(original) {
		t.Fatalf("missing retry: %+v %v", d, err)
	}
	makeAt := func(at time.Time) error {
		return c.PeerBucketMakeWithVersioningHandler(ctx, b, MakeBucketOptions{CreatedAt: at, ForceCreate: true, LockEnabled: true, srScope: "group"})
	}
	assertDeleted := func() {
		t.Helper()
		for _, at := range []time.Time{original, {}, timeSentinel, d.DeletedAt} {
			if err := makeAt(at); !errors.Is(err, errSRStaleBucketCreate) {
				t.Fatalf("accepted %s: %v", at, err)
			}
			if absent, err := srVolumesAbsent(ctx, z, b); !absent || err != nil {
				t.Fatalf("restored volume: %v", err)
			}
		}
	}
	assertDeleted()
	if err = c.DeleteBucketHook(ctx, z, b); err != nil {
		t.Fatal(err)
	}
	for _, disk := range z.serverPools[0].GetDisks(0)() {
		if _, err = disk.StatVol(ctx, srQueuePath(b)); !errors.Is(err, errVolumeNotFound) {
			t.Fatalf("queue not retired: %v", err)
		}
	}
	c = testBucketSite() // no in-memory history
	assertDeleted()
	next := d.DeletedAt.Add(time.Second)
	failBucketSave(t, z, b, 0, func() error { return makeAt(next) })
	assertDeleted()
	if err = makeAt(next); err != nil {
		t.Fatal(err)
	}
	if err = makeAt(next); err != nil {
		t.Fatalf("idempotent make: %v", err)
	}
	if err = c.MakeBucketHook(ctx, b, opts); !errors.Is(err, errSRBucketConflict) {
		t.Fatalf("stale hook reused later time: %v", err)
	}
	if err = makeAt(original); !errors.Is(err, errSRBucketConflict) {
		t.Fatalf("replaced existing bucket: %v", err)
	}
	meta, err := loadBucketMetadata(ctx, z, b)
	if err != nil || !meta.Created.Equal(next) || !meta.ObjectLocking() {
		t.Fatalf("lost recreation or protection: %v %v", meta.Created, err)
	}
	if err = c.deleteSRBucket(ctx, z, b, nil, false); err != nil {
		t.Fatal(err)
	}
	d2, err := readSRDelete(ctx, z, b)
	if err != nil || !d2.DeletedAt.After(next) || !d2.TargetCreatedAt.Equal(next) {
		t.Fatalf("new deletion: %+v %v", d2, err)
	}
	var fresh MakeBucketOptions
	if err = c.makeLocalBucket(ctx, z, b, &fresh); err != nil || !fresh.CreatedAt.After(d2.DeletedAt) {
		t.Fatalf("local redo: %s %v", fresh.CreatedAt, err)
	}
	retired, err := readSRDelete(ctx, z, b)
	if err != nil || retired.Retry || !retired.DeletedAt.Equal(d2.DeletedAt) {
		t.Fatalf("recreation left a pending delete: %+v %v", retired, err)
	}
	if at, err := srQueueTime(ctx, z, b); err != nil || !at.IsZero() {
		t.Fatalf("pending queue %s: %v", at, err)
	}
}

func TestSRLegacyAndUnreadableDelete(t *testing.T) {
	ctx := t.Context()
	z := configPools(t, 4)
	c := testBucketSite()
	b := getRandomBucketName()
	if err := z.s3Peer.MakeBucket(ctx, srQueuePath(b), MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	at := UTCNow().Truncate(time.Second)
	for i, disk := range z.serverPools[0].GetDisks(0)() {
		stamp := at.Add(time.Duration(i) * time.Second)
		if err := os.Chtimes(filepath.Join(disk.Endpoint().Path, srQueuePath(b)), stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	for _, shift := range []time.Duration{0, time.Second, 3 * time.Second} {
		if err := c.PeerBucketMakeWithVersioningHandler(ctx, b, MakeBucketOptions{CreatedAt: at.Add(shift)}); !errors.Is(err, errSRStaleBucketCreate) {
			t.Fatal(err)
		}
	}
	if err := saveConfig(ctx, z, srDeletePath(b), []byte("bad record")); err != nil {
		t.Fatal(err)
	}
	if err := c.PeerBucketMakeWithVersioningHandler(ctx, b, MakeBucketOptions{CreatedAt: at.Add(time.Hour)}); !errors.Is(err, errSRBucketConflict) {
		t.Fatal(err)
	}
	if gone, err := srVolumesAbsent(ctx, z, b); !gone || err != nil {
		t.Fatal(err)
	}
}

func TestSRBucketSnapshotConflict(t *testing.T) {
	ctx := t.Context()
	z := configPools(t, 4)
	c := testBucketSite()
	b := getRandomBucketName()
	var opts MakeBucketOptions
	if err := c.makeLocalBucket(ctx, z, b, &opts); err != nil {
		t.Fatal(err)
	}
	at := opts.CreatedAt
	snap := srStatusInfo{BucketStats: map[string]map[string]srBucketStatsSummary{b: {
		globalDeploymentID(): {HasBucket: true, meta: srBucketMetaInfo{SRBucketInfo: madmin.SRBucketInfo{CreatedAt: at}}},
		"absent":             {},
	}}}
	if err := c.deleteSRBucket(ctx, z, b, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := c.MakeBucketHook(ctx, b, opts); !errors.Is(err, errSRBucketConflict) {
		t.Fatal(err)
	}
	if gone, err := srVolumesAbsent(ctx, z, b); !gone || err != nil {
		t.Fatal("self hook recreated missing source")
	}
	var next MakeBucketOptions
	if err := c.makeLocalBucket(ctx, z, b, &next); err != nil {
		t.Fatal(err)
	}
	if err := c.healBucket(ctx, z, b, snap); !errors.Is(err, errSRBucketConflict) {
		t.Fatalf("healed stale snapshot: %v", err)
	}
	if err := c.MakeBucketHook(ctx, b, opts); !errors.Is(err, errSRBucketConflict) {
		t.Fatalf("hook reused the current creation time: %v", err)
	}
	// A configuration followup that was already in flight also loses, even
	// if its own modification time is later than the new bucket's creation.
	atLater := next.CreatedAt.Add(time.Hour)
	_, err := globalBucketMetadataSys.updateAndParseMetadata(withSRCreation(ctx, at), b, bucketTaggingConfig, bucketConfigTestData(b)[bucketTaggingConfig], false, false, &atLater)
	if !errors.Is(err, errSRBucketConflict) {
		t.Fatalf("stale config: %v", err)
	}
	meta, err := readBucketMetadata(ctx, z, b)
	if err != nil || !meta.Created.Equal(next.CreatedAt) || len(meta.TaggingConfigXML) != 0 {
		t.Fatalf("cross-generation update: %v", err)
	}
}

// Delay the response, not the local operation. A successful response for
// the first delete must never acknowledge a different delete of the same name.
func TestSRBucketGuardLateAcknowledgement(t *testing.T) {
	site := newSvcAccSite(t)
	c := &globalSiteReplicationSys
	ctx, obj := site.ctx, site.obj
	b := getRandomBucketName()
	entered := make(chan string, 1)
	release := make(chan struct{})
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("operation") != string(srConditionalDelete) || q.Get("scope") != "group" {
			t.Errorf("unexpected operation: %s", r.URL.Path)
		}
		entered <- q.Get("targetCreatedAt")
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	defer peer.Close()
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	c.Lock()
	c.state.Peers = site.peers(peer.URL)
	c.state.bucketScope = "group"
	c.Unlock()
	var before, after MakeBucketOptions
	mustIAM(t, c.makeLocalBucket(ctx, obj, b, &before))
	mustIAM(t, c.deleteSRBucket(ctx, obj, b, nil, false))
	done := make(chan error, 1)
	go func() { done <- c.DeleteBucketHook(ctx, obj, b) }()
	select {
	case at := <-entered:
		if at != before.CreatedAt.Format(time.RFC3339Nano) {
			t.Fatalf("wrong target: %s", at)
		}
	case err := <-done:
		t.Fatalf("no delete sent: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("delete not sent")
	}
	mustIAM(t, c.makeLocalBucket(ctx, obj, b, &after))
	mustIAM(t, c.deleteSRBucket(ctx, obj, b, nil, false))
	resume()
	mustIAM(t, <-done)
	d, err := readSRDelete(ctx, obj, b)
	if err != nil || !d.Retry || !d.TargetCreatedAt.Equal(after.CreatedAt) || !after.CreatedAt.After(before.CreatedAt) {
		t.Fatalf("late acknowledgement cleared subsequent delete: %+v %v", d, err)
	}
	queued, err := srQueueTime(ctx, obj, b)
	if err != nil || queued.IsZero() {
		t.Fatalf("subsequent delete no longer queued: %v", err)
	}
}

func TestSRBucketGuardGroupChange(t *testing.T) {
	ctx := t.Context()
	z := configPools(t, 4)
	for _, origin := range []bool{true, false} {
		b := getRandomBucketName()
		c := testBucketSite()
		var old MakeBucketOptions
		mustIAM(t, c.makeLocalBucket(ctx, z, b, &old))
		if origin {
			mustIAM(t, c.deleteSRBucket(ctx, z, b, nil, false))
		} else {
			d := srBucketDelete{Scope: old.srScope, TargetCreatedAt: old.CreatedAt, DeletedAt: old.CreatedAt.Add(time.Second)}
			mustIAM(t, c.deleteSRBucket(ctx, z, b, &d, false))
		}
		c.state.bucketScope = "next-group"
		old.srScope = c.state.bucketScope
		if err := c.PeerBucketMakeWithVersioningHandler(ctx, b, old); !errors.Is(err, errSRStaleBucketCreate) {
			t.Fatalf("resurrected same creation on membership change: %v", err)
		}
		if absent, err := srVolumesAbsent(ctx, z, b); err != nil || !absent {
			t.Fatalf("created volumes: %v", err)
		}
		d, err := readSRDelete(ctx, z, b)
		if err != nil || d.Retry != origin || d.Scope != "group" {
			t.Fatalf("changed prior record: %+v %v", d, err)
		}
		var fresh MakeBucketOptions
		mustIAM(t, c.makeLocalBucket(ctx, z, b, &fresh))
		if !fresh.CreatedAt.After(d.DeletedAt) {
			t.Fatalf("did not advance local creation: %v", fresh.CreatedAt)
		}
	}
}

func TestSRBucketGuardDegradedMake(t *testing.T) {
	site := newSvcAccSite(t)
	c := &globalSiteReplicationSys
	configured := make(chan []string, 2)
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Has("location") {
			_, _ = w.Write([]byte(`<LocationConstraint/>`))
			return
		}
		if q.Has("versioning") {
			_, _ = w.Write([]byte(`<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`))
			return
		}
		if q.Get("operation") == string(madmin.ConfigureReplBktOp) {
			configured <- q["confirmedPeer"]
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer peer.Close()
	refused := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A peer response is authoritative even with transport-like text.
		http.Error(w, `{"Code":"Conflict","Message":"connection refused"}`, http.StatusBadRequest)
	}))
	defer refused.Close()
	offline := httptest.NewServer(nil)
	offline.Close()

	for _, tc := range []struct {
		name, endpoint string
		configure      bool
	}{
		{"unreachable", offline.URL, true},
		{"rejected", refused.URL, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peers := site.peers(peer.URL)
			peers["third"] = madmin.PeerInfo{Name: "third", DeploymentID: "third", Endpoint: tc.endpoint}
			c.Lock()
			c.state.Peers = peers
			c.state.bucketScope = "group"
			c.Unlock()
			b := getRandomBucketName()
			var opts MakeBucketOptions
			mustIAM(t, c.makeLocalBucket(site.ctx, site.obj, b, &opts))
			err := c.MakeBucketHook(site.ctx, b, opts)
			if err == nil || !strings.Contains(err.Error(), makeBucketWithVersion) {
				t.Fatalf("missing make error: %v", err)
			}
			cfg, _, cfgErr := globalBucketMetadataSys.GetReplicationConfig(site.ctx, b)
			if tc.configure {
				if cfgErr != nil || len(cfg.Rules) != 1 || cfg.Rules[0].ID != "site-repl-remote" {
					t.Fatalf("local config: %v %v, hook: %v", cfg, cfgErr, err)
				}
			} else if cfgErr == nil {
				t.Fatal("configured a bucket despite a peer rejection")
			}
			select {
			case ids := <-configured:
				if !tc.configure || len(ids) != 2 || !slices.Contains(ids, globalDeploymentID()) || !slices.Contains(ids, "remote") {
					t.Fatalf("unexpected replication peers: %v", ids)
				}
			default:
				if tc.configure {
					t.Fatal("healthy peer did not receive replication configuration")
				}
			}
		})
	}
}
