// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
)

func testBucketSite() *SiteReplicationSys {
	return &SiteReplicationSys{enabled: true, state: srState{bucketScope: "group"}}
}

func TestSRConditionalDelete(t *testing.T) {
	ctx := t.Context()
	z := configPools(t, 4)
	c := testBucketSite()
	bucket, router, err := initAPIHandlerTest(ctx, z, nil, MakeBucketOptions{})
	if err != nil {
		t.Fatal(err)
	}
	first, err := readBucketMetadata(ctx, z, bucket)
	if err != nil {
		t.Fatal(err)
	}
	d := srBucketDelete{Scope: "group", TargetCreatedAt: first.Created, DeletedAt: first.Created.Add(time.Minute)}
	apply := func(d srBucketDelete) error { return c.deleteSRBucket(ctx, z, bucket, &d, false) }
	if err = apply(srBucketDelete{Scope: "group"}); !errors.Is(err, errSRBucketConflict) {
		t.Fatalf("undated peer delete: %v", err)
	}
	if err = apply(d); err != nil {
		t.Fatal(err)
	}
	duplicate := d
	duplicate.DeletedAt = duplicate.DeletedAt.Add(time.Hour)
	if err = apply(duplicate); err != nil {
		t.Fatal(err)
	}
	got, err := readSRDelete(ctx, z, bucket)
	if err != nil || !got.DeletedAt.Equal(d.DeletedAt) || got.Retry {
		t.Fatalf("received deletion advanced or relayed: %+v %v", got, err)
	}
	if err = z.MakeBucket(ctx, bucket, MakeBucketOptions{CreatedAt: d.DeletedAt.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	newMeta, err := readBucketMetadata(ctx, z, bucket)
	if err != nil {
		t.Fatal(err)
	}
	// A peer that still had the old bucket may have deleted it later.
	if err = apply(duplicate); !errors.Is(err, errSRBucketConflict) {
		t.Fatalf("deleted new empty bucket: %v", err)
	}
	duplicate.TargetCreatedAt = newMeta.Created
	duplicate.Scope = "old-group"
	if err = apply(duplicate); !errors.Is(err, errSRBucketConflict) {
		t.Fatalf("accepted old membership: %v", err)
	}
	duplicate.Scope = "group"
	if w := multipartConditionRequest(t, router, http.MethodPut, "/"+bucket+"/proof", "keep", nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	if err = apply(duplicate); err == nil {
		t.Fatal("deleted nonempty replica")
	}
	if body := bulkDeleteBody(t, z, bucket, "proof", ""); body != "keep" {
		t.Fatal(body)
	}
}

func TestSRDeleteMissingOrBareBucket(t *testing.T) {
	ctx := t.Context()
	z := configPools(t, 4)
	c := testBucketSite()
	for _, bare := range []bool{false, true} {
		b := getRandomBucketName()
		if bare {
			if err := z.s3Peer.MakeBucket(ctx, b, MakeBucketOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		for _, force := range []bool{false, true} {
			err := c.deleteSRBucket(ctx, z, b, nil, force)
			if !bare && !isErrBucketNotFound(err) || bare && err == nil {
				t.Fatalf("bare=%v force=%v: %v", bare, force, err)
			}
			if _, err = readConfig(ctx, z, srDeletePath(b)); !errors.Is(err, errConfigNotFound) {
				t.Fatalf("published deletion: %v", err)
			}
			for _, disk := range z.serverPools[0].GetDisks(0)() {
				if _, err = disk.StatVol(ctx, srQueuePath(b)); !errors.Is(err, errVolumeNotFound) {
					t.Fatalf("published marker: %v", err)
				}
			}
		}
	}
}

func TestSRDeleteNonRecursive(t *testing.T) {
	for _, mode := range []string{"concurrent-put", "minority-file", "offline"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			z := configPools(t, 4)
			b, router, err := initAPIHandlerTest(ctx, z, nil, MakeBucketOptions{})
			if err != nil {
				t.Fatal(err)
			}
			meta, err := readBucketMetadata(ctx, z, b)
			if err != nil {
				t.Fatal(err)
			}
			d := srBucketDelete{Scope: "group", TargetCreatedAt: meta.Created, DeletedAt: meta.Created.Add(time.Second)}
			var put int
			var raw string
			restore := func() {}
			// This hook runs after the empty Walk. The bucket name lock does
			// not prevent an object writer from completing at this point.
			hook := func(name string) {
				if name != b || lockBucketMetadataAcquireHook.Swap(nil) == nil {
					return
				}
				switch mode {
				case "concurrent-put":
					put = multipartConditionRequest(t, router, http.MethodPut, "/"+b+"/child/proof", "accepted", nil).Code
				case "minority-file":
					raw = filepath.Join(z.serverPools[0].GetDisks(0)()[0].Endpoint().Path, b, "unknown")
					if err := os.WriteFile(raw, []byte("keep"), 0o600); err != nil {
						t.Fatal(err)
					}
				case "offline":
					restore = offlineDrives(z, 0, 0)
				}
			}
			lockBucketMetadataAcquireHook.Store(&hook)
			defer lockBucketMetadataAcquireHook.Store(nil)
			err = testBucketSite().deleteSRBucket(ctx, z, b, &d, false)
			restore()
			if err == nil {
				t.Fatal("accepted incomplete deletion")
			}
			if _, err = readBucketMetadata(ctx, z, b); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "concurrent-put":
				if put != http.StatusOK || bulkDeleteBody(t, z, b, "child/proof", "") != "accepted" {
					t.Fatalf("lost racing PUT: %d", put)
				}
			case "minority-file":
				if data, err := os.ReadFile(raw); err != nil || string(data) != "keep" {
					t.Fatalf("lost raw file: %v", err)
				}
			}
		})
	}
}

func TestSRScopeBoundToState(t *testing.T) {
	ctx := t.Context()
	z := configPools(t, 4)
	s := srState{UpdatedAt: UTCNow(), Peers: map[string]madmin.PeerInfo{"b": {}, "a": {}}}
	legacy, err := loadSRBucketScope(ctx, z, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.UpdatedAt = s.UpdatedAt.Add(time.Hour)
	s.Peers = map[string]madmin.PeerInfo{"a": {Name: "edited"}, "b": {}}
	if other, err := loadSRBucketScope(ctx, z, s, nil); err != nil || other != legacy {
		t.Fatalf("different site edit clocks split legacy group: %s %s %v", legacy, other, err)
	}
	before := s.newBucketScope()
	if before == legacy || srMembershipScope(before, s.Peers) == before || srMembershipScope("", s.Peers) != "" {
		t.Fatal("membership change reused or invented a scope")
	}
	state := []byte("site-state")
	if err := saveSRBucketScope(ctx, z, before, state); err != nil {
		t.Fatal(err)
	}
	if scope, err := loadSRBucketScope(ctx, z, s, state); err != nil || scope != before {
		t.Fatalf("restart: %s %v", scope, err)
	}
	s.UpdatedAt = s.UpdatedAt.Add(time.Second)
	if before == s.newBucketScope() {
		t.Fatal("join reused a scope")
	}
	if scope, err := loadSRBucketScope(ctx, z, s, []byte("changed")); err == nil || scope != "" {
		t.Fatalf("inherited old scope: %s %v", scope, err)
	}
}

func TestSRBucketGuardStartup(t *testing.T) {
	ctx := t.Context()
	z := configPools(t, 4)
	c := testBucketSite()
	b := getRandomBucketName()
	if err := z.MakeBucket(ctx, b, MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	disk := z.serverPools[0].GetDisks(0)()[0]
	if err := disk.DeleteVol(ctx, b, false); err != nil {
		t.Fatal(err)
	}
	recoverVolumes := func() error {
		_, err := z.HealBucket(ctx, b, madmin.HealOpts{Recreate: true})
		return err
	}
	if err := recoverVolumes(); err != nil {
		t.Fatal(err)
	}
	if _, err := disk.StatVol(ctx, b); err != nil {
		t.Fatalf("failed to heal partial bucket: %v", err)
	}
	if err := c.deleteSRBucket(ctx, z, b, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := recoverVolumes(); !isErrBucketNotFound(err) {
		t.Fatalf("stale startup list: %v", err)
	}
	if absent, err := srVolumesAbsent(ctx, z, b); err != nil || !absent {
		t.Fatalf("startup recreated bucket: %v", err)
	}
}
