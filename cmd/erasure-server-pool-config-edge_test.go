// Copyright (c) 2026 Feng Ruohang
//
// This file is part of Silo Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func seedConfigCopy(t *testing.T, z *erasureServerPools, pool int, key, body string, at time.Time) ObjectInfo {
	t.Helper()
	return putConsistencyObject(t, z, minioMetaBucket, key, pool, body, ObjectOptions{MaxParity: true, MTime: at})
}

func wantConfig(t *testing.T, store objectIO, key, want string) {
	t.Helper()
	got, err := readConfig(t.Context(), store, key)
	if err != nil || string(got) != want {
		t.Errorf("%s: got %q, err=%v, want %q", key, got, err, want)
	}
}

// holdConfigHeal keeps an injected shard layout until the test ends.
func holdConfigHeal(t *testing.T) {
	t.Helper()
	drop := func(PartialOperation) {}
	old := mrfPartialOpHook.Swap(&drop)
	t.Cleanup(func() { mrfPartialOpHook.Store(old) })
}

func configWalkNames(ctx context.Context, z *erasureServerPools, prefix string) ([]string, error) {
	out := make(chan itemOrErr[ObjectInfo])
	if err := z.Walk(ctx, minioMetaBucket, prefix, out, WalkOptions{AskDisks: "disk"}); err != nil {
		return nil, err
	}
	var names []string
	for item := range out {
		if item.Err != nil {
			return nil, item.Err
		}
		names = append(names, item.Item.Name)
	}
	return names, ctx.Err()
}

func TestConfigWalkIncludesDescendantsOfObject(t *testing.T) {
	z := configPools(t, 4)
	ctx := t.Context()
	const prefix = "config/walk-children/"
	const parent = prefix + "parent"
	seedConfigCopy(t, z, 0, parent, strings.Repeat("config data\n", 1<<16), UTCNow())
	disk := z.serverPools[0].getHashedSet(parent).getDisks()[0]
	fi, err := disk.ReadVersion(ctx, "", minioMetaBucket, parent, "", ReadOptions{})
	if err != nil || fi.DataDir == "" || len(fi.Parts) != 1 {
		t.Fatalf("expected parent with a stored data part, got data directory %q, parts %d, error %v", fi.DataDir, len(fi.Parts), err)
	}
	nested := fi.DataDir + "/nested"
	for _, key := range []string{parent + "-peer", parent + "/" + nested, parent + "/z", parent + "/z/child"} {
		if err := saveConfig(ctx, z, key, []byte(key)); err != nil {
			t.Fatal(err)
		}
		wantConfig(t, z, key, key)
	}
	check := func(base string, want ...string) {
		t.Helper()
		var got []string
		for item := range listIAMConfigItems(ctx, z, base) {
			if item.Err != nil {
				t.Fatal(item.Err)
			}
			got = append(got, item.Item)
		}
		if !slices.Equal(got, want) {
			t.Errorf("inventory %q: got %q, want %q", base, got, want)
		}
	}
	check(prefix, "parent", "parent-peer", "parent/"+nested, "parent/z", "parent/z/child")
	check(parent+"/", nested, "z", "z/child")
	check(parent+"/z/", "child")
	if err := deleteConfig(ctx, z, parent); err != nil {
		t.Fatal(err)
	}
	check(prefix, "parent-peer", "parent/"+nested, "parent/z", "parent/z/child")
}

func TestConfigWalkQuorum(t *testing.T) {
	holdConfigHeal(t)
	z := configPools(t, 4, 4)
	const prefix = "config/walk-test/"
	const a, b = prefix + "first", prefix + "nested/second"
	seedConfigCopy(t, z, 0, a, "first", UTCNow())
	func() {
		defer offlineDrives(z, 1, 3)()
		seedConfigCopy(t, z, 1, b, "second", UTCNow())
	}()
	for _, emptyPrefix := range []string{prefix + "unused/", b + "/"} {
		if names, err := configWalkNames(t.Context(), z, emptyPrefix); err != nil || len(names) != 0 {
			t.Fatalf("empty prefix %q: entries %v, error %v", emptyPrefix, names, err)
		}
	}
	for _, tc := range []struct {
		name       string
		offline    []int
		incomplete bool
	}{
		{"healthy", nil, false},
		{"readable-half", []int{2, 3}, false},
		{"one-holder-one-missing", []int{1, 2}, true},
		{"only-missing-drive-online", []int{0, 1, 2}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer offlineDrives(z, 1, tc.offline...)()
			names, err := configWalkNames(t.Context(), z, prefix)
			if tc.incomplete {
				if !isErrReadQuorum(err) {
					t.Fatalf("entries %v, error %v; want incomplete inventory", names, err)
				}
			} else if err != nil || !slices.Equal(names, []string{a, b}) {
				t.Fatalf("entries %v, error %v", names, err)
			}
		})
	}
	t.Run("one-holder-one-missing-two-failed-walks", func(t *testing.T) {
		slot := -1
		defer conditionalPutSwapDisks(z.serverPools[1], b, func(d StorageAPI) StorageAPI {
			slot++
			if slot == 1 || slot == 2 {
				return &failedMetadataWalkDisk{StorageAPI: d}
			}
			return d
		})()
		if names, err := configWalkNames(t.Context(), z, prefix); !isErrReadQuorum(err) {
			t.Fatalf("entries %v, error %v; want incomplete inventory", names, err)
		}
	})
	// A completed delete can leave one old shard on a returning drive.
	func() {
		defer offlineDrives(z, 1, 0)()
		if err := deleteConfig(t.Context(), z, b); err != nil {
			t.Fatal(err)
		}
	}()
	if names, err := configWalkNames(t.Context(), z, prefix); err != nil || !slices.Equal(names, []string{a}) {
		t.Fatalf("after delete: entries %v, error %v", names, err)
	}
}

type configWalkLateError struct{ StorageAPI }

func (d configWalkLateError) WalkDir(ctx context.Context, opts WalkDirOptions, out io.Writer) error {
	if err := d.StorageAPI.WalkDir(ctx, opts, out); err != nil {
		return err
	}
	return errDiskNotFound
}

func TestConfigWalkTerminalErrors(t *testing.T) {
	z := configPools(t, 5)
	const prefix = "config/walk-test/"
	const key = prefix + "entry"
	seedConfigCopy(t, z, 0, key, "entry", UTCNow())
	t.Run("canceled-inventory", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		iam := newIAMObjectStore(z, MinIOUsersSysType)
		if items, err := iam.listAllIAMConfigItems(ctx); !errors.Is(err, context.Canceled) || items != nil {
			t.Fatalf("canceled inventory: entries %v, error %v", items, err)
		}
	})
	for _, failures := range []int{2, 3} {
		t.Run(fmt.Sprintf("%d-failed-drives", failures), func(t *testing.T) {
			i := 0
			defer conditionalPutSwapDisks(z.serverPools[0], key, func(d StorageAPI) StorageAPI {
				i++
				if i <= failures {
					return configWalkLateError{d}
				}
				return d
			})()
			names, err := configWalkNames(t.Context(), z, prefix)
			if failures == 2 {
				if err != nil || !slices.Equal(names, []string{key}) {
					t.Fatalf("remaining majority: entries %v, error %v", names, err)
				}
				return
			}
			if !isErrReadQuorum(err) {
				t.Fatalf("failed majority: entries %v, error %v", names, err)
			}
			iam := newIAMObjectStore(z, MinIOUsersSysType)
			store := &IAMStoreSys{IAMStorageAPI: iam}
			iam.iamGroupsMap["cached"] = GroupInfo{}
			if err := store.LoadIAMCache(t.Context(), false); !isErrReadQuorum(err) {
				t.Fatalf("IAM reload: %v", err)
			}
			if _, ok := iam.iamGroupsMap["cached"]; !ok {
				t.Fatal("incomplete inventory replaced the cache")
			}
			if revoked, err := store.RevokeTokens(t.Context(), "test-parent", ""); !isErrReadQuorum(err) || len(revoked) != 0 {
				t.Fatalf("revocation on incomplete inventory: %v, %v", revoked, err)
			}
		})
	}
	// Exercise an actual nested disk-walk error after the stream was opened.
	disks := z.serverPools[0].sets[0].getDisks()
	for _, d := range disks[:3] {
		if err := os.WriteFile(filepath.Join(d.Endpoint().Path, minioMetaBucket, key, xlStorageFormatFile), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if names, err := configWalkNames(t.Context(), z, "config/"); !isErrReadQuorum(err) {
		t.Fatalf("unreadable metadata: entries %v, error %v", names, err)
	}
}

type corruptConfigXL struct {
	StorageAPI
	key string
}

func (d corruptConfigXL) ReadXL(ctx context.Context, bucket, key string, data bool) (RawFileInfo, error) {
	if bucket == minioMetaBucket && key == d.key {
		return RawFileInfo{}, errFileCorrupt
	}
	return d.StorageAPI.ReadXL(ctx, bucket, key, data)
}

// When every drive answers but no version reaches quorum, a set reports the
// object missing and counts the drives that hold a version as missing too.
// Two of the five drives holding rev2 return corrupt metadata here: that is
// not absence, and rev1 must not be served or edited.
func TestConfigCorruptHoldersAreNotAbsence(t *testing.T) {
	holdConfigHeal(t)
	z := configPools(t, 8, 8)
	ctx := t.Context()
	const key = "config/edge/corrupt"
	at := UTCNow().Add(-time.Hour)
	seedConfigCopy(t, z, 0, key, "rev1", at)
	func() {
		defer offlineDrives(z, 1, 0, 1, 2)()
		seedConfigCopy(t, z, 1, key, "rev2", at.Add(time.Minute))
	}()
	wantConfig(t, z, key, "rev2")

	slot := -1
	restore := conditionalPutSwapDisks(z.serverPools[1], key, func(d StorageAPI) StorageAPI {
		slot++
		if slot == 3 || slot == 4 {
			return corruptConfigXL{StorageAPI: d, key: key}
		}
		return d
	})
	body, readErr := readConfig(ctx, z, key)
	var writeErr error
	if readErr == nil {
		writeErr = saveConfig(ctx, z, key, append(body, []byte("+edit")...))
	}
	restore()
	if !isErrReadQuorum(readErr) {
		t.Errorf("corrupt holders: read %q err=%v, edit err=%v; want a read quorum error", body, readErr, writeErr)
	}
	wantConfig(t, z, key, "rev2")
}

// Six of eight drives are online but only three hold the current revision,
// because the other holders are offline. The set's own lookup returns a read
// quorum error, not NotFound, so the read fails without consulting the
// absence proof.
func TestConfigOfflineHoldersAreNotAbsence(t *testing.T) {
	holdConfigHeal(t)
	z := configPools(t, 8, 8)
	const key = "config/edge/rotated"
	func() {
		defer offlineDrives(z, 1, 0, 1, 2)()
		seedConfigCopy(t, z, 1, key, "current", UTCNow())
	}()
	restore := offlineDrives(z, 1, 3, 4)
	_, err := readConfig(t.Context(), z, key)
	restore()
	if !isErrReadQuorum(err) {
		t.Fatalf("six online, three current shards: err=%v, want a read quorum error", err)
	}
	wantConfig(t, z, key, "current")
}

type flakyConfigVersionRead struct {
	StorageAPI
	key  string
	lost atomic.Bool
}

func (d *flakyConfigVersionRead) ReadVersion(ctx context.Context, orig, bucket, key, vid string, opts ReadOptions) (FileInfo, error) {
	fi, err := d.StorageAPI.ReadVersion(ctx, orig, bucket, key, vid, opts)
	if err == nil && bucket == minioMetaBucket && key == d.key && vid == nullVersionID && !d.lost.Swap(true) {
		return FileInfo{}, errDiskNotFound
	}
	return fi, err
}

// The checks run before a conditional write and before a decommission move
// prove a pool's absence like reads do. Five of nine drives hold rev2; while
// they cannot be read, the four others report the key missing.
func TestConfigPrechecksProveAbsence(t *testing.T) {
	for _, kind := range []string{"conditional", "decommission"} {
		t.Run(kind, func(t *testing.T) {
			holdConfigHeal(t)
			z := configPools(t, 9, 9, 9)
			ctx := t.Context()
			const key = "config/edge/odd"
			at := UTCNow().Add(-time.Hour)
			old := seedConfigCopy(t, z, 0, key, "rev1", at)
			func() {
				defer offlineDrives(z, 1, 0, 1, 2, 3)()
				seedConfigCopy(t, z, 1, key, "rev2", at.Add(time.Minute))
			}()
			wantConfig(t, z, key, "rev2")

			if kind == "conditional" {
				restore := offlineDrives(z, 1, 4, 5, 6, 7, 8)
				called := false
				err := saveConfigWithOpts(ctx, z, key, []byte("rev1+edit"), ObjectOptions{
					MaxParity: true, HasIfMatch: true,
					CheckPrecondFn: func(oi ObjectInfo) bool {
						called = true
						return oi.ETag != old.ETag
					},
				})
				restore()
				if called || !isErrReadQuorum(err) {
					t.Errorf("condition called=%v, write err=%v; want no call and a read quorum error", called, err)
				}
			} else {
				move := migrationTestMover(t, z, 0, "decommission")
				defer conditionalPutPool(t, z, key, 2)()
				// The first read of each drive holding rev2 fails, as if the
				// drives returned between the check and the placement.
				restore := conditionalPutSwapDisks(z.serverPools[1], key, func(d StorageAPI) StorageAPI {
					return &flakyConfigVersionRead{StorageAPI: d, key: key}
				})
				err := move(ctx, 0, minioMetaBucket, migrationTestReader(t, z, 0, old))
				restore()
				if !isErrReadQuorum(err) && !isDataMovementSuperseded(err) {
					t.Errorf("move err=%v; want a read quorum error or a superseded move", err)
				}
				wantConfig(t, z.serverPools[1], key, "rev2")
			}
			wantConfig(t, z, key, "rev2")
		})
	}
}

// Two copies share one ModTime. Reads serve the one in the lowest pool, so a
// rewrite must treat that one as current: retiring it first and then failing
// in the other's pool, which cannot take a write here, would leave the other
// to be served.
func TestConfigTieKeepsServedCopy(t *testing.T) {
	holdConfigHeal(t)
	// More pools than the insertion-sort cutoff, so an unordered tie shows.
	drives := make([]int, 13)
	for i := range drives {
		drives[i] = 4
	}
	z := configPools(t, drives...)
	const key = "config/edge/tie"
	at := UTCNow().Add(-time.Hour)
	seedConfigCopy(t, z, 1, key, "winner", at)
	seedConfigCopy(t, z, 2, key, "other", at)
	wantConfig(t, z, key, "winner")

	restore := offlineDrives(z, 2, 0, 1)
	err := saveConfig(t.Context(), z, key, []byte("rewrite"))
	restore()
	if err != nil {
		t.Errorf("write err=%v", err)
	}
	wantConfig(t, z, key, "rewrite")
	wantConfig(t, z.serverPools[1], key, "rewrite")
}

// A rewrite sorts after the revision it replaces whatever the writer's clock.
// The stored copies carry timestamps ahead of it, and the older one cannot be
// retired: it stays on the two offline drives of pool 0 and returns with them.
func TestConfigRewriteSortsAfterReplacedCopy(t *testing.T) {
	holdConfigHeal(t)
	z := configPools(t, 4, 4)
	ctx := t.Context()
	const key = "config/edge/clock"
	ahead := UTCNow().Add(time.Hour)
	seedConfigCopy(t, z, 0, key, "rev1", ahead)
	seedConfigCopy(t, z, 1, key, "rev2", ahead.Add(time.Minute))

	restore := offlineDrives(z, 0, 0, 1)
	body, err := readConfig(ctx, z, key)
	if err != nil || string(body) != "rev2" {
		restore()
		t.Fatalf("before edit: %q, %v", body, err)
	}
	err = saveConfig(ctx, z, key, append(body, []byte("+edit")...))
	restore()
	if err != nil {
		t.Fatalf("edit err=%v", err)
	}
	wantConfig(t, z, key, "rev2+edit")
}

// Decommission moves the control object but leaves each set's own cache alone.
func TestConfigMoveKeepsOtherPoolsCaches(t *testing.T) {
	z := configPools(t, 12, 12, 12)
	ctx := t.Context()
	const bucket = "edge-scanner"
	cacheKey := pathJoin(bucketMetaPrefix, bucket, dataUsageCacheName)
	key := pathJoin(bucketMetaPrefix, bucket, "control")
	at := UTCNow().Add(-time.Hour)
	var saved [3]string
	for i := range saved {
		cache := dataUsageCache{Info: dataUsageCacheInfo{Name: bucket}}
		cache.replace(bucket, "", dataUsageEntry{Size: int64(i + 1)})
		var buf bytes.Buffer
		if err := cache.serializeTo(&buf); err != nil {
			t.Fatal(err)
		}
		saved[i] = buf.String()
		seedConfigCopy(t, z, i, cacheKey, saved[i], at.Add(time.Duration(i)*time.Minute))
	}
	seedConfigCopy(t, z, 2, key, "control", at)
	migrationTestMover(t, z, 2, "decommission")
	z.poolMetaMutex.Lock()
	z.poolMeta.Pools[2].LastUpdate = UTCNow()
	z.poolMetaMutex.Unlock()

	defer conditionalPutPool(t, z, key, 1)()
	if err := z.decommissionPool(ctx, 2, z.serverPools[2], decomBucketInfo{Name: minioMetaBucket, Prefix: bucketMetaPrefix}); err != nil {
		t.Fatal(err)
	}
	if _, err := readConfig(ctx, z.serverPools[2], key); !errors.Is(err, errConfigNotFound) {
		t.Fatalf("control still in the source pool: %v", err)
	}
	wantConfig(t, z.serverPools[1], key, "control")
	for i, pool := range z.serverPools {
		wantConfig(t, pool, cacheKey, saved[i])
	}
}

// Older peers ignore the new WalkDir option and return their cache entries.
type legacyDecomWalkDisk struct{ StorageAPI }

func (d legacyDecomWalkDisk) WalkDir(ctx context.Context, opts WalkDirOptions, out io.Writer) error {
	opts.SkipSetCaches = false
	return d.StorageAPI.WalkDir(ctx, opts, out)
}

func TestDecommissionPerSetUsageCaches(t *testing.T) {
	z := configPools(t, 32, 16) // Two sets in the draining pool.
	defer r5Capacity(z)()
	ctx := t.Context()
	source := z.serverPools[0]
	const bucket = "decom-cache"
	mustIAM(t, z.MakeBucket(ctx, bucket, MakeBucketOptions{VersioningEnabled: true}))
	key := pathJoin(bucketMetaPrefix, bucket, dataUsageCacheName)
	older := putConsistencyObject(t, z, bucket, key, 0, "older", ObjectOptions{Versioned: true, MTime: UTCNow().Add(-time.Hour)})
	newer := putConsistencyObject(t, z, bucket, key, 0, "newer", ObjectOptions{Versioned: true})
	if older.VersionID == "" || newer.VersionID == "" || older.VersionID == newer.VersionID {
		t.Fatal("expected two distinct user versions")
	}
	mustIAM(t, z.StartDecommission(ctx, 0))
	bi := decomBucketInfo{Name: minioMetaBucket, Prefix: bucketMetaPrefix}
	// Move any bucket metadata first so only scanner caches remain in this prefix.
	mustIAM(t, z.decommissionPool(ctx, 0, source, bi))

	// A static cache outside its hash set used to report progress forever.
	// Check each pass before running the full decommission to bound a regression.
	checkNoProgress := func() {
		t.Helper()
		removed, err := z.decommissionPoolWalk(ctx, 0, source, bi)
		if err != nil || removed != 0 {
			t.Fatalf("cache-only pass: removed=%d err=%v", removed, err)
		}
	}
	cache := dataUsageCache{Info: dataUsageCacheInfo{Name: bucket}}
	other := source.sets[1-source.getHashedSetIndex(key)]
	mustIAM(t, cache.save(ctx, other, pathJoin(bucket, dataUsageCacheName)))
	checkNoProgress()

	// A later scanner cycle can write both the root and bucket caches again.
	root := dataUsageCache{Info: dataUsageCacheInfo{Name: dataUsageRoot, NextCycle: 1}}
	cache.Info.NextCycle = 1
	for _, set := range source.sets {
		mustIAM(t, root.save(ctx, set, dataUsageCacheName))
		mustIAM(t, cache.save(ctx, set, pathJoin(bucket, dataUsageCacheName)))
	}
	// Simulate a rolling upgrade with one set still returning caches.
	defer conditionalPutSwapDisks(source, key, func(d StorageAPI) StorageAPI { return legacyDecomWalkDisk{d} })()
	checkNoProgress()
	z.doDecommissionInRoutine(ctx, 0)
	status, err := z.Status(ctx, 0)
	mustIAM(t, err)
	info := status.Decommission
	if !info.Complete || info.Failed || len(info.QueuedBuckets) != 0 {
		t.Fatalf("decommission did not drain: %+v", info)
	}
	for id, want := range map[string]string{older.VersionID: "older", newer.VersionID: "newer"} {
		if body := migrationTestBody(t, z.serverPools[1].GetObjectNInfo, bucket, key, id); body != want {
			t.Fatalf("user version %s reads %q, want %q", id, body, want)
		}
	}
}

// listAndSave chooses a set by listing ID, not by the block's full path.
func TestDecommissionListingCache(t *testing.T) {
	z := configPools(t, 32, 16)
	defer r5Capacity(z)()
	ctx := t.Context()
	source := z.serverPools[0]
	o := listPathOptions{Bucket: "decom-list"}
	for range 64 {
		o.ID = mustGetUUID()
		if source.getHashedSet(o.ID) != source.getHashedSet(o.objectPath(0)) {
			break
		}
	}
	key := o.objectPath(0)
	saver := source.getHashedSet(o.ID)
	if saver == source.getHashedSet(key) {
		t.Fatal("expected a listing ID and block path on different sets")
	}
	putListingCachePart(t, saver, o, 0, "a/", true)
	target := z.serverPools[1]
	putListingCachePart(t, target.getHashedSet(o.ID), o, 0, "existing/", true)
	saved, err := readConfig(ctx, target, key)
	mustIAM(t, err)
	mustIAM(t, z.StartDecommission(ctx, 0))
	bi := decomBucketInfo{Name: minioMetaBucket, Prefix: bucketMetaPrefix}
	// Half the peers still return the block while the others skip it.
	legacy := len(saver.getDisks()) / 2
	defer conditionalPutSwapDisks(source, o.ID, func(d StorageAPI) StorageAPI {
		legacy--
		if legacy >= 0 {
			return legacyDecomWalkDisk{d}
		}
		return d
	})()
	if n, err := z.decommissionPoolWalk(ctx, 0, source, bi); err != nil || n != 0 {
		t.Fatalf("listing block: removed=%d err=%v", n, err)
	}
	mustIAM(t, z.checkAfterDecomBucket(ctx, 0, bi))
	if _, err := saver.GetObjectInfo(ctx, minioMetaBucket, key, ObjectOptions{}); err != nil {
		t.Fatalf("listing block no longer readable on its original set: %v", err)
	}

	// A child arriving after the walk must block completion until it moves.
	late := key + "/late"
	seedConfigCopy(t, z, 0, late, "persistent", UTCNow())
	if err := z.checkAfterDecomBucket(ctx, 0, bi); err == nil || !strings.Contains(err.Error(), late) {
		t.Fatalf("late child missed by physical verification: %v", err)
	}
	mustIAM(t, z.decommissionInBackground(ctx, 0))
	mustIAM(t, z.checkAfterDecom(ctx, 0))
	wantConfig(t, target, late, "persistent")
	wantConfig(t, target, key, string(saved))
}

// A truncated cache can end a drive's metadata walk before it reaches
// an independent key, even before the decommission callback sees the cache.
func TestDecommissionWalkPastTruncatedUsageCache(t *testing.T) {
	z := configPools(t, 4, 4)
	defer r5Capacity(z)()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	const cache = "buckets/.usage-cache.bin"
	o := listPathOptions{Bucket: "alpha", ID: mustGetUUID()}
	block := o.objectPath(12)
	keys := []string{cache + "/child", block + "/child", "buckets/logs.usage-cache.bin/.metadata.bin"}
	for _, key := range keys {
		seedConfigCopy(t, z, 0, key, key, UTCNow())
	}
	truncated := append(xlHeader[:], xlVersionCurrent[:]...)
	truncated = append(truncated, 0xc6) // MessagePack bin32 without its length.
	for _, disk := range z.serverPools[0].sets[0].getDisks()[:3] {
		mustIAM(t, disk.WriteAll(ctx, minioMetaBucket, pathJoin(cache, xlStorageFormatFile), nil))
		mustIAM(t, disk.WriteAll(ctx, minioMetaBucket, pathJoin(block, xlStorageFormatFile), truncated))
		mustIAM(t, disk.WriteAll(ctx, minioMetaBucket, "buckets/alpha/.usage-cache.bin.bkp/xl.meta", truncated))
	}
	for _, prefix := range []string{"buckets/", "buckets/alpha/"} {
		if names, err := configWalkNames(ctx, z, prefix); !isErrReadQuorum(err) {
			t.Fatalf("ordinary metadata inventory accepted a truncated walk of %s: %v, %v", prefix, names, err)
		}
	}
	mustIAM(t, z.StartDecommission(ctx, 0))
	// Peers without the skip option cannot read through these records.
	// Fail this walk without looping or losing the pending prefix.
	restore := conditionalPutSwapDisks(z.serverPools[0], cache, func(d StorageAPI) StorageAPI { return legacyDecomWalkDisk{d} })
	err := z.decommissionInBackground(ctx, 0)
	restore()
	if err == nil || ctx.Err() != nil {
		t.Fatalf("expected a bounded legacy walk failure, got %v", err)
	}
	status, err := z.Status(ctx, 0)
	mustIAM(t, err)
	if !slices.Contains(status.Decommission.QueuedBuckets, pathJoin(minioMetaBucket, bucketMetaPrefix)) {
		t.Fatalf("incomplete metadata walk retired the prefix: %+v", status.Decommission)
	}
	mustIAM(t, z.decommissionInBackground(ctx, 0))
	mustIAM(t, z.checkAfterDecom(ctx, 0))
	for _, key := range keys {
		wantConfig(t, z.serverPools[1], key, key)
	}
}

func TestDecommissionVerifiesMetadataNearUsageCaches(t *testing.T) {
	z := configPools(t, 4, 4)
	ctx := t.Context()
	disk := z.serverPools[0].sets[0].getDisks()[0]
	o := listPathOptions{Bucket: "logs", ID: mustGetUUID()}
	block := o.objectPath(0)
	for _, file := range []string{
		"buckets/logs.usage-cache.bin/.metadata.bin/xl.meta",
		"buckets/logs/.usage-cache.bin.bkp.extra/xl.json",
		"buckets/logs/nested/.usage-cache.bin/xl.meta",
		"buckets/logs/.usage-cache.bin/child/xl.meta",
		"buckets/.deleted/.usage-cache.bin/xl.meta",
		"config/iam/.usage-cache.bin/xl.meta",
		"buckets/.usage.json/xl.meta",
		"buckets/logs/.metacache/not-an-id/block-0.s2/xl.meta",
		"buckets/logs/.metacache/00000000-0000-0000-0000-000000000000/block-0.s2/xl.meta",
		strings.Replace(block, "block-0", "block-00", 1) + "/xl.meta",
		block + ".bkp/xl.meta",
		block + "/child/xl.json",
	} {
		prefix, _, _ := strings.Cut(file, SlashSeparator)
		bi := decomBucketInfo{Name: minioMetaBucket, Prefix: prefix}
		mustIAM(t, disk.WriteAll(ctx, minioMetaBucket, file, []byte("broken")))
		if err := z.checkAfterDecomBucket(ctx, 0, bi); err == nil || !strings.Contains(err.Error(), file) {
			t.Errorf("final verification of %s on one drive: %v", file, err)
		}
		mustIAM(t, disk.Delete(ctx, minioMetaBucket, file, DeleteOptions{}))
	}
}

type noCapacityDisk struct{ StorageAPI }

func (noCapacityDisk) DiskInfo(context.Context, DiskInfoOptions) (DiskInfo, error) {
	return DiskInfo{}, errDiskNotFound
}

// A single pool still checks capacity before rewriting a configuration.
func TestConfigSinglePoolRewriteChecksCapacity(t *testing.T) {
	z := configPools(t, 4)
	const key = "config/edge/single"
	seedConfigCopy(t, z, 0, key, "before", UTCNow())
	defer conditionalPutSwapDisks(z.serverPools[0], key, func(d StorageAPI) StorageAPI {
		return noCapacityDisk{d}
	})()
	err := saveConfig(t.Context(), z, key, []byte("after"))
	var full StorageFull
	if !errors.As(err, &full) {
		t.Errorf("write err=%v, want StorageFull", err)
	}
	wantConfig(t, z, key, "before")
}

// A delete marker read from one pool takes part in the ordering; it is not an
// unproven absence that hides a newer copy in another pool.
func TestConfigOlderDeleteMarkerDoesNotHideCopy(t *testing.T) {
	z := configPools(t, 9, 9)
	ctx := t.Context()
	const key = "config/edge/marker"
	at := UTCNow().Add(-time.Hour)
	putConsistencyObject(t, z, minioMetaBucket, key, 0, "history",
		ObjectOptions{Versioned: true, MaxParity: true, MTime: at})
	if _, err := z.serverPools[0].DeleteObject(ctx, minioMetaBucket, key,
		ObjectOptions{VersionSuspended: true, MTime: at.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	oi, err := z.serverPools[0].GetObjectInfo(ctx, minioMetaBucket, key, ObjectOptions{VersionID: nullVersionID})
	if !oi.DeleteMarker || !isErrMethodNotAllowed(err) {
		t.Fatalf("expected a null delete marker, got marker=%v err=%v", oi.DeleteMarker, err)
	}
	seedConfigCopy(t, z, 1, key, "current", at.Add(2*time.Minute))
	wantConfig(t, z, key, "current")
}

// New objects are placed by capacity, and a rewrite stays in the pool that
// holds the object even when capacity points elsewhere.
func TestConfigPlacement(t *testing.T) {
	z := configPools(t, 4, 4)
	for home := range 2 {
		key := fmt.Sprintf("config/edge/placement-%d", home)
		for step, target := range []int{home, 1 - home} {
			restore := conditionalPutPool(t, z, key, target)
			body := fmt.Sprintf("rev%d", step)
			err := saveConfig(t.Context(), z, key, []byte(body))
			restore()
			if err != nil {
				t.Fatal(err)
			}
			wantConfig(t, z.serverPools[home], key, body)
			if _, err := readConfig(t.Context(), z.serverPools[1-home], key); !errors.Is(err, errConfigNotFound) {
				t.Fatalf("unexpected copy in pool %d: %v", 1-home, err)
			}
		}
	}
}

func TestConfigPoolsRestoresObjectLayer(t *testing.T) {
	before := newObjectLayerFn()
	t.Cleanup(func() { setObjectLayer(before) })
	t.Run("fixture", func(t *testing.T) { configPools(t, 4, 4) })
	if got := newObjectLayerFn(); got != before {
		t.Fatalf("object layer after cleanup = %p, want %p", got, before)
	}
}

// A decommission move of an ordinary configuration object retires the older
// copies other pools hold and keeps the source's time. A copy left behind
// returns as soon as a later delete misses its pool.
func TestConfigMoveRetiresOlderCopies(t *testing.T) {
	holdConfigHeal(t)
	z := configPools(t, 4, 4, 4)
	ctx := t.Context()
	const key = "config/edge/move"
	at := UTCNow().Add(-time.Hour)
	seedConfigCopy(t, z, 1, key, "old", at)
	seedConfigCopy(t, z, 0, key, "middle", at.Add(time.Minute))
	src := seedConfigCopy(t, z, 2, key, "current", at.Add(2*time.Minute))

	move := migrationTestMover(t, z, 2, "decommission")
	if err := move(ctx, 2, minioMetaBucket, migrationTestReader(t, z, 2, src)); err != nil {
		t.Fatal(err)
	}
	snapshot := []FileInfo{{VersionID: src.VersionID, ModTime: src.ModTime}}
	if err := z.retireMovedVersions(ctx, minioMetaBucket, key, 2, snapshot, nil); err != nil {
		t.Fatal(err)
	}
	wantConfig(t, z.serverPools[0], key, "current")
	if oi, err := z.serverPools[0].GetObjectInfo(ctx, minioMetaBucket, key, ObjectOptions{}); err != nil || !oi.ModTime.Equal(src.ModTime) {
		t.Fatalf("moved copy: mtime=%v err=%v, want the source's %v", oi.ModTime, err, src.ModTime)
	}
	for _, p := range []int{1, 2} {
		if _, err := readConfig(ctx, z.serverPools[p], key); !errors.Is(err, errConfigNotFound) {
			t.Fatalf("pool %d still holds a copy after the move: %v", p, err)
		}
	}
}

// A pool that cannot answer does not stop a rewrite of a copy that another
// pool holds, nor a write while a pool being decommissioned is down. When no
// pool outside a decommission holds a copy, the object may be in the pool
// that cannot answer, also when that pool reports it missing without proof:
// the write goes there and needs that pool's write quorum. With more than one
// such pool it goes to the first, as for any other object.
func TestConfigWriteWithPoolDown(t *testing.T) {
	const key = "config/edge/pool-down"
	write := func(t *testing.T, z *erasureServerPools, down ...int) error {
		t.Helper()
		defer offlineDrives(z, 1, down...)()
		return saveConfig(t.Context(), z, key, []byte("edit"))
	}
	noCopy := func(t *testing.T, pool *erasureSets) {
		t.Helper()
		if got, err := readConfig(t.Context(), pool, key); !errors.Is(err, errConfigNotFound) {
			t.Errorf("unexpected copy %q, err=%v", got, err)
		}
	}
	t.Run("copy in another pool", func(t *testing.T) {
		z := configPools(t, 4, 4)
		seedConfigCopy(t, z, 0, key, "old", UTCNow().Add(-time.Minute))
		if err := write(t, z, 0, 1, 2, 3); err != nil {
			t.Fatal(err)
		}
		wantConfig(t, z, key, "edit")
		noCopy(t, z.serverPools[1])
	})
	t.Run("decommissioning pool", func(t *testing.T) {
		z := configPools(t, 4, 4)
		migrationTestMover(t, z, 1, "decommission")
		if err := write(t, z, 0, 1, 2, 3); err != nil {
			t.Fatal(err)
		}
		wantConfig(t, z, key, "edit")
		noCopy(t, z.serverPools[1])
	})
	t.Run("only copy there", func(t *testing.T) {
		z := configPools(t, 4, 4)
		seedConfigCopy(t, z, 1, key, "old", UTCNow().Add(-time.Minute))
		if err := write(t, z, 0, 1, 2, 3); !isErrWriteQuorum(err) {
			t.Fatalf("err=%v, want a write quorum error", err)
		}
		wantConfig(t, z, key, "old")
		noCopy(t, z.serverPools[0])
	})
	t.Run("only copy unreadable there", func(t *testing.T) {
		// A decommission moves configuration at the standard parity, EC:2
		// here. With three drives offline that copy cannot be read, but the
		// pool still takes a MaxParity write.
		z := configPools(t, 4, 16)
		putConsistencyObject(t, z, minioMetaBucket, key, 1, "moved", ObjectOptions{MTime: UTCNow().Add(-time.Minute)})
		if err := write(t, z, 0, 1, 2); err != nil {
			t.Fatal(err)
		}
		wantConfig(t, z, key, "edit")
		noCopy(t, z.serverPools[0])
	})
	t.Run("two pools cannot answer", func(t *testing.T) {
		// The moved copy as above, while a third pool is down as well.
		z := configPools(t, 4, 16, 4)
		putConsistencyObject(t, z, minioMetaBucket, key, 1, "moved", ObjectOptions{MTime: UTCNow().Add(-time.Minute)})
		defer offlineDrives(z, 2, 0, 1, 2, 3)()
		if err := write(t, z, 0, 1, 2); err != nil {
			t.Fatal(err)
		}
		wantConfig(t, z.serverPools[1], key, "edit")
		noCopy(t, z.serverPools[0])
	})
	t.Run("older copy cannot be retired", func(t *testing.T) {
		// Half of pool 1's drives are offline: its older copy can be read
		// but not deleted. The rewrite in pool 0 does not depend on it.
		z := configPools(t, 4, 4)
		seedConfigCopy(t, z, 1, key, "old", UTCNow().Add(-2*time.Minute))
		seedConfigCopy(t, z, 0, key, "new", UTCNow().Add(-time.Minute))
		if err := write(t, z, 0, 1); err != nil {
			t.Fatal(err)
		}
		wantConfig(t, z, key, "edit")
	})
	t.Run("absence not proved", func(t *testing.T) {
		holdConfigHeal(t)
		z := configPools(t, 5, 5)
		func() {
			defer offlineDrives(z, 1, 0, 1)()
			seedConfigCopy(t, z, 1, key, "old", UTCNow().Add(-time.Minute))
		}()
		defer conditionalPutPool(t, z, key, 0)() // capacity would pick pool 0
		if err := write(t, z, 2, 3, 4); !isErrWriteQuorum(err) {
			t.Fatalf("err=%v, want a write quorum error", err)
		}
		wantConfig(t, z, key, "old")
		noCopy(t, z.serverPools[0])
	})
}

// The newest copy is on a pool being decommissioned and timed ahead of the
// writer's clock. The rewrite goes to an active pool and still sorts after it.
func TestConfigRewriteSortsAfterSuspendedCopy(t *testing.T) {
	holdConfigHeal(t)
	z := configPools(t, 4, 4)
	ctx := t.Context()
	const key = "config/edge/suspended-clock"
	ahead := UTCNow().Add(time.Hour)
	seedConfigCopy(t, z, 0, key, "rev1", ahead)
	seedConfigCopy(t, z, 1, key, "rev2", ahead.Add(time.Minute))
	migrationTestMover(t, z, 1, "decommission")
	body, err := readConfig(ctx, z, key)
	if err != nil || string(body) != "rev2" {
		t.Fatalf("before edit: %q, %v", body, err)
	}
	if err := saveConfig(ctx, z, key, append(body, []byte("+edit")...)); err != nil {
		t.Fatalf("edit err=%v", err)
	}
	wantConfig(t, z, key, "rev2+edit")
}

// Absence is judged over the version the lookup asked for. A drive holding
// only a newer UUID version has no null version, but it is not missing the
// object.
func TestConfigAbsenceNeedsEvidence(t *testing.T) {
	holdConfigHeal(t)
	z := configPools(t, 9, 9)
	ctx := t.Context()
	const key = "config/edge/evidence"
	at := UTCNow().Add(-time.Hour)
	seedConfigCopy(t, z, 0, key, "old", at)
	func() {
		defer offlineDrives(z, 1, 0, 1, 2, 3)()
		putConsistencyObject(t, z, minioMetaBucket, key, 1, "current", ObjectOptions{
			MaxParity: true, Versioned: true, MTime: at.Add(time.Minute),
		})
	}()
	wantConfig(t, z, key, "current")

	slot := -1
	restore := conditionalPutSwapDisks(z.serverPools[1], key, func(d StorageAPI) StorageAPI {
		slot++
		if slot == 4 || slot == 5 {
			return corruptConfigXL{StorageAPI: d, key: key}
		}
		return d
	})
	got, readErr := readConfig(ctx, z, key)
	called := false
	condErr := saveConfigWithOpts(ctx, z, key, []byte("unused"), ObjectOptions{
		MaxParity: true, HasIfMatch: true,
		CheckPrecondFn: func(ObjectInfo) bool {
			called = true
			return true
		},
	})
	restore()
	if !isErrReadQuorum(readErr) || called || !isErrReadQuorum(condErr) {
		t.Errorf("read=%q err=%v; condition called=%v err=%v", got, readErr, called, condErr)
	}
	wantConfig(t, z, key, "current")
}

// A delete that missed one drive leaves an old copy there. While another drive
// of that set is offline, the two drives that report the key missing still
// prove the pool holds none: a copy in another pool stays usable, and a key
// deleted everywhere still reads as missing.
func TestConfigDeleteLeftoverIsAbsence(t *testing.T) {
	const key = "config/edge/leftover"
	leftover := func(t *testing.T) *erasureServerPools {
		holdConfigHeal(t)
		z := configPools(t, 4, 4)
		seedConfigCopy(t, z, 0, key, "deleted", UTCNow().Add(-time.Hour))
		for _, disk := range z.serverPools[0].getHashedSet(key).getDisks()[1:] {
			if err := disk.Delete(t.Context(), minioMetaBucket, key, DeleteOptions{Recursive: true, Immediate: true}); err != nil {
				t.Fatal(err)
			}
		}
		return z
	}
	t.Run("copy in another pool", func(t *testing.T) {
		z := leftover(t)
		seedConfigCopy(t, z, 1, key, "live", UTCNow().Add(-time.Minute))
		defer offlineDrives(z, 0, 1)()
		wantConfig(t, z, key, "live")
		if err := saveConfig(t.Context(), z, key, []byte("live+edit")); err != nil {
			t.Fatalf("edit with a leftover and one drive offline: %v", err)
		}
		wantConfig(t, z, key, "live+edit")
	})
	t.Run("deleted everywhere", func(t *testing.T) {
		z := leftover(t)
		defer offlineDrives(z, 0, 1)()
		if _, err := readConfig(t.Context(), z, key); !errors.Is(err, errConfigNotFound) {
			t.Errorf("err=%v, want errConfigNotFound", err)
		}
	})
}

// A newer null delete marker in one pool wins over an older copy in another,
// also for a read that names the null version, and a rewrite sorts after it.
func TestConfigNewerDeleteMarkerWins(t *testing.T) {
	z := configPools(t, 9, 9)
	ctx := t.Context()
	const key = "config/edge/newer-marker"
	at := UTCNow().Add(time.Hour)
	seedConfigCopy(t, z, 0, key, "old", at)
	putConsistencyObject(t, z, minioMetaBucket, key, 1, "history", ObjectOptions{
		Versioned: true, MaxParity: true, MTime: at.Add(-2 * time.Hour),
	})
	if _, err := z.serverPools[1].DeleteObject(ctx, minioMetaBucket, key, ObjectOptions{
		VersionSuspended: true, MTime: at.Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := readConfig(ctx, z, key); !errors.Is(err, errConfigNotFound) {
		t.Fatalf("read with a newer marker: %v, want not found", err)
	}
	r, err := z.GetObjectNInfo(ctx, minioMetaBucket, key, nil, nil, ObjectOptions{
		VersionID: nullVersionID, DeleteMarker: true, ReplicationRequest: true,
	})
	if r != nil {
		r.Close()
	}
	if r == nil || !r.ObjInfo.DeleteMarker || !isErrMethodNotAllowed(err) {
		t.Errorf("read of the null version: marker=%v, err=%v", r != nil && r.ObjInfo.DeleteMarker, err)
	}
	if err := saveConfig(ctx, z, key, []byte("recreated")); err != nil {
		t.Fatal(err)
	}
	wantConfig(t, z, key, "recreated")
}

// Writes that name a version, replicate one or keep its ETag keep their own
// time; only plain rewrites are timed after the newest copy.
func TestConfigAddressedWritesKeepTheirTime(t *testing.T) {
	z := configPools(t, 4, 4)
	ctx := t.Context()
	at := UTCNow().Add(-time.Hour)
	for _, mode := range []string{"replica", "preserve-etag"} {
		key := "config/edge/" + mode
		seedConfigCopy(t, z, 0, key, "current", at)
		body := []byte("history")
		opts := ObjectOptions{
			Versioned: true, VersionID: mustGetUUID(), MaxParity: true,
			MTime: at.Add(-time.Hour), PreserveETag: getMD5Hash(body),
			ReplicationRequest: mode == "replica",
		}
		if err := saveConfigWithOpts(ctx, z, key, body, opts); err != nil {
			t.Fatal(err)
		}
		oi, err := z.GetObjectInfo(ctx, minioMetaBucket, key, ObjectOptions{VersionID: opts.VersionID})
		if err != nil || !oi.ModTime.Equal(opts.MTime) || oi.ETag != opts.PreserveETag {
			t.Errorf("%s: mtime=%v want %v, etag=%q err=%v", mode, oi.ModTime, opts.MTime, oi.ETag, err)
		}
		wantConfig(t, z, key, "current")
	}
}

type countVersionReads struct {
	StorageAPI
	key   string
	calls *atomic.Int32
}

func (d countVersionReads) ReadVersion(ctx context.Context, orig, bucket, key, vid string, o ReadOptions) (FileInfo, error) {
	if bucket == minioMetaBucket && key == d.key {
		d.calls.Add(1)
	}
	return d.StorageAPI.ReadVersion(ctx, orig, bucket, key, vid, o)
}

// Absence is judged from the lookup's own answers, without reading the set a
// second time.
func TestConfigAbsenceNeedsNoSecondRead(t *testing.T) {
	z := configPools(t, 9, 9)
	const key = "config/edge/head"
	seedConfigCopy(t, z, 0, key, "current", UTCNow())
	var calls atomic.Int32
	defer conditionalPutSwapDisks(z.serverPools[1], key, func(d StorageAPI) StorageAPI {
		return countVersionReads{StorageAPI: d, key: key, calls: &calls}
	})()
	if _, err := z.GetObjectInfo(t.Context(), minioMetaBucket, key, ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("version reads on the pool without a copy: %d, want 0", n)
	}
}

// configBodyErr fails reads of the key's body, not of its metadata.
type configBodyErr struct {
	StorageAPI
	key string
	err error
}

func (d configBodyErr) ReadXL(ctx context.Context, bucket, key string, data bool) (RawFileInfo, error) {
	if data && bucket == minioMetaBucket && key == d.key {
		return RawFileInfo{}, d.err
	}
	return d.StorageAPI.ReadXL(ctx, bucket, key, data)
}

// A bucket's versioning was enabled on three of the five drives of pool 1
// while pool 0, being decommissioned, kept the older configuration. One holder
// failing only when the body is read must not turn the newer configuration
// into an absent or empty one.
func TestConfigBodyReadFailureIsNotAbsence(t *testing.T) {
	holdConfigHeal(t)
	z := configPools(t, 5, 5)
	ctx := t.Context()
	const bucket = "edge-versioning"
	key := pathJoin(bucketMetaPrefix, bucket, bucketMetadataFile)
	func() {
		defer conditionalPutPool(t, z, key, 0)()
		if err := z.MakeBucket(ctx, bucket, MakeBucketOptions{}); err != nil {
			t.Fatal(err)
		}
	}()
	migrationTestMover(t, z, 0, "decommission")
	func() {
		defer conditionalPutPool(t, z, key, 1)()
		defer offlineDrives(z, 1, 0, 1)()
		if _, err := globalBucketMetadataSys.Update(ctx, bucket, bucketVersioningConfig, enabledBucketVersioningConfig); err != nil {
			t.Fatal(err)
		}
	}()
	requireEnabled := func() {
		t.Helper()
		meta, err := loadBucketMetadata(ctx, z, bucket)
		if err != nil || !meta.Versioning() {
			t.Fatalf("stored versioning=%v, err=%v", meta.Versioning(), err)
		}
	}
	requireEnabled()

	slot := -1
	restore := conditionalPutSwapDisks(z.serverPools[1], key, func(d StorageAPI) StorageAPI {
		slot++
		if slot == 2 {
			return configBodyErr{StorageAPI: d, key: key, err: errFileCorrupt}
		}
		return d
	})
	tags := []byte(`<Tagging><TagSet><Tag><Key>env</Key><Value>dev</Value></Tag></TagSet></Tagging>`)
	_, err := globalBucketMetadataSys.Update(ctx, bucket, bucketTaggingConfig, tags)
	restore()
	if !isErrReadQuorum(err) {
		t.Errorf("tag update err=%v, want a read quorum error", err)
	}
	requireEnabled()
}

// A key deleted after the lookup found it, as by a bucket deletion that does
// not take the key's lock, reads as missing once ceil(N/2) drives say so.
func TestConfigBodyReadSeesDelete(t *testing.T) {
	z := configPools(t, 4, 4)
	const key = "config/edge/gone"
	seedConfigCopy(t, z, 1, key, "old", UTCNow())
	defer conditionalPutSwapDisks(z.serverPools[1], key, func(d StorageAPI) StorageAPI {
		return configBodyErr{StorageAPI: d, key: key, err: errFileNotFound}
	})()
	if _, err := readConfig(t.Context(), z, key); !errors.Is(err, errConfigNotFound) {
		t.Errorf("err=%v, want errConfigNotFound", err)
	}
}

// A cache-like name must not exempt persistent keys from stale-copy cleanup.
func TestConfigMoveCacheNameIsExact(t *testing.T) {
	z := configPools(t, 4, 4, 4)
	ctx := t.Context()
	at := UTCNow().Add(-time.Minute)
	move := migrationTestMover(t, z, 2, "decommission")
	for _, key := range []string{
		pathJoin(bucketMetaPrefix, "logs.usage-cache.bin", bucketMetadataFile),
		"config/iam/.usage-cache.bin",
		"buckets/logs/nested/.usage-cache.bin.bkp",
	} {
		seedConfigCopy(t, z, 1, key, "old", at)
		seedConfigCopy(t, z, 0, key, "middle", at.Add(time.Second))
		src := seedConfigCopy(t, z, 2, key, "current", at.Add(2*time.Second))

		if err := move(ctx, 2, minioMetaBucket, migrationTestReader(t, z, 2, src)); err != nil {
			t.Fatal(err)
		}
		snapshot := []FileInfo{{VersionID: src.VersionID, ModTime: src.ModTime}}
		if err := z.retireMovedVersions(ctx, minioMetaBucket, key, 2, snapshot, nil); err != nil {
			t.Fatal(err)
		}
		wantConfig(t, z.serverPools[0], key, "current")
		if got, err := readConfig(ctx, z.serverPools[1], key); !errors.Is(err, errConfigNotFound) {
			t.Errorf("pool 1 still holds %s: %q, err=%v", key, got, err)
		}
	}
}

// A fast lookup of a configuration object reads every drive, as the absence
// proof needs: an existing key is found and a missing one reported missing.
func TestConfigFastLookup(t *testing.T) {
	z := configPools(t, 4, 4)
	ctx := t.Context()
	const key = "config/edge/fast"
	if err := saveConfig(ctx, z, key, []byte("current")); err != nil {
		t.Fatal(err)
	}
	opts := ObjectOptions{FastGetObjInfo: true}
	if oi, err := z.GetObjectInfo(ctx, minioMetaBucket, key, opts); err != nil || oi.Name != key {
		t.Errorf("existing key=%q, err=%v", oi.Name, err)
	}
	if _, err := z.GetObjectInfo(ctx, minioMetaBucket, key+"-missing", opts); !isErrObjectNotFound(err) {
		t.Errorf("missing key err=%v, want ObjectNotFound", err)
	}
}

// Single-pool deployments take the SinglePool fast path in GetObjectInfo,
// GetObjectNInfo and poolLookups. They still require ceil(N/2) drives to prove
// a configuration key absent before treating it as missing.
func TestSinglePoolConfigAbsenceProof(t *testing.T) {
	t.Run("corrupt holders", func(t *testing.T) {
		holdConfigHeal(t)
		z := configPools(t, 8)
		ctx := t.Context()
		const key = "config/edge/single-corrupt"
		func() {
			defer offlineDrives(z, 0, 0, 1, 2)()
			seedConfigCopy(t, z, 0, key, "rev1", UTCNow())
		}()
		wantConfig(t, z, key, "rev1")

		slot := -1
		restore := conditionalPutSwapDisks(z.serverPools[0], key, func(d StorageAPI) StorageAPI {
			slot++
			if slot == 3 || slot == 4 {
				return corruptConfigXL{StorageAPI: d, key: key}
			}
			return d
		})
		_, infoErr := z.GetObjectInfo(ctx, minioMetaBucket, key, ObjectOptions{})
		_, readErr := readConfig(ctx, z, key)
		restore()
		if !isErrReadQuorum(infoErr) || !isErrReadQuorum(readErr) {
			t.Fatalf("infoErr=%v, readErr=%v; want read quorum errors", infoErr, readErr)
		}
		wantConfig(t, z, key, "rev1")
	})

	t.Run("bucket metadata body read", func(t *testing.T) {
		holdConfigHeal(t)
		z := configPools(t, 5)
		ctx := t.Context()
		const bucket = "single-pool-versioning"
		key := pathJoin(bucketMetaPrefix, bucket, bucketMetadataFile)
		if err := z.MakeBucket(ctx, bucket, MakeBucketOptions{}); err != nil {
			t.Fatal(err)
		}
		func() {
			defer offlineDrives(z, 0, 0, 1)()
			if _, err := globalBucketMetadataSys.Update(ctx, bucket, bucketVersioningConfig, enabledBucketVersioningConfig); err != nil {
				t.Fatal(err)
			}
		}()

		slot := -1
		restore := conditionalPutSwapDisks(z.serverPools[0], key, func(d StorageAPI) StorageAPI {
			slot++
			if slot == 2 {
				return configBodyErr{StorageAPI: d, key: key, err: errFileCorrupt}
			}
			return d
		})
		tags := []byte(`<Tagging><TagSet><Tag><Key>env</Key><Value>prod</Value></Tag></TagSet></Tagging>`)
		_, err := globalBucketMetadataSys.Update(ctx, bucket, bucketTaggingConfig, tags)
		restore()
		if !isErrReadQuorum(err) {
			t.Fatalf("tag update err=%v, want read quorum error", err)
		}
		meta, err := loadBucketMetadata(ctx, z, bucket)
		if err != nil || !meta.Versioning() {
			t.Fatalf("stored versioning=%v, err=%v; want versioning preserved", meta.Versioning(), err)
		}
	})
}

// Deleting a configuration key with an unretired older copy on another pool
// deletes older copies at write quorum before removing the served copy, so an
// unavailable pool fails the delete with a write quorum error instead of
// resurrecting the stale copy when its drives return.
func TestConfigDeleteAcrossPools(t *testing.T) {
	holdConfigHeal(t)
	z := configPools(t, 4, 4)
	ctx := t.Context()
	const key = "config/edge/delete-across-pools"
	at := UTCNow().Add(-2 * time.Minute)
	seedConfigCopy(t, z, 1, key, "rev1", at)
	seedConfigCopy(t, z, 0, key, "rev2", at.Add(time.Minute))

	restore := offlineDrives(z, 1, 0, 1)
	if err := saveConfig(ctx, z, key, []byte("rev3")); err != nil {
		restore()
		t.Fatal(err)
	}
	if err := deleteConfig(ctx, z, key); !errors.Is(err, errErasureWriteQuorum) {
		restore()
		t.Fatalf("deleteConfig with stale pool below write quorum: err=%v, want errErasureWriteQuorum", err)
	}
	restore()

	// Pool 1 reconnected: rev3 on pool 0 must still win over unretired rev1.
	wantConfig(t, z, key, "rev3")

	if err := deleteConfig(ctx, z, key); err != nil {
		t.Fatalf("deleteConfig with all pools healthy: %v", err)
	}
	for i, store := range []objectIO{z, z.serverPools[0], z.serverPools[1]} {
		if got, err := readConfig(ctx, store, key); !errors.Is(err, errConfigNotFound) {
			t.Fatalf("store %d after delete: got %q, err=%v, want errConfigNotFound", i, got, err)
		}
	}

	// Idempotent delete succeeds while every pool reaches write quorum (3 of 4
	// online), and refuses when offline drives could still hold read quorum (2
	// of 4 online).
	func() {
		defer offlineDrives(z, 1, 0)()
		if err := deleteConfig(ctx, z, key); err != nil {
			t.Fatalf("idempotent deleteConfig at write quorum: %v", err)
		}
	}()
	func() {
		defer offlineDrives(z, 1, 0, 1)()
		if err := deleteConfig(ctx, z, key); !errors.Is(err, errErasureWriteQuorum) {
			t.Fatalf("deleteConfig below write quorum: err=%v, want errErasureWriteQuorum", err)
		}
	}()
}

func TestConfigExactDeletePreservesDescendants(t *testing.T) {
	holdConfigHeal(t)
	z := configPools(t, 4, 4)
	ctx := t.Context()
	const key = "config/delete-test/parent"
	// Exercise data parts as well as inline metadata.
	body := strings.Repeat("config data\n", 1<<16)
	seedConfigCopy(t, z, 0, key, body, UTCNow())
	disk := z.serverPools[0].getHashedSet(key).getDisks()[0]
	fi, err := disk.ReadVersion(ctx, "", minioMetaBucket, key, "", ReadOptions{})
	if err != nil || len(fi.Parts) != 1 || fi.DataDir == "" {
		t.Fatalf("expected a stored data part: parts=%d datadir=%q err=%v", len(fi.Parts), fi.DataDir, err)
	}
	part := pathJoin(key, fi.DataDir, fmt.Sprintf("part.%d", fi.Parts[0].Number))
	if _, err := disk.StatInfoFile(ctx, minioMetaBucket, part, false); err != nil {
		t.Fatal(err)
	}
	nested := pathJoin(key, fi.DataDir, "nested")
	seedConfigCopy(t, z, 0, nested, "nested", UTCNow())
	seedConfigCopy(t, z, 0, key+"/same-pool", "same", UTCNow())
	seedConfigCopy(t, z, 1, key+"/other-pool", "other", UTCNow())
	seedConfigCopy(t, z, 1, key+"-sibling", "sibling", UTCNow())
	wantConfig(t, z, key, body)
	for range 2 {
		if err := deleteConfig(ctx, z, key); err != nil {
			t.Fatal(err)
		}
		if _, err := readConfig(ctx, z, key); !errors.Is(err, errConfigNotFound) {
			t.Fatalf("deleted key: got %v, want missing", err)
		}
		wantConfig(t, z, key+"/same-pool", "same")
		wantConfig(t, z, nested, "nested")
		if _, err := disk.StatInfoFile(ctx, minioMetaBucket, part, false); !errors.Is(err, errPathNotFound) {
			t.Fatalf("deleted data part: got %v, want missing", err)
		}
		wantConfig(t, z, key+"/other-pool", "other")
		wantConfig(t, z, key+"-sibling", "sibling")
	}
	if _, err := z.DeleteObject(ctx, minioMetaBucket, key, ObjectOptions{DeletePrefix: true}); err != nil {
		t.Fatal(err)
	}
	for _, child := range []string{"/same-pool", "/other-pool"} {
		if _, err := readConfig(ctx, z, key+child); !errors.Is(err, errConfigNotFound) {
			t.Errorf("recursive delete of %s: got %v, want missing", child, err)
		}
	}
	wantConfig(t, z, key+"-sibling", "sibling")
}
