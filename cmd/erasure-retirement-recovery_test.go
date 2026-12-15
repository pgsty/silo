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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/bucket/versioning"
	"github.com/minio/minio/internal/config/storageclass"
	xhttp "github.com/minio/minio/internal/http"
)

func TestHealReplacesSharedInlineVersion(t *testing.T) {
	ctx := t.Context()
	r := newRestoreSafetyTest(t, 1, versioning.Suspended)
	set := r.z.serverPools[0].getHashedSet(r.object)
	disks, swap := installListingDiskSwitch(set)
	defer swap(disks)
	// Other suites exercise a zero inline threshold. Select the normal
	// configuration explicitly so this case always crosses that threshold.
	cfg, err := storageclass.LookupConfig(storageclass.DefaultKVS, len(disks))
	if err != nil {
		t.Fatal(err)
	}
	storageclass.ConfigLock.Lock()
	previous := globalStorageClass
	globalStorageClass = cfg
	storageclass.ConfigLock.Unlock()
	t.Cleanup(func() {
		storageclass.ConfigLock.Lock()
		globalStorageClass = previous
		storageclass.ConfigLock.Unlock()
	})
	inline := []byte("original")
	oi, err := r.z.PutObject(ctx, r.bucket, r.object, mustGetPutObjReader(t, bytes.NewReader(inline), int64(len(inline)), "", ""), ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	oi.metadataOnly, oi.versionOnly = true, true
	copied, err := r.z.CopyObject(ctx, r.bucket, r.object, r.bucket, r.object, oi, ObjectOptions{VersionID: nullVersionID}, ObjectOptions{Versioned: true})
	if err != nil {
		t.Fatal(err)
	}
	before, err := disks[0].ReadVersion(ctx, "", r.bucket, r.object, nullVersionID, ReadOptions{ReadData: true})
	if err != nil || !before.InlineData() {
		t.Fatalf("original inline version: %v", err)
	}
	history, err := disks[0].ReadVersion(ctx, "", r.bucket, r.object, copied.VersionID, ReadOptions{ReadData: true})
	if err != nil || history.DataDir != before.DataDir || copied.VersionID == "" {
		t.Fatalf("shared version: %+v, %v", history, err)
	}
	offline := slices.Clone(disks)
	offline[0] = nil
	swap(offline)
	body := bytes.Repeat([]byte("external replacement"), 32<<10)
	nullQuorumPut(t, r.z, r.bucket, r.object, body, ObjectOptions{})
	swap(disks)
	if _, err := r.z.HealObject(ctx, r.bucket, r.object, nullVersionID, madmin.HealOpts{ScanMode: madmin.HealDeepScan}); err != nil {
		t.Fatal(err)
	}
	got, err := disks[0].ReadVersion(ctx, "", r.bucket, r.object, nullVersionID, ReadOptions{ReadData: true})
	if err != nil || got.InlineData() || len(got.Data) != 0 || got.Size != int64(len(body)) {
		t.Fatalf("healed external version: inline=%t, size=%d, shard bytes=%d, err=%v", got.InlineData(), got.Size, len(got.Data), err)
	}
	for id, want := range map[string][]byte{nullVersionID: body, copied.VersionID: inline} {
		_, actual, err := r.read(id)
		if err != nil || !bytes.Equal(actual, want) {
			t.Fatalf("GET %q: %d bytes, %v", id, len(actual), err)
		}
	}
}

func TestFailedOverwriteDiscardsPrivateManifest(t *testing.T) {
	d, root, err := newXLStorageTestSetup(t)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := t.Context()
	const bucket, key = "test-bucket", "parent"
	if err := d.MakeVol(ctx, bucket); err != nil {
		t.Fatal(err)
	}
	old := newFileInfo(key, 2, 2)
	old.DataDir, old.Erasure.Index, old.ModTime = mustGetUUID(), 1, UTCNow()
	old.Size = 3
	old.AddObjectPart(1, "", 3, 3, old.ModTime, nil, nil)
	if err := d.WriteMetadata(ctx, "", bucket, key, old); err != nil {
		t.Fatal(err)
	}
	shard := pathJoin(key, old.DataDir, "part.1")
	if err := d.WriteAll(ctx, bucket, shard, []byte("old")); err != nil {
		t.Fatal(err)
	}
	next := old
	next.DataDir, next.Data = mustGetUUID(), []byte("new")
	next.SetInlineData()
	tx := mustGetUUID()
	staged := mustGetUUID()
	fail := &missingCommitMetaContext{Context: ctx, meta: filepath.Join(root, minioMetaTmpBucket, staged, xlStorageFormatFile)}
	_, err = d.storage.RenameData(fail, minioMetaTmpBucket, staged, next, bucket, key, RenameOptions{RetireID: tx})
	if !errors.Is(err, errCommitMetaMissing) || !fail.removed {
		t.Fatalf("commit: %v", err)
	}
	name, _ := rollbackFileName(tx)
	vol, backup := rollbackPath(bucket, pathJoin(key, old.DataDir), name)
	if _, err := d.ReadAll(ctx, vol, backup); !errors.Is(err, errFileNotFound) {
		t.Errorf("uncommitted backup: %v", err)
	}
	r := dataRetirement{Bucket: bucket, Object: key, ID: mustGetUUID()}
	res, err := d.RenameData(ctx, minioMetaTmpBucket, mustGetUUID(), next, bucket, key, RenameOptions{RetireID: r.ID})
	if err != nil {
		t.Fatal(err)
	}
	name, _ = rollbackFileName(r.ID)
	if err := r.retireIfUnused(ctx, d, res.OldDataDir, name); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReadAll(ctx, bucket, shard); !errors.Is(err, errFileNotFound) {
		t.Errorf("committed retry left old shard: %v", err)
	}
}

func TestPreviousCoordinatorHealCreatesNoPublicBackup(t *testing.T) {
	d, _, err := newXLStorageTestSetup(t)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := t.Context()
	const bucket, key = "test-bucket", "parent"
	if err := d.MakeVol(ctx, bucket); err != nil {
		t.Fatal(err)
	}
	old := newFileInfo(key, 2, 2)
	old.DataDir, old.Erasure.Index, old.ModTime = mustGetUUID(), 1, UTCNow()
	old.Size, old.Data = 3, []byte("old")
	old.SetInlineData()
	old.AddObjectPart(1, "", 3, 3, old.ModTime, nil, nil)
	if err := d.WriteMetadata(ctx, "", bucket, key, old); err != nil {
		t.Fatal(err)
	}
	next := old
	next.DataDir, next.Data = mustGetUUID(), []byte("new")
	next.SetHealing()
	res, err := d.RenameData(ctx, minioMetaTmpBucket, mustGetUUID(), next, bucket, key, RenameOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.ReadAll(ctx, bucket, pathJoin(key, old.DataDir, xlStorageFormatFileBackup))
	if res.OldDataDir != "" || !errors.Is(err, errFileNotFound) {
		t.Fatalf("old coordinator Heal returned %q, public backup: %v", res.OldDataDir, err)
	}
}

func TestDeepTieredObjectRetirement(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Darwin has a drive-relative path budget")
	}
	d, root, err := newXLStorageTestSetup(t)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := t.Context()
	const bucket = "test-bucket"
	if err := d.MakeVol(ctx, bucket); err != nil {
		t.Fatal(err)
	}
	n := 1010 - len(filepath.Join(root, bucket, xlStorageFormatFile)) - 1
	key := strings.TrimSuffix(strings.Repeat(strings.Repeat("d", 79)+"/", n/80)+strings.Repeat("k", n%80), "/")
	old := newFileInfo(key, 2, 2)
	old.DataDir, old.Erasure.Index, old.ModTime = mustGetUUID(), 1, UTCNow()
	old.TransitionStatus, old.TransitionTier, old.TransitionedObjName = "complete", "WARM", "remote"
	old.Size = 3
	old.AddObjectPart(1, "", 3, 3, old.ModTime, nil, nil)
	if err := d.WriteMetadata(ctx, "", bucket, key, old); err != nil {
		t.Fatal(err)
	}
	next := newFileInfo(key, 2, 2)
	next.DataDir, next.Erasure.Index, next.ModTime = mustGetUUID(), 1, UTCNow()
	next.Data, next.Size = []byte("new"), 3
	next.SetInlineData()
	next.AddObjectPart(1, "", 3, 3, next.ModTime, nil, nil)
	r := dataRetirement{Bucket: bucket, Object: key, ID: mustGetUUID()}
	next.SetTierFreeVersionID(r.ID)
	res, err := d.RenameData(ctx, minioMetaTmpBucket, mustGetUUID(), next, bucket, key, RenameOptions{RetireID: r.ID})
	if err != nil || res.OldDataDir != old.DataDir {
		t.Fatalf("replace: %q, %v", res.OldDataDir, err)
	}
	name, _ := rollbackFileName(r.ID)
	vol, backup := rollbackPath(bucket, pathJoin(key, old.DataDir), name)
	if err := r.retireIfUnused(ctx, d, old.DataDir, name); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReadAll(ctx, vol, backup); !errors.Is(err, errFileNotFound) {
		t.Fatalf("private manifest: %v", err)
	}
	// Deleting a deep transitioned object must also succeed via single and bulk
	// DeleteVersion when its data directory was never created.
	for _, op := range []string{"delete", "bulk-delete"} {
		t.Run(op, func(t *testing.T) {
			if err := d.WriteMetadata(ctx, "", bucket, key, old); err != nil {
				t.Fatal(err)
			}
			del := FileInfo{}
			del.SetTierFreeVersionID(mustGetUUID())
			var derr error
			if op == "delete" {
				derr = d.DeleteVersion(ctx, bucket, key, del, false, DeleteOptions{})
			} else {
				derr = d.DeleteVersions(ctx, bucket, []FileInfoVersions{{Name: key, Versions: []FileInfo{del}}}, DeleteOptions{})[0]
			}
			if derr != nil {
				t.Fatalf("deep transitioned %s: %v", op, derr)
			}
		})
	}
}

func TestTransitionedVersionPreservesFileAtDataDir(t *testing.T) {
	d, _, err := newXLStorageTestSetup(t)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := t.Context()
	const bucket, key = "test-bucket", "parent"
	if err := d.MakeVol(ctx, bucket); err != nil {
		t.Fatal(err)
	}
	fi := newFileInfo(key, 2, 2)
	fi.VersionID, fi.DataDir, fi.Erasure.Index, fi.ModTime = mustGetUUID(), mustGetUUID(), 1, UTCNow()
	fi.Size, fi.TransitionStatus, fi.TransitionTier, fi.TransitionedObjName = 5, "complete", "WARM", "remote"
	fi.AddObjectPart(1, "", fi.Size, fi.Size, fi.ModTime, nil, nil)
	if err := d.WriteMetadata(ctx, "", bucket, key, fi); err != nil {
		t.Fatal(err)
	}
	path := pathJoin(key, fi.DataDir)
	if err := d.WriteAll(ctx, bucket, path, []byte("keep")); err != nil {
		t.Fatal(err)
	}
	del := FileInfo{VersionID: fi.VersionID}
	del.SetTierFreeVersionID(mustGetUUID())
	if err := d.DeleteVersion(ctx, bucket, key, del, false, DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReadVersion(ctx, "", bucket, key, fi.VersionID, ReadOptions{}); !errors.Is(err, errFileVersionNotFound) {
		t.Fatalf("deleted parent: %v", err)
	}
	if got, err := d.ReadAll(ctx, bucket, path); err != nil || string(got) != "keep" {
		t.Fatalf("file at data directory: %q, %v", got, err)
	}
}

// RenameData publishes the entire staged directory. On Darwin its shard can
// exist even if a subsequent lookup by absolute pathname is too long.
func TestPublishedShardsAtDarwinPathBoundary(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Darwin path budget")
	}
	for _, tc := range []struct {
		op     string
		length int
	}{{"transition", 1013}, {"delete", 1015}, {"transition-with-child", 1015}} {
		t.Run(tc.op, func(t *testing.T) {
			d, drive, err := newXLStorageTestSetup(t)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			ctx := t.Context()
			const bucket = "cache-boundary"
			if err := d.MakeVol(ctx, bucket); err != nil {
				t.Fatal(err)
			}
			fi := newFileInfo("", 2, 2)
			fi.DataDir, fi.ModTime, fi.Erasure.Index = mustGetUUID(), UTCNow(), 1
			n := tc.length - len(filepath.Join(drive, bucket, fi.DataDir)) - 1
			key := strings.TrimSuffix(strings.Repeat(strings.Repeat("d", 79)+"/", n/80)+strings.Repeat("k", n%80), "/")
			fi.Name, fi.Size = key, 5
			fi.AddObjectPart(1, "", fi.Size, fi.Size, fi.ModTime, nil, nil)
			stage := mustGetUUID()
			if err := d.WriteAll(ctx, minioMetaTmpBucket, pathJoin(stage, fi.DataDir, "part.1"), []byte("shard")); err != nil {
				t.Fatal(err)
			}
			if _, err := d.RenameData(ctx, minioMetaTmpBucket, stage, fi, bucket, key, RenameOptions{RetireID: mustGetUUID()}); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(filepath.Join(drive, bucket, key, fi.DataDir))
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			if got, err := root.ReadFile("part.1"); err != nil || string(got) != "shard" {
				t.Fatalf("published shard: %q, %v", got, err)
			}
			if tc.op == "transition-with-child" {
				if err := root.WriteFile(xlStorageFormatFileV1, getXLMetaBytes(1), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			del := FileInfo{}
			if tc.op != "delete" {
				del = FileInfo{TransitionStatus: "complete", TransitionTier: "WARM", TransitionedObjName: "remote"}
			}
			if err := d.DeleteVersion(ctx, bucket, key, del, false, DeleteOptions{}); err != nil {
				t.Fatal(err)
			}
			parent, err := d.ReadVersion(ctx, "", bucket, key, "", ReadOptions{})
			if tc.op == "delete" {
				if !errors.Is(err, errFileNotFound) {
					t.Fatalf("deleted parent: %v", err)
				}
			} else if err != nil || parent.TransitionStatus != "complete" {
				t.Fatalf("parent transition: %q, %v", parent.TransitionStatus, err)
			}
			got, err := root.ReadFile("part.1")
			if tc.op == "transition-with-child" {
				if err != nil || string(got) != "shard" {
					t.Fatalf("independent child shard: %q, %v", got, err)
				}
			} else if !os.IsNotExist(err) {
				t.Fatalf("retired shard is still accessible: %q, %v", got, err)
			}
		})
	}
}

// Failure before applying a bind and loss of the reply after applying it have
// different on-disk evidence. Neither permits taking over a later fixed backup.
type retirementBindFault struct {
	StorageAPI
	calls             atomic.Int32
	after, persistent bool
}

func (d *retirementBindFault) RenameFile(ctx context.Context, sv, sp, dv, dp string) error {
	if dv == rollbackVolume && (d.calls.Add(1) == 1 || d.persistent) {
		if d.after {
			if err := d.StorageAPI.RenameFile(ctx, sv, sp, dv, dp); err != nil {
				return err
			}
		}
		return errFaultyDisk
	}
	return d.StorageAPI.RenameFile(ctx, sv, sp, dv, dp)
}

// A client can disconnect after the write quorum. Its publishing lock is
// still held until the caller unlocks or the distributed lease is lost.
func TestLegacyBackupBindingFollowsWriteLock(t *testing.T) {
	d, _, err := newXLStorageTestSetup(t)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	const bucket = "binding"
	if err := d.MakeVol(t.Context(), bucket); err != nil {
		t.Fatal(err)
	}
	locks := newNSLock(false)
	for _, released := range []bool{false, true} {
		t.Run(fmt.Sprintf("released=%t", released), func(t *testing.T) {
			ctx, disconnect := context.WithCancel(t.Context())
			defer disconnect()
			key, dir := "parent", mustGetUUID()
			path := pathJoin(key, dir)
			fixed := pathJoin(path, xlStorageFormatFileBackup)
			name, _ := rollbackFileName(mustGetUUID())
			vol, private := rollbackPath(bucket, path, name)
			if err := d.WriteAll(ctx, bucket, fixed, []byte("original")); err != nil {
				t.Fatal(err)
			}
			lock := locks.NewNSLock(nil, bucket, key)
			held, err := lock.GetLock(ctx, globalOperationTimeout)
			if err != nil {
				t.Fatal(err)
			}
			disconnect()
			if released {
				lock.Unlock(held)
				if err := d.WriteAll(t.Context(), bucket, fixed, []byte("successor")); err != nil {
					t.Fatal(err)
				}
			} else {
				defer lock.Unlock(held)
			}
			bound := bindLegacyBackup(held.Context(), d, bucket, path, name)
			if released {
				got, err := d.ReadAll(t.Context(), bucket, fixed)
				if bound || err != nil || string(got) != "successor" {
					t.Fatalf("released lock took successor backup: bound=%t, fixed=%q, err=%v", bound, got, err)
				}
				return
			}
			got, err := d.ReadAll(t.Context(), vol, private)
			if !bound || err != nil || string(got) != "original" {
				t.Fatalf("live lock lost original backup after disconnect: bound=%t, private=%q, err=%v", bound, got, err)
			}
		})
	}
}

func retirementRecords(t *testing.T, disks []StorageAPI) []dataRetirement {
	t.Helper()
	var records []dataRetirement
	for _, d := range disks {
		items, err := d.ListDir(t.Context(), "", minioMetaBucket, dataRetirementDir, -1)
		if err != nil && !errors.Is(err, errFileNotFound) {
			t.Fatal(err)
		}
		for _, name := range items {
			buf, err := d.ReadAll(t.Context(), minioMetaBucket, pathJoin(dataRetirementDir, name))
			if err != nil {
				t.Fatal(err)
			}
			var r dataRetirement
			if err := json.Unmarshal(buf, &r); err != nil {
				t.Fatal(err)
			}
			records = append(records, r)
		}
	}
	return records
}

func TestRetirementWithMissingReplies(t *testing.T) {
	for _, mode := range []string{"before-bind", "after-bind", "unavailable-bind", "lost-publish", "divergent-publish"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			z, bucket, router := nullQuorumBackend(t)
			const key = "parent"
			er := z.serverPools[0].getHashedSet(key)
			disks, swap := installListingDiskSwitch(er)
			defer swap(disks)
			nullQuorumPut(t, z, bucket, key, bytes.Repeat([]byte("old"), 1<<20), ObjectOptions{})
			old, err := disks[0].ReadVersion(ctx, "", bucket, key, "", ReadOptions{})
			if err != nil {
				t.Fatal(err)
			}
			child := pathJoin(key, old.DataDir, "child")
			nullQuorumPut(t, z, bucket, child, []byte("untouched"), ObjectOptions{})
			driveDir := old.DataDir
			if mode == "divergent-publish" {
				local := old
				local.DataDir = mustGetUUID()
				if err := disks[0].RenameFile(ctx, bucket, pathJoin(key, old.DataDir, "part.1"), bucket, pathJoin(key, local.DataDir, "part.1")); err != nil {
					t.Fatal(err)
				}
				if err := disks[0].WriteMetadata(ctx, "", bucket, key, local); err != nil {
					t.Fatal(err)
				}
				driveDir = local.DataDir
			}
			faulty := slices.Clone(disks)
			count := 9
			if mode == "lost-publish" || mode == "divergent-publish" {
				count = 1
			}
			f := &restoreTwoPhaseFaults{}
			f.rename.Store("apply-fail")
			for i := range count {
				if mode == "lost-publish" || mode == "divergent-publish" {
					faulty[i] = restoreTwoPhaseDisk{StorageAPI: disks[i], bucket: bucket, object: key, f: f}
				} else {
					faulty[i] = &retirementBindFault{StorageAPI: retirementFaultDisk{disks[i], true}, after: mode == "after-bind", persistent: mode == "unavailable-bind"}
				}
			}
			swap(faulty)
			nullQuorumPut(t, z, bucket, key, []byte("new"), ObjectOptions{})
			swap(disks)
			for _, d := range disks {
				er.retryRetirements(ctx, z, d)
			}
			records := retirementRecords(t, disks)
			if mode == "unavailable-bind" {
				if len(records) != 1 || len(records[0].Targets) != count {
					t.Fatalf("unbound decisions lost: %+v", records)
				}
				for i := range count {
					if _, err := disks[i].ReadAll(ctx, bucket, pathJoin(key, old.DataDir, xlStorageFormatFileBackup)); err != nil {
						t.Fatalf("unproven backup on drive %d: %v", i, err)
					}
				}
				// A delayed bind can still publish its private file after both
				// RenameFile calls timed out. Age and an earlier negative stat
				// cannot prove the endpoint has finished.
				stale := time.Now().Add(-24 * time.Hour)
				for _, d := range disks {
					items, err := d.ListDir(ctx, "", minioMetaBucket, dataRetirementDir, -1)
					if err != nil && !errors.Is(err, errFileNotFound) {
						t.Fatal(err)
					}
					for _, item := range items {
						path := filepath.Join(d.Endpoint().Path, minioMetaBucket, dataRetirementDir, item)
						if err := os.Chtimes(path, stale, stale); err != nil {
							t.Fatal(err)
						}
					}
				}
				for _, d := range disks {
					er.retryRetirements(ctx, z, d)
				}
				name, _ := rollbackFileName(records[0].ID)
				vol, private := rollbackPath(bucket, pathJoin(key, old.DataDir), name)
				fixed := pathJoin(key, old.DataDir, xlStorageFormatFileBackup)
				if err := disks[0].RenameFile(ctx, bucket, fixed, vol, private); err != nil {
					t.Fatal(err)
				}
				for _, d := range disks {
					er.retryRetirements(ctx, z, d)
				}
				if _, err := disks[0].ReadAll(ctx, vol, private); !errors.Is(err, errFileNotFound) {
					t.Fatalf("delayed private backup never retired: %v", err)
				}
				if _, err := disks[0].ReadAll(ctx, bucket, pathJoin(key, old.DataDir, "part.1")); !errors.Is(err, errFileNotFound) {
					t.Fatalf("delayed old shard never retired: %v", err)
				}
				if got := retirementRecords(t, disks); len(got) != 1 || len(got[0].Targets) != count-1 {
					t.Fatalf("unproved bindings lost: %+v", got)
				}
				for i := 1; i < count; i++ {
					if _, err := disks[i].ReadAll(ctx, bucket, fixed); err != nil {
						t.Fatalf("fixed backup on drive %d: %v", i, err)
					}
				}
				return
			}
			if len(records) != 0 {
				t.Fatalf("pending decisions: %+v", records)
			}
			for i, d := range disks {
				dir := old.DataDir
				if i == 0 {
					dir = driveDir
				}
				if _, err := d.ReadAll(ctx, bucket, pathJoin(key, dir, "part.1")); !errors.Is(err, errFileNotFound) {
					t.Fatalf("old shard: %v", err)
				}
			}
			if _, err := z.DeleteObject(ctx, bucket, key, ObjectOptions{}); err != nil {
				t.Fatal(err)
			}
			get := nullQuorumRequest(t, router, http.MethodGet, makeTestTargetURL("", bucket, child, nil))
			if get.Code != 200 || get.Body.String() != "untouched" {
				t.Fatalf("child GET: %d %q", get.Code, get.Body.String())
			}
			if _, err := z.DeleteObject(ctx, bucket, child, ObjectOptions{}); err != nil {
				t.Fatal(err)
			}
			list, err := z.ListObjectsV2(ctx, bucket, "", "", "/", 100, false, "")
			if err != nil || len(list.Prefixes)+len(list.Objects) != 0 {
				t.Fatalf("LIST after deletes: %+v, %v", list, err)
			}
		})
	}
}

// Pause at the next storage cancellation check after the first actual unlink.
// This makes a slow drive and publication of a later version deterministic.
type pausedPartDelete struct {
	context.Context
	part             string
	once             sync.Once
	entered, release chan struct{}
}

func (c *pausedPartDelete) Err() error {
	if _, err := os.Stat(c.part); errors.Is(err, os.ErrNotExist) {
		c.once.Do(func() { close(c.entered); <-c.release })
	}
	return c.Context.Err()
}

func TestInterruptedMultipartDeletionPreservesNewVersion(t *testing.T) {
	for _, mode := range []string{"last", "history", "batch", "disconnected-peer"} {
		t.Run(mode, func(t *testing.T) {
			d, root, err := newXLStorageTestSetup(t)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			ctx := t.Context()
			const bucket, key = "test-bucket", "parent"
			if err := d.MakeVol(ctx, bucket); err != nil {
				t.Fatal(err)
			}
			fi := newFileInfo(key, 2, 2)
			fi.DataDir, fi.VersionID, fi.Erasure.Index, fi.ModTime = mustGetUUID(), mustGetUUID(), 1, UTCNow()
			fi.Size = 2
			for n := 1; n <= 2; n++ {
				fi.AddObjectPart(n, "", 1, 1, fi.ModTime, nil, nil)
				if err := d.WriteAll(ctx, bucket, pathJoin(key, fi.DataDir, fmt.Sprintf("part.%d", n)), []byte("x")); err != nil {
					t.Fatal(err)
				}
			}
			if err := d.WriteMetadata(ctx, "", bucket, key, fi); err != nil {
				t.Fatal(err)
			}
			newVersion := fi
			newVersion.Parts = nil
			newVersion.Data, newVersion.Size = []byte("successor"), 9
			newVersion.SetInlineData()
			newVersion.AddObjectPart(1, "", 9, 9, newVersion.ModTime, nil, nil)
			if mode == "history" {
				newVersion.VersionID, newVersion.DataDir = mustGetUUID(), mustGetUUID()
				if err := d.WriteMetadata(ctx, "", bucket, key, newVersion); err != nil {
					t.Fatal(err)
				}
			}
			newVersion.VersionID, newVersion.DataDir = mustGetUUID(), mustGetUUID()
			op, cancel := context.WithCancel(ctx)
			defer cancel()
			pause := &pausedPartDelete{Context: op, part: filepath.Join(root, bucket, key, fi.DataDir, "part.1"), entered: make(chan struct{}), release: make(chan struct{})}
			done := make(chan error, 1)
			go func() {
				if mode == "batch" {
					done <- d.storage.deleteVersions(pause, bucket, key, fi)
					return
				}
				done <- d.storage.DeleteVersion(pause, bucket, key, fi, false, DeleteOptions{})
			}()
			select {
			case <-pause.entered:
			case err := <-done:
				t.Fatalf("delete published before observing cancellation: %v", err)
			case <-time.After(5 * time.Second):
				close(pause.release)
				t.Fatal("delete did not reach the first shard")
			}
			if mode != "disconnected-peer" {
				cancel()
			}
			// Inject the on-disk change below the per-key guard. A regular
			// writer now waits for the paused delete to leave this path.
			err = d.storage.writeMetadata(ctx, "", bucket, key, newVersion)
			close(pause.release)
			if err != nil {
				t.Fatal(err)
			}
			if err = <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("interrupted delete: %v", err)
			}
			got, err := d.ReadVersion(ctx, "", bucket, key, newVersion.VersionID, ReadOptions{ReadData: true})
			if err != nil || !bytes.Equal(got.Data, newVersion.Data) {
				t.Fatalf("new version after timed-out delete: %q, %v", got.Data, err)
			}
			if _, err := d.ReadAll(ctx, bucket, pathJoin(key, fi.DataDir, "part.2")); mode != "disconnected-peer" && err != nil {
				t.Fatalf("delete continued after cancellation: %v", err)
			}
		})
	}
}

func TestHealSharedDirectoryInlineAlias(t *testing.T) {
	for _, absent := range []bool{false, true} {
		t.Run(fmt.Sprintf("absent-target=%t", absent), func(t *testing.T) {
			d, _, err := newXLStorageTestSetup(t)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			ctx := t.Context()
			const bucket, key = "test-bucket", "parent"
			if err := d.MakeVol(ctx, bucket); err != nil {
				t.Fatal(err)
			}
			old := newFileInfo(key, 2, 2)
			old.DataDir, old.Erasure.Index, old.ModTime = mustGetUUID(), 1, UTCNow()
			old.VersionID = mustGetUUID()
			old.Data, old.Size = []byte("shared inline"), 13
			old.AddObjectPart(1, "", 13, 13, old.ModTime, nil, nil)
			var xl xlMetaV2
			if !absent {
				if err := xl.AddVersion(old); err != nil {
					t.Fatal(err)
				}
			}
			history := old
			history.VersionID = ""
			if err := xl.AddVersion(history); err != nil {
				t.Fatal(err)
			}
			private := old
			private.VersionID, private.Data = mustGetUUID(), []byte("private bytes")
			if err := xl.AddVersion(private); err != nil {
				t.Fatal(err)
			}
			// Older metadata stored a single value for shared versions under DataDir.
			xl.data.remove(old.VersionID, nullVersionID)
			xl.data.replace(old.DataDir, old.Data)
			buf, err := xl.AppendTo(nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := d.WriteAll(ctx, bucket, pathJoin(key, xlStorageFormatFile), buf); err != nil {
				t.Fatal(err)
			}
			next := old
			next.Data = nil
			next.Size = 1 << 20
			next.Parts = nil
			next.AddObjectPart(1, "", next.Size, next.Size, next.ModTime, nil, nil)
			next.SetHealing()
			stage := mustGetUUID()
			if err := d.WriteAll(ctx, minioMetaTmpBucket, pathJoin(stage, next.DataDir, "part.1"), []byte("external shard")); err != nil {
				t.Fatal(err)
			}
			if _, err := d.RenameData(ctx, minioMetaTmpBucket, stage, next, bucket, key, RenameOptions{}); err != nil {
				t.Fatal(err)
			}
			raw, err := d.ReadXL(ctx, bucket, key, true)
			if err != nil {
				t.Fatal(err)
			}
			if err = xl.Load(raw.Buf); err != nil {
				t.Fatal(err)
			}
			if xl.data.find(old.DataDir) != nil || xl.data.find(old.VersionID) != nil || !bytes.Equal(xl.data.find(nullVersionID), old.Data) {
				t.Fatal("replacement or sibling resolves the wrong inline value")
			}
			if got := xl.data.find(private.VersionID); !bytes.Equal(got, private.Data) {
				t.Fatalf("overwrote version-specific inline data: %q", got)
			}
		})
	}
}

func TestDeleteVersionRPCUsesCallerDeadline(t *testing.T) {
	d := newStorageRESTHTTPServerClient(t)
	ctx := t.Context()
	const bucket, key = "foo", "version"
	fi := newFileInfo(key, 2, 2)
	fi.DataDir, fi.VersionID, fi.Erasure.Index, fi.ModTime = mustGetUUID(), mustGetUUID(), 1, UTCNow()
	fi.Data, fi.Size = []byte("still here"), 10
	fi.SetInlineData()
	fi.AddObjectPart(1, "", fi.Size, fi.Size, fi.ModTime, nil, nil)
	if err := d.WriteMetadata(ctx, "", bucket, key, fi); err != nil {
		t.Fatal(err)
	}
	_, err := storageDeleteVersionRPC.Call(ctx, d.gridConn, &DeleteVersionHandlerParams{DiskID: *d.diskID.Load(), Volume: bucket, FilePath: key, FI: fi, Opts: DeleteOptions{Timeout: -time.Second}})
	if err == nil {
		t.Fatal("drive accepted a delete after its caller's deadline")
	}
	got, err := d.ReadVersion(ctx, "", bucket, key, fi.VersionID, ReadOptions{ReadData: true})
	if err != nil || !bytes.Equal(got.Data, fi.Data) {
		t.Fatalf("version after expired RPC: %q, %v", got.Data, err)
	}
	// Expired relative timeout must also reject remote post-commit retirement,
	// while a positive relative timeout succeeds without relying on wall clocks.
	tx := mustGetUUID()
	name, _ := rollbackFileName(tx)
	vol, bkp := rollbackPath(bucket, pathJoin(key, fi.DataDir), name)
	raw, err := d.ReadXL(ctx, bucket, key, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.WriteAll(ctx, vol, bkp, raw.Buf); err != nil {
		t.Fatal(err)
	}
	_, err = storageDeleteFileRPC.Call(ctx, d.gridConn, &DeleteFileHandlerParams{
		DiskID:   *d.diskID.Load(),
		Volume:   bucket,
		FilePath: retainSlash(pathJoin(key, fi.DataDir)),
		Opts:     DeleteOptions{OldDataDir: fi.DataDir, RetireID: tx, Timeout: -time.Second},
	})
	if err == nil {
		t.Fatal("drive accepted a retirement after its caller's deadline")
	}
	if _, err := d.ReadAll(ctx, vol, bkp); err != nil {
		t.Fatalf("backup removed by expired retirement RPC: %v", err)
	}
	_, err = storageDeleteFileRPC.Call(ctx, d.gridConn, &DeleteFileHandlerParams{
		DiskID:   *d.diskID.Load(),
		Volume:   bucket,
		FilePath: retainSlash(pathJoin(key, fi.DataDir)),
		Opts:     DeleteOptions{OldDataDir: fi.DataDir, RetireID: tx, Timeout: 5 * time.Second},
	})
	if err != nil {
		t.Fatalf("positive relative timeout retirement RPC failed: %v", err)
	}
	if _, err := d.ReadAll(ctx, vol, bkp); !errors.Is(err, errFileNotFound) {
		t.Fatalf("backup left after valid retirement RPC: %v", err)
	}
}

func TestRetirementJournalDropsCompletedEndpoints(t *testing.T) {
	z, bucket, _ := nullQuorumBackend(t)
	ctx := t.Context()
	const key = "parent"
	er := z.serverPools[0].getHashedSet(key)
	disks, swap := installListingDiskSwitch(er)
	defer swap(disks)
	stage := newFileInfo(key, 2, 2)
	stage.DataDir, stage.Erasure.Index, stage.ModTime = mustGetUUID(), 1, UTCNow()
	stage.Size = 1
	stage.AddObjectPart(1, "", 1, 1, stage.ModTime, nil, nil)
	_, manifest, err := fileInfoRevision(stage)
	if err != nil {
		t.Fatal(err)
	}
	r := dataRetirement{Bucket: bucket, Object: key, ID: stage.DataDir, StageManifest: manifest}
	for _, d := range disks[:2] {
		if err := d.WriteAll(ctx, bucket, pathJoin(key, stage.DataDir, "part.1"), []byte("x")); err != nil {
			t.Fatal(err)
		}
		r.addTarget(d, retireTarget{Dir: stage.DataDir})
	}
	if err := r.persist(ctx, disks); err != nil {
		t.Fatal(err)
	}
	offline := slices.Clone(disks)
	offline[1] = nil
	swap(offline)
	for range 2 {
		for _, d := range disks {
			er.retryRetirements(ctx, z, d)
		}
		records := retirementRecords(t, disks)
		if len(records) != 1 || len(records[0].Targets) != 1 || records[0].Targets[disks[1].Endpoint().String()].Dir != stage.DataDir {
			t.Fatalf("pending endpoints after partial replay: %+v", records)
		}
	}
	swap(disks)
	for _, d := range disks {
		er.retryRetirements(ctx, z, d)
	}
	if len(retirementRecords(t, disks)) != 0 {
		t.Fatal("journal did not drain")
	}
}

// An inline parent owns no part files. A physical XLv1 child can own a file
// named part.1 inside that parent's old UUID, even on an old-format drive.
func TestInlineRetirementPreservesLegacyChildShard(t *testing.T) {
	for _, mode := range []string{"lost-reply", "previous-coordinator", "delete", "bulk-delete", "tagged-directory-alias", "expire-legacy", "expire-migrated"} {
		t.Run(mode, func(t *testing.T) {
			d, _, err := newXLStorageTestSetup(t)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			ctx := t.Context()
			const bucket, key = "test-bucket", "parent"
			if err := d.MakeVol(ctx, bucket); err != nil {
				t.Fatal(err)
			}
			fi := newFileInfo(key, 2, 2)
			fi.DataDir, fi.Erasure.Index, fi.ModTime = mustGetUUID(), 1, UTCNow()
			fi.Data, fi.Size = []byte("old"), 3
			fi.AddObjectPart(1, "", 3, 3, fi.ModTime, nil, nil)
			// Historical inline values need no inline header. A completed
			// restore also permits a separately stored disk cache.
			if mode == "expire-legacy" || mode == "expire-migrated" {
				fi.TransitionStatus = "complete"
				fi.Metadata = map[string]string{xhttp.AmzRestore: completedRestoreObj(UTCNow().Add(-time.Hour)).String()}
				fi.SetInlineData()
			}
			var meta xlMetaV2
			if err := meta.AddVersion(fi); err != nil {
				t.Fatal(err)
			}
			if (mode == "tagged-directory-alias" || mode == "bulk-delete") && !meta.data.rename(nullVersionID, fi.DataDir) {
				t.Fatal("missing inline value for the legacy directory alias")
			}
			buf, err := meta.AppendTo(nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := d.WriteAll(ctx, bucket, pathJoin(key, xlStorageFormatFile), buf); err != nil {
				t.Fatal(err)
			}
			child := pathJoin(key, fi.DataDir)
			childMeta := xlStorageFormatFileV1
			if mode == "expire-migrated" {
				childMeta = xlStorageFormatFile
			}
			if err := d.WriteAll(ctx, bucket, pathJoin(child, childMeta), getXLMetaBytes(1)); err != nil {
				t.Fatal(err)
			}
			if err := d.WriteAll(ctx, bucket, pathJoin(child, "part.1"), []byte("child shard")); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "delete":
				err = d.DeleteVersion(ctx, bucket, key, fi, false, DeleteOptions{})
			case "expire-legacy", "expire-migrated":
				err = d.DeleteVersion(ctx, bucket, key, FileInfo{ExpireRestored: true}, false, DeleteOptions{})
			case "bulk-delete":
				err = d.DeleteVersions(ctx, bucket, []FileInfoVersions{{Name: key, Versions: []FileInfo{fi}}}, DeleteOptions{})[0]
			default:
				next := fi
				next.DataDir, next.Data = mustGetUUID(), []byte("new")
				next.SetInlineData()
				tx := mustGetUUID()
				if mode == "previous-coordinator" {
					tx = ""
				}
				var resp RenameDataResp
				resp, err = d.RenameData(ctx, minioMetaTmpBucket, mustGetUUID(), next, bucket, key, RenameOptions{RetireID: tx})
				if err != nil {
					t.Fatal(err)
				}
				switch mode {
				case "previous-coordinator":
					err = d.Delete(ctx, bucket, child, DeleteOptions{Recursive: true})
				case "tagged-directory-alias":
					if resp.RetireMode != retireBackupOnly {
						t.Fatalf("inline receipt authorized deleting external parts: %+v", resp)
					}
					name, _ := rollbackFileName(tx)
					volume, backup := rollbackPath(bucket, child, name)
					err = d.Delete(ctx, volume, backup, DeleteOptions{})
				default:
					r := dataRetirement{Bucket: bucket, Object: key, ID: tx}
					name, _ := rollbackFileName(tx)
					err = r.retireIfUnused(ctx, d, fi.DataDir, name)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if mode == "expire-legacy" || mode == "expire-migrated" {
				raw, err := d.ReadXL(ctx, bucket, key, true)
				if err != nil {
					t.Fatal(err)
				}
				expired, err := getFileInfo(raw.Buf, bucket, key, fi.VersionID, fileInfoOpts{Data: true})
				if err != nil || len(expired.Data) != 0 || expired.Metadata[xhttp.AmzRestore] != "" || expired.TransitionStatus != "complete" {
					t.Fatalf("parent cache after expiry: bytes=%d, status=%q, err=%v", len(expired.Data), expired.TransitionStatus, err)
				}
			}
			if got, err := d.ReadAll(ctx, bucket, pathJoin(child, "part.1")); err != nil || string(got) != "child shard" {
				t.Fatalf("XLv1 child shard: %q, %v", got, err)
			}
		})
	}
}

// Transitioning an inline parent clears its inline flag and inline map entry.
// Deleting or overwriting the transitioned parent must still preserve an
// independent XLv1/migrated child whose part.1 lives at the parent's UUID.
func TestTransitionedInlineParentPreservesLegacyChildShard(t *testing.T) {
	for _, mode := range []string{"delete", "bulk-delete", "overwrite", "lost-reply", "previous-coordinator"} {
		t.Run(mode, func(t *testing.T) {
			d, _, err := newXLStorageTestSetup(t)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			ctx := t.Context()
			const bucket, key = "test-bucket", "parent"
			if err := d.MakeVol(ctx, bucket); err != nil {
				t.Fatal(err)
			}
			fi := newFileInfo(key, 2, 2)
			fi.DataDir, fi.Erasure.Index, fi.ModTime = mustGetUUID(), 1, UTCNow()
			fi.Data, fi.Size = []byte("old"), 3
			fi.SetInlineData()
			fi.AddObjectPart(1, "", fi.Size, fi.Size, fi.ModTime, nil, nil)
			if err := d.WriteMetadata(ctx, "", bucket, key, fi); err != nil {
				t.Fatal(err)
			}
			child := pathJoin(key, fi.DataDir)
			if err := d.WriteAll(ctx, bucket, pathJoin(child, xlStorageFormatFileV1), getXLMetaBytes(1)); err != nil {
				t.Fatal(err)
			}
			if err := d.WriteAll(ctx, bucket, pathJoin(child, "part.1"), []byte("child shard")); err != nil {
				t.Fatal(err)
			}
			tr := FileInfo{
				TransitionStatus:    "complete",
				TransitionTier:      "WARM",
				TransitionedObjName: "remote-parent",
			}
			if err := d.DeleteVersion(ctx, bucket, key, tr, false, DeleteOptions{}); err != nil {
				t.Fatal(err)
			}
			del := FileInfo{}
			del.SetTierFreeVersionID(mustGetUUID())
			switch mode {
			case "delete":
				err = d.DeleteVersion(ctx, bucket, key, del, false, DeleteOptions{})
			case "bulk-delete":
				err = d.DeleteVersions(ctx, bucket, []FileInfoVersions{{Name: key, Versions: []FileInfo{del}}}, DeleteOptions{})[0]
			default:
				next := newFileInfo(key, 2, 2)
				next.DataDir, next.Erasure.Index, next.ModTime = mustGetUUID(), 1, UTCNow()
				next.Data, next.Size = []byte("new"), 3
				next.SetInlineData()
				next.AddObjectPart(1, "", next.Size, next.Size, next.ModTime, nil, nil)
				tx := mustGetUUID()
				next.SetTierFreeVersionID(tx)
				renameTx := tx
				if mode == "previous-coordinator" {
					renameTx = ""
				}
				resp, rerr := d.RenameData(ctx, minioMetaTmpBucket, mustGetUUID(), next, bucket, key, RenameOptions{RetireID: renameTx})
				if rerr != nil {
					t.Fatal(rerr)
				}
				switch mode {
				case "overwrite":
					err = d.Delete(ctx, bucket, retainSlash(child), DeleteOptions{OldDataDir: resp.OldDataDir, RetireID: tx})
				case "lost-reply":
					r := dataRetirement{Bucket: bucket, Object: key, ID: tx}
					name, _ := rollbackFileName(tx)
					err = r.retireIfUnused(ctx, d, fi.DataDir, name)
				case "previous-coordinator":
					err = d.Delete(ctx, bucket, child, DeleteOptions{Recursive: true})
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, err := d.ReadAll(ctx, bucket, pathJoin(child, "part.1")); err != nil || string(got) != "child shard" {
				t.Fatalf("XLv1 child shard after %s: %q, %v", mode, got, err)
			}
		})
	}
}

// A lost RenameData reply during Heal can leave a committed drive holding its
// old shards and private rollback manifest. Journaling the ambiguous drive lets
// retirement replay reclaim them without a second overwrite.
func TestHealJournalsLostRenameReply(t *testing.T) {
	for _, mode := range []string{"apply-fail", "fail"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			r := newRestoreSafetyTest(t, 1, "")
			set := r.z.serverPools[0].getHashedSet(r.object)
			disks, swap := installListingDiskSwitch(set)
			defer swap(disks)
			oldBody := bytes.Repeat([]byte("old external"), 1<<17)
			nullQuorumPut(t, r.z, r.bucket, r.object, oldBody, ObjectOptions{})
			oldFI, err := disks[0].ReadVersion(ctx, "", r.bucket, r.object, "", ReadOptions{})
			if err != nil {
				t.Fatal(err)
			}
			offline := slices.Clone(disks)
			offline[0] = nil
			swap(offline)
			newBody := bytes.Repeat([]byte("new external"), 1<<17)
			nullQuorumPut(t, r.z, r.bucket, r.object, newBody, ObjectOptions{})
			f := &restoreTwoPhaseFaults{}
			f.rename.Store(mode)
			faulty := slices.Clone(disks)
			faulty[0] = restoreTwoPhaseDisk{StorageAPI: disks[0], bucket: r.bucket, object: r.object, f: f}
			swap(faulty)
			if _, err := r.z.HealObject(ctx, r.bucket, r.object, "", madmin.HealOpts{ScanMode: madmin.HealDeepScan}); err == nil {
				t.Fatal("expected heal error on lost RenameData reply")
			}
			swap(disks)
			if recs := retirementRecords(t, disks); len(recs) != 1 || len(recs[0].Targets) != 1 {
				t.Fatalf("expected one lost-reply heal journal, got %+v", recs)
			}
			for _, d := range disks {
				set.retryRetirements(ctx, r.z, d)
			}
			if recs := retirementRecords(t, disks); len(recs) != 0 {
				t.Fatalf("heal journal did not drain: %+v", recs)
			}
			_, err = disks[0].ReadAll(ctx, r.bucket, pathJoin(r.object, oldFI.DataDir, "part.1"))
			if mode == "fail" {
				if err != nil {
					t.Fatalf("failed heal removed the original shard: %v", err)
				}
			} else if !errors.Is(err, errFileNotFound) {
				t.Fatalf("committed heal left its old shard: %v", err)
			}
			if _, actual, err := r.read(""); err != nil || !bytes.Equal(actual, newBody) {
				t.Fatalf("GET after replay: %d bytes, %v", len(actual), err)
			}
		})
	}
}
