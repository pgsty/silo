// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestDecommissionCheckpointInterruptedRetirement(t *testing.T) {
	ctx := t.Context()
	z, bucket := migrationTestPools(t)
	const object = "reports/2025.csv"
	one := putConsistencyObject(t, z, bucket, object, 0, "first", ObjectOptions{Versioned: true})
	two := putConsistencyObject(t, z, bucket, object, 0, "second", ObjectOptions{Versioned: true})
	move := migrationTestMover(t, z, 0, "decommission")
	for _, oi := range []ObjectInfo{one, two} {
		mustIAM(t, move(ctx, 0, bucket, migrationTestReader(t, z, 0, oi)))
	}
	z.poolMeta.CountItem(0, 7, false)
	item := decomCheckpoint{Object: object, Versions: map[string]int64{one.VersionID: one.Size, two.VersionID: two.Size}}
	batch := decomBatch{z: z, source: 0, bucket: bucket, workers: 1}
	batch.add(ctx, 0, item, func() (map[string]struct{}, error) {
		// Crash after one of the two source versions is gone.
		_, err := z.serverPools[0].DeleteObject(ctx, bucket, object, ObjectOptions{VersionID: one.VersionID})
		if err != nil {
			return nil, err
		}
		return nil, context.Canceled
	})
	if err := batch.flush(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted batch: %v", err)
	}
	// Re-open the on-disk snapshot from each pool independently. Replaying
	// a checkpoint must neither inflate totals nor modify the source.
	for _, pool := range z.serverPools {
		var saved poolMeta
		mustIAM(t, saved.load(ctx, pool, z.serverPools))
		z.poolMeta = saved
		pd := saved.Pools[0].Decommission
		if len(pd.Pending) != 1 || pd.ItemsDecommissioned != 1 || pd.BytesDone != 7 {
			t.Fatalf("expected old totals plus pending batch: %+v", pd)
		}
		restore := offlineDrives(z, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8)
		err := z.resumeDecomProgress(ctx, 0)
		restore()
		if err == nil || pd.ItemsDecommissioned != 1 || len(pd.Pending) == 0 {
			t.Fatalf("a partial read cannot advance the checkpoint: %v, %+v", err, pd)
		}
		for range 2 {
			mustIAM(t, z.resumeDecomProgress(ctx, 0))
			if pd.ItemsDecommissioned != 2 || pd.BytesDone != 7+one.Size || len(pd.Pending) != 0 {
				t.Fatalf("expected exactly the removed version to count: %+v", pd)
			}
		}
		if _, err := z.serverPools[0].GetObjectInfo(ctx, bucket, object, ObjectOptions{VersionID: two.VersionID}); err != nil {
			t.Fatalf("checkpoint replay changed the source: %v", err)
		}
	}
	mustIAM(t, z.decommissionPool(ctx, 0, z.serverPools[0], decomBucketInfo{Name: bucket}))
	pd := z.poolMeta.Pools[0].Decommission
	if pd.ItemsDecommissioned != 3 || pd.BytesDone != 7+one.Size+two.Size || pd.ItemsDecommissionFailed != 0 {
		t.Fatalf("totals after completing the walk: %+v", pd)
	}
}

func TestDecommissionCheckpointSaveFailure(t *testing.T) {
	z, bucket := migrationTestPools(t)
	migrationProgressPrepare(t, z, "decommission")
	// Reject the checkpoint in the second pool. No source may be retired.
	disks := z.serverPools[1].setDriveCount
	indices := make([]int, disks)
	for i := range indices {
		indices[i] = i
	}
	defer offlineDrives(z, 1, indices...)()
	batch := decomBatch{z: z, source: 0, bucket: bucket, workers: 1}
	called := false
	batch.add(t.Context(), 0, decomCheckpoint{Object: "k", Versions: map[string]int64{nullVersionID: 77}}, func() (map[string]struct{}, error) {
		called = true
		return nil, nil
	})
	if err := batch.flush(t.Context()); err == nil || called {
		t.Fatalf("retirement ran without a durable checkpoint: called=%v err=%v", called, err)
	}
}

// A process can stop after N-1 of the source drive deletions. In that case
// the normal listing no longer contains this version.
func TestDecommissionMinorityAfterCrash(t *testing.T) {
	for _, tc := range []string{"verified", "unlinked", "inline", "different-payload", "changed-manifest", "missing-target", "offline-source"} {
		t.Run(tc, func(t *testing.T) {
			ctx := t.Context()
			z, bucket := migrationTestPools(t)
			const key = "part-041/part.data"
			body := strings.Repeat("x", 260123)
			if tc == "inline" {
				body = "inline"
			}
			if tc == "unlinked" {
				body = strings.Repeat("data", 150000)
			}
			oi := putConsistencyObject(t, z, bucket, key, 0, body, ObjectOptions{Versioned: true})
			move := migrationTestMover(t, z, 0, "decommission")
			switch tc {
			case "different-payload":
				putConsistencyObject(t, z, bucket, key, 1, strings.Repeat("y", len(body)), ObjectOptions{
					VersionID: oi.VersionID, MTime: oi.ModTime, PreserveETag: oi.ETag,
				})
			case "missing-target":
			default:
				mustIAM(t, move(ctx, 0, bucket, migrationTestReader(t, z, 0, oi)))
			}

			p := z.serverPools[0]
			disks := p.getHashedSet(key).getDisks()
			if tc == "unlinked" {
				for _, disk := range disks {
					fi, err := disk.ReadVersion(ctx, "", bucket, key, oi.VersionID, ReadOptions{})
					mustIAM(t, err)
					mustIAM(t, disk.Delete(ctx, bucket, pathJoin(key, fi.DataDir, "part.1"), DeleteOptions{}))
				}
			} else {
				for _, disk := range disks[1:] {
					mustIAM(t, disk.DeleteVersion(ctx, bucket, key, FileInfo{VersionID: oi.VersionID}, false, DeleteOptions{}))
				}
			}
			pd := z.poolMeta.Pools[0].Decommission
			pd.Bucket = bucket
			pd.Pending = []decomCheckpoint{{Object: key, Versions: map[string]int64{oi.VersionID: oi.Size}}}
			if tc == "changed-manifest" {
				defer conditionalPutSwapDisks(p, key, func(d StorageAPI) StorageAPI {
					return changedDecomDisk{StorageAPI: d}
				})()
			}
			if tc == "offline-source" {
				defer offlineDrives(z, 0, 1)()
			}
			err := z.resumeDecomProgress(ctx, 0)
			_, readErr := disks[0].ReadVersion(ctx, "", bucket, key, oi.VersionID, ReadOptions{})
			if tc == "offline-source" && (err == nil || len(pd.Pending) != 1) {
				t.Fatalf("replay discarded unverified checkpoint: %v", err)
			}
			if tc != "verified" && tc != "unlinked" && tc != "inline" {
				if pd.ItemsDecommissioned != 0 || readErr != nil {
					t.Fatalf("unproven remnant removed or credited: err=%v read=%v count=%d", err, readErr, pd.ItemsDecommissioned)
				}
				if tc == "changed-manifest" && !errors.Is(err, errErasureWriteQuorum) {
					t.Fatalf("stale conditional delete must be rejected: %v", err)
				}
				return
			}
			mustIAM(t, err)
			if pd.ItemsDecommissioned != 1 || pd.BytesDone != oi.Size || readErr == nil {
				t.Fatalf("verified remnant remains or was not counted exactly once: err=%v count=%d bytes=%d", readErr, pd.ItemsDecommissioned, pd.BytesDone)
			}
			mustIAM(t, z.checkAfterDecomBucket(ctx, 0, decomBucketInfo{Name: bucket}))
			if migrationTestBody(t, z.GetObjectNInfo, bucket, key, oi.VersionID) != body {
				t.Fatal("destination bytes changed")
			}
		})
	}
}

type changedDecomDisk struct{ StorageAPI }

func (d changedDecomDisk) DeleteVersion(ctx context.Context, bucket, object string, fi FileInfo, force bool, opts DeleteOptions) error {
	if opts.IfMatch != "" {
		opts.IfMatch = manifestMatch(nil)
	}
	return d.StorageAPI.DeleteVersion(ctx, bucket, object, fi, force, opts)
}
