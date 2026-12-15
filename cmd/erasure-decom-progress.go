// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"sync"
	"time"

	"github.com/pgsty/silo-pkg/v3/sync/errgroup"
)

// Keep one small batch of successful copies ahead of retirement. Before a
// source can disappear, pool.bin contains both the previous totals and the
// IDs still to check. The next batch or BucketDone folds in the new totals.
// A restart needs neither a per-version log nor a second whole-bucket scan.
type decomBatch struct {
	z       *erasureServerPools
	source  int
	bucket  string
	workers int
	cancel  context.CancelFunc

	mu         sync.Mutex
	items      []decomCheckpoint
	retire     []func() (map[string]struct{}, error)
	bytes      int
	lastNotify time.Time
	start      time.Time
	err        error
}

func (b *decomBatch) add(ctx context.Context, size int, item decomCheckpoint, retire func() (map[string]struct{}, error)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil || ctx.Err() != nil {
		return
	}
	if len(b.items) == 0 {
		b.start = time.Now()
	}
	b.items = append(b.items, item)
	b.retire = append(b.retire, retire)
	b.bytes += size
	if len(b.items) >= 128 || b.bytes >= 4<<20 || time.Since(b.start) >= 5*time.Second {
		b.err = b.flush(ctx)
		if b.err != nil && b.cancel != nil {
			b.cancel()
		}
	}
}

// Called with the batch locked or after all copy workers have exited.
func (b *decomBatch) flush(ctx context.Context) error {
	if b.err != nil {
		return b.err
	}
	if ctx.Err() != nil || len(b.items) == 0 {
		return ctx.Err()
	}
	z := b.z
	z.poolMetaMutex.Lock()
	pd := z.poolMeta.Pools[b.source].Decommission
	if !pd.isRunning() || len(pd.Pending) != 0 {
		z.poolMetaMutex.Unlock()
		return errDecommissionNotStarted
	}
	pd.Pending = b.items
	z.poolMeta.TrackCurrentBucketObject(b.source, b.bucket, b.items[len(b.items)-1].Object)
	// Always persist, even when the clock moved backwards.
	z.poolMeta.Pools[b.source].LastUpdate = UTCNow()
	err := z.poolMeta.save(ctx, z.serverPools)
	z.poolMetaMutex.Unlock()
	if err != nil {
		return err
	}
	if time.Since(b.lastNotify) >= 30*time.Second {
		globalNotificationSys.ReloadPoolMeta(ctx)
		b.lastNotify = time.Now()
	}

	verified := make([]map[string]struct{}, len(b.items))
	g := errgroup.WithNErrs(len(b.items)).WithConcurrency(b.workers)
	for i, retire := range b.retire {
		g.Go(func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			absent, err := retire()
			verified[i] = absent
			return err
		}, i)
	}
	if err := g.WaitErr(); err != nil {
		return err
	}
	if err := z.finishDecomProgress(b.source, pd, verified); err != nil {
		return err
	}
	b.items, b.retire, b.bytes = nil, nil, 0
	return nil
}

// An interrupted retirement is ambiguous until every source drive has
// responded. Check only this batch. A fully present version is walked
// normally. The checkpoint alone never authorizes a deletion.
func (z *erasureServerPools) resumeDecomProgress(ctx context.Context, source int) error {
	z.poolMetaMutex.RLock()
	pd := z.poolMeta.Pools[source].Decommission
	if !pd.isRunning() || len(pd.Pending) == 0 {
		z.poolMetaMutex.RUnlock()
		return nil
	}
	bucket, pending := pd.Bucket, pd.Pending
	z.poolMetaMutex.RUnlock()
	verified := make([]map[string]struct{}, len(pending))
	for i, item := range pending {
		ids := make(map[string]struct{}, len(item.Versions))
		for id := range item.Versions {
			ids[id] = struct{}{}
		}
		if _, err := z.checkMigrationAbsence(ctx, bucket, item.Object, source, ids, true); err != nil {
			return err
		}
		// A crash between per-drive deletes can leave fewer than a
		// listing quorum. Never count a remnant as an absent version.
		for id := range item.Versions {
			if _, absent := ids[id]; absent || id == nullVersionID || len(item.Versions) != 1 {
				continue
			}
			cleaned, err := z.recoverDecomRemnant(ctx, source, bucket, item.Object, id)
			if err != nil {
				return err
			}
			if cleaned {
				ids[id] = struct{}{}
			}
		}
		verified[i] = ids
	}
	return z.finishDecomProgress(source, pd, verified)
}

func (z *erasureServerPools) finishDecomProgress(source int, pd *PoolDecommissionInfo, verified []map[string]struct{}) error {
	z.poolMetaMutex.Lock()
	defer z.poolMetaMutex.Unlock()
	if z.poolMeta.Pools[source].Decommission != pd || !pd.isRunning() || len(pd.Pending) != len(verified) {
		return errDecommissionNotStarted
	}
	for i, item := range pd.Pending {
		for id, size := range item.Versions {
			if _, absent := verified[i][id]; absent {
				z.poolMeta.CountItem(source, size, false)
			}
		}
	}
	pd.Pending = nil
	return nil
}

// A listing cannot see a minority copy after a process was killed between
// drive deletions. Only finish a two-pool move of a plain immutable version
// with matching metadata on every surviving drive, a fully verified target
// and the same manifest still on disk. Otherwise keep the normal walk and
// final physical verification in charge. The checkpoint supplies no proof.
func (z *erasureServerPools) recoverDecomRemnant(ctx context.Context, source int, bucket, key, vid string) (bool, error) {
	if len(z.serverPools) != 2 || isMinioMetaBucketName(bucket) || normalizeVersionID(vid) == nullVersionID {
		return false, nil
	}
	object := encodeDirObject(key)
	lk := z.NewNSLock(bucket, object)
	held, err := lk.GetLock(ctx, globalOperationTimeout)
	if err != nil {
		return false, err
	}
	defer lk.Unlock(held)
	ctx = held.Context()
	if !z.IsSuspended(source) || z.IsSuspended(1-source) {
		return false, nil
	}
	set := z.serverPools[source].getHashedSet(object)
	src := set.getDisks()
	dst := z.serverPools[1-source].getHashedSet(object).getDisks()
	if len(src) == 0 || len(src) != len(dst) {
		return false, nil
	}
	raw, errs := readAllRawFileInfo(ctx, src, bucket, object, false)
	defer releaseRawMetadata(raw)
	metas := make([]FileInfo, len(src))
	var ref FileInfo
	present := 0
	for i, data := range raw {
		if errs[i] == nil {
			metas[i], errs[i] = getFileInfo(data.Buf, bucket, object, vid, fileInfoOpts{})
		}
		if IsErr(errs[i], errFileNotFound, errFileVersionNotFound) {
			continue
		}
		fi := metas[i]
		if errs[i] != nil || fi.VersionID != vid || fi.NumVersions != 1 || fi.Size <= 0 || fi.Deleted || fi.IsRemote() ||
			(present != 0 && !fi.ModTime.Equal(ref.ModTime)) {
			return false, nil
		}
		ref = fi
		present++
	}
	if present == 0 {
		return false, nil
	}
	if present == len(src) {
		// An interrupted unlink can leave every manifest in place.
		// Do not intervene when even one source shard can still be read.
		if ref.InlineData() {
			return false, nil
		}
		_, missing := readAllFileInfo(ctx, src, "", bucket, object, vid, true, false)
		if countErrs(missing, errFileNotFound) != len(src) {
			return false, nil
		}
	}
	ref, digests, err := healETagQuorum(ref, metas, errs)
	if err != nil {
		return false, nil
	}
	ok, err := z.verifyDecomDestination(ctx, source, bucket, object, dst, ref, digests, false)
	if !ok {
		return false, err
	}
	for i, disk := range src {
		if errs[i] != nil {
			continue
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		fi := FileInfo{VersionID: vid}
		fi.SetSkipTierFreeVersion()
		if err := disk.DeleteVersion(ctx, bucket, object, fi, false, DeleteOptions{IfMatch: manifestMatch(raw[i].Buf)}); err != nil {
			return false, err
		}
	}
	n, err := set.countAbsentMigrationVersions(ctx, bucket, object, []FileInfo{{VersionID: vid}})
	return n == 1, err
}
