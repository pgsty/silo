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
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/minio/minio/internal/bucket/lifecycle"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/pgsty/silo-pkg/v3/sync/errgroup"
)

const restoreOwnerPrefix = "restore"

var restorePublicationDelays = []time.Duration{100 * time.Millisecond, time.Second, 5 * time.Second, 30 * time.Second, 2 * time.Minute}

var (
	errRestoreMoved        = errors.New("restored version moved to another pool")
	errRestoreNotConverged = errors.New("restore publication did not converge")
)

// restoreOwner is the restore lock R of one version, held by a POST that
// registers an attempt and then by the worker that runs it.
type restoreOwner struct {
	lk     RWLocker
	lkctx  LockContext
	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once
}

func (o *restoreOwner) release() {
	if o == nil {
		return
	}
	o.once.Do(func() {
		o.cancel()
		o.lk.Unlock(o.lkctx)
	})
}

func restoreOwnerResource(bucket, object, versionID string) string {
	return pathJoin(restoreOwnerPrefix, bucket, object, normalizeVersionID(versionID))
}

func (z *erasureServerPools) takeRestoreOwner(ctx context.Context, bucket, object, versionID string, timeout *dynamicTimeout) (*restoreOwner, error) {
	for {
		lk := z.NewNSLock(minioMetaBucket, restoreOwnerResource(bucket, object, versionID))
		wait := timeout
		if wait == nil {
			wait = globalRestoreLockTimeout
		}
		lkctx, err := lk.GetLock(ctx, wait)
		if err != nil {
			if timeout == nil && ctx.Err() == nil && (errors.As(err, &OperationTimedOut{}) || errors.Is(err, errLockWriteQuorum)) {
				continue
			}
			return nil, err
		}
		octx, cancel := context.WithCancel(lkctx.Context())
		return &restoreOwner{lk: lk, lkctx: lkctx, ctx: octx, cancel: cancel}, nil
	}
}

type restoreStage struct {
	versionID string
	fi        FileInfo
	tmpID     string
	dataDir   string
	staged    []bool
	expiry    time.Time
	request   bool
	days      int
	date      string
}

func restoreSameContent(a, b FileInfo) bool {
	if a.VersionID != b.VersionID || a.Deleted || b.Deleted || !a.ModTime.Equal(b.ModTime) ||
		a.Metadata["etag"] != b.Metadata["etag"] || a.Size != b.Size ||
		a.TransitionStatus != lifecycle.TransitionComplete || b.TransitionStatus != lifecycle.TransitionComplete ||
		a.TransitionTier != b.TransitionTier || a.TransitionedObjName != b.TransitionedObjName ||
		a.TransitionVersionID != b.TransitionVersionID || len(a.Parts) != len(b.Parts) {
		return false
	}
	for i := range a.Parts {
		if a.Parts[i].Number != b.Parts[i].Number || a.Parts[i].Size != b.Parts[i].Size {
			return false
		}
	}
	ea, eb := a.Erasure, b.Erasure
	return ea.Algorithm == eb.Algorithm && ea.DataBlocks == eb.DataBlocks && ea.ParityBlocks == eb.ParityBlocks &&
		ea.BlockSize == eb.BlockSize && slices.Equal(ea.Distribution, eb.Distribution)
}

const restoreInlineKey = ReservedMetadataPrefixLower + "inline-data"

// stageRestore downloads and erasure-codes the transitioned version into the
// tmp volume without holding the object lock O. When initialGen is non-nil, it
// reuses the generation already read by restorePoolIdx.
func (er erasureObjects) stageRestore(ctx context.Context, bucket, object string, opts ObjectOptions, initialGen *restoreGeneration) (*restoreStage, error) {
	rreq := opts.Transition.RestoreRequest
	if rreq == nil {
		return nil, errInvalidArgument
	}
	var gen restoreGeneration
	if initialGen != nil {
		gen = *initialGen
	} else {
		var err error
		gen, err = er.readRestoreGeneration(ctx, bucket, object, opts.VersionID)
		if err != nil {
			return nil, toObjectErr(err, bucket, object, opts.VersionID)
		}
	}
	fi := gen.fi
	if fi.Deleted {
		return nil, toObjectErr(errMethodNotAllowed, bucket, object)
	}
	if a := opts.Transition.attempt; a != nil && !a.ownsGeneration(gen, bucket, object) {
		return nil, errRestoreSuperseded
	}
	disks := er.getDisks()
	var total int64
	for _, p := range fi.Parts {
		if p.Size < 0 {
			return nil, toObjectErr(errFileCorrupt, bucket, object)
		}
		total += p.Size
	}
	if fi.TransitionStatus != lifecycle.TransitionComplete || len(fi.Parts) == 0 || total != fi.Size ||
		len(fi.Erasure.Distribution) != len(disks) {
		return nil, InvalidObjectState{Bucket: bucket, Object: object}
	}
	erasure, err := NewErasure(ctx, fi.Erasure.DataBlocks, fi.Erasure.ParityBlocks, fi.Erasure.BlockSize)
	if err != nil {
		return nil, toObjectErr(err, bucket, object)
	}
	writeQuorum := fi.WriteQuorum(er.defaultWQuorum())
	st := &restoreStage{
		versionID: normalizeVersionID(fi.VersionID),
		fi:        fi,
		tmpID:     mustGetUUID(),
		dataDir:   mustGetUUID(),
		expiry:    lifecycle.ExpectedExpiryTime(time.Now().UTC(), rreq.Days),
	}
	if opts.Transition.restoreDate != "" {
		st.request, st.days, st.date = true, rreq.Days, opts.Transition.restoreDate
	}
	staged := false
	defer func() {
		if !staged {
			er.deleteAll(context.Background(), minioMetaTmpBucket, st.tmpID)
		}
	}()

	oi := fi.ToObjectInfo(bucket, object, opts.Versioned || opts.VersionSuspended)
	gr, err := getTransitionedObjectReader(ctx, bucket, object, nil, http.Header{}, oi, opts)
	if err != nil {
		return nil, toObjectErr(err, bucket, object)
	}
	defer gr.Close()

	var buffer []byte
	pool := globalBytePoolCap.Load()
	if int64(pool.Width()) < fi.Erasure.BlockSize {
		buffer = make([]byte, fi.Erasure.BlockSize)
	} else {
		buffer = pool.Get()
		defer pool.Put(buffer)
	}
	buffer = buffer[:fi.Erasure.BlockSize]

	slots := shuffleDisks(disks, fi.Erasure.Distribution)
	for _, part := range fi.Parts {
		partPath := pathJoin(st.tmpID, st.dataDir, fmt.Sprintf("part.%d", part.Number))
		writers := make([]io.Writer, len(slots))
		for s, disk := range slots {
			if disk != nil {
				writers[s] = newBitrotWriter(disk, bucket, minioMetaTmpBucket, partPath,
					erasure.ShardFileSize(part.Size), DefaultBitrotAlgorithm, erasure.ShardSize())
			}
		}
		n, err := erasure.Encode(ctx, io.LimitReader(gr, part.Size), writers, buffer, writeQuorum)
		closeErrs := closeBitrotWriters(writers)
		if err != nil {
			return nil, toObjectErr(err, bucket, object)
		}
		if n != part.Size {
			return nil, IncompleteBody{Bucket: bucket, Object: object}
		}
		for s := range slots {
			if writers[s] == nil || closeErrs[s] != nil {
				slots[s] = nil
			}
		}
		if countOnlineDisks(slots) < writeQuorum {
			return nil, toObjectErr(errErasureWriteQuorum, bucket, object)
		}
	}
	var extra [1]byte
	if n, _ := io.ReadFull(gr, extra[:]); n != 0 {
		return nil, InvalidObjectState{Bucket: bucket, Object: object}
	}

	check := fi
	check.DataDir = st.dataDir
	g := errgroup.WithNErrs(len(slots))
	for s, disk := range slots {
		if disk == nil {
			continue
		}
		g.Go(func() error {
			resp, err := disk.CheckParts(ctx, minioMetaTmpBucket, st.tmpID, check)
			if err != nil {
				return err
			}
			for _, result := range resp.Results {
				if result != checkPartSuccess {
					return errFileCorrupt
				}
			}
			return nil
		}, s)
	}
	st.staged = make([]bool, len(slots))
	count := 0
	for s, err := range g.Wait() {
		if slots[s] != nil && err == nil {
			st.staged[s] = true
			count++
		}
	}
	if count < writeQuorum {
		return nil, toObjectErr(errErasureWriteQuorum, bucket, object)
	}
	staged = true
	return st, nil
}

// fileInfoRevision returns the canonical revisionKey produced when fi is
// written to xl.meta. Because versionRevision zeroes Erasure.Index and
// normalizes UsesDataDir, every slot of the same write yields the same key.
func fileInfoRevision(fi FileInfo) (revisionKey, []byte, error) {
	var x xlMetaV2
	if err := x.AddVersion(fi); err != nil {
		return revisionKey{}, nil, err
	}
	buf, err := x.AppendTo(nil)
	if err != nil {
		return revisionKey{}, nil, err
	}
	var y xlMetaV2
	if err := y.Load(buf); err != nil {
		return revisionKey{}, nil, err
	}
	if len(y.versions) != 1 {
		return revisionKey{}, nil, errFileCorrupt
	}
	return versionRevision(y.versions[0], y.metaV), buf, nil
}

// restorePublication records a failed commit's pre-commit, published, and
// unrestored convergence revisions, built lazily only when RenameData fails to
// reach write quorum.
type restorePublication struct {
	bucket, object string
	versionID      string
	uv             [16]byte
	dataDir        string
	attempt        *restoreAttempt
	quorum         int
	dist           []int
	before         []*revisionKey
	anyBefore      map[revisionKey]bool
	pubKey         revisionKey
	hasPubKey      bool
	conv           []FileInfo
	convKey        revisionKey
	stageManifest  []byte
	targets        []StorageAPI // slots on which publication was attempted
	old            []retireTarget
	keepParts      bool
}

func buildRestorePublication(bucket, object string, st *restoreStage, attempt *restoreAttempt, quorum int, dist []int, gen restoreGeneration, files []FileInfo) (*restorePublication, error) {
	n := len(dist)
	pub := &restorePublication{
		bucket: bucket, object: object, versionID: st.versionID, dataDir: st.dataDir,
		attempt: attempt, quorum: quorum, dist: slices.Clone(dist),
		before:    make([]*revisionKey, n),
		anyBefore: make(map[revisionKey]bool),
		conv:      make([]FileInfo, n),
		targets:   make([]StorageAPI, n),
		old:       make([]retireTarget, n),
		keepParts: gen.keepParts,
	}
	if st.versionID != nullVersionID {
		id, err := uuid.Parse(st.versionID)
		if err != nil {
			return nil, toObjectErr(errFileVersionNotFound, bucket, object, st.versionID)
		}
		pub.uv = id
	}
	// versionRevision ignores Erasure.Index, so compute the convergence and
	// published revision keys once instead of N times.
	convKey, _, err := fileInfoRevision(restoreUnrestored(gen.fi, 0))
	if err != nil {
		return nil, toObjectErr(err, bucket, object)
	}
	pub.convKey = convKey
	for i := range n {
		s := dist[i] - 1
		if gen.revs[i] != nil {
			pub.before[s] = gen.revs[i]
			pub.anyBefore[*gen.revs[i]] = true
		}
		pub.conv[s] = restoreUnrestored(gen.fi, s)
		if files[s].IsValid() {
			pub.targets[s] = gen.disks[i]
			pub.old[s].Dir = gen.drives[i].DataDir
		}
		if !pub.hasPubKey && files[s].IsValid() {
			// The revision and part manifest refer to the same staged write.
			pubKey, manifest, err := fileInfoRevision(files[s])
			if err != nil {
				return nil, toObjectErr(err, bucket, object)
			}
			pub.pubKey, pub.hasPubKey, pub.stageManifest = pubKey, true, manifest
		}
	}
	return pub, nil
}

func restorePublished(base, auth FileInfo, st *restoreStage, slot int) FileInfo {
	fi := base
	fi.Metadata = maps.Clone(base.Metadata)
	if fi.Metadata == nil {
		fi.Metadata = make(map[string]string)
	}
	for _, k := range restoreFieldKeys {
		delete(fi.Metadata, k)
	}
	delete(fi.Metadata, restoreInlineKey)
	fi.Metadata[xhttp.AmzRestore] = completedRestoreObj(st.expiry).String()
	if st.request {
		fi.Metadata[xhttp.AmzRestoreExpiryDays] = strconv.Itoa(st.days)
		fi.Metadata[xhttp.AmzRestoreRequestDate] = st.date
	} else {
		for _, k := range []string{xhttp.AmzRestoreExpiryDays, xhttp.AmzRestoreRequestDate} {
			if v, ok := auth.Metadata[k]; ok {
				fi.Metadata[k] = v
			}
		}
	}
	fi.DataDir = st.dataDir
	fi.Data = nil
	fi.Parts = slices.Clone(base.Parts)
	fi.Erasure.Index = slot + 1
	fi.Erasure.Checksums = nil
	return fi
}

func restoreUnrestored(base FileInfo, slot int) FileInfo {
	fi := base
	fi.Metadata = maps.Clone(base.Metadata)
	for _, k := range restoreFieldKeys {
		delete(fi.Metadata, k)
	}
	delete(fi.Metadata, restoreInlineKey)
	fi.Data = nil
	fi.Erasure.Index = slot + 1
	return fi
}

// commitRestore publishes a staged copy drive-by-drive with RenameData under
// the object lock O. Never delegates to erasure.renameData (whose UndoWrite
// could delete a replacement version's data). restorePublication is built
// lazily only if RenameData fails to achieve write quorum.
func (er erasureObjects) commitRestore(ctx context.Context, bucket, object string, st *restoreStage, opts ObjectOptions, placed func(context.Context) (*restoreGeneration, error)) (*restorePublication, error) {
	var gen restoreGeneration
	if placed != nil {
		g, err := placed(ctx)
		if err != nil {
			return nil, err
		}
		if g != nil {
			gen = *g
		}
	}
	if !gen.fi.IsValid() && !gen.fi.Deleted {
		var err error
		gen, err = er.readRestoreGeneration(ctx, bucket, object, st.versionID)
		if err != nil {
			return nil, toObjectErr(err, bucket, object, st.versionID)
		}
	}
	if gen.fi.Deleted {
		return nil, toObjectErr(errMethodNotAllowed, bucket, object)
	}
	a := opts.Transition.attempt
	if a != nil && !a.ownsGeneration(gen, bucket, object) {
		return nil, errRestoreSuperseded
	}
	if !restoreSameContent(st.fi, gen.fi) {
		return nil, InvalidObjectState{Bucket: bucket, Object: object}
	}
	disks := er.getDisks()
	dist := gen.fi.Erasure.Distribution
	if len(dist) != len(disks) || len(gen.revs) != len(disks) {
		return nil, InvalidObjectState{Bucket: bucket, Object: object}
	}
	n := len(disks)
	writeQuorum := gen.fi.WriteQuorum(er.defaultWQuorum())

	targets := make([]StorageAPI, n)
	files := make([]FileInfo, n)
	for i := range disks {
		s := dist[i] - 1
		if s < 0 || s >= n {
			return nil, InvalidObjectState{Bucket: bucket, Object: object}
		}
		if gen.disks[i] == nil || !st.staged[s] {
			continue
		}
		targets[s] = gen.disks[i]
		files[s] = restorePublished(gen.drives[i], gen.fi, st, s)
	}
	if countOnlineDisks(targets) < writeQuorum {
		return nil, toObjectErr(errErasureWriteQuorum, bucket, object)
	}

	errs := make([]error, n)
	renamed := make([]RenameDataResp, n)
	var wg sync.WaitGroup
	for s, disk := range targets {
		if disk == nil {
			errs[s] = errDiskNotFound
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := disk.RenameData(ctx, minioMetaTmpBucket, st.tmpID, files[s], bucket, object, RenameOptions{RetireID: st.dataDir})
			renamed[s], errs[s] = resp, err
		}()
	}
	wg.Wait()

	if countErrs(errs, nil) < writeQuorum {
		pub, perr := buildRestorePublication(bucket, object, st, a, writeQuorum, dist, gen, files)
		if perr != nil {
			return nil, perr
		}
		name, _ := rollbackFileName(st.dataDir)
		for s, resp := range renamed {
			if errs[s] != nil {
				continue
			}
			if resp.OldDataDir == "" || resp.OldDataDir != pub.old[s].Dir {
				pub.keepParts = true
			}
			if resp.OldDataDir != "" && resp.RetireMode == 0 {
				pub.old[s].Dir = resp.OldDataDir
				pub.old[s].Unbound = !bindLegacyBackup(ctx, targets[s], bucket, pathJoin(object, resp.OldDataDir), name)
			}
		}
		return pub, toObjectErr(errErasureWriteQuorum, bucket, object)
	}

	// Disagreement keeps all cached shards. The committed restore has no
	// further use for its own rollback manifest on any successful drive.
	r := dataRetirement{Bucket: bucket, Object: object, ID: st.dataDir}
	keepParts := gen.keepParts
	for _, slot := range dist {
		s := slot - 1
		if errs[s] == nil && (renamed[s].OldDataDir == "" || renamed[s].OldDataDir != gen.fi.DataDir || renamed[s].OldDataDir == st.dataDir) {
			keepParts = true
		}
	}
	for i, slot := range dist {
		s := slot - 1
		if errs[s] != nil && targets[s] != nil && gen.drives[i].DataDir != "" {
			r.addTarget(targets[s], retireTarget{Dir: gen.drives[i].DataDir, BackupOnly: keepParts})
		}
	}
	er.retireCommittedData(ctx, r, evalDisks(targets, errs), renamed, keepParts)
	if countErrs(errs, nil) < n {
		er.addPartial(bucket, object, st.versionID)
	}
	return nil, nil
}

type restoreConvergence int

const (
	restoreIncomplete restoreConvergence = iota
	restoreConverged
	restoreCommitted
	restoreStopped
)

func (pub *restorePublication) classify(ctx context.Context, disks []StorageAPI) (held []bool, published, converged int, err error) {
	raws, errs := readAllRawFileInfo(ctx, disks, pub.bucket, pub.object, false)
	held = make([]bool, len(disks))
	for i := range disks {
		if errs[i] != nil || i >= len(pub.dist) {
			continue
		}
		var xl xlMetaV2
		if xl.LoadOrConvert(raws[i].Buf) != nil {
			continue
		}
		s := pub.dist[i] - 1
		for _, ver := range xl.versions {
			if ver.header.VersionID != pub.uv || ver.header.FreeVersion() {
				continue
			}
			key := versionRevision(ver, xl.metaV)
			switch {
			case pub.hasPubKey && key == pub.pubKey:
				published++
			case key == pub.convKey:
				converged++
			case pub.before[s] != nil && *pub.before[s] == key:
			case pub.before[s] == nil && pub.anyBefore[key]:
			default:
				return nil, 0, 0, errRestoreSuperseded
			}
			held[s] = true
			break
		}
	}
	return held, published, converged, nil
}

// finishRestoreCleanup is called under the publication lock after observing
// the outcome on disk. The stage UUID and its manifest belong to this restore.
func (pub *restorePublication) finishRestoreCleanup(ctx context.Context, slots []StorageAPI, held []bool, committed bool) error {
	old := dataRetirement{Bucket: pub.bucket, Object: pub.object, ID: pub.dataDir}
	stage := old
	stage.StageManifest = pub.stageManifest
	name, err := rollbackFileName(pub.dataDir)
	if err != nil {
		return err
	}
	var wg sync.WaitGroup
	stageFailed, oldFailed := make([]bool, len(slots)), make([]bool, len(slots))
	for s, target := range pub.targets {
		if target == nil {
			continue
		}
		wg.Go(func() {
			disk := slots[s]
			deliver := disk != nil && held[s]
			stageFailed[s] = !committed && (!deliver || stage.retireIfUnused(ctx, disk, pub.dataDir, name) != nil)
			t := pub.old[s]
			if t.Dir == "" || t.Dir == pub.dataDir {
				return
			}
			switch {
			case !deliver || t.Unbound:
				oldFailed[s] = true
			case pub.keepParts:
				volume, backup := rollbackPath(pub.bucket, pathJoin(pub.object, t.Dir), name)
				oldFailed[s] = disk.Delete(ctx, volume, backup, DeleteOptions{}) != nil
			default:
				oldFailed[s] = old.retireIfUnused(ctx, disk, t.Dir, name) != nil
			}
		})
	}
	wg.Wait()
	for s, target := range pub.targets {
		if stageFailed[s] {
			stage.addTarget(target, retireTarget{Dir: pub.dataDir})
		}
		if oldFailed[s] {
			t := pub.old[s]
			t.BackupOnly = pub.keepParts
			old.addTarget(target, t)
		}
	}
	return errors.Join(stage.persist(ctx, slots), old.persist(ctx, slots))
}

func (er erasureObjects) convergeRestore(ctx context.Context, pub *restorePublication) (restoreConvergence, error) {
	disks := er.getDisks()
	held, published, _, err := pub.classify(ctx, disks)
	if err != nil {
		return restoreStopped, err
	}
	slots := shuffleDisks(disks, pub.dist)
	if published >= pub.quorum {
		storageLogIf(ctx, pub.finishRestoreCleanup(ctx, slots, held, true))
		er.addPartial(pub.bucket, pub.object, pub.versionID)
		return restoreCommitted, nil
	}
	writeSlots := slices.Clone(slots)
	files := make([]FileInfo, len(slots))
	for s := range slots {
		if !held[s] {
			writeSlots[s] = nil
			continue
		}
		files[s] = pub.conv[s]
	}
	_, werr := writeUniqueFileInfo(ctx, writeSlots, "", pub.bucket, pub.object, files, pub.quorum)

	held, published, converged, err := pub.classify(ctx, disks)
	if err != nil {
		return restoreStopped, err
	}
	holding := 0
	for _, h := range held {
		if h {
			holding++
		}
	}
	if published == 0 && converged == holding && converged >= pub.quorum {
		if err := pub.finishRestoreCleanup(ctx, slots, held, false); err != nil {
			return restoreIncomplete, err
		}
		return restoreConverged, nil
	}
	if werr == nil {
		werr = errErasureWriteQuorum
	}
	return restoreIncomplete, werr
}

func (er erasureObjects) recoverRestorePublication(pub *restorePublication, lock func(context.Context) (LockContext, func(), error)) {
	retryRestoreBackground(restorePublicationDelays, func(ctx context.Context) (bool, error) {
		lkctx, unlock, lerr := lock(ctx)
		if lerr != nil {
			return false, lerr
		}
		res, err := er.convergeRestore(lkctx.Context(), pub)
		unlock()
		switch res {
		case restoreConverged, restoreCommitted:
			return true, nil
		case restoreStopped:
			if err == nil {
				err = errRestoreNotConverged
			}
			return true, err
		default:
			if err == nil {
				err = errRestoreNotConverged
			}
			return false, err
		}
	}, func(err error) {
		if err == nil {
			err = errRestoreNotConverged
		}
		er.logRestoreNotConverged(pub, err)
	})
}

func (er erasureObjects) logRestoreNotConverged(pub *restorePublication, err error) {
	attempt := ""
	if pub.attempt != nil {
		attempt = pub.attempt.ID
	}
	storageLogIf(GlobalContext, fmt.Errorf("%w: %s/%s(%s), attempt %q, data dir %s: %v",
		errRestoreNotConverged, pub.bucket, pub.object, pub.versionID, attempt, pub.dataDir, err))
}

type restoreHooks struct {
	lock       func(ctx context.Context) (LockContext, func(), error)
	placed     func(ctx context.Context) (*restoreGeneration, error)
	clear      func()
	initialGen *restoreGeneration
}

func (er erasureObjects) restoreVersion(ctx context.Context, bucket, object string, opts ObjectOptions, h restoreHooks) error {
	st, err := er.stageRestore(ctx, bucket, object, opts, h.initialGen)
	if err != nil {
		return restoreAbandon(err, h)
	}
	defer er.deleteAll(context.Background(), minioMetaTmpBucket, st.tmpID)

	lkctx, unlock, err := h.lock(ctx)
	if err != nil {
		return restoreAbandon(err, h)
	}
	pub, err := er.commitRestore(lkctx.Context(), bucket, object, st, opts, h.placed)
	if err == nil {
		unlock()
		return nil
	}
	if pub == nil {
		unlock()
		return restoreAbandon(err, h)
	}
	res, cerr := er.convergeRestore(lkctx.Context(), pub)
	unlock()
	switch res {
	case restoreCommitted:
		return nil
	case restoreConverged:
		return err
	case restoreStopped:
		er.logRestoreNotConverged(pub, cerr)
		return err
	default:
		er.recoverRestorePublication(pub, h.lock)
		return err
	}
}

func restoreAbandon(err error, h restoreHooks) error {
	if errors.Is(err, errRestoreSuperseded) {
		return err
	}
	if h.clear != nil {
		h.clear()
	}
	return err
}

// RestoreTransitionedObject restores a transitioned object version in this set.
func (er erasureObjects) RestoreTransitionedObject(ctx context.Context, bucket, object string, opts ObjectOptions) error {
	lock := func(ctx context.Context) (LockContext, func(), error) {
		lk := er.NewNSLock(bucket, object)
		lkctx, err := lk.GetLock(ctx, globalOperationTimeout)
		if err != nil {
			return LockContext{}, nil, err
		}
		return lkctx, func() { lk.Unlock(lkctx) }, nil
	}
	clearMarker := func() {
		tryClear := func(ctx context.Context) error {
			lkctx, unlock, err := lock(ctx)
			if err != nil {
				return err
			}
			defer unlock()
			versionID := opts.VersionID
			if a := opts.Transition.attempt; a != nil {
				versionID = a.VersionID
			}
			err = er.clearRestoreStatus(lkctx.Context(), bucket, object, versionID, opts.Transition.attempt)
			if isErrObjectNotFound(err) || isErrVersionNotFound(err) || isErrMethodNotAllowed(err) {
				return nil
			}
			return err
		}
		ctx, cancel := context.WithTimeout(GlobalContext, restoreResetAttemptTimeout)
		err := tryClear(ctx)
		cancel()
		if err == nil {
			return
		}
		retryRestoreBackground(restoreRecoveryDelays, func(ctx context.Context) (bool, error) {
			err := tryClear(ctx)
			return err == nil, err
		}, func(err error) {
			storageLogIf(GlobalContext, fmt.Errorf("Unable to clear the restore status of %s/%s(%s): %w", bucket, object, opts.VersionID, err))
		})
	}
	return er.restoreVersion(ctx, bucket, object, opts, restoreHooks{lock: lock, clear: clearMarker})
}

// RestoreTransitionedObject restores a transitioned object version across pools.
func (z *erasureServerPools) RestoreTransitionedObject(ctx context.Context, bucket, object string, opts ObjectOptions) error {
	object = encodeDirObject(object)
	owner := opts.Transition.owner
	opts.Transition.owner = nil
	if owner != nil && owner.ctx.Err() != nil {
		owner = nil
	}
	defer func() { owner.release() }()

	opts.SkipDecommissioned = true
	opts.NoLock = true
	clearMarker := func() {
		ctx, cancel := context.WithTimeout(GlobalContext, restoreResetAttemptTimeout)
		err := z.resetRestoreStatusWithContext(ctx, bucket, object, opts)
		cancel()
		if err != nil {
			z.recoverRestoreStatus(bucket, object, opts)
		}
	}
	idx, initialGen, needsReset, err := z.restorePoolIdx(ctx, bucket, object, opts)
	if err != nil {
		if needsReset {
			clearMarker()
			return err
		}
		if isErrObjectNotFound(err) && opts.VersionID != "" {
			err = VersionNotFound{Bucket: bucket, Object: decodeDirObject(object), VersionID: opts.VersionID}
		}
		return err
	}
	if err := nativeRestoreAvailable(ctx); err != nil {
		clearMarker()
		return err
	}
	er := z.serverPools[idx].getHashedSet(object)
	if owner == nil {
		// Direct caller or lost R lock: re-read generation after acquiring R.
		initialGen = nil
		if opts.VersionID == "" {
			gen, err := er.readRestoreGeneration(ctx, bucket, object, "")
			if err != nil {
				return toObjectErr(err, bucket, object)
			}
			opts.VersionID = normalizeVersionID(gen.fi.VersionID)
		}
		if owner, err = z.takeRestoreOwner(ctx, bucket, object, opts.VersionID, nil); err != nil {
			return err
		}
	}
	return er.restoreVersion(owner.ctx, bucket, object, opts, restoreHooks{
		lock: func(ctx context.Context) (LockContext, func(), error) {
			lk := z.NewObjectNSLock(bucket, object)
			lkctx, err := lk.GetLock(ctx, globalOperationTimeout)
			if err != nil {
				return LockContext{}, nil, err
			}
			return lkctx, func() { lk.Unlock(lkctx) }, nil
		},
		placed: func(ctx context.Context) (*restoreGeneration, error) {
			got, gen, _, err := z.restorePoolIdx(ctx, bucket, object, opts)
			if err != nil {
				return nil, err
			}
			if got != idx {
				return nil, errRestoreMoved
			}
			return gen, nil
		},
		clear:      clearMarker,
		initialGen: initialGen,
	})
}
