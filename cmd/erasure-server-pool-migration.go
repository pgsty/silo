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
	"time"

	"github.com/minio/minio/internal/bucket/lifecycle"
	objectlock "github.com/minio/minio/internal/bucket/object/lock"
	"github.com/minio/minio/internal/bucket/replication"
	"github.com/minio/minio/internal/bucket/versioning"
	"github.com/minio/minio/internal/hash"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/pgsty/silo-pkg/v3/sync/errgroup"
)

// migrationReadQuorum requires enough online drives to intersect every
// committed write quorum. All of those drives must be checked: a minority
// remnant still prevents progress. Unknown set geometry tolerates no outages.
func (er erasureObjects) migrationReadQuorum(diskCount int) int {
	if er.setDriveCount <= 0 || er.setDriveCount != diskCount || er.defaultParityCount < 0 || er.defaultParityCount > er.setDriveCount/2 {
		return diskCount
	}
	return er.defaultRQuorum()
}

// countAbsentMigrationVersions counts snapshot versions that no online source drive
// holds anymore, including free versions. Only readable per-drive metadata (or
// physical absence) proves progress for another walk. The caller holds the
// object's writer lock while checking the source.
func (er erasureObjects) countAbsentMigrationVersions(ctx context.Context, bucket, object string, versions []FileInfo) (int, error) {
	return er.checkMigrationAbsence(ctx, bucket, object, migrationVersionIDs(versions), false)
}

func migrationVersionIDs(versions []FileInfo) map[string]struct{} {
	ids := make(map[string]struct{}, len(versions))
	for _, version := range versions {
		ids[normalizeVersionID(version.VersionID)] = struct{}{}
	}
	return ids
}

// On success only IDs absent from all participating source drives remain.
// Never use this set if a drive read failed or fewer than a quorum replied.
func (er erasureObjects) checkMigrationAbsence(ctx context.Context, bucket, object string, absent map[string]struct{}, requireAll bool) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if len(absent) == 0 {
		return 0, nil
	}
	disks := er.getDisks()
	if len(disks) == 0 {
		return 0, toObjectErr(errErasureReadQuorum, bucket, object)
	}
	readQuorum := er.migrationReadQuorum(len(disks))
	offline := make([]bool, len(disks))
	stored := make([][]FileInfo, len(disks))
	g := errgroup.WithNErrs(len(disks))
	for i := range disks {
		g.Go(func() error {
			if disks[i] == nil {
				offline[i] = true
				return nil
			}
			raw, err := disks[i].ReadXL(ctx, bucket, object, false)
			if errors.Is(err, errDiskNotFound) {
				offline[i] = true
				return nil
			}
			if errors.Is(err, errFileNotFound) {
				// Confirm physical absence: ReadXL returns NotFound for an
				// empty xl.meta and may ignore legacy metadata.
				entries, err := disks[i].ListDir(ctx, "", bucket, object, -1)
				if errors.Is(err, errDiskNotFound) {
					offline[i] = true
					return nil
				}
				if err != nil && !errors.Is(err, errFileNotFound) && !errors.Is(err, errVolumeNotFound) {
					return err
				}
				for _, entry := range entries {
					if entry == xlStorageFormatFile || entry == xlStorageFormatFileV1 {
						return errFileCorrupt
					}
				}
				return nil
			}
			if errors.Is(err, errVolumeNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			fivs, err := getAllFileInfoVersions(raw.Buf, bucket, object, false)
			stored[i] = fivs.Versions
			return err
		}, i)
	}
	errs := g.Wait()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	for i, err := range errs {
		if err != nil {
			return 0, toObjectErr(err, bucket, object)
		}
		for _, version := range stored[i] {
			delete(absent, normalizeVersionID(version.VersionID))
		}
	}
	offlineCount := 0
	for _, unavailable := range offline {
		if unavailable {
			offlineCount++
		}
	}
	if len(disks)-offlineCount < readQuorum || (requireAll && offlineCount != 0) {
		return 0, toObjectErr(errErasureReadQuorum, bucket, object)
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return len(absent), nil
}

// countAbsentMigrationVersions checks ignored walk entries without authorizing
// their deletion. A concurrent client delete may have uncovered child keys.
func (z *erasureServerPools) countAbsentMigrationVersions(ctx context.Context, bucket, object string, source int, versions []FileInfo) (int, error) {
	return z.checkMigrationAbsence(ctx, bucket, object, source, migrationVersionIDs(versions), false)
}

func (z *erasureServerPools) checkMigrationAbsence(ctx context.Context, bucket, object string, source int, absent map[string]struct{}, requireAll bool) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if len(absent) == 0 {
		return 0, nil
	}
	object = encodeDirObject(object)
	lk := z.NewNSLock(bucket, object)
	lkctx, err := lk.GetLock(ctx, globalOperationTimeout)
	if err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, err
	}
	defer lk.Unlock(lkctx)
	return z.serverPools[source].getHashedSet(object).checkMigrationAbsence(lkctx.Context(), bucket, object, absent, requireAll)
}

// migrationObjectMetadata restores tags and Expires from the read representation
// without modifying the reader's metadata map.
func migrationObjectMetadata(oi ObjectInfo) map[string]string {
	metadata := cloneMSS(oi.UserDefined)
	delete(metadata, xhttp.AmzObjectTagging)
	if !oi.Expires.IsZero() {
		metadata["expires"] = oi.ExpiresStr()
	}
	if oi.UserTags != "" {
		metadata[xhttp.AmzObjectTagging] = oi.UserTags
	}
	return metadata
}

// moveObjectData copies one object (single-part or multipart) from source pool
// poolIdx to another pool during decommission or rebalance, preserving original
// ETags, part checksums, part decompression indices, and metadata.
func (z *erasureServerPools) moveObjectData(ctx context.Context, poolIdx int, bucket string, gr *GetObjectReader, opName, auditAPI string, auditFn func(context.Context, string, string, string, string, error)) (err error) {
	oi := gr.ObjInfo
	defer func() {
		gr.Close()
		auditFn(ctx, auditAPI, oi.Bucket, oi.Name, oi.VersionID, err)
	}()

	actualSize, err := oi.GetActualSize()
	if err != nil {
		return err
	}

	if oi.isMultipart() {
		// Completion repeats this check under the object write lock.
		if _, err := z.checkDataMovementCopies(ctx, bucket, encodeDirObject(oi.Name), ObjectOptions{
			VersionID: oi.VersionID, MTime: oi.ModTime, SrcPoolIdx: poolIdx,
		}); err != nil {
			return err
		}
		res, err := z.NewMultipartUpload(ctx, bucket, oi.Name, ObjectOptions{
			VersionID:    oi.VersionID,
			UserDefined:  migrationObjectMetadata(oi),
			NoAuditLog:   true,
			SrcPoolIdx:   poolIdx,
			DataMovement: true,
		})
		if err != nil {
			return fmt.Errorf("%s: NewMultipartUpload() %w", opName, err)
		}
		defer z.AbortMultipartUpload(ctx, bucket, oi.Name, res.UploadID, ObjectOptions{NoAuditLog: true, DataMovement: true})

		parts := make([]CompletePart, len(oi.Parts))
		for i, part := range oi.Parts {
			hr, err := hash.NewReader(ctx, io.LimitReader(gr, part.Size), part.Size, "", "", part.ActualSize)
			if err != nil {
				return fmt.Errorf("%s: hash.NewReader() %w", opName, err)
			}
			pi, err := z.PutObjectPart(ctx, bucket, oi.Name, res.UploadID,
				part.Number,
				NewPutObjReader(hr),
				ObjectOptions{
					DataMovement: true,
					PreserveETag: part.ETag,
					IndexCB:      func() []byte { return part.Index },
					NoAuditLog:   true,
				})
			if err != nil {
				return fmt.Errorf("%s: PutObjectPart() %w", opName, err)
			}
			parts[i] = CompletePart{
				ETag:           pi.ETag,
				PartNumber:     pi.PartNumber,
				ChecksumCRC32:  pi.ChecksumCRC32,
				ChecksumCRC32C: pi.ChecksumCRC32C,
				ChecksumSHA256: pi.ChecksumSHA256,
				ChecksumSHA1:   pi.ChecksumSHA1,
			}
		}
		_, err = z.CompleteMultipartUpload(ctx, bucket, oi.Name, res.UploadID, parts, ObjectOptions{
			VersionID:    oi.VersionID,
			SrcPoolIdx:   poolIdx,
			DataMovement: true,
			MTime:        oi.ModTime,
			NoAuditLog:   true,
		})
		if err != nil {
			err = fmt.Errorf("%s: CompleteMultipartUpload() %w", opName, err)
		}
		return err
	}

	hr, err := hash.NewReader(ctx, io.LimitReader(gr, oi.Size), oi.Size, "", "", actualSize)
	if err != nil {
		return fmt.Errorf("%s: hash.NewReader() %w", opName, err)
	}
	_, err = z.PutObject(ctx, bucket, oi.Name, NewPutObjReader(hr), ObjectOptions{
		DataMovement: true,
		SrcPoolIdx:   poolIdx,
		VersionID:    oi.VersionID,
		MTime:        oi.ModTime,
		UserDefined:  migrationObjectMetadata(oi),
		PreserveETag: oi.ETag,
		IndexCB:      func() []byte { return oi.Parts[0].Index },
		NoAuditLog:   true,
	})
	if err != nil {
		err = fmt.Errorf("%s: PutObject() %w", opName, err)
	}
	return err
}

// migrationBucketPolicy holds the per-bucket policies loaded once per
// decommission or rebalance bucket walk.
type migrationBucketPolicy struct {
	vc                 *versioning.Versioning
	lc                 *lifecycle.Lifecycle
	lifecycleUpdatedAt time.Time
	lr                 objectlock.Retention
	rcfg               *replication.Config
}

func loadMigrationBucketPolicy(ctx context.Context, bucket string) (migrationBucketPolicy, error) {
	var p migrationBucketPolicy
	if bucket == minioMetaBucket {
		return p, nil
	}
	var err error
	if p.vc, err = globalBucketVersioningSys.Get(bucket); err != nil {
		return p, err
	}
	if p.lc, p.lifecycleUpdatedAt, err = globalBucketMetadataSys.GetLifecycleConfig(bucket); err != nil && !errors.Is(err, BucketLifecycleNotFound{Bucket: bucket}) {
		return p, err
	}
	if p.lr, err = globalBucketObjectLockSys.Get(bucket); err != nil {
		return p, err
	}
	if p.rcfg, err = getReplicationConfig(ctx, bucket); err != nil {
		return p, err
	}
	return p, nil
}

// filterLifecycle returns an ILM deletion action that migration must handle
// before retiring the source copy, or NoneAction. When expireRestored is true
// (decommission), an expired restored copy is removed immediately.
func (p migrationBucketPolicy) filterLifecycle(ctx context.Context, z *erasureServerPools, bucket, object string, fi FileInfo, history *migrationHistory, expireRestored bool) lifecycle.Action {
	if p.lc == nil {
		return lifecycle.NoneAction
	}
	history.loadTier(ctx, z, bucket, object)
	versioned := p.vc != nil && p.vc.Versioned(object)
	objInfo := fi.ToObjectInfo(bucket, object, versioned)

	evt := evalActionFromLifecycle(ctx, *p.lc, p.lr, p.rcfg, objInfo)
	switch {
	case evt.Action.DeleteRestored():
		if expireRestored {
			applyExpiryOnTransitionedObject(ctx, z, objInfo, evt, lcEventSrc_Decom)
		}
		return lifecycle.NoneAction
	case evt.Action == lifecycle.DeleteAction && versioned:
		// Expiring the latest version in a versioned bucket only adds a delete
		// marker; the version itself stays as noncurrent and must move.
		return lifecycle.NoneAction
	case evt.Action.Delete() && !z.migrationExpiryApplies(ctx, objInfo, evt, history):
		return lifecycle.NoneAction
	case evt.Action.Delete():
		return evt.Action
	default:
		return lifecycle.NoneAction
	}
}

// checkDataMovementCopies rejects moving a version when another pool holds a
// newer copy of it. While the caller holds the pools-layer object lock, the
// returned resolver serves the set layer's reconciliation from the same reads.
func (z *erasureServerPools) checkDataMovementCopies(ctx context.Context, bucket, object string, opts ObjectOptions) (GetObjectInfoFn, error) {
	if opts.MTime.IsZero() {
		return nil, errInvalidArgument
	}
	if !opts.NoLock {
		lk := z.NewNSLock(bucket, object)
		lkctx, err := lk.GetRLock(ctx, globalOperationTimeout)
		if err != nil {
			return nil, err
		}
		ctx = lkctx.Context()
		defer lk.RUnlock(lkctx)
	}
	versionID := normalizeVersionID(opts.VersionID)
	copies, err := z.objectPoolInfos(ctx, bucket, object, ObjectOptions{VersionID: versionID, NoAuditLog: true})
	if err != nil && !isErrObjectNotFound(err) && !isErrVersionNotFound(err) {
		return nil, err
	}
	sourcePresent := false
	for _, copy := range copies {
		if copy.Index == opts.SrcPoolIdx && copy.ObjInfo.ModTime.Equal(opts.MTime) && copy.ObjInfo.DeleteMarker == opts.DeleteMarker {
			sourcePresent = true
		}
	}
	if !sourcePresent {
		return nil, VersionNotFound{Bucket: bucket, Object: decodeDirObject(object), VersionID: versionID}
	}
	for _, copy := range copies {
		if copy.Index != opts.SrcPoolIdx && copy.ObjInfo.ModTime.After(opts.MTime) {
			return nil, DataMovementOverwriteErr{Bucket: bucket, Object: object, VersionID: opts.VersionID, Err: errDataMovementSuperseded}
		}
	}
	if winner := copies[0]; winner.Index != opts.SrcPoolIdx && winner.ObjInfo.ModTime.Equal(opts.MTime) {
		for _, copy := range copies {
			if copy.Index == opts.SrcPoolIdx && (copy.ObjInfo.ETag != winner.ObjInfo.ETag || copy.ObjInfo.DeleteMarker != winner.ObjInfo.DeleteMarker || copy.ObjInfo.Size != winner.ObjInfo.Size) {
				return nil, DataMovementOverwriteErr{Bucket: bucket, Object: object, VersionID: opts.VersionID, Err: errDataMovementSuperseded}
			}
		}
	}
	return func(ctx context.Context, b, o string, ropts ObjectOptions) (ObjectInfo, error) {
		ropts.VersionID = normalizeVersionID(ropts.VersionID)
		if b != bucket || o != object || ropts.VersionID != versionID {
			return z.replicaObjectInfo(ctx, b, o, ropts)
		}
		return replicaCopiesInfo(copies, err, bucket, object, versionID)
	}, nil
}

type migrationExpiredVersion struct {
	version            FileInfo
	event              lifecycle.Event
	lifecycleUpdatedAt time.Time
	source             lcEventSrc
}

// applyMigrationExpiry runs the logical expiry path before migration retires
// any remaining source copies.
func (z *erasureServerPools) applyMigrationExpiry(ctx context.Context, bucket, object string, source int, expired []migrationExpiredVersion) error {
	if len(expired) == 0 {
		return nil
	}

	lc, lifecycleUpdatedAt, err := globalBucketMetadataSys.GetLifecycleConfig(bucket)
	if err != nil {
		return PreConditionFailed{}
	}
	for _, pending := range expired {
		if !pending.lifecycleUpdatedAt.Equal(lifecycleUpdatedAt) {
			return PreConditionFailed{}
		}
	}
	lr, err := globalBucketObjectLockSys.Get(bucket)
	if err != nil {
		return err
	}
	rcfg, err := getReplicationConfig(ctx, bucket)
	if err != nil {
		return err
	}
	encodedObject := encodeDirObject(object)
	seenDeleteAll := false
	eventSource := lcEventSrc_Decom
	for _, pending := range expired {
		if pending.source != lcEventSrc_None {
			eventSource = pending.source
			break
		}
	}

	for _, pending := range expired {
		if pending.event.Action.DeleteAll() {
			if seenDeleteAll {
				continue
			}
			seenDeleteAll = true
		}

		versionID := normalizeVersionID(pending.version.VersionID)
		copies, err := z.objectPoolInfos(ctx, bucket, encodedObject, ObjectOptions{
			VersionID:  versionID,
			NoAuditLog: true,
		})
		if isErrObjectNotFound(err) || isErrVersionNotFound(err) {
			continue
		}
		if err != nil {
			return err
		}

		current := copies[0].ObjInfo
		for _, copy := range copies {
			if copy.Index == source {
				current = copy.ObjInfo
				break
			}
		}
		current.Bucket = bucket
		current.Name = object
		currentEvent := evalActionFromLifecycle(ctx, *lc, lr, rcfg, current)
		if currentEvent.Action != pending.event.Action {
			return PreConditionFailed{}
		}

		var ok bool
		if current.TransitionedObject.Status != "" && !pending.event.Action.DeleteAll() {
			ok = applyExpiryOnTransitionedObject(ctx, z, current, pending.event, eventSource)
		} else {
			ok = applyExpiryOnNonTransitionedObjects(ctx, z, current, pending.event, eventSource)
		}
		if ok {
			continue
		}

		if _, err := z.objectPoolInfos(ctx, bucket, encodedObject, ObjectOptions{VersionID: versionID, NoAuditLog: true}); err == nil {
			return PreConditionFailed{}
		} else if !isErrObjectNotFound(err) && !isErrVersionNotFound(err) {
			return err
		}
	}
	return nil
}

// removeMovedVersions retires only the source versions in the walker's
// snapshot and counts how many are absent afterwards, reusing a single
// object write lock across both steps.
func (z *erasureServerPools) removeMovedVersions(ctx context.Context, bucket, object string, source int, versions []FileInfo, expired []migrationExpiredVersion) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	expiryErr := z.applyMigrationExpiry(ctx, bucket, object, source, expired)
	if len(versions) == 0 {
		return 0, expiryErr
	}
	encoded := encodeDirObject(object)
	lk := z.NewNSLock(bucket, encoded)
	lkctx, lockErr := lk.GetLock(ctx, globalOperationTimeout)
	if lockErr != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if expiryErr != nil {
			return 0, expiryErr
		}
		return 0, lockErr
	}
	defer lk.Unlock(lkctx)
	lctx := lkctx.Context()

	retireErr := expiryErr
	if retireErr == nil {
		retireErr = z.retireMovedVersionsLocked(lctx, bucket, encoded, source, versions, expired)
	}
	removed, countErr := z.serverPools[source].getHashedSet(encoded).countAbsentMigrationVersions(lctx, bucket, encoded, versions)
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if retireErr != nil {
		return removed, retireErr
	}
	return removed, countErr
}

// retireMovedVersions retires source copies after applying any pending ILM
// expiries. Decommission calls countAbsentMigrationVersions separately after
// removeFreeVersions.
func (z *erasureServerPools) retireMovedVersions(ctx context.Context, bucket, object string, source int, versions []FileInfo, expired []migrationExpiredVersion) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := z.applyMigrationExpiry(ctx, bucket, object, source, expired); err != nil {
		return err
	}
	if len(versions) == 0 {
		return nil
	}
	encoded := encodeDirObject(object)
	lk := z.NewNSLock(bucket, encoded)
	lkctx, err := lk.GetLock(ctx, globalOperationTimeout)
	if err != nil {
		return err
	}
	defer lk.Unlock(lkctx)
	return z.retireMovedVersionsLocked(lkctx.Context(), bucket, encoded, source, versions, expired)
}

func (z *erasureServerPools) retireMovedVersionsLocked(ctx context.Context, bucket, encodedObject string, source int, versions []FileInfo, expired []migrationExpiredVersion) error {
	for _, version := range versions {
		vid := normalizeVersionID(version.VersionID)
		expiredVersion := isExpiredVersion(expired, version)
		copies, err := z.objectPoolInfos(ctx, bucket, encodedObject, ObjectOptions{VersionID: vid, NoAuditLog: true})
		if isErrObjectNotFound(err) || isErrVersionNotFound(err) {
			continue
		}
		if err != nil {
			return err
		}
		var src *ObjectInfo
		var retained []PoolObjInfo
		for _, copy := range copies {
			if copy.Index == source {
				src = &copy.ObjInfo
			} else {
				retained = append(retained, copy)
			}
		}
		if src == nil {
			continue
		}
		if !src.ModTime.Equal(version.ModTime) || src.DeleteMarker != version.Deleted {
			return PreConditionFailed{}
		}
		if expiredVersion {
			continue
		}
		if len(retained) == 0 || retained[0].ObjInfo.ModTime.Before(src.ModTime) {
			return PreConditionFailed{}
		}
		_, err = z.serverPools[source].DeleteObject(ctx, bucket, encodedObject, ObjectOptions{
			VersionID: vid, NoLock: true, NoAuditLog: true,
			SkipFreeVersion: true,
		})
		if err != nil && !isErrObjectNotFound(err) && !isErrVersionNotFound(err) {
			return err
		}
	}
	return nil
}

// ilmDeletesVersionOnly reports whether the ILM action deletes only the
// addressed version rather than all versions or a restored copy.
func ilmDeletesVersionOnly(action lifecycle.Action) bool {
	return action == lifecycle.DeleteAction || action == lifecycle.DeleteVersionAction
}

func isExpiredVersion(expired []migrationExpiredVersion, version FileInfo) bool {
	for _, pending := range expired {
		fi := pending.version
		if fi.VersionID == version.VersionID && fi.ModTime.Equal(version.ModTime) && fi.Deleted == version.Deleted {
			return true
		}
	}
	return false
}

// migrationHistoryLoaded, when a test sets it, is told each time a migration
// walk evaluates the all-pool lifecycle history of a key.
var migrationHistoryLoaded func(object string)

// migrationHistory caches one multi-pool snapshot per key during a decommission
// or rebalance walk so both tier-ownership and lifecycle prechecks reuse the
// same drive read.
type migrationHistory struct {
	snapLoaded  bool
	snap        multiPoolSnapshot
	tierLoaded  bool
	tierBlocked bool
	loaded      bool
	all         lifecycleAllPools
}

func (h *migrationHistory) loadSnapshot(ctx context.Context, z *erasureServerPools, bucket, object string) {
	if h.snapLoaded {
		return
	}
	h.snap = z.readMultiPoolSnapshot(ctx, bucket, encodeDirObject(object))
	h.snapLoaded = true
}

// loadTier checks whether any drive holds a live tier revision before moving
// the first version of a key.
func (h *migrationHistory) loadTier(ctx context.Context, z *erasureServerPools, bucket, object string) {
	if h.tierLoaded {
		return
	}
	h.loadSnapshot(ctx, z, bucket, object)
	tier, err := h.snap.tierHistory()
	h.tierBlocked = err != nil || len(tier.liveTuples) != 0
	h.tierLoaded = true
}

// migrationExpiryApplies reports whether the ILM expiry evt applies with the
// versions of the object in all pools.
func (z *erasureServerPools) migrationExpiryApplies(ctx context.Context, oi ObjectInfo, evt lifecycle.Event, h *migrationHistory) bool {
	opts := ObjectOptions{
		Expiration:       ExpirationOptions{Expire: true},
		Versioned:        globalBucketVersioningSys.PrefixEnabled(oi.Bucket, oi.Name),
		VersionSuspended: globalBucketVersioningSys.PrefixSuspended(oi.Bucket, oi.Name),
	}
	if evt.Action.DeleteVersioned() {
		opts.VersionID = oi.VersionID
	}
	if evt.Action.DeleteAll() {
		if h == nil {
			h = &migrationHistory{}
		}
		h.loadTier(ctx, z, oi.Bucket, oi.Name)
		if h.tierBlocked {
			return false
		}
		opts.DeletePrefix = true
	}
	opts.Transition.ExpireRestored = evt.Action.DeleteRestored()
	if !z.expiryNeedsAllPools(opts) {
		return true
	}
	object := encodeDirObject(oi.Name)
	if h == nil {
		h = &migrationHistory{}
	}
	if !h.loaded {
		lc, lr, rcfg, err := z.lifecycleConfigs(ctx, oi.Bucket)
		if err != nil {
			h.all.err = err
		} else {
			h.loadSnapshot(ctx, z, oi.Bucket, oi.Name)
			h.all.versions, h.all.events, h.all.err = h.snap.lifecycleEvents(ctx, lc, lr, rcfg)
		}
		h.loaded = true
		if f := migrationHistoryLoaded; f != nil {
			f(oi.Name)
		}
	}
	return h.all.expiryApplies(oi.Bucket, object, opts) == nil
}
