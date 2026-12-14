// Copyright (c) 2026 Feng Ruohang
//
// This file is part of Silo Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	madmin "github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7/pkg/set"
	"github.com/minio/minio/internal/bucket/lifecycle"
	"github.com/minio/minio/internal/bucket/replication"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/pgsty/silo-pkg/v3/sync/errgroup"
)

// poolLookups reads the addressed version in every pool in parallel,
// including pools draining their contents. The caller must hold the
// pools-layer object lock.
func (z *erasureServerPools) poolLookups(ctx context.Context, bucket, object string, opts ObjectOptions) ([]ObjectInfo, []error) {
	opts.NoLock = true
	opts.CheckPrecondFn = nil
	n := len(z.serverPools)
	infos := make([]ObjectInfo, n)
	errs := make([]error, n)
	if n == 1 {
		infos[0], errs[0] = z.serverPools[0].GetObjectInfo(ctx, bucket, object, opts)
		return infos, errs
	}
	isMeta := isMinioMetaBucketName(bucket)
	var wg sync.WaitGroup
	for i, pool := range z.serverPools {
		wg.Add(1)
		go func(i int, pool *erasureSets) {
			defer wg.Done()
			popts := opts
			var ev metaEvidence
			if isMeta {
				popts.metaEvidence, popts.FastGetObjInfo = &ev, false
			}
			infos[i], errs[i] = pool.GetObjectInfo(ctx, bucket, object, popts)
			// As for reads: a metadata-bucket object is absent from a
			// pool only if its drives rule out a copy.
			if isMeta && !infos[i].DeleteMarker && (isErrObjectNotFound(errs[i]) || isErrVersionNotFound(errs[i])) && !ev.provesAbsence() {
				errs[i] = metaAbsenceUnproven(bucket, object)
			}
		}(i, pool)
	}
	wg.Wait()
	return infos, errs
}

// poolCopy reports whether a pool's lookup found a copy: a version or a
// delete marker.
func poolCopy(oi ObjectInfo, err error) bool {
	return err == nil || (oi.DeleteMarker && (isErrObjectNotFound(err) || isErrMethodNotAllowed(err)))
}

// sortPoolCopies orders copies newest first, ties to the lowest pool, as
// reads do.
func sortPoolCopies(copies []PoolObjInfo) {
	sort.Slice(copies, func(i, j int) bool {
		a, b := copies[i], copies[j]
		if a.ObjInfo.ModTime.Equal(b.ObjInfo.ModTime) {
			return a.Index < b.Index
		}
		return a.ObjInfo.ModTime.After(b.ObjInfo.ModTime)
	})
}

// objectPoolInfos returns the copies of the addressed version, newest first.
// It fails unless every pool answers. The caller must hold the pools-layer
// object lock.
func (z *erasureServerPools) objectPoolInfos(ctx context.Context, bucket, object string, opts ObjectOptions) ([]PoolObjInfo, error) {
	infos, errs := z.poolLookups(ctx, bucket, object, opts)
	var copies []PoolObjInfo
	for i, err := range errs {
		if poolCopy(infos[i], err) {
			copies = append(copies, PoolObjInfo{Index: i, ObjInfo: infos[i]})
			continue
		}
		if !isErrObjectNotFound(err) && !isErrVersionNotFound(err) {
			return nil, err
		}
	}
	sortPoolCopies(copies)
	if len(copies) == 0 {
		if opts.VersionID != "" {
			return nil, VersionNotFound{Bucket: bucket, Object: decodeDirObject(object), VersionID: opts.VersionID}
		}
		return nil, ObjectNotFound{Bucket: bucket, Object: decodeDirObject(object)}
	}
	return copies, nil
}

// checkCurrentPreconditions evaluates the public write conditions in
// opts.CheckPrecondFn against the logical current object across pools,
// including draining pools. The pool that receives a write may be empty or
// hold a stale copy, so its local state cannot decide the condition. A
// current delete marker reads as an absent key: If-Match then fails with
// ObjectNotFound and If-None-Match may proceed. An unreadable pool may hold
// the newest object; it is not absence, and its error is returned without
// evaluating the condition. The caller must hold the pools-layer object lock
// and, once the condition is accepted, clear the callback so the destination
// does not evaluate it again against its local copy.
func (z *erasureServerPools) checkCurrentPreconditions(ctx context.Context, bucket, object string, opts ObjectOptions) error {
	copies, err := z.objectPoolInfos(ctx, bucket, object, ObjectOptions{
		VersionID:        "", // Compare the current object, not the write's version.
		Versioned:        opts.Versioned,
		VersionSuspended: opts.VersionSuspended,
		NoAuditLog:       true,
	})
	if err == nil && copies[0].ObjInfo.DeleteMarker {
		err = toObjectErr(errFileNotFound, bucket, decodeDirObject(object))
	}
	switch {
	case err == nil:
		if opts.CheckPrecondFn(copies[0].ObjInfo) {
			return PreConditionFailed{}
		}
		return nil
	case !isErrObjectNotFound(err) && !isErrVersionNotFound(err):
		return err
	case opts.HasIfMatch:
		return err
	default:
		return nil
	}
}

// Healing also commits object metadata. Both queued healing and drive healing
// must use the same namespace as pooled writes, rather than racing them under
// a destination set's independent namespace.
func (z *erasureServerPools) healObjectInPool(ctx context.Context, er *erasureObjects, bucket, object, versionID string, opts madmin.HealOpts) (madmin.HealResultItem, error) {
	if !z.SinglePool() && !opts.NoLock {
		lk := z.NewNSLock(bucket, object)
		lkctx, err := lk.GetLock(ctx, globalOperationTimeout)
		if err != nil {
			return madmin.HealResultItem{}, err
		}
		ctx = lkctx.Context()
		defer lk.Unlock(lkctx)
		opts.NoLock = true
	}
	return er.HealObject(ctx, bucket, object, versionID, opts)
}

// mergePoolLockState resolves each independently ordered field. An ordered
// removal is a value in its own right; an absent unordered field is not one.
func mergePoolLockState(copies []PoolObjInfo) objectLockState {
	return reducePoolLockState(copies, storedObjectLockState)
}

func replaceObjectLockMetadata(metadata map[string]string, state objectLockState) {
	for _, key := range []string{
		strings.ToLower(xhttp.AmzObjectLockMode), strings.ToLower(xhttp.AmzObjectLockRetainUntilDate),
		strings.ToLower(xhttp.AmzObjectLockLegalHold),
		ReservedMetadataPrefixLower + ObjectLockRetentionTimestamp,
		ReservedMetadataPrefixLower + ObjectLockLegalHoldTimestamp,
	} {
		// Metadata updates use maps.Copy at the set layer. Empty values also
		// clear a previous value there, including timestamp-only removals.
		if _, exists := metadata[key]; exists {
			metadata[key] = ""
		}
	}
	state.restoreRetention(metadata)
	state.restoreLegalHold(metadata)
}

// copiesOfLatestWrite takes the copies of one version, sorted newest first.
// A UUID identifies a single write. The null version is reused on overwrite,
// but copies made by data movement preserve the original modification time.
func copiesOfLatestWrite(copies []PoolObjInfo) []PoolObjInfo {
	if normalizeVersionID(copies[0].ObjInfo.VersionID) != nullVersionID {
		return copies
	}
	n := 1
	for n < len(copies) && copies[n].ObjInfo.ModTime.Equal(copies[0].ObjInfo.ModTime) {
		n++
	}
	return copies[:n]
}

func mergedPoolObjectInfo(copies []PoolObjInfo) ObjectInfo {
	oi := copies[0].ObjInfo
	oi.UserDefined = maps.Clone(oi.UserDefined)
	if oi.UserDefined == nil {
		oi.UserDefined = make(map[string]string)
	}
	replaceObjectLockMetadata(oi.UserDefined, mergePoolLockState(copies))
	// Unlike Object Lock, tag revisions only apply to the same write.
	for _, copy := range copiesOfLatestWrite(copies)[1:] {
		ts := copy.ObjInfo.UserDefined[ReservedMetadataPrefixLower+TaggingTimestamp]
		stamp, _ := time.Parse(time.RFC3339Nano, ts)
		if olderThan(oi.UserDefined[ReservedMetadataPrefixLower+TaggingTimestamp], stamp) {
			oi.UserDefined[ReservedMetadataPrefixLower+TaggingTimestamp] = ts
			oi.UserTags = copy.ObjInfo.UserTags
		}
	}
	return oi
}

func (z *erasureServerPools) replicaObjectInfo(ctx context.Context, bucket, object string, opts ObjectOptions) (ObjectInfo, error) {
	if opts.VersionID == "" {
		opts.VersionID = nullVersionID
	}
	copies, err := z.objectPoolInfos(ctx, bucket, object, opts)
	return replicaCopiesInfo(copies, err, bucket, object, opts.VersionID)
}

func replicaCopiesInfo(copies []PoolObjInfo, err error, bucket, object, versionID string) (ObjectInfo, error) {
	if err != nil {
		return ObjectInfo{}, err
	}
	if copies[0].ObjInfo.DeleteMarker {
		return copies[0].ObjInfo, MethodNotAllowed{Bucket: bucket, Object: decodeDirObject(object), VersionID: versionID}
	}
	return mergedPoolObjectInfo(copies), nil
}

// metadataPoolInfos resolves an unqualified metadata request to one logical
// version before collecting its copies, rather than mixing different versions.
func (z *erasureServerPools) metadataPoolInfos(ctx context.Context, bucket, object string, opts ObjectOptions) ([]PoolObjInfo, error) {
	copies, err := z.objectPoolInfos(ctx, bucket, object, opts)
	if err != nil {
		return nil, err
	}
	if copies[0].ObjInfo.DeleteMarker {
		return nil, MethodNotAllowed{Bucket: bucket, Object: decodeDirObject(object), VersionID: opts.VersionID}
	}
	if opts.VersionID == "" {
		opts.VersionID = copies[0].ObjInfo.VersionID
		if opts.VersionID == "" {
			opts.VersionID = nullVersionID
		}
		return z.objectPoolInfos(ctx, bucket, object, opts)
	}
	return copies, nil
}

func (z *erasureServerPools) updatePoolMetadata(ctx context.Context, bucket, object string, opts ObjectOptions) (ObjectInfo, error) {
	copies, err := z.metadataPoolInfos(ctx, bucket, object, opts)
	if err != nil {
		return ObjectInfo{}, err
	}
	updated := mergedPoolObjectInfo(copies)
	before := maps.Clone(updated.UserDefined)
	if opts.EvalMetadataFn != nil {
		if _, err := opts.EvalMetadataFn(&updated, nil); err != nil {
			return ObjectInfo{}, err
		}
	}
	changes := make(map[string]string)
	for key, value := range updated.UserDefined {
		if prior, ok := before[key]; !ok || prior != value {
			changes[key] = value
		}
	}
	for key := range before {
		if _, ok := updated.UserDefined[key]; !ok {
			changes[key] = ""
		}
	}
	// Metadata callbacks may explicitly replace tags in the raw write map.
	// Otherwise retain the merged value from the ObjectInfo read model.
	tags, ok := updated.UserDefined[xhttp.AmzObjectTagging]
	if !ok {
		tags = updated.UserTags
	}
	state := storedObjectLockState(updated.UserDefined)
	opts.VersionID = updated.VersionID
	if opts.VersionID == "" {
		opts.VersionID = nullVersionID
	}
	opts.NoLock = true
	opts.EvalMetadataFn = func(oi *ObjectInfo, _ error) (ReplicateDecision, error) {
		maps.Copy(oi.UserDefined, changes)
		replaceObjectLockMetadata(oi.UserDefined, state)
		// Reassemble the tag value and its ordering timestamp for storage.
		if tags != "" || oi.UserTags != "" {
			oi.UserDefined[xhttp.AmzObjectTagging] = tags
		}
		key := ReservedMetadataPrefixLower + TaggingTimestamp
		if value, exists := updated.UserDefined[key]; exists || oi.UserDefined[key] != "" {
			oi.UserDefined[key] = value
		}
		return ReplicateDecision{}, nil
	}
	var primary ObjectInfo
	// Do not give an earlier write the current object's metadata or MTime.
	for _, copy := range copiesOfLatestWrite(copies) {
		oi, err := z.serverPools[copy.Index].PutObjectMetadata(ctx, bucket, object, opts)
		if err != nil {
			return ObjectInfo{}, err
		}
		if copy.Index == copies[0].Index {
			primary = oi
		}
	}
	return primary, nil
}

// Pass the stored tag value explicitly: ObjectInfo.UserDefined excludes it,
// whereas FileInfo.Metadata retains the raw storage key.
func reconcileStoredObjectTags(metadata map[string]string, storedTags, storedTimestamp string) {
	key := ReservedMetadataPrefixLower + TaggingTimestamp
	stamp, err := time.Parse(time.RFC3339Nano, storedTimestamp)
	if err != nil {
		return
	}
	incoming, err := time.Parse(time.RFC3339Nano, metadata[key])
	if err != nil || !stamp.Before(incoming) {
		metadata[key] = storedTimestamp
		metadata[xhttp.AmzObjectTagging] = storedTags
	}
}

// Local metadata mutations must advance the revision they overwrite, even when
// a request's clock or lock acquisition order is behind the stored revision.
// Replica writes use reconcileStoredObjectTags instead of minting a revision.
func monotonicMetadataTimestamp(incoming, stored string) string {
	requested, err := time.Parse(time.RFC3339Nano, incoming)
	if err != nil {
		return incoming
	}
	current, err := time.Parse(time.RFC3339Nano, stored)
	if err != nil || requested.After(current) {
		return incoming
	}
	return current.Add(time.Nanosecond).UTC().Format(time.RFC3339Nano)
}

// A restored version still owns its tier reference even while IsRemote is
// false. Only the last copy of a reference may schedule its contents for GC.
func sharesTierObject(oi ObjectInfo, copies []PoolObjInfo) bool {
	ref := oi.TransitionedObject
	if ref.Status != lifecycle.TransitionComplete {
		return false
	}
	for _, copy := range copies {
		other := copy.ObjInfo.TransitionedObject
		if other.Status == lifecycle.TransitionComplete && ref.Tier == other.Tier && ref.Name == other.Name && ref.VersionID == other.VersionID {
			return true
		}
	}
	return false
}

// deleteNonKeptCopies removes every copy in copies other than keepPool while
// suppressing premature tier GC whenever kept or any remaining copy still
// references the same remote tier object.
func (z *erasureServerPools) deleteNonKeptCopies(ctx context.Context, bucket, object string, copies, kept []PoolObjInfo, keepPool int, opts ObjectOptions) error {
	for i, copy := range copies {
		if copy.Index == keepPool {
			continue
		}
		deleteOpts := opts
		deleteOpts.SkipFreeVersion = opts.SkipFreeVersion || sharesTierObject(copy.ObjInfo, kept) || sharesTierObject(copy.ObjInfo, copies[i+1:])
		if _, err := z.serverPools[copy.Index].DeleteObject(ctx, bucket, object, deleteOpts); err != nil && !isErrObjectNotFound(err) && !isErrVersionNotFound(err) {
			return err
		}
	}
	return nil
}

// retireReplicaCopies runs only after committing a replacement. Failures are
// returned to the caller, so a stale copy cannot be hidden behind a successful
// response. Data movement owns its source cleanup and does not use this helper.
func (z *erasureServerPools) retireReplicaCopies(ctx context.Context, bucket, object string, keep int, oi ObjectInfo) error {
	versionID := normalizeVersionID(oi.VersionID)
	copies, err := z.objectPoolInfos(ctx, bucket, object, ObjectOptions{VersionID: versionID})
	if err != nil {
		return err
	}
	var retained []PoolObjInfo
	for _, copy := range copies {
		if copy.Index == keep {
			retained = []PoolObjInfo{copy}
			break
		}
	}
	if len(retained) == 0 {
		return VersionNotFound{Bucket: bucket, Object: decodeDirObject(object), VersionID: versionID}
	}
	return z.deleteNonKeptCopies(ctx, bucket, object, copies, retained, keep, ObjectOptions{
		VersionID: versionID, NoLock: true, NoAuditLog: true,
	})
}

// dataBehindMarker returns the data copies of an addressed version when
// its newest copy is a marker. Keep the original order and slice intact for
// metadata callbacks and cleanup.
func dataBehindMarker(copies []PoolObjInfo) []PoolObjInfo {
	if len(copies) < 2 || !copies[0].ObjInfo.DeleteMarker {
		return nil
	}
	var data []PoolObjInfo
	for _, c := range copies[1:] {
		if !c.ObjInfo.DeleteMarker {
			data = append(data, c)
		}
	}
	return data
}

// deleteObjectReconciled checks the logical version and removes its copies
// under the same lock as pooled writers.
func (z *erasureServerPools) deleteObjectReconciled(ctx context.Context, bucket, object string, opts ObjectOptions) (ObjectInfo, error) {
	copies, err := z.objectPoolInfos(ctx, bucket, object, opts)
	if err != nil {
		if opts.needsPurgeProof() && (isErrObjectNotFound(err) || isErrVersionNotFound(err)) {
			if quorumErr := z.checkPurgeAbsent(ctx, bucket, object, opts.VersionID); quorumErr != nil {
				return ObjectInfo{}, quorumErr
			}
		}
		return ObjectInfo{}, err
	}
	primary := copies[0]
	if opts.CheckPrecondFn != nil && opts.CheckPrecondFn(primary.ObjInfo) {
		return ObjectInfo{}, PreConditionFailed{}
	}
	opts.CheckPrecondFn = nil
	opts.NoLock = true
	if opts.EvalRetentionBypassFn != nil || opts.EvalMetadataFn != nil {
		logical := primary.ObjInfo
		var gerr error
		switch {
		case logical.DeleteMarker:
			// Markers can be deleted by version ID. Match the set layer's
			// callback inputs instead of rejecting them as metadata updates.
			gerr = toObjectErr(errMethodNotAllowed, bucket, object)
			if opts.VersionID == "" || opts.DeleteMarker {
				gerr = toObjectErr(errFileNotFound, bucket, object)
			}
		case opts.VersionID != "":
			// An addressed version already resolved every copy above.
			logical = mergedPoolObjectInfo(copies)
		case !opts.Versioned && !opts.DeleteMarker:
			// An unqualified delete when versioning is not active for this key
			// removes or replaces the null version in every pool that holds one,
			// even if a newer non-null version is current for reads.
			nullOpts := opts
			nullOpts.VersionID = nullVersionID
			nullCopies, err := z.objectPoolInfos(ctx, bucket, object, nullOpts)
			switch {
			case err == nil:
				if nullCopies[0].ObjInfo.DeleteMarker {
					gerr = toObjectErr(errFileNotFound, bucket, object)
					logical = nullCopies[0].ObjInfo
				} else {
					logical = mergedPoolObjectInfo(nullCopies)
				}
			case isErrObjectNotFound(err) || isErrVersionNotFound(err):
				gerr = toObjectErr(errFileNotFound, bucket, object)
			default:
				return ObjectInfo{}, err
			}
		default:
			versions, err := z.metadataPoolInfos(ctx, bucket, object, opts)
			if err != nil {
				return ObjectInfo{}, err
			}
			logical = mergedPoolObjectInfo(versions)
		}
		// Check retention before scheduling replication or deleting any copy.
		if opts.EvalRetentionBypassFn != nil {
			if err := opts.EvalRetentionBypassFn(logical, gerr); err != nil {
				return ObjectInfo{}, err
			}
			// An addressed delete also removes data behind a marker. Check
			// its merged protection while keeping the marker for metadata.
			if opts.VersionID != "" {
				if data := dataBehindMarker(copies); len(data) > 0 {
					if err := opts.EvalRetentionBypassFn(mergedPoolObjectInfo(data), nil); err != nil {
						return ObjectInfo{}, err
					}
				}
			}
			opts.EvalRetentionBypassFn = nil
			if !opts.Versioned && !opts.DeleteMarker && opts.VersionID == "" {
				opts.RefuseLockedOverwrite = false
			}
		} else if opts.RefuseLockedOverwrite && !opts.Versioned && !opts.DeleteMarker && opts.VersionID == "" {
			if err := refuseLockedMarkerOverwrite(ctx, bucket, object, nullVersionID, logical, gerr); err != nil {
				return ObjectInfo{}, err
			}
			opts.RefuseLockedOverwrite = false
		}
		if opts.EvalMetadataFn != nil {
			decision, err := opts.EvalMetadataFn(&logical, gerr)
			if err != nil {
				return ObjectInfo{}, err
			}
			if err := opts.registerDeleteReplication(decision, logical, copies[1:]...); err != nil {
				return ObjectInfo{}, err
			}
			opts.EvalMetadataFn = nil
		}
	}
	if opts.deleteUpdate != nil {
		if err := opts.resolveDeleteReplication(primary.ObjInfo, copies[1:]...); err != nil {
			return ObjectInfo{}, err
		}
	}
	if opts.isVersionPurge() {
		// A missing pool may have only read-quorum absence. Verify every pool
		// omitted by lookup before mutating the known copies.
		for i, pool := range z.serverPools {
			found := false
			for _, copy := range copies {
				found = found || copy.Index == i
			}
			if !found {
				if err := pool.getHashedSet(object).checkPurgeAbsent(ctx, bucket, object, opts.VersionID); err != nil {
					return ObjectInfo{}, err
				}
			}
		}
	}
	if opts.VersionID == "" && (opts.Versioned || opts.VersionSuspended) {
		// A single new delete marker hides the current version. Older versions
		// remain history and must not be removed by an unqualified DELETE.
		oi, err := z.serverPools[primary.Index].DeleteObject(ctx, bucket, object, opts)
		oi.Name = decodeDirObject(object)
		oi.replicationDecision = opts.DeleteReplication.ReplicateDecisionStr
		return oi, err
	}
	// Retire non-authoritative copies first so a failure keeps the
	// authoritative version in place instead of exposing an older copy.
	if err := z.deleteNonKeptCopies(ctx, bucket, object, copies[1:], copies[:1], primary.Index, opts); err != nil {
		return ObjectInfo{}, err
	}
	oi, err := z.serverPools[primary.Index].DeleteObject(ctx, bucket, object, opts)
	oi.Name = decodeDirObject(object)
	oi.replicationDecision = opts.DeleteReplication.ReplicateDecisionStr
	return oi, err
}

// deleteObjectsReconciled removes data while retaining each item's authoritative
// copy until every other pool has completed its cleanup. The caller holds the
// pools-layer write locks and separates marker creation from this batch.
// approved holds the Object Lock state each checked ILM expiry was approved
// with, see ExpirationOptions.ApprovedProtection.
func (z *erasureServerPools) deleteObjectsReconciled(ctx context.Context, bucket string, objects []ObjectToDelete, approved []objectLockState, opts ObjectOptions) ([]DeletedObject, []error) {
	deleted := make([]DeletedObject, len(objects))
	errs := make([]error, len(objects))
	primary := make([]int, len(objects))
	tiered := make([]bool, len(objects))
	lookup := errgroup.WithNErrs(len(objects)).WithConcurrency(32)
	for i, obj := range objects {
		// Preserve the full request identity even if lookup or cleanup fails.
		// The HTTP handler includes replication state in its response-index key.
		deleted[i] = DeletedObject{
			ObjectName:       obj.ObjectName,
			VersionID:        obj.VersionID,
			ReplicationState: obj.ReplicationState(),
		}
		primary[i] = -1
		lookup.Go(func() error {
			copies, err := z.objectPoolInfos(ctx, bucket, obj.ObjectName, ObjectOptions{VersionID: obj.VersionID, NoAuditLog: true})
			if err == nil {
				primary[i] = copies[0].Index
				for _, copy := range copies {
					tiered[i] = tiered[i] || copy.ObjInfo.TransitionedObject.Status == lifecycle.TransitionComplete
				}
			} else if !isErrObjectNotFound(err) && !isErrVersionNotFound(err) {
				if isErrReadQuorum(err) {
					err = InsufficientWriteQuorum{Bucket: bucket, Object: decodeDirObject(obj.ObjectName)}
				}
				errs[i] = err
			}
			return nil
		}, i)
	}
	lookup.Wait()

	type poolBatch struct {
		objects []ObjectToDelete
		indices []int
		deleted []DeletedObject
		errs    []error
	}
	for phase := 0; phase < 2; phase++ {
		batches := make([]poolBatch, len(z.serverPools))
		for i, obj := range objects {
			if errs[i] != nil || tiered[i] {
				continue
			}
			for p := range z.serverPools {
				if (p == primary[i]) != (phase == 1) {
					continue
				}
				batches[p].objects = append(batches[p].objects, obj)
				batches[p].indices = append(batches[p].indices, i)
			}
		}
		// Each phase still uses the set layer's bulk disk I/O and runs pools
		// concurrently. Include apparently absent pools in cleanup: read-quorum
		// absence is not proof that an offline drive holds no remaining copy.
		group := errgroup.WithNErrs(len(z.serverPools))
		for p, pool := range z.serverPools {
			if len(batches[p].objects) == 0 {
				continue
			}
			group.Go(func() error {
				batches[p].deleted, batches[p].errs = pool.DeleteObjects(ctx, bucket, batches[p].objects, opts)
				return nil
			}, p)
		}
		group.Wait()
		for _, batch := range batches {
			for j, i := range batch.indices {
				if errs[i] != nil {
					continue
				}
				if batch.errs[j] != nil {
					errs[i] = batch.errs[j]
				} else if phase == 1 || primary[i] == -1 {
					// With no known primary, a removal in any pool takes
					// precedence over an already absent reply elsewhere.
					if primary[i] == -1 && deleted[i].found && batch.deleted[j].noOp {
						continue
					}
					deleted[i] = batch.deleted[j]
				}
			}
		}
	}
	// Tiered copies can share one remote object, including restored copies.
	// Reuse the existing reconciliation which suppresses premature tier GC.
	// Serializing this uncommon path also keeps duplicate key/version entries
	// in one request from racing their metadata updates under the shared lock.
	for i, obj := range objects {
		if !tiered[i] || errs[i] != nil {
			continue
		}
		deleteOpts := opts
		deleteOpts.VersionID, deleteOpts.NoLock = obj.VersionID, true
		// DeleteObjects already checked ordinary ILM UUID/explicit null
		// versions against all pools. Empty IDs and user deletes have no such
		// authorization; restored-copy expiry uses the single-object path.
		deleteOpts.Expiration.CheckedAllPools = opts.Expiration.Expire && obj.VersionID != ""
		if deleteOpts.Expiration.CheckedAllPools {
			deleteOpts.Expiration.ApprovedProtection = approved[i]
		}
		deleteOpts.DeleteReplication = obj.ReplicationState()
		if opts.PrefixEnabledFn != nil {
			deleteOpts.Versioned = opts.PrefixEnabledFn(obj.ObjectName)
		}
		_, err := z.deleteObjectReconciled(ctx, bucket, obj.ObjectName, deleteOpts)
		if errors.Is(err, errLifecycleNotApplicable) {
			// A later lifecycle rejection did not commit a local purge. Do
			// not let the worker replicate the request's pending decision.
			deleted[i].ReplicationState = ReplicationState{}
		}
		if err != nil && !isErrObjectNotFound(err) && !isErrVersionNotFound(err) {
			errs[i] = err
		} else {
			deleted[i].found = true
		}
	}
	return deleted, errs
}

// An unresolved worker update cannot authorize removal, but a missing
// version still requires the same proof as an ordinary physical purge.
func (o ObjectOptions) needsPurgeProof() bool {
	if o.deleteUpdate != nil {
		return o.deleteUpdate.purge && o.VersionID != "" && o.VersionID != nullVersionID
	}
	return o.isVersionPurge()
}

// isVersionPurge distinguishes physical removal from marker creation and
// replication-state updates. Call again after metadata callbacks.
func (o ObjectOptions) isVersionPurge() bool {
	if o.deleteUpdate != nil || o.VersionID == "" || o.VersionID == nullVersionID || o.DeleteMarker ||
		o.DeletePrefix || o.DataMovement || o.InclFreeVersions || o.Expiration.Expire ||
		o.Transition != (TransitionOptions{}) {
		return false
	}
	id, err := uuid.Parse(o.VersionID)
	if err != nil || id == uuid.Nil {
		return false
	}
	purge := o.VersionPurgeStatus()
	if purge == replication.VersionPurgeComplete {
		return true
	}
	if !purge.Empty() || o.DeleteReplication.VersionPurgeStatusInternal != "" {
		return false
	}
	status := o.DeleteMarkerReplicationStatus()
	return (status.Empty() && o.DeleteReplication.ReplicationStatusInternal == "") ||
		(status == replication.Replica && o.ReplicationRequest)
}

// confirmVersionAbsent is a read-only proof for an already-missing purge.
func (er erasureObjects) confirmVersionAbsent(ctx context.Context, bucket, object, versionID string) (allAbsent bool, err error) {
	disks := er.getDisks()
	_, errs := readAllFileInfo(ctx, disks, "", bucket, object, versionID, false, false)
	absent := 0
	for _, err := range errs {
		if err == errFileNotFound || err == errFileVersionNotFound {
			absent++
		}
	}
	if absent < len(disks)/2+1 {
		return false, InsufficientWriteQuorum{}
	}
	return absent == len(disks), nil
}

func (er erasureObjects) checkPurgeAbsent(ctx context.Context, bucket, object, versionID string) error {
	allAbsent, err := er.confirmVersionAbsent(ctx, bucket, object, versionID)
	if !allAbsent {
		er.addPartial(bucket, object, versionID)
	}
	return err
}

func (z *erasureServerPools) checkPurgeAbsent(ctx context.Context, bucket, object, versionID string) error {
	for _, pool := range z.serverPools {
		if err := pool.getHashedSet(object).checkPurgeAbsent(ctx, bucket, object, versionID); err != nil {
			return err
		}
	}
	return nil
}

const deleteSetGroupsDefault = 16

var deleteSetGroupsLimit atomic.Int32

func deleteSetGroupsLimitValue() int {
	if n := int(deleteSetGroupsLimit.Load()); n > 0 {
		return n
	}
	return deleteSetGroupsDefault
}

type setDeleteBatch struct {
	z        *erasureServerPools
	bucket   string
	objects  []ObjectToDelete
	opts     ObjectOptions
	dobjects []DeletedObject
	derrs    []error
	timeout  *dynamicTimeout
}

// deleteObjectsInSets runs a single-pool bulk delete per set so each set
// acquires only its own lock domain concurrently (up to deleteSetGroupsLimit).
func (z *erasureServerPools) deleteObjectsInSets(ctx context.Context, bucket string, objects []ObjectToDelete, opts ObjectOptions, dobjects []DeletedObject, derrs []error, timeout *dynamicTimeout) {
	pool := z.serverPools[0]
	groups := make(map[int][]int)
	for i, obj := range objects {
		idx := pool.getHashedSetIndex(obj.ObjectName)
		groups[idx] = append(groups[idx], i)
	}
	order := slices.Sorted(maps.Keys(groups))
	b := setDeleteBatch{
		z: z, bucket: bucket, objects: objects, opts: opts,
		dobjects: dobjects, derrs: derrs, timeout: timeout,
	}
	sem := make(chan struct{}, min(len(order), deleteSetGroupsLimitValue()))
	var wg sync.WaitGroup
	for _, idx := range order {
		members := groups[idx]
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			b.runOnSet(ctx, pool.sets[idx], members)
		}()
	}
	wg.Wait()
}

func (b setDeleteBatch) runOnSet(ctx context.Context, er *erasureObjects, members []int) {
	fail := func(err error) {
		for _, i := range members {
			b.derrs[i] = err
		}
	}
	if err := ctx.Err(); err != nil {
		fail(err)
		return
	}
	names := set.NewStringSet()
	batch := make([]ObjectToDelete, len(members))
	for j, i := range members {
		names.Add(b.objects[i].ObjectName)
		batch[j] = b.objects[i]
	}
	resources := names.ToSlice()
	lkctx, unlock, err := getNSLocks(ctx, []nsLockRequest{{
		newLock: func() RWLocker { return er.NewNSLock(b.bucket, resources...) },
		write:   true,
		atomic:  er.nsMutex.isDistErasure || len(resources) == 1,
	}}, b.timeout)
	if err != nil {
		fail(err)
		return
	}
	defer unlock()
	if b.opts.Expiration.Expire {
		batch, members = b.z.filterQueuedExpiries(lkctx.Context(), b.bucket, batch, members, b.dobjects, b.derrs)
		if len(batch) == 0 {
			return
		}
	}
	deleted, errs := er.DeleteObjects(lkctx.Context(), b.bucket, batch, b.opts)
	for j, i := range members {
		if errs[j] == nil && deleted[j].found {
			b.dobjects[i], b.derrs[i] = deleted[j], nil
			continue
		}
		if b.derrs[i] == nil {
			b.dobjects[i], b.derrs[i] = deleted[j], errs[j]
		}
	}
}
