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
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/minio/minio/internal/bucket/lifecycle"
	xhttp "github.com/minio/minio/internal/http"
)

const restoreAttemptKey = ReservedMetadataPrefixLower + "restore-attempt"

const (
	restoreTakeoverWait        = 2 * time.Second
	restoreResetAttemptTimeout = 100 * time.Millisecond
	restoreCleanupTimeout      = time.Minute
)

var restoreRecoveryDelays = []time.Duration{0, 100 * time.Millisecond, time.Second, 5 * time.Second, 30 * time.Second, 2 * time.Minute}

var (
	errRestoreSuperseded = errors.New("restore attempt superseded")
	errRestoreInProgress = errors.New("restore already in progress")
	errRestoreUnchanged  = errors.New("restore status unchanged")
)

// retryRestoreBackground executes step asynchronously on each backoff delay
// with a bounded timeout until step reports done or GlobalContext ends, calling
// onFail(lastErr) if retries are exhausted or stopped.
func retryRestoreBackground(delays []time.Duration, step func(ctx context.Context) (done bool, err error), onFail func(error)) {
	go func() {
		var lastErr error
		for _, delay := range delays {
			select {
			case <-GlobalContext.Done():
				return
			case <-time.After(delay):
			}
			ctx, cancel := context.WithTimeout(GlobalContext, restoreCleanupTimeout)
			done, err := step(ctx)
			cancel()
			if err != nil {
				lastErr = err
			}
			if done {
				if err != nil && onFail != nil {
					onFail(err)
				}
				return
			}
		}
		if onFail != nil {
			onFail(lastErr)
		}
	}()
}

// restoreAttempt identifies one native restore of one stored version.
type restoreAttempt struct {
	ID        string    `json:"id"`
	VersionID string    `json:"v"` // "null" for the null version
	ETag      string    `json:"e"`
	Size      int64     `json:"s"`
	ModTime   time.Time `json:"m"`
}

func newRestoreAttempt(oi ObjectInfo) *restoreAttempt {
	return &restoreAttempt{
		ID:        mustGetUUID(),
		VersionID: normalizeVersionID(oi.VersionID),
		ETag:      oi.ETag,
		Size:      oi.Size,
		ModTime:   oi.ModTime.UTC(),
	}
}

func (a *restoreAttempt) targets(oi ObjectInfo) bool {
	return a != nil && !oi.DeleteMarker && normalizeVersionID(oi.VersionID) == a.VersionID &&
		oi.ETag == a.ETag && oi.Size == a.Size && oi.ModTime.Equal(a.ModTime) &&
		oi.TransitionedObject.Status == lifecycle.TransitionComplete
}

// ownsGeneration reports whether the attempt is the sole ongoing owner of the
// authoritative generation.
func (a *restoreAttempt) ownsGeneration(gen restoreGeneration, bucket, object string) bool {
	return a.targets(gen.fi.ToObjectInfo(bucket, object, false)) && len(gen.ongoing) == 1 && gen.ongoing[a.ID]
}

// restoreGeneration is the authoritative metadata generation of one version.
// ongoing is always populated (whether split or unanimous) with the attempt IDs
// whose ongoing marker is held by the generation's drives.
type restoreGeneration struct {
	keepParts bool // a different directory or a second version owns cached shards
	fi        FileInfo
	drives    []FileInfo
	disks     []StorageAPI
	split     bool
	ongoing   map[string]bool
	revs      []*revisionKey
}

var restoreFieldKeys = []string{xhttp.AmzRestore, xhttp.AmzRestoreExpiryDays, xhttp.AmzRestoreRequestDate, restoreAttemptKey}

// restoreHealMeta applies the quorum-agreed restore fields from metas onto
// latest, or returns errErasureReadQuorum when drives hold restore fields
// without consensus.
func restoreHealMeta(metas []FileInfo, latest FileInfo, quorum int) (FileInfo, error) {
	counts := make(map[string]int)
	fields := make(map[string]map[string]string)
	restoring := false
	for _, m := range metas {
		if !m.IsValid() || m.Deleted || !m.ModTime.Equal(latest.ModTime) {
			continue
		}
		f := make(map[string]string)
		var key strings.Builder
		for _, k := range restoreFieldKeys {
			if v, ok := m.Metadata[k]; ok {
				f[k] = v
				fmt.Fprintf(&key, "%d:%s=%d:%s;", len(k), k, len(v), v)
				restoring = true
			}
		}
		counts[key.String()]++
		fields[key.String()] = f
	}
	if !restoring {
		return latest, nil
	}
	best, bestCount := "", 0
	for key, c := range counts {
		if c > bestCount {
			best, bestCount = key, c
		}
	}
	if bestCount < quorum {
		return latest, errErasureReadQuorum
	}
	latest.Metadata = maps.Clone(latest.Metadata)
	for _, k := range restoreFieldKeys {
		delete(latest.Metadata, k)
	}
	maps.Copy(latest.Metadata, fields[best])
	return latest, nil
}

// restoreNeutralRevision is the revision of ver without its restore fields.
func restoreNeutralRevision(ver xlMetaV2ShallowVersion, metaV uint8) (revisionKey, bool) {
	var v xlMetaV2Version
	if _, err := v.unmarshalV(metaV, ver.meta); err != nil || v.Type != ObjectType || v.ObjectV2 == nil {
		return revisionKey{}, false
	}
	o := *v.ObjectV2
	o.MetaUser, o.MetaSys = maps.Clone(o.MetaUser), maps.Clone(o.MetaSys)
	for _, k := range restoreFieldKeys {
		delete(o.MetaUser, k)
		delete(o.MetaSys, k)
	}
	v.ObjectV2 = &o
	meta, err := v.MarshalMsg(nil)
	if err != nil {
		return revisionKey{}, false
	}
	return versionRevision(xlMetaV2ShallowVersion{header: v.header(), meta: meta}, xlMetaVersion), true
}

// readRestoreGeneration selects the authoritative generation of a version,
// computing restore-neutral revisions lazily only when exact revisions fail
// quorum.
func (er erasureObjects) readRestoreGeneration(ctx context.Context, bucket, object, versionID string) (restoreGeneration, error) {
	if versionID == "" {
		fi, _, _, err := er.getObjectFileInfo(ctx, bucket, object, ObjectOptions{
			NoLock:     true,
			Transition: TransitionOptions{RestoreRequest: &RestoreObjectRequest{}},
		}, false)
		if err != nil {
			return restoreGeneration{}, err
		}
		versionID = normalizeVersionID(fi.VersionID)
	}
	var uv [16]byte
	if versionID != nullVersionID {
		id, err := uuid.Parse(versionID)
		if err != nil {
			return restoreGeneration{}, errFileVersionNotFound
		}
		uv = id
	}
	snap := er.readDriveSnapshot(ctx, bucket, object, true)
	n := len(snap.drives)
	majority := n/2 + 1
	type revision struct {
		ver   xlMetaV2ShallowVersion
		metaV uint8
		count int
	}
	type matchedDrive struct {
		ver   xlMetaV2ShallowVersion
		metaV uint8
		found bool
	}
	keys := make([]*revisionKey, n)
	matched := make([]matchedDrive, n)
	revisions := make(map[revisionKey]*revision)
	absent := 0
	for i, d := range snap.drives {
		if d.readErr != nil {
			if errors.Is(d.readErr, errFileNotFound) || errors.Is(d.readErr, errVolumeNotFound) {
				absent++
			}
			continue
		}
		if !d.hasMeta {
			continue
		}
		found := false
		for _, ver := range d.xl.versions {
			if ver.header.VersionID != uv || ver.header.FreeVersion() {
				continue
			}
			key := versionRevision(ver, d.xl.metaV)
			keys[i], found = &key, true
			matched[i] = matchedDrive{ver: ver, metaV: d.xl.metaV, found: true}
			r := revisions[key]
			if r == nil {
				r = &revision{ver: ver, metaV: d.xl.metaV}
				revisions[key] = r
			}
			r.count++
			break
		}
		if !found {
			absent++
		}
	}
	accepted := func(revs map[revisionKey]*revision) (revisionKey, bool) {
		var best *revision
		var bestKey revisionKey
		for key, r := range revs {
			if best == nil || r.count > best.count {
				best, bestKey = r, key
			}
		}
		if best == nil || best.count < majority || contextCanceled(ctx) {
			return revisionKey{}, false
		}
		return bestKey, best.count >= shallowVersionReadQuorum(best.ver, best.metaV, bucket, object, n, er.defaultParityCount)
	}

	gen := restoreGeneration{
		drives:  make([]FileInfo, n),
		disks:   make([]StorageAPI, n),
		revs:    slices.Clone(keys),
		ongoing: make(map[string]bool),
	}
	bestKey, ok := accepted(revisions)
	if !ok {
		// Compute restore-neutral revisions lazily only on split writes.
		neutral := make([]*revisionKey, n)
		neutrals := make(map[revisionKey]*revision)
		for i, m := range matched {
			if !m.found {
				continue
			}
			if nkey, nok := restoreNeutralRevision(m.ver, m.metaV); nok {
				neutral[i] = &nkey
				if neutrals[nkey] == nil {
					neutrals[nkey] = &revision{ver: m.ver, metaV: m.metaV}
				}
				neutrals[nkey].count++
			}
		}
		if bestKey, ok = accepted(neutrals); !ok {
			if absent >= majority {
				return restoreGeneration{}, errFileVersionNotFound
			}
			return restoreGeneration{}, errErasureReadQuorum
		}
		keys, gen.split = neutral, true
	}
	for i, d := range snap.drives {
		if keys[i] == nil || *keys[i] != bestKey {
			continue
		}
		fi, err := getFileInfo(d.raw.Buf, bucket, object, versionID, fileInfoOpts{Data: true})
		if err != nil {
			continue
		}
		gen.drives[i], gen.disks[i] = fi, d.disk
		if st, err := parseRestoreObjStatus(fi.Metadata[xhttp.AmzRestore]); err == nil && st.Ongoing() {
			gen.ongoing[fi.Metadata[restoreAttemptKey]] = true
		}
		if !gen.fi.IsValid() {
			gen.fi = fi
		}
		if fi.DataDir != gen.fi.DataDir || (len(d.xl.versions) > 1 && d.xl.SharedDataDirCountStr(versionID, fi.DataDir) > 0) {
			gen.keepParts = true
		}
	}
	if !gen.fi.IsValid() && !gen.fi.Deleted {
		return restoreGeneration{}, errErasureReadQuorum
	}
	if gen.split {
		gen.fi.Metadata = maps.Clone(gen.fi.Metadata)
		for _, k := range restoreFieldKeys {
			delete(gen.fi.Metadata, k)
		}
	}
	return gen, nil
}

// updateRestoreStatus rewrites the restore fields of one stored version on the
// drives holding its authoritative generation. The caller holds the object lock.
func (er erasureObjects) updateRestoreStatus(ctx context.Context, bucket, object, versionID string, update func(oi ObjectInfo, meta map[string]string, ongoing map[string]bool) error) (ObjectInfo, error) {
	gen, err := er.readRestoreGeneration(ctx, bucket, object, versionID)
	if err != nil {
		return ObjectInfo{}, toObjectErr(err, bucket, object, versionID)
	}
	fi := gen.fi
	oi := fi.ToObjectInfo(bucket, object, false)
	if fi.Deleted {
		return oi, toObjectErr(errMethodNotAllowed, bucket, object)
	}
	meta := maps.Clone(fi.Metadata)
	if err := update(oi, meta, gen.ongoing); err != nil {
		return oi, err
	}
	write := func(metaFn func(FileInfo) map[string]string) error {
		metaArr := make([]FileInfo, len(gen.drives))
		for i, d := range gen.drives {
			if gen.disks[i] == nil {
				continue
			}
			if !d.InlineData() {
				d.Data = nil
			}
			d.Metadata = metaFn(d)
			metaArr[i] = d
		}
		disks, metaArr := shuffleDisksAndPartsMetadata(gen.disks, metaArr, fi)
		_, err := writeUniqueFileInfo(ctx, disks, "", bucket, object, metaArr, fi.WriteQuorum(er.defaultWQuorum()))
		return err
	}
	if err := write(func(FileInfo) map[string]string { return meta }); err != nil {
		if rerr := write(func(d FileInfo) map[string]string { return d.Metadata }); rerr != nil {
			storageLogIf(ctx, fmt.Errorf("Unable to put back the restore status of %s/%s(%s): %w", bucket, object, versionID, rerr))
		}
		return oi, toObjectErr(err, bucket, object)
	}
	fi.Metadata = meta
	return fi.ToObjectInfo(bucket, object, false), nil
}

func (er erasureObjects) clearRestoreStatus(ctx context.Context, bucket, object, versionID string, a *restoreAttempt) error {
	_, err := er.updateRestoreStatus(ctx, bucket, object, versionID, func(oi ObjectInfo, meta map[string]string, ongoing map[string]bool) error {
		id := ""
		if a != nil {
			id = a.ID
			if !a.targets(oi) {
				return errRestoreUnchanged
			}
		}
		if !ongoing[id] || len(ongoing) != 1 {
			return errRestoreUnchanged
		}
		for _, k := range restoreFieldKeys {
			delete(meta, k)
		}
		return nil
	})
	if errors.Is(err, errRestoreUnchanged) {
		return nil
	}
	return err
}

type restoreRequestStatus struct {
	objInfo ObjectInfo
	attempt *restoreAttempt
	owner   *restoreOwner
	date    string
}

// restoreRequest records a POST restore on target under lock order R then O.
func (z *erasureServerPools) restoreRequest(ctx context.Context, bucket, object string, opts ObjectOptions, target ObjectInfo) (status restoreRequestStatus, err error) {
	object = encodeDirObject(object)
	versionID := normalizeVersionID(target.VersionID)
	owner, err := z.takeRestoreOwner(ctx, bucket, object, versionID, newDynamicTimeout(restoreTakeoverWait, restoreTakeoverWait))
	if err != nil {
		if errors.As(err, &OperationTimedOut{}) && ctx.Err() == nil {
			running, rerr := z.restoreRunning(ctx, bucket, object, versionID)
			switch {
			case rerr != nil:
				return restoreRequestStatus{}, rerr
			case running:
				return restoreRequestStatus{}, errRestoreInProgress
			}
		}
		return restoreRequestStatus{}, err
	}
	defer func() {
		if status.attempt == nil {
			owner.release()
		}
	}()
	lk := z.NewObjectNSLock(bucket, object)
	lkctx, err := lk.GetLock(owner.ctx, globalOperationTimeout)
	if err != nil {
		return restoreRequestStatus{}, err
	}
	ctx = lkctx.Context()
	defer lk.Unlock(lkctx)

	pool := -1
	if z.SinglePool() {
		if !z.IsSuspended(0) {
			pool = 0
		}
	} else {
		copies, err := z.objectPoolInfos(ctx, bucket, object, ObjectOptions{
			VersionID:        versionID,
			Versioned:        opts.Versioned,
			VersionSuspended: opts.VersionSuspended,
			Transition:       opts.Transition,
		})
		if err != nil {
			return restoreRequestStatus{}, err
		}
		for _, c := range copies {
			if !z.IsSuspended(c.Index) {
				pool = c.Index
				break
			}
		}
	}
	if pool < 0 {
		return restoreRequestStatus{}, VersionNotFound{Bucket: bucket, Object: decodeDirObject(object), VersionID: versionID}
	}

	expected := newRestoreAttempt(target)
	rreq := opts.Transition.RestoreRequest
	date := UTCNow().Format(http.TimeFormat)
	var attempt *restoreAttempt
	oi, err := z.serverPools[pool].getHashedSet(object).updateRestoreStatus(ctx, bucket, object, versionID, func(oi ObjectInfo, meta map[string]string, _ map[string]bool) error {
		if !expected.targets(oi) {
			return InvalidObjectState{Bucket: bucket, Object: decodeDirObject(object)}
		}
		attempt = nil
		meta[xhttp.AmzRestoreExpiryDays] = strconv.Itoa(rreq.Days)
		meta[xhttp.AmzRestoreRequestDate] = date
		// An expired copy is remote even while its old deadline is still
		// recorded. Only renew a copy that reads would serve locally.
		if !oi.RestoreOngoing && !oi.IsRemote() {
			meta[xhttp.AmzRestore] = completedRestoreObj(opts.Transition.RestoreExpiry).String()
			delete(meta, restoreAttemptKey)
			return nil
		}
		attempt = newRestoreAttempt(oi)
		meta[xhttp.AmzRestore] = ongoingRestoreObj().String()
		meta[restoreAttemptKey] = attempt.ID
		return nil
	})
	if err != nil {
		if attempt != nil {
			z.recoverRestoreStatus(bucket, object, ObjectOptions{
				VersionID:  attempt.VersionID,
				Transition: TransitionOptions{attempt: attempt},
			})
		}
		return restoreRequestStatus{}, err
	}
	if attempt == nil {
		return restoreRequestStatus{objInfo: oi}, nil
	}
	return restoreRequestStatus{objInfo: oi, attempt: attempt, owner: owner, date: date}, nil
}

func (z *erasureServerPools) restoreRunning(ctx context.Context, bucket, object, versionID string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, restoreTakeoverWait)
	defer cancel()
	for _, pool := range z.serverPools {
		gen, err := pool.getHashedSet(object).readRestoreGeneration(ctx, bucket, object, versionID)
		if errors.Is(err, errFileVersionNotFound) || errors.Is(err, errFileNotFound) {
			continue
		}
		if err == nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		if err != nil {
			return false, toObjectErr(err, bucket, object, versionID)
		}
		if len(gen.ongoing) > 0 {
			return true, nil
		}
	}
	return false, nil
}

// restorePoolIdx returns the pool to rehydrate (plus the already-read
// generation when matched by attempt), whether a failed lookup should clear
// the attempt's ongoing marker, and any error.
func (z *erasureServerPools) restorePoolIdx(ctx context.Context, bucket, object string, opts ObjectOptions) (idx int, gen *restoreGeneration, needsReset bool, err error) {
	a := opts.Transition.attempt
	if a == nil {
		lookupOpts := opts
		lookupOpts.MetadataChg = true
		idx, err = z.getPoolIdxExistingWithOpts(ctx, bucket, object, lookupOpts)
		needsReset = err != nil && !isErrObjectNotFound(err) && !isErrVersionNotFound(err)
		return idx, nil, needsReset, err
	}
	found := false
	for idx, pool := range z.serverPools {
		g, gerr := pool.getHashedSet(object).readRestoreGeneration(ctx, bucket, object, a.VersionID)
		if errors.Is(gerr, errFileVersionNotFound) || errors.Is(gerr, errFileNotFound) {
			continue
		}
		if gerr != nil {
			return -1, nil, true, toObjectErr(gerr, bucket, object, a.VersionID)
		}
		found = true
		if !z.IsSuspended(idx) && a.ownsGeneration(g, bucket, object) {
			return idx, &g, false, nil
		}
	}
	if !found {
		return -1, nil, false, VersionNotFound{Bucket: bucket, Object: decodeDirObject(object), VersionID: a.VersionID}
	}
	return -1, nil, false, errRestoreSuperseded
}

func (z *erasureServerPools) recoverRestoreStatus(bucket, object string, opts ObjectOptions) {
	retryRestoreBackground(restoreRecoveryDelays, func(ctx context.Context) (bool, error) {
		err := z.resetRestoreStatusWithContext(ctx, bucket, object, opts)
		return err == nil, err
	}, func(err error) {
		storageLogIf(GlobalContext, fmt.Errorf("Unable to clear the restore status of %s/%s(%s): %w", bucket, object, opts.VersionID, err))
	})
}

func (z *erasureServerPools) resetRestoreStatus(bucket, object string, opts ObjectOptions) error {
	ctx, cancel := context.WithTimeout(GlobalContext, restoreCleanupTimeout)
	defer cancel()
	return z.resetRestoreStatusWithContext(ctx, bucket, object, opts)
}

func (z *erasureServerPools) resetRestoreStatusWithContext(ctx context.Context, bucket, object string, opts ObjectOptions) error {
	lk := z.NewObjectNSLock(bucket, object)
	lkctx, err := lk.GetLock(ctx, globalOperationTimeout)
	if err != nil {
		return err
	}
	defer lk.Unlock(lkctx)
	ctx = lkctx.Context()

	a := opts.Transition.attempt
	versionID := opts.VersionID
	if a != nil {
		versionID = a.VersionID
	}
	for _, pool := range z.serverPools {
		err := pool.getHashedSet(object).clearRestoreStatus(ctx, bucket, object, versionID, a)
		if err != nil && !isErrObjectNotFound(err) && !isErrVersionNotFound(err) && !isErrMethodNotAllowed(err) && !isErrBucketNotFound(err) {
			return err
		}
	}
	return nil
}
