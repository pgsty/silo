// Copyright (c) 2026 Denis Babchuk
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
	"maps"
	"strings"
	"time"

	"github.com/minio/minio/internal/bucket/lifecycle"
	objectlock "github.com/minio/minio/internal/bucket/object/lock"
	"github.com/minio/minio/internal/bucket/replication"
	xhttp "github.com/minio/minio/internal/http"
)

// An ordinary ILM rejection is not evidence that the version is absent. In
// particular it must not acknowledge a pending replication purge.
var errLifecycleNotApplicable = errors.New("lifecycle expiry no longer applies")

// lifecycleEventsAllPools returns the versions of object in all pools,
// newest first, and the lifecycle event of each as the scanner evaluates it
// on them.
func (z *erasureServerPools) lifecycleEventsAllPools(ctx context.Context, bucket, object string) ([]ObjectInfo, []lifecycle.Event, error) {
	lc, lr, rcfg, err := z.lifecycleConfigs(ctx, bucket)
	if err != nil {
		return nil, nil, err
	}
	return z.readMultiPoolSnapshot(ctx, bucket, object).lifecycleEvents(ctx, lc, lr, rcfg)
}

// lockRevisionTime parses the timestamp of an Object Lock revision. Unlike
// olderThan, a missing, malformed or zero timestamp orders nothing.
func lockRevisionTime(stamp string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, stamp)
	return t, err == nil && !t.IsZero()
}

// lockRevisionNewer reports whether the revision stamped newer strictly
// supersedes the one stamped older.
func lockRevisionNewer(newer, older string) bool {
	n, ok := lockRevisionTime(newer)
	o, ok2 := lockRevisionTime(older)
	return ok && ok2 && n.After(o)
}

// lifecycleLockState returns the Object Lock state of metadata as the
// lifecycle evaluator reads it (objectlock.GetObjectRetentionMeta and
// GetObjectLegalHoldMeta): a lowercase key before its canonical form. The
// stored state (storedObjectLockState) only has lowercase keys.
func lifecycleLockState(metadata map[string]string) objectLockState {
	get := func(canonical string) string {
		if v, ok := metadata[strings.ToLower(canonical)]; ok {
			return v
		}
		return metadata[canonical]
	}
	return objectLockState{
		mode:               get(objectlock.AmzObjectLockMode),
		retainUntil:        get(objectlock.AmzObjectLockRetainUntilDate),
		retentionTimestamp: get(ReservedMetadataPrefix + ObjectLockRetentionTimestamp),
		legalHold:          get(objectlock.AmzObjectLockLegalHold),
		legalHoldTimestamp: get(ReservedMetadataPrefix + ObjectLockLegalHoldTimestamp),
	}
}

// setLifecycleLockState sets state in metadata so that the evaluator reads
// it: lowercase keys take precedence over canonical ones.
func setLifecycleLockState(metadata map[string]string, state objectLockState) {
	set := func(canonical, value string) {
		lower := strings.ToLower(canonical)
		_, hasLower := metadata[lower]
		_, hasCanonical := metadata[canonical]
		if value != "" || hasLower || hasCanonical {
			metadata[lower] = value
		}
	}
	set(objectlock.AmzObjectLockMode, state.mode)
	set(objectlock.AmzObjectLockRetainUntilDate, state.retainUntil)
	set(ReservedMetadataPrefix+ObjectLockRetentionTimestamp, state.retentionTimestamp)
	set(objectlock.AmzObjectLockLegalHold, state.legalHold)
	set(ReservedMetadataPrefix+ObjectLockLegalHoldTimestamp, state.legalHoldTimestamp)
}

// newestLockState orders independently revised fields without weakening a
// COMPLIANCE retention that any copy still protects.
func newestLockState(copies []PoolObjInfo) objectLockState {
	return reducePoolLockState(copies, lifecycleLockState)
}

// checkedExpiryRefused reports whether a set must keep a version whose ILM
// expiry the pools approved with the Object Lock state approved, by the
// metadata goi the set reads under the same lock. A pending purge always
// keeps it: its status orders nothing. The approved hold or retention only
// replaces the one the set reads when it is strictly newer; otherwise the
// protection the set reads stands, also when it is newer than the approval.
func checkedExpiryRefused(lc lifecycle.Lifecycle, lr objectlock.Retention, rcfg *replication.Config, goi ObjectInfo, approved objectLockState) bool {
	e := lifecycle.NewEvaluator(lc).WithLockRetention(&lr).WithReplicationConfig(rcfg)
	obj := goi.ToLifecycleOpts()
	if e.IsPendingReplication(obj) {
		return true
	}
	local := lifecycleLockState(goi.UserDefined)
	obj.UserDefined = maps.Clone(goi.UserDefined)
	if obj.UserDefined == nil {
		obj.UserDefined = make(map[string]string)
	}
	if lockRevisionNewer(approved.legalHoldTimestamp, local.legalHoldTimestamp) {
		obj.UserDefined[strings.ToLower(xhttp.AmzObjectLockLegalHold)] = approved.legalHold
	}
	if lockRevisionNewer(approved.retentionTimestamp, local.retentionTimestamp) && !local.complianceWouldWeaken(approved) {
		obj.UserDefined[strings.ToLower(xhttp.AmzObjectLockMode)] = approved.mode
		obj.UserDefined[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] = approved.retainUntil
	}
	return e.IsObjectLocked(obj)
}

// lockRevisionsOrdered reports whether the copies of a version agree on the
// legal hold and on the retention, each on its own, or carry revisions with
// distinct valid timestamps, so that the newest one is known.
func lockRevisionsOrdered(copies []PoolObjInfo) bool {
	ordered := func(revision func(objectLockState) (value, stamp string)) bool {
		stamps := make(map[[2]string]string, len(copies))
		for _, copy := range copies {
			value, stamp := revision(lifecycleLockState(copy.ObjInfo.UserDefined))
			stamps[[2]string{value, stamp}] = stamp
		}
		if len(stamps) == 1 {
			return true
		}
		seen := make([]time.Time, 0, len(stamps))
		for _, stamp := range stamps {
			t, ok := lockRevisionTime(stamp)
			if !ok {
				return false
			}
			for _, other := range seen {
				if t.Equal(other) {
					return false
				}
			}
			seen = append(seen, t)
		}
		return true
	}
	return ordered(func(s objectLockState) (string, string) {
		return s.legalHold, s.legalHoldTimestamp
	}) && ordered(func(s objectLockState) (string, string) {
		return s.mode + "\x00" + s.retainUntil, s.retentionTimestamp
	})
}

// replicationStatesAgree reports whether the copies of a version carry the
// same replication and purge state. The per-target states are compared as
// parsed, regardless of their order.
func replicationStatesAgree(copies []PoolObjInfo) bool {
	first := copies[0].ObjInfo
	for _, copy := range copies[1:] {
		oi := copy.ObjInfo
		if oi.ReplicationStatus != first.ReplicationStatus || oi.VersionPurgeStatus != first.VersionPurgeStatus ||
			!maps.Equal(replicationStatusesMap(oi.ReplicationStatusInternal), replicationStatusesMap(first.ReplicationStatusInternal)) ||
			!maps.Equal(versionPurgeStatusesMap(oi.VersionPurgeStatusInternal), versionPurgeStatusesMap(first.VersionPurgeStatusInternal)) {
			return false
		}
	}
	return true
}

// lifecycleAllPools holds the versions of an object in all pools and their
// lifecycle events, see lifecycleEventsAllPools.
type lifecycleAllPools struct {
	versions []ObjectInfo
	events   []lifecycle.Event
	err      error
}

// checkExpiryAllPools returns nil when the ILM expiry that opts describe
// still applies to object with the versions it has in all pools, see
// lifecycleAllPools.expiryApplies, and the Object Lock state with which it
// approved the expiry of a version.
func (z *erasureServerPools) checkExpiryAllPools(ctx context.Context, bucket, object string, opts ObjectOptions) (objectLockState, error) {
	var all lifecycleAllPools
	all.versions, all.events, all.err = z.lifecycleEventsAllPools(ctx, bucket, object)
	if err := all.expiryApplies(bucket, object, opts); err != nil {
		return objectLockState{}, err
	}
	return all.protection(opts.VersionID), nil
}

// filterQueuedExpiries rechecks a single pool's queued version expiries
// under the write lock for this batch. A set deletes the versions it gets
// without evaluating lifecycle rules. Use one current history per name,
// including for explicit null versions, and keep the original result slots.
// With per-set locks, members maps the set's batch to the full request.
func (z *erasureServerPools) filterQueuedExpiries(ctx context.Context, bucket string, objects []ObjectToDelete, members []int, dobjects []DeletedObject, derrs []error) ([]ObjectToDelete, []int) {
	ilm := make(map[string]lifecycleAllPools)
	batch := make([]ObjectToDelete, 0, len(objects))
	indices := make([]int, 0, len(objects))
	for j, obj := range objects {
		i := j
		if members != nil {
			i = members[j]
		}
		if obj.VersionID != "" {
			all, ok := ilm[obj.ObjectName]
			if !ok {
				all.versions, all.events, all.err = z.lifecycleEventsAllPools(ctx, bucket, obj.ObjectName)
				ilm[obj.ObjectName] = all
			}
			if err := all.expiryApplies(bucket, obj.ObjectName, ObjectOptions{VersionID: obj.VersionID}); err != nil {
				dobjects[i] = DeletedObject{ObjectName: obj.ObjectName, VersionID: obj.VersionID}
				derrs[i] = err
				continue
			}
		}
		batch = append(batch, obj)
		indices = append(indices, i)
	}
	return batch, indices
}

// version returns the index of the version versionID, or -1.
func (all lifecycleAllPools) version(versionID string) int {
	for i, oi := range all.versions {
		if oi.VersionID == versionID || oi.VersionID == "" && versionID == nullVersionID {
			return i
		}
	}
	return -1
}

// protection returns the Object Lock state of the version versionID that
// the evaluator decided on, to be checked against the state the set reads.
func (all lifecycleAllPools) protection(versionID string) objectLockState {
	if versionID == "" {
		return objectLockState{}
	}
	if i := all.version(versionID); i >= 0 {
		return lifecycleLockState(all.versions[i].UserDefined)
	}
	return objectLockState{}
}

// expiryApplies returns nil when the ILM expiry that opts describe applies
// to the versions. A missing version and a rejected expiry remain distinct:
//   - an expiry of all versions (DeletePrefix) needs the latest version to
//     expire with all versions;
//   - a delete marker (no VersionID) hides the latest version, which has to
//     expire;
//   - a version (VersionID) has to expire by itself: a noncurrent version,
//     or a delete marker without noncurrent versions.
func (all lifecycleAllPools) expiryApplies(bucket, object string, opts ObjectOptions) error {
	if all.err != nil {
		if isErrReadQuorum(all.err) {
			return InsufficientWriteQuorum{}
		}
		return all.err
	}
	name := decodeDirObject(object)
	switch {
	case opts.DeletePrefix:
		if len(all.events) > 0 && all.events[0].Action.DeleteAll() {
			return nil
		}
	case opts.VersionID == "":
		if len(all.events) > 0 && (all.events[0].Action == lifecycle.DeleteAction || all.events[0].Action == lifecycle.DeleteAllVersionsAction) {
			return nil
		}
	default:
		if i := all.version(opts.VersionID); i >= 0 {
			if all.events[i].Action == lifecycle.DeleteVersionAction {
				return nil
			}
			return errLifecycleNotApplicable
		}
		return VersionNotFound{Bucket: bucket, Object: name, VersionID: opts.VersionID}
	}
	if len(all.versions) > 0 {
		return errLifecycleNotApplicable
	}
	return ObjectNotFound{Bucket: bucket, Object: name}
}

// expiryNeedsAllPools reports whether an ILM expiry in opts deletes or hides
// versions by a rule that depends on the other versions of the object. A
// restored copy expires by its own restore date. Without versions each copy
// of an object is a write of its own, and a set rechecks the rule on its
// copy (deleteObjectFromAllPools).
func (z *erasureServerPools) expiryNeedsAllPools(opts ObjectOptions) bool {
	if !opts.Expiration.Expire || z.SinglePool() || opts.Transition.ExpireRestored {
		return false
	}
	return opts.DeletePrefix || opts.VersionID != "" || opts.Versioned || opts.VersionSuspended
}

// recheckReadExpiry only rechecks a local ordinary-delete candidate. The
// global latest expiring does not authorize hiding a different version that
// GET/HEAD has already read. On an incomplete or rejected recheck, keep that
// successful read and do not queue an expiry, and count and trace the
// expiry as skipped by why, as the scanner reports an expiry it did not
// complete: the history could not be read, or the rule no longer applies
// with the versions in all pools. Leave response metadata intact.
func recheckReadExpiry(ctx context.Context, objectAPI ObjectLayer, oi ObjectInfo, evt lifecycle.Event) (ObjectInfo, lifecycle.Event) {
	z, ok := objectAPI.(*erasureServerPools)
	if !ok || !evt.Action.Delete() || evt.Action.DeleteRestored() || !z.expiryNeedsAllPools(ObjectOptions{
		Expiration:       ExpirationOptions{Expire: true},
		VersionID:        oi.VersionID,
		Versioned:        globalBucketVersioningSys.PrefixEnabled(oi.Bucket, oi.Name),
		VersionSuspended: globalBucketVersioningSys.PrefixSuspended(oi.Bucket, oi.Name),
		DeletePrefix:     evt.Action.DeleteAll(),
	}) {
		return oi, evt
	}
	traceFn := globalLifecycleSys.trace(oi)
	versions, events, err := z.lifecycleEventsAllPools(ctx, oi.Bucket, encodeDirObject(oi.Name))
	if err == nil {
		versionID := oi.VersionID
		if versionID == "" {
			versionID = nullVersionID
		}
		for i, version := range versions {
			id := version.VersionID
			if id == "" {
				id = nullVersionID
			}
			if id == versionID {
				if events[i].Action.Delete() && !events[i].Action.DeleteRestored() {
					return version, events[i]
				}
				break
			}
		}
	}
	reason, counted := ilmExpiryNotDone(err)
	if !counted {
		reason = ilmIncompleteNotApplicable
	}
	globalILMIncomplete.add(reason)
	traceFn(ILMExpiry, map[string]string{"result": "skipped", "reason": reason, "version-id": oi.VersionID}, err)
	return oi, lifecycle.Event{Action: lifecycle.NoneAction}
}
