// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7/pkg/s3utils"
)

const (
	srBucketPrefix                   = minioConfigPrefix + SlashSeparator + "silo/site-replication/"
	srScopeFile                      = srBucketPrefix + "scope.json"
	srConditionalDelete madmin.BktOp = "silo-delete-bucket"
)

var errSRBucketConflict = errors.New("site replication bucket identity is unknown or changed")

// A join distributes the same timestamp and membership to every site.
// Ordinary edits have different timestamps at each site, so retain the join
// identity separately. A stale sidecar (including a legacy state rewrite)
// must not authorize old deletions against a new group.
func (s srState) newBucketScope() string {
	return srMembershipScope(s.UpdatedAt.UTC().Format(time.RFC3339Nano), s.Peers)
}

// Removing a site must invalidate operations still queued on that site.
// The surviving members know the old scope and the same set of new IDs.
func srMembershipScope(parent string, peers map[string]madmin.PeerInfo) string {
	if parent == "" {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprint(parent, slices.Sorted(maps.Keys(peers))))))
}

type srBucketScope struct {
	ID        string
	StateHash [sha256.Size]byte
}

func saveSRBucketScope(ctx context.Context, obj ObjectLayer, id string, state []byte) error {
	data, err := json.Marshal(srBucketScope{id, sha256.Sum256(state)})
	if err != nil {
		return err
	}
	return saveConfig(ctx, obj, srScopeFile, data)
}

func loadSRBucketScope(ctx context.Context, obj ObjectLayer, s srState, state []byte) (string, error) {
	data, err := readConfig(ctx, obj, srScopeFile)
	if errors.Is(err, errConfigNotFound) {
		// Only deployment IDs are common to every member after an old
		// configuration edit. UpdatedAt can differ between those sites.
		return srMembershipScope("legacy", s.Peers), nil
	}
	if err != nil {
		return "", err
	}
	var scope srBucketScope
	if json.Unmarshal(data, &scope) != nil || scope.ID == "" || scope.StateHash != sha256.Sum256(state) {
		return "", errSRBucketConflict
	}
	return scope.ID, nil
}

// All access to a name's deletion record is serialized with MakeBucket and
// DeleteBucket. Never hold the name lock while calling another site.
func lockBucketName(ctx context.Context, obj ObjectLayer, bucket string) (context.Context, func(), error) {
	if obj == nil {
		return ctx, nil, errServerNotInitialized
	}
	if err := s3utils.CheckValidBucketName(bucket); err != nil || isMinioMetaBucketName(bucket) {
		return ctx, nil, BucketNameInvalid{Bucket: bucket}
	}
	lk := obj.NewNSLock(minioMetaTmpBucket, bucket+".lck")
	lctx, err := lk.GetLock(ctx, globalOperationTimeout)
	if err != nil {
		return ctx, nil, err
	}
	return lctx.Context(), func() { lk.Unlock(lctx) }, nil
}

// A minority of old volumes is neither a new bucket nor a safe delete target.
func srVolumesAbsent(ctx context.Context, obj ObjectLayer, bucket string) (bool, error) {
	z, ok := obj.(*erasureServerPools)
	if !ok {
		_, err := obj.GetBucketInfo(ctx, bucket, BucketOptions{NoMetadata: true})
		if isErrBucketNotFound(err) {
			return true, nil
		}
		return false, err
	}
	_, errs := z.probeBucketVolumes(ctx, bucket)
	n := 0
	for _, err := range errs {
		switch {
		case errors.Is(err, errVolumeNotFound):
			n++
		case err != nil:
			return false, err
		}
	}
	if len(errs) == 0 || n > 0 && n < len(errs) {
		return false, InsufficientWriteQuorum{Bucket: bucket}
	}
	return n == len(errs), ctx.Err()
}

// The durable record prevents stale creates even after the temporary .deleted
// directory is retired. Retry only becomes true on the originating site after
// a successful delete. Neither an interrupted attempt nor a received delete
// can be replayed as a request to destroy a peer's bucket.
type srBucketDelete struct {
	Scope           string
	TargetCreatedAt time.Time
	DeletedAt       time.Time
	Retry           bool
}

func (d srBucketDelete) valid() bool {
	return d.Scope != "" && d.TargetCreatedAt.After(timeSentinel) && d.DeletedAt.After(d.TargetCreatedAt)
}

func srDeletePath(bucket string) string {
	return srBucketPrefix + "bucket-deletes/" + bucket
}

// Keep .minio.sys/buckets/.deleted/<bucket> as the temporary retry queue.
func srQueuePath(bucket string) string {
	return pathJoin(minioMetaBucket, bucketMetaPrefix, deletedBucketsPrefix, bucket)
}

func (d srBucketDelete) save(ctx context.Context, obj ObjectLayer, bucket string) error {
	data, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return saveConfig(ctx, obj, srDeletePath(bucket), data)
}

func readSRDelete(ctx context.Context, obj ObjectLayer, bucket string) (srBucketDelete, error) {
	var d srBucketDelete
	data, err := readConfig(ctx, obj, srDeletePath(bucket))
	if errors.Is(err, errConfigNotFound) {
		return d, nil
	}
	if err != nil {
		return d, err
	}
	if json.Unmarshal(data, &d) != nil || !d.valid() {
		return srBucketDelete{}, fmt.Errorf("%w: invalid deletion record for %s", errSRBucketConflict, bucket)
	}
	return d, nil
}

// A legacy marker has no target identity. Its latest mtime can bound a
// creation, but is never evidence that a particular bucket should be deleted.
func srQueueTime(ctx context.Context, obj ObjectLayer, bucket string) (time.Time, error) {
	z, ok := obj.(*erasureServerPools)
	if !ok {
		bi, err := obj.GetBucketInfo(ctx, bucket, BucketOptions{NoMetadata: true, Deleted: true})
		if isErrBucketNotFound(err) {
			return time.Time{}, nil
		}
		return bi.Deleted, err
	}
	vols, errs := z.probeBucketVolumes(ctx, srQueuePath(bucket))
	var latest time.Time
	for i, err := range errs {
		if errors.Is(err, errVolumeNotFound) {
			continue
		}
		if err != nil {
			return time.Time{}, err
		}
		if !vols[i].Created.After(timeSentinel) {
			return time.Time{}, errSRBucketConflict
		}
		if vols[i].Created.After(latest) {
			latest = vols[i].Created
		}
	}
	return latest, ctx.Err()
}

// Only the local S3 handler passes nil. A received event must carry both
// original times, including the precise target, even for an empty bucket.
func (c *SiteReplicationSys) deleteSRBucket(ctx context.Context, obj ObjectLayer, bucket string, incoming *srBucketDelete, force bool) error {
	ctx, unlock, err := lockBucketName(ctx, obj, bucket)
	if err != nil {
		return err
	}
	defer unlock()
	state, ok := c.stateSnapshot()
	if !ok || state.bucketScope == "" {
		return errSRBucketConflict
	}
	local := incoming == nil
	d := srBucketDelete{Scope: state.bucketScope}
	if !local {
		if !incoming.valid() || incoming.Scope != state.bucketScope || force || incoming.Retry {
			return errSRBucketConflict
		}
		d = *incoming
	}
	absent, err := srVolumesAbsent(ctx, obj, bucket)
	if err != nil {
		return err
	}
	previous, err := readSRDelete(ctx, obj, bucket)
	if err != nil {
		return err
	}
	if absent {
		if local {
			return BucketNotFound{Bucket: bucket}
		}
		// A delete can arrive before the first create. Do not synthesize
		// another deletion, move a duplicate's time or relay it to peers.
		if previous.Scope == d.Scope && (!d.TargetCreatedAt.After(previous.DeletedAt) || !d.DeletedAt.After(previous.DeletedAt)) {
			return nil
		}
		return d.save(ctx, obj, bucket)
	}
	meta, err := readBucketMetadata(ctx, obj, bucket)
	if err != nil || meta.Name != bucket || !meta.Created.After(timeSentinel) {
		return errSRBucketConflict
	}
	if local {
		d.TargetCreatedAt = meta.Created.UTC()
		d.DeletedAt = UTCNow()
		if !d.DeletedAt.After(meta.Created) {
			d.DeletedAt = meta.Created.Add(time.Nanosecond)
		}
	} else if !d.TargetCreatedAt.Equal(meta.Created) {
		return errSRBucketConflict
	}
	if (!local || force) && (meta.LockEnabled || len(meta.ObjectLockConfigXML) > 0) {
		return BucketNotEmpty{Bucket: bucket}
	}
	if err = obj.DeleteBucket(ctx, bucket, DeleteBucketOptions{Force: force, NoLock: true, srDelete: &d}); err != nil {
		return err
	}
	ctx = context.WithoutCancel(ctx)
	globalNotificationSys.DeleteBucketMetadata(ctx, bucket)
	globalReplicationPool.GetNonBlocking().deleteResyncMetadata(ctx, bucket)
	if local {
		z, ok := obj.(*erasureServerPools)
		if !ok {
			return errSRObjectLayerNotReady
		}
		if err = z.s3Peer.MakeBucket(ctx, srQueuePath(bucket), MakeBucketOptions{ForceCreate: true}); err != nil {
			return err
		}
		d.Retry = true
		return d.save(ctx, obj, bucket)
	}
	if globalDNSConfig != nil {
		return globalDNSConfig.Delete(bucket)
	}
	return nil
}

// Use a distinct operation: an older server would silently ignore extra query
// parameters on delete-bucket and perform an unconditional deletion.
func sendSRDelete(ctx context.Context, client *madmin.AdminClient, bucket string, d srBucketDelete) error {
	return sendSRBucketRequest(ctx, client, "/site-replication/peer/bucket-ops", url.Values{
		"operation": {string(srConditionalDelete)}, "bucket": {bucket}, "scope": {d.Scope},
		"targetCreatedAt": {d.TargetCreatedAt.UTC().Format(time.RFC3339Nano)}, "deletedAt": {d.DeletedAt.UTC().Format(time.RFC3339Nano)},
	}, nil)
}

// DeleteBucketHook retries a committed local operation, never a deletion
// inferred from a directory timestamp or a status snapshot.
func (c *SiteReplicationSys) DeleteBucketHook(ctx context.Context, obj ObjectLayer, bucket string) error {
	state, ok := c.stateSnapshot()
	if !ok {
		return nil
	}
	pending := func(ctx context.Context) (srBucketDelete, error) {
		if current, enabled := c.stateSnapshot(); !enabled || current.bucketScope != state.bucketScope {
			return srBucketDelete{}, errSRBucketConflict
		}
		d, err := readSRDelete(ctx, obj, bucket)
		if err != nil || !d.Retry || d.Scope != state.bucketScope {
			return srBucketDelete{}, err
		}
		absent, err := srVolumesAbsent(ctx, obj, bucket)
		if err != nil || !absent {
			return srBucketDelete{}, err
		}
		queued, err := srQueueTime(ctx, obj, bucket)
		if err != nil || queued.IsZero() {
			return srBucketDelete{}, err
		}
		return d, nil
	}
	locked, unlock, err := lockBucketName(ctx, obj, bucket)
	if err != nil {
		return err
	}
	d, err := pending(locked)
	unlock()
	if err != nil || !d.Retry {
		return err
	}
	err = errors.Unwrap(state.concDo(nil, func(id string, p madmin.PeerInfo) error {
		client, err := state.getAdminClient(id)
		if err != nil {
			return err
		}
		return state.annotatePeerErr(p.Name, deleteBucket, sendSRDelete(ctx, client, bucket, d))
	}, deleteBucket))
	if err != nil {
		return err
	}
	ctx, unlock, err = lockBucketName(ctx, obj, bucket)
	if err != nil {
		return err
	}
	defer unlock()
	current, err := pending(ctx)
	if err != nil || current != d {
		return err
	}
	return d.retire(ctx, obj, bucket)
}

// The caller holds the bucket name lock. Clear the retry flag first, so
// interrupted directory cleanup cannot authorize another delete.
func (d srBucketDelete) retire(ctx context.Context, obj ObjectLayer, bucket string) error {
	d.Retry = false
	if err := d.save(ctx, obj, bucket); err != nil {
		return err
	}
	if z, ok := obj.(*erasureServerPools); ok {
		return z.s3Peer.DeleteBucket(ctx, srQueuePath(bucket), DeleteBucketOptions{NoRecreate: true})
	}
	return nil
}
