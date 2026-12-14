// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/minio/madmin-go/v3"
	xhttp "github.com/minio/minio/internal/http"
)

var errSRStaleBucketCreate = errors.New("stale replicated bucket creation")

// A new group can import unrelated historical buckets. It cannot
// re-import the exact creation this site deleted, even when another
// member still has it. Local creation always advances past the record.
func srCreationFloor(ctx context.Context, obj ObjectLayer, bucket string, incoming MakeBucketOptions) (time.Time, srBucketDelete, error) {
	d, err := readSRDelete(ctx, obj, bucket)
	if err != nil {
		return time.Time{}, d, err
	}
	if d.Scope == "" {
		at, err := srQueueTime(ctx, obj, bucket)
		return at, d, err
	}
	if incoming.srScope == "" || d.Scope == incoming.srScope || incoming.CreatedAt.Equal(d.TargetCreatedAt) {
		return d.DeletedAt, d, nil
	}
	return time.Time{}, d, nil
}

func createAfterSRDelete(ctx context.Context, obj ObjectLayer, bucket string, opts MakeBucketOptions, d srBucketDelete) error {
	if err := obj.MakeBucket(ctx, bucket, opts); err != nil {
		return err
	}
	if d.Retry {
		return d.retire(context.WithoutCancel(ctx), obj, bucket)
	}
	return nil
}

// Pin the committed creation time for the hook before releasing the name.
// Only a genuine local creation advances the clock past an observed delete.
func (c *SiteReplicationSys) makeLocalBucket(ctx context.Context, obj ObjectLayer, bucket string, opts *MakeBucketOptions) error {
	state, ok := c.stateSnapshot()
	if !ok {
		return obj.MakeBucket(ctx, bucket, *opts)
	}
	ctx, unlock, err := lockBucketName(ctx, obj, bucket)
	if err != nil {
		return err
	}
	defer unlock()
	absent, err := srVolumesAbsent(ctx, obj, bucket)
	if state.bucketScope == "" {
		// A duplicate is read-only. Keep the S3 object-lock retry check
		// even when replication cannot safely publish any changes.
		if err == nil && !absent && !opts.ForceCreate {
			return BucketExists{Bucket: bucket}
		}
		return errSRBucketConflict
	}
	if err != nil {
		// Leave partial-volume recovery to MakeBucket, which requires
		// committed protection before adding any missing volume.
		z, ok := obj.(*erasureServerPools)
		if !ok {
			return err
		}
		if partial, probeErr := z.checkBucketVolumes(ctx, bucket); probeErr != nil || !partial {
			return err
		}
		opts.ForceCreate = false
	}
	var prior srBucketDelete
	local := *opts
	local.NoLock = true
	local.VersioningEnabled = true
	if absent {
		floor, d, err := srCreationFloor(ctx, obj, bucket, MakeBucketOptions{})
		prior = d
		if err != nil {
			return err
		}
		local.CreatedAt = UTCNow()
		if !local.CreatedAt.After(floor) {
			local.CreatedAt = floor.Add(time.Nanosecond)
		}
		// Never adopt an uncommitted metadata file without any volumes.
		local.ForceCreate = false
	} else if local.ForceCreate {
		meta, err := readBucketMetadata(ctx, obj, bucket)
		if err != nil || !meta.Created.After(timeSentinel) {
			return errSRBucketConflict
		}
	}
	err = createAfterSRDelete(ctx, obj, bucket, local, prior)
	if _, exists := err.(BucketExists); err != nil && !exists {
		return err
	}
	meta, readErr := readBucketMetadata(ctx, obj, bucket)
	if readErr != nil || !meta.Created.After(timeSentinel) {
		if err != nil {
			return err
		}
		return errSRBucketConflict
	}
	opts.CreatedAt = meta.Created.UTC()
	opts.srScope = state.bucketScope
	return err
}

// A replay may create a missing bucket only on the receiver. Hooks and
// snapshots can enable versioning locally, but cannot recreate their source.
func (c *SiteReplicationSys) applySRMake(ctx context.Context, obj ObjectLayer, bucket string, opts MakeBucketOptions, source bool) error {
	if obj == nil {
		return errServerNotInitialized
	}
	if !opts.CreatedAt.After(timeSentinel) {
		return errSRStaleBucketCreate
	}
	ctx, unlock, err := lockBucketName(ctx, obj, bucket)
	if err != nil {
		return err
	}
	defer unlock()
	state, enabled := c.stateSnapshot()
	if enabled && state.bucketScope == "" || opts.srScope != "" && (!enabled || state.bucketScope != opts.srScope) {
		return errSRBucketConflict
	}
	absent, err := srVolumesAbsent(ctx, obj, bucket)
	if err != nil {
		return err
	}
	if absent {
		if source {
			return errSRBucketConflict
		}
		floor, d, err := srCreationFloor(ctx, obj, bucket, opts)
		if err != nil {
			return err
		}
		if !opts.CreatedAt.After(floor) {
			return fmt.Errorf("%w: %s created %s, deleted %s", errSRStaleBucketCreate, bucket, opts.CreatedAt, floor)
		}
		return createAfterSRDelete(ctx, obj, bucket, MakeBucketOptions{CreatedAt: opts.CreatedAt, NoLock: true, VersioningEnabled: true, LockEnabled: opts.LockEnabled}, d)
	}
	meta, err := readBucketMetadata(ctx, obj, bucket)
	if err != nil || meta.Name != bucket {
		return errSRBucketConflict
	}
	if source && meta.Created.IsZero() {
		// Initial sync of a stored, pre-timestamp configuration. Directory
		// time cannot override a deletion or prove a bare volume was committed.
		floor, _, err := srCreationFloor(ctx, obj, bucket, MakeBucketOptions{})
		if err != nil || !floor.IsZero() {
			return errSRBucketConflict
		}
		if err = ensureBucketMetadataCreated(ctx, obj, &meta); err != nil {
			return err
		}
	}
	if !meta.Created.Equal(opts.CreatedAt) {
		return errSRBucketConflict
	}
	// #409's adoption path publishes only stored protection, also when a
	// save actually committed but its reply was lost.
	if !source && opts.ForceCreate {
		opts.NoLock = true
		opts.VersioningEnabled = true
		return obj.MakeBucket(ctx, bucket, opts)
	}
	return globalBucketMetadataSys.mutateLocked(bgContext(ctx), bucket, true, func(_ context.Context, _ ObjectLayer, m *BucketMetadata) (bool, error) {
		wasCreated, versioning, locking := m.Created, m.VersioningConfigXML, m.ObjectLockConfigXML
		if source && m.Created.IsZero() {
			m.Created = opts.CreatedAt.UTC()
			rebaseBucketConfigDefaults(m, time.Time{})
		}
		if !m.Created.Equal(opts.CreatedAt) {
			return false, errSRBucketConflict
		}
		if err := enablePeerBucketVersioning(m, opts.LockEnabled || len(m.ObjectLockConfigXML) != 0); err != nil {
			return false, err
		}
		if opts.LockEnabled && len(m.ObjectLockConfigXML) == 0 {
			m.ObjectLockConfigXML = enabledBucketObjectLockConfig
			if m.ObjectLockConfigUpdatedAt.IsZero() {
				m.ObjectLockConfigUpdatedAt = m.Created
			}
		}
		return !wasCreated.Equal(m.Created) || !bytes.Equal(versioning, m.VersioningConfigXML) || !bytes.Equal(locking, m.ObjectLockConfigXML), nil
	})
}

// Carry the expected bucket through the configuration work following a
// successful make. The writer checks the value under metadata.lock.
type srExpectedCreation struct{}

func withSRCreation(ctx context.Context, at time.Time) context.Context {
	return context.WithValue(ctx, srExpectedCreation{}, at)
}

func srExpectedCreated(ctx context.Context) time.Time {
	t, _ := ctx.Value(srExpectedCreation{}).(time.Time)
	return t
}

func verifySRSource(ctx context.Context, obj ObjectLayer, bucket string, at time.Time) error {
	_, err := readVerifiedSRSource(ctx, obj, bucket, at)
	return err
}

func readVerifiedSRSource(ctx context.Context, obj ObjectLayer, bucket string, at time.Time) (BucketMetadata, error) {
	if obj == nil {
		return BucketMetadata{}, errServerNotInitialized
	}
	if !at.After(timeSentinel) {
		return BucketMetadata{}, errSRBucketConflict
	}
	meta, err := readBucketMetadata(ctx, obj, bucket)
	if err != nil || !meta.Created.Equal(at) || meta.Name != bucket {
		return BucketMetadata{}, errSRBucketConflict
	}
	_, err = obj.GetBucketInfo(ctx, bucket, BucketOptions{NoMetadata: true})
	return meta, err
}

func sendSRBucketRequest(ctx context.Context, client *madmin.AdminClient, path string, q url.Values, content []byte) error {
	q.Set("api-version", madmin.SiteReplAPIVersion)
	if at := srExpectedCreated(ctx); !at.IsZero() {
		q.Set("targetCreatedAt", at.UTC().Format(time.RFC3339Nano))
	}
	resp, err := client.ExecuteMethod(ctx, http.MethodPut, madmin.RequestData{
		RelPath:     adminAPIVersionPrefix + path,
		QueryValues: q, Content: content,
	})
	if resp != nil {
		defer xhttp.DrainBody(resp.Body)
	}
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("site replication %s for bucket %s at %s: %s", path, q.Get("bucket"), q.Get("targetCreatedAt"), resp.Status)
	}
	return nil
}

func sendSRBucketMeta(ctx context.Context, client *madmin.AdminClient, item madmin.SRBucketMeta) error {
	if srExpectedCreated(ctx).IsZero() {
		return client.SRPeerReplicateBucketMeta(ctx, item)
	}
	data, err := json.Marshal(item)
	if err != nil {
		return err
	}
	return sendSRBucketRequest(ctx, client, "/site-replication/peer/bucket-meta", url.Values{"bucket": {item.Bucket}}, data)
}
