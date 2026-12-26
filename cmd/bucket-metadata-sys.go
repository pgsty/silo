// Copyright (c) 2015-2021 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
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
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"math/rand"
	"sync"
	"sync/atomic"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7/pkg/set"
	"github.com/minio/minio-go/v7/pkg/tags"
	"github.com/minio/minio/internal/bucket/cors"
	bucketsse "github.com/minio/minio/internal/bucket/encryption"
	"github.com/minio/minio/internal/bucket/lifecycle"
	objectlock "github.com/minio/minio/internal/bucket/object/lock"
	"github.com/minio/minio/internal/bucket/replication"
	"github.com/minio/minio/internal/bucket/versioning"
	"github.com/minio/minio/internal/event"
	"github.com/minio/minio/internal/kms"
	"github.com/minio/minio/internal/logger"
	"github.com/pgsty/silo-pkg/v3/policy"
	"github.com/pgsty/silo-pkg/v3/sync/errgroup"
	"golang.org/x/sync/singleflight"
)

// BucketMetadataSys captures all bucket metadata for a given cluster.
type BucketMetadataSys struct {
	objAPI ObjectLayer

	// Set during target discovery and, if targets exist, the initial bucket scan.
	loadingNotifications atomic.Bool

	// Acquire this mutex before EventNotifier.RWMutex when publishing both snapshots.
	sync.RWMutex
	initialized bool
	group       *singleflight.Group
	metadataMap map[string]BucketMetadata
	// loadFailed records real buckets whose metadata has never been loaded
	// successfully because the startup load or a refresh failed. They are
	// absent from metadataMap even though the subsystem is initialized, and
	// without this bit a resident-only lookup could not tell them apart from a
	// name that is not a bucket at all. It never holds a resident bucket, is
	// bounded by the number of failed loads, and is empty in normal operation.
	loadFailed map[string]struct{}
	// Keep confirmed misses separate from resident metadata. Repeated lookups
	// can reuse the defaults briefly without retaining every name indefinitely.
	absent map[string]bucketMetadataMiss
}

const (
	bucketMetadataMissTTL   = time.Second
	maxBucketMetadataMisses = 1024
)

type bucketMetadataMiss struct {
	meta    BucketMetadata
	expires time.Time
}

// noteLoadFailure and clearLoadState expect the caller to hold sys.Lock.
// A resident bucket keeps its last loaded metadata through a failed refresh,
// so loadFailed only ever holds non-resident buckets.
func (sys *BucketMetadataSys) noteLoadFailure(bucket string) {
	delete(sys.absent, bucket)
	if _, resident := sys.metadataMap[bucket]; !resident {
		sys.loadFailed[bucket] = struct{}{}
	}
}

func (sys *BucketMetadataSys) clearLoadState(bucket string) {
	delete(sys.loadFailed, bucket)
	delete(sys.absent, bucket)
}

// Count returns number of bucket metadata map entries.
func (sys *BucketMetadataSys) Count() int {
	sys.RLock()
	defer sys.RUnlock()

	return len(sys.metadataMap)
}

// Remove bucket metadata from memory.
func (sys *BucketMetadataSys) Remove(buckets ...string) {
	sys.Lock()
	for _, bucket := range buckets {
		sys.group.Forget(bucket)
		delete(sys.metadataMap, bucket)
		sys.clearLoadState(bucket)
		globalBucketMonitor.DeleteBucket(bucket)
		prefixUsageCache.Delete(bucket)
	}
	sys.Unlock()
}

// RemoveStaleBuckets removes all stale buckets in memory that are not on disk.
func (sys *BucketMetadataSys) RemoveStaleBuckets(diskBuckets set.StringSet) {
	sys.Lock()
	defer sys.Unlock()

	for bucket := range sys.metadataMap {
		if diskBuckets.Contains(bucket) {
			continue
		} // doesn't exist on disk remove from memory.
		delete(sys.metadataMap, bucket)
		globalBucketMonitor.DeleteBucket(bucket)
		prefixUsageCache.Delete(bucket)
	}
	for bucket := range sys.loadFailed {
		if !diskBuckets.Contains(bucket) {
			sys.clearLoadState(bucket)
			prefixUsageCache.Delete(bucket)
		}
	}
}

// Set - sets a new metadata in-memory.
// Only a shallow copy is saved and fields with references
// cannot be modified without causing a race condition,
// so they should be replaced atomically and not appended to, etc.
// Data is not persisted to disk.
func (sys *BucketMetadataSys) Set(bucket string, meta BucketMetadata) {
	if !isMinioMetaBucketName(bucket) {
		notifier := globalEventNotifier
		rules, prepared := notifier.prepareRules(meta)
		sys.Lock()
		sys.metadataMap[bucket] = meta
		sys.clearLoadState(bucket)
		if prepared {
			notifier.setPreparedRules(bucket, rules)
		}
		sys.Unlock()
	}
}

// bucketMetadataUpdate returns the committed snapshot to the caller. meta and
// updatedAt hold the saved state only when changed is true. Local writes always
// change state, because localBucketConfigUpdatedAt is strictly greater than the
// current field time, so their handlers can broadcast meta without rechecking.
type bucketMetadataUpdate struct {
	meta      BucketMetadata
	updatedAt time.Time
	changed   bool
}

func (sys *BucketMetadataSys) updateAndParse(ctx context.Context, bucket, configFile string, configData []byte, parse, lifecycleDelete bool) (time.Time, error) {
	result, err := sys.updateAndParseMetadata(ctx, bucket, configFile, configData, parse, lifecycleDelete, nil)
	return result.updatedAt, err
}

// mutateLocked performs a locked read-modify-write of bucket metadata and
// notifies peer nodes after releasing the bucket metadata lock when changed.
func (sys *BucketMetadataSys) mutateLocked(ctx context.Context, bucket string, parse bool, fn func(ctx context.Context, objAPI ObjectLayer, meta *BucketMetadata) (bool, error)) error {
	objAPI := newObjectLayerFn()
	if objAPI == nil {
		return errServerNotInitialized
	}
	if isMinioMetaBucketName(bucket) {
		return errInvalidArgument
	}
	notifyCtx := ctx
	lockCtx, unlock, err := lockBucketMetadata(ctx, objAPI, bucket)
	if err != nil {
		return err
	}
	var notify bool
	err = func() error {
		defer unlock()
		meta, err := loadBucketMetadataParse(lockCtx, objAPI, bucket, parse)
		if err != nil {
			if !globalIsErasure && !globalIsDistErasure && errors.Is(err, errVolumeNotFound) {
				// Only single drive mode needs this fallback.
				meta = newBucketMetadata(bucket)
			} else {
				return err
			}
		}
		if at := srExpectedCreated(ctx); !at.IsZero() && !meta.Created.Equal(at) {
			return errSRBucketConflict
		}
		changed, err := fn(lockCtx, objAPI, &meta)
		if err != nil {
			return err
		}
		if changed {
			err = sys.saveMetadata(lockCtx, objAPI, &meta)
			notify = err == nil || isErrCorsSidecarSync(err)
			return err
		}
		if meta.corsRepaired {
			if _, err = objAPI.GetBucketInfo(lockCtx, bucket, BucketOptions{NoMetadata: true}); err != nil {
				return err
			}
			if !parse {
				if err = meta.parseAllConfigs(lockCtx, objAPI); err != nil {
					return err
				}
			}
			sys.Set(bucket, meta)
			notify = true
		}
		return nil
	}()
	if notify {
		globalNotificationSys.LoadBucketMetadata(bgContext(notifyCtx), bucket)
	}
	return err
}

func (sys *BucketMetadataSys) updateAndParseMetadata(ctx context.Context, bucket string, configFile string, configData []byte, parse, lifecycleDelete bool, sourceTime *time.Time) (result bucketMetadataUpdate, err error) {
	if isReplicatedBucketConfig(configFile) {
		parse = false
		if bucketConfigUpdateOnly(configFile) && len(configData) == 0 {
			return result, nil
		}
		if configFile == bucketCorsConfig {
			if (configData != nil && len(configData) == 0) || (sourceTime != nil && sourceTime.IsZero()) {
				return result, errInvalidArgument
			}
			if err := validateCORSReplicationPayload(configData); err != nil {
				return result, err
			}
		}
	}
	err = sys.mutateLocked(ctx, bucket, parse, func(ctx context.Context, objAPI ObjectLayer, meta *BucketMetadata) (bool, error) {
		if lifecycleDelete {
			var err error
			configData, err = lifecycleDeleteConfig(meta.LifecycleConfigXML)
			if err != nil {
				return false, err
			}
		}
		updatedAt := UTCNow()
		if isReplicatedBucketConfig(configFile) {
			if err := ensureBucketMetadataCreated(ctx, objAPI, meta); err != nil {
				var at time.Time
				if sourceTime != nil {
					at = *sourceTime
				}
				logBucketConfigReplication(ctx, bucket, configFile, "indeterminate", at, meta.Created, err.Error())
				return false, err
			}
			if sourceTime == nil || sourceTime.IsZero() {
				updatedAt = localBucketConfigUpdatedAt(*meta, configFile, updatedAt)
				if sourceTime != nil {
					logBucketConfigReplication(ctx, bucket, configFile, "legacy-zero", *sourceTime, meta.Created, "assigned local source time")
				}
			} else {
				updatedAt = sourceTime.UTC()
			}
			if updatedAt.Before(meta.Created) {
				logBucketConfigReplication(ctx, bucket, configFile, "before-created", updatedAt, meta.Created, "peer event")
				return false, nil
			}
			changed, err := applyBucketConfig(meta, configFile, configData, updatedAt)
			if err != nil || !changed {
				return false, err
			}
		} else {
			switch configFile {
			case bucketNotificationConfig:
				meta.NotificationConfigXML = configData
				meta.NotificationConfigUpdatedAt = updatedAt
			case bucketLifecycleConfig:
				meta.LifecycleConfigXML = configData
				meta.LifecycleConfigUpdatedAt = updatedAt
			case bucketReplicationConfig:
				meta.ReplicationConfigXML = configData
				meta.ReplicationConfigUpdatedAt = updatedAt
			case bucketTargetsFile:
				if err := meta.setBucketTargets(ctx, configData, updatedAt); err != nil {
					return false, err
				}
			default:
				return false, fmt.Errorf("Unknown bucket %s metadata update requested %s", bucket, configFile)
			}
		}
		result = bucketMetadataUpdate{meta: *meta, updatedAt: updatedAt, changed: true}
		return true, nil
	})
	return result, err
}

func (meta *BucketMetadata) setBucketTargets(ctx context.Context, data []byte, updatedAt time.Time) error {
	encrypted, metadata, err := encryptBucketMetadata(ctx, meta.Name, data, kms.Context{
		meta.Name:         meta.Name,
		bucketTargetsFile: bucketTargetsFile,
	})
	if err != nil {
		return fmt.Errorf("Error encrypting bucket target metadata %w", err)
	}
	meta.BucketTargetsConfigJSON, meta.BucketTargetsConfigMetaJSON = encrypted, metadata
	meta.BucketTargetsConfigUpdatedAt, meta.BucketTargetsConfigMetaUpdatedAt = updatedAt, updatedAt
	return nil
}

func (sys *BucketMetadataSys) save(ctx context.Context, meta BucketMetadata) error {
	objAPI := newObjectLayerFn()
	if objAPI == nil {
		return errServerNotInitialized
	}

	if isMinioMetaBucketName(meta.Name) {
		return errInvalidArgument
	}

	err := sys.saveMetadata(ctx, objAPI, &meta)
	if err == nil || isErrCorsSidecarSync(err) {
		globalNotificationSys.LoadBucketMetadata(bgContext(ctx), meta.Name) // Do not use caller context here
	}
	return err
}

// saveMetadata persists and publishes metadata locally. Callers performing a
// read-modify-write must hold metadata.lock and release it before peer fan-out.
func (sys *BucketMetadataSys) saveMetadata(ctx context.Context, objAPI ObjectLayer, meta *BucketMetadata) error {
	// A writer may have queued for metadata.lock before DeleteBucket completed.
	// Recheck the physical bucket under that lock, before recreating metadata.
	if _, err := objAPI.GetBucketInfo(ctx, meta.Name, BucketOptions{NoMetadata: true}); err != nil {
		return err
	}
	err := meta.Save(ctx, objAPI)
	if err != nil && !isErrCorsSidecarSync(err) {
		return err
	}
	sys.Set(meta.Name, *meta)
	return err
}

func lockBucketMetadata(ctx context.Context, objectAPI ObjectLayer, bucket string) (context.Context, func(), error) {
	return lockBucketMetadataWithTimeout(ctx, objectAPI, bucket, globalOperationTimeout)
}

// lockBucketMetadataAcquireHook, when set, is invoked at the start of every
// metadata.lock acquisition, immediately before the blocking Lock() call. It is
// nil in production (a single atomic load, no behavior change) and exists only
// so tests can deterministically observe a caller reaching the metadata lock —
// notably DeleteBucket, whose lock is taken through its erasureServerPools
// receiver and is therefore invisible to an injected object layer.
var lockBucketMetadataAcquireHook atomic.Pointer[func(bucket string)]

func lockBucketMetadataWithTimeout(ctx context.Context, objectAPI ObjectLayer, bucket string, timeout *dynamicTimeout) (context.Context, func(), error) {
	lock := objectAPI.NewNSLock(minioMetaBucket, pathJoin(bucketMetaPrefix, bucket, "metadata.lock"))
	if hook := lockBucketMetadataAcquireHook.Load(); hook != nil {
		(*hook)(bucket)
	}
	lkctx, err := lock.GetLock(ctx, timeout)
	if err != nil {
		return nil, nil, err
	}
	ctx = context.WithValue(lkctx.Context(), bucketMetadataLockContextKey{}, bucket)
	return ctx, func() { lock.Unlock(lkctx) }, nil
}

type bucketMetadataLockContextKey struct{}

func bucketMetadataLockHeld(ctx context.Context, bucket string) bool {
	lockedBucket, _ := ctx.Value(bucketMetadataLockContextKey{}).(string)
	return lockedBucket == bucket
}

// Delete delete the bucket metadata for the specified bucket.
// must be used by all callers instead of using Update() with nil configData.
func (sys *BucketMetadataSys) Delete(ctx context.Context, bucket string, configFile string) (updatedAt time.Time, err error) {
	return sys.updateAndParse(ctx, bucket, configFile, nil, false, configFile == bucketLifecycleConfig)
}

func lifecycleDeleteConfig(current []byte) ([]byte, error) {
	var expiryRuleRemoved bool
	if len(current) > 0 {
		var lcCfg lifecycle.Lifecycle
		if err := xml.Unmarshal(current, &lcCfg); err != nil {
			return nil, err
		}
		for _, rl := range lcCfg.Rules {
			if !rl.Expiration.IsNull() || !rl.NoncurrentVersionExpiration.IsNull() {
				expiryRuleRemoved = true
				break
			}
		}
	}
	if !expiryRuleRemoved {
		return nil, nil
	}
	var lcCfg lifecycle.Lifecycle
	currtime := time.Now()
	lcCfg.ExpiryUpdatedAt = &currtime
	return xml.Marshal(lcCfg)
}

// Update update bucket metadata for the specified bucket.
// The configData data should not be modified after being sent here.
func (sys *BucketMetadataSys) Update(ctx context.Context, bucket string, configFile string, configData []byte) (updatedAt time.Time, err error) {
	return sys.updateAndParse(ctx, bucket, configFile, configData, true, false)
}

// UpdateBucketTargets snapshots the current target list under metadata.lock.
// A writer waiting for the lock must include changes published while it waited.
func (sys *BucketMetadataSys) UpdateBucketTargets(ctx context.Context, bucket string) error {
	return sys.mutateLocked(ctx, bucket, true, func(ctx context.Context, _ ObjectLayer, meta *BucketMetadata) (bool, error) {
		targets, err := globalBucketTargetSys.ListBucketTargets(ctx, bucket)
		if err != nil {
			return false, err
		}
		data, err := json.Marshal(targets)
		if err != nil {
			return false, err
		}
		if err := meta.setBucketTargets(ctx, data, UTCNow()); err != nil {
			return false, err
		}
		return true, nil
	})
}

// UpdateExpiryLCConfig merges a replicated ILM expiry configuration with the
// bucket's current lifecycle document and persists the merged result while
// holding metadata.lock across the read, merge, and save. The site-replication
// expiry heal and peer-apply paths must use this instead of computing the merge
// from an unlocked GetConfigFromDisk read and then writing it with Update: that
// two-step sequence drops any lifecycle transition change committed in between
// (issue #105). Lock order stays <bucket>.lck -> metadata.lock -> .metadata.bin;
// the merge and save run under metadata.lock and the peer fan-out runs after it
// is released.
func (sys *BucketMetadataSys) UpdateExpiryLCConfig(ctx context.Context, bucket string, expLCConfig *string, updatedAt time.Time) error {
	return sys.mutateLocked(ctx, bucket, true, func(_ context.Context, _ ObjectLayer, meta *BucketMetadata) (bool, error) {
		configData, err := mergeExpiryWithLCConfig(bucket, *meta, expLCConfig, updatedAt)
		if err != nil {
			return false, err
		}
		meta.LifecycleConfigXML = configData
		meta.LifecycleConfigUpdatedAt = UTCNow()
		return true, nil
	})
}

// Get metadata for a bucket.
// If no metadata exists errConfigNotFound is returned and a new metadata is returned.
// Only a shallow copy is returned, so referenced data should not be modified,
// but can be replaced atomically.
//
// This function should only be used with
// - GetBucketInfo
// - ListBuckets
// For all other bucket specific metadata, use the relevant
// calls implemented specifically for each of those features.
func (sys *BucketMetadataSys) Get(bucket string) (BucketMetadata, error) {
	if isMinioMetaBucketName(bucket) {
		return newBucketMetadata(bucket), errConfigNotFound
	}

	sys.RLock()
	defer sys.RUnlock()

	meta, ok := sys.metadataMap[bucket]
	if !ok {
		return newBucketMetadata(bucket), errConfigNotFound
	}

	return meta, nil
}

// GetVersioningConfig returns configured versioning config
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetVersioningConfig(bucket string) (*versioning.Versioning, time.Time, error) {
	meta, _, err := sys.GetConfig(GlobalContext, bucket)
	if err != nil {
		if errors.Is(err, errConfigNotFound) {
			return &versioning.Versioning{XMLNS: "http://s3.amazonaws.com/doc/2006-03-01/"}, meta.Created, nil
		}
		return &versioning.Versioning{XMLNS: "http://s3.amazonaws.com/doc/2006-03-01/"}, time.Time{}, err
	}
	return meta.versioningConfig, meta.VersioningConfigUpdatedAt, nil
}

// GetBucketPolicy returns configured bucket policy
func (sys *BucketMetadataSys) GetBucketPolicy(bucket string) (*policy.BucketPolicy, time.Time, error) {
	meta, _, err := sys.GetConfig(GlobalContext, bucket)
	if err != nil {
		if errors.Is(err, errConfigNotFound) {
			return nil, time.Time{}, BucketPolicyNotFound{Bucket: bucket}
		}
		return nil, time.Time{}, err
	}
	if meta.policyConfig == nil {
		return nil, time.Time{}, BucketPolicyNotFound{Bucket: bucket}
	}
	return meta.policyConfig, meta.PolicyConfigUpdatedAt, nil
}

// GetTaggingConfig returns configured tagging config
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetTaggingConfig(bucket string) (*tags.Tags, time.Time, error) {
	meta, _, err := sys.GetConfig(GlobalContext, bucket)
	if err != nil {
		if errors.Is(err, errConfigNotFound) {
			return nil, time.Time{}, BucketTaggingNotFound{Bucket: bucket}
		}
		return nil, time.Time{}, err
	}
	if meta.taggingConfig == nil {
		return nil, time.Time{}, BucketTaggingNotFound{Bucket: bucket}
	}
	return meta.taggingConfig, meta.TaggingConfigUpdatedAt, nil
}

// GetObjectLockConfig returns configured object lock config
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetObjectLockConfig(bucket string) (*objectlock.Config, time.Time, error) {
	meta, _, err := sys.GetConfig(GlobalContext, bucket)
	if err != nil {
		if errors.Is(err, errConfigNotFound) {
			return nil, time.Time{}, BucketObjectLockConfigNotFound{Bucket: bucket}
		}
		return nil, time.Time{}, err
	}
	if meta.objectLockConfig == nil {
		return nil, time.Time{}, BucketObjectLockConfigNotFound{Bucket: bucket}
	}
	return meta.objectLockConfig, meta.ObjectLockConfigUpdatedAt, nil
}

// GetLifecycleConfig returns configured lifecycle config
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetLifecycleConfig(bucket string) (*lifecycle.Lifecycle, time.Time, error) {
	meta, _, err := sys.GetConfig(GlobalContext, bucket)
	if err != nil {
		if errors.Is(err, errConfigNotFound) {
			return nil, time.Time{}, BucketLifecycleNotFound{Bucket: bucket}
		}
		return nil, time.Time{}, err
	}
	// there could be just `ExpiryUpdatedAt` field populated as part
	// of last delete all. Treat this situation as not lifecycle configuration
	// available
	if meta.lifecycleConfig == nil || len(meta.lifecycleConfig.Rules) == 0 {
		return nil, time.Time{}, BucketLifecycleNotFound{Bucket: bucket}
	}
	return meta.lifecycleConfig, meta.LifecycleConfigUpdatedAt, nil
}

// GetNotificationConfig returns configured notification config
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetNotificationConfig(bucket string) (*event.Config, error) {
	meta, _, err := sys.GetConfig(GlobalContext, bucket)
	if err != nil {
		return nil, err
	}
	return meta.notificationConfig, nil
}

// GetSSEConfig returns configured SSE config
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetSSEConfig(bucket string) (*bucketsse.BucketSSEConfig, time.Time, error) {
	meta, _, err := sys.GetConfig(GlobalContext, bucket)
	if err != nil {
		if errors.Is(err, errConfigNotFound) {
			return nil, time.Time{}, BucketSSEConfigNotFound{Bucket: bucket}
		}
		return nil, time.Time{}, err
	}
	if meta.sseConfig == nil {
		return nil, time.Time{}, BucketSSEConfigNotFound{Bucket: bucket}
	}
	return meta.sseConfig, meta.EncryptionConfigUpdatedAt, nil
}

// GetResidentCorsConfig returns the CORS configuration of a bucket whose
// metadata is already resident in memory. It runs before authentication for
// every Origin-bearing request with a client-supplied path segment, so it
// never loads or caches metadata. A non-resident name gets no CORS answer
// (errBucketMetadataNotInitialized) while startup loading is still running,
// and afterwards when it is a real bucket whose metadata failed to load: a
// presigned URL is authenticated on its own, so the bucket's CORS document is
// the only origin boundary a browser enforces for it. Any other non-resident
// name reports errConfigNotFound and the caller applies the global CORS
// policy exactly as releases without per-bucket CORS did.
func (sys *BucketMetadataSys) GetResidentCorsConfig(bucket string) (*cors.Config, time.Time, error) {
	if isReservedOrInvalidBucket(bucket, true) {
		return nil, time.Time{}, errConfigNotFound
	}
	sys.RLock()
	meta, ok := sys.metadataMap[bucket]
	_, failed := sys.loadFailed[bucket]
	initialized := sys.initialized
	sys.RUnlock()
	if !ok {
		if !initialized || failed {
			return nil, time.Time{}, errBucketMetadataNotInitialized
		}
		return nil, time.Time{}, errConfigNotFound
	}
	if meta.corsConfigErr != nil {
		return nil, meta.CorsConfigUpdatedAt, meta.corsConfigErr
	}
	if meta.corsConfig == nil {
		return nil, time.Time{}, errConfigNotFound
	}
	return meta.corsConfig, meta.CorsConfigUpdatedAt, nil
}

// GetCorsConfigXML returns the raw stored CORS configuration XML for the
// given bucket, preserving the document exactly as it was PUT (including
// the S3 xmlns and any unmodeled elements).
func (sys *BucketMetadataSys) GetCorsConfigXML(bucket string) ([]byte, time.Time, error) {
	meta, _, err := sys.GetConfig(GlobalContext, bucket)
	if err != nil {
		return nil, time.Time{}, err
	}
	if meta.corsConfigErr != nil {
		return nil, meta.CorsConfigUpdatedAt, meta.corsConfigErr
	}
	if len(meta.CorsConfigXML) == 0 {
		return nil, time.Time{}, errConfigNotFound
	}
	return meta.CorsConfigXML, meta.CorsConfigUpdatedAt, nil
}

// CreatedAt returns the time of creation of bucket
func (sys *BucketMetadataSys) CreatedAt(bucket string) (time.Time, error) {
	meta, _, err := sys.GetConfig(GlobalContext, bucket)
	if err != nil {
		return time.Time{}, err
	}
	return meta.Created.UTC(), nil
}

// GetPolicyConfig returns configured bucket policy
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetPolicyConfig(bucket string) (*policy.BucketPolicy, time.Time, error) {
	meta, _, err := sys.GetConfig(GlobalContext, bucket)
	if err != nil {
		if errors.Is(err, errConfigNotFound) {
			return nil, time.Time{}, BucketPolicyNotFound{Bucket: bucket}
		}
		return nil, time.Time{}, err
	}
	if meta.policyConfig == nil {
		return nil, time.Time{}, BucketPolicyNotFound{Bucket: bucket}
	}
	return meta.policyConfig, meta.PolicyConfigUpdatedAt, nil
}

// GetQuotaConfig returns configured bucket quota
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetQuotaConfig(ctx context.Context, bucket string) (*madmin.BucketQuota, time.Time, error) {
	meta, _, err := sys.GetConfig(ctx, bucket)
	if err != nil {
		if errors.Is(err, errConfigNotFound) {
			return nil, time.Time{}, BucketQuotaConfigNotFound{Bucket: bucket}
		}
		return nil, time.Time{}, err
	}
	return meta.quotaConfig, meta.QuotaConfigUpdatedAt, nil
}

// GetReplicationConfig returns configured bucket replication config
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetReplicationConfig(ctx context.Context, bucket string) (*replication.Config, time.Time, error) {
	meta, reloaded, err := sys.GetConfig(ctx, bucket)
	if err != nil {
		if errors.Is(err, errConfigNotFound) {
			return nil, time.Time{}, BucketReplicationConfigNotFound{Bucket: bucket}
		}
		return nil, time.Time{}, err
	}

	if meta.replicationConfig == nil {
		return nil, time.Time{}, BucketReplicationConfigNotFound{Bucket: bucket}
	}
	if reloaded {
		globalBucketTargetSys.set(bucket, meta)
	}
	return meta.replicationConfig, meta.ReplicationConfigUpdatedAt, nil
}

// GetBucketTargetsConfig returns configured bucket targets for this bucket
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetBucketTargetsConfig(bucket string) (*madmin.BucketTargets, error) {
	meta, reloaded, err := sys.GetConfig(GlobalContext, bucket)
	if err != nil {
		if errors.Is(err, errConfigNotFound) {
			return nil, BucketRemoteTargetNotFound{Bucket: bucket}
		}
		return nil, err
	}
	if meta.bucketTargetConfig == nil {
		return nil, BucketRemoteTargetNotFound{Bucket: bucket}
	}
	if reloaded {
		globalBucketTargetSys.set(bucket, meta)
	}
	return meta.bucketTargetConfig, nil
}

// GetConfigFromDisk read bucket metadata config from disk.
func (sys *BucketMetadataSys) GetConfigFromDisk(ctx context.Context, bucket string) (BucketMetadata, error) {
	objAPI := newObjectLayerFn()
	if objAPI == nil {
		return newBucketMetadata(bucket), errServerNotInitialized
	}

	if isMinioMetaBucketName(bucket) {
		return newBucketMetadata(bucket), errInvalidArgument
	}

	return loadBucketMetadata(ctx, objAPI, bucket)
}

var errBucketMetadataNotInitialized = errors.New("bucket metadata not initialized yet")

// ensureBucketNotifications admits event requests once the bucket's rules are available.
func (sys *BucketMetadataSys) ensureBucketNotifications(ctx context.Context, bucket string) error {
	if sys == nil || sys.loadingNotifications.Load() {
		return errServerNotInitialized
	}
	if bucket == "" {
		return nil
	}
	sys.RLock()
	_, failed := sys.loadFailed[bucket]
	sys.RUnlock()
	if !failed || globalEventNotifier == nil || len(globalEventNotifier.Targets()) == 0 {
		return nil
	}

	// Defaults cannot tell a deleted bucket from one whose existence is
	// still unknown. Require a confirmed result from the shared disk read.
	_, _, err := sys.getConfig(ctx, newObjectLayerFn(), bucket, true)
	return err
}

// GetConfig returns a specific configuration from the bucket metadata.
// The returned object may not be modified.
// reloaded is true when this call publishes metadata loaded from disk.
func (sys *BucketMetadataSys) GetConfig(ctx context.Context, bucket string) (meta BucketMetadata, reloaded bool, err error) {
	return sys.getConfig(ctx, newObjectLayerFn(), bucket, false)
}

func (sys *BucketMetadataSys) getConfig(ctx context.Context, objAPI ObjectLayer, bucket string, requireBucket bool) (BucketMetadata, bool, error) {
	if objAPI == nil {
		return newBucketMetadata(bucket), false, errServerNotInitialized
	}

	if isMinioMetaBucketName(bucket) {
		return newBucketMetadata(bucket), false, errInvalidArgument
	}

	sys.RLock()
	meta, ok := sys.metadataMap[bucket]
	if !ok && !requireBucket {
		if miss, found := sys.absent[bucket]; found && time.Now().Before(miss.expires) {
			meta, ok = miss.meta, true
		}
	}
	sys.RUnlock()
	if ok {
		return meta, false, nil
	}

	type loadResult struct {
		meta        BucketMetadata
		found       bool
		absentUntil time.Time
		notifier    *EventNotifier
		rules       event.RulesMap
		prepared    bool
	}
	load := func() (any, error) {
		meta, err := loadBucketMetadata(ctx, objAPI, bucket)
		if err != nil && !sys.Initialized() {
			return loadResult{meta: newBucketMetadata(bucket)}, errBucketMetadataNotInitialized
		}
		result := loadResult{meta: meta, found: !meta.Created.IsZero()}
		if err == nil && !result.found {
			// The loader also returns defaults for buckets without a metadata
			// file. Share the physical bucket check with all waiting callers.
			_, infoErr := objAPI.GetBucketInfo(ctx, bucket, BucketOptions{NoMetadata: true})
			if infoErr != nil && ctx.Err() != nil {
				return result, ctx.Err()
			}
			result.found = infoErr == nil
			if isErrBucketNotFound(infoErr) {
				result.absentUntil = time.Now().Add(bucketMetadataMissTTL)
			}
		}
		if err == nil && result.found {
			result.notifier = globalEventNotifier
			result.rules, result.prepared = result.notifier.prepareRules(meta)
		}
		return result, err
	}
	val, err, shared := sys.group.Do(bucket, load)
	// The first caller owns the read context. If it disconnected, give
	// live waiters one shared retry with their own context.
	if shared && ctx.Err() == nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		val, err, _ = sys.group.Do(bucket, load)
	}
	result, _ := val.(loadResult)
	meta = result.meta

	sys.Lock()
	defer sys.Unlock()
	// A writer may have published a newer configuration while the disk read
	// was in flight. Never replace that publication with the older load.
	if current, ok := sys.metadataMap[bucket]; ok {
		return current, false, nil
	}
	if err != nil {
		if requireBucket {
			return meta, false, errServerNotInitialized
		}
		return meta, false, err
	}
	if !result.found {
		if requireBucket {
			if !result.absentUntil.IsZero() {
				return meta, false, BucketNotFound{Bucket: bucket}
			}
			return meta, false, errServerNotInitialized
		}
		// Preserve the loader's answer, but only remember definite absence.
		// Retry transient errors and known buckets with failed loads immediately.
		if _, failed := sys.loadFailed[bucket]; !failed && !result.absentUntil.IsZero() {
			if len(sys.absent) >= maxBucketMetadataMisses {
				clear(sys.absent)
			}
			sys.absent[bucket] = bucketMetadataMiss{meta: meta, expires: result.absentUntil}
		}
		return meta, false, nil
	}
	sys.metadataMap[bucket] = meta
	sys.clearLoadState(bucket)
	if result.prepared {
		result.notifier.setPreparedRules(bucket, result.rules)
	}

	return meta, true, nil
}

// Init - initializes bucket metadata system for all buckets.
func (sys *BucketMetadataSys) Init(ctx context.Context, buckets []string, objAPI ObjectLayer) error {
	if objAPI == nil {
		return errServerNotInitialized
	}

	sys.objAPI = objAPI

	// Load bucket metadata sys.
	sys.init(ctx, buckets)
	return nil
}

// concurrently load bucket metadata to speed up loading bucket metadata.
func (sys *BucketMetadataSys) concurrentLoad(ctx context.Context, buckets []string) {
	g := errgroup.WithNErrs(len(buckets))
	bucketMetas := make([]BucketMetadata, len(buckets))
	notifier := globalEventNotifier
	bucketRules := make([]struct {
		rules event.RulesMap
		ok    bool
	}, len(buckets))
	for index := range buckets {
		g.Go(func() error {
			// Sleep and stagger to avoid blocked CPU and thundering
			// herd upon start up sequence.
			time.Sleep(25*time.Millisecond + time.Duration(rand.Int63n(int64(100*time.Millisecond))))

			if _, err := sys.objAPI.HealBucket(ctx, buckets[index], madmin.HealOpts{Recreate: true}); isErrBucketNotFound(err) {
				return err
			}
			meta, err := loadBucketMetadata(ctx, sys.objAPI, buckets[index])
			if err != nil {
				return err
			}
			bucketMetas[index] = meta
			bucketRules[index].rules, bucketRules[index].ok = notifier.prepareRules(meta)
			return nil
		}, index)
	}

	errs := g.Wait()
	for index, err := range errs {
		if err != nil {
			internalLogOnceIf(ctx, fmt.Errorf("Unable to load bucket metadata, will be retried: %w", err),
				"load-bucket-metadata-"+buckets[index], logger.WarningKind)
		}
	}

	// Hold lock here to update in-memory map at once,
	// instead of serializing the Go routines.
	sys.Lock()
	for i, bucket := range buckets {
		// Startup fills gaps. A writer, peer reload or GetConfig may already
		// have published this bucket and its rules while the batch was loading.
		if current, ok := sys.metadataMap[bucket]; ok {
			bucketMetas[i] = current
			errs[i] = nil
			continue
		}
		if errs[i] != nil {
			sys.noteLoadFailure(bucket)
			continue
		}
		sys.metadataMap[bucket] = bucketMetas[i]
		sys.clearLoadState(bucket)
		if prepared := bucketRules[i]; prepared.ok {
			notifier.setPreparedRules(bucket, prepared.rules)
		}
	}
	sys.Unlock()

	for i, meta := range bucketMetas {
		if errs[i] != nil {
			continue
		}
		globalBucketTargetSys.set(buckets[i], meta)
	}
}

func (sys *BucketMetadataSys) refreshBucketsMetadataLoop(ctx context.Context) {
	const bucketMetadataRefresh = 15 * time.Minute

	sleeper := newDynamicSleeper(2, 150*time.Millisecond, false)

	t := time.NewTimer(bucketMetadataRefresh)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			buckets, err := sys.objAPI.ListBuckets(ctx, BucketOptions{NoMetadata: true})
			if err != nil {
				internalLogIf(ctx, err, logger.WarningKind)
				break
			}

			// Handle if we have some buckets in-memory those are stale.
			// first delete them and then replace the newer state()
			// from disk.
			diskBuckets := set.CreateStringSet()
			for _, bucket := range buckets {
				diskBuckets.Add(bucket.Name)
			}
			sys.RemoveStaleBuckets(diskBuckets)

			for i := range buckets {
				wait := sleeper.Timer(ctx)

				bucket := buckets[i].Name
				updated := false

				meta, err := loadBucketMetadata(ctx, sys.objAPI, bucket)
				if err != nil {
					internalLogIf(ctx, err, logger.WarningKind)
					sys.Lock()
					sys.noteLoadFailure(bucket)
					sys.Unlock()
					wait() // wait to proceed to next entry.
					continue
				}

				notifier := globalEventNotifier
				rules, prepared := notifier.prepareRules(meta)
				sys.Lock()
				// Update if the bucket metadata in the memory is older than on-disk one
				if lu := sys.metadataMap[bucket].lastUpdate(); lu.Before(meta.lastUpdate()) {
					updated = true
					sys.metadataMap[bucket] = meta
					if prepared {
						notifier.setPreparedRules(bucket, rules)
					}
					sys.clearLoadState(bucket)
				}
				sys.Unlock()

				if updated {
					globalBucketTargetSys.set(bucket, meta)
				}

				wait() // wait to proceed to next entry.
			}
		}
		t.Reset(bucketMetadataRefresh)
	}
}

// Initialized indicates if bucket metadata sys is initialized atleast once.
func (sys *BucketMetadataSys) Initialized() bool {
	sys.RLock()
	defer sys.RUnlock()

	return sys.initialized
}

// Loads bucket metadata for all buckets into BucketMetadataSys.
func (sys *BucketMetadataSys) init(ctx context.Context, buckets []string) {
	count := globalEndpoints.ESCount() * 10
	for {
		if len(buckets) < count {
			sys.concurrentLoad(ctx, buckets)
			break
		}
		sys.concurrentLoad(ctx, buckets[:count])
		buckets = buckets[count:]
	}

	sys.Lock()
	sys.initialized = true
	sys.Unlock()
	sys.loadingNotifications.Store(false)

	if globalIsDistErasure {
		go sys.refreshBucketsMetadataLoop(ctx)
	}
}

// Reset the state of the BucketMetadataSys.
func (sys *BucketMetadataSys) Reset() {
	sys.Lock()
	clear(sys.metadataMap)
	clear(sys.loadFailed)
	clear(sys.absent)
	sys.Unlock()
}

// NewBucketMetadataSys - creates new policy system.
func NewBucketMetadataSys() *BucketMetadataSys {
	return &BucketMetadataSys{
		metadataMap: make(map[string]BucketMetadata),
		loadFailed:  make(map[string]struct{}),
		absent:      make(map[string]bucketMetadataMiss),
		group:       &singleflight.Group{},
	}
}
