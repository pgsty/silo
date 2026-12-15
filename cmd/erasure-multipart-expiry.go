// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"time"
)

// Without an abort rule the upload ID remains enough for the fast path.
// Do not fall back to a shorter global timeout for a failed metadata load.
func (sys *BucketMetadataSys) needsUploadIdentity() bool {
	sys.RLock()
	defer sys.RUnlock()
	if len(sys.loadFailed) > 0 {
		return true
	}
	for _, meta := range sys.metadataMap {
		if meta.lifecycleConfig != nil && meta.lifecycleConfig.HasUploadExpiry() {
			return true
		}
	}
	return false
}

// Only the existing local stale-upload sweep executes the action. A prefix
// rule overrides the global timeout, including a longer retention period.
// The directory hashes do not identify buckets without upload metadata.
func (er erasureObjects) staleUpload(ctx context.Context, disk StorageAPI, policies *BucketMetadataSys, shaDir, upload string, now time.Time, fallback time.Duration) bool {
	initiated := extractModTimeFromUploadIDDir(upload)
	if !initiated.IsZero() {
		age := now.Sub(initiated)
		if policies == nil {
			return age >= fallback
		}
		if age < min(fallback, 24*time.Hour) {
			return false
		}
	}
	wait := deleteMultipartCleanupSleeper.Timer(ctx)
	fi, err := disk.ReadVersion(ctx, "", minioMetaMultipartBucket, pathJoin(shaDir, upload), "", ReadOptions{})
	wait()
	if err != nil || ctx.Err() != nil {
		return false
	}
	if initiated.IsZero() {
		initiated = fi.ModTime
	}
	if initiated.IsZero() {
		return false
	}
	if policies != nil && !multipartLegacyIdentity(fi) && fi.Metadata[multipartMetaDataMovement] != "true" {
		bucket, object, valid := er.multipartIdentity(fi, shaDir)
		if !valid {
			return false
		}
		meta, err := policies.Get(bucket)
		if err != nil {
			return false
		}
		if lc := meta.lifecycleConfig; lc != nil {
			if expired, matched := lc.UploadExpiry(decodeDirObject(object), initiated, now); matched {
				return expired
			}
		}
	}
	return now.Sub(initiated) >= fallback
}
