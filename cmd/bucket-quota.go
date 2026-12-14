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
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/cachevalue"
	"github.com/minio/minio/internal/logger"
)

// BucketQuotaSys - map of bucket and quota configuration.
type BucketQuotaSys struct{}

// Get - Get quota configuration.
func (sys *BucketQuotaSys) Get(ctx context.Context, bucketName string) (*madmin.BucketQuota, error) {
	cfg, _, err := globalBucketMetadataSys.GetQuotaConfig(ctx, bucketName)
	return cfg, err
}

// NewBucketQuotaSys returns initialized BucketQuotaSys
func NewBucketQuotaSys() *BucketQuotaSys {
	return &BucketQuotaSys{}
}

// getBucketQuotaSize returns the effective enforced hard-quota size.
func getBucketQuotaSize(quota *madmin.BucketQuota) uint64 {
	if quota == nil || quota.Type != madmin.HardQuota {
		return 0
	}
	if quota.Size > 0 {
		return quota.Size
	}
	return quota.Quota
}

var bucketStorageCache = cachevalue.New[DataUsageInfo]()

// Init initialize bucket quota.
func (sys *BucketQuotaSys) Init(objAPI ObjectLayer) {
	bucketStorageCache.InitOnce(10*time.Second,
		cachevalue.Opts{ReturnLastGood: true, NoWait: true},
		func(ctx context.Context) (DataUsageInfo, error) {
			if objAPI == nil {
				return DataUsageInfo{}, errServerNotInitialized
			}
			ctx, done := context.WithTimeout(ctx, 2*time.Second)
			defer done()

			return loadDataUsageFromBackend(ctx, objAPI)
		},
	)
}

// GetBucketUsageInfo return bucket usage info for a given bucket
func (sys *BucketQuotaSys) GetBucketUsageInfo(ctx context.Context, bucket string) BucketUsageInfo {
	sys.Init(newObjectLayerFn())

	dui, err := bucketStorageCache.GetWithCtx(ctx)
	timedout := OperationTimedOut{}
	if err != nil && !errors.Is(err, context.DeadlineExceeded) && !errors.As(err, &timedout) {
		if len(dui.BucketsUsage) > 0 {
			internalLogOnceIf(GlobalContext, fmt.Errorf("unable to retrieve usage information for bucket: %s, relying on older value cached in-memory: err(%v)", bucket, err), "bucket-usage-cache-"+bucket)
		} else {
			internalLogOnceIf(GlobalContext, errors.New("unable to retrieve usage information for bucket: %s, no reliable usage value available - quota will not be enforced"), "bucket-usage-empty-"+bucket)
		}
	}

	if len(dui.BucketsUsage) > 0 {
		bui, ok := dui.BucketsUsage[bucket]
		if ok {
			return bui
		}
	}
	return BucketUsageInfo{}
}

// parseBucketQuota parses BucketQuota from json
func parseBucketQuota(bucket string, data []byte) (quotaCfg *madmin.BucketQuota, err error) {
	quotaCfg = &madmin.BucketQuota{}
	if err = json.Unmarshal(data, quotaCfg); err != nil {
		return quotaCfg, err
	}
	if !quotaCfg.IsValid() {
		if quotaCfg.Type == "fifo" {
			internalLogIf(GlobalContext, errors.New("Detected older 'fifo' quota config, 'fifo' feature is removed and not supported anymore. Please clear your quota configs using 'mc quota clear alias/bucket' and use 'mc ilm add' for expiration of objects"), logger.WarningKind)
			return quotaCfg, fmt.Errorf("invalid quota type 'fifo'")
		}
		return quotaCfg, fmt.Errorf("Invalid quota config %#v", quotaCfg)
	}
	return quotaCfg, err
}

// checkBucketQuotaHard checks size and returns the exclusive limit for this
// request, before charging any bytes. Zero means no hard quota is configured.
func checkBucketQuotaHard(ctx context.Context, bucket string, size int64) (uint64, error) {
	sys := globalBucketQuotaSys
	if sys == nil || size < 0 {
		return 0, nil
	}
	q, err := sys.Get(ctx, bucket)
	if err != nil {
		return 0, err
	}
	quota := getBucketQuotaSize(q)
	if quota == 0 {
		return 0, nil
	}
	if uint64(size) >= quota {
		return 0, BucketQuotaExceeded{Bucket: bucket}
	}

	used := sys.GetBucketUsageInfo(ctx, bucket).Size
	if used >= quota-uint64(size) {
		return 0, BucketQuotaExceeded{Bucket: bucket}
	}
	return quota - used, nil
}

func enforceBucketQuotaHard(ctx context.Context, bucket string, size int64) error {
	_, err := checkBucketQuotaHard(ctx, bucket, size)
	return err
}

// A bucketQuotaBudget counts logical bytes against one usage snapshot. The
// scanner may already include earlier writes when later archive entries arrive.
type bucketQuotaBudget struct {
	bucket string
	limit  uint64

	mu       sync.Mutex
	reserved uint64
}

func (b *bucketQuotaBudget) reserve(size int64) error {
	if b.limit == 0 {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if uint64(size) >= b.limit-b.reserved {
		return BucketQuotaExceeded{Bucket: b.bucket}
	}
	b.reserved += uint64(size)
	return nil
}

func (b *bucketQuotaBudget) release(size int64) {
	if b.limit == 0 {
		return
	}
	b.mu.Lock()
	b.reserved -= uint64(size)
	b.mu.Unlock()
}

// Write charges the file part of a streaming POST via io.TeeReader.
func (b *bucketQuotaBudget) Write(p []byte) (int, error) {
	if err := b.reserve(int64(len(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}
