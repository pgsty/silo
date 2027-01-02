// Copyright (c) 2015-2024 MinIO, Inc.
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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustin/go-humanize"
	"github.com/google/uuid"
	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7/pkg/s3utils"
	"github.com/minio/minio-go/v7/pkg/set"
	"github.com/minio/minio-go/v7/pkg/tags"
	"github.com/minio/minio/internal/bpool"
	"github.com/minio/minio/internal/bucket/lifecycle"
	"github.com/minio/minio/internal/cachevalue"
	"github.com/minio/minio/internal/config/storageclass"
	xioutil "github.com/minio/minio/internal/ioutil"
	"github.com/minio/minio/internal/logger"
	"github.com/pgsty/silo-pkg/v3/sync/errgroup"
	"github.com/pgsty/silo-pkg/v3/wildcard"
	"github.com/pgsty/silo-pkg/v3/workers"
	"github.com/puzpuzpuz/xsync/v3"
)

type erasureServerPools struct {
	poolMetaMutex sync.RWMutex
	poolMeta      poolMeta

	rebalMu     sync.RWMutex
	rebalMeta   *rebalanceMeta
	rebalCancel context.CancelFunc

	deploymentID     [16]byte
	distributionAlgo string

	serverPools []*erasureSets

	// Active decommission canceler
	decommissionCancelers []context.CancelFunc

	s3Peer *S3PeerSys

	mpCache *xsync.MapOf[string, MultipartInfo]
}

func (z *erasureServerPools) SinglePool() bool {
	return len(z.serverPools) == 1
}

// Initialize new pool of erasure sets.
func newErasureServerPools(ctx context.Context, endpointServerPools EndpointServerPools) (ObjectLayer, error) {
	var (
		deploymentID       string
		commonParityDrives int
		err                error

		formats      = make([]*formatErasureV3, len(endpointServerPools))
		storageDisks = make([][]StorageAPI, len(endpointServerPools))
		z            = &erasureServerPools{
			serverPools:      make([]*erasureSets, len(endpointServerPools)),
			s3Peer:           NewS3PeerSys(endpointServerPools),
			distributionAlgo: formatErasureVersionV3DistributionAlgoV3,
		}
	)

	// Maximum number of reusable buffers per node at any given point in time.
	n := uint64(1024) // single node single/multiple drives set this to 1024 entries

	if globalIsDistErasure {
		n = 2048
	}

	// Avoid allocating more than half of the available memory
	if maxN := availableMemory() / (blockSizeV2 * 2); n > maxN {
		n = maxN
	}

	if globalIsCICD || strconv.IntSize == 32 {
		n = 256 // 256MiB for CI/CD environments is sufficient or on 32bit platforms.
	}

	// Initialize byte pool once for all sets, bpool size is set to
	// setCount * setDriveCount with each memory upto blockSizeV2.
	buffers := bpool.NewBytePoolCap(n, blockSizeV2, blockSizeV2*2)
	if n >= 16384 {
		// pre-populate buffers only n >= 16384 which is (32Gi/2Mi)
		// for all setups smaller than this avoid pre-alloc.
		buffers.Populate()
	}
	globalBytePoolCap.Store(buffers)

	var localDrives []StorageAPI
	local := endpointServerPools.FirstLocal()
	for i, ep := range endpointServerPools {
		// If storage class is not set during startup, default values are used
		// -- Default for Reduced Redundancy Storage class is, parity = 2
		// -- Default for Standard Storage class is, parity = 2 - disks 4, 5
		// -- Default for Standard Storage class is, parity = 3 - disks 6, 7
		// -- Default for Standard Storage class is, parity = 4 - disks 8 to 16
		if commonParityDrives == 0 {
			commonParityDrives, err = ecDrivesNoConfig(ep.DrivesPerSet)
			if err != nil {
				return nil, err
			}
		}

		if err = storageclass.ValidateParity(commonParityDrives, ep.DrivesPerSet); err != nil {
			return nil, fmt.Errorf("parity validation returned an error: %w <- (%d, %d), for pool(%s)", err, commonParityDrives, ep.DrivesPerSet, humanize.Ordinal(i+1))
		}

		bootstrapTrace("waitForFormatErasure: loading disks", func() {
			storageDisks[i], formats[i], err = waitForFormatErasure(local, ep.Endpoints, i+1,
				ep.SetCount, ep.DrivesPerSet, deploymentID)
		})
		if err != nil {
			return nil, err
		}

		if deploymentID == "" {
			// all pools should have same deployment ID
			deploymentID = formats[i].ID
		}

		// Validate if users brought different DeploymentID pools.
		if deploymentID != formats[i].ID {
			return nil, fmt.Errorf("all pools must have same deployment ID - expected %s, got %s for pool(%s)", deploymentID, formats[i].ID, humanize.Ordinal(i+1))
		}

		bootstrapTrace(fmt.Sprintf("newErasureSets: initializing %s pool", humanize.Ordinal(i+1)), func() {
			z.serverPools[i], err = newErasureSets(ctx, ep, storageDisks[i], formats[i], commonParityDrives, i)
		})
		if err != nil {
			return nil, err
		}

		if deploymentID != "" && bytes.Equal(z.deploymentID[:], []byte{}) {
			z.deploymentID = uuid.MustParse(deploymentID)
		}

		for _, storageDisk := range storageDisks[i] {
			if storageDisk != nil && storageDisk.IsLocal() {
				localDrives = append(localDrives, storageDisk)
			}
		}
	}

	if !globalIsDistErasure {
		globalLocalDrivesMu.Lock()
		globalLocalDrivesMap = make(map[string]StorageAPI, len(localDrives))
		for _, drive := range localDrives {
			globalLocalDrivesMap[drive.Endpoint().String()] = drive
		}
		globalLocalDrivesMu.Unlock()
	}

	z.decommissionCancelers = make([]context.CancelFunc, len(z.serverPools))

	// Initialize the pool meta, but set it to not save.
	// When z.Init below has loaded the poolmeta will be initialized,
	// and allowed to save.
	z.poolMeta = newPoolMeta(z, poolMeta{})
	z.poolMeta.dontSave = true

	bootstrapTrace("newSharedLock", func() {
		globalLeaderLock = newSharedLock(GlobalContext, z, "leader.lock")
	})

	// Start self healing after the object initialization
	// so various tasks will be useful
	bootstrapTrace("initAutoHeal", func() {
		initAutoHeal(GlobalContext, z)
	})

	// initialize the object layer.
	defer setObjectLayer(z)

	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	attempt := 1
	for {
		var err error
		bootstrapTrace(fmt.Sprintf("poolMeta.Init: loading pool metadata, attempt: %d", attempt), func() {
			err = z.Init(ctx) // Initializes all pools.
		})
		if err != nil {
			if !configRetriableErrors(err) {
				logger.Fatal(err, "Unable to initialize backend")
			}
			retry := time.Duration(r.Float64() * float64(5*time.Second))
			storageLogIf(ctx, fmt.Errorf("Unable to initialize backend: %w, retrying in %s", err, retry))
			time.Sleep(retry)
			attempt++
			continue
		}
		break
	}

	// initialize the incomplete uploads cache
	z.mpCache = xsync.NewMapOf[string, MultipartInfo]()

	go z.cleanupStaleMPCache(ctx)

	return z, nil
}

func (z *erasureServerPools) cleanupStaleMPCache(ctx context.Context) {
	timer := time.NewTimer(globalAPIConfig.getStaleUploadsCleanupInterval())
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			z.mpCache.Range(func(id string, info MultipartInfo) bool {
				if time.Since(info.Initiated) >= globalAPIConfig.getStaleUploadsExpiry() {
					z.mpCache.Delete(id)
					// No need to notify to peers, each node will delete its own cache.
				}
				return true
			})

			// Reset for the next interval
			timer.Reset(globalAPIConfig.getStaleUploadsCleanupInterval())
		}
	}
}

func (z *erasureServerPools) NewNSLock(bucket string, objects ...string) RWLocker {
	return z.serverPools[0].NewNSLock(bucket, objects...)
}

// GetDisksID will return disks by their ID.
func (z *erasureServerPools) GetDisksID(ids ...string) []StorageAPI {
	idMap := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		idMap[id] = struct{}{}
	}
	res := make([]StorageAPI, 0, len(idMap))
	for _, s := range z.serverPools {
		for _, set := range s.sets {
			for _, disk := range set.getDisks() {
				if disk == OfflineDisk {
					continue
				}
				if id, _ := disk.GetDiskID(); id != "" {
					if _, ok := idMap[id]; ok {
						res = append(res, disk)
					}
				}
			}
		}
	}
	return res
}

// GetRawData will return all files with a given raw path to the callback.
// Errors are ignored, only errors from the callback are returned.
// For now only direct file paths are supported.
func (z *erasureServerPools) GetRawData(ctx context.Context, volume, file string, fn func(r io.Reader, host string, disk string, filename string, info StatInfo) error) error {
	found := 0
	for _, s := range z.serverPools {
		for _, set := range s.sets {
			for _, disk := range set.getDisks() {
				if disk == OfflineDisk {
					continue
				}
				stats, err := disk.StatInfoFile(ctx, volume, file, true)
				if err != nil {
					continue
				}
				for _, si := range stats {
					found++
					var r io.ReadCloser
					if !si.Dir {
						r, err = disk.ReadFileStream(ctx, volume, si.Name, 0, si.Size)
						if err != nil {
							continue
						}
					} else {
						r = io.NopCloser(bytes.NewBuffer([]byte{}))
					}
					// Keep disk path instead of ID, to ensure that the downloaded zip file can be
					// easily automated with `silo server hostname{1...n}/disk{1...m}`.
					err = fn(r, disk.Hostname(), disk.Endpoint().Path, pathJoin(volume, si.Name), si)
					r.Close()
					if err != nil {
						return err
					}
				}
			}
		}
	}
	if found == 0 {
		return errFileNotFound
	}
	return nil
}

// Return the disks belonging to the poolIdx, and setIdx.
func (z *erasureServerPools) GetDisks(poolIdx, setIdx int) ([]StorageAPI, error) {
	if poolIdx < len(z.serverPools) && setIdx < len(z.serverPools[poolIdx].sets) {
		return z.serverPools[poolIdx].sets[setIdx].getDisks(), nil
	}
	return nil, fmt.Errorf("Matching pool %s, set %s not found", humanize.Ordinal(poolIdx+1), humanize.Ordinal(setIdx+1))
}

// Return the count of disks in each pool
func (z *erasureServerPools) SetDriveCounts() []int {
	setDriveCounts := make([]int, len(z.serverPools))
	for i := range z.serverPools {
		setDriveCounts[i] = z.serverPools[i].SetDriveCount()
	}
	return setDriveCounts
}

type serverPoolsAvailableSpace []poolAvailableSpace

type poolAvailableSpace struct {
	Index      int
	Available  uint64 // in bytes
	MaxUsedPct int    // Used disk percentage of most filled disk, rounded down.
}

// TotalAvailable - total available space
func (p serverPoolsAvailableSpace) TotalAvailable() uint64 {
	total := uint64(0)
	for _, z := range p {
		total += z.Available
	}
	return total
}

// FilterMaxUsed will filter out any pools that has used percent bigger than max,
// unless all have that, in which case all are preserved.
func (p serverPoolsAvailableSpace) FilterMaxUsed(maxUsed int) {
	// We aren't modifying p, only entries in it, so we don't need to receive a pointer.
	if len(p) <= 1 {
		// Nothing to do.
		return
	}
	var ok bool
	for _, z := range p {
		if z.Available > 0 && z.MaxUsedPct < maxUsed {
			ok = true
			break
		}
	}
	if !ok {
		// All above limit.
		// Do not modify
		return
	}

	// Remove entries that are above.
	for i, z := range p {
		if z.Available > 0 && z.MaxUsedPct < maxUsed {
			continue
		}
		p[i].Available = 0
	}
}

// getAvailablePoolIdx will return an index that can hold size bytes.
// -1 is returned if no serverPools have available space for the size given.
func (z *erasureServerPools) getAvailablePoolIdx(ctx context.Context, bucket, object string, size int64) int {
	serverPools := z.getServerPoolsAvailableSpace(ctx, bucket, object, size)
	serverPools.FilterMaxUsed(100 - (100 * diskReserveFraction))
	total := serverPools.TotalAvailable()
	if total == 0 {
		return -1
	}
	// choose when we reach this many
	choose := rand.Uint64() % total
	atTotal := uint64(0)
	for _, pool := range serverPools {
		atTotal += pool.Available
		if atTotal > choose && pool.Available > 0 {
			return pool.Index
		}
	}
	// Should not happen, but print values just in case.
	storageLogIf(ctx, fmt.Errorf("reached end of serverPools (total: %v, atTotal: %v, choose: %v)", total, atTotal, choose))
	return -1
}

// getServerPoolsAvailableSpace will return the available space of each pool after storing the content.
// If there is not enough space the pool will return 0 bytes available.
// The size of each will be multiplied by the number of sets.
// Negative sizes are seen as 0 bytes.
func (z *erasureServerPools) getServerPoolsAvailableSpace(ctx context.Context, bucket, object string, size int64) serverPoolsAvailableSpace {
	serverPools := make(serverPoolsAvailableSpace, len(z.serverPools))

	storageInfos := make([][]*DiskInfo, len(z.serverPools))
	nSets := make([]int, len(z.serverPools))
	g := errgroup.WithNErrs(len(z.serverPools))
	for index := range z.serverPools {
		// Skip suspended pools or pools participating in rebalance for any new
		// I/O.
		if z.IsSuspended(index) || z.IsPoolRebalancing(index) {
			continue
		}
		pool := z.serverPools[index]
		nSets[index] = pool.setCount
		g.Go(func() error {
			// Get the set where it would be placed.
			storageInfos[index] = getDiskInfos(ctx, pool.getHashedSet(object).getDisks()...)
			return nil
		}, index)
	}

	// Wait for the go routines.
	g.Wait()

	for i, zinfo := range storageInfos {
		if zinfo == nil {
			serverPools[i] = poolAvailableSpace{Index: i}
			continue
		}
		var available uint64
		if !isMinioMetaBucketName(bucket) {
			if avail, err := hasSpaceFor(zinfo, size); err != nil || !avail {
				serverPools[i] = poolAvailableSpace{Index: i}
				continue
			}
		}
		var maxUsedPct int
		for _, disk := range zinfo {
			if disk == nil || disk.Total == 0 {
				continue
			}
			available += disk.Total - disk.Used

			// set maxUsedPct to the value from the disk with the least space percentage.
			if pctUsed := int(disk.Used * 100 / disk.Total); pctUsed > maxUsedPct {
				maxUsedPct = pctUsed
			}
		}

		// Since we are comparing pools that may have a different number of sets
		// we multiply by the number of sets in the pool.
		// This will compensate for differences in set sizes
		// when choosing destination pool.
		// Different set sizes are already compensated by less disks.
		available *= uint64(nSets[i])

		serverPools[i] = poolAvailableSpace{
			Index:      i,
			Available:  available,
			MaxUsedPct: maxUsedPct,
		}
	}
	return serverPools
}

// PoolObjInfo represents the state of current object version per pool
type PoolObjInfo struct {
	Index   int
	ObjInfo ObjectInfo
	Err     error
}

type poolErrs struct {
	Index int
	Err   error
}

func (z *erasureServerPools) getPoolInfoExistingWithOpts(ctx context.Context, bucket, object string, opts ObjectOptions) (PoolObjInfo, []poolErrs, error) {
	var noReadQuorumPools []poolErrs
	poolObjInfos := make([]PoolObjInfo, len(z.serverPools))
	poolOpts := make([]ObjectOptions, len(z.serverPools))
	for i := range z.serverPools {
		poolOpts[i] = opts
	}

	var wg sync.WaitGroup
	for i, pool := range z.serverPools {
		wg.Add(1)
		go func(i int, pool *erasureSets, opts ObjectOptions) {
			defer wg.Done()
			// remember the pool index, we may sort the slice original index might be lost.
			pinfo := PoolObjInfo{
				Index: i,
			}
			// do not remove this check as it can lead to inconsistencies
			// for all callers of bucket replication.
			if !opts.MetadataChg {
				opts.VersionID = ""
			}
			pinfo.ObjInfo, pinfo.Err = pool.GetObjectInfo(ctx, bucket, object, opts)
			poolObjInfos[i] = pinfo
		}(i, pool, poolOpts[i])
	}
	wg.Wait()

	if opts.putLookup && !z.SinglePool() && !isMinioMetaBucketName(bucket) {
		// Overwriting a healthy duplicate cannot resolve an unreadable
		// pool. A single inconsistent set can be replaced in place. Never
		// relocate an unresolved object or guess between recovery targets.
		recoverIdx := -1
		for i, info := range poolObjInfos {
			if poolCopy(info.ObjInfo, info.Err) || isErrObjectNotFound(info.Err) || isErrVersionNotFound(info.Err) {
				continue
			}
			var q InsufficientReadQuorum
			if !errors.As(info.Err, &q) || q.Type != RQInconsistentMeta || recoverIdx >= 0 || z.IsSuspended(i) || z.IsPoolRebalancing(i) {
				return info, nil, info.Err
			}
			recoverIdx = i
		}
		if recoverIdx >= 0 {
			return poolObjInfos[recoverIdx], nil, nil
		}
	}

	// Sort the objInfos such that we always serve latest
	// this is a defensive change to handle any duplicate
	// content that may have been created, we always serve
	// the latest object.
	sort.Slice(poolObjInfos, func(i, j int) bool {
		mtime1 := poolObjInfos[i].ObjInfo.ModTime
		mtime2 := poolObjInfos[j].ObjInfo.ModTime
		return mtime1.After(mtime2)
	})

	defPool := PoolObjInfo{Index: -1}
	for _, pinfo := range poolObjInfos {
		// skip all objects from suspended pools if asked by the
		// caller.
		if opts.SkipDecommissioned && z.IsSuspended(pinfo.Index) {
			continue
		}
		// Skip object if it's from pools participating in a rebalance operation.
		if opts.SkipRebalancing && z.IsPoolRebalancing(pinfo.Index) {
			continue
		}
		if pinfo.Err == nil {
			// found a pool
			return pinfo, z.poolsWithObject(poolObjInfos, opts), nil
		}

		if isErrReadQuorum(pinfo.Err) && !opts.MetadataChg {
			// read quorum is returned when the object is visibly
			// present but its unreadable, we simply ask the writes to
			// schedule to this pool instead. If there is no quorum
			// it will fail anyways, however if there is quorum available
			// with enough disks online but sufficiently inconsistent to
			// break parity threshold, allow them to be overwritten
			// or allow new versions to be added.

			return pinfo, z.poolsWithObject(poolObjInfos, opts), nil
		}
		defPool = pinfo
		if !isErrObjectNotFound(pinfo.Err) && !isErrVersionNotFound(pinfo.Err) {
			return pinfo, noReadQuorumPools, pinfo.Err
		}

		// No object exists or its a delete marker,
		// check objInfo to confirm.
		if pinfo.ObjInfo.DeleteMarker && pinfo.ObjInfo.Name != "" {
			return pinfo, noReadQuorumPools, nil
		}
	}
	if opts.ReplicationRequest && opts.DeleteMarker && defPool.Index >= 0 {
		// If the request is a delete marker replication request, return a default pool
		// in cases where the object does not exist.
		// This is to ensure that the delete marker is replicated to the destination.
		return defPool, noReadQuorumPools, nil
	}
	return PoolObjInfo{}, noReadQuorumPools, toObjectErr(errFileNotFound, bucket, object)
}

// return all pools with read quorum error or no error for an object with given opts.Note that this array is
// returned in the order of recency of object ModTime.
func (z *erasureServerPools) poolsWithObject(pools []PoolObjInfo, opts ObjectOptions) (errs []poolErrs) {
	for _, pool := range pools {
		if opts.SkipDecommissioned && z.IsSuspended(pool.Index) {
			continue
		}
		// Skip object if it's from pools participating in a rebalance operation.
		if opts.SkipRebalancing && z.IsPoolRebalancing(pool.Index) {
			continue
		}
		if isErrReadQuorum(pool.Err) || pool.Err == nil {
			errs = append(errs, poolErrs{Err: pool.Err, Index: pool.Index})
		}
	}
	return errs
}

func (z *erasureServerPools) getPoolIdxExistingWithOpts(ctx context.Context, bucket, object string, opts ObjectOptions) (idx int, err error) {
	pinfo, _, err := z.getPoolInfoExistingWithOpts(ctx, bucket, object, opts)
	if err != nil {
		return -1, err
	}
	return pinfo.Index, nil
}

// getPoolIdxExistingNoLock returns the (first) found object pool index containing an object.
// If the object exists, but the latest version is a delete marker, the index with it is still returned.
// If the object does not exist ObjectNotFound error is returned.
// If any other error is found, it is returned.
// The check is skipped if there is only one pool, and 0, nil is always returned in that case.
func (z *erasureServerPools) getPoolIdxExistingNoLock(ctx context.Context, bucket, object string) (idx int, err error) {
	return z.getPoolIdxExistingWithOpts(ctx, bucket, object, ObjectOptions{
		NoLock:             true,
		SkipDecommissioned: true,
		SkipRebalancing:    true,
	})
}

func (z *erasureServerPools) getPoolIdxNoLock(ctx context.Context, bucket, object string, size int64) (idx int, err error) {
	idx, err = z.getPoolIdxExistingNoLock(ctx, bucket, object)
	if err != nil && !isErrObjectNotFound(err) {
		return idx, err
	}

	if isErrObjectNotFound(err) {
		idx = z.getAvailablePoolIdx(ctx, bucket, object, size)
		if idx < 0 {
			return -1, toObjectErr(errDiskFull)
		}
	}

	return idx, nil
}

// getWritePoolIdx keeps the write-allocation policy when the caller already
// holds the pools-layer object lock and must not reacquire a set read lock.
func (z *erasureServerPools) getWritePoolIdx(ctx context.Context, bucket, object string, size int64, noLock bool) (idx int, err error) {
	idx, _, err = z.getWritePoolIdxWithOpts(ctx, bucket, object, size, ObjectOptions{NoLock: noLock})
	return idx, err
}

func (z *erasureServerPools) getWritePoolIdxWithOpts(ctx context.Context, bucket, object string, size int64, opts ObjectOptions) (idx int, recovery bool, err error) {
	opts.SkipDecommissioned = true
	opts.SkipRebalancing = true
	pinfo, _, err := z.getPoolInfoExistingWithOpts(ctx, bucket, object, opts)

	if err != nil && !isErrObjectNotFound(err) {
		return -1, false, err
	}
	// The request can expire while releasing the lookup lock. A canceled
	// capacity check can otherwise make a healthy pool look full.
	if err := ctx.Err(); err != nil {
		return -1, false, err
	}

	idx = pinfo.Index
	if isErrObjectNotFound(err) || pinfo.Err == nil {
		// will generate a temp object
		idx = z.getAvailablePoolIdx(ctx, bucket, object, size)
		if err := ctx.Err(); err != nil {
			return -1, false, err
		}
		if idx < 0 {
			return -1, false, toObjectErr(errDiskFull)
		}
	}

	return idx, isErrReadQuorum(pinfo.Err), nil
}

func (z *erasureServerPools) Shutdown(ctx context.Context) error {
	g := errgroup.WithNErrs(len(z.serverPools))

	for index := range z.serverPools {
		g.Go(func() error {
			return z.serverPools[index].Shutdown(ctx)
		}, index)
	}

	for _, err := range g.Wait() {
		if err != nil {
			storageLogIf(ctx, err)
		}
		// let's the rest shutdown
	}
	return nil
}

// Legacy returns 'true' if distribution algo is CRCMOD
func (z *erasureServerPools) Legacy() (ok bool) {
	ok = true
	for _, set := range z.serverPools {
		ok = ok && set.Legacy()
	}
	return ok
}

func (z *erasureServerPools) BackendInfo() (b madmin.BackendInfo) {
	b.Type = madmin.Erasure

	scParity := globalStorageClass.GetParityForSC(storageclass.STANDARD)
	if scParity < 0 {
		scParity = z.serverPools[0].defaultParityCount
	}
	rrSCParity := globalStorageClass.GetParityForSC(storageclass.RRS)

	// Data blocks can vary per pool, but parity is same.
	for i, setDriveCount := range z.SetDriveCounts() {
		b.StandardSCData = append(b.StandardSCData, setDriveCount-scParity)
		b.RRSCData = append(b.RRSCData, setDriveCount-rrSCParity)
		b.DrivesPerSet = append(b.DrivesPerSet, setDriveCount)
		b.TotalSets = append(b.TotalSets, z.serverPools[i].setCount)
	}

	b.StandardSCParity = scParity
	b.RRSCParity = rrSCParity
	return b
}

func (z *erasureServerPools) LocalStorageInfo(ctx context.Context, metrics bool) StorageInfo {
	var storageInfo StorageInfo

	storageInfos := make([]StorageInfo, len(z.serverPools))
	g := errgroup.WithNErrs(len(z.serverPools))
	for index := range z.serverPools {
		g.Go(func() error {
			storageInfos[index] = z.serverPools[index].LocalStorageInfo(ctx, metrics)
			return nil
		}, index)
	}

	// Wait for the go routines.
	g.Wait()

	storageInfo.Backend = z.BackendInfo()
	for _, lstorageInfo := range storageInfos {
		storageInfo.Disks = append(storageInfo.Disks, lstorageInfo.Disks...)
	}

	return storageInfo
}

func (z *erasureServerPools) StorageInfo(ctx context.Context, metrics bool) StorageInfo {
	return globalNotificationSys.StorageInfo(ctx, z, metrics)
}

func (z *erasureServerPools) NSScanner(ctx context.Context, updates chan<- DataUsageInfo, wantCycle uint32, healScanMode madmin.HealScanMode) error {
	// Updates must be closed before we return.
	defer xioutil.SafeClose(updates)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	var mu sync.Mutex
	var results []dataUsageCache
	var firstErr error

	allBuckets, err := z.ListBuckets(ctx, BucketOptions{})
	if err != nil {
		return err
	}

	if len(allBuckets) == 0 {
		updates <- DataUsageInfo{} // no buckets found update data usage to reflect latest state
		return nil
	}
	totalResults := 0
	resultIndex := -1
	for _, z := range z.serverPools {
		totalResults += len(z.sets)
	}
	results = make([]dataUsageCache, totalResults)
	// Collect for each set in serverPools.
	for _, z := range z.serverPools {
		for _, erObj := range z.sets {
			resultIndex++
			wg.Add(1)
			go func(i int, erObj *erasureObjects) {
				updates := make(chan dataUsageCache, 1)
				defer xioutil.SafeClose(updates)
				// Start update collector.
				go func() {
					defer wg.Done()
					for info := range updates {
						mu.Lock()
						results[i] = info
						mu.Unlock()
					}
				}()
				// Start scanner. Blocks until done.
				err := erObj.nsScanner(ctx, allBuckets, wantCycle, updates, healScanMode)
				if err != nil {
					scannerLogIf(ctx, err)
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					// Cancel remaining...
					cancel()
					mu.Unlock()
					return
				}
			}(resultIndex, erObj)
		}
	}
	updateCloser := make(chan chan struct{})
	go func() {
		updateTicker := time.NewTicker(30 * time.Second)
		defer updateTicker.Stop()
		var lastUpdate time.Time

		// We need to merge since we will get the same buckets from each pool.
		// Therefore to get the exact bucket sizes we must merge before we can convert.
		var allMerged dataUsageCache

		update := func() {
			mu.Lock()
			defer mu.Unlock()

			allMerged = dataUsageCache{Info: dataUsageCacheInfo{Name: dataUsageRoot}}
			for _, info := range results {
				if info.Info.LastUpdate.IsZero() {
					// Not filled yet.
					return
				}
				allMerged.merge(info)
			}
			if allMerged.root() != nil && allMerged.Info.LastUpdate.After(lastUpdate) {
				updates <- allMerged.dui(allMerged.Info.Name, allBuckets)
				lastUpdate = allMerged.Info.LastUpdate
			}
		}
		for {
			select {
			case <-ctx.Done():
				return
			case v := <-updateCloser:
				update()
				xioutil.SafeClose(v)
				return
			case <-updateTicker.C:
				update()
			}
		}
	}()

	wg.Wait()
	ch := make(chan struct{})
	select {
	case updateCloser <- ch:
		<-ch
	case <-ctx.Done():
		mu.Lock()
		if firstErr == nil {
			firstErr = ctx.Err()
		}
		defer mu.Unlock()
	}
	return firstErr
}

func (z *erasureServerPools) probeBucketVolumes(ctx context.Context, bucket string) ([]VolInfo, []error) {
	var disks []StorageAPI
	for _, pool := range z.serverPools {
		for _, set := range pool.sets {
			disks = append(disks, set.getDisks()...)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, globalDriveConfig.GetMaxTimeout())
	defer cancel()
	vols := make([]VolInfo, len(disks))
	g := errgroup.WithNErrs(len(disks)).WithConcurrency(32)
	for i, disk := range disks {
		g.Go(func() error {
			if disk == OfflineDisk {
				return errDiskNotFound
			}
			v, err := disk.StatVol(ctx, bucket)
			vols[i] = v
			return err
		}, i)
	}
	errs := g.Wait()
	return vols, errs
}

// checkBucketVolumes distinguishes a new name from an existing bucket with
// missing volumes. HeadBucket's quorum reduction can hide a minority of
// existing volumes. Even one prevents us from resetting the configuration.
func (z *erasureServerPools) checkBucketVolumes(ctx context.Context, bucket string) (partial bool, err error) {
	_, errs := z.probeBucketVolumes(ctx, bucket)
	if err := ctx.Err(); err != nil {
		return false, err
	}
	present, missing := 0, 0
	for _, err := range errs {
		if err == nil {
			present++
		} else if errors.Is(err, errVolumeNotFound) {
			missing++
		}
	}
	switch {
	case len(errs) == 0:
		return false, InsufficientWriteQuorum{Bucket: bucket}
	case present == len(errs):
		return false, BucketExists{Bucket: bucket}
	case present > 0:
		return true, nil
	case missing == len(errs):
		// Only unanimous absence permits replacing stale metadata from a
		// deleted bucket. A genuine recreate must not inherit its policy.
		return false, nil
	}

	// Storage clients can be offline while the volume peers are ready.
	// In degraded mode require both a negative peer lookup and no stored
	// metadata. A silent drive could hold the last volume of a partial create.
	if _, err := z.s3Peer.GetBucketInfo(ctx, bucket, BucketOptions{}); !isErrBucketNotFound(err) {
		return false, InsufficientWriteQuorum{Bucket: bucket}
	}
	key := pathJoin(bucketMetaPrefix, bucket, bucketMetadataFile)
	if err = checkConfig(ctx, z, key); errors.Is(err, errConfigNotFound) {
		// A new consolidated record would also hide standalone legacy
		// policies or lock settings, even though their files survive.
		meta := newBucketMetadata(bucket)
		configs, err := meta.getAllLegacyConfigs(ctx, z)
		if err != nil || len(configs) == 0 {
			return false, err
		}
	} else if err != nil {
		return false, err
	}
	return false, InsufficientWriteQuorum{Bucket: bucket}
}

// MakeBucket persists and publishes the configuration before making volumes
// visible to object writers. A failed save or peer call can have committed.
// Never undo it with DeleteBucket: the name lock does not exclude object PUTs.
func (z *erasureServerPools) MakeBucket(ctx context.Context, bucket string, opts MakeBucketOptions) error {
	if isMinioMetaBucketName(bucket) {
		if err := z.s3Peer.MakeBucket(ctx, bucket, opts); err != nil {
			return err
		}
		meta := newBucketMetadata(bucket)
		meta.SetCreatedAt(opts.CreatedAt)
		return toObjectErr(meta.Save(context.Background(), z), bucket)
	}
	if err := s3utils.CheckValidBucketNameStrict(bucket); err != nil {
		return BucketNameInvalid{Bucket: bucket}
	}
	if !opts.NoLock {
		lk := z.NewNSLock(minioMetaTmpBucket, bucket+".lck")
		lkctx, err := lk.GetLock(ctx, globalOperationTimeout)
		if err != nil {
			return err
		}
		ctx = lkctx.Context()
		defer lk.Unlock(lkctx)
	}

	var partial bool
	if !opts.ForceCreate {
		var err error
		partial, err = z.checkBucketVolumes(ctx, bucket)
		if err != nil {
			return toObjectErr(err, bucket)
		}
	}
	if err := z.prepareBucketMetadata(ctx, bucket, opts, partial); err != nil {
		return toObjectErr(err, bucket)
	}
	if partial {
		// This force flag applies only to mkdir. Existing metadata is unchanged.
		opts.ForceCreate = true
	}
	if err := z.s3Peer.MakeBucket(ctx, bucket, opts); err != nil {
		return err
	}
	if partial {
		// Preserve the existing-bucket response and the S3 protection check.
		return BucketExists{Bucket: bucket}
	}
	return nil
}

// prepareBucketMetadata runs under the bucket name lock. Refresh peers after
// releasing metadata.lock: they may have cached defaults for a missing bucket,
// and a partial MakeBucket can expose volumes even when the caller sees 503.
func (z *erasureServerPools) prepareBucketMetadata(ctx context.Context, bucket string, opts MakeBucketOptions, partial bool) error {
	ctx, unlock, err := lockBucketMetadata(ctx, z, bucket)
	if err != nil {
		return err
	}
	var published bool
	defer func() {
		unlock()
		if published && globalIsDistErasure {
			globalNotificationSys.LoadBucketMetadata(GlobalContext, bucket)
		}
	}()

	if partial {
		err = z.publishStoredBucketMetadata(ctx, bucket, opts.LockEnabled)
		published = err == nil
		return err
	}

	meta := newBucketMetadata(bucket)
	if opts.ForceCreate {
		// Site replication and imports explicitly adopt an existing bucket.
		meta, err = loadBucketMetadataParse(ctx, z, bucket, true)
		if err != nil {
			return err
		}
	}
	if meta.Created.IsZero() {
		meta.SetCreatedAt(opts.CreatedAt)
	}
	if opts.LockEnabled || opts.VersioningEnabled {
		if err := enablePeerBucketVersioning(&meta, opts.LockEnabled); err != nil {
			return err
		}
	}
	if opts.LockEnabled && len(meta.ObjectLockConfigXML) == 0 {
		meta.ObjectLockConfigXML = enabledBucketObjectLockConfig
		meta.ObjectLockConfigUpdatedAt = meta.Created
	}
	if err := meta.Save(bgContext(ctx), z); err != nil {
		// An adoption may have committed despite lost replies. Publish only
		// what can be read back, never the attempted in-memory edit.
		if opts.ForceCreate {
			published = z.publishStoredBucketMetadata(bgContext(ctx), bucket, false) == nil
		}
		return err
	}
	globalBucketMetadataSys.Set(bucket, meta)
	published = true
	return nil
}

// publishStoredBucketMetadata requires a complete, readable record. Do not
// migrate, rewrite, or infer ownership from bare or legacy directories.
func (z *erasureServerPools) publishStoredBucketMetadata(ctx context.Context, bucket string, requireLock bool) error {
	meta, err := readBucketMetadata(ctx, z, bucket)
	if err != nil && !errors.Is(err, errConfigNotFound) {
		return err
	}
	if meta.Created.IsZero() {
		return InsufficientWriteQuorum{Bucket: bucket}
	}
	if requireLock {
		locked, err := meta.hasFullObjectLock()
		if err != nil {
			return err
		}
		if !locked {
			return BucketExists{Bucket: bucket}
		}
	}
	return meta.publishStored(ctx, z, bucket)
}

func (z *erasureServerPools) GetObjectNInfo(ctx context.Context, bucket, object string, rs *HTTPRangeSpec, h http.Header, opts ObjectOptions) (gr *GetObjectReader, err error) {
	if err = checkGetObjArgs(ctx, bucket, object); err != nil {
		return nil, err
	}

	// This is a special call attempted first to check for SOS-API calls.
	gr, err = veeamSOSAPIGetObject(ctx, bucket, object, rs, opts)
	if err == nil {
		return gr, nil
	}

	// reset any error to 'nil' and any reader to be 'nil'
	gr = nil
	err = nil

	object = encodeDirObject(object)

	if z.SinglePool() {
		return z.serverPools[0].GetObjectNInfo(ctx, bucket, object, rs, h, opts)
	}

	var unlockOnDefer bool
	nsUnlocker := func() {}
	defer func() {
		if unlockOnDefer {
			nsUnlocker()
		}
	}()

	// Acquire lock
	if !opts.NoLock {
		lock := z.NewNSLock(bucket, object)
		lkctx, err := lock.GetRLock(ctx, globalOperationTimeout)
		if err != nil {
			return nil, err
		}
		ctx = lkctx.Context()
		nsUnlocker = func() { lock.RUnlock(lkctx) }
		unlockOnDefer = true
	}

	checkPrecondFn := opts.CheckPrecondFn
	opts.CheckPrecondFn = nil // do not need to apply pre-conditions at lower layer.
	opts.NoLock = true        // no locks needed at lower levels for getObjectInfo()
	objInfo, zIdx, err := z.getLatestObjectInfoWithIdx(ctx, bucket, object, opts)
	if err != nil {
		if objInfo.DeleteMarker {
			if opts.VersionID == "" {
				return &GetObjectReader{
					ObjInfo: objInfo,
				}, toObjectErr(errFileNotFound, bucket, object)
			}
			// Make sure to return object info to provide extra information.
			return &GetObjectReader{
				ObjInfo: objInfo,
			}, toObjectErr(errMethodNotAllowed, bucket, object)
		}
		return nil, err
	}

	// check preconditions before reading the stream.
	if checkPrecondFn != nil && checkPrecondFn(objInfo) {
		return nil, PreConditionFailed{}
	}

	opts.NoLock = true
	isMeta := isMinioMetaBucketName(bucket)
	var ev metaEvidence
	if isMeta {
		opts.metaEvidence, opts.FastGetObjInfo = &ev, false
	}
	gr, err = z.serverPools[zIdx].GetObjectNInfo(ctx, bucket, object, rs, h, opts)
	if err != nil {
		// The lookup found this object in the pool. Unless the drives now
		// rule out a copy, it is not absent: a configuration reader would
		// start again from defaults.
		if isMeta && (gr == nil || !gr.ObjInfo.DeleteMarker) && (isErrObjectNotFound(err) || isErrVersionNotFound(err)) && !ev.provesAbsence() {
			err = metaAbsenceUnproven(bucket, object)
		}
		return nil, err
	}

	if unlockOnDefer {
		unlockOnDefer = gr.ObjInfo.Inlined
	}

	if !unlockOnDefer {
		return gr.WithCleanupFuncs(nsUnlocker), nil
	}
	return gr, nil
}

// metaEvidence is how a set's drives answered a metadata-bucket lookup,
// recorded before quorum resolution. Count the original replies because
// version selection and dangling cleanup can change the errors a set returns.
type metaEvidence struct {
	drives, missing int
}

func (e *metaEvidence) record(errs []error) {
	*e = metaEvidence{drives: len(errs)}
	for _, err := range errs {
		if errors.Is(err, errFileNotFound) || errors.Is(err, errFileVersionNotFound) {
			e.missing++
		}
	}
}

// provesAbsence reports whether a lookup that found nothing rules out a copy.
// A MaxParity write commits on floor(N/2)+1 drives, so ceil(N/2) drives that
// report the object missing rule out a committed copy. Drives that still hold
// one do not change this: an interrupted delete can leave a copy behind, and
// so can an interrupted write. A copy written while drives were offline can
// meet this count too, if a holder then loses its file before the copy is
// healed; it is taken as absent.
func (e metaEvidence) provesAbsence() bool {
	return e.drives > 0 && e.missing >= (e.drives+1)/2
}

func metaAbsenceUnproven(bucket, object string) error {
	return InsufficientReadQuorum{Bucket: bucket, Object: decodeDirObject(object), Err: errErasureReadQuorum, Type: RQInsufficientOnlineDrives}
}

// getLatestObjectInfoWithIdx returns the objectInfo of the latest object from multiple pools (this function
// is present in-case there were duplicate writes to both pools, this function also returns the
// additional index where the latest object exists, that is used to start the GetObject stream.
func (z *erasureServerPools) getLatestObjectInfoWithIdx(ctx context.Context, bucket, object string, opts ObjectOptions) (ObjectInfo, int, error) {
	object = encodeDirObject(object)
	isMeta := isMinioMetaBucketName(bucket)
	results := make([]struct {
		zIdx int
		oi   ObjectInfo
		err  error
	}, len(z.serverPools))
	var wg sync.WaitGroup
	for i, pool := range z.serverPools {
		wg.Add(1)
		go func(i int, pool *erasureSets) {
			defer wg.Done()
			results[i].zIdx = i
			popts := opts
			var ev metaEvidence
			if isMeta {
				// Every drive's answer is needed, not a fast early exit.
				popts.metaEvidence, popts.FastGetObjInfo = &ev, false
			}
			results[i].oi, results[i].err = pool.GetObjectInfo(ctx, bucket, object, popts)
			// A delete marker that was read takes part in the ordering below.
			if isMeta && !results[i].oi.DeleteMarker && (isErrObjectNotFound(results[i].err) || isErrVersionNotFound(results[i].err)) && !ev.provesAbsence() {
				results[i].err = metaAbsenceUnproven(bucket, object)
			}
		}(i, pool)
	}
	wg.Wait()

	// An unavailable pool may hold a newer generation of a mutable
	// version. Explicit, immutable user versions can still be fetched
	// from a healthy copy. Internal metadata always needs every pool.
	if isMeta || opts.VersionID == "" || opts.VersionID == nullVersionID {
		for _, res := range results {
			if res.err != nil && !isErrObjectNotFound(res.err) && !isErrVersionNotFound(res.err) &&
				(!res.oi.DeleteMarker || !isErrMethodNotAllowed(res.err)) {
				return res.oi, res.zIdx, res.err
			}
		}
	}

	// Sort the objInfos such that we always serve latest
	// this is a defensive change to handle any duplicate
	// content that may have been created, we always serve
	// the latest object.
	sort.Slice(results, func(i, j int) bool {
		a, b := results[i], results[j]
		if a.oi.ModTime.Equal(b.oi.ModTime) {
			// On tiebreak, select the lowest pool index.
			return a.zIdx < b.zIdx
		}
		return a.oi.ModTime.After(b.oi.ModTime)
	})

	for _, res := range results {
		err := res.err
		if err == nil {
			return res.oi, res.zIdx, nil
		}
		if !isErrObjectNotFound(err) && !isErrVersionNotFound(err) {
			// some errors such as MethodNotAllowed for delete marker
			// should be returned upwards.
			return res.oi, res.zIdx, err
		}
		// When its a delete marker and versionID is empty
		// we should simply return the error right away. In the metadata
		// bucket the newest marker also ends a read of its version.
		if res.oi.DeleteMarker && (opts.VersionID == "" || isMeta) {
			return res.oi, res.zIdx, err
		}
	}

	object = decodeDirObject(object)
	if opts.VersionID != "" {
		return ObjectInfo{}, -1, VersionNotFound{Bucket: bucket, Object: object, VersionID: opts.VersionID}
	}
	return ObjectInfo{}, -1, ObjectNotFound{Bucket: bucket, Object: object}
}

func (z *erasureServerPools) GetObjectInfo(ctx context.Context, bucket, object string, opts ObjectOptions) (objInfo ObjectInfo, err error) {
	if err = checkGetObjArgs(ctx, bucket, object); err != nil {
		return objInfo, err
	}

	// This is a special call attempted first to check for SOS-API calls.
	objInfo, err = veeamSOSAPIHeadObject(ctx, bucket, object, opts)
	if err == nil {
		return objInfo, nil
	}

	// reset any error to 'nil', and object info to be empty.
	err = nil
	objInfo = ObjectInfo{}

	object = encodeDirObject(object)

	if z.SinglePool() {
		return z.serverPools[0].GetObjectInfo(ctx, bucket, object, opts)
	}

	if !opts.NoLock {
		opts.NoLock = true // avoid taking locks at lower levels for multi-pool setups.

		// Lock the object before reading.
		lk := z.NewNSLock(bucket, object)
		lkctx, err := lk.GetRLock(ctx, globalOperationTimeout)
		if err != nil {
			return ObjectInfo{}, err
		}
		ctx = lkctx.Context()
		defer lk.RUnlock(lkctx)
	}

	objInfo, _, err = z.getLatestObjectInfoWithIdx(ctx, bucket, object, opts)
	return objInfo, err
}

// metaWritePool chooses and prepares the pool for a write of a metadata-bucket
// object. An existing object is rewritten in the pool holding its newest copy
// that is not being decommissioned. Older live copies in other such pools are
// retired first, as far as their pools allow: one that stays is not newer
// than the write, and a later rewrite retires it. Without such a copy, a pool
// outside a decommission that cannot answer may hold the object: as for any
// other object, the write goes to the first such pool and needs its write
// quorum. Otherwise the object is placed by capacity. A plain rewrite is
// timed after every copy seen, whatever the writer's clock. The caller holds
// the pools-layer write lock.
func (z *erasureServerPools) metaWritePool(ctx context.Context, bucket, object string, size int64, opts *ObjectOptions) (int, error) {
	infos, errs := z.poolLookups(ctx, bucket, object, ObjectOptions{})
	var copies []PoolObjInfo
	unanswered := -1 // the first pool outside a decommission that could not answer
	for i, err := range errs {
		switch {
		case poolCopy(infos[i], err):
			copies = append(copies, PoolObjInfo{Index: i, ObjInfo: infos[i]})
		case isErrObjectNotFound(err) || isErrVersionNotFound(err) || z.IsSuspended(i):
			// absent, or being decommissioned
		case unanswered < 0:
			unanswered = i
		}
	}
	sortPoolCopies(copies)
	idx := -1
	var stale []int
	for _, c := range copies { // newest first, ties to the lowest pool as in reads
		switch {
		case z.IsSuspended(c.Index):
		case idx < 0:
			idx = c.Index
		case !c.ObjInfo.DeleteMarker:
			stale = append(stale, c.Index)
		}
	}
	if idx < 0 {
		switch {
		case unanswered < 0:
			if idx = z.getAvailablePoolIdx(ctx, bucket, object, size); idx < 0 {
				return -1, toObjectErr(errDiskFull)
			}
		case isErrReadQuorum(errs[unanswered]):
			idx = unanswered
		default:
			return -1, errs[unanswered]
		}
	}
	for _, p := range stale {
		// A copy that cannot be deleted now is not newer than this write.
		_, _ = z.serverPools[p].DeleteObject(ctx, bucket, object, ObjectOptions{VersionID: nullVersionID, NoLock: true, NoAuditLog: true})
	}
	// A copy that a failed delete left on offline drives returns with them.
	// Moves, replicas and addressed versions keep their own time.
	if len(copies) > 0 && !opts.DataMovement && !opts.ReplicationRequest && opts.VersionID == "" && opts.PreserveETag == "" {
		if opts.MTime.IsZero() {
			opts.MTime = UTCNow()
		}
		if newest := copies[0].ObjInfo.ModTime; !opts.MTime.After(newest) {
			opts.MTime = newest.Add(time.Nanosecond)
		}
	}
	return idx, nil
}

// PutObject - writes an object to least used erasure pool.
func (z *erasureServerPools) PutObject(ctx context.Context, bucket string, object string, data *PutObjReader, opts ObjectOptions) (ObjectInfo, error) {
	// Validate put object input args.
	if err := checkPutObjectArgs(ctx, bucket, object); err != nil {
		return ObjectInfo{}, err
	}

	object = encodeDirObject(object)
	if z.SinglePool() {
		_, recovery, err := z.getWritePoolIdxWithOpts(ctx, bucket, object, data.Size(), ObjectOptions{putLookup: true})
		if err != nil {
			return ObjectInfo{}, err
		}
		oi, err := z.serverPools[0].PutObject(ctx, bucket, object, data, opts)
		if err == nil && recovery && !isMinioMetaBucketName(bucket) {
			err = z.verifyRecovery(ctx, bucket, object, opts, 0, oi)
		}
		return oi, err
	}

	// Data movement and metadata rewrites choose and retire copies under
	// one write lock. Other PUTs can stage the body without holding it.
	if !opts.NoLock && (opts.DataMovement || isMinioMetaBucketName(bucket)) {
		lk := z.NewNSLock(bucket, object)
		lkctx, err := lk.GetLock(ctx, globalOperationTimeout)
		if err != nil {
			return ObjectInfo{}, err
		}
		ctx = lkctx.Context()
		defer lk.Unlock(lkctx)
		opts.NoLock = true
	}

	// Public conditions compare the logical current object across all pools,
	// including draining ones. Never repeat them against the selected set's
	// local copy. Replica conditions still compare the addressed version.
	var checkCurrent func(context.Context) error
	if opts.CheckPrecondFn != nil && !opts.ReplicationRequest && !opts.ReplicaLockReconcile && !opts.DataMovement {
		current := opts
		checkCurrent = func(ctx context.Context) error {
			return z.checkCurrentPreconditions(ctx, bucket, object, current)
		}
		opts.CheckPrecondFn = nil
	}

	idx, recovery, err := z.preparePutObject(ctx, bucket, object, data.Size(), &opts, checkCurrent)
	if err != nil {
		return ObjectInfo{}, err
	}
	var held *LockContext
	if !opts.NoLock {
		lk := z.NewNSLock(bucket, object)
		defer func() {
			if held != nil {
				lk.Unlock(*held)
			}
		}()
		opts.lockPutObject = func(ctx context.Context) (context.Context, error) {
			lkctx, err := lk.GetLock(ctx, globalOperationTimeout)
			if err != nil {
				return ctx, err
			}
			held = &lkctx
			// The selected pool may have stopped accepting new writes
			// while we staged the data. Retry with a fresh allocation.
			if z.IsSuspended(idx) || z.IsPoolRebalancing(idx) {
				return lkctx.Context(), SlowDown{}
			}
			if recovery {
				// The upload body was staged outside the lock. Recheck the
				// recovery target before publishing any part of the repair.
				target, stillNeeded, lookupErr := z.getWritePoolIdxWithOpts(lkctx.Context(), bucket, object, data.Size(), ObjectOptions{NoLock: true, putLookup: true})
				if lookupErr != nil {
					return lkctx.Context(), lookupErr
				}
				if !stillNeeded || target != idx {
					return lkctx.Context(), SlowDown{}
				}
			}
			if checkCurrent != nil {
				err = checkCurrent(lkctx.Context())
			}
			return lkctx.Context(), err
		}
	}

	oi, err := z.serverPools[idx].PutObject(ctx, bucket, object, data, opts)
	if held != nil {
		ctx = held.Context()
	}
	if err == nil && recovery {
		locked := opts
		locked.NoLock = true
		err = z.verifyRecovery(ctx, bucket, object, locked, idx, oi)
	}
	if err == nil && opts.ReplicaLockReconcile && !opts.DataMovement {
		err = z.retireReplicaCopies(ctx, bucket, object, idx, oi)
	}
	return oi, err
}

// A recovery PUT is complete only if the ordinary read path now selects
// the version just written. A failed verification must never undo the write.
func (z *erasureServerPools) verifyRecovery(ctx context.Context, bucket, object string, opts ObjectOptions, idx int, written ObjectInfo) error {
	latest, current, err := z.getLatestObjectInfoWithIdx(ctx, bucket, object, ObjectOptions{
		NoLock: opts.NoLock, NoAuditLog: true, Versioned: opts.Versioned, VersionSuspended: opts.VersionSuspended,
	})
	if err != nil || current != idx || latest.VersionID != written.VersionID || latest.ETag != written.ETag || !latest.ModTime.Equal(written.ModTime) {
		return InsufficientReadQuorum{Bucket: bucket, Object: decodeDirObject(object), Err: errErasureReadQuorum, Type: RQInconsistentMeta}
	}
	return nil
}

// preparePutObject selects the destination and rejects a failed condition
// before reading the body. Unless the caller already holds the write lock,
// this read lock covers only the lookup. Commit must check the condition again.
func (z *erasureServerPools) preparePutObject(ctx context.Context, bucket, object string, size int64, opts *ObjectOptions, checkCurrent func(context.Context) error) (int, bool, error) {
	if !opts.NoLock {
		lk := z.NewNSLock(bucket, object)
		held, err := lk.GetRLock(ctx, globalOperationTimeout)
		if err != nil {
			return -1, false, err
		}
		defer unlockPutLookup(ctx, lk, held)
		ctx = held.Context()
	}
	if checkCurrent != nil {
		if err := checkCurrent(ctx); err != nil {
			return -1, false, err
		}
	}
	if opts.DataMovement {
		resolve, err := z.checkDataMovementCopies(ctx, bucket, object, *opts)
		if err != nil {
			return -1, false, err
		}
		opts.replicaObjectInfo = resolve
		opts.ReplicaLockReconcile = true
	}

	var idx int
	var recovery bool
	var err error
	if isMinioMetaBucketName(bucket) {
		idx, err = z.metaWritePool(ctx, bucket, object, size, opts)
	} else {
		idx, recovery, err = z.getWritePoolIdxWithOpts(ctx, bucket, object, size, ObjectOptions{NoLock: true, putLookup: !opts.DataMovement})
	}
	if err != nil {
		return -1, false, err
	}

	if opts.DataMovement && idx == opts.SrcPoolIdx {
		return -1, false, DataMovementOverwriteErr{
			Bucket:    bucket,
			Object:    object,
			VersionID: opts.VersionID,
			Err:       errDataMovementSrcDstPoolSame,
		}
	}

	// Public overwrites need all pools for Object Lock. Unaddressed replica
	// callbacks retain their set-local reads unless reconciliation is needed.
	if opts.replicaObjectInfo == nil && (opts.ReplicaLockReconcile || !opts.ReplicationRequest) {
		opts.replicaObjectInfo = z.replicaObjectInfo
	}
	opts.replicaContentGuard = z.guardReplicaContent
	if !opts.NoLock && opts.CheckPrecondFn != nil {
		err = z.serverPools[idx].getHashedSet(object).checkPutObject(ctx, bucket, object, *opts, nil)
	}
	return idx, recovery, err
}

func (z *erasureServerPools) deletePrefix(ctx context.Context, bucket string, prefix string, objectPrefix bool) error {
	if objectPrefix && isMinioMetaBucketName(bucket) {
		return z.deleteMetaPrefixObject(ctx, bucket, prefix)
	}
	for _, pool := range z.serverPools {
		if _, err := pool.DeleteObject(ctx, bucket, prefix, ObjectOptions{
			DeletePrefix:       true,
			DeletePrefixObject: objectPrefix,
			NoLock:             true,
		}); err != nil {
			return err
		}
	}
	return nil
}

// deleteMetaPrefixObject removes an exact configuration key across pools. Every
// pool without the served copy must reach write quorum before the served copy
// is deleted, so offline drives can neither keep read quorum for an older
// revision nor resurrect a deleted key on reconnect. The caller holds the
// object lock.
func (z *erasureServerPools) deleteMetaPrefixObject(ctx context.Context, bucket, object string) error {
	object = encodeDirObject(object)
	infos, errs := z.poolLookups(ctx, bucket, object, ObjectOptions{})
	var copies []PoolObjInfo
	var absent []int
	for i, err := range errs {
		switch {
		case poolCopy(infos[i], err):
			copies = append(copies, PoolObjInfo{Index: i, ObjInfo: infos[i]})
		case isErrObjectNotFound(err) || isErrVersionNotFound(err):
			absent = append(absent, i)
		case isErrReadQuorum(err):
			return toObjectErr(errErasureWriteQuorum, bucket, object)
		default:
			return err
		}
	}
	sortPoolCopies(copies)
	delOpts := ObjectOptions{
		DeletePrefix:       true,
		DeletePrefixObject: true,
		NoLock:             true,
	}
	for _, p := range absent {
		if _, err := z.serverPools[p].DeleteObject(ctx, bucket, object, delOpts); err != nil {
			return err
		}
	}
	for i := len(copies) - 1; i >= 0; i-- {
		if _, err := z.serverPools[copies[i].Index].DeleteObject(ctx, bucket, object, delOpts); err != nil {
			return err
		}
	}
	return nil
}

func (z *erasureServerPools) DeleteObject(ctx context.Context, bucket string, object string, opts ObjectOptions) (objInfo ObjectInfo, err error) {
	if err = checkDelObjArgs(ctx, bucket, object); err != nil {
		return objInfo, err
	}
	if opts.DeleteAllVersions || opts.deleteAllAuthorize != nil {
		if err := opts.deleteAllInvalid(); err != nil {
			return objInfo, InvalidArgument{Bucket: bucket, Object: object, Err: err}
		}
	}
	// A lifecycle expiry removes all versions of one key as a purge of all
	// versions. A prefix delete would also remove the keys under it.
	if opts.DeletePrefix && opts.Expiration.Expire {
		return objInfo, InvalidArgument{Bucket: bucket, Object: object, Err: errors.New("a lifecycle expiry never deletes a prefix")}
	}

	if !opts.DeletePrefix { // DeletePrefix handles dir object encoding differently.
		object = encodeDirObject(object)
	}

	// Serialize logical deletion with the writes and metadata updates of the
	// object: take the lock they take (see NewObjectNSLock). With one pool
	// that is the object's own erasure set, which is where PutObject,
	// multipart commit and the metadata updates lock, so a pool whose sets
	// use different hosts still excludes them. With several pools it is the
	// pools lock, as before. Exact-key deletes that use prefix deletion
	// (DeletePrefixObject) are deletes of one object. A true prefix deletion
	// keeps the pools lock on the prefix name, which never covered the
	// objects below it.
	//
	// Nodes that still run a release before this routing lock single-pool
	// deletes and copies in the first set. In a pool whose sets use different
	// hosts they do not exclude the deletes and copies of updated nodes, nor
	// their writes, so such a pool must not run mixed versions.
	var lk RWLocker
	if opts.DeletePrefix && !opts.DeletePrefixObject {
		lk = z.NewNSLock(bucket, object)
	} else {
		lk = z.NewObjectNSLock(bucket, object)
	}
	lkctx, err := lk.GetLock(ctx, globalDeleteOperationTimeout)
	if err != nil {
		return ObjectInfo{}, err
	}
	ctx = lkctx.Context()
	defer lk.Unlock(lkctx)

	// A purge of all versions approves and deletes on the history it reads
	// itself. The checks below decide by other options and would discard it.
	if opts.DeleteAllVersions {
		return z.deleteAllVersions(ctx, bucket, object, opts)
	}

	// A marker can be routed to a pool other than the one holding the
	// named version. Conditional deletes run the retention callback in
	// deleteObjectReconciled after the precondition has passed.
	checkMarkerRetention := opts.EvalRetentionBypassFn != nil && opts.CheckPrecondFn == nil
	if opts.DeleteMarker && opts.VersionID != "" && !z.SinglePool() && (opts.RefuseLockedOverwrite || checkMarkerRetention) {
		copies, lookupErr := z.objectPoolInfos(ctx, bucket, object, ObjectOptions{
			VersionID: opts.VersionID, Versioned: opts.Versioned, VersionSuspended: opts.VersionSuspended, NoAuditLog: true,
		})
		if data := dataBehindMarker(copies); len(data) > 0 {
			copies = data
		}
		goi, gerr := replicaCopiesInfo(copies, lookupErr, bucket, object, opts.VersionID)
		if opts.RefuseLockedOverwrite {
			if err := refuseLockedMarkerOverwrite(ctx, bucket, object, opts.VersionID, goi, gerr); err != nil {
				return ObjectInfo{Name: decodeDirObject(object), VersionID: opts.VersionID}, err
			}
		}
		if checkMarkerRetention {
			// A marker write sees an existing marker as absent at the set.
			if goi.DeleteMarker && isErrMethodNotAllowed(gerr) {
				gerr = toObjectErr(errFileNotFound, bucket, object)
			}
			if err := opts.EvalRetentionBypassFn(goi, gerr); err != nil {
				return ObjectInfo{Name: decodeDirObject(object), VersionID: opts.VersionID}, err
			}
			// The destination alone cannot decide the merged retention state.
			opts.EvalRetentionBypassFn = nil
		}
	}

	// An ILM expiry is decided on the versions in one pool. Under the lock,
	// check it with the versions in all pools; the sets then take it as
	// decided, without a recheck by the versions each one holds. They only
	// keep a version whose protection they read differently.
	if z.expiryNeedsAllPools(opts) {
		var approved objectLockState
		if approved, err = z.checkExpiryAllPools(ctx, bucket, object, opts); err != nil {
			return ObjectInfo{Name: decodeDirObject(object), VersionID: opts.VersionID}, err
		}
		opts.Expiration.CheckedAllPools = true
		opts.Expiration.ApprovedProtection = approved
	}

	if opts.DeletePrefix {
		return ObjectInfo{}, z.deletePrefix(ctx, bucket, object, opts.DeletePrefixObject)
	}

	if opts.DataMovement {
		opts.NoLock = true
		if _, err := z.checkDataMovementCopies(ctx, bucket, object, opts); err != nil {
			return objInfo, err
		}
		// A marker still needs a destination when it is the only version of
		// this key outside the draining pool.
		idx, err := z.getPoolIdxNoLock(ctx, bucket, object, 0)
		if err != nil {
			return objInfo, err
		}
		if idx == opts.SrcPoolIdx {
			return objInfo, DataMovementOverwriteErr{Bucket: bucket, Object: object, VersionID: opts.VersionID, Err: errDataMovementSrcDstPoolSame}
		}
		objInfo, err = z.serverPools[idx].DeleteObject(ctx, bucket, object, opts)
		objInfo.Name = decodeDirObject(object)
		return objInfo, err
	}

	// Resolve a physical purge by its addressed version even on a replica
	// receiver: latest-key routing can select a different pool or miss copies.
	// An ILM version expiry that the pools approved above, under this lock and
	// with the versions in all pools, removes every copy of the version too:
	// a copy left in another pool would stay readable, and a tiered one would
	// outlive the remote object its expiry deletes next. Marker creation,
	// restored-copy expiry and specialized movement/scanner operations retain
	// their existing routing.
	approvedExpiry := opts.Expiration.Expire && opts.Expiration.CheckedAllPools && !opts.Transition.ExpireRestored
	reconcileVersion := opts.VersionID != "" && !opts.DataMovement &&
		(!opts.ReplicationRequest || opts.isVersionPurge()) && (!opts.Expiration.Expire || approvedExpiry) && !opts.InclFreeVersions
	reconcileUnaddressedLock := opts.VersionID == "" && !opts.Versioned && !opts.DeleteMarker &&
		opts.RefuseLockedOverwrite && !opts.DataMovement && !opts.ReplicationRequest && !opts.Expiration.Expire && !opts.InclFreeVersions
	if !z.SinglePool() && (opts.CheckPrecondFn != nil || reconcileVersion || reconcileUnaddressedLock) {
		return z.deleteObjectReconciled(ctx, bucket, object, opts)
	}

	gopts := opts
	gopts.NoLock = true

	pinfo, noReadQuorumPools, err := z.getPoolInfoExistingWithOpts(ctx, bucket, object, gopts)
	if err != nil {
		if _, ok := err.(InsufficientReadQuorum); ok {
			return objInfo, InsufficientWriteQuorum{}
		}
		// Lookup can return before the set's purge confirmation. Check here,
		// before any callback can change the request into a metadata update.
		if opts.needsPurgeProof() && (isErrObjectNotFound(err) || isErrVersionNotFound(err)) {
			if quorumErr := z.checkPurgeAbsent(ctx, bucket, object, opts.VersionID); quorumErr != nil {
				return objInfo, quorumErr
			}
		}
		// A conditional (If-Match) delete addressing a specific version treats an
		// absent key as an absent version. getPoolInfoExistingWithOpts strips
		// VersionID, so a missing key surfaces ObjectNotFound here even for a
		// version-scoped delete; normalize it to VersionNotFound (NoSuchVersion),
		// matching this function's tail. The unconditional path is unchanged.
		if opts.CheckPrecondFn != nil && opts.VersionID != "" && isErrObjectNotFound(err) {
			return objInfo, VersionNotFound{Bucket: bucket, Object: object, VersionID: opts.VersionID}
		}
		return objInfo, err
	}

	// Evaluate the conditional (If-Match) precondition while the write lock
	// acquired above is held, before the delete-marker short-circuit and before
	// any version is removed. The object's writers take the same lock (see the
	// note at the lock above), so the object cannot change between the check
	// and the delete. Multi-pool conditional deletes return above, through
	// deleteObjectReconciled, under the same pools lock.
	if opts.CheckPrecondFn != nil {
		// pinfo.ObjInfo is the current latest version. getPoolInfoExistingWithOpts
		// intentionally strips VersionID, so for a version-scoped delete read the
		// specifically addressed version and evaluate the precondition against it.
		checkInfo := pinfo.ObjInfo
		if opts.VersionID != "" {
			vopts := opts
			vopts.NoLock = true // delete lock already held above
			vopts.CheckPrecondFn = nil
			vi, verr := z.serverPools[pinfo.Index].GetObjectInfo(ctx, bucket, object, vopts)
			if verr != nil && (!isErrMethodNotAllowed(verr) || !vi.DeleteMarker) {
				// Genuine read failure for the addressed version: a missing
				// version -> VersionNotFound (NoSuchVersion), read-quorum loss, etc.
				if opts.isVersionPurge() && (isErrObjectNotFound(verr) || isErrVersionNotFound(verr)) {
					if quorumErr := z.checkPurgeAbsent(ctx, bucket, object, opts.VersionID); quorumErr != nil {
						return objInfo, quorumErr
					}
				}
				return objInfo, verr
			}
			// verr is nil for a live version, or MethodNotAllowed with a populated
			// delete-marker ObjectInfo when the addressed version is a delete
			// marker. In the latter case evaluate the precondition against the
			// marker, which fails any If-Match (-> 412), rather than surfacing 405.
			checkInfo = vi
		} else if checkInfo.Name == "" {
			// The current state could not be read (e.g. read-quorum loss); refuse
			// the conditional delete rather than act on an unverified precondition.
			return objInfo, InsufficientReadQuorum{}
		}
		if opts.CheckPrecondFn(checkInfo) {
			return objInfo, PreConditionFailed{}
		}
		// Precondition satisfied; lower layers must not re-evaluate it.
		opts.CheckPrecondFn = nil
	}

	if pinfo.ObjInfo.DeleteMarker && opts.VersionID == "" {
		// A queued current-version expiry no longer applies to a marker.
		// Returning success here would announce an expiry that never ran.
		if opts.Versioned && opts.Expiration.Expire {
			return ObjectInfo{}, errLifecycleNotApplicable
		}

		// A pending purge reads as a marker but disappears on completion.
		// A local DELETE needs its own marker. Reuse a real one even when
		// its creation is still pending replication.
		objInfo = pinfo.ObjInfo
		purging := !objInfo.VersionPurgeStatus.Empty() || objInfo.VersionPurgeStatusInternal != ""
		if opts.Versioned && !opts.ReplicationRequest && purging {
			// A marker older than the purging version would be missed on
			// retries. Advancing it past the local clock could hide later PUTs.
			opts.MTime = UTCNow()
			if !opts.MTime.After(objInfo.ModTime) {
				return ObjectInfo{}, SlowDown{}
			}
			// Evaluate replication against the latest version's tags, even
			// when another pool holds an older version of the same key.
			objInfo, err = z.serverPools[pinfo.Index].DeleteObject(ctx, bucket, object, opts)
		}
		objInfo.Name = decodeDirObject(object)
		return objInfo, err
	}

	// Retire older copies before the newest copy for unversioned objects.
	if len(noReadQuorumPools) > 0 && !opts.Versioned && !opts.VersionSuspended {
		if pinfo.ObjInfo.TransitionedObject.Status == lifecycle.TransitionComplete {
			// Restored and remote copies can share a tier object. Reuse the
			// reconciliation which keeps that reference out of premature GC.
			return z.deleteObjectReconciled(ctx, bucket, object, opts)
		}
		return z.deleteObjectFromAllPools(ctx, bucket, object, opts, noReadQuorumPools)
	}

	// All replication requests needs to go to pool with the object.
	if opts.ReplicationRequest {
		objInfo, err = z.serverPools[pinfo.Index].DeleteObject(ctx, bucket, object, opts)
		objInfo.Name = decodeDirObject(object)
		return objInfo, err
	}

	// A delete marker hides the object in every pool. When more than one pool
	// holds the object, put the marker into the first one with a readable
	// version whose set can take the write, so that a set without quorum does
	// not fail the delete while another pool could take the marker.
	if opts.VersionID == "" && len(noReadQuorumPools) > 1 {
		for idx, pool := range z.serverPools {
			if !poolReadable(noReadQuorumPools, idx) || deleteQuorumMissing(pool, object) {
				continue
			}
			objInfo, err = pool.DeleteObject(ctx, bucket, object, opts)
			objInfo.Name = decodeDirObject(object)
			return objInfo, err
		}
	}

	for _, pool := range z.serverPools {
		objInfo, err := pool.DeleteObject(ctx, bucket, object, opts)
		if err != nil && !isErrObjectNotFound(err) && !isErrVersionNotFound(err) {
			objInfo.Name = decodeDirObject(object)
			return objInfo, err
		}
		if err == nil {
			objInfo.Name = decodeDirObject(object)
			return objInfo, nil
		}
	}

	objInfo.Name = decodeDirObject(object)
	if opts.VersionID != "" {
		return objInfo, VersionNotFound{Bucket: bucket, Object: object, VersionID: opts.VersionID}
	}
	return objInfo, ObjectNotFound{Bucket: bucket, Object: object}
}

func (z *erasureServerPools) deleteObjectFromAllPools(ctx context.Context, bucket string, object string, opts ObjectOptions, poolIndices []poolErrs) (objInfo ObjectInfo, err error) {
	objInfo.Name = decodeDirObject(object)

	// Delete in all server pools that reported no error or read quorum error
	// where the read quorum issue is from metadata inconsistency. The
	// poolIndices array is pre-sorted in order of latest ModTime. Retire the
	// older copies first and stop at the first failure, as
	// deleteObjectReconciled does: a failed delete then keeps the latest copy
	// in place, instead of serving an older write of the object.
	for idx := len(poolIndices) - 1; idx >= 0; idx-- {
		pe := poolIndices[idx]
		if v, ok := pe.Err.(InsufficientReadQuorum); ok && v.Type != RQInconsistentMeta {
			return objInfo, InsufficientWriteQuorum{}
		}
		dobj, derr := z.serverPools[pe.Index].DeleteObject(ctx, bucket, object, opts)
		if idx == 0 {
			objInfo, err = dobj, derr
			break
		}
		if derr != nil && !isErrObjectNotFound(derr) && !isErrVersionNotFound(derr) {
			dobj.Name = decodeDirObject(object)
			return dobj, derr
		}
	}
	objInfo.Name = decodeDirObject(object)
	return objInfo, err
}

// deleteQuorumMissing reports whether the set of object in pool has fewer
// online drives than a delete needs (N/2+1, as in erasureObjects.DeleteObjects).
func deleteQuorumMissing(pool *erasureSets, object string) bool {
	disks := pool.getHashedSet(object).getDisks()
	return countOnlineDisks(disks) < len(disks)/2+1
}

// poolReadable reports whether pools lists pool idx with a readable version.
func poolReadable(pools []poolErrs, idx int) bool {
	for _, pe := range pools {
		if pe.Index == idx {
			return pe.Err == nil
		}
	}
	return false
}

// copyWithoutDeleteQuorum avoids starting a known unwritable cleanup. This
// reduces partial deletion, but successful cleanup must still precede removing
// the authoritative copy: drives can fail after this preflight.
func (z *erasureServerPools) copyWithoutDeleteQuorum(ctx context.Context, bucket, object, versionID string) bool {
	for _, pool := range z.serverPools {
		if deleteQuorumMissing(pool, object) {
			_, err := pool.GetObjectInfo(ctx, bucket, object, ObjectOptions{VersionID: versionID, NoLock: true})
			if err == nil || isErrReadQuorum(err) || isErrMethodNotAllowed(err) {
				return true
			}
		}
	}
	return false
}

// deletesData reports whether deleting obj removes an object or a version, as
// opposed to adding a delete marker (see erasureObjects.DeleteObjects).
func deletesData(obj ObjectToDelete, opts ObjectOptions) bool {
	if obj.VersionID != "" {
		return true
	}
	versioned := opts.Versioned
	if opts.PrefixEnabledFn != nil {
		versioned = opts.PrefixEnabledFn(obj.ObjectName)
	}
	return !versioned && !opts.VersionSuspended
}

func (z *erasureServerPools) DeleteObjects(ctx context.Context, bucket string, objects []ObjectToDelete, opts ObjectOptions) ([]DeletedObject, []error) {
	derrs := make([]error, len(objects))
	dobjects := make([]DeletedObject, len(objects))
	if opts.DeleteAllVersions {
		for i := range derrs {
			derrs[i] = errDeleteAllUnsupported
		}
		return dobjects, derrs
	}
	objSets := set.NewStringSet()
	for i := range derrs {
		objects[i].ObjectName = encodeDirObject(objects[i].ObjectName)
		dobjects[i] = DeletedObject{
			ObjectName:       decodeDirObject(objects[i].ObjectName),
			VersionID:        objects[i].VersionID,
			ReplicationState: objects[i].ReplicationState(),
		}

		derrs[i] = checkDelObjArgs(ctx, bucket, objects[i].ObjectName)
		objSets.Add(objects[i].ObjectName)
	}

	// A name that fails the check keeps its error and goes no further. Joined
	// to the bucket it can name a path in another bucket or in the meta
	// bucket, so it is not locked, looked up or sent to a drive. The other
	// names are deleted as a request of their own: everything below sees only
	// names that passed.
	if slices.ContainsFunc(derrs, func(err error) bool { return err != nil }) {
		valid, at := make([]ObjectToDelete, 0, len(objects)), make([]int, 0, len(objects))
		for i, obj := range objects {
			if derrs[i] == nil {
				valid, at = append(valid, obj), append(at, i)
			}
		}
		if len(valid) > 0 {
			deleted, errs := z.DeleteObjects(ctx, bucket, valid, opts)
			for j, i := range at {
				dobjects[i], derrs[i] = deleted[j], errs[j]
			}
		}
		return dobjects, derrs
	}

	// A single pool locks each name in the set its writers lock it in, one
	// set at a time. A single node keeps one lock table for all sets, so it
	// keeps the one bulk lock below: its local lock takes the names one by
	// one and holds the earlier names while it waits.
	if z.SinglePool() && !z.serverPools[0].sharesLocalNSLock() {
		z.deleteObjectsInSets(ctx, bucket, objects, opts, dobjects, derrs, globalOperationTimeout)
		for i := range dobjects {
			dobjects[i].ObjectName = decodeDirObject(dobjects[i].ObjectName)
		}
		return dobjects, derrs
	}

	// Acquire a bulk write lock across 'objects'
	multiDeleteLock := z.NewNSLock(bucket, objSets.ToSlice()...)
	lkctx, err := multiDeleteLock.GetLock(ctx, globalOperationTimeout)
	if err != nil {
		for i := range derrs {
			derrs[i] = err
		}
		return dobjects, derrs
	}
	ctx = lkctx.Context()
	defer multiDeleteLock.Unlock(lkctx)

	// Removing data needs the same authoritative-copy protection as a single
	// DELETE. An online-drive preflight cannot protect against later I/O errors.
	// Keep marker creation after data removal, including when the same request
	// explicitly removes a null version and creates its replacement marker.
	batch, batchIdx := objects, []int(nil)
	if z.SinglePool() {
		if opts.Expiration.Expire {
			batch, batchIdx = z.filterQueuedExpiries(ctx, bucket, objects, nil, dobjects, derrs)
		}
	} else {
		batch = make([]ObjectToDelete, 0, len(objects))
		batchIdx = make([]int, 0, len(objects))
		data, dataIdx := make([]ObjectToDelete, 0, len(objects)), make([]int, 0, len(objects))
		approved := make([]objectLockState, 0, len(objects))
		ilm := make(map[string]lifecycleAllPools)
		for i, obj := range objects {
			if derrs[i] != nil {
				continue
			}
			// A version that ILM expires is checked with the versions of
			// its object in all pools, see checkExpiryAllPools. When the
			// expiry no longer applies, nothing is deleted and nothing is
			// left to replicate.
			var protection objectLockState
			vopts := ObjectOptions{Expiration: opts.Expiration, VersionID: obj.VersionID}
			if obj.VersionID != "" && z.expiryNeedsAllPools(vopts) {
				all, ok := ilm[obj.ObjectName]
				if !ok {
					all.versions, all.events, all.err = z.lifecycleEventsAllPools(ctx, bucket, obj.ObjectName)
					ilm[obj.ObjectName] = all
				}
				if err := all.expiryApplies(bucket, obj.ObjectName, vopts); err != nil {
					dobjects[i] = DeletedObject{ObjectName: obj.ObjectName, VersionID: obj.VersionID}
					derrs[i] = err
					continue
				}
				protection = all.protection(obj.VersionID)
			}
			if deletesData(obj, opts) {
				if z.copyWithoutDeleteQuorum(ctx, bucket, obj.ObjectName, obj.VersionID) {
					derrs[i] = InsufficientWriteQuorum{}
					continue
				}
				data = append(data, obj)
				dataIdx = append(dataIdx, i)
				approved = append(approved, protection)
				continue
			}
			batch = append(batch, obj)
			batchIdx = append(batchIdx, i)
		}
		if len(data) > 0 {
			deleted, errs := z.deleteObjectsReconciled(ctx, bucket, data, approved, opts)
			for j, i := range dataIdx {
				dobjects[i], derrs[i] = deleted[j], errs[j]
			}
		}
	}

	dObjectsByPool := make([][]DeletedObject, len(z.serverPools))
	dErrsByPool := make([][]error, len(z.serverPools))

	if len(batch) > 0 {
		eg := errgroup.WithNErrs(len(z.serverPools)).WithConcurrency(len(z.serverPools))
		for i, pool := range z.serverPools {
			pool := pool
			eg.Go(func() error {
				dObjectsByPool[i], dErrsByPool[i] = pool.DeleteObjects(ctx, bucket, batch, opts)
				return nil
			}, i)
		}
		eg.Wait() // wait to check all the pools.
	}

	for j := range batch {
		i := j
		if batchIdx != nil {
			i = batchIdx[j]
		}
		// Iterate over pools
		for pool := range z.serverPools {
			if dErrsByPool[pool][j] == nil && dObjectsByPool[pool][j].found {
				// A fast exit when the object is found and removed
				dobjects[i] = dObjectsByPool[pool][j]
				derrs[i] = nil
				break
			}
			if derrs[i] == nil {
				// No error related to this object is found, assign this pool result
				// whether it is nil because there is no object found or because of
				// some other errors such erasure quorum errors.
				dobjects[i] = dObjectsByPool[pool][j]
				derrs[i] = dErrsByPool[pool][j]
			}
		}
	}

	for i := range dobjects {
		dobjects[i].ObjectName = decodeDirObject(dobjects[i].ObjectName)
	}
	return dobjects, derrs
}

// copyObjectPlan fixes placement before a caller prepares encrypted or compressed
// bytes. A reference can only be made in the pool holding the source version.
type copyObjectPlan struct {
	poolIdx int
	rewrite bool
}

// prepareCopyObject requires the same source/destination locks as CopyObject.
// In-place changes address the exact version; new versions retain the normal
// write placement and rewrite the data when it lives in a different pool.
func (z *erasureServerPools) prepareCopyObject(ctx context.Context, srcBucket, srcObject, dstBucket, dstObject string, srcInfo ObjectInfo, srcOpts, dstOpts ObjectOptions) (copyObjectPlan, error) {
	if err := checkCopyObjArgs(ctx, dstBucket, dstObject); err != nil {
		return copyObjectPlan{}, err
	}
	return z.planCopyObject(ctx, srcBucket, encodeDirObject(srcObject), dstBucket, encodeDirObject(dstObject), srcInfo, srcOpts, dstOpts)
}

// planCopyObject takes validated, encoded names. The directory suffix added
// for storage does not count toward the destination key length.
func (z *erasureServerPools) planCopyObject(ctx context.Context, srcBucket, srcObject, dstBucket, dstObject string, srcInfo ObjectInfo, srcOpts, dstOpts ObjectOptions) (copyObjectPlan, error) {
	sameObject := isStringEqual(pathJoin(srcBucket, srcObject), pathJoin(dstBucket, dstObject))
	reference := sameObject && !copyRewritesObjectData(srcInfo.metadataOnly && !srcInfo.Legacy, srcOpts, dstOpts)
	inPlace := reference && (dstOpts.VersionID != "" && srcOpts.VersionID == dstOpts.VersionID || !dstOpts.Versioned && srcOpts.VersionID == "")
	if inPlace {
		// Metadata must stay with the authoritative source bytes, including
		// when that pool is draining. Write allocation could select a stale
		// duplicate and later retire the only current copy.
		sourceOpts := srcOpts
		sourceOpts.NoLock = true
		sourceOpts.Transition = dstOpts.Transition
		_, idx, err := z.getLatestObjectInfoWithIdx(ctx, srcBucket, srcObject, sourceOpts)
		return copyObjectPlan{poolIdx: idx}, err
	}
	idx, err := z.getPoolIdxNoLock(ctx, dstBucket, dstObject, srcInfo.Size)
	if err != nil {
		return copyObjectPlan{}, err
	}
	plan := copyObjectPlan{poolIdx: idx}
	if reference && !z.SinglePool() {
		sourceOpts := srcOpts
		sourceOpts.NoLock = true
		_, sourcePool, err := z.getLatestObjectInfoWithIdx(ctx, srcBucket, srcObject, sourceOpts)
		if err != nil {
			return copyObjectPlan{}, err
		}
		plan.rewrite = sourcePool != idx
	}
	return plan, nil
}

func (z *erasureServerPools) CopyObject(ctx context.Context, srcBucket, srcObject, dstBucket, dstObject string, srcInfo ObjectInfo, srcOpts, dstOpts ObjectOptions) (objInfo ObjectInfo, err error) {
	if err := checkGetObjArgs(ctx, srcBucket, srcObject); err != nil {
		return ObjectInfo{}, err
	}
	if err := checkCopyObjArgs(ctx, dstBucket, dstObject); err != nil {
		return ObjectInfo{}, err
	}

	srcObject = encodeDirObject(srcObject)
	dstObject = encodeDirObject(dstObject)

	cpSrcDstSame := isStringEqual(pathJoin(srcBucket, srcObject), pathJoin(dstBucket, dstObject))

	// A caller that also locks the source takes both with lockObjects, before
	// it reads the source, and passes NoLock.
	if !dstOpts.NoLock {
		ns := z.NewObjectNSLock(dstBucket, dstObject)
		lkctx, err := ns.GetLock(ctx, globalOperationTimeout)
		if err != nil {
			return ObjectInfo{}, err
		}
		ctx = lkctx.Context()
		defer ns.Unlock(lkctx)
		dstOpts.NoLock = true
	}

	// Evaluate destination conditions once, under the destination lock.
	if dstOpts.CheckPrecondFn != nil {
		if err := z.checkCurrentPreconditions(ctx, dstBucket, dstObject, dstOpts); err != nil {
			return ObjectInfo{}, err
		}
		dstOpts.CheckPrecondFn = nil
	}

	if dstOpts.copyPlan == nil {
		plan, err := z.planCopyObject(ctx, srcBucket, srcObject, dstBucket, dstObject, srcInfo, srcOpts, dstOpts)
		if err != nil {
			return ObjectInfo{}, err
		}
		dstOpts.copyPlan = &plan
	}
	poolIdx := dstOpts.copyPlan.poolIdx

	if !z.SinglePool() && cpSrcDstSame && srcInfo.metadataOnly && dstOpts.ReplicaLockReconcile && srcOpts.VersionID == dstOpts.VersionID {
		copies, err := z.metadataPoolInfos(ctx, dstBucket, dstObject, dstOpts)
		if err != nil {
			return ObjectInfo{}, err
		}
		stored := mergedPoolObjectInfo(copies)
		dstOpts.reconcileStoredObjectLock(srcInfo.UserDefined, &stored)
		reconcileStoredObjectTags(srcInfo.UserDefined, stored.UserTags, stored.UserDefined[ReservedMetadataPrefixLower+TaggingTimestamp])
		dstOpts.replicaObjectInfo = z.replicaObjectInfo
		idx := poolIdx
		oi, err := z.serverPools[idx].CopyObject(ctx, srcBucket, srcObject, dstBucket, dstObject, srcInfo, srcOpts, dstOpts)
		if err == nil {
			err = z.retireReplicaCopies(ctx, dstBucket, dstObject, idx, oi)
		}
		return oi, err
	}

	if !z.SinglePool() {
		dstOpts.replicaContentGuard = z.guardReplicaContent
	}
	if !z.SinglePool() && (dstOpts.ReplicaLockReconcile || !dstOpts.ReplicationRequest) {
		dstOpts.replicaObjectInfo = z.replicaObjectInfo
		if dstOpts.ReplicaLockReconcile && !dstOpts.DataMovement {
			defer func() {
				if err == nil {
					err = z.retireReplicaCopies(ctx, dstBucket, dstObject, poolIdx, objInfo)
				}
			}()
		}
	}

	if cpSrcDstSame && !copyRewritesObjectData(srcInfo.metadataOnly && !srcInfo.Legacy, srcOpts, dstOpts) {
		// Version ID is set for the destination and source == destination version ID.
		if dstOpts.VersionID != "" && srcOpts.VersionID == dstOpts.VersionID {
			return z.serverPools[poolIdx].CopyObject(ctx, srcBucket, srcObject, dstBucket, dstObject, srcInfo, srcOpts, dstOpts)
		}
		// Destination is not versioned and source version ID is empty
		// perform an in-place update.
		if !dstOpts.Versioned && srcOpts.VersionID == "" {
			return z.serverPools[poolIdx].CopyObject(ctx, srcBucket, srcObject, dstBucket, dstObject, srcInfo, srcOpts, dstOpts)
		}
		// Destination is versioned, source is not destination version,
		// as a special case look for if the source object is not legacy
		// from older format, for older format we will rewrite them as
		// newer using PutObject() - this is an optimization to save space
		if dstOpts.Versioned && srcOpts.VersionID != dstOpts.VersionID && !srcInfo.Legacy {
			// CopyObject optimization where we don't create an entire copy
			// of the content, instead we add a reference.
			srcInfo.versionOnly = true
			return z.serverPools[poolIdx].CopyObject(ctx, srcBucket, srcObject, dstBucket, dstObject, srcInfo, srcOpts, dstOpts)
		}
	}

	if srcInfo.PutObjReader == nil {
		return ObjectInfo{}, errInvalidArgument
	}

	putOpts := ObjectOptions{
		ServerSideEncryption:       dstOpts.ServerSideEncryption,
		UserDefined:                srcInfo.UserDefined,
		Versioned:                  dstOpts.Versioned,
		VersionSuspended:           dstOpts.VersionSuspended,
		VersionID:                  dstOpts.VersionID,
		MTime:                      dstOpts.MTime,
		NoLock:                     true,
		EncryptFn:                  dstOpts.EncryptFn,
		IndexCB:                    dstOpts.IndexCB,
		WantChecksum:               dstOpts.WantChecksum,
		WantServerSideChecksumType: dstOpts.WantServerSideChecksumType,
		PreserveETag:               dstOpts.PreserveETag,
		ReplicationRequest:         dstOpts.ReplicationRequest,
		ReplicaLockReconcile:       dstOpts.ReplicaLockReconcile,
		DataMovement:               dstOpts.DataMovement,
		replicaObjectInfo:          dstOpts.replicaObjectInfo,
		replicaContentGuard:        dstOpts.replicaContentGuard,
		replicaGovernanceBypass:    dstOpts.replicaGovernanceBypass,
	}

	return z.serverPools[poolIdx].PutObject(ctx, dstBucket, dstObject, srcInfo.PutObjReader, putOpts)
}

func (z *erasureServerPools) ListObjects(ctx context.Context, bucket, prefix, marker, delimiter string, maxKeys int) (ListObjectsInfo, error) {
	return z.listObjectsGeneric(ctx, bucket, prefix, marker, delimiter, maxKeys, true, "")
}

func (z *erasureServerPools) ListObjectsV2(ctx context.Context, bucket, prefix, continuationToken, delimiter string, maxKeys int, fetchOwner bool, startAfter string) (ListObjectsV2Info, error) {
	loi, err := z.listObjectsGeneric(ctx, bucket, prefix, continuationToken, delimiter, maxKeys, false, startAfter)
	if err != nil {
		return ListObjectsV2Info{}, err
	}

	listObjectsV2Info := ListObjectsV2Info{
		IsTruncated:           loi.IsTruncated,
		ContinuationToken:     continuationToken,
		NextContinuationToken: loi.NextMarker,
		Objects:               loi.Objects,
		Prefixes:              loi.Prefixes,
	}
	return listObjectsV2Info, err
}

func (z *erasureServerPools) ListObjectVersions(ctx context.Context, bucket, prefix, marker, versionMarker, delimiter string, maxKeys int) (ListObjectVersionsInfo, error) {
	loi := ListObjectVersionsInfo{}
	if marker == "" && versionMarker != "" {
		return loi, InvalidArgument{Bucket: bucket, Err: errors.New("A version-id marker cannot be specified without a key marker")}
	}

	opts := listPathOptions{
		Bucket:      bucket,
		Prefix:      prefix,
		Separator:   delimiter,
		Limit:       clampListLimit(maxKeys),
		Marker:      marker,
		InclDeleted: true,
		AskDisks:    globalAPIConfig.getListQuorum(),
		Versioned:   true,
	}
	opts.parseMarker()
	if opts.Limit > 0 && versionMarker != "" {
		// The marker key can still have versions to return.
		opts.markerInclusive = true
		opts.Limit++
	}

	// Shortcut for APN/1.0 Veeam/1.0 Backup/10.0
	// It requests unique blocks with a specific prefix.
	// We skip scanning the parent directory for
	// more objects matching the prefix.
	if isVeeamClient(ctx) && strings.HasSuffix(prefix, ".blk") && validListBaseDir(prefix) {
		opts.BaseDir = prefix
		opts.Transient = true
	}

	// set bucket metadata in opts
	opts.setBucketMeta(ctx)

	keyMarker := opts.Marker
	merged, objects, err := z.listVisible(ctx, &opts, func(entries *metaCacheEntriesSorted) []ObjectInfo {
		return entries.fileInfoVersions(bucket, prefix, delimiter, keyMarker, versionMarker)
	})
	if err != nil && err != io.EOF {
		if !isErrBucketNotFound(err) {
			storageLogOnceIf(ctx, err, "erasure-list-objects-path-"+bucket)
		}
		return loi, toObjectErr(err, bucket)
	}
	defer merged.truncate(0) // Release when returning

	if contextCanceled(ctx) {
		return ListObjectVersionsInfo{}, ctx.Err()
	}

	loi.IsTruncated = err == nil && len(objects) > 0
	if maxKeys > 0 && len(objects) > maxKeys {
		objects = objects[:maxKeys]
		loi.IsTruncated = true
	}
	for _, obj := range objects {
		if obj.IsDir && obj.ModTime.IsZero() && delimiter != "" {
			// Only add each once.
			// With slash delimiter we only get the directory once.
			found := false
			if delimiter != slashSeparator {
				for _, p := range loi.Prefixes {
					if found {
						break
					}
					found = p == obj.Name
				}
			}
			if !found {
				loi.Prefixes = append(loi.Prefixes, obj.Name)
			}
		} else {
			loi.Objects = append(loi.Objects, obj)
		}
	}
	if loi.IsTruncated {
		last := objects[len(objects)-1]
		loi.NextMarker = opts.encodeMarker(last.Name)
		loi.NextVersionIDMarker = last.VersionID
	}
	return loi, nil
}

func clampListLimit(maxKeys int) int {
	if maxKeys < 0 || maxKeys > maxObjectList {
		return maxObjectList
	}
	return maxKeys
}

func (z *erasureServerPools) listVisible(ctx context.Context, opts *listPathOptions, infos func(*metaCacheEntriesSorted) []ObjectInfo) (merged metaCacheEntriesSorted, objects []ObjectInfo, err error) {
	for {
		page := *opts
		merged, err = z.listPath(ctx, &page)
		if err == nil || err == io.EOF {
			objects = infos(&merged)
		}
		if err != nil || len(objects) > 0 || merged.len() == 0 {
			*opts = page
			return merged, objects, err
		}
		opts.Marker = page.encodeMarker(merged.o[merged.len()-1].name)
		opts.ID, opts.Create, opts.markerInclusive = "", false, false
		opts.parseMarker()
		opts.Limit = maxObjectList
		merged.truncate(0)
	}
}

func (z *erasureServerPools) listObjectsGeneric(ctx context.Context, bucket, prefix, marker, delimiter string, maxKeys int, v1 bool, startAfter string) (loi ListObjectsInfo, err error) {
	opts := listPathOptions{
		V1:          v1,
		Bucket:      bucket,
		Prefix:      prefix,
		Separator:   delimiter,
		Limit:       clampListLimit(maxKeys),
		Marker:      marker,
		InclDeleted: false,
		AskDisks:    globalAPIConfig.getListQuorum(),
	}
	// Only V1 markers and V2 continuation tokens carry cache information.
	// StartAfter is always a literal key, even when it ends in a cache tag.
	if marker != "" {
		opts.parseMarker()
	} else {
		opts.Marker = startAfter
	}
	opts.setBucketMeta(ctx)

	// A stored parent, including a deleted S3A _SUCCESS marker, cannot
	// establish whether a prefix has visible children. Use the same walk
	// for directory probes and ordinary listings.
	merged, objects, err := z.listVisible(ctx, &opts, func(entries *metaCacheEntriesSorted) []ObjectInfo {
		return entries.fileInfos(bucket, prefix, delimiter)
	})
	if err != nil && err != io.EOF {
		if !isErrBucketNotFound(err) {
			storageLogOnceIf(ctx, err, "erasure-list-objects-path-"+bucket)
		}
		return loi, toObjectErr(err, bucket)
	}
	defer merged.truncate(0) // Release when returning

	if contextCanceled(ctx) {
		return ListObjectsInfo{}, ctx.Err()
	}

	// Default is recursive, if delimiter is set then list non recursive.
	loi.IsTruncated = err == nil && len(objects) > 0
	if maxKeys > 0 && len(objects) > maxKeys {
		objects = objects[:maxKeys]
		loi.IsTruncated = true
		merged.lastSkippedEntry = ""
	}
	for _, obj := range objects {
		if obj.IsDir && obj.ModTime.IsZero() && delimiter != "" {
			// Only add each once.
			// With slash delimiter we only get the directory once.
			found := false
			if delimiter != slashSeparator {
				for _, p := range loi.Prefixes {
					if found {
						break
					}
					found = p == obj.Name
				}
			}
			if !found {
				loi.Prefixes = append(loi.Prefixes, obj.Name)
			}
		} else {
			loi.Objects = append(loi.Objects, obj)
		}
	}
	if loi.IsTruncated {
		last := objects[len(objects)-1]
		loi.NextMarker = last.Name
	}

	if loi.IsTruncated && merged.lastSkippedEntry > loi.NextMarker {
		// An object hidden by ILM was found during a truncated listing. Set the next marker
		// as the last skipped entry if it is lexically higher loi.NextMarker as an optimization
		loi.NextMarker = merged.lastSkippedEntry
	}

	if loi.NextMarker != "" {
		loi.NextMarker = opts.encodeMarker(loi.NextMarker)
	}
	return loi, nil
}

func (z *erasureServerPools) ListMultipartUploads(ctx context.Context, bucket, prefix, keyMarker, uploadIDMarker, delimiter string, maxUploads int) (ListMultipartsInfo, error) {
	if err := checkListMultipartArgs(ctx, bucket, prefix, keyMarker, uploadIDMarker, delimiter); err != nil {
		return ListMultipartsInfo{}, err
	}
	if _, err := z.GetBucketInfo(ctx, bucket, BucketOptions{}); err != nil {
		return ListMultipartsInfo{}, toObjectErr(err, bucket)
	}

	poolResult := ListMultipartsInfo{}
	poolResult.MaxUploads = maxUploads
	poolResult.KeyMarker = keyMarker
	poolResult.Prefix = prefix
	poolResult.Delimiter = delimiter

	// Preserve the legacy cache view, including its incomplete pagination.
	// Persistent discovery remains an explicit admin diagnostic, not a
	// prerequisite for public listing or known-upload operations.
	if prefix == "" {
		z.mpCache.Range(func(_ string, mp MultipartInfo) bool {
			if mp.Bucket == bucket {
				poolResult.Uploads = append(poolResult.Uploads, mp)
			}
			return true
		})
		sort.Slice(poolResult.Uploads, func(i int, j int) bool {
			return poolResult.Uploads[i].Initiated.Before(poolResult.Uploads[j].Initiated)
		})
		return poolResult, nil
	}

	if z.SinglePool() {
		return z.serverPools[0].getHashedSet(prefix).listMultipartUploadsExact(ctx, bucket, prefix, keyMarker, uploadIDMarker, delimiter, maxUploads)
	}

	for idx, pool := range z.serverPools {
		if z.IsSuspended(idx) {
			continue
		}
		result, err := pool.getHashedSet(prefix).listMultipartUploadsExact(ctx, bucket, prefix, keyMarker, uploadIDMarker, delimiter, maxUploads)
		if err != nil {
			return result, err
		}
		poolResult.Uploads = append(poolResult.Uploads, result.Uploads...)
	}

	return poolResult, nil
}

// Initiate a new multipart upload on a hashedSet based on object name.
func (z *erasureServerPools) NewMultipartUpload(ctx context.Context, bucket, object string, opts ObjectOptions) (mp *NewMultipartUploadResult, err error) {
	if err := checkNewMultipartArgs(ctx, bucket, object); err != nil {
		return nil, err
	}

	// Publish both the upload and its cache entry before DeleteBucket can
	// start cleanup. Concurrent initiations share the bucket name lock.
	nameLock := z.NewNSLock(minioMetaTmpBucket, bucket+".lck")
	nameCtx, err := nameLock.GetRLock(ctx, globalOperationTimeout)
	if err != nil {
		return nil, err
	}
	defer nameLock.RUnlock(nameCtx)
	ctx = nameCtx.Context()

	defer func() {
		if err == nil && mp != nil {
			z.mpCache.Store(mp.UploadID, MultipartInfo{
				Bucket:    bucket,
				Object:    object,
				UploadID:  mp.UploadID,
				Initiated: time.Now(),
			})
		}
	}()

	if z.SinglePool() {
		return z.serverPools[0].NewMultipartUpload(ctx, bucket, object, opts)
	}

	// The upload goes to the pool of a pending upload of the key or to the
	// pool selected by capacity; neither has to hold the current object. As
	// for PutObject, public write conditions compare the logical current
	// object under the pools-layer write lock, which is kept while the upload
	// is placed. Replica and data-movement callbacks keep their set-layer
	// semantics.
	locked := false
	if opts.CheckPrecondFn != nil && !opts.ReplicationRequest &&
		!opts.ReplicaLockReconcile && !opts.DataMovement {
		if !opts.NoLock {
			lk := z.NewNSLock(bucket, encodeDirObject(object))
			lkctx, err := lk.GetLock(ctx, globalOperationTimeout)
			if err != nil {
				return nil, err
			}
			ctx = lkctx.Context()
			defer lk.Unlock(lkctx)
			opts.NoLock = true
		}
		locked = true
		if err := z.checkCurrentPreconditions(ctx, bucket, encodeDirObject(object), opts); err != nil {
			return nil, err
		}
		// Do not repeat an accepted condition against the destination's copy.
		opts.CheckPrecondFn = nil
	}

	for idx, pool := range z.serverPools {
		if z.IsSuspended(idx) || z.IsPoolRebalancing(idx) {
			continue
		}

		result, err := pool.listMultipartUploadsExact(ctx, bucket, object)
		if err != nil {
			return nil, err
		}
		// If there is a multipart upload with the same bucket/object name,
		// create the new multipart in the same pool, this will avoid
		// creating two multiparts uploads in two different pools
		if len(result.Uploads) != 0 {
			return z.serverPools[idx].NewMultipartUpload(ctx, bucket, object, opts)
		}
	}

	// any parallel writes on the object will block for this poolIdx
	// to return since this holds a read lock on the namespace, or the
	// write lock taken above for a conditional upload.
	idx, err := z.getWritePoolIdx(ctx, bucket, object, -1, locked)
	if err != nil {
		return nil, err
	}

	if opts.DataMovement && idx == opts.SrcPoolIdx {
		return nil, DataMovementOverwriteErr{
			Bucket:    bucket,
			Object:    object,
			VersionID: opts.VersionID,
			Err:       errDataMovementSrcDstPoolSame,
		}
	}

	return z.serverPools[idx].NewMultipartUpload(ctx, bucket, object, opts)
}

// Copies a part of an object from source hashedSet to destination hashedSet.
func (z *erasureServerPools) CopyObjectPart(ctx context.Context, srcBucket, srcObject, destBucket, destObject string, uploadID string, partID int, startOffset int64, length int64, srcInfo ObjectInfo, srcOpts, dstOpts ObjectOptions) (PartInfo, error) {
	if err := checkNewMultipartArgs(ctx, srcBucket, srcObject); err != nil {
		return PartInfo{}, err
	}

	return z.PutObjectPart(ctx, destBucket, destObject, uploadID, partID,
		srcInfo.PutObjReader, dstOpts)
}

// PutObjectPart - writes part of an object to hashedSet based on the object name.
func (z *erasureServerPools) PutObjectPart(ctx context.Context, bucket, object, uploadID string, partID int, data *PutObjReader, opts ObjectOptions) (PartInfo, error) {
	if err := checkPutObjectPartArgs(ctx, bucket, object, uploadID); err != nil {
		return PartInfo{}, err
	}

	// Create a fresh lock only when a pool is ready to commit the part.
	opts.newUploadIDLock = z.uploadIDNSLock
	if z.SinglePool() {
		_, err := z.getWritePoolIdx(ctx, bucket, object, data.Size(), false)
		if err != nil {
			return PartInfo{}, err
		}
		return z.serverPools[0].PutObjectPart(ctx, bucket, object, uploadID, partID, data, opts)
	}

	for idx, pool := range z.serverPools {
		if z.IsSuspended(idx) {
			continue
		}
		pi, err := pool.PutObjectPart(ctx, bucket, object, uploadID, partID, data, opts)
		if err == nil {
			return pi, nil
		}
		if _, ok := err.(InvalidUploadID); ok {
			// Look for information on the next pool
			continue
		}
		// Any other unhandled errors such as quorum return.
		return PartInfo{}, err
	}

	return PartInfo{}, InvalidUploadID{
		Bucket:   bucket,
		Object:   object,
		UploadID: uploadID,
	}
}

func (z *erasureServerPools) GetMultipartInfo(ctx context.Context, bucket, object, uploadID string, opts ObjectOptions) (MultipartInfo, error) {
	if err := checkListPartsArgs(ctx, bucket, object, uploadID); err != nil {
		return MultipartInfo{}, err
	}

	uploadIDLock := z.uploadIDNSLock(bucket, object, uploadID)
	lkctx, err := uploadIDLock.GetRLock(ctx, globalOperationTimeout)
	if err != nil {
		return MultipartInfo{}, err
	}
	ctx = lkctx.Context()
	defer uploadIDLock.RUnlock(lkctx)

	if z.SinglePool() {
		return z.serverPools[0].GetMultipartInfo(ctx, bucket, object, uploadID, opts)
	}

	for idx, pool := range z.serverPools {
		if z.IsSuspended(idx) {
			continue
		}
		mi, err := pool.GetMultipartInfo(ctx, bucket, object, uploadID, opts)
		if err == nil {
			return mi, nil
		}
		if _, ok := err.(InvalidUploadID); ok {
			// upload id not found, continue to the next pool.
			continue
		}
		// any other unhandled error return right here.
		return MultipartInfo{}, err
	}

	return MultipartInfo{}, InvalidUploadID{
		Bucket:   bucket,
		Object:   object,
		UploadID: uploadID,
	}
}

// ListObjectParts - lists all uploaded parts to an object in hashedSet.
func (z *erasureServerPools) ListObjectParts(ctx context.Context, bucket, object, uploadID string, partNumberMarker int, maxParts int, opts ObjectOptions) (ListPartsInfo, error) {
	if err := checkListPartsArgs(ctx, bucket, object, uploadID); err != nil {
		return ListPartsInfo{}, err
	}

	uploadIDLock := z.uploadIDNSLock(bucket, object, uploadID)
	lkctx, err := uploadIDLock.GetRLock(ctx, globalOperationTimeout)
	if err != nil {
		return ListPartsInfo{}, err
	}
	ctx = lkctx.Context()
	defer uploadIDLock.RUnlock(lkctx)

	if z.SinglePool() {
		return z.serverPools[0].ListObjectParts(ctx, bucket, object, uploadID, partNumberMarker, maxParts, opts)
	}

	for idx, pool := range z.serverPools {
		if z.IsSuspended(idx) {
			continue
		}
		result, err := pool.ListObjectParts(ctx, bucket, object, uploadID, partNumberMarker, maxParts, opts)
		if err == nil {
			return result, nil
		}
		if _, ok := err.(InvalidUploadID); ok {
			continue
		}
		return ListPartsInfo{}, err
	}

	return ListPartsInfo{}, InvalidUploadID{
		Bucket:   bucket,
		Object:   object,
		UploadID: uploadID,
	}
}

// Aborts an in-progress multipart operation on hashedSet based on the object name.
func (z *erasureServerPools) AbortMultipartUpload(ctx context.Context, bucket, object, uploadID string, opts ObjectOptions) (err error) {
	if err := checkAbortMultipartArgs(ctx, bucket, object, uploadID); err != nil {
		return err
	}
	if _, err := z.GetBucketInfo(ctx, bucket, BucketOptions{}); err != nil {
		return toObjectErr(err, bucket)
	}

	// Unlock cancels the derived lock context before this notification runs.
	// Keep the request context so successful cancellation reaches peer caches.
	defer func(ctx context.Context) {
		if err == nil {
			z.mpCache.Delete(uploadID)
			globalNotificationSys.DeleteUploadID(ctx, uploadID)
		}
	}(ctx)

	lk := z.uploadIDNSLock(bucket, object, uploadID)
	lkctx, err := lk.GetLock(ctx, globalOperationTimeout)
	if err != nil {
		return err
	}
	ctx = lkctx.Context()
	defer lk.Unlock(lkctx)

	for idx, pool := range z.serverPools {
		if z.IsSuspended(idx) {
			continue
		}
		found, err := pool.getHashedSet(object).abortMultipartUpload(ctx, bucket, object, uploadID, opts)
		if found || err != nil {
			// Preserve the default first-matching-pool behavior.
			return err
		}
	}
	return InvalidUploadID{
		Bucket:   bucket,
		Object:   object,
		UploadID: uploadID,
	}
}

// CompleteMultipartUpload - completes a pending multipart transaction, on hashedSet based on object name.
func (z *erasureServerPools) CompleteMultipartUpload(ctx context.Context, bucket, object, uploadID string, uploadedParts []CompletePart, opts ObjectOptions) (objInfo ObjectInfo, err error) {
	if err = checkCompleteMultipartArgs(ctx, bucket, object, uploadID); err != nil {
		return objInfo, err
	}

	defer func() {
		if err == nil {
			z.mpCache.Delete(uploadID)
			globalNotificationSys.DeleteUploadID(ctx, uploadID)
		}
	}()

	// Take the object lock before the upload lock for every pool count.
	// UploadPartCopy holds its source read lock while it reads upload
	// metadata, including when the source and destination are the same key.
	if !opts.NoLock {
		lk := z.NewObjectNSLock(bucket, encodeDirObject(object))
		lkctx, err := lk.GetLock(ctx, globalOperationTimeout)
		if err != nil {
			return objInfo, err
		}
		ctx = lkctx.Context()
		defer lk.Unlock(lkctx)
	}
	opts.NoLock = true

	if !z.SinglePool() {
		// A conditional completion must be evaluated against the logical
		// latest object across pools, under the object write lock held for
		// this operation. The pool hosting the upload may only hold a stale
		// duplicate, so its set-local check would both accept an outdated
		// ETag and reject the current one. An unreadable pool is not
		// absence: it may hold the newest copy, so a read that cannot be
		// verified fails the request instead of passing the condition.
		// Once satisfied, the callback is cleared so the set layer does not
		// re-evaluate it against its local copy.
		if opts.CheckPrecondFn != nil {
			if err := z.checkCurrentPreconditions(ctx, bucket, encodeDirObject(object), opts); err != nil {
				return ObjectInfo{}, err
			}
			opts.CheckPrecondFn = nil
		}
		if opts.DataMovement {
			resolve, err := z.checkDataMovementCopies(ctx, bucket, encodeDirObject(object), opts)
			if err != nil {
				return ObjectInfo{}, err
			}
			opts.replicaObjectInfo = resolve
		}
	}

	// Hold write locks to verify uploaded parts, also disallows any
	// parallel PutObjectPart() requests.
	// An empty upload ID would name the object lock itself, which this
	// completion holds or takes later: let the storage layer return its
	// normal missing bucket/upload error instead.
	if uploadID != "" {
		uploadIDLock := z.uploadIDNSLock(bucket, object, uploadID)
		wlkctx, err := uploadIDLock.GetLock(ctx, globalOperationTimeout)
		if err != nil {
			return objInfo, err
		}
		ctx = wlkctx.Context()
		defer uploadIDLock.Unlock(wlkctx)
	}

	if z.SinglePool() {
		return z.serverPools[0].CompleteMultipartUpload(ctx, bucket, object, uploadID, uploadedParts, opts)
	}

	if opts.ReplicaLockReconcile || opts.DataMovement {
		opts.ReplicaLockReconcile = true
	}
	if opts.replicaObjectInfo == nil && (opts.ReplicaLockReconcile || !opts.ReplicationRequest) {
		opts.replicaObjectInfo = z.replicaObjectInfo
	}

	opts.replicaContentGuard = z.guardReplicaContent
	for idx, pool := range z.serverPools {
		if z.IsSuspended(idx) {
			continue
		}
		objInfo, err = pool.CompleteMultipartUpload(ctx, bucket, object, uploadID, uploadedParts, opts)
		if err == nil {
			if opts.ReplicaLockReconcile && !opts.DataMovement {
				err = z.retireReplicaCopies(ctx, bucket, encodeDirObject(object), idx, objInfo)
			}
			return objInfo, err
		}
		if _, ok := err.(InvalidUploadID); ok {
			// upload id not found move to next pool
			continue
		}
		return objInfo, err
	}

	return objInfo, InvalidUploadID{
		Bucket:   bucket,
		Object:   object,
		UploadID: uploadID,
	}
}

// GetBucketInfo - returns bucket info from one of the erasure coded serverPools.
func (z *erasureServerPools) GetBucketInfo(ctx context.Context, bucket string, opts BucketOptions) (bucketInfo BucketInfo, err error) {
	// Lookups also serve legacy bucket names and internal metadata volumes.
	if !isMinioMetaBucketName(bucket) && s3utils.CheckValidBucketName(bucket) != nil {
		return bucketInfo, BucketNameInvalid{Bucket: bucket}
	}

	bucketInfo, err = z.s3Peer.GetBucketInfo(ctx, bucket, opts)
	if err != nil {
		return bucketInfo, toObjectErr(err, bucket)
	}
	// Physical existence/creation probes must not be overwritten by cached
	// metadata, which can legitimately lack Created on an unmigrated bucket.
	if opts.NoMetadata {
		return bucketInfo, nil
	}

	meta, err := globalBucketMetadataSys.Get(bucket)
	if err == nil {
		bucketInfo.Created = meta.Created
		bucketInfo.Versioning = meta.Versioning()
		bucketInfo.ObjectLocking = meta.ObjectLocking()
	}
	return bucketInfo, nil
}

// ClearUploadID deletes given uploadID from cache
func (z *erasureServerPools) ClearUploadID(uploadID string) error {
	z.mpCache.Delete(uploadID)
	return nil
}

func (z *erasureServerPools) clearBucketUploadIDs(bucket string) {
	z.mpCache.Range(func(id string, mp MultipartInfo) bool {
		if mp.Bucket == bucket {
			z.mpCache.Delete(id)
		}
		return true
	})
}

// Use the name lock's lease to finish after a disconnect, but stop on
// lock loss. The nested metadata lock has its own lease.
func (z *erasureServerPools) deleteBucketUploads(ctx context.Context, bucket string) {
	if lease, ok := ctx.Value(writeLockLeaseKey{}).(context.Context); ok {
		ctx = lease
	} else {
		ctx = context.WithoutCancel(ctx)
	}
	if ctx.Err() != nil {
		return
	}
	z.clearBucketUploadIDs(bucket)
	globalNotificationSys.DeleteBucketUploadIDs(ctx, bucket)
	for _, pool := range z.serverPools {
		for _, set := range pool.sets {
			if ctx.Err() != nil {
				return
			}
			set.deleteBucketUploads(ctx, bucket)
		}
	}
}

// DeleteBucket - deletes a bucket on all serverPools simultaneously,
// even if one of the serverPools fail to delete buckets, we proceed to
// undo a successful operation.
func (z *erasureServerPools) DeleteBucket(ctx context.Context, bucket string, opts DeleteBucketOptions) error {
	if isMinioMetaBucketName(bucket) {
		return BucketNameInvalid{Bucket: bucket}
	}

	// Verify if bucket is valid.
	if err := s3utils.CheckValidBucketName(bucket); err != nil {
		return BucketNameInvalid{Bucket: bucket}
	}

	if !opts.NoLock {
		// Exclude bucket creation and upload initiation through cleanup.
		lk := z.NewNSLock(minioMetaTmpBucket, bucket+".lck")
		lkctx, err := lk.GetLock(ctx, globalOperationTimeout)
		if err != nil {
			return err
		}
		ctx = lkctx.Context()
		defer lk.Unlock(lkctx)
	}

	if !opts.Force {
		results := make(chan itemOrErr[ObjectInfo])

		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		err := z.Walk(ctx, bucket, "", results, WalkOptions{Limit: 1})
		if err != nil {
			s3LogIf(ctx, fmt.Errorf("unable to verify if the bucket %s is empty: %w", bucket, err))
			return toObjectErr(err, bucket)
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case r, found := <-results:
			if found {
				if r.Err != nil {
					s3LogIf(ctx, fmt.Errorf("unable to verify if the bucket %s is empty: %w", bucket, r.Err))
					return toObjectErr(r.Err, bucket)
				}
				return toObjectErr(errVolumeNotEmpty, bucket)
			}
		}

		// A site delete must use rmdir, even if Walk saw an empty bucket.
		// Object writers do not take the bucket name lock.
		opts.Force = opts.srDelete == nil
	}

	nameCtx := ctx

	// Take the metadata writer lock before deleting anything. Failure or
	// cancellation must leave both the bucket and its metadata intact.
	ctx, unlock, err := lockBucketMetadata(ctx, z, bucket)
	if err != nil {
		return toObjectErr(err, bucket)
	}
	defer unlock()

	if d := opts.srDelete; d != nil {
		// Read again under metadata.lock. A failed write here must leave
		// the bucket intact. This record alone never schedules a deletion.
		meta, err := readBucketMetadata(ctx, z, bucket)
		if err != nil || meta.Name != bucket || !meta.Created.Equal(d.TargetCreatedAt) {
			return errSRBucketConflict
		}
		if err := d.save(ctx, z, bucket); err != nil {
			return err
		}
	}
	err = z.s3Peer.DeleteBucket(ctx, bucket, opts)
	if err == nil && opts.srDelete != nil && !opts.Force {
		// A peer may have reduced a minority ENOTEMPTY to quorum success.
		// Keep the metadata and restore empty directories in that case.
		if absent, checkErr := srVolumesAbsent(context.WithoutCancel(ctx), z, bucket); !absent || checkErr != nil {
			rollbackErr := z.s3Peer.MakeBucket(context.WithoutCancel(ctx), bucket, MakeBucketOptions{ForceCreate: true})
			replLogIf(ctx, rollbackErr)
			if checkErr != nil {
				return checkErr
			}
			return BucketNotEmpty{Bucket: bucket}
		}
	}

	if err == nil {
		// Finish cleanup after a committed delete even if the client disconnects.
		// Both the bucket-name and metadata locks remain held until return.
		z.deleteAll(context.WithoutCancel(ctx), minioMetaBucket, pathJoin(bucketMetaPrefix, bucket))
		z.deleteBucketUploads(nameCtx, bucket)
	}

	return toObjectErr(err, bucket)
}

// deleteAll will rename bucket+prefix unconditionally across all disks to
// minioMetaTmpDeletedBucket + unique uuid,
// Note that set distribution is ignored so it should only be used in cases where
// data is not distributed across sets. Errors are logged but individual
// disk failures are not returned.
func (z *erasureServerPools) deleteAll(ctx context.Context, bucket, prefix string) {
	for _, servers := range z.serverPools {
		for _, set := range servers.sets {
			set.deleteAll(ctx, bucket, prefix)
		}
	}
}

var listBucketsCache = cachevalue.New[[]BucketInfo]()

// List all buckets from one of the serverPools, we are not doing merge
// sort here just for simplification. As per design it is assumed
// that all buckets are present on all serverPools.
func (z *erasureServerPools) ListBuckets(ctx context.Context, opts BucketOptions) (buckets []BucketInfo, err error) {
	if opts.Cached {
		listBucketsCache.InitOnce(time.Second,
			cachevalue.Opts{ReturnLastGood: true, NoWait: true},
			func(ctx context.Context) ([]BucketInfo, error) {
				ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()

				buckets, err = z.s3Peer.ListBuckets(ctx, opts)
				if err != nil {
					return nil, err
				}
				if !opts.NoMetadata {
					for i := range buckets {
						createdAt, err := globalBucketMetadataSys.CreatedAt(buckets[i].Name)
						if err == nil {
							buckets[i].Created = createdAt
						}
					}
				}
				return buckets, nil
			},
		)

		return listBucketsCache.GetWithCtx(ctx)
	}

	buckets, err = z.s3Peer.ListBuckets(ctx, opts)
	if err != nil {
		return nil, err
	}

	if !opts.NoMetadata {
		for i := range buckets {
			createdAt, err := globalBucketMetadataSys.CreatedAt(buckets[i].Name)
			if err == nil {
				buckets[i].Created = createdAt
			}
		}
	}
	return buckets, nil
}

func (z *erasureServerPools) HealFormat(ctx context.Context, dryRun bool) (madmin.HealResultItem, error) {
	// Acquire lock on format.json
	formatLock := z.NewNSLock(minioMetaBucket, formatConfigFile)
	lkctx, err := formatLock.GetLock(ctx, globalOperationTimeout)
	if err != nil {
		return madmin.HealResultItem{}, err
	}
	ctx = lkctx.Context()
	defer formatLock.Unlock(lkctx)

	r := madmin.HealResultItem{
		Type:   madmin.HealItemMetadata,
		Detail: "disk-format",
	}

	var countNoHeal int
	for _, pool := range z.serverPools {
		result, err := pool.HealFormat(ctx, dryRun)
		if err != nil && !errors.Is(err, errNoHealRequired) {
			healingLogOnceIf(ctx, err, "erasure-heal-format")
			continue
		}
		// Count errNoHealRequired across all serverPools,
		// to return appropriate error to the caller
		if errors.Is(err, errNoHealRequired) {
			countNoHeal++
		}
		r.DiskCount += result.DiskCount
		r.SetCount += result.SetCount
		r.Before.Drives = append(r.Before.Drives, result.Before.Drives...)
		r.After.Drives = append(r.After.Drives, result.After.Drives...)
	}

	// No heal returned by all serverPools, return errNoHealRequired
	if countNoHeal == len(z.serverPools) {
		return r, errNoHealRequired
	}

	return r, nil
}

func (z *erasureServerPools) HealBucket(ctx context.Context, bucket string, opts madmin.HealOpts) (madmin.HealResultItem, error) {
	// Keep the bucket name locked from peer lookup through repair, since
	// peers can choose to recreate or remove volumes even without an
	// explicit Recreate. NoLock applies only to object healing.
	if !opts.DryRun && !isMinioMetaBucketName(bucket) {
		locked, unlock, err := lockBucketName(ctx, z, bucket)
		if err != nil {
			return madmin.HealResultItem{}, err
		}
		defer unlock()
		ctx = locked

		// The startup list can predate a completed delete. Only recreate
		// missing volumes if at least one still exists.
		if opts.Recreate {
			partial, err := z.checkBucketVolumes(ctx, bucket)
			if _, exists := err.(BucketExists); !partial && !exists {
				if err == nil {
					err = BucketNotFound{Bucket: bucket}
				}
				return madmin.HealResultItem{}, err
			}
		}
	}
	// .metadata.bin healing is not needed here, it is automatically healed via read() call.
	return z.s3Peer.HealBucket(ctx, bucket, opts)
}

// Walk a bucket, optionally prefix recursively, until we have returned
// all the contents of the provided bucket+prefix.
func (z *erasureServerPools) Walk(ctx context.Context, bucket, prefix string, results chan<- itemOrErr[ObjectInfo], opts WalkOptions) error {
	if err := checkListObjsArgs(ctx, bucket, prefix, ""); err != nil {
		xioutil.SafeClose(results)
		return err
	}
	parentCtx := ctx
	ctx, cancelCause := context.WithCancelCause(ctx)
	var entries []chan metaCacheEntry
	metaWalk := bucket == minioMetaBucket

	for poolIdx, erasureSet := range z.serverPools {
		for setIdx, set := range erasureSet.sets {
			listOut := make(chan metaCacheEntry, 1)
			entries = append(entries, listOut)
			disks, infos, _ := set.getOnlineDisksWithHealingAndInfo(true)
			metaQuorum := (set.setDriveCount + 1) / 2
			if metaWalk && len(disks) < metaQuorum {
				err := fmt.Errorf("Walk: set %d pool %d: %w", setIdx, poolIdx, metaAbsenceUnproven(bucket, prefix))
				cancelCause(err)
				xioutil.SafeClose(results)
				return err
			}
			if len(disks) == 0 {
				xioutil.SafeClose(results)
				err := fmt.Errorf("Walk: no online disks found in (set:%d pool:%d) %w", setIdx, poolIdx, errErasureReadQuorum)
				cancelCause(err)
				return err
			}
			go func() {
				defer xioutil.SafeClose(listOut)
				send := func(e metaCacheEntry) {
					if e.isDir() {
						// Ignore directories.
						return
					}
					select {
					case listOut <- e:
					case <-ctx.Done():
					}
				}

				askDisks := getListQuorum(opts.AskDisks, set.setDriveCount)
				if metaWalk {
					// A disk sampled for ordinary S3 listing cannot establish
					// the absence of configuration written at MaxParity.
					askDisks = len(disks)
				}
				if askDisks == -1 {
					newDisks := getQuorumDisks(disks, infos, (len(disks)+1)/2)
					if newDisks != nil {
						// If we found disks signature in quorum, we proceed to list
						// from a single drive, shuffling of the drives is subsequently.
						disks = newDisks
						askDisks = 1
					} else {
						// If we did not find suitable disks, perform strict quorum listing
						// as no disk agrees on quorum anymore.
						askDisks = getListQuorum("strict", set.setDriveCount)
					}
				}

				// Special case: ask all disks if the drive count is 4
				if set.setDriveCount == 4 || askDisks > len(disks) {
					askDisks = len(disks) // use all available drives
				}

				var fallbackDisks []StorageAPI
				if askDisks > 0 && len(disks) > askDisks {
					rand.Shuffle(len(disks), func(i, j int) {
						disks[i], disks[j] = disks[j], disks[i]
					})
					fallbackDisks = disks[askDisks:]
					disks = disks[:askDisks]
				}

				requestedVersions := 0
				if opts.LatestOnly {
					requestedVersions = 1
				}

				// User buckets use the requested sample. Metadata inventories
				// require a quorum of the configured set even in degraded mode.
				listingQuorum := (askDisks + 1) / 2
				if metaWalk {
					listingQuorum = metaQuorum
				}

				// How to resolve partial results.
				resolver := metadataResolutionParams{
					dirQuorum:         listingQuorum,
					objQuorum:         listingQuorum,
					bucket:            bucket,
					requestedVersions: requestedVersions,
				}

				path := baseDirFromPrefix(prefix)
				filterPrefix := strings.Trim(strings.TrimPrefix(prefix, path), slashSeparator)
				if path == prefix {
					filterPrefix = ""
				}

				lopts := listPathRawOptions{
					disks:          disks,
					fallbackDisks:  fallbackDisks,
					bucket:         bucket,
					path:           path,
					filterPrefix:   filterPrefix,
					recursive:      true,
					forwardTo:      opts.Marker,
					perDiskLimit:   opts.Limit,
					minDisks:       listingQuorum,
					verifyWalk:     metaWalk,
					reportNotFound: false,
					agreed:         send,
					partial: func(entries metaCacheEntries, errs []error) {
						if metaWalk {
							entry, err := entries.resolveMetaWalk(errs, set.setDriveCount, &resolver)
							if err != nil {
								cancelCause(err)
							} else if entry != nil {
								send(*entry)
							}
							return
						}
						entry := set.resolveListEntry(entries, errs, &resolver)
						if entry != nil {
							send(*entry)
						}
					},
					finished: nil,
				}

				if err := listPathRaw(ctx, lopts); err != nil {
					cancelCause(fmt.Errorf("walk set %d pool %d: %w", setIdx, poolIdx, err))
					return
				}
			}()
		}
	}

	// Convert and filter merged entries.
	merged := make(chan metaCacheEntry, 100)
	vcfg, _ := globalBucketVersioningSys.Get(bucket)
	errCh := make(chan error, 1)
	go func() {
		sentErr := false
		sendErr := func(err error) {
			if !sentErr {
				select {
				case results <- itemOrErr[ObjectInfo]{Err: err}:
					sentErr = true
				case <-parentCtx.Done():
				}
			}
		}
		defer func() {
			if err := context.Cause(ctx); err != nil {
				sendErr(err)
			}
			xioutil.SafeClose(results)
			cancelCause(nil)
		}()
		send := func(oi ObjectInfo) bool {
			select {
			case results <- itemOrErr[ObjectInfo]{Item: oi}:
				return true
			case <-ctx.Done():
				sendErr(context.Cause(ctx))
				return false
			}
		}
		for entry := range merged {
			if opts.LatestOnly {
				fi, err := entry.fileInfo(bucket)
				if err != nil {
					sendErr(err)
					return
				}
				if opts.Filter != nil {
					if opts.Filter(fi) {
						if !send(fi.ToObjectInfo(bucket, fi.Name, vcfg != nil && vcfg.Versioned(fi.Name))) {
							return
						}
					}
				} else {
					if !send(fi.ToObjectInfo(bucket, fi.Name, vcfg != nil && vcfg.Versioned(fi.Name))) {
						return
					}
				}
				continue
			}
			fivs, err := entry.fileInfoVersions(bucket)
			if err != nil {
				sendErr(err)
				return
			}

			// Note: entry.fileInfoVersions returns versions sorted in reverse chronological order based on ModTime
			if opts.VersionsSort == WalkVersionsSortAsc {
				versionsSorter(fivs.Versions).reverse()
			}

			for _, version := range fivs.Versions {
				if opts.Filter != nil {
					if opts.Filter(version) {
						if !send(version.ToObjectInfo(bucket, version.Name, vcfg != nil && vcfg.Versioned(version.Name))) {
							return
						}
					}
				} else {
					if !send(version.ToObjectInfo(bucket, version.Name, vcfg != nil && vcfg.Versioned(version.Name))) {
						return
					}
				}
			}
		}
		if err := <-errCh; err != nil {
			if cause := context.Cause(ctx); cause != nil {
				err = cause
			}
			sendErr(err)
		}
	}()
	go func() {
		defer close(errCh)
		// Merge all entries from all disks.
		// We leave quorum at 1, since entries are already resolved to have the desired quorum.
		// mergeEntryChannels will close 'merged' channel upon completion or cancellation.
		errCh <- mergeEntryChannelsWithResolver(ctx, entries, merged, 1, func(int) error {
			return context.Cause(ctx)
		}, func(group []*metaCacheEntry) (*metaCacheEntry, error) {
			return z.resolveListingGroup(ctx, bucket, group)
		})
	}()

	return nil
}

// HealObjectFn closure function heals the object.
type HealObjectFn func(bucket, object, versionID string, scanMode madmin.HealScanMode) error

// List a prefix or a single object versions and heal
func (z *erasureServerPools) HealObjects(ctx context.Context, bucket, prefix string, opts madmin.HealOpts, healObjectFn HealObjectFn) error {
	healEntry := func(bucket string, entry metaCacheEntry, scanMode madmin.HealScanMode) error {
		if entry.isDir() {
			return nil
		}
		// We might land at .metacache, .trash, .multipart
		// no need to heal them skip, only when bucket
		// is '.minio.sys'
		if bucket == minioMetaBucket {
			if wildcard.Match("buckets/*/.metacache/*", entry.name) {
				return nil
			}
			if wildcard.Match("tmp/*", entry.name) {
				return nil
			}
			if wildcard.Match("multipart/*", entry.name) {
				return nil
			}
			if wildcard.Match("tmp-old/*", entry.name) {
				return nil
			}
		}
		fivs, err := entry.allFileInfoVersions(bucket)
		if err != nil {
			return healObjectFn(bucket, entry.name, "", scanMode)
		}
		if opts.Remove && !opts.DryRun {
			err := z.CheckAbandonedParts(ctx, bucket, entry.name, opts)
			if err != nil {
				healingLogIf(ctx, fmt.Errorf("unable to check object %s/%s for abandoned data: %w", bucket, entry.name, err))
			}
		}
		for _, version := range fivs.Versions {
			err := healObjectFn(bucket, version.Name, version.VersionID, scanMode)
			if err != nil && !isErrObjectNotFound(err) && !isErrVersionNotFound(err) {
				return err
			}
		}

		return nil
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	poolErrs := make([][]error, len(z.serverPools))
	for idx, erasureSet := range z.serverPools {
		if opts.Pool != nil && *opts.Pool != idx {
			continue
		}
		if z.IsSuspended(idx) {
			continue
		}
		errs := make([]error, len(erasureSet.sets))
		wk, _ := workers.New(3)
		for idx, set := range erasureSet.sets {
			if opts.Set != nil && *opts.Set != idx {
				continue
			}
			wk.Take()
			go func(idx int, set *erasureObjects) {
				defer wk.Give()

				errs[idx] = set.listAndHeal(ctx, bucket, prefix, opts.Recursive, opts.ScanMode, healEntry)
			}(idx, set)
		}
		wk.Wait()
		poolErrs[idx] = errs
	}
	for _, errs := range poolErrs {
		for _, err := range errs {
			if err == nil {
				continue
			}
			return err
		}
	}
	return nil
}

func (z *erasureServerPools) HealObject(ctx context.Context, bucket, object, versionID string, opts madmin.HealOpts) (madmin.HealResultItem, error) {
	object = encodeDirObject(object)

	errs := make([]error, len(z.serverPools))
	results := make([]madmin.HealResultItem, len(z.serverPools))
	var wg sync.WaitGroup
	for idx, pool := range z.serverPools {
		if z.IsSuspended(idx) {
			continue
		}
		wg.Add(1)
		go func(idx int, pool *erasureSets) {
			defer wg.Done()
			result, err := z.healObjectInPool(ctx, pool.getHashedSet(object), bucket, object, versionID, opts)
			result.Object = decodeDirObject(result.Object)
			errs[idx] = err
			results[idx] = result
		}(idx, pool)
	}
	wg.Wait()

	// Return the first nil error
	for idx, err := range errs {
		if err == nil {
			return results[idx], nil
		}
	}

	// No pool returned a nil error, return the first non 'not found' error
	for idx, err := range errs {
		if !isErrObjectNotFound(err) && !isErrVersionNotFound(err) {
			return results[idx], err
		}
	}

	hr := madmin.HealResultItem{
		Type:      madmin.HealItemObject,
		Bucket:    bucket,
		Object:    object,
		VersionID: versionID,
	}

	// At this stage, all errors are 'not found'
	if versionID != "" {
		return hr, VersionNotFound{
			Bucket:    bucket,
			Object:    object,
			VersionID: versionID,
		}
	}
	return hr, ObjectNotFound{
		Bucket: bucket,
		Object: object,
	}
}

func (z *erasureServerPools) getPoolAndSet(id string) (poolIdx, setIdx, diskIdx int, err error) {
	for poolIdx := range z.serverPools {
		format := z.serverPools[poolIdx].format
		for setIdx, set := range format.Erasure.Sets {
			for i, diskID := range set {
				if diskID == id {
					return poolIdx, setIdx, i, nil
				}
			}
		}
	}
	return -1, -1, -1, fmt.Errorf("DriveID(%s) %w", id, errDiskNotFound)
}

const (
	vmware = "VMWare"
)

// HealthOptions takes input options to return specific information
type HealthOptions struct {
	Maintenance    bool
	DeploymentType string
	NoLogging      bool
}

// HealthResult returns the current state of the system, also
// additionally with any specific heuristic information which
// was queried
type HealthResult struct {
	Healthy       bool
	HealthyRead   bool
	HealingDrives int
	ESHealth      []struct {
		Maintenance   bool
		PoolID, SetID int
		Healthy       bool
		HealthyRead   bool
		HealthyDrives int
		HealingDrives int
		ReadQuorum    int
		WriteQuorum   int
	}
	WriteQuorum   int
	ReadQuorum    int
	UsingDefaults bool
}

func (hr HealthResult) String() string {
	var str strings.Builder
	for i, es := range hr.ESHealth {
		str.WriteString("(Pool: ")
		str.WriteString(strconv.Itoa(es.PoolID))
		str.WriteString(" Set: ")
		str.WriteString(strconv.Itoa(es.SetID))
		str.WriteString(" Healthy: ")
		str.WriteString(strconv.FormatBool(es.Healthy))
		if i == 0 {
			str.WriteString(")")
		} else {
			str.WriteString(") | ")
		}
	}
	return str.String()
}

// Health - returns current status of the object layer health,
// provides if write access exists across sets, additionally
// can be used to query scenarios if health may be lost
// if this node is taken down by an external orchestrator.
func (z *erasureServerPools) Health(ctx context.Context, opts HealthOptions) HealthResult {
	reqInfo := (&logger.ReqInfo{}).AppendTags("maintenance", strconv.FormatBool(opts.Maintenance))

	type setInfo struct {
		online  int
		healing int
	}

	var drivesHealing int

	erasureSetUpCount := make([][]setInfo, len(z.serverPools))
	for i := range z.serverPools {
		erasureSetUpCount[i] = make([]setInfo, len(z.serverPools[i].sets))
	}

	storageInfo := z.StorageInfo(ctx, false)

	for _, disk := range storageInfo.Disks {
		if opts.Maintenance {
			globalLocalDrivesMu.RLock()
			_, ok := globalLocalDrivesMap[disk.Endpoint]
			globalLocalDrivesMu.RUnlock()
			if ok {
				continue
			}
		}

		if disk.PoolIndex > -1 && disk.SetIndex > -1 {
			if disk.State == madmin.DriveStateOk {
				si := erasureSetUpCount[disk.PoolIndex][disk.SetIndex]
				si.online++
				if disk.Healing {
					si.healing++
					drivesHealing++
				}
				erasureSetUpCount[disk.PoolIndex][disk.SetIndex] = si
			}
		}
	}

	b := z.BackendInfo()
	poolReadQuorums := make([]int, len(b.StandardSCData))
	poolWriteQuorums := make([]int, len(b.StandardSCData))
	for i, data := range b.StandardSCData {
		poolReadQuorums[i] = data
		poolWriteQuorums[i] = data
		if data == b.StandardSCParity {
			poolWriteQuorums[i] = data + 1
		}
	}

	// Check if disks are healing on in-case of VMware vsphere deployments.
	if opts.Maintenance && opts.DeploymentType == vmware {
		if drivesHealing > 0 {
			healingLogIf(logger.SetReqInfo(ctx, reqInfo), fmt.Errorf("Total drives to be healed %d", drivesHealing))
		}
	}

	var usingDefaults bool
	if globalStorageClass.GetParityForSC(storageclass.STANDARD) < 0 {
		usingDefaults = true
	}

	var maximumWriteQuorum int
	for _, writeQuorum := range poolWriteQuorums {
		if maximumWriteQuorum == 0 {
			maximumWriteQuorum = writeQuorum
		}
		if writeQuorum > maximumWriteQuorum {
			maximumWriteQuorum = writeQuorum
		}
	}

	var maximumReadQuorum int
	for _, readQuorum := range poolReadQuorums {
		if maximumReadQuorum == 0 {
			maximumReadQuorum = readQuorum
		}
		if readQuorum > maximumReadQuorum {
			maximumReadQuorum = readQuorum
		}
	}

	result := HealthResult{
		Healthy:       true,
		HealthyRead:   true,
		WriteQuorum:   maximumWriteQuorum,
		ReadQuorum:    maximumReadQuorum,
		UsingDefaults: usingDefaults, // indicates if config was not initialized and we are using defaults on this node.
	}

	for poolIdx := range erasureSetUpCount {
		for setIdx := range erasureSetUpCount[poolIdx] {
			result.ESHealth = append(result.ESHealth, struct {
				Maintenance                  bool
				PoolID, SetID                int
				Healthy                      bool
				HealthyRead                  bool
				HealthyDrives, HealingDrives int
				ReadQuorum, WriteQuorum      int
			}{
				Maintenance:   opts.Maintenance,
				SetID:         setIdx,
				PoolID:        poolIdx,
				Healthy:       erasureSetUpCount[poolIdx][setIdx].online >= poolWriteQuorums[poolIdx],
				HealthyRead:   erasureSetUpCount[poolIdx][setIdx].online >= poolReadQuorums[poolIdx],
				HealthyDrives: erasureSetUpCount[poolIdx][setIdx].online,
				HealingDrives: erasureSetUpCount[poolIdx][setIdx].healing,
				ReadQuorum:    poolReadQuorums[poolIdx],
				WriteQuorum:   poolWriteQuorums[poolIdx],
			})

			healthy := erasureSetUpCount[poolIdx][setIdx].online >= poolWriteQuorums[poolIdx]
			if !healthy && !opts.NoLogging {
				storageLogIf(logger.SetReqInfo(ctx, reqInfo),
					fmt.Errorf("Write quorum could not be established on pool: %d, set: %d, expected write quorum: %d, drives-online: %d",
						poolIdx, setIdx, poolWriteQuorums[poolIdx], erasureSetUpCount[poolIdx][setIdx].online), logger.FatalKind)
			}
			result.Healthy = result.Healthy && healthy

			healthyRead := erasureSetUpCount[poolIdx][setIdx].online >= poolReadQuorums[poolIdx]
			if !healthyRead && !opts.NoLogging {
				storageLogIf(logger.SetReqInfo(ctx, reqInfo),
					fmt.Errorf("Read quorum could not be established on pool: %d, set: %d, expected read quorum: %d, drives-online: %d",
						poolIdx, setIdx, poolReadQuorums[poolIdx], erasureSetUpCount[poolIdx][setIdx].online))
			}
			result.HealthyRead = result.HealthyRead && healthyRead
		}
	}

	if opts.Maintenance {
		result.Healthy = result.Healthy && drivesHealing == 0
		result.HealthyRead = result.HealthyRead && drivesHealing == 0
		result.HealingDrives = drivesHealing
	}

	return result
}

// PutObjectMetadata - replace or add tags to an existing object
func (z *erasureServerPools) PutObjectMetadata(ctx context.Context, bucket, object string, opts ObjectOptions) (ObjectInfo, error) {
	if err := checkGetObjArgs(ctx, bucket, object); err != nil {
		return ObjectInfo{}, err
	}

	object = encodeDirObject(object)
	if z.SinglePool() {
		return z.serverPools[0].PutObjectMetadata(ctx, bucket, object, opts)
	}

	if !opts.NoLock {
		// Lock the object before updating metadata.
		lk := z.NewNSLock(bucket, object)
		lkctx, err := lk.GetLock(ctx, globalOperationTimeout)
		if err != nil {
			return ObjectInfo{}, err
		}
		ctx = lkctx.Context()
		defer lk.Unlock(lkctx)
	}

	return z.updatePoolMetadata(ctx, bucket, object, opts)
}

// PutObjectTags - replace or add tags to an existing object
func (z *erasureServerPools) PutObjectTags(ctx context.Context, bucket, object string, tags string, opts ObjectOptions) (ObjectInfo, error) {
	if err := checkGetObjArgs(ctx, bucket, object); err != nil {
		return ObjectInfo{}, err
	}

	object = encodeDirObject(object)
	if z.SinglePool() {
		return z.serverPools[0].PutObjectTags(ctx, bucket, object, tags, opts)
	}

	if !opts.NoLock {
		// Lock the object before updating tags.
		lk := z.NewNSLock(bucket, object)
		lkctx, err := lk.GetLock(ctx, globalOperationTimeout)
		if err != nil {
			return ObjectInfo{}, err
		}
		ctx = lkctx.Context()
		defer lk.Unlock(lkctx)
	}

	copies, err := z.metadataPoolInfos(ctx, bucket, object, opts)
	if err != nil {
		return ObjectInfo{}, err
	}
	// Check the logical tag revision once, before updating any of its copies.
	if opts.EvalMetadataFn != nil {
		current := mergedPoolObjectInfo(copies)
		if _, err := opts.EvalMetadataFn(&current, nil); err != nil {
			return ObjectInfo{}, err
		}
		opts.EvalMetadataFn = nil
	}

	// Ordinary reads and replication can return any owning pool. Persist one
	// revision beyond all copies, so the returned value and every pool agree.
	if stamp := opts.UserDefined[ReservedMetadataPrefixLower+TaggingTimestamp]; stamp != "" {
		for _, copy := range copies {
			stamp = monotonicMetadataTimestamp(stamp, copy.ObjInfo.UserDefined[ReservedMetadataPrefixLower+TaggingTimestamp])
		}
		opts.UserDefined = cloneMSS(opts.UserDefined)
		opts.UserDefined[ReservedMetadataPrefixLower+TaggingTimestamp] = stamp
	}
	opts.NoLock = true
	opts.VersionID = copies[0].ObjInfo.VersionID
	if opts.VersionID == "" {
		opts.VersionID = nullVersionID
	}
	var primary ObjectInfo
	for _, copy := range copies {
		oi, err := z.serverPools[copy.Index].PutObjectTags(ctx, bucket, object, tags, opts)
		if err != nil {
			return ObjectInfo{}, err
		}
		if copy.Index == copies[0].Index {
			primary = oi
		}
	}
	return primary, nil
}

// DeleteObjectTags - delete object tags from an existing object
func (z *erasureServerPools) DeleteObjectTags(ctx context.Context, bucket, object string, opts ObjectOptions) (ObjectInfo, error) {
	return z.PutObjectTags(ctx, bucket, object, "", opts)
}

// GetObjectTags - get object tags from an existing object
func (z *erasureServerPools) GetObjectTags(ctx context.Context, bucket, object string, opts ObjectOptions) (*tags.Tags, error) {
	if err := checkGetObjArgs(ctx, bucket, object); err != nil {
		return nil, err
	}

	object = encodeDirObject(object)
	if z.SinglePool() {
		return z.serverPools[0].GetObjectTags(ctx, bucket, object, opts)
	}

	oi, err := z.GetObjectInfo(ctx, bucket, object, opts)
	if err != nil {
		return nil, err
	}

	return tags.ParseObjectTags(oi.UserTags)
}

// TransitionObject - transition object content to target tier.
func (z *erasureServerPools) TransitionObject(ctx context.Context, bucket, object string, opts ObjectOptions) error {
	object = encodeDirObject(object)
	if z.SinglePool() {
		return z.serverPools[0].TransitionObject(ctx, bucket, object, opts)
	}

	if !opts.NoLock {
		// Acquire write lock before starting to transition the object.
		lk := z.NewNSLock(bucket, object)
		lkctx, err := lk.GetLock(ctx, globalDeleteOperationTimeout)
		if err != nil {
			return err
		}
		ctx = lkctx.Context()
		defer lk.Unlock(lkctx)
	}

	// Avoid transitioning an object from a pool being decommissioned.
	opts.SkipDecommissioned = true
	opts.NoLock = true
	idx, err := z.getPoolIdxExistingWithOpts(ctx, bucket, object, opts)
	if err != nil {
		return err
	}

	return z.serverPools[idx].TransitionObject(ctx, bucket, object, opts)
}

func (z *erasureServerPools) CheckAbandonedParts(ctx context.Context, bucket, object string, opts madmin.HealOpts) error {
	object = encodeDirObject(object)
	if z.SinglePool() {
		return z.serverPools[0].CheckAbandonedParts(ctx, bucket, object, opts)
	}
	// Several pools: remove abandoned data under the pools lock, which every
	// write of the object takes, as healObjectInPool does. The lock of one
	// pool's set would not exclude a write that has moved its data directory
	// in place but not yet published the metadata that references it, such
	// as a native restore's commit.
	if opts.Remove && !opts.DryRun && !opts.NoLock {
		lk := z.NewObjectNSLock(bucket, object)
		lkctx, err := lk.GetLock(ctx, globalOperationTimeout)
		if err != nil {
			return err
		}
		ctx = lkctx.Context()
		defer lk.Unlock(lkctx)
		opts.NoLock = true
	}
	errs := make([]error, len(z.serverPools))
	var wg sync.WaitGroup
	for idx, pool := range z.serverPools {
		if z.IsSuspended(idx) {
			continue
		}
		wg.Add(1)
		go func(idx int, pool *erasureSets) {
			defer wg.Done()
			err := pool.CheckAbandonedParts(ctx, bucket, object, opts)
			if err != nil && !isErrObjectNotFound(err) && !isErrVersionNotFound(err) {
				errs[idx] = err
			}
		}(idx, pool)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// DecomTieredObject - moves tiered object to another pool during decommissioning.
func (z *erasureServerPools) DecomTieredObject(ctx context.Context, bucket, object string, fi FileInfo, opts ObjectOptions) error {
	object = encodeDirObject(object)
	if z.SinglePool() {
		return fmt.Errorf("error decommissioning %s/%s", bucket, object)
	}
	if !opts.NoLock {
		ns := z.NewNSLock(bucket, object)
		lkctx, err := ns.GetLock(ctx, globalOperationTimeout)
		if err != nil {
			return err
		}
		ctx = lkctx.Context()
		defer ns.Unlock(lkctx)
		opts.NoLock = true
	}
	if opts.DataMovement {
		resolve, err := z.checkDataMovementCopies(ctx, bucket, object, opts)
		if err != nil {
			return err
		}

		// The walk predates the write lock. Read the addressed source version
		// again for its raw metadata, which ObjectInfo only exposes in part.
		readOpts := ObjectOptions{VersionID: normalizeVersionID(opts.VersionID), NoLock: true}
		set := z.serverPools[opts.SrcPoolIdx].getHashedSet(object)
		src, _, _, err := set.getObjectFileInfo(ctx, bucket, object, readOpts, false)
		if err != nil {
			return err
		}
		if !src.ModTime.Equal(opts.MTime) || !src.IsRemote() {
			// A restored version needs a fresh walk to move its local data.
			return PreConditionFailed{}
		}

		// An interrupted move may have left another copy with newer revisions.
		stored, err := resolve(ctx, bucket, object, readOpts)
		if err != nil {
			return err
		}
		fi = src
		fi.Metadata = cloneMSS(src.Metadata)
		opts.reconcileStoredObjectLock(fi.Metadata, &stored)
		reconcileStoredObjectTags(fi.Metadata, stored.UserTags, stored.UserDefined[ReservedMetadataPrefixLower+TaggingTimestamp])
		opts.UserDefined = fi.Metadata
	}
	idx, err := z.getPoolIdxNoLock(ctx, bucket, object, fi.Size)
	if err != nil {
		return err
	}

	if opts.DataMovement && idx == opts.SrcPoolIdx {
		return DataMovementOverwriteErr{
			Bucket:    bucket,
			Object:    object,
			VersionID: opts.VersionID,
			Err:       errDataMovementSrcDstPoolSame,
		}
	}

	return z.serverPools[idx].DecomTieredObject(ctx, bucket, object, fi, opts)
}
