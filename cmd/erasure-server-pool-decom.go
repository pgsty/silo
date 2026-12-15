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
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand"
	"net/http"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dustin/go-humanize"
	"github.com/google/uuid"
	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/bucket/lifecycle"
	"github.com/minio/minio/internal/logger"
	"github.com/pgsty/silo-pkg/v3/console"
	"github.com/pgsty/silo-pkg/v3/env"
	"github.com/pgsty/silo-pkg/v3/workers"
)

// A bounded checkpoint of successful copies awaiting source verification.
// It is exclusively for progress accounting and never authorizes deletion.
type decomCheckpoint struct {
	Object   string           `msg:"o"`
	Versions map[string]int64 `msg:"v"`
}

// PoolDecommissionInfo currently decommissioning information
type PoolDecommissionInfo struct {
	StartTime   time.Time `json:"startTime" msg:"st"`
	StartSize   int64     `json:"startSize" msg:"ss"`
	TotalSize   int64     `json:"totalSize" msg:"ts"`
	CurrentSize int64     `json:"currentSize" msg:"cs"`

	Complete bool `json:"complete" msg:"cmp"`
	Failed   bool `json:"failed" msg:"fl"`
	Canceled bool `json:"canceled" msg:"cnl"`

	// Internal information.
	QueuedBuckets         []string `json:"-" msg:"bkts"`
	DecommissionedBuckets []string `json:"-" msg:"dbkts"`

	// Last bucket/object decommissioned.
	Bucket string `json:"-" msg:"bkt"`
	// Captures prefix that is currently being
	// decommissioned inside the 'Bucket'
	Prefix string `json:"-" msg:"pfx"`
	Object string `json:"-" msg:"obj"`

	// Pending belongs to Bucket and excludes versions already counted.
	Pending []decomCheckpoint `json:"-" msg:"pending,omitempty"`

	// Verbose information
	ItemsDecommissioned     int64 `json:"objectsDecommissioned" msg:"id"`
	ItemsDecommissionFailed int64 `json:"objectsDecommissionedFailed" msg:"idf"`
	BytesDone               int64 `json:"bytesDecommissioned" msg:"bd"`
	BytesFailed             int64 `json:"bytesDecommissionedFailed" msg:"bf"`
}

// Clone make a copy of PoolDecommissionInfo
func (pd *PoolDecommissionInfo) Clone() *PoolDecommissionInfo {
	if pd == nil {
		return nil
	}
	clone := *pd
	clone.QueuedBuckets = slices.Clone(pd.QueuedBuckets)
	clone.DecommissionedBuckets = slices.Clone(pd.DecommissionedBuckets)
	clone.Pending = slices.Clone(pd.Pending)
	for i := range clone.Pending {
		clone.Pending[i].Versions = maps.Clone(pd.Pending[i].Versions)
	}
	return &clone
}

// bucketPop should be called when a bucket is done decommissioning.
// Adds the bucket to the list of decommissioned buckets and updates resume numbers.
func (pd *PoolDecommissionInfo) bucketPop(bucket string) bool {
	pd.DecommissionedBuckets = append(pd.DecommissionedBuckets, bucket)
	for i, b := range pd.QueuedBuckets {
		if b == bucket {
			// Bucket is done.
			pd.QueuedBuckets = append(pd.QueuedBuckets[:i], pd.QueuedBuckets[i+1:]...)
			// Clear tracker info.
			if pd.Bucket == bucket {
				pd.Bucket = "" // empty this out for next bucket
				pd.Prefix = "" // empty this out for the next bucket
				pd.Object = "" // empty this out for next object
			}
			return true
		}
	}
	return false
}

func (pd *PoolDecommissionInfo) isBucketDecommissioned(bucket string) bool {
	return pd != nil && slices.Contains(pd.DecommissionedBuckets, bucket)
}

func (pd *PoolDecommissionInfo) isRunning() bool {
	return pd != nil && !pd.Complete && !pd.Failed && !pd.Canceled
}

func (pd *PoolDecommissionInfo) bucketPush(bucket decomBucketInfo) {
	for _, b := range pd.QueuedBuckets {
		if pd.isBucketDecommissioned(b) {
			return
		}
		if b == bucket.String() {
			return
		}
	}
	pd.QueuedBuckets = append(pd.QueuedBuckets, bucket.String())
	pd.Bucket = bucket.Name
	pd.Prefix = bucket.Prefix
}

// PoolStatus captures current pool status
type PoolStatus struct {
	ID           int                   `json:"id" msg:"id"`
	CmdLine      string                `json:"cmdline" msg:"cl"`
	LastUpdate   time.Time             `json:"lastUpdate" msg:"lu"`
	Decommission *PoolDecommissionInfo `json:"decommissionInfo,omitempty" msg:"dec"`
}

// Clone returns a copy of PoolStatus
func (ps PoolStatus) Clone() PoolStatus {
	return PoolStatus{
		ID:           ps.ID,
		CmdLine:      ps.CmdLine,
		LastUpdate:   ps.LastUpdate,
		Decommission: ps.Decommission.Clone(),
	}
}

//go:generate msgp -file $GOFILE -unexported
type poolMeta struct {
	Version int          `msg:"v"`
	Pools   []PoolStatus `msg:"pls"`

	// Value should not be saved when we have not loaded anything yet.
	dontSave bool `msg:"-"`
}

// A decommission resumable tells us if decommission is worth
// resuming upon restart of a cluster.
func (p *poolMeta) returnResumablePools() []PoolStatus {
	var newPools []PoolStatus
	for _, pool := range p.Pools {
		if pool.Decommission == nil {
			continue
		}
		if pool.Decommission.Complete || pool.Decommission.Canceled {
			// Do not resume decommission upon startup for
			// - decommission complete
			// - decommission canceled
			continue
		} // In all other situations we need to resume
		newPools = append(newPools, pool)
	}
	return newPools
}

func (p *poolMeta) DecommissionComplete(idx int) bool {
	if p.Pools[idx].Decommission != nil &&
		!p.Pools[idx].Decommission.Complete &&
		!p.Pools[idx].Decommission.Canceled {
		p.Pools[idx].LastUpdate = UTCNow()
		p.Pools[idx].Decommission.Complete = true
		p.Pools[idx].Decommission.Failed = false
		p.Pools[idx].Decommission.Canceled = false
		return true
	}
	return false
}

func (p *poolMeta) DecommissionFailed(idx int) bool {
	if p.Pools[idx].Decommission != nil &&
		!p.Pools[idx].Decommission.Failed &&
		!p.Pools[idx].Decommission.Canceled {
		p.Pools[idx].LastUpdate = UTCNow()
		p.Pools[idx].Decommission.StartTime = time.Time{}
		p.Pools[idx].Decommission.Complete = false
		p.Pools[idx].Decommission.Failed = true
		p.Pools[idx].Decommission.Canceled = false
		return true
	}
	return false
}

func (p *poolMeta) DecommissionCancel(idx int) bool {
	if p.Pools[idx].Decommission != nil && !p.Pools[idx].Decommission.Canceled {
		p.Pools[idx].LastUpdate = UTCNow()
		p.Pools[idx].Decommission.StartTime = time.Time{}
		p.Pools[idx].Decommission.Complete = false
		p.Pools[idx].Decommission.Failed = false
		p.Pools[idx].Decommission.Canceled = true
		return true
	}
	return false
}

func (p poolMeta) isBucketDecommissioned(idx int, bucket string) bool {
	return p.Pools[idx].Decommission.isBucketDecommissioned(bucket)
}

func (p *poolMeta) BucketDone(idx int, bucket decomBucketInfo) bool {
	if p.Pools[idx].Decommission == nil {
		// Decommission not in progress.
		return false
	}
	return p.Pools[idx].Decommission.bucketPop(bucket.String())
}

func (p poolMeta) ResumeBucketObject(idx int) (bucket, object string) {
	if p.Pools[idx].Decommission != nil {
		bucket = p.Pools[idx].Decommission.Bucket
		object = p.Pools[idx].Decommission.Object
	}
	return bucket, object
}

func (p *poolMeta) TrackCurrentBucketObject(idx int, bucket string, object string) {
	if p.Pools[idx].Decommission == nil {
		// Decommission not in progress.
		return
	}
	p.Pools[idx].Decommission.Bucket = bucket
	p.Pools[idx].Decommission.Object = object
}

func (p *poolMeta) PendingBuckets(idx int) []decomBucketInfo {
	if p.Pools[idx].Decommission == nil {
		// Decommission not in progress.
		return nil
	}

	decomBuckets := make([]decomBucketInfo, len(p.Pools[idx].Decommission.QueuedBuckets))
	for i := range decomBuckets {
		bucket, prefix := path2BucketObject(p.Pools[idx].Decommission.QueuedBuckets[i])
		decomBuckets[i] = decomBucketInfo{
			Name:   bucket,
			Prefix: prefix,
		}
	}

	return decomBuckets
}

//msgp:ignore decomBucketInfo
type decomBucketInfo struct {
	Name   string
	Prefix string
}

func (db decomBucketInfo) String() string {
	return pathJoin(db.Name, db.Prefix)
}

func (db decomBucketInfo) isBucketMetadata() bool {
	return db.Name == minioMetaBucket && db.Prefix == bucketMetaPrefix
}

func (p *poolMeta) QueueBuckets(idx int, buckets []decomBucketInfo) {
	// add new queued buckets
	for _, bucket := range buckets {
		p.Pools[idx].Decommission.bucketPush(bucket)
	}
}

var (
	errDecommissionAlreadyRunning = errors.New("decommission is already in progress")
	errDecommissionComplete       = errors.New("decommission is complete, please remove the servers from command-line")
	errDecommissionNotStarted     = errors.New("decommission is not in progress")
	errDecommissionLastActivePool = errors.New("at least one pool must remain active during decommissioning")
)

func (p *poolMeta) Decommission(idx int, pi poolSpaceInfo) error {
	// Return an error when there is decommission on going - the user needs
	// to explicitly cancel it first in order to restart decommissioning again.
	if p.Pools[idx].Decommission.isRunning() {
		return errDecommissionAlreadyRunning
	}

	now := UTCNow()
	p.Pools[idx].LastUpdate = now
	p.Pools[idx].Decommission = &PoolDecommissionInfo{
		StartTime:   now,
		StartSize:   pi.Free,
		CurrentSize: pi.Free,
		TotalSize:   pi.Total,
	}
	return nil
}

func (p poolMeta) IsSuspended(idx int) bool {
	if idx >= len(p.Pools) {
		// We don't really know if the pool is suspended or not, since it doesn't exist.
		return false
	}
	return p.Pools[idx].Decommission != nil
}

func (p *poolMeta) validate(pools []*erasureSets) (bool, error) {
	type poolInfo struct {
		position     int
		completed    bool
		decomStarted bool // started but not finished yet
	}

	rememberedPools := make(map[string]poolInfo)
	for idx, pool := range p.Pools {
		complete := false
		decomStarted := false
		if pool.Decommission != nil {
			if pool.Decommission.Complete {
				complete = true
			}
			decomStarted = true
		}
		rememberedPools[pool.CmdLine] = poolInfo{
			position:     idx,
			completed:    complete,
			decomStarted: decomStarted,
		}
	}

	specifiedPools := make(map[string]int)
	for idx, pool := range pools {
		specifiedPools[pool.endpoints.CmdLine] = idx
	}

	var update bool
	// Check if specified pools need to be removed from decommissioned pool.
	for k := range specifiedPools {
		pi, ok := rememberedPools[k]
		if !ok {
			// we do not have the pool anymore that we previously remembered, since all
			// the CLI checks out we can allow updates since we are mostly adding a pool here.
			update = true
		}
		if ok && pi.completed {
			logger.LogIf(GlobalContext, "decommission", fmt.Errorf("pool(%s) = %s is decommissioned, please remove from server command line", humanize.Ordinal(pi.position+1), k))
		}
	}

	if len(specifiedPools) == len(rememberedPools) {
		for k, pi := range rememberedPools {
			pos, ok := specifiedPools[k]
			if ok && pos != pi.position {
				update = true // pool order is changing, its okay to allow it.
			}
		}
	}

	if !update {
		update = len(specifiedPools) != len(rememberedPools)
	}

	return update, nil
}

func (p *poolMeta) load(ctx context.Context, pool *erasureSets, pools []*erasureSets) error {
	data, err := readConfig(ctx, pool, poolMetaName)
	if err != nil {
		if errors.Is(err, errConfigNotFound) || isErrObjectNotFound(err) {
			return nil
		}
		return err
	}
	if len(data) == 0 {
		// Seems to be empty create a new poolMeta object.
		return nil
	}
	if len(data) <= 4 {
		return fmt.Errorf("poolMeta: no data")
	}
	// Read header
	switch binary.LittleEndian.Uint16(data[0:2]) {
	case poolMetaFormat:
	default:
		return fmt.Errorf("poolMeta: unknown format: %d", binary.LittleEndian.Uint16(data[0:2]))
	}
	switch binary.LittleEndian.Uint16(data[2:4]) {
	case poolMetaVersion:
	default:
		return fmt.Errorf("poolMeta: unknown version: %d", binary.LittleEndian.Uint16(data[2:4]))
	}

	// OK, parse data.
	if _, err = p.UnmarshalMsg(data[4:]); err != nil {
		return err
	}

	switch p.Version {
	case poolMetaVersionV1:
	default:
		return fmt.Errorf("unexpected pool meta version: %d", p.Version)
	}

	return nil
}

func (p *poolMeta) CountItem(idx int, size int64, failed bool) {
	pd := p.Pools[idx].Decommission
	if pd == nil {
		return
	}
	if failed {
		pd.ItemsDecommissionFailed++
		pd.BytesFailed += size
	} else {
		pd.ItemsDecommissioned++
		pd.BytesDone += size
	}
	p.Pools[idx].Decommission = pd
}

func (p poolMeta) save(ctx context.Context, pools []*erasureSets) error {
	if p.dontSave {
		return nil
	}
	data := make([]byte, 4, p.Msgsize()+4)

	// Initialize the header.
	binary.LittleEndian.PutUint16(data[0:2], poolMetaFormat)
	binary.LittleEndian.PutUint16(data[2:4], poolMetaVersion)

	buf, err := p.MarshalMsg(data)
	if err != nil {
		return err
	}

	// Saves on all pools to make sure decommissioning of first pool is allowed.
	for i, eset := range pools {
		if err = saveConfig(ctx, eset, poolMetaName, buf); err != nil {
			if !errors.Is(err, context.Canceled) {
				storageLogIf(ctx, fmt.Errorf("saving pool.bin for pool index %d failed with: %v", i, err))
			}
			return err
		}
	}
	return nil
}

const (
	poolMetaName      = "pool.bin"
	poolMetaLockName  = poolMetaName + ".lock"
	poolMetaFormat    = 1
	poolMetaVersionV1 = 1
	poolMetaVersion   = poolMetaVersionV1
)

// Init() initializes pools and saves additional information about them
// in 'pool.bin', this is eventually used for decommissioning the pool.
func (z *erasureServerPools) Init(ctx context.Context) error {
	// Load rebalance metadata if present
	if err := z.loadRebalanceMeta(ctx); err == nil {
		// Start rebalance routine if we can reload rebalance metadata.
		z.StartRebalance()
	}

	meta := poolMeta{}
	if err := meta.load(ctx, z.serverPools[0], z.serverPools); err != nil {
		return err
	}

	update, err := meta.validate(z.serverPools)
	if err != nil {
		return err
	}

	resumeRunning := meta.isDecommissionRunning()

	if !update {
		z.poolMetaMutex.Lock()
		z.poolMeta = meta
		z.poolMetaMutex.Unlock()
	} else {
		newMeta := newPoolMeta(z, meta)
		if err = newMeta.save(ctx, z.serverPools); err != nil {
			return err
		}
		z.poolMetaMutex.Lock()
		z.poolMeta = newMeta
		z.poolMetaMutex.Unlock()
	}

	pools := meta.returnResumablePools()
	poolIndices := make([]int, 0, len(pools))
	for _, pool := range pools {
		idx := globalEndpoints.GetPoolIdx(pool.CmdLine)
		if idx == -1 {
			return fmt.Errorf("unexpected state present for decommission status pool(%s) not found", pool.CmdLine)
		}
		poolIndices = append(poolIndices, idx)
	}

	if len(poolIndices) > 0 && globalEndpoints[poolIndices[0]].Endpoints[0].IsLocal {
		go func() {
			// Resume decommissioning of pools, but wait 3 minutes for cluster to stabilize.
			if err := sleepContext(ctx, 3*time.Minute); err != nil {
				return
			}
			r := rand.New(rand.NewSource(time.Now().UnixNano()))
			for {
				if err := z.Decommission(ctx, poolIndices...); err != nil {
					if errors.Is(err, errDecommissionAlreadyRunning) {
						// A conflict while retrying only failed pools belongs to
						// a new decommission started during the startup delay.
						if !resumeRunning {
							return
						}
						for _, idx := range poolIndices {
							z.doDecommissionInRoutine(ctx, idx)
						}
						return
					}
					if configRetriableErrors(err) {
						decomLogIf(ctx, fmt.Errorf("Unable to resume decommission of pools %v: %w: retrying..", pools, err))
						time.Sleep(time.Second + time.Duration(r.Float64()*float64(5*time.Second)))
						continue
					}
					decomLogIf(ctx, fmt.Errorf("Unable to resume decommission of pool %v: %w", pools, err))
					return
				}
			}
		}()
	}

	return nil
}

func newPoolMeta(z *erasureServerPools, prevMeta poolMeta) poolMeta {
	newMeta := poolMeta{} // to update write poolMeta fresh.
	// looks like new pool was added we need to update,
	// or this is a fresh installation (or an existing
	// installation with pool removed)
	newMeta.Version = poolMetaVersion
	for idx, pool := range z.serverPools {
		var skip bool
		for _, currentPool := range prevMeta.Pools {
			// Preserve any current pool status.
			if currentPool.CmdLine == pool.endpoints.CmdLine {
				currentPool.ID = idx
				newMeta.Pools = append(newMeta.Pools, currentPool)
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		newMeta.Pools = append(newMeta.Pools, PoolStatus{
			CmdLine:    pool.endpoints.CmdLine,
			ID:         idx,
			LastUpdate: UTCNow(),
		})
	}
	return newMeta
}

func (z *erasureServerPools) IsDecommissionRunning() bool {
	z.poolMetaMutex.RLock()
	defer z.poolMetaMutex.RUnlock()
	return z.poolMeta.isDecommissionRunning()
}

func (p poolMeta) isDecommissionRunning() bool {
	for _, pool := range p.Pools {
		if pool.Decommission.isRunning() {
			return true
		}
	}
	return false
}

func (z *erasureServerPools) decommissionObject(ctx context.Context, idx int, bucket string, gr *GetObjectReader) error {
	return z.moveObjectData(ctx, idx, bucket, gr, "decommissionObject", "DecomCopyData", auditLogDecom)
}

// versionsSorter sorts FileInfo slices by version.
//
//msgp:ignore versionsSorter
type versionsSorter []FileInfo

func (v versionsSorter) reverse() {
	sort.Slice(v, func(i, j int) bool {
		return v[i].ModTime.Before(v[j].ModTime)
	})
}

// isSetLocalCache identifies rebuildable objects written directly to a set.
// The scanner writes on every set. listAndSave selects a set by listing ID.
// Neither can be migrated or checked for absence by hashing its object path.
func isSetLocalCache(bucket, object string) bool {
	if bucket != minioMetaBucket {
		return false
	}
	name, ok := strings.CutPrefix(object, bucketMetaPrefix+SlashSeparator)
	if !ok {
		return false
	}
	b, leaf, nested := strings.Cut(name, SlashSeparator)
	if !nested {
		return strings.TrimSuffix(name, ".bkp") == dataUsageCacheName
	}
	if strings.TrimSuffix(leaf, ".bkp") == dataUsageCacheName {
		return !isReservedOrInvalidBucket(b, false)
	}
	rest, ok := strings.CutPrefix(leaf, metacachePrefix+SlashSeparator)
	if !ok || isReservedOrInvalidBucket(b, false) {
		return false
	}
	// Round-trip through the writer's format. Never exempt a whole prefix,
	// a nonstandard listing ID or a persistent key below a cache block.
	id, part, ok := strings.Cut(rest, SlashSeparator+"block-")
	if !ok {
		return false
	}
	u, err := uuid.Parse(id)
	if err != nil || u.Version() != 4 || u.Variant() != uuid.RFC4122 {
		return false
	}
	n, err := strconv.Atoi(strings.TrimSuffix(part, ".s2"))
	o := listPathOptions{Bucket: b, ID: u.String()}
	return err == nil && n >= 0 && o.objectPath(n) == object
}

func (set *erasureObjects) listObjectsToDecommission(ctx context.Context, bi decomBucketInfo, fn func(entry metaCacheEntry)) error {
	disks, _ := set.getOnlineDisksWithHealing(false)
	if len(disks) == 0 {
		return fmt.Errorf("no online drives found for set with endpoints %s", set.getEndpoints())
	}

	// However many we ask, versions must exist on ~50%
	listingQuorum := (set.setDriveCount + 1) / 2

	// How to resolve partial results.
	resolver := metadataResolutionParams{
		dirQuorum: listingQuorum, // make sure to capture all quorum ratios
		objQuorum: listingQuorum, // make sure to capture all quorum ratios
		bucket:    bi.Name,
	}

	err := listPathRaw(ctx, listPathRawOptions{
		disks:          disks,
		bucket:         bi.Name,
		path:           bi.Prefix,
		recursive:      true,
		skipSetCaches:  bi.isBucketMetadata(),
		forwardTo:      "",
		minDisks:       listingQuorum,
		reportNotFound: false,
		agreed:         fn,
		partial: func(entries metaCacheEntries, _ []error) {
			entry, ok := entries.resolve(&resolver)
			if ok {
				fn(*entry)
			}
		},
		finished: nil,
	})
	return err
}

// resumeDecommissionRetirement handles an interruption after removing the
// source shards but before publishing the source xl.meta change. A concurrent
// application delete is also reported as NotFound. Never authorize retirement
// on the basis of that error or a destination metadata lookup alone.
//
// Limit recovery to an unambiguous two-pool move of a single, immutable
// plain PUT. Leave other cases for the existing post-walk verification.
func (z *erasureServerPools) resumeDecommissionRetirement(ctx context.Context, source int, bucket string, version FileInfo) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(z.serverPools) != 2 || isMinioMetaBucketName(bucket) || normalizeVersionID(version.VersionID) == nullVersionID ||
		version.Size <= 0 || version.Deleted || version.IsRemote() || version.InlineData() || len(version.Parts) != 1 {
		return nil
	}
	object := encodeDirObject(version.Name)
	lock := z.NewNSLock(bucket, object)
	lkctx, err := lock.GetLock(ctx, globalOperationTimeout)
	if err != nil {
		return err
	}
	defer lock.Unlock(lkctx)
	ctx = lkctx.Context()
	if !z.IsSuspended(source) || z.IsSuspended(1-source) {
		return nil
	}

	// Use metadata-only reads to see the source version even though
	// ReadVersion with ReadData can return NotFound for a missing shard.
	src := z.serverPools[source].getHashedSet(object).getDisks()
	dst := z.serverPools[1-source].getHashedSet(object).getDisks()
	if len(src) == 0 || len(src) != len(dst) {
		return nil
	}
	vid := version.VersionID
	metas, errs := readAllFileInfo(ctx, src, "", bucket, object, vid, false, false)
	for i, fi := range metas {
		if errs[i] != nil || fi.VersionID != vid || fi.NumVersions != 1 || fi.InlineData() || !fi.ModTime.Equal(version.ModTime) {
			return nil
		}
	}
	ref, digests, err := healETagQuorum(metas[0], metas, errs)
	if err != nil {
		return nil
	}
	_, missing := readAllFileInfo(ctx, src, "", bucket, object, vid, true, false)
	if countErrs(missing, errFileNotFound) != len(src) {
		return nil
	}

	ok, err := z.verifyDecomDestination(ctx, source, bucket, object, dst, ref, digests, true)
	if !ok {
		return err
	}
	return z.retireMovedVersionsLocked(ctx, bucket, object, source, []FileInfo{ref}, nil)
}

// Verify the destination under the object lock using the original payload
// digests, not just an ETag copied into destination metadata.
func (z *erasureServerPools) verifyDecomDestination(ctx context.Context, source int, bucket, object string, dst []StorageAPI, ref FileInfo, digests []healDigest, inline bool) (bool, error) {
	// Only the inline flag and drive-local fields may differ. Verify the
	// destination bytes against the original ETag and any stored checksum.
	vid := ref.VersionID
	copies, errs := readAllFileInfo(ctx, dst, "", bucket, object, vid, true, false)
	want := healObjectIdentity(ref)
	want.Metadata = maps.Clone(want.Metadata)
	delete(want.Metadata, ReservedMetadataPrefixLower+"inline-data")
	for i, fi := range copies {
		if errs[i] != nil || (inline && (!fi.InlineData() || len(fi.Data) == 0)) || !fi.ModTime.Equal(ref.ModTime) ||
			fi.Erasure.Index != ref.Erasure.Distribution[i] {
			return false, nil
		}
		got := healObjectIdentity(fi)
		got.Metadata = maps.Clone(got.Metadata)
		delete(got.Metadata, ReservedMetadataPrefixLower+"inline-data")
		if !reflect.DeepEqual(got, want) {
			return false, nil
		}
	}
	gr, err := z.serverPools[1-source].GetObjectNInfo(ctx, bucket, object, nil, nil, ObjectOptions{
		VersionID: vid, NoLock: true, NoDecryption: true, NoAuditLog: true,
	})
	if err != nil {
		return false, err
	}
	defer gr.Close()
	writers := make([]io.Writer, len(digests))
	for i := range digests {
		writers[i] = digests[i].Hash
	}
	n, err := io.Copy(io.MultiWriter(writers...), gr)
	if err != nil {
		return false, err
	}
	if n != ref.Size {
		return false, errHealInconsistent
	}
	for _, d := range digests {
		if !bytes.Equal(d.Sum(nil), d.want) {
			return false, errHealInconsistent
		}
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return true, nil
}

// decommissionPool repeats the walk while persistent versions leave the
// source. A pass can miss a late child or one hidden by an older peer's walk.
func (z *erasureServerPools) decommissionPool(ctx context.Context, idx int, pool *erasureSets, bi decomBucketInfo) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		removed, err := z.decommissionPoolWalk(ctx, idx, pool, bi)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil || removed == 0 {
			return err
		}
	}
}

// decommissionPoolWalk walks bucket bi of pool idx once and returns the number
// of snapshot versions verified absent from every online source drive afterwards.
func (z *erasureServerPools) decommissionPoolWalk(ctx context.Context, idx int, pool *erasureSets, bi decomBucketInfo) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	ctx = logger.SetReqInfo(ctx, &logger.ReqInfo{})

	const envDecomWorkers = "_MINIO_DECOMMISSION_WORKERS"
	workerSize, err := env.GetInt(envDecomWorkers, len(pool.sets))
	if err != nil {
		decomLogIf(ctx, fmt.Errorf("invalid workers value err: %v, defaulting to %d", err, len(pool.sets)))
		workerSize = len(pool.sets)
	}

	// Each decom worker needs one List() goroutine/worker
	// add that many extra workers.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	batch := &decomBatch{z: z, source: idx, bucket: bi.Name, workers: max(1, workerSize), cancel: cancel}
	if err := z.resumeDecomProgress(ctx, idx); err != nil {
		return 0, err
	}
	workerSize = batch.workers + len(pool.sets)

	var removed atomic.Int64
	var verifyErr error
	var verifyOnce sync.Once

	wk, err := workers.New(workerSize)
	if err != nil {
		return 0, err
	}

	bpolicy, err := loadMigrationBucketPolicy(ctx, bi.Name)
	if err != nil {
		return 0, err
	}

	for setIdx, set := range pool.sets {
		decommissionEntry := func(entry metaCacheEntry) {
			defer wk.Give()
			if ctx.Err() != nil {
				return
			}

			fivs, err := entry.fileInfoVersions(bi.Name)
			if err != nil {
				return
			}

			// We need a reversed order for decommissioning,
			// to create the appropriate stack.
			versionsSorter(fivs.Versions).reverse()

			var candidates []FileInfo
			var expired []migrationExpiredVersion
			progress := decomCheckpoint{Object: entry.name, Versions: make(map[string]int64)}
			finished := make(map[string]func(int64, error))
			record := func(version FileInfo, failed bool, stop func(int64, error)) {
				if !failed {
					vid := normalizeVersionID(version.VersionID)
					progress.Versions[vid] = version.Size
					finished[vid] = stop
					candidates = append(candidates, version)
				} else if ctx.Err() == nil {
					z.poolMetaMutex.Lock()
					z.poolMeta.CountItem(idx, version.Size, true)
					z.poolMetaMutex.Unlock()
				}
			}
			// The key's history in all pools, read once for its versions.
			var history migrationHistory
			for _, version := range fivs.Versions {
				stopFn := globalDecommissionMetrics.log(decomMetricDecommissionObject, idx, bi.Name, version.Name, version.VersionID)
				// Apply lifecycle rules on the objects that are expired.
				if action := bpolicy.filterLifecycle(ctx, z, bi.Name, version.Name, version, &history, true); action.Delete() {
					if ilmDeletesVersionOnly(action) || (action.DeleteAll() && !version.IsRemote()) {
						candidates = append(candidates, version)
						expired = append(expired, migrationExpiredVersion{
							version:            version,
							event:              lifecycle.Event{Action: action},
							lifecycleUpdatedAt: bpolicy.lifecycleUpdatedAt,
							source:             lcEventSrc_Decom,
						})
					}
					stopFn(version.Size, errors.New("ILM expired object/version will be skipped"))
					continue
				}

				// Preserve every marker: older versions may live in another pool.
				versionID := normalizeVersionID(version.VersionID)

				var failure, ignore bool
				if version.Deleted {
					_, err := z.DeleteObject(ctx,
						bi.Name,
						version.Name,
						ObjectOptions{
							// Since we are preserving a delete marker, we have to make sure this is always true.
							// regardless of the current configuration of the bucket we must preserve all versions
							// on the pool being decommissioned.
							Versioned:          true,
							VersionID:          versionID,
							MTime:              version.ModTime,
							DeleteReplication:  version.ReplicationState,
							SrcPoolIdx:         idx,
							DataMovement:       true,
							DeleteMarker:       true, // make sure we create a delete marker
							SkipDecommissioned: true, // make sure we skip the decommissioned pool
							NoAuditLog:         true,
						})
					if isDataMovementSuperseded(err) {
						err = nil
					}
					if err != nil {
						// This can happen when rebalance stop races with ongoing rebalance workers.
						// These rebalance failures can be ignored.
						if isErrObjectNotFound(err) || isErrVersionNotFound(err) || isDataMovementOverWriteErr(err) {
							stopFn(0, nil)
							continue
						}
					}
					if err != nil {
						stopFn(version.Size, err)
						decomLogIf(ctx, err)
					}
					record(version, err != nil, stopFn)
					auditLogDecom(ctx, "DecomCopyDeleteMarker", bi.Name, version.Name, versionID, err)
					continue
				}

				// gr.Close() is ensured by decommissionObject().
				for range 3 {
					if version.IsRemote() {
						err := z.DecomTieredObject(ctx, bi.Name, version.Name, version, ObjectOptions{
							VersionID:    versionID,
							MTime:        version.ModTime,
							UserDefined:  version.Metadata,
							SrcPoolIdx:   idx,
							DataMovement: true,
						})
						if isDataMovementSuperseded(err) {
							err = nil
						}
						if isErrObjectNotFound(err) || isErrVersionNotFound(err) || isDataMovementOverWriteErr(err) {
							ignore = true
							stopFn(0, nil)
						}
						if !ignore && err != nil {
							stopFn(version.Size, err)
							failure = true
							decomLogIf(ctx, err)
						}
						break
					}
					gr, err := set.GetObjectNInfo(ctx,
						bi.Name,
						encodeDirObject(version.Name),
						nil,
						http.Header{},
						ObjectOptions{
							VersionID:    versionID,
							NoDecryption: true,
							NoLock:       true,
							NoAuditLog:   true,
						})
					if isErrObjectNotFound(err) || isErrVersionNotFound(err) {
						err = z.resumeDecommissionRetirement(ctx, idx, bi.Name, version)
						decomLogIf(ctx, err)
						ignore = true
						stopFn(0, err)
						break
					}
					if err != nil {
						failure = true
						decomLogIf(ctx, err)
						stopFn(version.Size, err)
						continue
					}
					if err = z.decommissionObject(ctx, idx, bi.Name, gr); err != nil && !isDataMovementSuperseded(err) {
						if isErrObjectNotFound(err) || isErrVersionNotFound(err) || isDataMovementOverWriteErr(err) {
							ignore = true
							stopFn(0, nil)
							break
						}
						stopFn(version.Size, err)
						failure = true
						decomLogIf(ctx, err)
						continue
					}
					failure = false
					break
				}
				if ignore {
					continue
				}
				record(version, failure, stopFn)
				if failure {
					break // break out on first error
				}
			}

			// Persist copied IDs in batches before retiring any source.
			// Keep all existing lifecycle, ownership and read-quorum checks.
			batch.add(ctx, len(entry.metadata), progress, func() (map[string]struct{}, error) {
				stopFn := globalDecommissionMetrics.log(decomMetricDecommissionRemoveObject, idx, bi.Name, entry.name)
				err := z.retireMovedVersions(ctx, bi.Name, entry.name, idx, candidates, expired)
				if err == nil {
					err = z.removeFreeVersions(ctx, bi.Name, entry.name, idx, fivs.FreeVersions)
				}
				absent := migrationVersionIDs(fivs.Versions)
				for _, fv := range fivs.FreeVersions {
					absent[normalizeVersionID(fv.VersionID)] = struct{}{}
				}
				n, countErr := z.checkMigrationAbsence(ctx, bi.Name, entry.name, idx, absent, false)
				removed.Add(int64(n))
				if countErr != nil && err == nil {
					err = countErr
				}
				stopFn(0, err)
				auditLogDecom(ctx, "DecomDeleteObject", bi.Name, entry.name, "", err)
				if err != nil {
					decomLogIf(ctx, err)
				}
				if countErr == nil {
					for id, done := range finished {
						if _, ok := absent[id]; ok {
							done(progress.Versions[id], nil)
						}
					}
				}
				return absent, countErr
			})
		}

		wk.Take()
		go func(setIdx int) {
			defer wk.Give()
			for !contextCanceled(ctx) {
				err := set.listObjectsToDecommission(ctx, bi,
					func(entry metaCacheEntry) {
						// Older peers can still send cache entries.
						if entry.isDir() || isSetLocalCache(bi.Name, entry.name) {
							return
						}
						// Copy checks, retirement and progress all use the hash set.
						// Never let a version found elsewhere act on that set's key.
						if want := pool.getHashedSetIndex(encodeDirObject(entry.name)); want != setIdx {
							verifyOnce.Do(func() {
								verifyErr = fmt.Errorf("cannot decommission %s/%s: found on set %d, expected set %d", bi.Name, entry.name, setIdx+1, want+1)
							})
							return
						}
						wk.Take()
						go decommissionEntry(entry)
					},
				)
				if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, errVolumeNotFound) {
					break
				}
				// Older peers can stop at the same corrupt cache on every
				// walk. Leave this prefix queued for retry after recovery.
				if bi.isBucketMetadata() {
					verifyOnce.Do(func() {
						verifyErr = fmt.Errorf("cannot list %s on set %d: %w", bi, setIdx+1, err)
					})
					return
				}
				setN := humanize.Ordinal(setIdx + 1)
				retryDur := time.Duration(rand.Float64() * float64(5*time.Second))
				decomLogOnceIf(ctx, fmt.Errorf("listing objects from %s set failed with %v, retrying in %v", setN, err, retryDur), "decom-listing-failed"+setN)
				select {
				case <-ctx.Done():
					return
				case <-time.After(retryDur):
				}
			}
		}(setIdx)
	}
	wk.Wait()
	if err := batch.flush(ctx); err != nil {
		return removed.Load(), err
	}
	if err := ctx.Err(); err != nil {
		return removed.Load(), err
	}
	return removed.Load(), verifyErr
}

//msgp:ignore decomMetrics
type decomMetrics struct{}

var globalDecommissionMetrics decomMetrics

//msgp:ignore decomMetric
//go:generate stringer -type=decomMetric -trimprefix=decomMetric $GOFILE
type decomMetric uint8

const (
	decomMetricDecommissionBucket decomMetric = iota
	decomMetricDecommissionObject
	decomMetricDecommissionRemoveObject
)

func decomTrace(d decomMetric, poolIdx int, startTime time.Time, duration time.Duration, path string, err error, sz int64) madmin.TraceInfo {
	var errStr string
	if err != nil {
		errStr = err.Error()
	}
	return madmin.TraceInfo{
		TraceType: madmin.TraceDecommission,
		Time:      startTime,
		NodeName:  globalLocalNodeName,
		FuncName:  fmt.Sprintf("decommission.%s (pool-id=%d)", d.String(), poolIdx),
		Duration:  duration,
		Path:      path,
		Error:     errStr,
		Bytes:     sz,
	}
}

func (m *decomMetrics) log(d decomMetric, poolIdx int, paths ...string) func(z int64, err error) {
	startTime := time.Now()
	return func(sz int64, err error) {
		duration := time.Since(startTime)
		if globalTrace.NumSubscribers(madmin.TraceDecommission) > 0 {
			globalTrace.Publish(decomTrace(d, poolIdx, startTime, duration, strings.Join(paths, " "), err, sz))
		}
	}
}

// decommissionInBackground decommissions the pending buckets of pool idx. A
// bucket that cannot be finished stays queued and does not stop the others:
// the first such error is returned after the last bucket, so the
// decommission fails and a retry resumes with what is left. A canceled
// context returns at once.
func (z *erasureServerPools) decommissionInBackground(ctx context.Context, idx int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	pool := z.serverPools[idx]
	z.poolMetaMutex.RLock()
	pending := z.poolMeta.PendingBuckets(idx)
	z.poolMetaMutex.RUnlock()

	var firstErr error
	failed := func(bucket decomBucketInfo, err error) {
		if firstErr == nil {
			firstErr = err
			return
		}
		// Only the first error is returned; log the others.
		decomLogIf(ctx, fmt.Errorf("decommission of bucket %s: %w", bucket, err))
	}
	for _, bucket := range pending {
		z.poolMetaMutex.RLock()
		if !z.poolMeta.IsSuspended(idx) {
			// The copied queue no longer belongs to a decommission.
			z.poolMetaMutex.RUnlock()
			return nil
		}
		isDecommissioned := z.poolMeta.isBucketDecommissioned(idx, bucket.String())
		z.poolMetaMutex.RUnlock()
		if isDecommissioned {
			if serverDebugLog {
				console.Debugln("decommission: already done, moving on", bucket)
			}

			z.poolMetaMutex.Lock()
			if z.poolMeta.BucketDone(idx, bucket) {
				// remove from pendingBuckets and persist.
				decomLogIf(ctx, z.poolMeta.save(ctx, z.serverPools))
			}
			z.poolMetaMutex.Unlock()
			continue
		}
		if serverDebugLog {
			console.Debugln("decommission: currently on bucket", bucket.Name)
		}
		stopFn := globalDecommissionMetrics.log(decomMetricDecommissionBucket, idx, bucket.Name)
		if err := z.decommissionPool(ctx, idx, pool, bucket); err != nil {
			stopFn(0, err)
			if contextCanceled(ctx) {
				return ctx.Err()
			}
			// Do not let another bucket take over the tracker while a
			// checkpoint from this one is still unverified.
			z.poolMetaMutex.RLock()
			pd := z.poolMeta.Pools[idx].Decommission
			unverified := pd != nil && len(pd.Pending) != 0
			z.poolMetaMutex.RUnlock()
			if unverified {
				return err
			}
			failed(bucket, err)
			continue
		}
		// Do not retire the bucket from the resumable queue until every
		// source version and free version is gone. In particular, an ILM
		// action queued during the walk may still be pending; marking the
		// bucket complete here would allow the source pool to be removed
		// before that action performs its logical and tier cleanup.
		if err := z.checkAfterDecomBucket(ctx, idx, bucket); err != nil {
			stopFn(0, err)
			if contextCanceled(ctx) {
				return ctx.Err()
			}
			failed(bucket, err)
			continue
		}
		stopFn(0, nil)

		z.poolMetaMutex.Lock()
		if z.poolMeta.BucketDone(idx, bucket) {
			decomLogIf(ctx, z.poolMeta.save(ctx, z.serverPools))
		}
		z.poolMetaMutex.Unlock()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return firstErr
}

// removeFreeVersions removes the free versions fvs of object from the pool
// idx being decommissioned, as the scanner removes free versions: first the
// remote object of each, then the free version. A free version is not moved.
// In another pool it would be a delete marker on top of the object, and once
// this pool is gone nothing would remove its remote object. A remote object
// that is already gone is not an error.
func (z *erasureServerPools) removeFreeVersions(ctx context.Context, bucket, object string, idx int, fvs []FileInfo) error {
	if len(fvs) == 0 {
		return nil
	}
	for _, fv := range fvs {
		err := z.deleteTierTuple(ctx, bucket, object, tierRemoteTuple{
			Tier:      fv.TransitionTier,
			Object:    fv.TransitionedObjName,
			VersionID: fv.TransitionVersionID,
		})
		if errors.Is(err, errTierNotFound) {
			// The free version is the only record of its remote object. It
			// stays until the tier can be reached again.
			return fmt.Errorf("unable to remove the free version %s of %s/%s: its remote object %s is in tier %s, which is not configured; "+
				"configure tier %s again under the same name so that the remote object and the free version can be removed: %w",
				fv.VersionID, bucket, object, fv.TransitionedObjName, fv.TransitionTier, fv.TransitionTier, err)
		}
		if err != nil && !isErrObjectNotFound(err) && !isErrVersionNotFound(err) {
			return fmt.Errorf("unable to remove the remote object %s of a free version of %s/%s from tier %s: %w",
				fv.TransitionedObjName, bucket, object, fv.TransitionTier, err)
		}
	}
	return nil
}

// checkAfterDecomBucket verifies that no persistent objects remain on the
// online source drives before removing a bucket from the queue. ILM decisions
// are deliberately not treated as an exemption: an expired version remains
// until the expiry path has performed its logical delete, replication, and
// tier cleanup.
func (z *erasureServerPools) checkAfterDecomBucket(ctx context.Context, idx int, bi decomBucketInfo) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, set := range z.serverPools[idx].sets {
		disks := set.getDisks()
		if len(disks) == 0 {
			return toObjectErr(errErasureReadQuorum, bi.Name)
		}
		readQuorum := set.migrationReadQuorum(len(disks))
		onlineCount := 0
		for _, disk := range disks {
			if disk == nil {
				continue
			}
			// Quorum listings omit minority versions, and WalkDir can skip
			// unreadable metadata. Inspect physical directory entries instead:
			// even a corrupt or truncated xl.meta must keep this pool queued.
			pending := []string{bi.Prefix}
			diskOffline := false
			for len(pending) > 0 {
				if err := ctx.Err(); err != nil {
					return err
				}
				dir := pending[len(pending)-1]
				pending = pending[:len(pending)-1]
				entries, err := disk.ListDir(ctx, "", bi.Name, dir, -1)
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if errors.Is(err, errFileNotFound) || errors.Is(err, errVolumeNotFound) {
					continue // A concurrent deletion can remove the directory.
				}
				if errors.Is(err, errDiskNotFound) {
					diskOffline = true
					break
				}
				if err != nil {
					return err
				}
				for _, entry := range entries {
					name := pathJoin(dir, entry)
					if entry == xlStorageFormatFile || entry == xlStorageFormatFileV1 {
						// Exempt only the cache's own metadata, never its descendants.
						if isSetLocalCache(bi.Name, strings.TrimSuffix(dir, SlashSeparator)) {
							continue
						}
						return fmt.Errorf("object metadata %s remains in bucket %s after decommissioning", name, bi.Name)
					}
					if strings.HasSuffix(entry, SlashSeparator) {
						pending = append(pending, name)
					}
				}
			}
			if diskOffline {
				continue
			}
			onlineCount++
		}
		if onlineCount < readQuorum {
			return toObjectErr(errErasureReadQuorum, bi.Name)
		}
	}
	return ctx.Err()
}

func (z *erasureServerPools) checkAfterDecom(ctx context.Context, idx int) error {
	buckets, err := z.getBucketsToDecommission(ctx)
	if err != nil {
		return err
	}
	for _, bi := range buckets {
		if err := z.checkAfterDecomBucket(ctx, idx, bi); err != nil {
			return err
		}
	}
	return nil
}

func (z *erasureServerPools) doDecommissionInRoutine(ctx context.Context, idx int) {
	dctx, cancel := context.WithCancel(GlobalContext)
	defer cancel()
	z.poolMetaMutex.Lock()
	z.decommissionCancelers[idx] = cancel
	z.poolMetaMutex.Unlock()

	// Generate an empty request info so it can be directly modified later by audit
	dctx = logger.SetReqInfo(dctx, &logger.ReqInfo{})

	if err := z.decommissionInBackground(dctx, idx); err != nil {
		if dctx.Err() != nil {
			// Shutdown leaves the last durable checkpoint resumable.
			// Administrative cancellation has already saved its decision.
			return
		}
		decomLogIf(GlobalContext, err)
		decomLogIf(GlobalContext, z.DecommissionFailed(dctx, idx))
		return
	}

	z.poolMetaMutex.RLock()
	pd := z.poolMeta.Pools[idx].Decommission
	if pd == nil {
		// A peer reload removed the record. There is nothing to finalize.
		z.poolMetaMutex.RUnlock()
		return
	}
	failed := pd.ItemsDecommissionFailed > 0 || contextCanceled(dctx)
	poolCmdLine := z.poolMeta.Pools[idx].CmdLine
	z.poolMetaMutex.RUnlock()

	if !failed {
		decomLogEvent(dctx, "Decommissioning complete for pool '%s', verifying for any pending objects", poolCmdLine)
		err := z.checkAfterDecom(dctx, idx)
		if err != nil {
			decomLogIf(ctx, err)
			failed = true
		}
	}

	if failed {
		// Decommission failed indicate as such.
		decomLogIf(GlobalContext, z.DecommissionFailed(dctx, idx))
	} else {
		// Complete the decommission..
		decomLogIf(GlobalContext, z.CompleteDecommission(dctx, idx))
	}
}

func (z *erasureServerPools) IsSuspended(idx int) bool {
	z.poolMetaMutex.RLock()
	defer z.poolMetaMutex.RUnlock()
	return z.poolMeta.IsSuspended(idx)
}

// Decommission - start decommission session.
func (z *erasureServerPools) Decommission(ctx context.Context, indices ...int) error {
	if len(indices) == 0 {
		return errInvalidArgument
	}

	if z.SinglePool() {
		return errInvalidArgument
	}

	// Make pool unwritable before decommissioning.
	if err := z.StartDecommission(ctx, indices...); err != nil {
		return err
	}

	go func() {
		for _, idx := range indices {
			// decommission all pools serially one after
			// the other.
			z.doDecommissionInRoutine(ctx, idx)
		}
	}()

	// Successfully started decommissioning.
	return nil
}

type decomError struct {
	Err string
}

func (d decomError) Error() string {
	return d.Err
}

type poolSpaceInfo struct {
	Free  int64
	Total int64
	Used  int64
}

func (z *erasureServerPools) getDecommissionPoolSpaceInfo(idx int) (pi poolSpaceInfo, err error) {
	if idx < 0 {
		return pi, errInvalidArgument
	}
	if idx+1 > len(z.serverPools) {
		return pi, errInvalidArgument
	}

	info := z.serverPools[idx].StorageInfo(context.Background())
	info.Backend = z.BackendInfo()

	usableTotal := int64(GetTotalUsableCapacity(info.Disks, info))
	usableFree := int64(GetTotalUsableCapacityFree(info.Disks, info))
	return poolSpaceInfo{
		Total: usableTotal,
		Free:  usableFree,
		Used:  usableTotal - usableFree,
	}, nil
}

func (z *erasureServerPools) Status(ctx context.Context, idx int) (PoolStatus, error) {
	if idx < 0 {
		return PoolStatus{}, errInvalidArgument
	}

	pi, err := z.getDecommissionPoolSpaceInfo(idx)
	if err != nil {
		return PoolStatus{}, err
	}

	z.poolMetaMutex.RLock()
	defer z.poolMetaMutex.RUnlock()

	poolInfo := z.poolMeta.Pools[idx].Clone()
	if poolInfo.Decommission != nil {
		poolInfo.Decommission.TotalSize = pi.Total
		poolInfo.Decommission.CurrentSize = pi.Free
	} else {
		poolInfo.Decommission = &PoolDecommissionInfo{
			TotalSize:   pi.Total,
			CurrentSize: pi.Free,
		}
	}
	return poolInfo, nil
}

func (z *erasureServerPools) ReloadPoolMeta(ctx context.Context) error {
	z.poolMetaMutex.Lock()
	defer z.poolMetaMutex.Unlock()
	return z.reloadPoolMetaLocked(ctx)
}

// Hold poolMetaMutex across both the read and the installation so a delayed
// reload cannot replace a start saved locally in between.
func (z *erasureServerPools) reloadPoolMetaLocked(ctx context.Context) error {
	var meta poolMeta
	if err := meta.load(ctx, z.serverPools[0], z.serverPools); err != nil {
		return err
	}
	if len(meta.Pools) == 0 {
		// Keep the initialized metadata when there is no snapshot yet.
		return nil
	}
	if !slices.EqualFunc(meta.Pools, z.serverPools, func(p PoolStatus, s *erasureSets) bool {
		return p.CmdLine == s.endpoints.CmdLine
	}) {
		return errors.New("pool metadata does not match the configured pools")
	}
	z.poolMeta = meta
	return nil
}

func (z *erasureServerPools) DecommissionCancel(ctx context.Context, idx int) (err error) {
	if idx < 0 {
		return errInvalidArgument
	}

	if z.SinglePool() {
		return errInvalidArgument
	}

	z.poolMetaMutex.Lock()
	defer z.poolMetaMutex.Unlock()

	fn := z.decommissionCancelers[idx]
	if fn == nil {
		// canceling a decommission before it started return an error.
		return errDecommissionNotStarted
	}

	defer fn() // cancel any active thread.

	if z.poolMeta.DecommissionCancel(idx) {
		if err = z.poolMeta.save(ctx, z.serverPools); err != nil {
			return err
		}
		globalNotificationSys.ReloadPoolMeta(ctx)
	}

	return nil
}

func (z *erasureServerPools) DecommissionFailed(ctx context.Context, idx int) (err error) {
	if idx < 0 {
		return errInvalidArgument
	}

	if z.SinglePool() {
		return errInvalidArgument
	}

	z.poolMetaMutex.Lock()
	defer z.poolMetaMutex.Unlock()

	if z.poolMeta.DecommissionFailed(idx) {
		if fn := z.decommissionCancelers[idx]; fn != nil {
			defer fn()
		} // cancel any active thread.

		if err = z.poolMeta.save(ctx, z.serverPools); err != nil {
			return err
		}
		globalNotificationSys.ReloadPoolMeta(ctx)
	}
	return nil
}

func (z *erasureServerPools) CompleteDecommission(ctx context.Context, idx int) (err error) {
	if idx < 0 {
		return errInvalidArgument
	}

	if z.SinglePool() {
		return errInvalidArgument
	}

	z.poolMetaMutex.Lock()
	defer z.poolMetaMutex.Unlock()

	if z.poolMeta.DecommissionComplete(idx) {
		if fn := z.decommissionCancelers[idx]; fn != nil {
			defer fn()
		} // cancel any active thread.

		if err = z.poolMeta.save(ctx, z.serverPools); err != nil {
			return err
		}
		globalNotificationSys.ReloadPoolMeta(ctx)
	}
	return nil
}

func (z *erasureServerPools) getBucketsToDecommission(ctx context.Context) ([]decomBucketInfo, error) {
	buckets, err := z.ListBuckets(ctx, BucketOptions{})
	if err != nil {
		return nil, err
	}

	decomBuckets := make([]decomBucketInfo, len(buckets))
	for i := range buckets {
		decomBuckets[i] = decomBucketInfo{
			Name: buckets[i].Name,
		}
	}

	// Buckets data are dispersed in multiple zones/sets, make
	// sure to decommission the necessary metadata.
	decomMetaBuckets := []decomBucketInfo{
		{
			Name:   minioMetaBucket,
			Prefix: minioConfigPrefix,
		},
		{
			Name:   minioMetaBucket,
			Prefix: bucketMetaPrefix,
		},
	}

	return append(decomMetaBuckets, decomBuckets...), nil
}

func (z *erasureServerPools) StartDecommission(ctx context.Context, indices ...int) (err error) {
	if len(indices) == 0 {
		return errInvalidArgument
	}

	if z.SinglePool() {
		return errInvalidArgument
	}

	decomBuckets, err := z.getBucketsToDecommission(ctx)
	if err != nil {
		return err
	}

	for _, bucket := range decomBuckets {
		z.HealBucket(ctx, bucket.Name, madmin.HealOpts{})
	}

	// Create .minio.sys/config, .minio.sys/buckets paths if missing,
	// this code is present to avoid any missing meta buckets on other
	// pools.
	for _, metaBucket := range []string{
		pathJoin(minioMetaBucket, minioConfigPrefix),
		pathJoin(minioMetaBucket, bucketMetaPrefix),
	} {
		var bucketExists BucketExists
		if err = z.MakeBucket(ctx, metaBucket, MakeBucketOptions{}); err != nil {
			if !errors.As(err, &bucketExists) {
				return err
			}
		}
	}

	// Starts for different pools can run on different nodes. Serialize the
	// read and write of the full snapshot using a separate namespace lock,
	// since load and save take their own locks on pool.bin.
	lock := z.NewNSLock(minioMetaBucket, poolMetaLockName)
	lkctx, err := lock.GetLock(ctx, globalOperationTimeout)
	if err != nil {
		return err
	}
	defer lock.Unlock(lkctx)
	ctx = lkctx.Context()

	if err := z.saveDecommissionStart(ctx, indices, decomBuckets); err != nil {
		return err
	}
	// Peers may need our metadata mutex for a reciprocal reload.
	globalNotificationSys.ReloadPoolMeta(ctx)
	return nil
}

func (z *erasureServerPools) saveDecommissionStart(ctx context.Context, indices []int, decomBuckets []decomBucketInfo) error {
	z.poolMetaMutex.Lock()
	defer z.poolMetaMutex.Unlock()

	// Local progress may be newer than the last checkpoint.
	if z.poolMeta.isDecommissionRunning() {
		return errDecommissionAlreadyRunning
	}
	if err := z.reloadPoolMetaLocked(ctx); err != nil {
		return err
	}
	if z.poolMeta.isDecommissionRunning() {
		return errDecommissionAlreadyRunning
	}

	// Check the entire batch before suspending any pool. Canceled and failed
	// decommissions leave their pools suspended, even when resumed later.
	var active, selected int
	for idx := range z.serverPools {
		if z.poolMeta.IsSuspended(idx) {
			continue
		}
		active++
		if slices.Contains(indices, idx) {
			selected++
		}
	}
	if active > 0 && selected == active {
		return errDecommissionLastActivePool
	}

	// Stage the whole batch so a rejected start cannot leave a running
	// record in memory. Decommission replaces each selected record.
	next := z.poolMeta
	next.Pools = slices.Clone(next.Pools)
	for _, idx := range indices {
		pi, err := z.getDecommissionPoolSpaceInfo(idx)
		if err != nil {
			return err
		}

		if err = next.Decommission(idx, pi); err != nil {
			return err
		}
		next.QueueBuckets(idx, decomBuckets)
	}

	if err := next.save(ctx, z.serverPools); err != nil {
		return err
	}
	z.poolMeta = next
	return nil
}

func auditLogDecom(ctx context.Context, apiName, bucket, object, versionID string, err error) {
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	auditLogInternal(ctx, AuditLogOptions{
		Event:     "decommission",
		APIName:   apiName,
		Bucket:    bucket,
		Object:    object,
		VersionID: versionID,
		Error:     errStr,
	})
}
