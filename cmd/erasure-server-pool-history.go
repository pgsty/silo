// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/minio/minio/internal/bucket/lifecycle"
	objectlock "github.com/minio/minio/internal/bucket/object/lock"
	"github.com/minio/minio/internal/bucket/replication"
)

// driveRawMeta holds the raw xl.meta read and decoded xlMetaV2 for one drive
// captured in a single setDriveSnapshot sweep, retaining the exact StorageAPI
// handle that was read.
type driveRawMeta struct {
	disk    StorageAPI
	raw     RawFileInfo
	readErr error
	xl      xlMetaV2
	loadErr error
	hasMeta bool
}

// setDriveSnapshot is one per-drive metadata sweep of an erasure set. Callers
// derive authoritative history, strict all-drive checks, and restore
// generations from the same snapshot without re-reading drives.
type setDriveSnapshot struct {
	er     *erasureObjects
	bucket string
	object string
	drives []driveRawMeta
	ctxErr error
}

// readDriveSnapshot reads xl.meta across every drive of er in parallel,
// cloning the drive handles so subsequent drive-targeted operations (such as
// delete-all purge or tier free-record cleanup) act on the exact drives read.
func (er *erasureObjects) readDriveSnapshot(ctx context.Context, bucket, object string, readData bool) setDriveSnapshot {
	disks := slices.Clone(er.getDisks())
	snap := setDriveSnapshot{
		er:     er,
		bucket: bucket,
		object: object,
		drives: make([]driveRawMeta, len(disks)),
	}
	if len(disks) == 0 {
		snap.ctxErr = ctx.Err()
		return snap
	}
	raws, errs := readAllRawFileInfo(ctx, disks, bucket, object, readData)
	snap.ctxErr = ctx.Err()
	for i := range disks {
		d := driveRawMeta{
			disk:    disks[i],
			raw:     raws[i],
			readErr: errs[i],
		}
		if errs[i] == nil {
			if err := d.xl.LoadOrConvert(raws[i].Buf); err != nil {
				d.loadErr = err
			} else {
				d.hasMeta = true
			}
		}
		snap.drives[i] = d
	}
	return snap
}

func (s setDriveSnapshot) disks() []StorageAPI {
	out := make([]StorageAPI, len(s.drives))
	for i, d := range s.drives {
		out[i] = d.disk
	}
	return out
}

// multiPoolSnapshot holds one concurrent setDriveSnapshot per pool.
type multiPoolSnapshot struct {
	z      *erasureServerPools
	bucket string
	object string
	pools  []setDriveSnapshot
}

func (z *erasureServerPools) readMultiPoolSnapshot(ctx context.Context, bucket, object string) multiPoolSnapshot {
	snap := multiPoolSnapshot{
		z:      z,
		bucket: bucket,
		object: object,
	}
	if z == nil || len(z.serverPools) == 0 {
		return snap
	}
	snap.pools = make([]setDriveSnapshot, len(z.serverPools))
	if len(z.serverPools) == 1 {
		snap.pools[0] = z.serverPools[0].getHashedSet(object).readDriveSnapshot(ctx, bucket, object, false)
		return snap
	}
	var wg sync.WaitGroup
	for i, pool := range z.serverPools {
		wg.Add(1)
		go func(i int, set *erasureObjects) {
			defer wg.Done()
			snap.pools[i] = set.readDriveSnapshot(ctx, bucket, object, false)
		}(i, pool.getHashedSet(object))
	}
	wg.Wait()
	return snap
}

// undecodableHistory is the refusal of authoritativeVersions when too many
// drives could not be read and some metadata did not decode. It wraps the read
// quorum error and carries the version IDs that decoded drives show so a purge
// can queue heals before refusing.
type undecodableHistory struct {
	ids []string
	err error
}

func (e undecodableHistory) Error() string {
	return e.err.Error() + ": the metadata of a drive did not decode"
}

func (e undecodableHistory) Unwrap() error { return e.err }

// shallowVersionIDs returns the IDs of non-free versions in metas, each once,
// using nullVersionID for the null version.
func shallowVersionIDs(metas [][]xlMetaV2ShallowVersion) []string {
	var ids []string
	seen := make(map[[16]byte]bool)
	for _, versions := range metas {
		for _, ver := range versions {
			id := ver.header.VersionID
			if ver.header.FreeVersion() || seen[id] {
				continue
			}
			seen[id] = true
			if id == [16]byte{} {
				ids = append(ids, nullVersionID)
			} else {
				ids = append(ids, uuid.UUID(id).String())
			}
		}
	}
	return ids
}

// revisionKey identifies a revision of a version: its normalized header and a
// strong SHA-256 digest of its metadata.
type revisionKey struct {
	header xlMetaV2VersionHeader
	digest [sha256.Size]byte
}

// versionRevision returns the canonical revision of ver, excluding per-drive
// fields (erasure index, empty part lists, and legacy release/shard checksums)
// and normalizing legacy headers and the time-derived UsesDataDir flag.
func versionRevision(ver xlMetaV2ShallowVersion, metaV uint8) revisionKey {
	h := sha256.New()
	writeUint := func(n int) {
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], uint64(n))
		h.Write(b[:])
	}
	writeField := func(b []byte) {
		writeUint(len(b))
		h.Write(b)
	}
	section := func(name string, entries int) {
		writeField([]byte(name))
		writeUint(entries)
	}
	writeStrings := func(name string, m map[string]string) {
		section(name, len(m))
		for _, k := range slices.Sorted(maps.Keys(m)) {
			writeField([]byte(k))
			writeField([]byte(m[k]))
		}
	}
	writeBytes := func(name string, m map[string][]byte) {
		section(name, len(m))
		for _, k := range slices.Sorted(maps.Keys(m)) {
			writeField([]byte(k))
			writeField(m[k])
		}
	}
	key := revisionKey{header: ver.header}
	var v xlMetaV2Version
	if _, err := v.unmarshalV(metaV, ver.meta); err == nil {
		var (
			bts []byte
			err error = errFileCorrupt
		)
		section("type", 1)
		writeField([]byte{byte(v.Type)})
		switch {
		case v.Type == ObjectType && v.ObjectV2 != nil:
			c := *v.ObjectV2
			c.ErasureIndex = 0
			if !slices.ContainsFunc(c.PartETags, func(tag string) bool { return tag != "" }) {
				c.PartETags = nil
			}
			if len(c.PartActualSizes) == 0 {
				c.PartActualSizes = nil
			}
			writeStrings("user", c.MetaUser)
			writeBytes("sys", c.MetaSys)
			c.MetaUser, c.MetaSys = nil, nil
			bts, err = c.MarshalMsg(nil)
		case v.Type == DeleteType && v.DeleteMarker != nil:
			c := *v.DeleteMarker
			writeBytes("sys", c.MetaSys)
			c.MetaSys = nil
			bts, err = c.MarshalMsg(nil)
		case v.Type == LegacyType && v.ObjectV1 != nil:
			c := *v.ObjectV1
			c.Erasure.Index = 0
			c.Erasure.Checksums = nil
			c.Minio.Release = ""
			writeStrings("meta", c.Meta)
			c.Meta = nil
			section("parts", len(c.Parts))
			c.Parts = slices.Clone(c.Parts)
			for i := range c.Parts {
				writeStrings("part-checksums", c.Parts[i].Checksums)
				c.Parts[i].Checksums = nil
			}
			bts, err = c.MarshalMsg(nil)
		}
		if err == nil {
			section("fields", 1)
			writeField(bts)
			h.Sum(key.digest[:0])
			switch v.Type {
			case LegacyType:
				copy(key.header.Signature[:], key.digest[:])
			case ObjectType:
				key.header.Signature = v.ObjectV2.Signature()
				key.header.EcN, key.header.EcM = uint8(v.ObjectV2.ErasureN), uint8(v.ObjectV2.ErasureM)
				key.header.Flags &^= xlFlagUsesDataDir
			}
			return key
		}
		h.Reset()
	}
	section("raw", 1)
	writeField(ver.meta)
	h.Sum(key.digest[:0])
	return key
}

// fileInfoReadQuorum returns the read quorum for fi on a set of diskCount
// drives (matching objectQuorumFromMeta when all drives hold fi), or
// diskCount+1 when fi is invalid.
func fileInfoReadQuorum(fi FileInfo, diskCount, defaultParity int) int {
	if diskCount <= 0 {
		return 1
	}
	if defaultParity == 0 {
		return diskCount
	}
	if !fi.IsValid() {
		return diskCount + 1
	}
	var parity int
	switch {
	case fi.Deleted || fi.Size == 0:
		parity = diskCount / 2
	case fi.TransitionStatus == lifecycle.TransitionComplete:
		parity = max(diskCount-(diskCount/2+1), fi.Erasure.ParityBlocks)
	default:
		parity = fi.Erasure.ParityBlocks
	}
	if parity < 0 {
		return diskCount + 1
	}
	return diskCount - parity
}

// shallowVersionReadQuorum decodes ver and computes its read quorum without
// allocating per-drive slices.
func shallowVersionReadQuorum(ver xlMetaV2ShallowVersion, metaV uint8, bucket, object string, diskCount, defaultParity int) int {
	var v xlMetaV2Version
	if _, err := v.unmarshalV(metaV, ver.meta); err != nil {
		return diskCount + 1
	}
	fi, err := v.ToFileInfo(bucket, object, false)
	if err != nil {
		return diskCount + 1
	}
	return fileInfoReadQuorum(fi, diskCount, defaultParity)
}

// authoritativeHistory merges metas newest first when every non-free version
// has a revision held by at least majority drives and its readQuorum.
func authoritativeHistory(ctx context.Context, metas [][]xlMetaV2ShallowVersion, metaVs []uint8, metaV uint8, majority int, readQuorum func(xlMetaV2ShallowVersion, uint8) int) ([]xlMetaV2ShallowVersion, error) {
	type revision struct {
		ver   xlMetaV2ShallowVersion
		metaV uint8
		count int
	}
	keys := make([][]revisionKey, len(metas))
	revisions := make(map[[16]byte]map[revisionKey]*revision)
	live := make(map[[16]byte]bool)
	for i, versions := range metas {
		keys[i] = make([]revisionKey, len(versions))
		seen := make(map[[16]byte]bool, len(versions))
		for j, ver := range versions {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			id := ver.header.VersionID
			if !ver.header.FreeVersion() {
				live[id] = true
			}
			if seen[id] {
				continue
			}
			seen[id] = true
			key := versionRevision(ver, metaVs[i])
			keys[i][j] = key
			if revisions[id] == nil {
				revisions[id] = make(map[revisionKey]*revision)
			}
			r := revisions[id][key]
			if r == nil {
				r = &revision{ver: ver, metaV: metaVs[i]}
				revisions[id][key] = r
			}
			r.count++
		}
	}
	accepted := make(map[[16]byte]revisionKey, len(live))
	for id := range live {
		var best *revision
		var bestKey revisionKey
		for key, r := range revisions[id] {
			if !key.header.FreeVersion() && (best == nil || r.count > best.count) {
				best, bestKey = r, key
			}
		}
		if best == nil || best.count < majority || best.count < readQuorum(best.ver, best.metaV) {
			return nil, errErasureReadQuorum
		}
		accepted[id] = bestKey
	}

	filtered := make([][]xlMetaV2ShallowVersion, len(metas))
	for i, versions := range metas {
		for j, ver := range versions {
			key, ok := accepted[ver.header.VersionID]
			switch {
			case ver.header.FreeVersion():
			case ok && keys[i][j] == key:
				ver.header = key.header
			default:
				continue
			}
			filtered[i] = append(filtered[i], ver)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	merged := mergeXLV2Versions(majority, true, 0, filtered...)
	emitted := make(map[[16]byte]bool, len(accepted))
	for _, ver := range merged {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if ver.header.FreeVersion() {
			continue
		}
		id := ver.header.VersionID
		if key, ok := accepted[id]; !ok || emitted[id] || versionRevision(ver, metaV) != key {
			return nil, errErasureReadQuorum
		}
		emitted[id] = true
	}
	if len(emitted) != len(accepted) {
		return nil, errErasureReadQuorum
	}
	if len(accepted) == 0 {
		return nil, nil
	}
	return merged, nil
}

// authoritativeVersions derives the set's authoritative non-free versions
// newest first from the snapshot without further disk I/O.
func (s setDriveSnapshot) authoritativeVersions(ctx context.Context) ([]FileInfo, error) {
	n := len(s.drives)
	majority := n/2 + 1
	var (
		metas       [][]xlMetaV2ShallowVersion
		metaVs      []uint8
		metaV       uint8
		unknown     int
		undecodable bool
	)
	for _, d := range s.drives {
		if d.readErr != nil {
			if !errors.Is(d.readErr, errFileNotFound) && !errors.Is(d.readErr, errVolumeNotFound) {
				unknown++
			}
			continue
		}
		if d.loadErr != nil {
			unknown++
			undecodable = true
			continue
		}
		if d.hasMeta {
			metas = append(metas, d.xl.versions)
			metaVs = append(metaVs, d.xl.metaV)
			metaV = d.xl.metaV
		}
	}
	if unknown > 0 && unknown >= n/2 {
		err := toObjectErr(errErasureReadQuorum, s.bucket, s.object)
		if undecodable {
			return nil, undecodableHistory{ids: shallowVersionIDs(metas), err: err}
		}
		return nil, err
	}
	merged, err := authoritativeHistory(ctx, metas, metaVs, metaV, majority, func(ver xlMetaV2ShallowVersion, mv uint8) int {
		if contextCanceled(ctx) {
			return n + 1
		}
		return shallowVersionReadQuorum(ver, mv, s.bucket, s.object, n, s.er.defaultParityCount)
	})
	if err != nil {
		return nil, toObjectErr(err, s.bucket, s.object)
	}
	if merged == nil {
		return nil, nil
	}
	all, err := xlMetaV2{versions: merged, metaV: metaV}.ListVersions(s.bucket, s.object, false)
	if err != nil {
		return nil, toObjectErr(err, s.bucket, s.object)
	}
	versions := all[:0]
	for _, fi := range all {
		if !fi.TierFreeVersion() {
			versions = append(versions, fi)
		}
	}
	return versions, nil
}

// objectVersions returns the versions of object that the drives of the set
// hold authoritatively, newest first, without free versions.
func (er erasureObjects) objectVersions(ctx context.Context, bucket, object string) ([]FileInfo, error) {
	return er.readDriveSnapshot(ctx, bucket, object, false).authoritativeVersions(ctx)
}

func (m multiPoolSnapshot) poolVersions(ctx context.Context) ([][]FileInfo, error) {
	out := make([][]FileInfo, len(m.pools))
	for i, s := range m.pools {
		versions, err := s.authoritativeVersions(ctx)
		if err != nil {
			return nil, err
		}
		out[i] = versions
	}
	return out, nil
}

func (z *erasureServerPools) lifecycleConfigs(ctx context.Context, bucket string) (*lifecycle.Lifecycle, objectlock.Retention, *replication.Config, error) {
	lc, err := globalLifecycleSys.Get(bucket)
	if err != nil {
		if errors.Is(err, BucketLifecycleNotFound{Bucket: bucket}) {
			return nil, objectlock.Retention{}, nil, errLifecycleNotApplicable
		}
		return nil, objectlock.Retention{}, nil, err
	}
	lr, err := globalBucketObjectLockSys.Get(bucket)
	if err != nil {
		return nil, objectlock.Retention{}, nil, err
	}
	rcfg, err := getReplicationConfig(ctx, bucket)
	if err != nil {
		return nil, objectlock.Retention{}, nil, err
	}
	return lc, lr, rcfg, nil
}

// lifecycleEvents evaluates all-pool lifecycle events from the snapshot in
// memory without re-reading drives.
func (m multiPoolSnapshot) lifecycleEvents(ctx context.Context, lc *lifecycle.Lifecycle, lr objectlock.Retention, rcfg *replication.Config) ([]ObjectInfo, []lifecycle.Event, error) {
	poolVersions, err := m.poolVersions(ctx)
	if err != nil {
		return nil, nil, err
	}
	vc, _ := globalBucketVersioningSys.Get(m.bucket)
	versioned := vc != nil && vc.Versioned(decodeDirObject(m.object))
	var all []PoolObjInfo
	for pool, versions := range poolVersions {
		for _, fi := range versions {
			all = append(all, PoolObjInfo{Index: pool, ObjInfo: fi.ToObjectInfo(m.bucket, m.object, versioned)})
		}
	}
	// Each pool lists its versions newest first. On equal times the lower
	// pool comes first, as reads choose it.
	sort.SliceStable(all, func(i, j int) bool { return all[i].ObjInfo.ModTime.After(all[j].ObjInfo.ModTime) })
	seen := make(map[string]int, len(all))
	var versions [][]PoolObjInfo
	for _, copy := range all {
		if i, ok := seen[copy.ObjInfo.VersionID]; ok {
			versions[i] = append(versions[i], copy)
			continue
		}
		seen[copy.ObjInfo.VersionID] = len(versions)
		versions = append(versions, []PoolObjInfo{copy})
	}

	e := lifecycle.NewEvaluator(*lc).WithLockRetention(&lr).WithReplicationConfig(rcfg)
	objInfos := make([]ObjectInfo, len(versions))
	objOpts := make([]lifecycle.ObjectOpts, len(versions))
	for i, copies := range versions {
		newest := 1
		for newest < len(copies) && copies[newest].ObjInfo.ModTime.Equal(copies[0].ObjInfo.ModTime) {
			newest++
		}
		for _, older := range copies[newest:] {
			if opts := older.ObjInfo.ToLifecycleOpts(); e.IsObjectLocked(opts) || e.IsPendingReplication(opts) {
				return nil, nil, errLifecycleNotApplicable
			}
		}
		copies = copies[:newest]
		oi := copies[0].ObjInfo
		if len(copies) > 1 {
			if !lockRevisionsOrdered(copies) || !replicationStatesAgree(copies) {
				return nil, nil, errLifecycleNotApplicable
			}
			oi = mergedPoolObjectInfo(copies)
			setLifecycleLockState(oi.UserDefined, newestLockState(copies))
		}
		oi.IsLatest = i == 0
		oi.NumVersions = len(versions)
		oi.SuccessorModTime = time.Time{}
		if i > 0 {
			oi.SuccessorModTime = objInfos[i-1].ModTime
		}
		objInfos[i] = oi
		objOpts[i] = oi.ToLifecycleOpts()
	}
	events, err := e.Eval(objOpts)
	if err != nil {
		return nil, nil, err
	}
	return objInfos, events, nil
}

// deleteAllHistory derives the ordered multi-pool version history for a purge
// from the snapshot in memory.
func (m multiPoolSnapshot) deleteAllHistory(ctx context.Context) ([]deleteAllVersion, error) {
	poolVersions, err := m.poolVersions(ctx)
	if err != nil {
		return nil, err
	}
	var all []deleteAllCopy
	for pool, versions := range poolVersions {
		for _, fi := range versions {
			if fi.ModTime.IsZero() {
				return nil, toObjectErr(errErasureReadQuorum, m.bucket, m.object)
			}
			all = append(all, deleteAllCopy{pool: pool, fi: fi})
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].fi.ModTime.After(all[j].fi.ModTime) })
	index := make(map[string]int, len(all))
	var history []deleteAllVersion
	for _, c := range all {
		id := normalizeVersionID(c.fi.VersionID)
		if i, ok := index[id]; ok {
			history[i].copies = append(history[i].copies, c)
			continue
		}
		index[id] = len(history)
		history = append(history, deleteAllVersion{id: id, copies: []deleteAllCopy{c}})
	}
	return history, nil
}

// addDeleteAllWrites includes drive revisions missing from the quorum view
// in batch authorization. It uses only the captured snapshot. Missing or
// unreadable metadata is handled by checkDeleteAllDrives before any delete.
func (m multiPoolSnapshot) addDeleteAllWrites(ctx context.Context, ids map[string]bool, writes *deleteAllWrites) error {
	for _, s := range m.pools {
		for _, d := range s.drives {
			if err := ctx.Err(); err != nil {
				return err
			}
			if !d.hasMeta {
				continue
			}
			versions, err := d.xl.ListVersions(m.bucket, m.object, false)
			if err != nil {
				return errDeleteAllHistoryUnavailable
			}
			for _, fi := range versions {
				if !fi.TierFreeVersion() && ids[normalizeVersionID(fi.VersionID)] {
					writes.add(fi)
				}
			}
		}
	}
	return nil
}

// checkDeleteAllDrives verifies every revision on every drive in the snapshot
// against deleteAllRefuses, returning the exact handles captured in the snapshot.
func (m multiPoolSnapshot) checkDeleteAllDrives(ctx context.Context, ids map[string]bool, lockEnabled bool) ([][]StorageAPI, error) {
	drives := make([][]StorageAPI, len(m.pools))
	for p, s := range m.pools {
		if s.ctxErr != nil {
			return nil, s.ctxErr
		}
		for _, d := range s.drives {
			if errors.Is(d.readErr, errFileNotFound) || errors.Is(d.readErr, errVolumeNotFound) {
				continue
			}
			if d.readErr != nil {
				return nil, errDeleteAllHistoryUnavailable
			}
			if d.loadErr != nil {
				if errors.Is(d.loadErr, errFileCorrupt) {
					for id := range ids {
						s.er.addPartial(m.bucket, m.object, id)
					}
				}
				return nil, errDeleteAllHistoryUnavailable
			}
			versions, err := d.xl.ListVersions(m.bucket, m.object, false)
			if err != nil {
				return nil, errDeleteAllHistoryUnavailable
			}
			for _, fi := range versions {
				if tierRefusesDeleteAll(fi.TierFreeVersion(), fi.TransitionStatus, fi.TransitionTier, fi.TransitionedObjName) {
					return nil, errDeleteAllTiered
				}
				if fi.TierFreeVersion() || !ids[normalizeVersionID(fi.VersionID)] {
					continue
				}
				if err := deleteAllRefuses(ctx, m.bucket, m.object, fi, lockEnabled); err != nil {
					return nil, err
				}
			}
		}
		drives[p] = s.disks()
	}
	return drives, nil
}

// tierRemoteTuple is the complete identity of an object in a remote tier.
type tierRemoteTuple struct {
	Tier      string
	Object    string
	VersionID string
}

func (t tierRemoteTuple) equal(other tierRemoteTuple) bool { return t == other }

// tierFreeRecord retains the exact drive and free record that owns a remote tuple.
type tierFreeRecord struct {
	disk  StorageAPI
	info  FileInfo
	Tuple tierRemoteTuple
}

type tierHistory struct {
	liveTuples []tierRemoteTuple
	free       []tierFreeRecord
}

var (
	errTierOwnershipUnavailable = errors.New("tier ownership history is unavailable")
	errTierStillReferenced      = errors.New("remote tier object still has a live reference")
)

func tierOwnershipUnavailable(bucket, object string, err error) error {
	return fmt.Errorf("%w for %s/%s: %v: %w", errTierOwnershipUnavailable, bucket, decodeDirObject(object), err, InsufficientReadQuorum{
		Bucket: bucket,
		Object: decodeDirObject(object),
		Err:    errErasureReadQuorum,
		Type:   RQInconsistentMeta,
	})
}

// tierHistory inspects every drive in every pool of the snapshot (failing
// closed on any unreadable or undecodable drive) and returns all live tier
// tuples and free records.
func (m multiPoolSnapshot) tierHistory() (tierHistory, error) {
	var history tierHistory
	if m.z == nil || len(m.pools) == 0 {
		return history, tierOwnershipUnavailable(m.bucket, m.object, errTierOwnershipUnavailable)
	}
	for _, s := range m.pools {
		if len(s.drives) == 0 {
			return history, tierOwnershipUnavailable(m.bucket, m.object, errTierOwnershipUnavailable)
		}
		if s.ctxErr != nil {
			return history, s.ctxErr
		}
		for _, d := range s.drives {
			switch {
			case d.readErr == nil:
			case errors.Is(d.readErr, errFileNotFound), errors.Is(d.readErr, errVolumeNotFound):
				continue
			default:
				return history, tierOwnershipUnavailable(m.bucket, m.object, d.readErr)
			}
			if d.loadErr != nil {
				return history, tierOwnershipUnavailable(m.bucket, m.object, d.loadErr)
			}
			versions, err := d.xl.ListVersions(m.bucket, m.object, false)
			if err != nil {
				return history, tierOwnershipUnavailable(m.bucket, m.object, err)
			}
			for _, fi := range versions {
				got := tierRemoteTuple{
					Tier:      fi.TransitionTier,
					Object:    fi.TransitionedObjName,
					VersionID: fi.TransitionVersionID,
				}
				if fi.TierFreeVersion() {
					history.free = append(history.free, tierFreeRecord{
						disk:  d.disk,
						info:  fi,
						Tuple: got,
					})
					continue
				}
				if tierRefusesDeleteAll(false, fi.TransitionStatus, fi.TransitionTier, fi.TransitionedObjName) {
					history.liveTuples = append(history.liveTuples, got)
				}
			}
		}
	}
	return history, nil
}

func (z *erasureServerPools) readTierHistory(ctx context.Context, bucket, object string) (tierHistory, error) {
	return z.readMultiPoolSnapshot(ctx, bucket, object).tierHistory()
}

// tierOwnership checks every drive in every pool for live references and
// matching free records of tuple. The caller must hold the object's write lock.
func (z *erasureServerPools) tierOwnership(ctx context.Context, bucket, object string, tuple tierRemoteTuple) (live bool, free []tierFreeRecord, err error) {
	history, err := z.readTierHistory(ctx, bucket, object)
	if err != nil {
		return false, nil, err
	}
	for _, record := range history.free {
		if record.Tuple.equal(tuple) {
			free = append(free, record)
		}
	}
	for _, liveTuple := range history.liveTuples {
		if (liveTuple.Tier == "" || liveTuple.Tier == tuple.Tier) &&
			(liveTuple.Object == "" || liveTuple.Object == tuple.Object) &&
			(liveTuple.VersionID == "" || tuple.VersionID == "" || liveTuple.VersionID == tuple.VersionID) {
			live = true
			break
		}
	}
	return live, free, nil
}

func deleteTierRemote(ctx context.Context, tuple tierRemoteTuple) error {
	err := deleteObjectFromRemoteTier(ctx, tuple.Object, tuple.VersionID, tuple.Tier)
	if err == nil || isErrObjectNotFound(err) || isErrVersionNotFound(err) {
		return nil
	}
	return err
}

func (z *erasureServerPools) deleteTierTuple(ctx context.Context, bucket, object string, tuple tierRemoteTuple) error {
	object = encodeDirObject(object)
	lk := z.NewObjectNSLock(bucket, object)
	lkctx, err := lk.GetLock(ctx, globalDeleteOperationTimeout)
	if err != nil {
		return err
	}
	ctx = lkctx.Context()
	defer lk.Unlock(lkctx)
	return z.deleteTierTupleLocked(ctx, bucket, object, tuple)
}

func (z *erasureServerPools) deleteTierTupleLocked(ctx context.Context, bucket, object string, tuple tierRemoteTuple) error {
	live, records, err := z.tierOwnership(ctx, bucket, object, tuple)
	if err != nil {
		return err
	}
	if live {
		return errTierStillReferenced
	}
	if len(records) == 0 {
		return nil
	}
	if tuple.Tier == "" || tuple.Object == "" {
		return tierOwnershipUnavailable(bucket, object, errTierOwnershipUnavailable)
	}
	if err := deleteTierRemote(ctx, tuple); err != nil {
		return err
	}
	for _, record := range records {
		fi := FileInfo{
			VersionID:           record.info.VersionID,
			TransitionTier:      tuple.Tier,
			TransitionedObjName: tuple.Object,
			TransitionVersionID: tuple.VersionID,
		}
		fi.SetTierFreeVersion()
		err := record.disk.DeleteVersion(ctx, bucket, object, fi, false, DeleteOptions{})
		if err != nil && !errors.Is(err, errFileNotFound) && !errors.Is(err, errFileVersionNotFound) {
			return err
		}
	}
	return nil
}
