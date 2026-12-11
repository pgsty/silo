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
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
)

const dataRetirementDir = ".heal/data-retirement"

type retireTarget struct {
	Dir        string
	BackupOnly bool `json:",omitempty"`
}

// Only failed deliveries are journaled. The transaction ID names a specific
// rollback manifest on each drive, including after a restart.
type dataRetirement struct {
	Bucket, Object, ID string
	Targets            map[string]retireTarget // endpoint -> its own old data directory
	StageManifest      []byte                  `json:",omitempty"` // only a reverted Restore needs to supply a manifest
}

func (r *dataRetirement) addTarget(d StorageAPI, t retireTarget) {
	if r.Targets == nil {
		r.Targets = make(map[string]retireTarget)
	}
	r.Targets[d.Endpoint().String()] = t
}

// retireCommittedData runs after the write decision and under its object lock.
func (er erasureObjects) retireCommittedData(ctx context.Context, bucket, object, id string, disks []StorageAPI, renamed []RenameDataResp) {
	r := dataRetirement{Bucket: bucket, Object: object, ID: id}
	name, err := rollbackFileName(id)
	if err != nil {
		storageLogIf(ctx, err)
		return
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i, resp := range renamed {
		if resp.OldDataDir == "" || disks[i] == nil {
			continue
		}
		if !validRetiredDataDir(resp.OldDataDir) {
			storageLogIf(ctx, errFileCorrupt)
			continue
		}
		d := disks[i]
		t := retireTarget{Dir: resp.OldDataDir, BackupOnly: resp.RetireMode == retireBackupOnly}
		wg.Go(func() {
			path := pathJoin(object, t.Dir)
			switch resp.RetireMode {
			case 0:
				// A legacy peer wrote a fixed-name backup and has no
				// manifest-aware Delete. Bind its backup while we still
				// hold the publishing lock, and replay after upgrade.
				err := d.RenameFile(ctx, bucket, pathJoin(path, xlStorageFormatFileBackup), bucket, pathJoin(path, name))
				storageLogIf(ctx, err)
			case retireBackupOnly:
				if err := d.Delete(ctx, bucket, pathJoin(path, name), DeleteOptions{}); err == nil {
					return
				}
			case retireManifestParts:
				if err := d.Delete(ctx, bucket, retainSlash(path), DeleteOptions{OldDataDir: t.Dir, RetireID: id}); err == nil {
					return
				}
			default:
				storageLogIf(ctx, errFileCorrupt)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			r.addTarget(d, t)
		})
	}
	wg.Wait()
	if len(r.Targets) == 0 {
		return
	}
	if err := r.persist(ctx, er.getDisks()); err != nil {
		storageLogIf(ctx, fmt.Errorf("saving cleanup for committed %s/%s (%s): %w", bucket, object, id, err))
	}
}

func (r dataRetirement) persist(ctx context.Context, disks []StorageAPI) error {
	if len(r.Targets) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), globalDriveConfig.GetMaxTimeout())
	defer cancel()
	buf, err := json.Marshal(r)
	if err != nil {
		return err
	}
	name := mustGetUUID()
	tmp := pathJoin(name, "retire.json")
	err = errDiskNotFound
	// Prefer this server so a rolling upgrade can process the journal.
	for _, local := range []bool{true, false} {
		for _, d := range disks {
			if d == nil || d.IsLocal() != local {
				continue
			}
			if err = d.WriteAll(ctx, minioMetaTmpBucket, tmp, buf); err != nil {
				continue
			}
			err = d.RenameFile(ctx, minioMetaTmpBucket, tmp, minioMetaBucket, pathJoin(dataRetirementDir, name))
			if err == nil {
				return nil
			}
		}
	}
	return err
}

// retryRetirements is run by the existing drive cleanup loop. Only the
// server local to the journal drive reads it. Replays take the writer's lock.
func (er erasureObjects) retryRetirements(ctx context.Context, z *erasureServerPools, journal StorageAPI) {
	names, err := journal.ListDir(ctx, "", minioMetaBucket, dataRetirementDir, -1)
	if err != nil {
		if !errors.Is(err, errFileNotFound) {
			storageLogIf(ctx, err)
		}
		return
	}
	for _, name := range names {
		if ctx.Err() != nil {
			return
		}
		path := pathJoin(dataRetirementDir, name)
		buf, err := journal.ReadAll(ctx, minioMetaBucket, path)
		if err == nil {
			var r dataRetirement
			if err = json.Unmarshal(buf, &r); err == nil {
				err = r.retry(ctx, z, er.getDisks())
			}
		}
		if err == nil {
			err = journal.Delete(ctx, minioMetaBucket, path, DeleteOptions{})
		}
		if err != nil && !errors.Is(err, errDiskNotFound) {
			storageLogIf(ctx, err)
		}
	}
}

func (r dataRetirement) retry(ctx context.Context, z *erasureServerPools, disks []StorageAPI) error {
	name, err := rollbackFileName(r.ID)
	if err != nil || r.ID == "" || guardObjectPaths(r.Bucket, r.Object) != nil || len(r.Targets) == 0 {
		return errFileCorrupt
	}
	lk := z.NewObjectNSLock(r.Bucket, r.Object)
	lkctx, err := lk.GetLock(ctx, globalOperationTimeout)
	if err != nil {
		return err
	}
	defer lk.Unlock(lkctx)
	ctx = lkctx.Context()
	var wg sync.WaitGroup
	errs := make([]error, len(disks))
	matched := 0
	for i, disk := range disks {
		if disk == nil {
			continue
		}
		target, ok := r.Targets[disk.Endpoint().String()]
		if !ok {
			continue
		}
		matched++
		wg.Go(func() {
			if !validRetiredDataDir(target.Dir) {
				errs[i] = errFileCorrupt
				return
			}
			if target.BackupOnly {
				errs[i] = disk.Delete(ctx, r.Bucket, pathJoin(r.Object, target.Dir, name), DeleteOptions{})
			} else {
				errs[i] = r.retireIfUnused(ctx, disk, target.Dir, name)
			}
			if errors.Is(errs[i], errVolumeNotFound) {
				errs[i] = nil
			}
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if matched != len(r.Targets) {
		return errDiskNotFound
	}
	return nil
}

// Under the object lock a later restore, copy or heal may now own the
// directory. In that case only the obsolete transaction backup can go.
func (r dataRetirement) retireIfUnused(ctx context.Context, disk StorageAPI, dir, name string) error {
	if !validRetiredDataDir(dir) || (len(r.StageManifest) != 0 && dir != r.ID) {
		return errFileCorrupt
	}
	live := false
	checkOwner := func(v *xlMetaV2Version) error {
		live = live || v.Type == LegacyType || v.ObjectV2.UsesDataDir()
		return nil
	}
	raw, err := disk.ReadXL(ctx, r.Bucket, r.Object, false)
	if err == nil {
		err = walkRetiredParts(raw.Buf, dir, checkOwner)
	}
	if errors.Is(err, errVolumeNotFound) {
		return nil
	}
	if err != nil && !errors.Is(err, errFileNotFound) {
		return err
	}
	path := pathJoin(r.Object, dir)
	if !live {
		// Another unfinished overwrite can still need these same shards
		// for undo, even when the current version is remote.
		entries, err := disk.ListDir(ctx, "", r.Bucket, path, -1)
		if errors.Is(err, errFileNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if entry == name {
				continue
			}
			if entry != xlStorageFormatFileBackup {
				id, ok := strings.CutPrefix(entry, xlStorageFormatFileBackup+".")
				if !ok || id == "" {
					continue
				}
				if _, err := rollbackFileName(id); err != nil {
					continue
				}
			}
			backup, err := disk.ReadAll(ctx, r.Bucket, pathJoin(path, entry))
			if err != nil {
				return err
			}
			if err := walkRetiredParts(backup, dir, checkOwner); err != nil {
				return err
			}
			if live {
				break
			}
		}
	}
	if live {
		return disk.Delete(ctx, r.Bucket, pathJoin(path, name), DeleteOptions{})
	}
	if len(r.StageManifest) != 0 {
		if err := disk.WriteAll(ctx, r.Bucket, pathJoin(path, name), r.StageManifest); err != nil {
			return err
		}
	}
	return disk.Delete(ctx, r.Bucket, retainSlash(path), DeleteOptions{OldDataDir: dir, RetireID: r.ID})
}
