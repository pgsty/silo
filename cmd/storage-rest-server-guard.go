// Copyright (c) 2015-2026 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"context"
	"io"
	"runtime"

	"github.com/minio/madmin-go/v3"
	xioutil "github.com/minio/minio/internal/ioutil"
)

// guardedStorage wraps storageRESTServer.getStorage() to reject traversal
// paths and volume-root aliases arriving in internode HTTP/msgpack/grid
// payloads before they reach xlStorage. Volume names are checked by getVolDir.
type guardedStorage struct {
	StorageAPI
}

// isVolumeRootAlias reports whether p collapses to the volume root itself.
// On Unix only empty/slash-only strings qualify; on Windows backslash, trailing
// spaces, and dots also collapse.
func isVolumeRootAlias(p string) bool {
	return isVolumeRootAliasOn(p, runtime.GOOS == globalWindowsOSName)
}

func isVolumeRootAliasOn(p string, windows bool) bool {
	for i := range len(p) {
		if p[i] == SlashSeparatorChar {
			continue
		}
		if windows && (p[i] == '\\' || p[i] == ' ' || p[i] == '.') {
			continue
		}
		return false
	}
	return true
}

// guardErasureParams rejects FileInfo with negative part sizes or positive
// parts paired with non-positive BlockSize/DataBlocks (which would degrade
// ShardFileSize to 0 and misreport truncated shards as healthy).
func guardErasureParams(fi FileInfo) error {
	if fi.HasNegativePartSize() {
		return errFileCorrupt
	}
	usable := fi.Erasure.BlockSize > 0 && fi.Erasure.DataBlocks > 0
	for _, p := range fi.Parts {
		if p.Size > 0 && !usable {
			return errFileCorrupt
		}
	}
	return nil
}

// guardPaths rejects traversal components; empty strings remain allowed for
// listing roots and empty FileInfo.DataDir.
func guardPaths(paths ...string) error {
	for _, p := range paths {
		if hasBadPathComponent(p) {
			return errFileAccessDenied
		}
	}
	return nil
}

// guardObjectPaths additionally rejects volume-root aliases for destructive
// verbs (rename and bulk delete).
func guardObjectPaths(paths ...string) error {
	for _, p := range paths {
		if hasBadPathComponent(p) || isVolumeRootAlias(p) {
			return errFileAccessDenied
		}
	}
	return nil
}

func guardVersions(versions []FileInfoVersions, opts DeleteOptions) error {
	if err := guardPaths(opts.OldDataDir); err != nil {
		return err
	}
	for _, v := range versions {
		if err := guardPaths(v.Name); err != nil {
			return err
		}
		for _, fi := range v.Versions {
			if err := guardPaths(fi.DataDir); err != nil {
				return err
			}
		}
	}
	return nil
}

func (g guardedStorage) DeleteVersion(ctx context.Context, volume, path string, fi FileInfo, forceDelMarker bool, opts DeleteOptions) error {
	if err := guardPaths(path, fi.DataDir, opts.OldDataDir); err != nil {
		return err
	}
	return g.StorageAPI.DeleteVersion(ctx, volume, path, fi, forceDelMarker, opts)
}

func (g guardedStorage) DeleteVersions(ctx context.Context, volume string, versions []FileInfoVersions, opts DeleteOptions) []error {
	if err := guardVersions(versions, opts); err != nil {
		errs := make([]error, len(versions))
		for i := range errs {
			errs[i] = err
		}
		return errs
	}
	return g.StorageAPI.DeleteVersions(ctx, volume, versions, opts)
}

func (g guardedStorage) DeleteBulk(ctx context.Context, volume string, paths ...string) error {
	if err := guardObjectPaths(paths...); err != nil {
		return err
	}
	return g.StorageAPI.DeleteBulk(ctx, volume, paths...)
}

func (g guardedStorage) WriteMetadata(ctx context.Context, origvolume, volume, path string, fi FileInfo) error {
	if err := guardPaths(path, fi.DataDir); err != nil {
		return err
	}
	return g.StorageAPI.WriteMetadata(ctx, origvolume, volume, path, fi)
}

func (g guardedStorage) UpdateMetadata(ctx context.Context, volume, path string, fi FileInfo, opts UpdateMetadataOpts) error {
	if err := guardPaths(path, fi.DataDir); err != nil {
		return err
	}
	return g.StorageAPI.UpdateMetadata(ctx, volume, path, fi, opts)
}

func (g guardedStorage) ReadVersion(ctx context.Context, origvolume, volume, path, versionID string, opts ReadOptions) (FileInfo, error) {
	if err := guardPaths(path); err != nil {
		return FileInfo{}, err
	}
	return g.StorageAPI.ReadVersion(ctx, origvolume, volume, path, versionID, opts)
}

func (g guardedStorage) ReadXL(ctx context.Context, volume, path string, readData bool) (RawFileInfo, error) {
	if err := guardPaths(path); err != nil {
		return RawFileInfo{}, err
	}
	return g.StorageAPI.ReadXL(ctx, volume, path, readData)
}

func (g guardedStorage) RenameData(ctx context.Context, srcVolume, srcPath string, fi FileInfo, dstVolume, dstPath string, opts RenameOptions) (RenameDataResp, error) {
	if err := guardObjectPaths(srcPath, dstPath); err != nil {
		return RenameDataResp{}, err
	}
	if err := guardPaths(fi.DataDir); err != nil {
		return RenameDataResp{}, err
	}
	return g.StorageAPI.RenameData(ctx, srcVolume, srcPath, fi, dstVolume, dstPath, opts)
}

func (g guardedStorage) ListDir(ctx context.Context, origvolume, volume, dirPath string, count int) ([]string, error) {
	if err := guardPaths(dirPath); err != nil {
		return nil, err
	}
	return g.StorageAPI.ListDir(ctx, origvolume, volume, dirPath, count)
}

func (g guardedStorage) ReadFile(ctx context.Context, volume, path string, offset int64, buf []byte, verifier *BitrotVerifier) (int64, error) {
	if err := guardPaths(path); err != nil {
		return 0, err
	}
	return g.StorageAPI.ReadFile(ctx, volume, path, offset, buf, verifier)
}

func (g guardedStorage) AppendFile(ctx context.Context, volume, path string, buf []byte) error {
	if err := guardPaths(path); err != nil {
		return err
	}
	return g.StorageAPI.AppendFile(ctx, volume, path, buf)
}

func (g guardedStorage) CreateFile(ctx context.Context, origvolume, volume, path string, size int64, reader io.Reader) error {
	if err := guardPaths(path); err != nil {
		return err
	}
	return g.StorageAPI.CreateFile(ctx, origvolume, volume, path, size, reader)
}

func (g guardedStorage) ReadFileStream(ctx context.Context, volume, path string, offset, length int64) (io.ReadCloser, error) {
	if err := guardPaths(path); err != nil {
		return nil, err
	}
	return g.StorageAPI.ReadFileStream(ctx, volume, path, offset, length)
}

func (g guardedStorage) RenameFile(ctx context.Context, srcVolume, srcPath, dstVolume, dstPath string) error {
	if err := guardObjectPaths(srcPath, dstPath); err != nil {
		return err
	}
	return g.StorageAPI.RenameFile(ctx, srcVolume, srcPath, dstVolume, dstPath)
}

func (g guardedStorage) RenamePart(ctx context.Context, srcVolume, srcPath, dstVolume, dstPath string, meta []byte, skipParent string) error {
	if err := guardObjectPaths(srcPath, dstPath); err != nil {
		return err
	}
	if err := guardPaths(skipParent); err != nil {
		return err
	}
	return g.StorageAPI.RenamePart(ctx, srcVolume, srcPath, dstVolume, dstPath, meta, skipParent)
}

func (g guardedStorage) CheckParts(ctx context.Context, volume, path string, fi FileInfo) (*CheckPartsResp, error) {
	if err := guardPaths(path, fi.DataDir); err != nil {
		return nil, err
	}
	if err := guardErasureParams(fi); err != nil {
		return nil, err
	}
	return g.StorageAPI.CheckParts(ctx, volume, path, fi)
}

func (g guardedStorage) Delete(ctx context.Context, volume, path string, opts DeleteOptions) error {
	if err := guardPaths(path, opts.OldDataDir); err != nil {
		return err
	}
	return g.StorageAPI.Delete(ctx, volume, path, opts)
}

func (g guardedStorage) VerifyFile(ctx context.Context, volume, path string, fi FileInfo) (*CheckPartsResp, error) {
	if err := guardPaths(path, fi.DataDir); err != nil {
		return nil, err
	}
	if err := guardErasureParams(fi); err != nil {
		return nil, err
	}
	return g.StorageAPI.VerifyFile(ctx, volume, path, fi)
}

func (g guardedStorage) StatInfoFile(ctx context.Context, volume, path string, glob bool) ([]StatInfo, error) {
	if err := guardPaths(path); err != nil {
		return nil, err
	}
	return g.StorageAPI.StatInfoFile(ctx, volume, path, glob)
}

func (g guardedStorage) ReadParts(ctx context.Context, bucket string, partMetaPaths ...string) ([]*ObjectPartInfo, error) {
	if err := guardPaths(partMetaPaths...); err != nil {
		return nil, err
	}
	return g.StorageAPI.ReadParts(ctx, bucket, partMetaPaths...)
}

func (g guardedStorage) CleanAbandonedData(ctx context.Context, volume, path string) error {
	if err := guardPaths(path); err != nil {
		return err
	}
	return g.StorageAPI.CleanAbandonedData(ctx, volume, path)
}

func (g guardedStorage) WriteAll(ctx context.Context, volume, path string, b []byte) error {
	if err := guardPaths(path); err != nil {
		return err
	}
	return g.StorageAPI.WriteAll(ctx, volume, path, b)
}

func (g guardedStorage) ReadAll(ctx context.Context, volume, path string) ([]byte, error) {
	if err := guardPaths(path); err != nil {
		return nil, err
	}
	return g.StorageAPI.ReadAll(ctx, volume, path)
}

func (g guardedStorage) WalkDir(ctx context.Context, opts WalkDirOptions, wr io.Writer) error {
	if err := guardPaths(opts.Bucket, opts.BaseDir); err != nil {
		return err
	}
	return g.StorageAPI.WalkDir(ctx, opts, wr)
}

func (g guardedStorage) NSScanner(ctx context.Context, cache dataUsageCache, updates chan<- dataUsageEntry, scanMode madmin.HealScanMode, shouldSleep func() bool) (dataUsageCache, error) {
	if err := guardPaths(cache.Info.Name); err != nil {
		xioutil.SafeClose(updates)
		return cache, err
	}
	return g.StorageAPI.NSScanner(ctx, cache, updates, scanMode, shouldSleep)
}
