// Copyright (c) 2015-2023 MinIO, Inc.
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
	"errors"
	"io"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/minio/minio/internal/grid"
	xioutil "github.com/minio/minio/internal/ioutil"
	"github.com/valyala/bytebufferpool"
)

//go:generate msgp -file $GOFILE

// WalkDirOptions provides options for WalkDir operations.
type WalkDirOptions struct {
	// Bucket to scanner
	Bucket string

	// Directory inside the bucket.
	BaseDir string

	// Do a full recursive scan.
	Recursive bool

	// Include descendants with a latest delete marker in delimiter listings.
	IncludeDeleted bool `msg:"id,omitempty"`

	// ReportNotFound will return errFileNotFound if all disks reports the BaseDir cannot be found.
	ReportNotFound bool

	// FilterPrefix will only return results with given prefix within folder.
	// Should never contain a slash.
	FilterPrefix string

	// ForwardTo is an inclusive lower bound on object names.
	ForwardTo string

	// Limit the number of returned objects if > 0.
	Limit int

	// DiskID contains the disk ID of the disk.
	// Leave empty to not check disk ID.
	DiskID string
}

// supported FS for Nlink optimization in readdir.
const (
	xfs  = "XFS"
	ext4 = "EXT4"
)

// partOnlyDirectory proves a leaf has neither descendants nor object metadata.
func partOnlyDirectory(dir string, legacy bool) bool {
	if dirLinkCount(dir) != 2 {
		return false
	}
	if _, err := Lstat(pathJoin(dir, xlStorageFormatFile)); !osIsNotExist(err) {
		return false
	}
	if legacy {
		_, err := Lstat(pathJoin(dir, xlStorageFormatFileV1))
		return osIsNotExist(err)
	}
	return true
}

// On XFS and ext4, each immediate directory contributes one hard link. When
// each version accounts for one distinct part-only directory, the object has
// no child keys. Ambiguous, shared, and older layouts use directory traversal.
func objectLeaf(dir string, links int, metadata []byte, legacy bool) bool {
	if links == 2 {
		return true
	}
	if links < 3 {
		return false
	}
	index, _, err := isIndexedMetaV2(metadata)
	if index == nil || err != nil {
		return false
	}
	n, _, _, versions, err := decodeXLHeaders(index)
	if err != nil || n != links-2 {
		return false
	}
	var seen map[[16]byte]bool
	if n > 1 {
		seen = make(map[[16]byte]bool, n)
	}
	verified := 0
	var decoded xlMetaDataDirDecoder
	err = decodeVersions(versions, n, func(_ int, _, raw []byte) error {
		if _, err := decoded.UnmarshalMsg(raw); err != nil || decoded.ObjectV2 == nil {
			return errDoneForNow
		}
		id := decoded.ObjectV2.DataDir
		if seen[id] || !partOnlyDirectory(pathJoin(dir, uuid.UUID(id).String()), legacy) {
			return errDoneForNow
		}
		if seen != nil {
			seen[id] = true
		}
		verified++
		return nil
	})
	return err == nil && verified == n
}

type visibleMetadata func(string) (bool, error)

// namespaceDirectory checks physical entries without assuming a UUID directory
// is exclusively shard storage. For a recursive caller a subdirectory is
// enough to continue walking. A delimiter caller needs one visible object.
func namespaceDirectory(ctx context.Context, root string, includeSelf, legacy bool, visible visibleMetadata) (bool, error) {
	pending := []string{root}
	for len(pending) > 0 {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		dir := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		entries, err := readDir(dir)
		if err != nil {
			if err == errFileNotFound {
				continue
			}
			return false, err
		}
		for _, entry := range entries {
			if hasSuffixByte(entry, SlashSeparatorChar) {
				if visible == nil {
					return true, nil
				}
				pending = append(pending, pathJoin(dir, strings.TrimSuffix(entry, slashSeparator)))
				continue
			}
			isMetadata := entry == xlStorageFormatFile || (legacy && entry == xlStorageFormatFileV1)
			if (dir == root && !includeSelf) || !isMetadata {
				continue
			}
			if visible == nil {
				return true, nil
			}
			ok, err := visible(pathJoin(dir, entry))
			if err != nil && !osIsNotExist(err) && !isSysErrIsDir(err) && !isSysErrNotDir(err) {
				return false, err
			}
			if ok {
				return true, nil
			}
		}
	}
	return false, nil
}

// WalkDir will traverse a directory and return all entries found.
// On success a sorted meta cache stream will be returned.
// Metadata has data stripped, if any.
// The function tries to quit as fast as the context is canceled to avoid further drive IO
func (s *xlStorage) WalkDir(ctx context.Context, opts WalkDirOptions, wr io.Writer) (err error) {
	legacyFS := s.fsType != xfs && s.fsType != ext4
	metaWalk := opts.Bucket == minioMetaBucket

	s.RLock()
	legacy := s.formatLegacy
	s.RUnlock()

	// Verify if volume is valid and it exists.
	volumeDir, err := s.getVolDir(opts.Bucket)
	if err != nil {
		return err
	}

	if metaWalk || !skipAccessChecks(opts.Bucket) {
		// Stat a volume entry.
		if err = Access(volumeDir); err != nil {
			return convertAccessError(err, errVolumeAccessDenied)
		}
	}

	// Use a small block size to start sending quickly
	w := newMetacacheWriter(wr, 16<<10)
	w.reuseBlocks = true // We are not sharing results, so reuse buffers.
	defer func() {
		if closeErr := w.Close(); err == nil {
			err = closeErr
		}
	}()
	out, err := w.stream()
	if err != nil {
		return err
	}
	defer xioutil.SafeClose(out)
	var objsReturned int

	objReturned := func(metadata []byte) {
		if opts.Limit <= 0 {
			return
		}
		if m, _, _ := isIndexedMetaV2(metadata); m != nil && !m.AllHidden(true) {
			objsReturned++
		}
	}
	send := func(entry metaCacheEntry) error {
		if metaWalk && len(entry.metadata) == 0 {
			return errFileCorrupt
		}
		// A candidate directory can resolve to a leaf before the marker.
		// Only objects at or after it may consume the disk's listing budget.
		if entry.name < opts.ForwardTo {
			metaDataPoolPut(entry.metadata)
			return ctx.Err()
		}
		objReturned(entry.metadata)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case out <- entry:
		}
		return nil
	}

	// Fast exit track to check if we are listing an object with
	// a trailing slash, this will avoid to list the object content.
	if HasSuffix(opts.BaseDir, SlashSeparator) {
		metadata, err := s.readMetadata(ctx, pathJoin(volumeDir,
			opts.BaseDir[:len(opts.BaseDir)-1]+globalDirSuffix,
			xlStorageFormatFile))
		diskHealthCheckOK(ctx, err)
		switch {
		case err == nil:
			// if baseDir is already a directory object, consider it
			// as part of the list call, this is AWS S3 specific
			// behavior.
			if err := send(metaCacheEntry{
				name:     opts.BaseDir,
				metadata: metadata,
			}); err != nil {
				return err
			}
		case metaWalk:
			// A configuration object and independent keys below it can coexist.
			if !osIsNotExist(err) && !isSysErrNotDir(err) && !isSysErrIsDir(err) {
				return err
			}
		}
	}

	prefix := opts.FilterPrefix
	var scanDir func(path string) error

	scanDir = func(current string) error {
		if contextCanceled(ctx) {
			return ctx.Err()
		}
		if opts.Limit > 0 && objsReturned >= opts.Limit {
			return nil
		}

		sb := bytebufferpool.Get()
		defer func() {
			sb.Reset()
			bytebufferpool.Put(sb)
		}()

		if s.walkMu != nil {
			s.walkMu.Lock()
		}
		entries, err := s.ListDir(ctx, "", opts.Bucket, current, -1)
		if s.walkMu != nil {
			s.walkMu.Unlock()
		}
		if err != nil {
			if metaWalk {
				if err != errFileNotFound {
					return err
				}
				// A disappeared metadata volume is a failed walk. An
				// absent prefix on an accessible volume is an empty one.
				if accessErr := Access(volumeDir); accessErr != nil {
					return convertAccessError(accessErr, errVolumeAccessDenied)
				}
			}
			// Folder could have gone away in-between
			if err != errVolumeNotFound && err != errFileNotFound {
				internalLogOnceIf(ctx, err, "metacache-walk-scan-dir")
			}
			if opts.ReportNotFound && err == errFileNotFound && current == opts.BaseDir {
				err = errFileNotFound
			} else {
				err = nil
			}
			diskHealthCheckOK(ctx, err)
			return err
		}
		diskHealthCheckOK(ctx, err)
		if len(entries) == 0 {
			return nil
		}
		current = strings.Trim(current, SlashSeparator)
		var forward string
		if opts.ForwardTo != "" {
			dir := retainSlash(current)
			if suffix, ok := strings.CutPrefix(opts.ForwardTo, dir); ok {
				// Keep the entire relative marker, including slashes.
				forward = suffix
			} else if dir < opts.ForwardTo {
				// An explicitly requested BaseDir can itself precede the marker.
				return nil
			}
		}

		for i, entry := range entries {
			if contextCanceled(ctx) {
				return ctx.Err()
			}
			if opts.Limit > 0 && objsReturned >= opts.Limit {
				return nil
			}
			entries[i] = ""
			if len(prefix) > 0 && !strings.HasPrefix(entry, prefix) {
				continue
			}
			if hasSuffixByte(entry, SlashSeparatorChar) {
				if strings.HasSuffix(entry, globalDirSuffixWithSlash) {
					// An explicit directory object has a known logical name.
					name := strings.TrimSuffix(entry, globalDirSuffixWithSlash) + slashSeparator
					if name >= forward {
						entries[i] = name
					}
					continue
				}
				// The disk directory may be a leaf object or contain children.
				// Keep ancestors of the marker even though they compare smaller.
				if entry >= forward || strings.HasPrefix(forward, entry) {
					entries[i] = entry[:len(entry)-1]
				}
				continue
			}

			// The parent scan already emitted this object.
			// A slash-terminated base also requests only its descendants.
			if current != opts.BaseDir {
				continue
			}
			if contextCanceled(ctx) {
				return ctx.Err()
			}
			// If root was an object return it as such.
			if entry == xlStorageFormatFile {
				var meta metaCacheEntry
				if s.walkReadMu != nil {
					s.walkReadMu.Lock()
				}
				meta.metadata, err = s.readMetadata(ctx, pathJoinBuf(sb, volumeDir, current, entry))
				if s.walkReadMu != nil {
					s.walkReadMu.Unlock()
				}
				diskHealthCheckOK(ctx, err)
				if err != nil {
					if metaWalk && !osIsNotExist(err) {
						return err
					}
					// It is totally possible that xl.meta was overwritten
					// while being concurrently listed at the same time in
					// such scenarios the 'xl.meta' might get truncated
					if !IsErrIgnored(err, io.EOF, io.ErrUnexpectedEOF) {
						internalLogOnceIf(ctx, err, "metacache-walk-read-metadata")
					}
					continue
				}
				meta.name = strings.TrimSuffix(entry, xlStorageFormatFile)
				meta.name = strings.TrimSuffix(meta.name, SlashSeparator)
				meta.name = pathJoinBuf(sb, current, meta.name)
				meta.name = decodeDirObject(meta.name)

				if err := send(meta); err != nil {
					return err
				}
				continue
			}
			// Check legacy.
			if entry == xlStorageFormatFileV1 && legacy {
				var meta metaCacheEntry
				meta.metadata, err = xioutil.ReadFile(pathJoinBuf(sb, volumeDir, current, entry))
				diskHealthCheckOK(ctx, err)
				if err != nil {
					if metaWalk && !osIsNotExist(err) {
						return err
					}
					if !IsErrIgnored(err, io.EOF, io.ErrUnexpectedEOF) {
						internalLogIf(ctx, err)
					}
					continue
				}
				meta.name = strings.TrimSuffix(entry, xlStorageFormatFileV1)
				meta.name = strings.TrimSuffix(meta.name, SlashSeparator)
				meta.name = decodeDirObject(pathJoinBuf(sb, current, meta.name))

				if err := send(meta); err != nil {
					return err
				}
			}
			// Skip all other files.
		}

		// Process in sort order.
		sort.Strings(entries)
		dirStack := make([]string, 0, 5)
		prefix = "" // Remove prefix after first level as we have already filtered the list.

		for _, entry := range entries {
			if contextCanceled(ctx) {
				return ctx.Err()
			}
			if opts.Limit > 0 && objsReturned >= opts.Limit {
				return nil
			}
			if entry == "" {
				continue
			}
			meta := metaCacheEntry{name: pathJoinBuf(sb, current, entry)}

			// If directory entry on stack before this, pop it now.
			for len(dirStack) > 0 && dirStack[len(dirStack)-1] < meta.name {
				pop := dirStack[len(dirStack)-1]
				select {
				case <-ctx.Done():
					return ctx.Err()
				case out <- metaCacheEntry{name: pop}:
				}
				if opts.Recursive {
					// Scan folder we found. Should be in correct sort order where we are.
					err := scanDir(pop)
					if err != nil {
						if metaWalk || errors.Is(err, context.Canceled) {
							return err
						}
						internalLogIf(ctx, err)
					}
				}
				dirStack = dirStack[:len(dirStack)-1]
				if opts.Limit > 0 && objsReturned >= opts.Limit {
					// The scan stopped at the limit. Any later entry
					// would skip the rest of that directory.
					return nil
				}
			}

			// All objects will be returned as directories, there has been no object check yet.
			// Check it by attempting to read metadata.
			diskName := encodeDirObject(meta.name)

			if s.walkReadMu != nil {
				s.walkReadMu.Lock()
			}
			meta.metadata, err = s.readMetadata(ctx, pathJoinBuf(sb, volumeDir, diskName, xlStorageFormatFile))
			if s.walkReadMu != nil {
				s.walkReadMu.Unlock()
			}
			diskHealthCheckOK(ctx, err)
			if (osIsNotExist(err) || isSysErrIsDir(err)) && legacy {
				meta.metadata, err = xioutil.ReadFile(pathJoinBuf(sb, volumeDir, diskName, xlStorageFormatFileV1))
				diskHealthCheckOK(ctx, err)
			}
			objectHere := err == nil
			if !objectHere && !osIsNotExist(err) && !isSysErrIsDir(err) {
				if metaWalk && !isSysErrNotDir(err) {
					return err
				}
				continue
			}
			explicitDir := hasSuffixByte(entry, SlashSeparatorChar)
			dir := pathJoinBuf(sb, volumeDir, diskName)
			links := 0
			if !legacyFS && !explicitDir {
				links = dirLinkCount(dir)
			}
			if objectHere {
				// Inspect the metadata before send transfers its buffer to the writer.
				leaf := links >= 2 && objectLeaf(dir, links, meta.metadata, legacy)
				if err := send(meta); err != nil {
					return err
				}
				if leaf || explicitDir || (opts.Limit > 0 && objsReturned >= opts.Limit) {
					continue
				}
			} else {
				if explicitDir || links == 2 {
					continue
				}
				if links > 2 {
					dirStack = append(dirStack, meta.name+slashSeparator)
					continue
				}
			}
			// In a flat scan the children will be resolved by scanDir. A
			// delimiter scan must prove a visible descendant before it emits
			// a prefix, since it will not visit the children again.
			var visible visibleMetadata
			if objectHere {
				// A parent object owns part files, so a physical directory alone
				// cannot establish the presence of a child key.
				if opts.Recursive {
					visible = func(string) (bool, error) { return true, nil }
				} else {
					visible = func(path string) (bool, error) {
						buf, err := s.readMetadata(ctx, path)
						if err != nil {
							return false, err
						}
						defer metaDataPoolPut(buf)
						e := metaCacheEntry{metadata: buf}
						return !e.isAllFreeVersions() && (opts.IncludeDeleted || !e.isLatestDeletemarker()), nil
					}
				}
			}
			branch, err := namespaceDirectory(ctx, dir, false, legacy, visible)
			if err != nil {
				return err
			}
			if branch {
				dirStack = append(dirStack, meta.name+slashSeparator)
			}
		}

		// If directory entry left on stack, pop it now.
		for len(dirStack) > 0 {
			if opts.Limit > 0 && objsReturned >= opts.Limit {
				return nil
			}
			if contextCanceled(ctx) {
				return ctx.Err()
			}
			pop := dirStack[len(dirStack)-1]
			select {
			case <-ctx.Done():
				return ctx.Err()
			case out <- metaCacheEntry{name: pop}:
			}
			if opts.Recursive {
				// Scan folder we found. Should be in correct sort order where we are.
				if err := scanDir(pop); err != nil {
					if metaWalk {
						return err
					}
					internalLogIf(ctx, err)
				}
			}
			dirStack = dirStack[:len(dirStack)-1]
		}
		return nil
	}

	// Stream output.
	return scanDir(opts.BaseDir)
}

func (p *xlStorageDiskIDCheck) WalkDir(ctx context.Context, opts WalkDirOptions, wr io.Writer) (err error) {
	if err := p.checkID(opts.DiskID); err != nil {
		return err
	}
	ctx, done, err := p.TrackDiskHealth(ctx, storageMetricWalkDir, opts.Bucket, opts.BaseDir)
	if err != nil {
		return err
	}
	defer done(0, &err)

	return p.storage.WalkDir(ctx, opts, wr)
}

// WalkDir will traverse a directory and return all entries found.
// On success a meta cache stream will be returned, that should be closed when done.
func (client *storageRESTClient) WalkDir(ctx context.Context, opts WalkDirOptions, wr io.Writer) error {
	// Ensure remote has the same disk ID.
	opts.DiskID = *client.diskID.Load()
	b, err := opts.MarshalMsg(grid.GetByteBuffer()[:0])
	if err != nil {
		return toStorageErr(err)
	}

	st, err := client.gridConn.NewStream(ctx, grid.HandlerWalkDir, b)
	if err != nil {
		return toStorageErr(err)
	}
	return toStorageErr(st.Results(func(in []byte) error {
		_, err := wr.Write(in)
		return err
	}))
}

// WalkDirHandler - remote caller to list files and folders in a requested directory path.
func (s *storageRESTServer) WalkDirHandler(ctx context.Context, payload []byte, _ <-chan []byte, out chan<- []byte) (gerr *grid.RemoteErr) {
	var opts WalkDirOptions
	_, err := opts.UnmarshalMsg(payload)
	if err != nil {
		return grid.NewRemoteErr(err)
	}

	if !s.checkID(opts.DiskID) {
		return grid.NewRemoteErr(errDiskNotFound)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	return grid.NewRemoteErr(s.getStorage().WalkDir(ctx, opts, grid.WriterToChannel(ctx, out)))
}
