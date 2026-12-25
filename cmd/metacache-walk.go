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
	"os"
	"path"
	"slices"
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

	// SkipSetCaches omits set-local cache objects during decommission.
	SkipSetCaches bool `msg:"SkipSetCaches,omitempty"`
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
	// Stream the first levels depth-first so a single live child can
	// establish a wide prefix without allocating every sibling path.
	// Bound simultaneous open directories even on very deep keys.
	const maxOpenDirs = 4
	// At the descriptor limit, close the directory before descending.
	// Keep just the first few names until we know we need more.
	const firstBatch = 8
	type siblings struct {
		dir   string
		names []string
		next  int
		more  bool
	}
	var visit func(string, int) (bool, error)
	visit = func(dir string, depth int) (bool, error) {
		// Finish this subtree before resuming a streaming ancestor.
		var pending []siblings
		var skip []string
		for {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			var found bool
			var probeErr error
			children := siblings{dir: dir}
			// Resume by name, not by offset. Concurrent changes may
			// reorder the directory between opens.
			canDefer := skip == nil
			err := readDirEntries(dir, true, func(name string, typ os.FileMode) error {
				if probeErr = ctx.Err(); probeErr != nil {
					return errDoneForNow
				}
				switch {
				case typ.IsDir():
					if visible == nil {
						found = true
						return errDoneForNow
					}
					if depth == maxOpenDirs {
						if slices.Contains(skip, name) {
							return nil
						}
						if canDefer && len(children.names) == firstBatch {
							children.more = true
							return errDoneForNow
						}
						children.names = append(children.names, name)
						return nil
					}
					found, probeErr = visit(pathJoin(dir, name), depth+1)
				case typ.IsRegular() && (includeSelf || dir != root) &&
					(name == xlStorageFormatFile || legacy && name == xlStorageFormatFileV1):
					if visible == nil {
						found = true
						return errDoneForNow
					}
					canDefer = false // Never repeat a metadata read on resume.
					found, probeErr = visible(pathJoin(dir, name))
					if osIsNotExist(probeErr) || isSysErrIsDir(probeErr) || isSysErrNotDir(probeErr) {
						probeErr = nil
					}
				}
				// readDirEntries only stops on errDoneForNow.
				if found || probeErr != nil {
					return errDoneForNow
				}
				return nil
			})
			if err != nil {
				return false, err
			}
			if err := ctx.Err(); err != nil {
				return false, err
			}
			if found || probeErr != nil {
				return found, probeErr
			}
			if len(children.names) != 0 {
				pending = append(pending, children)
			}
			if len(pending) == 0 {
				return false, nil
			}
			group := &pending[len(pending)-1]
			if group.next < len(group.names) {
				dir, skip = pathJoin(group.dir, group.names[group.next]), nil
				group.next++
				if group.next < len(group.names) || group.more {
					continue
				}
			} else {
				// The batch was hidden. Reopen once to collect the rest.
				dir, skip = group.dir, group.names
			}
			pending = pending[:len(pending)-1]
		}
	}
	return visit(root, 1)
}

// dirMarkerTooLong reports whether only the encoded directory name is
// unrepresentable. The directory itself can still have children.
func dirMarkerTooLong(err error, marker string) bool {
	dir, name := path.Split(marker)
	if err == errFileNameTooLong {
		// The storage check also enforces whole-path limits. Require the
		// last component to fail on its own and the original path to fit.
		return checkPathLength(name) == errFileNameTooLong &&
			checkPathLength(decodeDirObject(marker)+xlStorageFormatFile) == nil
	}
	pe, ok := err.(*os.PathError)
	if !ok || pe.Op != "open" || !isSysErrTooLong(pe.Err) {
		return false
	}
	// Filesystems count names differently. Compare the two names relative
	// to their parent so a long path or symlink target still fails the walk.
	parent, err := os.OpenRoot(dir)
	if err != nil {
		return false
	}
	defer parent.Close()
	if _, err := parent.Lstat(name); !isSysErrTooLong(err) {
		return false
	}
	_, err = parent.Lstat(strings.TrimSuffix(name, globalDirSuffix))
	return err == nil || osIsNotExist(err)
}

// WalkDir will traverse a directory and return all entries found.
// On success a sorted meta cache stream will be returned.
// Metadata has data stripped, if any.
// The function tries to quit as fast as the context is canceled to avoid further drive IO
func (s *xlStorage) WalkDir(ctx context.Context, opts WalkDirOptions, wr io.Writer) (err error) {
	if !validListBaseDir(opts.BaseDir) {
		return errFileAccessDenied
	}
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

	// A missing or malformed manifest says nothing about its children.
	// Skip only format errors in user buckets. In particular,
	// an unexpected EOF from the drive itself is not a decoding error.
	read := func(path string, tryLegacy bool) ([]byte, error) {
		if s.walkReadMu != nil {
			s.walkReadMu.Lock()
			defer s.walkReadMu.Unlock()
		}
		buf, err := s.readMetadata(ctx, path)
		diskHealthCheckOK(ctx, err)
		if tryLegacy && legacy && (osIsNotExist(err) || isSysErrIsDir(err)) {
			buf, err = s.readMetadata(ctx, strings.TrimSuffix(path, xlStorageFormatFile)+xlStorageFormatFileV1)
			diskHealthCheckOK(ctx, err)
		}
		if ctx.Err() != nil {
			metaDataPoolPut(buf)
			return nil, ctx.Err()
		}
		if err == nil && len(buf) == 0 {
			metaDataPoolPut(buf)
			err = errFileCorrupt
		}
		if err == nil {
			return buf, nil
		}
		if osIsNotExist(err) || isSysErrIsDir(err) || isSysErrNotDir(err) {
			return nil, nil
		}
		if !metaWalk && (errors.Is(err, errFileCorrupt) || errors.Is(err, errUnsupportedXLVersion)) {
			internalLogOnceIf(ctx, err, "metacache-walk-read-metadata")
			return nil, nil
		}
		return nil, err
	}

	// Only the first non-free version matters to a delimiter probe.
	visibleObject := func(path string) (bool, error) {
		buf, err := read(path, false)
		if err != nil || buf == nil {
			return false, err
		}
		defer metaDataPoolPut(buf)
		index, _, err := isIndexedMetaV2(buf)
		if index != nil {
			return !index.AllHidden(!opts.IncludeDeleted), nil
		}
		if err == nil {
			e := metaCacheEntry{metadata: buf}
			if _, err = e.xlmeta(); err == nil {
				return !e.isAllFreeVersions() && (opts.IncludeDeleted || !e.isLatestDeletemarker()), nil
			}
		}
		// Only in-memory index or legacy decoding can fail here.
		if !metaWalk {
			internalLogOnceIf(ctx, err, "metacache-walk-read-metadata")
			return false, nil
		}
		return false, err
	}

	// Include an explicit directory object before its descendants.
	if HasSuffix(opts.BaseDir, SlashSeparator) {
		markerMeta := pathJoin(volumeDir, encodeDirObject(opts.BaseDir), xlStorageFormatFile)
		metadata, err := read(markerMeta, true)
		if err != nil && !dirMarkerTooLong(err, path.Dir(markerMeta)) {
			return err
		}
		if metadata != nil {
			if err := send(metaCacheEntry{name: opts.BaseDir, metadata: metadata}); err != nil {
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
			if err != errFileNotFound {
				return err
			}
			// A disappeared metadata volume is a failed walk. An
			// absent prefix on an accessible volume is an empty one.
			if metaWalk {
				if accessErr := Access(volumeDir); accessErr != nil {
					return convertAccessError(accessErr, errVolumeAccessDenied)
				}
			}
			if opts.ReportNotFound && current == opts.BaseDir {
				return errFileNotFound
			}
			return ctx.Err()
		}
		diskHealthCheckOK(ctx, err)
		if len(entries) == 0 {
			return ctx.Err()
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
				// A directory marker and children under the literal disk name
				// sort separately. Keep both candidates for the metadata pass.
				if base, ok := strings.CutSuffix(entry, globalDirSuffixWithSlash); ok && base != "" {
					name := base + slashSeparator
					if name >= forward && strings.HasPrefix(name, prefix) {
						entries = append(entries, name)
					}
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
			if current != opts.BaseDir || opts.SkipSetCaches && isSetLocalCache(opts.Bucket, current) {
				continue
			}
			if entry != xlStorageFormatFile && (!legacy || entry != xlStorageFormatFileV1) {
				continue
			}
			buf, err := read(pathJoinBuf(sb, volumeDir, current, entry), false)
			if err != nil {
				return err
			}
			if buf != nil {
				if err := send(metaCacheEntry{name: decodeDirObject(current), metadata: buf}); err != nil {
					return err
				}
			}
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
					if err := scanDir(pop); err != nil {
						return err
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

			// The marker candidate owns the metadata of a suffixed directory.
			// Visit its literal name and skipped set caches for children only.
			if !strings.HasSuffix(entry, globalDirSuffix) && (!opts.SkipSetCaches || !isSetLocalCache(opts.Bucket, meta.name)) {
				meta.metadata, err = read(pathJoinBuf(sb, volumeDir, diskName, xlStorageFormatFile), true)
				if err != nil {
					return err
				}
			}
			objectHere := meta.metadata != nil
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
				if opts.Recursive && links > 2 {
					dirStack = append(dirStack, meta.name+slashSeparator)
					continue
				}
			}
			// In a flat scan the children will be resolved by scanDir. A
			// delimiter scan must prove a visible descendant before it emits
			// a prefix, since it will not visit the children again.
			var visible visibleMetadata
			if !opts.Recursive {
				// A plain directory can also contain only hidden versions, even
				// when its stored ancestor is on another erasure set.
				visible = visibleObject
			} else if objectHere {
				// An object's own part directories do not establish a branch.
				visible = func(string) (bool, error) { return true, nil }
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
					return err
				}
			}
			dirStack = dirStack[:len(dirStack)-1]
		}
		return ctx.Err()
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
