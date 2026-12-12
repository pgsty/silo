// Copyright (c) 2026 Feng Ruohang
//
// This file is part of Silo Object Storage.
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
	"errors"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// objectPathError identifies a rejected object component on the local drive,
// before RPC serialization and quorum voting. Never infer a component limit
// from the OS or the key alone: mounts can accept different names.
func (s *xlStorage) objectPathError(err error, volume, object string) error {
	if err == nil {
		return nil
	}
	// A bare errno has no path. Its text would be decoded as a key error.
	if err == unix.ENAMETOOLONG {
		return errors.New(storagePathTooLong)
	}
	if isMinioMetaBucketName(volume) {
		return err
	}
	if err == errFileNameTooLong {
		// Preserve the existing rune limit for the stored object name,
		// including the directory marker. A nested WriteMetadata may
		// also have confirmed the component already.
		if checkPathLength(pathJoin(s.drivePath, volume)) == errFileNameTooLong {
			return errors.New(storagePathTooLong)
		}
		return err
	}
	// A rename has two operands. Only a metadata open or mkdir can
	// unambiguously identify a path in the destination bucket. At PATH_MAX
	// the kernel rejects the entire pathname before resolving any component.
	pe, ok := err.(*os.PathError)
	if !ok || pe.Err != unix.ENAMETOOLONG || len(pe.Path) >= unix.PathMax {
		return err
	}
	dir := pathJoin(s.drivePath, volume)
	rel, ok := strings.CutPrefix(pe.Path, dir+SlashSeparator)
	if !ok {
		return err
	}
	// The final slash of a directory object is stored as __XLDIR__.
	// Probe that exact name, without any drive prefix or metadata file.
	components := object
	switch pe.Op {
	case "open":
		if rel != object+SlashSeparator+xlStorageFormatFile && rel != object+SlashSeparator+xlStorageFormatFileV1 {
			return err
		}
	case "mkdir":
		// Creating parents can stop before the last component of the key.
		if rel != object {
			if !strings.HasPrefix(object, rel+SlashSeparator) {
				return err
			}
			components = rel
		}
	default:
		return err
	}

	// Recheck one directory name at a time, without following symlinks.
	// Only ENAMETOOLONG on a single key component proves a name error.
	const flags = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
	fd, openErr := unix.Open(dir, flags, 0)
	if openErr != nil {
		return err
	}
	for part := range strings.SplitSeq(components, SlashSeparator) {
		next, lookupErr := unix.Openat(fd, part, flags, 0)
		unix.Close(fd)
		if lookupErr == unix.ENAMETOOLONG {
			return errFileNameTooLong
		}
		if lookupErr != nil {
			return err
		}
		fd = next
	}
	unix.Close(fd)
	return err
}
