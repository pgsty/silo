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
	pathutil "path"
)

// A late worker can overlap a heal that replaces part files before publishing
// xl.meta. Track that overlap on the drive, even if the heal finishes first.
// Only a move into the same directory during cleanup has to wait.
type dataDirMove struct {
	users    int
	shared   bool
	cleaning chan struct{}
}

func (s *xlStorage) beginDataMove(ctx context.Context, path string) {
	s.Lock()
	if s.dataMoves == nil {
		s.dataMoves = make(map[string]dataDirMove)
	}
	move := s.dataMoves[path]
	move.users++
	move.shared = move.users > 1
	s.dataMoves[path] = move
	s.Unlock()
	if move.cleaning != nil {
		select {
		case <-move.cleaning:
		case <-ctx.Done():
		}
	}
}

func (s *xlStorage) endDataMove(path string) {
	s.Lock()
	move := s.dataMoves[path]
	move.users--
	if move.users == 0 {
		delete(s.dataMoves, path)
	} else {
		s.dataMoves[path] = move
	}
	s.Unlock()
}

// Only a successful whole-directory move from staging gives us ownership of
// the new shards. A historical version with missing parts may already name
// the directory, and a late worker may find another publication in xl.meta.
func (s *xlStorage) discardFailedOverwrite(ctx context.Context, metaPath, dataPath string, before []byte, staged *xlMetaV2, versionID string) error {
	s.Lock()
	move := s.dataMoves[dataPath]
	if move.users != 1 || move.shared {
		s.Unlock()
		return nil
	}
	move.cleaning = make(chan struct{})
	s.dataMoves[dataPath] = move
	s.Unlock()
	defer close(move.cleaning)

	dir := pathutil.Base(dataPath)
	_, v, err := staged.findVersionStr(versionID)
	if err != nil {
		return err
	}
	if v.Type != ObjectType || v.getDataDir() != dir || dir == emptyUUID {
		return errFileCorrupt
	}
	var owned bool
	if err := walkRetiredParts(before, dir, func(*xlMetaV2Version) error {
		owned = true
		return nil
	}); err != nil || owned {
		return err
	}
	if err := checkDeleteSnapshot(ctx, metaPath, before); err != nil {
		return err
	}
	// A child may now own the directory root. Remove only the staged
	// manifest's part files and leave any other entries in place.
	if cleared, err := removeResidualParts(ctx, dataPath, v); !cleared || err != nil {
		return err
	}
	_, err = removeEmptyDataDir(ctx, dataPath, nil)
	return err
}
