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
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/minio/madmin-go/v3"
	xhttp "github.com/minio/minio/internal/http"
)

// Lose the staged xl.meta on every drive after its external shard has moved.
// The original object must remain readable and no scanner pass should be needed.
func TestExternalOverwriteMissingCommit(t *testing.T) {
	z := configPools(t, 4)
	bucket, router, err := initAPIHandlerTest(t.Context(), z, nil, MakeBucketOptions{})
	if err != nil {
		t.Fatal(err)
	}
	const key = "overwrite"
	old := bytes.Repeat([]byte("A"), 1<<20)
	nullQuorumPut(t, z, bucket, key, old, ObjectOptions{})
	disks := z.serverPools[0].getHashedSet(key).getDisks()
	moved := make(chan string, len(disks))
	traceOSCalls(t, func(tr madmin.TraceInfo) {
		if tr.FuncName != "os.Rename" {
			return
		}
		src, dst, ok := strings.Cut(tr.Path, " -> ")
		if !ok || !strings.HasSuffix(filepath.ToSlash(filepath.Dir(dst)), "/"+bucket+"/"+key) || !validRetiredDataDir(filepath.Base(dst)) {
			return
		}
		if err := os.Remove(filepath.Join(filepath.Dir(filepath.Clean(src)), xlStorageFormatFile)); err != nil {
			t.Errorf("remove staged metadata: %v", err)
		}
		select {
		case moved <- dst:
		default:
			t.Errorf("extra data move to %s", dst)
		}
	})
	url := makeTestTargetURL("", bucket, key, nil)
	res := multipartConditionRequest(t, router, http.MethodPut, url, strings.Repeat("B", len(old)), nil)
	if res.Code != http.StatusServiceUnavailable || len(moved) != len(disks) {
		t.Fatalf("PUT status %d, moved %d of %d shards: %s", res.Code, len(moved), len(disks), res.Body.String())
	}
	for range disks {
		dir := <-moved
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("unpublished data directory %s remains: %v", dir, err)
		}
	}
	got := nullQuorumRequest(t, router, http.MethodGet, url)
	if got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), old) {
		t.Fatalf("original object lost: GET status %d, %d bytes", got.Code, got.Body.Len())
	}
}

// Exercise the reverse ordering too. Once cleanup owns a directory, a
// late heal must wait for the last unlink before replacing its shards.
func TestDataMoveDuringCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		s := &xlStorage{dataMoves: map[string]dataDirMove{"dir": {users: 1, cleaning: release}}}
		start := func(ctx context.Context, path string) <-chan error {
			done := make(chan error, 1)
			go func() {
				s.beginDataMove(ctx, path)
				defer s.endDataMove(path)
				done <- ctx.Err()
			}()
			return done
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		heal, retry := start(t.Context(), "dir"), start(ctx, "dir")
		other := start(t.Context(), "other")
		synctest.Wait()
		if len(heal) != 0 || len(retry) != 0 || len(other) != 1 {
			t.Fatal("only moves to the directory being cleaned must wait")
		}
		cancel()
		if err := <-retry; err != context.Canceled {
			t.Fatal(err)
		}
		close(release)
		if err := <-heal; err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		s.endDataMove("dir")
		if len(s.dataMoves) != 0 {
			t.Fatal("stale directory claims", s.dataMoves)
		}
	})
}

func TestXLStorageAbortExternalOverwrite(t *testing.T) {
	for _, tc := range []struct {
		name string
		keep string // expected part.1 at the destination, empty if discarded
	}{
		{"cancel", ""},
		{"backup-failure", ""},
		{"cancel-after-backup", ""},
		{"child", ""},
		{"multipart-retry", ""},
		{"data-move-failure", "other"},
		{"legacy-child", "new"},
		{"history", "new"},
		{"published", "new"},
		{"cancel-after-commit", "new"},
		{"heal", "new"},
		{"overlapping-heal", "repaired"},
		{"restore", "new"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, root, err := newXLStorageTestSetup(t)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			s, ctx := d.storage, t.Context()
			const bucket, key = "test-bucket", "parent"
			if err := s.MakeVol(ctx, bucket); err != nil {
				t.Fatal(err)
			}
			write := func(volume, path, body string) {
				t.Helper()
				if err := s.WriteAll(ctx, volume, path, []byte(body)); err != nil {
					t.Fatal(err)
				}
			}
			check := func(path, want string) {
				t.Helper()
				if got, err := os.ReadFile(path); err != nil || string(got) != want {
					t.Fatalf("%s: got %q, %v, want %q", path, got, err, want)
				}
			}
			old := newFileInfo(key, 2, 2)
			old.DataDir, old.Erasure.Index, old.ModTime, old.Size = mustGetUUID(), 1, UTCNow(), 3
			old.AddObjectPart(1, "", 3, 3, old.ModTime, nil, nil)
			if err := s.WriteMetadata(ctx, "", bucket, key, old); err != nil {
				t.Fatal(err)
			}
			write(bucket, pathJoin(key, old.DataDir, "part.1"), "old")

			next := old
			next.DataDir = mustGetUUID()
			src, stage := minioMetaTmpBucket, mustGetUUID()
			part := pathJoin(stage, next.DataDir, "part.1")
			dst := filepath.Join(root, bucket, key, next.DataDir)
			meta := filepath.Join(root, bucket, key, xlStorageFormatFile)
			opts := RenameOptions{RetireID: mustGetUUID()}
			call, cancel := context.WithCancel(ctx)
			defer cancel()
			var finishHeal func()
			trigger, inject, want := dst, cancel, context.Canceled
			switch tc.name {
			case "backup-failure", "cancel-after-backup":
				name, _ := rollbackFileName(opts.RetireID)
				vol, backup := rollbackPath(bucket, pathJoin(key, old.DataDir), name)
				if tc.name == "backup-failure" {
					// A directory at the backup path refuses the metadata rename.
					write(vol, pathJoin(backup, "keep"), "unrelated")
					inject = nil
				} else {
					trigger = filepath.Join(root, vol, backup)
				}
			case "child":
				write(src, pathJoin(stage, next.DataDir, "child", xlStorageFormatFile), "child")
				write(src, pathJoin(stage, next.DataDir, "part.9"), "other")
			case "multipart-retry":
				src = minioMetaMultipartBucket
				next.Size += 3
				next.AddObjectPart(2, "", 3, 3, next.ModTime, nil, nil)
				write(src, pathJoin(stage, next.DataDir, "part.2"), "two")
			case "data-move-failure":
				write(bucket, pathJoin(key, next.DataDir, "part.1"), "other")
				inject = nil
			case "legacy-child":
				write(src, pathJoin(stage, next.DataDir, xlStorageFormatFileV1), string(getXLMetaBytes(1)))
			case "history":
				// An existing version with a missing shard can own the moved file.
				history := next
				history.VersionID = mustGetUUID()
				if err := s.WriteMetadata(ctx, "", bucket, key, history); err != nil {
					t.Fatal(err)
				}
			case "published":
				// A missing source alone cannot prove the data is unused.
				want = errCommitMetaMissing
				inject = func() {
					if err := os.Rename(filepath.Join(root, src, stage, xlStorageFormatFile), meta); err != nil {
						t.Error(err)
					}
				}
			case "cancel-after-commit":
				trigger, want = meta, nil
			case "heal":
				next.SetHealing()
				trigger = filepath.Join(dst, "part.1")
			case "overlapping-heal":
				write(src, pathJoin("heal", next.DataDir, "part.1"), "repaired")
				inject, finishHeal = overlapShardHeal(t, s, bucket, key, next, cancel)
			case "restore":
				next.TransitionStatus = "complete"
				next.Metadata = map[string]string{xhttp.AmzRestore: completedRestoreObj(UTCNow().Add(time.Hour)).String()}
				opts.RetireID = next.DataDir
			}
			write(src, part, "new")
			var fired atomic.Bool
			traceOSCalls(t, func(tr madmin.TraceInfo) {
				if tr.FuncName == "os.Rename" && inject != nil && strings.HasSuffix(filepath.ToSlash(tr.Path), " -> "+filepath.ToSlash(trigger)) && fired.CompareAndSwap(false, true) {
					inject()
				}
			})
			_, err = s.RenameData(call, src, stage, next, bucket, key, opts)
			if finishHeal != nil && fired.Load() {
				finishHeal()
			}
			if inject == nil {
				if err == nil || errors.Is(err, context.Canceled) {
					t.Fatalf("expected a disk error, got %v", err)
				}
			} else if !fired.Load() || !errors.Is(err, want) {
				t.Fatalf("injection fired=%v, got %v, want %v", fired.Load(), err, want)
			}
			check(filepath.Join(root, bucket, key, old.DataDir, "part.1"), "old")
			switch {
			case tc.keep != "":
				check(filepath.Join(dst, "part.1"), tc.keep)
			case tc.name == "child":
				check(filepath.Join(dst, "child", xlStorageFormatFile), "child")
				check(filepath.Join(dst, "part.9"), "other")
				if _, err := os.Stat(filepath.Join(dst, "part.1")); !os.IsNotExist(err) {
					t.Fatalf("unpublished shard: %v", err)
				}
			default:
				if _, err := os.Stat(dst); !os.IsNotExist(err) {
					t.Fatalf("unpublished directory: %v", err)
				}
			}
			if tc.name == "multipart-retry" {
				// Retrying the same upload reuses the directory UUID.
				write(src, part, "one")
				write(src, pathJoin(stage, next.DataDir, "part.2"), "two")
				if _, err := s.RenameData(ctx, src, stage, next, bucket, key, RenameOptions{RetireID: mustGetUUID()}); err != nil {
					t.Fatal(err)
				}
				check(filepath.Join(dst, "part.1"), "one")
				check(filepath.Join(dst, "part.2"), "two")
			}
		})
	}
}

// Pause an actual heal after its part rename, with the old xl.meta still
// visible. The canceled write must leave the new shard for the heal to publish.
func overlapShardHeal(t *testing.T, s *xlStorage, bucket, key string, fi FileInfo, cancel context.CancelFunc) (start, finish func()) {
	t.Helper()
	moved, resume, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	fi.SetHealing()
	target := " -> " + pathJoin(s.drivePath, bucket, key, fi.DataDir, "part.1")
	traceOSCalls(t, func(tr madmin.TraceInfo) {
		if tr.FuncName == "os.Rename" && strings.HasSuffix(tr.Path, target) {
			close(moved)
			<-resume
		}
	})
	start = func() {
		go func() {
			// Inject a filesystem race below the drive guard. Normal
			// same-key publications now serialize before reaching this code.
			_, err := s.renameData(t.Context(), minioMetaTmpBucket, "heal", fi, bucket, key, RenameOptions{RetireID: mustGetUUID()})
			done <- err
		}()
		select {
		case <-moved:
		case <-time.After(5 * time.Second):
			t.Error("heal did not move its shard")
		}
		cancel()
	}
	finish = func() {
		close(resume)
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	return start, finish
}
