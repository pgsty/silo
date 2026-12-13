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
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestMultipartUnselectedParts(t *testing.T) {
	ctx := t.Context()
	z, bucket := bulkDeletePools(t, 1)
	versioned := getRandomBucketName()
	if err := z.MakeBucket(ctx, versioned, MakeBucketOptions{VersioningEnabled: true}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		action string
		keep   []int
	}{
		{"delete", []int{1}},
		{"batch", []int{1, 3}},
		{"overwrite", []int{3}},
		{"version", []int{1, 2}},
		{"shared", []int{2}},
	} {
		t.Run(tc.action, func(t *testing.T) {
			key := tc.action
			b := bucket
			opts := ObjectOptions{}
			if key == "version" || key == "shared" {
				b, opts.Versioned = versioned, true
			}
			up, err := z.NewMultipartUpload(ctx, b, key, opts)
			if err != nil {
				t.Fatal(err)
			}
			var want bytes.Buffer
			var parts []CompletePart
			var files []string
			for _, n := range []int{1, 2, 3, globalMaxPartID} {
				size := 4096
				if n == 1 && len(tc.keep) > 1 {
					size = globalMinPartSize
				}
				body := bytes.Repeat([]byte{byte(n)}, size)
				p, err := z.PutObjectPart(ctx, b, key, up.UploadID, n, mustGetPutObjReader(t, bytes.NewReader(body), int64(size), "", ""), opts)
				if err != nil {
					t.Fatal(err)
				}
				if slices.Contains(tc.keep, n) {
					parts = append(parts, CompletePart{PartNumber: n, ETag: p.ETag})
					files = append(files, fmt.Sprintf("part.%d", n))
					want.Write(body)
				}
			}

			// Save real upload shards and sidecars to recreate an object
			// completed before the upgrade, including a skipped tail.
			set := z.serverPools[0].getHashedSet(key)
			fi, _, err := set.checkUploadIDExists(ctx, b, key, up.UploadID, true)
			if err != nil {
				t.Fatal(err)
			}
			disks := set.getDisks()
			old := make(map[string][]byte)
			for i, d := range disks {
				stage := filepath.Join(d.Endpoint().Path, minioMetaMultipartBucket, set.getUploadIDDir(b, key, up.UploadID), fi.DataDir)
				for _, suffix := range []string{"", ".meta"} {
					name := fmt.Sprintf("part.%d%s", globalMaxPartID, suffix)
					buf, err := os.ReadFile(filepath.Join(stage, name))
					if err != nil {
						t.Fatal(err)
					}
					old[filepath.Join(d.Endpoint().Path, b, key, fi.DataDir, name)] = buf
				}
				// An interrupted upload may leave files on just one drive.
				if key == "delete" && i != 0 {
					if err := os.Remove(filepath.Join(stage, "part.2")); err != nil {
						t.Fatal(err)
					}
				}
			}

			oi, err := z.CompleteMultipartUpload(ctx, b, key, up.UploadID, parts, opts)
			if err != nil {
				t.Fatal(err)
			}
			if got := bulkDeleteBody(t, z, b, key, oi.VersionID); got != want.String() {
				t.Fatalf("completed body differs, got %d bytes", len(got))
			}
			for _, d := range disks {
				dir := filepath.Join(d.Endpoint().Path, b, key, fi.DataDir)
				entries, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				var names []string
				for _, entry := range entries {
					names = append(names, entry.Name())
				}
				if !slices.Equal(names, files) {
					t.Errorf("published %v, want %v", names, files)
				}
			}

			for path, data := range old {
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			child := pathJoin(key, fi.DataDir, "part.9.meta")
			if key == "overwrite" || key == "delete" {
				nullQuorumPut(t, z, b, child, []byte("independent"), ObjectOptions{})
			}
			switch key {
			case "batch":
				_, errs := z.DeleteObjects(ctx, b, []ObjectToDelete{{ObjectV: ObjectV{ObjectName: key}}}, opts)
				err = errs[0]
			case "overwrite":
				nullQuorumPut(t, z, b, key, []byte("new"), opts)
				if got := bulkDeleteBody(t, z, b, key, ""); got != "new" {
					t.Fatalf("replacement: %q", got)
				}
			case "shared":
				oi.metadataOnly, oi.versionOnly = true, true
				copied, err := z.CopyObject(ctx, b, key, b, key, oi, ObjectOptions{VersionID: oi.VersionID}, opts)
				if err != nil {
					t.Fatal(err)
				}
				opts.VersionID = oi.VersionID
				if _, err := z.DeleteObject(ctx, b, key, opts); err != nil {
					t.Fatal(err)
				}
				if got := bulkDeleteBody(t, z, b, key, copied.VersionID); got != want.String() {
					t.Fatal("deleting one version damaged the shared copy")
				}
				for path := range old {
					if _, err := os.Stat(path); err != nil {
						t.Fatalf("retired a shared directory: %v", err)
					}
				}
				oi = copied
				fallthrough
			default:
				opts.VersionID = oi.VersionID
				_, err = z.DeleteObject(ctx, b, key, opts)
			}
			if err != nil {
				t.Fatal(err)
			}
			for path := range old {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Errorf("unselected file remains after %s: %s (%v)", key, path, err)
				}
			}
			if key == "overwrite" || key == "delete" {
				if got := bulkDeleteBody(t, z, b, child, ""); got != "independent" {
					t.Fatalf("child: %q", got)
				}
			}
		})
	}
}

func TestUnselectedPartOwnership(t *testing.T) {
	obj := &xlMetaV2Object{ErasureM: 2, ErasureBlockSize: blockSizeV2, PartNumbers: []int{1, 3}}
	dir := t.TempDir()
	meta := func(n int) []byte {
		t.Helper()
		p := ObjectPartInfo{Number: n, Size: 4, ActualSize: 4, ModTime: UTCNow(), ETag: "test"}
		b, err := p.MarshalMsg(nil)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	shard := make([]byte, 2+DefaultBitrotAlgorithm.New().Size())
	keep := map[string][]byte{
		"part.2": shard, // no sidecar
		"part.4": shard, "part.4.meta": []byte("invalid"),
		"part.5": shard, "part.5.meta": meta(4),
		"part.6": []byte("wrong size"), "part.6.meta": meta(6),
		"part.07": shard, "part.07.meta": meta(7),
		"part.8/xl.meta": []byte("child"), "part.8.meta": meta(8),
		"part.9": shard, "part.9.meta/xl.meta": []byte("child"),
		"part.10": shard, "part.10.meta.bak": meta(10),
	}
	for name, data := range keep {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A regular shard at the root of an independent legacy or migrated
	// object may match a stale upload sidecar, even in size.
	for _, name := range []string{xlStorageFormatFileV1, xlStorageFormatFile, ""} {
		if name != "" {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("child"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for file, data := range map[string][]byte{"part.11": shard, "part.11.meta": meta(11), "part.12.meta": meta(12)} {
			if err := os.WriteFile(filepath.Join(dir, file), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := removeUnselectedParts(t.Context(), dir, obj); err != nil {
			t.Fatal(err)
		}
		for _, file := range []string{"part.11", "part.11.meta", "part.12.meta"} {
			_, err := os.Stat(filepath.Join(dir, file))
			if name == "" && !os.IsNotExist(err) || name != "" && err != nil {
				t.Errorf("child marker %q, %s: %v", name, file, err)
			}
		}
		if name != "" {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, want := range keep {
		if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || !bytes.Equal(got, want) {
			t.Errorf("unclaimed %s changed: %v", name, err)
		}
	}
}

type missingMultipartStageDisk struct{ StorageAPI }

func (d missingMultipartStageDisk) ListDir(ctx context.Context, origvolume, volume, dir string, count int) ([]string, error) {
	if volume == minioMetaMultipartBucket {
		return nil, errFileNotFound
	}
	return d.StorageAPI.ListDir(ctx, origvolume, volume, dir, count)
}

type failMultipartPruneDisk struct{ StorageAPI }

func (d failMultipartPruneDisk) DeleteBulk(ctx context.Context, volume string, paths ...string) error {
	for _, name := range paths {
		if volume == minioMetaMultipartBucket && filepath.Base(name) == "part.2" {
			return errFaultyDisk
		}
	}
	return d.StorageAPI.DeleteBulk(ctx, volume, paths...)
}

func TestMultipartPruneRetry(t *testing.T) {
	// This fixture requires a write quorum of three on four drives.
	setTestStandardParity(t, 2)
	ctx := t.Context()
	z, bucket := bulkDeletePools(t, 1)
	const key = "retry"
	up, err := z.NewMultipartUpload(ctx, bucket, key, ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var selected []CompletePart
	for n := 1; n <= 2; n++ {
		body := []byte{byte(n)}
		part, err := z.PutObjectPart(ctx, bucket, key, up.UploadID, n, mustGetPutObjReader(t, bytes.NewReader(body), 1, "", ""), ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if n == 1 {
			selected = append(selected, CompletePart{PartNumber: n, ETag: part.ETag})
		}
	}
	disks, swap := installListingDiskSwitch(z.serverPools[0].getHashedSet(key))
	defer swap(disks)
	missing := slices.Clone(disks)
	for i, disk := range disks {
		missing[i] = missingMultipartStageDisk{disk}
	}
	swap(missing)
	if _, err := z.CompleteMultipartUpload(ctx, bucket, key, up.UploadID, selected, ObjectOptions{}); !isErrWriteQuorum(err) {
		t.Fatalf("lost staging after part validation must be retryable: %v", err)
	}
	failed := slices.Clone(disks)
	for i := range 2 {
		failed[i] = failMultipartPruneDisk{disks[i]}
	}
	swap(failed)
	if _, err := z.CompleteMultipartUpload(ctx, bucket, key, up.UploadID, selected, ObjectOptions{}); !isErrWriteQuorum(err) {
		t.Fatalf("completion without a clean write quorum: %v", err)
	}
	// A failed completion must leave the selected parts usable. With a
	// quorum ready, the remaining dirty drive must not publish its directory.
	failed = slices.Clone(failed)
	failed[1] = disks[1]
	swap(failed)
	if _, err := z.CompleteMultipartUpload(ctx, bucket, key, up.UploadID, selected, ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	swap(disks)
	if _, err := disks[0].ReadVersion(ctx, "", bucket, key, "", ReadOptions{}); err != errFileNotFound {
		t.Fatalf("drive with skipped files published a version: %v", err)
	}
	if got := bulkDeleteBody(t, z, bucket, key, ""); got != "\x01" {
		t.Fatalf("retried body: %q", got)
	}
}
