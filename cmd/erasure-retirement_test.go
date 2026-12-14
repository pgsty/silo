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
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/bucket/versioning"
)

// Simulate a previous release that ignores both new fields, or a drive
// that commits RenameData but cannot accept the cleanup RPC.
type retirementFaultDisk struct {
	StorageAPI
	oldPeer bool
}

func (d retirementFaultDisk) RenameData(ctx context.Context, sv, sp string, fi FileInfo, dv, dp string, opts RenameOptions) (RenameDataResp, error) {
	if d.oldPeer {
		opts.RetireID = ""
	}
	resp, err := d.StorageAPI.RenameData(ctx, sv, sp, fi, dv, dp, opts)
	if d.oldPeer {
		resp.RetireMode = 0
	}
	return resp, err
}

func (d retirementFaultDisk) Delete(ctx context.Context, vol, path string, opts DeleteOptions) error {
	if opts.OldDataDir != "" {
		if !d.oldPeer {
			return errFaultyDisk
		}
		opts.OldDataDir, opts.RetireID = "", ""
	}
	return d.StorageAPI.Delete(ctx, vol, path, opts)
}

func TestCommittedOverwriteRetirement(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		faults                       int
		oldPeer, external, multipart bool
	}{
		{"half-old-inline", 8, true, false, false},
		{"majority-old-external", 12, true, true, false},
		{"majority-old-multipart", 12, true, true, true},
		{"one-cleanup-failure", 1, false, true, false},
		{"all-cleanup-fail-multipart", 16, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			z, bucket, router := nullQuorumBackend(t)
			const object = "parent"
			set := z.serverPools[0].getHashedSet(object)
			disks, swap := installListingDiskSwitch(set)
			old := []byte("original inline body")
			if tc.external {
				old = bytes.Repeat([]byte("original shard"), 1<<18)
			}
			nullQuorumPut(t, z, bucket, object, old, ObjectOptions{})
			fi, err := disks[0].ReadVersion(ctx, "", bucket, object, "", ReadOptions{})
			if err != nil {
				t.Fatal(err)
			}
			childName := "details"
			if !tc.oldPeer {
				childName = xlStorageFormatFileBackup // a legitimate key component
			}
			child := pathJoin(object, fi.DataDir, childName)
			nullQuorumPut(t, z, bucket, child, []byte("independent child"), ObjectOptions{})
			withFault := slices.Clone(disks)
			for i := range tc.faults {
				withFault[i] = retirementFaultDisk{disks[i], tc.oldPeer}
			}
			swap(withFault)
			defer swap(disks)

			body := []byte("committed replacement")
			method, payload := http.MethodPut, body
			query := url.Values{}
			if tc.multipart {
				up, err := z.NewMultipartUpload(ctx, bucket, object, ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				part, err := z.PutObjectPart(ctx, bucket, object, up.UploadID, 1, mustGetPutObjReader(t, bytes.NewReader(body), int64(len(body)), "", ""), ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				payload, err = xml.Marshal(CompleteMultipartUpload{Parts: []CompletePart{{PartNumber: 1, ETag: part.ETag}}})
				if err != nil {
					t.Fatal(err)
				}
				method = http.MethodPost
				query.Set("uploadId", up.UploadID)
			}
			req, err := newTestSignedRequestV4(method, makeTestTargetURL("", bucket, object, query), int64(len(payload)), bytes.NewReader(payload), globalActiveCred.AccessKey, globalActiveCred.SecretKey, nil)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req.WithContext(ctx))
			if rec.Code != http.StatusOK {
				t.Fatalf("commit returned %d: %s", rec.Code, rec.Body.String())
			}
			etag := strings.Join(rec.Header()["ETag"], ",")
			if tc.multipart {
				var result CompleteMultipartUploadResponse
				if err := xml.Unmarshal(rec.Body.Bytes(), &result); err != nil {
					t.Fatal(err)
				}
				etag = result.ETag
			}
			get := nullQuorumRequest(t, router, http.MethodGet, makeTestTargetURL("", bucket, object, nil))
			if get.Code != http.StatusOK || !bytes.Equal(get.Body.Bytes(), body) || etag == "" || strings.Join(get.Header()["ETag"], ",") != etag {
				t.Fatalf("GET status %d, ETag %q (commit %q), body %q", get.Code, strings.Join(get.Header()["ETag"], ","), etag, get.Body.String())
			}
			// The queue is read from disk after reconnection/upgrade.
			swap(disks)
			partPath := pathJoin(object, fi.DataDir, "part.1")
			if tc.external {
				if _, err = disks[0].StatInfoFile(ctx, bucket, partPath, false); err != nil {
					t.Fatal(err)
				}
			}
			for _, d := range disks {
				set.retryRetirements(ctx, z, d)
			}
			for _, d := range disks {
				root := filepath.Join(d.Endpoint().Path, bucket, object, fi.DataDir)
				entries, err := os.ReadDir(root)
				if err != nil || len(entries) != 1 || entries[0].Name() != childName {
					t.Fatalf("after retry: %v, %v", entries, err)
				}
			}
			get = nullQuorumRequest(t, router, http.MethodGet, makeTestTargetURL("", bucket, child, nil))
			if get.Code != http.StatusOK || get.Body.String() != "independent child" {
				t.Fatalf("child GET: %d %q", get.Code, get.Body.String())
			}
		})
	}
}

func TestHealRetiresOnlyUnsharedDriveParts(t *testing.T) {
	for _, mode := range []string{"overwrite", "transition", "transition-shared"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			r := newRestoreSafetyTest(t, 1, versioning.Enabled)
			body := bytes.Repeat([]byte("external data"), 1<<17)
			versioned := mode != "overwrite"
			opts := ObjectOptions{Versioned: versioned}
			oi, err := r.z.PutObject(ctx, r.bucket, r.object, mustGetPutObjReader(t, bytes.NewReader(body), int64(len(body)), "", ""), opts)
			if err != nil {
				t.Fatal(err)
			}
			set := r.z.serverPools[0].getHashedSet(r.object)
			disks, swap := installListingDiskSwitch(set)
			fi, err := disks[0].ReadVersion(ctx, "", r.bucket, r.object, oi.VersionID, ReadOptions{})
			if err != nil {
				t.Fatal(err)
			}
			child := pathJoin(r.object, fi.DataDir, "details")
			nullQuorumPut(t, r.z, r.bucket, child, []byte("child payload"), ObjectOptions{})
			shared := mode == "transition-shared"
			var copyID string
			if shared {
				src := oi
				src.metadataOnly, src.versionOnly = true, true
				copied, err := r.z.CopyObject(ctx, r.bucket, r.object, r.bucket, r.object, src, ObjectOptions{VersionID: oi.VersionID}, ObjectOptions{Versioned: true})
				if err != nil {
					t.Fatal(err)
				}
				copyID = copied.VersionID
				v2, err := disks[0].ReadVersion(ctx, "", r.bucket, r.object, copyID, ReadOptions{})
				if err != nil || v2.DataDir != fi.DataDir || copyID == oi.VersionID {
					t.Fatalf("shared version %q, dir %q, err %v", copyID, v2.DataDir, err)
				}
			}
			offline := slices.Clone(disks)
			offline[0] = nil
			swap(offline)
			defer swap(disks)
			if versioned {
				if err := r.z.TransitionObject(ctx, r.bucket, r.object, ObjectOptions{VersionID: oi.VersionID, MTime: oi.ModTime, Transition: TransitionOptions{Tier: "WARM", ETag: oi.ETag}}); err != nil {
					t.Fatal(err)
				}
			} else {
				nullQuorumPut(t, r.z, r.bucket, r.object, []byte("overwritten parent"), opts)
			}
			swap(disks)
			if _, err := r.z.HealObject(ctx, r.bucket, r.object, oi.VersionID, madmin.HealOpts{ScanMode: madmin.HealDeepScan, Remove: true}); err != nil {
				t.Fatal(err)
			}
			root := filepath.Join(disks[0].Endpoint().Path, r.bucket, r.object, fi.DataDir)
			_, err = os.Stat(filepath.Join(root, "part.1"))
			if (shared && err != nil) || (!shared && !errors.Is(err, os.ErrNotExist)) {
				t.Fatalf("healed drive, shared=%v, old shard: %v", shared, err)
			}
			got, err := disks[0].ReadVersion(ctx, "", r.bucket, child, "", ReadOptions{ReadData: true})
			if err != nil || len(got.Data) == 0 {
				t.Fatalf("child on healed drive: %v", err)
			}
			if shared {
				gr, err := r.z.GetObjectNInfo(ctx, r.bucket, r.object, nil, nil, ObjectOptions{VersionID: copyID})
				if err != nil {
					t.Fatal(err)
				}
				defer gr.Close()
				data, err := io.ReadAll(gr)
				if err != nil || !bytes.Equal(data, body) {
					t.Fatalf("shared version GET: %d bytes, %v", len(data), err)
				}
			}
		})
	}
}

func TestInlineUndoDeleteListsEmptyBucket(t *testing.T) {
	z, bucket, router := nullQuorumBackend(t)
	const key = "inline-rollback"
	set := z.serverPools[0].getHashedSet(key)
	disks, swap := installListingDiskSwitch(set)
	ctx := t.Context()
	nullQuorumPut(t, z, bucket, key, []byte("first value"), ObjectOptions{})
	prior, err := disks[0].ReadVersion(ctx, "", bucket, key, "", ReadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	fault := &restoreTwoPhaseFaults{}
	fault.rename.Store("fail")
	failed := slices.Clone(disks)
	for i := range len(failed) / 2 {
		failed[i] = restoreTwoPhaseDisk{StorageAPI: disks[i], bucket: bucket, object: key, f: fault}
	}
	// One successful drive wrote the old fixed backup and upgraded before Undo.
	failed[len(disks)-1] = retirementFaultDisk{disks[len(disks)-1], true}
	swap(failed)
	defer swap(disks)
	data := []byte("replacement")
	if _, err := z.PutObject(ctx, bucket, key, mustGetPutObjReader(t, bytes.NewReader(data), int64(len(data)), "", ""), ObjectOptions{}); err == nil {
		t.Fatal("overwrite reached quorum")
	}
	swap(disks)
	for _, d := range disks {
		got, err := d.ReadVersion(ctx, "", bucket, key, "", ReadOptions{})
		if err != nil || got.DataDir != prior.DataDir {
			t.Fatalf("drive did not restore its previous generation: %q, %v", got.DataDir, err)
		}
	}
	get := nullQuorumRequest(t, router, http.MethodGet, makeTestTargetURL("", bucket, key, nil))
	if get.Code != http.StatusOK || get.Body.String() != "first value" {
		t.Fatalf("rolled back GET: %d %q", get.Code, get.Body.String())
	}
	if _, err := z.DeleteObject(ctx, bucket, key, ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, d := range disks {
		if _, err := os.Stat(filepath.Join(d.Endpoint().Path, bucket, key)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("object directory after delete: %v", err)
		}
	}
	rec := nullQuorumRequest(t, router, http.MethodGet, makeTestTargetURL("", bucket, "", url.Values{"list-type": {"2"}, "delimiter": {"/"}}))
	var list ListObjectsV2Response
	if err := xml.Unmarshal(rec.Body.Bytes(), &list); err != nil || rec.Code != http.StatusOK || list.KeyCount != 0 || len(list.CommonPrefixes) != 0 {
		t.Fatalf("LIST after rollback/delete: %d %s, %v", rec.Code, rec.Body.String(), err)
	}
}

func TestRetireLegacyPartsAtDeclaredLocation(t *testing.T) {
	for _, oldCoordinator := range []bool{false, true} {
		t.Run(fmt.Sprintf("previous-coordinator=%t", oldCoordinator), func(t *testing.T) {
			ctx := t.Context()
			d, root, err := newXLStorageTestSetup(t)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			d.storage.Lock()
			d.storage.formatLegacy = true
			d.storage.Unlock()
			const bucket, object = "test-bucket", "parent"
			if err := d.MakeVol(ctx, bucket); err != nil {
				t.Fatal(err)
			}
			for name, data := range map[string][]byte{
				xlStorageFormatFileV1: getXLMetaBytes(2), "part.1": []byte("first"), "part.2": []byte("second"), "part.3": []byte("unlisted"),
				"legacy/xl.json": getXLMetaBytes(1), "legacy/part.1": []byte("independent legacy object"),
			} {
				if err := d.WriteAll(ctx, bucket, pathJoin(object, name), data); err != nil {
					t.Fatal(err)
				}
			}
			fi := newFileInfo(object, 2, 2)
			fi.DataDir, fi.Erasure.Index, fi.ModTime = mustGetUUID(), 1, UTCNow()
			fi.Data, fi.Size = []byte("new"), 3
			fi.AddObjectPart(1, "", 3, 3, fi.ModTime, nil, nil)
			fi.SetInlineData()
			tx := ""
			if !oldCoordinator {
				tx = mustGetUUID()
			}
			resp, err := d.RenameData(ctx, minioMetaTmpBucket, mustGetUUID(), fi, bucket, object, RenameOptions{RetireID: tx})
			if err != nil || resp.OldDataDir != legacyDataDir {
				t.Fatalf("legacy migration: dir %q, %v", resp.OldDataDir, err)
			}
			if oldCoordinator {
				err = d.Delete(ctx, bucket, pathJoin(object, legacyDataDir), DeleteOptions{Recursive: true})
			} else {
				err = d.Delete(ctx, bucket, retainSlash(pathJoin(object, legacyDataDir)), DeleteOptions{OldDataDir: legacyDataDir, RetireID: tx})
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, part := range []string{"part.1", "part.2"} {
				if _, err = os.Stat(filepath.Join(root, bucket, object, part)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("old %s: %v", part, err)
				}
			}
			for k, want := range map[string]string{"part.3": "unlisted", "legacy/part.1": "independent legacy object"} {
				b, err := d.ReadAll(ctx, bucket, pathJoin(object, k))
				if err != nil || string(b) != want {
					t.Fatalf("read %s: %q, %v", k, b, err)
				}
			}
		})
	}
}

// Deleting immediately after a large overwrite must also remove the last
// visible prefix. Leaving shards in the user namespace for a future sweep
// would make an otherwise empty bucket list the parent as a CommonPrefix.
func TestLargeOverwriteDeleteListsEmptyBucket(t *testing.T) {
	z, bucket, router := nullQuorumBackend(t)
	ctx := t.Context()
	const object = "large-parent"
	set := z.serverPools[0].getHashedSet(object)
	nullQuorumPut(t, z, bucket, object, bytes.Repeat([]byte("old data"), 1<<19), ObjectOptions{})
	for _, d := range set.getDisks() {
		fi, err := d.ReadVersion(ctx, "", bucket, object, "", ReadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for n := 2; n <= 1000; n++ {
			fi.AddObjectPart(n, "", 1, 1, fi.ModTime, nil, nil)
			fi.Size++
		}
		if err := d.WriteMetadata(ctx, "", bucket, object, fi); err != nil {
			t.Fatal(err)
		}
		if err := d.WriteAll(ctx, bucket, pathJoin(object, fi.DataDir, "part.1000"), []byte("last shard")); err != nil {
			t.Fatal(err)
		}
	}
	nullQuorumPut(t, z, bucket, object, []byte("replacement"), ObjectOptions{})
	if _, err := z.DeleteObject(ctx, bucket, object, ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	rec := nullQuorumRequest(t, router, http.MethodGet, makeTestTargetURL("", bucket, "", url.Values{"list-type": {"2"}, "delimiter": {"/"}}))
	var list ListObjectsV2Response
	if err := xml.Unmarshal(rec.Body.Bytes(), &list); err != nil || rec.Code != http.StatusOK || list.KeyCount != 0 || len(list.CommonPrefixes) != 0 {
		t.Fatalf("LIST after large overwrite/delete: %d %s, %v", rec.Code, rec.Body.String(), err)
	}
}

func TestUndoOverwritePreservesVersionHistory(t *testing.T) {
	for _, mode := range []string{"suspended", "shared", "tiered-null", "delete-marker"} {
		t.Run(mode, func(t *testing.T) {
			d, root, err := newXLStorageTestSetup(t)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			ctx := t.Context()
			const bucket, object = "test-bucket", "history"
			if err := d.MakeVol(ctx, bucket); err != nil {
				t.Fatal(err)
			}
			inline := func(value string) FileInfo {
				fi := newFileInfo(object, 2, 2)
				fi.DataDir, fi.Erasure.Index, fi.ModTime = mustGetUUID(), 1, UTCNow()
				fi.Data, fi.Size = []byte(value), int64(len(value))
				fi.SetInlineData()
				fi.AddObjectPart(1, "", fi.Size, fi.Size, fi.ModTime, nil, nil)
				return fi
			}
			prior := inline("previous")
			wantDir := prior.DataDir
			if mode == "delete-marker" {
				prior = FileInfo{
					Deleted:  true,
					ModTime:  UTCNow(),
					Metadata: map[string]string{ReservedMetadataPrefixLower + ReplicaStatus: "REPLICA"},
				}
				wantDir = emptyUUID
			} else if mode != "suspended" {
				prior.Metadata = nil
				prior.Data = nil
				if mode == "tiered-null" {
					prior.TransitionStatus = "complete"
					prior.TransitionTier = "WARM"
					prior.TransitionedObjName = "remote-null"
				}
			}
			if err := d.WriteMetadata(ctx, "", bucket, object, prior); err != nil {
				t.Fatal(err)
			}
			history := inline("historical")
			history.VersionID = mustGetUUID()
			if err := d.WriteMetadata(ctx, "", bucket, object, history); err != nil {
				t.Fatal(err)
			}
			var sharedID string
			if mode == "shared" {
				shared := prior
				shared.VersionID = mustGetUUID()
				sharedID = shared.VersionID
				if err := d.WriteMetadata(ctx, "", bucket, object, shared); err != nil {
					t.Fatal(err)
				}
				if err := d.WriteAll(ctx, bucket, pathJoin(object, prior.DataDir, "part.1"), []byte("shared shard")); err != nil {
					t.Fatal(err)
				}
			}
			tx := mustGetUUID()
			next := inline("rejected replacement")
			next.SetTierFreeVersionID(tx)
			res, err := d.RenameData(ctx, minioMetaTmpBucket, mustGetUUID(), next, bucket, object, RenameOptions{RetireID: tx})
			if err != nil || res.OldDataDir != wantDir {
				t.Fatalf("overwrite: %q, %v", res.OldDataDir, err)
			}
			if mode == "tiered-null" {
				raw, err := d.ReadXL(ctx, bucket, object, false)
				var xl xlMetaV2
				if err != nil || xl.Load(raw.Buf) != nil {
					t.Fatal("cannot read overwritten tiered version", err)
				}
				if _, free, err := xl.findVersionStr(tx); err != nil || !free.FreeVersion() {
					t.Fatalf("missing free-version before undo: %v", err)
				}
			}
			// Other versions can change before a delayed undo arrives.
			if err := d.DeleteVersion(ctx, bucket, object, history, false, DeleteOptions{}); err != nil {
				t.Fatal(err)
			}
			added := inline("concurrent version")
			added.VersionID = mustGetUUID()
			if err := d.WriteMetadata(ctx, "", bucket, object, added); err != nil {
				t.Fatal(err)
			}
			if err := d.DeleteVersion(ctx, bucket, object, next, false, DeleteOptions{UndoWrite: true, OldDataDir: res.OldDataDir, RetireID: tx}); err != nil {
				t.Fatal(err)
			}
			read := func(id string) (FileInfo, error) {
				return d.ReadVersion(ctx, "", bucket, object, id, ReadOptions{ReadData: true, InclFreeVersions: true})
			}
			wantData := prior.Data
			if mode == "shared" {
				// ReadData also returns the bytes of small external shards.
				wantData = []byte("shared shard")
			}
			old, err := read(nullVersionID)
			if err != nil || old.DataDir != prior.DataDir || !bytes.Equal(old.Data, wantData) || old.TransitionedObjName != prior.TransitionedObjName {
				t.Fatalf("prior null version: %+v, %v", old, err)
			}
			if prior.Deleted && (!old.Deleted || !old.ModTime.Equal(prior.ModTime) || old.Metadata[ReservedMetadataPrefixLower+ReplicaStatus] != "REPLICA") {
				t.Fatalf("restored marker: %+v", old)
			}
			newer, err := read(added.VersionID)
			if err != nil || !bytes.Equal(newer.Data, added.Data) {
				t.Fatalf("independent version: %q, %v", newer.Data, err)
			}
			for _, id := range []string{history.VersionID, tx} {
				if _, err := read(id); !errors.Is(err, errFileVersionNotFound) {
					t.Fatalf("unexpected version %s after undo: %v", id, err)
				}
			}
			if mode == "shared" {
				if _, err := d.ReadVersion(ctx, "", bucket, object, sharedID, ReadOptions{}); err != nil {
					t.Fatal(err)
				}
				body, err := os.ReadFile(filepath.Join(root, bucket, object, prior.DataDir, "part.1"))
				if err != nil || string(body) != "shared shard" {
					t.Fatalf("shared shard %q, %v", body, err)
				}
			}
		})
	}
}

func TestDeleteMarkerOverwriteRetirement(t *testing.T) {
	ctx := t.Context()
	d, _, err := newXLStorageTestSetup(t)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	const bucket = "test-bucket"
	if err := d.MakeVol(ctx, bucket); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"undo", "commit", "untagged", "heal"} {
		t.Run(mode, func(t *testing.T) {
			object := mode
			marker := FileInfo{Deleted: true, ModTime: UTCNow()}
			if err := d.WriteMetadata(ctx, "", bucket, object, marker); err != nil {
				t.Fatal(err)
			}
			next := newFileInfo(object, 2, 2)
			next.DataDir, next.ModTime, next.Erasure.Index = mustGetUUID(), UTCNow(), 1
			next.Size = 5
			next.AddObjectPart(1, "", next.Size, next.Size, next.ModTime, nil, nil)
			stage, tx := mustGetUUID(), mustGetUUID()
			if mode == "untagged" {
				tx = ""
			}
			if mode == "heal" {
				next.SetHealing()
			}
			part := pathJoin(next.DataDir, "part.1")
			if err := d.WriteAll(ctx, minioMetaTmpBucket, pathJoin(stage, part), []byte("shard")); err != nil {
				t.Fatal(err)
			}
			resp, err := d.RenameData(ctx, minioMetaTmpBucket, stage, next, bucket, object, RenameOptions{RetireID: tx})
			if err != nil {
				t.Fatal(err)
			}
			if mode == "untagged" || mode == "heal" {
				if resp.OldDataDir != "" || resp.RetireMode != 0 {
					t.Fatalf("unexpected marker retirement: %+v", resp)
				}
				return
			}
			if resp.OldDataDir != emptyUUID || resp.RetireMode != retireBackupOnly {
				t.Fatalf("expected backup-only receipt, got %+v", resp)
			}
			r := dataRetirement{Bucket: bucket, Object: object, ID: tx}
			name, _ := rollbackFileName(tx)
			volume, backup := rollbackPath(bucket, pathJoin(object, resp.OldDataDir), name)
			if mode == "undo" {
				opts := DeleteOptions{UndoWrite: true, OldDataDir: resp.OldDataDir, RetireID: tx}
				// An incomplete request must leave the replacement and backup available.
				incomplete := next
				incomplete.DataDir = ""
				if err := d.DeleteVersion(ctx, bucket, object, incomplete, false, opts); !errors.Is(err, errFileCorrupt) {
					t.Fatalf("undo without a replacement directory: %v", err)
				}
				if data, err := d.ReadAll(ctx, bucket, pathJoin(object, part)); err != nil || string(data) != "shard" {
					t.Fatalf("replacement shard: %q, %v", data, err)
				}
				if err := d.DeleteVersion(ctx, bucket, object, next, false, opts); err != nil {
					t.Fatal(err)
				}
				got, err := d.ReadVersion(ctx, "", bucket, object, nullVersionID, ReadOptions{})
				if err != nil || !got.Deleted || !got.ModTime.Equal(marker.ModTime) {
					t.Fatalf("original marker: %+v, %v", got, err)
				}
				if _, err := d.ReadAll(ctx, bucket, pathJoin(object, part)); !errors.Is(err, errFileNotFound) {
					t.Fatalf("undone shard: %v", err)
				}
			} else {
				// A missing reply must recover the same backup-only decision.
				target, err := r.lookupPublishedTarget(ctx, d, name)
				if err != nil || !target.BackupOnly || target.Dir != resp.OldDataDir {
					t.Fatalf("recovered retirement: %+v, %v", target, err)
				}
				disks := []StorageAPI{d}
				er := erasureObjects{getDisks: func() []StorageAPI { return disks }}
				er.retireCommittedData(ctx, r, disks, []RenameDataResp{resp}, false)
				if data, err := d.ReadAll(ctx, bucket, pathJoin(object, part)); err != nil || string(data) != "shard" {
					t.Fatalf("committed shard: %q, %v", data, err)
				}
			}
			if _, err := d.ReadAll(ctx, volume, backup); !errors.Is(err, errFileNotFound) {
				t.Fatalf("consumed marker backup: %v", err)
			}
		})
	}
}

// A path that accommodated the original backup must still support overwrite,
// rollback and committed retirement, including on Darwin's deep drive roots.
func TestDeepObjectRetirement(t *testing.T) {
	d, root, err := newXLStorageTestSetup(t)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := t.Context()
	const bucket = "deep-retirement"
	if err := d.MakeVol(ctx, bucket); err != nil {
		t.Fatal(err)
	}
	oldDir := mustGetUUID()
	keyLen := 1010 - len(filepath.Join(root, bucket, oldDir, xlStorageFormatFileBackup)) - 1
	if keyLen < 1 {
		t.Skip("temporary drive exceeds the path budget for the fixture")
	}
	key := strings.Repeat(strings.Repeat("d", 79)+"/", keyLen/80) + strings.Repeat("k", keyLen%80)
	key = strings.TrimSuffix(key, "/")
	old := newFileInfo(key, 2, 2)
	old.DataDir, old.Erasure.Index, old.ModTime = oldDir, 1, UTCNow()
	old.Size = 5
	old.AddObjectPart(1, "", 5, 5, old.ModTime, nil, nil)
	shard := pathJoin(key, oldDir, "part.1")
	if err := d.WriteAll(ctx, bucket, shard, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := d.WriteMetadata(ctx, "", bucket, key, old); err != nil {
		t.Fatal(err)
	}
	for _, undo := range []bool{true, false} {
		next := old
		next.DataDir, next.ModTime, next.Data = mustGetUUID(), UTCNow(), []byte("other")
		next.SetInlineData()
		tx := mustGetUUID()
		res, err := d.RenameData(ctx, minioMetaTmpBucket, mustGetUUID(), next, bucket, key, RenameOptions{RetireID: tx})
		if err != nil || res.OldDataDir != oldDir {
			t.Fatalf("overwrite (undo=%t): %q, %v", undo, res.OldDataDir, err)
		}
		opts := DeleteOptions{OldDataDir: oldDir, RetireID: tx, UndoWrite: undo}
		want := "other"
		if undo {
			err = d.DeleteVersion(ctx, bucket, key, next, false, opts)
			want = "first"
		} else {
			err = d.Delete(ctx, bucket, retainSlash(pathJoin(key, oldDir)), opts)
		}
		if err != nil {
			t.Fatal(err)
		}
		got, err := d.ReadVersion(ctx, "", bucket, key, "", ReadOptions{ReadData: true})
		if err != nil || string(got.Data) != want {
			t.Fatalf("read after undo=%t: %q, %v", undo, got.Data, err)
		}
	}
	if _, err := d.ReadAll(ctx, bucket, shard); !errors.Is(err, errFileNotFound) {
		t.Fatalf("retired shard: %v", err)
	}
}

func TestRetirementRetryRequiresManifestConsumption(t *testing.T) {
	d, _, err := newXLStorageTestSetup(t)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := t.Context()
	const bucket, key = "test-bucket", "parent"
	if err := d.MakeVol(ctx, bucket); err != nil {
		t.Fatal(err)
	}
	const dir = legacyDataDir
	r := dataRetirement{Bucket: bucket, Object: key, ID: mustGetUUID()}
	name, err := rollbackFileName(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	volume, backup := rollbackPath(bucket, pathJoin(key, dir), name)
	if len(pathJoin(volume, backup)) > len(pathJoin(minioMetaTmpBucket, r.ID, xlStorageFormatFile)) {
		t.Fatal("private backup exceeds the temporary manifest's path budget")
	}
	if len(pathJoin(minioMetaBucket, dataRetirementDir, name)) > len(pathJoin(minioMetaTmpBucket, r.ID, xlStorageFormatFile)) {
		t.Fatal("retirement journal path exceeds the temporary manifest's path budget")
	}
	// With no public directory the old peer's generic Delete returns success.
	buf := getXLMetaBytes(1)
	if err := d.WriteAll(ctx, volume, backup, buf); err != nil {
		t.Fatal(err)
	}
	if err := r.retireIfUnused(ctx, retirementFaultDisk{d, true}, dir, name); err == nil {
		t.Fatal("old peer acknowledged retirement without consuming the manifest")
	}
	if got, err := d.ReadAll(ctx, volume, backup); err != nil || !bytes.Equal(got, buf) {
		t.Fatalf("pending backup lost: %v", err)
	}
	if err := r.retireIfUnused(ctx, d, dir, name); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReadAll(ctx, volume, backup); !errors.Is(err, errFileNotFound) {
		t.Fatalf("upgraded peer kept completed backup: %v", err)
	}
}

func TestRetirementRetryPreservesLaterOwner(t *testing.T) {
	for _, mode := range []string{"live version", "pending undo"} {
		t.Run(mode, func(t *testing.T) {
			d, _, err := newXLStorageTestSetup(t)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			ctx := t.Context()
			const bucket, object = "test-bucket", "parent"
			if err := d.MakeVol(ctx, bucket); err != nil {
				t.Fatal(err)
			}
			old := newFileInfo(object, 2, 2)
			old.DataDir, old.Erasure.Index, old.ModTime = mustGetUUID(), 1, UTCNow()
			old.Size = 12
			old.AddObjectPart(1, "", 12, 12, old.ModTime, nil, nil)
			shard := pathJoin(object, old.DataDir, "part.1")
			if err := d.WriteAll(ctx, bucket, shard, []byte("old shard")); err != nil {
				t.Fatal(err)
			}
			putOld := func() {
				t.Helper()
				if err := d.WriteMetadata(ctx, "", bucket, object, old); err != nil {
					t.Fatal(err)
				}
			}
			overwrite := func(tx string) FileInfo {
				t.Helper()
				f := old
				f.DataDir, f.ModTime = mustGetUUID(), UTCNow()
				f.Data = bytes.Repeat([]byte("x"), int(f.Size))
				f.SetInlineData()
				resp, err := d.RenameData(ctx, minioMetaTmpBucket, mustGetUUID(), f, bucket, object, RenameOptions{RetireID: tx})
				if err != nil || resp.OldDataDir != old.DataDir {
					t.Fatalf("rename: %q, %v", resp.OldDataDir, err)
				}
				return f
			}
			putOld()
			tx := mustGetUUID()
			overwrite(tx)
			putOld() // a later heal has republished the live generation
			tx2 := mustGetUUID()
			var next FileInfo
			if mode == "pending undo" {
				next = overwrite(tx2)
			}
			r := dataRetirement{Bucket: bucket, Object: object, ID: tx}
			name, _ := rollbackFileName(tx)
			if err := r.retireIfUnused(ctx, d, old.DataDir, name); err != nil {
				t.Fatal(err)
			}
			volume, backup := rollbackPath(bucket, pathJoin(object, old.DataDir), name)
			if _, err = d.ReadAll(ctx, volume, backup); !errors.Is(err, errFileNotFound) {
				t.Fatalf("obsolete backup: %v", err)
			}
			if mode == "pending undo" {
				if err := d.DeleteVersion(ctx, bucket, object, next, false, DeleteOptions{UndoWrite: true, OldDataDir: old.DataDir, RetireID: tx2}); err != nil {
					t.Fatal(err)
				}
			}
			got, err := d.ReadAll(ctx, bucket, shard)
			if err != nil || string(got) != "old shard" {
				t.Fatalf("later owner's shard: %q, %v", got, err)
			}
		})
	}
}

// An inline restored version can share a directory with an external copy.
func TestExpiryPreservesSharedShardOfInlineRestore(t *testing.T) {
	d, _, err := newXLStorageTestSetup(t)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := t.Context()
	const bucket, object = "test-bucket", "restored"
	if err := d.MakeVol(ctx, bucket); err != nil {
		t.Fatal(err)
	}
	fi := newFileInfo(object, 2, 2)
	fi.VersionID, fi.DataDir, fi.ModTime, fi.Erasure.Index = mustGetUUID(), mustGetUUID(), UTCNow(), 1
	fi.Size = 4
	fi.AddObjectPart(1, "", 4, 4, fi.ModTime, nil, nil)
	if err := d.WriteMetadata(ctx, "", bucket, object, fi); err != nil {
		t.Fatal(err)
	}
	shard := pathJoin(object, fi.DataDir, "part.1")
	if err := d.WriteAll(ctx, bucket, shard, []byte("disk")); err != nil {
		t.Fatal(err)
	}
	cached := fi
	cached.VersionID, cached.Data, cached.TransitionStatus = mustGetUUID(), []byte("disk"), "complete"
	cached.SetInlineData()
	if err := d.WriteMetadata(ctx, "", bucket, object, cached); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteVersion(ctx, bucket, object, FileInfo{VersionID: cached.VersionID, ExpireRestored: true}, false, DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	raw, err := d.ReadXL(ctx, bucket, object, true)
	if err != nil {
		t.Fatal(err)
	}
	var xl xlMetaV2
	if err := xl.Load(raw.Buf); err != nil {
		t.Fatal(err)
	}
	if xl.data.find(cached.VersionID) != nil {
		t.Error("expired inline cache is still present")
	}
	if data, err := d.ReadAll(ctx, bucket, shard); err != nil || string(data) != "disk" {
		t.Fatalf("shared shard %q, %v", data, err)
	}
}
