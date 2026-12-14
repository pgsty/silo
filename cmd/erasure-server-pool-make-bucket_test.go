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
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"

	xhttp "github.com/minio/minio/internal/http"
)

// The volume peers remain available. Fail only the final metadata renames,
// optionally losing replies after the real drives have published the file.
type bucketSaveFaultDisk struct {
	StorageAPI
	key       string
	commit    bool
	committed *atomic.Int32
}

func (d bucketSaveFaultDisk) RenameData(ctx context.Context, sv, sp string, fi FileInfo, dv, dp string, opts RenameOptions) (RenameDataResp, error) {
	if dv != minioMetaBucket || dp != d.key {
		return d.StorageAPI.RenameData(ctx, sv, sp, fi, dv, dp, opts)
	}
	if d.commit {
		if _, err := d.StorageAPI.RenameData(ctx, sv, sp, fi, dv, dp, opts); err != nil {
			return RenameDataResp{}, err
		}
		d.committed.Add(1)
	}
	return RenameDataResp{}, errDiskNotFound
}

func failBucketSave(t *testing.T, z *erasureServerPools, bucket string, n int, makeBucket func() error) error {
	t.Helper()
	key := pathJoin(bucketMetaPrefix, bucket, bucketMetadataFile)
	var committed atomic.Int32
	i := 0
	restore := conditionalPutSwapDisks(z.serverPools[0], key, func(d StorageAPI) StorageAPI {
		i++
		return bucketSaveFaultDisk{d, key, i <= n, &committed}
	})
	defer restore()
	err := makeBucket()
	if err == nil || int(committed.Load()) != n {
		t.Fatalf("create: %v, published on %d drives, want failure after %d", err, committed.Load(), n)
	}
	return err
}

func TestGetBucketInfoNames(t *testing.T) {
	ctx := t.Context()
	z := configPools(t, 4)
	for _, name := range []string{"", "ab", "photos/2026"} {
		for _, opts := range []BucketOptions{{}, {NoMetadata: true, Deleted: true}} {
			if _, err := z.GetBucketInfo(ctx, name, opts); !errors.Is(err, BucketNameInvalid{Bucket: name}) {
				t.Errorf("GetBucketInfo(%q, %+v) = %v, want BucketNameInvalid", name, opts, err)
			}
		}
	}

	if err := z.MakeBucket(ctx, "photos", MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"photos", minioMetaBucket, minioMetaMultipartBucket} {
		if info, err := z.GetBucketInfo(ctx, name, BucketOptions{NoMetadata: true}); err != nil || info.Name != name {
			t.Errorf("GetBucketInfo(%q) returned name %q, err %v", name, info.Name, err)
		}
	}
	if _, err := z.GetBucketInfo(ctx, "Legacy_Photos", BucketOptions{}); !isErrBucketNotFound(err) {
		t.Errorf("missing legacy bucket: got %v, want BucketNotFound", err)
	}
}

func TestMakeBucketMetadataSaveRetry(t *testing.T) {
	ctx := t.Context()
	z := configPools(t, 4)
	for _, n := range []int{0, 1, 3} {
		for _, locked := range []bool{false, true} {
			t.Run(fmt.Sprintf("published=%d/lock=%t", n, locked), func(t *testing.T) {
				bucket := getRandomBucketName()
				opts := MakeBucketOptions{LockEnabled: locked}
				err := failBucketSave(t, z, bucket, n, func() error { return z.MakeBucket(ctx, bucket, opts) })
				if !isErrWriteQuorum(err) {
					t.Fatalf("first create: %v", err)
				}
				if _, err := z.GetBucketInfo(ctx, bucket, BucketOptions{}); !isErrBucketNotFound(err) {
					t.Errorf("failed create exposed a bucket: %v", err)
				}
				if n == 3 {
					if _, err := readBucketMetadata(ctx, z, bucket); err != nil {
						t.Errorf("lost a readable write after an ambiguous failure: %v", err)
					}
				}
				if err := z.MakeBucket(ctx, bucket, opts); err != nil {
					t.Fatalf("same-name retry: %v", err)
				}
				meta, err := loadBucketMetadata(ctx, z, bucket)
				if err != nil || meta.Created.IsZero() || meta.ObjectLocking() != locked || meta.versioningConfig.Enabled() != locked {
					t.Fatalf("retry: created=%v lock=%t versioning=%v err=%v", meta.Created, meta.ObjectLocking(), meta.versioningConfig, err)
				}
			})
		}
	}
}

// One volume survives an interrupted create. A normal peer quorum would
// consider this a new name, replacing even a policy or retention rule.
func TestMakeBucketPartialVolumes(t *testing.T) {
	ctx := t.Context()
	z := configPools(t, 4)
	_, router, err := initAPIHandlerTest(ctx, z, nil, MakeBucketOptions{})
	if err != nil {
		t.Fatal(err)
	}
	bucket := getRandomBucketName()
	key := pathJoin(bucketMetaPrefix, bucket, bucketMetadataFile)
	disks := z.serverPools[0].GetDisks(0)()
	if err := disks[0].MakeVol(ctx, bucket); err != nil {
		t.Fatal(err)
	}
	opts := MakeBucketOptions{LockEnabled: true}
	if err := z.MakeBucket(ctx, bucket, opts); !isErrWriteQuorum(err) {
		t.Fatalf("bare volume was adopted: %v", err)
	}
	if _, err := readBucketMetadata(ctx, z, bucket); !errors.Is(err, errConfigNotFound) {
		t.Fatalf("unexpected metadata: %v", err)
	}
	// With the only volume offline, even a standalone legacy lock is
	// evidence that this name must not get fresh metadata.
	legacyKey := pathJoin(bucketMetaPrefix, bucket, legacyBucketObjectLockEnabledConfigFile)
	if err := saveConfig(ctx, z, legacyKey, []byte(legacyBucketObjectLockEnabledConfig)); err != nil {
		t.Fatal(err)
	}
	restore := offlineDrives(z, 0, 0)
	err = z.MakeBucket(ctx, bucket, MakeBucketOptions{})
	restore()
	if !isErrWriteQuorum(err) {
		t.Fatalf("last legacy volume unavailable: %v", err)
	}
	if _, err := readBucketMetadata(ctx, z, bucket); !errors.Is(err, errConfigNotFound) {
		t.Fatalf("unexpected consolidated metadata: %v", err)
	}
	if err := deleteConfig(ctx, z, legacyKey); err != nil {
		t.Fatal(err)
	}
	meta := newBucketMetadata(bucket)
	meta.Created = UTCNow()
	meta.ObjectLockConfigXML = []byte(`<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>`)
	if err := meta.Save(ctx, z); err != nil {
		t.Fatal(err)
	}
	before, err := readConfig(ctx, z, key)
	if err != nil {
		t.Fatal(err)
	}
	// The last volume is offline, but its metadata is not a stale record.
	restore = offlineDrives(z, 0, 0)
	err = z.MakeBucket(ctx, bucket, MakeBucketOptions{})
	restore()
	if !isErrWriteQuorum(err) {
		t.Fatalf("last volume unavailable: %v", err)
	}
	for _, disk := range disks[1:] {
		if _, err := disk.StatVol(ctx, bucket); !errors.Is(err, errVolumeNotFound) {
			t.Fatalf("ambiguous retry created a volume: %v", err)
		}
	}
	rec := multipartConditionRequest(t, router, http.MethodGet, "/"+bucket+"?object-lock", "", nil)
	if rec.Code != http.StatusNotFound || apiErrorCode(t, rec) != "NoSuchBucket" {
		t.Fatalf("unpublished lock: %d %s", rec.Code, rec.Body.String())
	}
	globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
	rec = multipartConditionRequest(t, router, http.MethodPut, "/"+bucket, "", map[string]string{xhttp.AmzObjectLockEnabled: "true"})
	if rec.Code != http.StatusConflict || apiErrorCode(t, rec) != "BucketAlreadyOwnedByYou" {
		t.Fatalf("retry: %d %s", rec.Code, rec.Body.String())
	}
	for _, disk := range disks {
		if _, err := disk.StatVol(ctx, bucket); err != nil {
			t.Fatalf("missing volume: %v", err)
		}
	}
	if after, err := readConfig(ctx, z, key); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("retry changed stored metadata: %v", err)
	}
	assertVersionedBucketPut(t, router, bucket)
}

func assertVersionedBucketPut(t *testing.T, router http.Handler, bucket string) {
	t.Helper()
	rec := multipartConditionRequest(t, router, http.MethodPut, "/"+bucket+"/protected", "data", nil)
	id := rec.Header().Get(xhttp.AmzVersionID)
	if vals := rec.Header()[xhttp.AmzVersionID]; len(vals) > 0 {
		id = vals[0]
	}
	if rec.Code != http.StatusOK || id == "" || id == nullVersionID {
		t.Fatalf("expected versioned PUT: %d %v %s", rec.Code, rec.Header(), rec.Body.String())
	}
}

func TestMakeBucketForceCreateSaveRetry(t *testing.T) {
	ctx := t.Context()
	z := configPools(t, 4)
	bucket, router, err := initAPIHandlerTest(ctx, z, nil, MakeBucketOptions{})
	if err != nil {
		t.Fatal(err)
	}
	rec := multipartConditionRequest(t, router, http.MethodPut, "/"+bucket+"/backup", "original", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
	tag := []byte(`<Tagging><TagSet><Tag><Key>source</Key><Value>original</Value></Tag></TagSet></Tagging>`)
	if _, err := globalBucketMetadataSys.Update(ctx, bucket, bucketTaggingConfig, tag); err != nil {
		t.Fatal(err)
	}
	before, err := readBucketMetadata(ctx, z, bucket)
	if err != nil {
		t.Fatal(err)
	}
	adopt := func() error {
		return globalSiteReplicationSys.PeerBucketMakeWithVersioningHandler(ctx, bucket, MakeBucketOptions{
			ForceCreate: true, LockEnabled: true, VersioningEnabled: true, CreatedAt: before.Created,
		})
	}
	for _, n := range []int{0, 3} {
		failBucketSave(t, z, bucket, n, adopt)
		stored, err := loadBucketMetadata(ctx, z, bucket)
		if err != nil {
			t.Fatal(err)
		}
		cached, err := globalBucketMetadataSys.Get(bucket)
		if err != nil || stored.ObjectLocking() != (n == 3) || stored.ObjectLocking() != cached.ObjectLocking() || !bytes.Equal(stored.TaggingConfigXML, tag) {
			t.Fatalf("%d published: lock on disk=%t cached=%t tags=%s err=%v", n, stored.ObjectLocking(), cached.ObjectLocking(), stored.TaggingConfigXML, err)
		}
		if got := bulkDeleteBody(t, z, bucket, "backup", ""); got != "original" {
			t.Fatal("lost original object")
		}
	}
	// If the immediate readback also failed, a node can still have the
	// pre-adoption configuration even after all volumes are available.
	globalBucketMetadataSys.Set(bucket, before)
	rec = multipartConditionRequest(t, router, http.MethodPut, "/"+bucket, "", map[string]string{xhttp.AmzObjectLockEnabled: "true"})
	if rec.Code != http.StatusConflict || apiErrorCode(t, rec) != "BucketAlreadyOwnedByYou" {
		t.Fatalf("protected retry: %d %s", rec.Code, rec.Body.String())
	}
	assertVersionedBucketPut(t, router, bucket)
	if err := adopt(); err != nil {
		t.Fatal(err)
	}
	after, err := loadBucketMetadata(ctx, z, bucket)
	if err != nil || !after.ObjectLocking() || !after.versioningConfig.Enabled() || !before.Created.Equal(after.Created) || !bytes.Equal(after.TaggingConfigXML, tag) {
		t.Fatalf("adoption lost configuration: %v", err)
	}
	if got := bulkDeleteBody(t, z, bucket, "backup", ""); got != "original" {
		t.Fatal("adoption lost original object")
	}
}
