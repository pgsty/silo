// Copyright (c) 2026 Ruohang Feng
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/minio/internal/config/storageclass"
	"github.com/minio/minio/internal/dsync"
	"github.com/minio/minio/internal/grid"
	xnet "github.com/pgsty/silo-pkg/v3/net"
)

func TestMultipartAbortDefaultAvailability(t *testing.T) {
	for _, drives := range []int{4, 16} {
		for _, offline := range []int{0, 1, drives / 2} {
			t.Run(fmt.Sprintf("drives=%d/offline=%d", drives, offline), func(t *testing.T) {
				obj, dirs, err := prepareErasure(t.Context(), drives)
				if err != nil {
					t.Fatal(err)
				}
				z := obj.(*erasureServerPools)
				t.Cleanup(func() { z.Shutdown(context.Background()); removeRoots(dirs) })

				previous := globalStorageClass
				globalStorageClass.Update(storageclass.Config{Standard: storageclass.StorageClass{Parity: drives / 2}})
				t.Cleanup(func() { globalStorageClass.Update(previous) })
				const bucket, key = "multipart-legacy-availability", "keep-available"
				if err := z.MakeBucket(t.Context(), bucket, MakeBucketOptions{}); err != nil {
					t.Fatal(err)
				}
				mp, err := z.NewMultipartUpload(t.Context(), bucket, key, ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				set := z.serverPools[0].getHashedSet(key)
				original := set.getDisks
				disks := original()
				set.getDisks = func() []StorageAPI {
					visible := append([]StorageAPI(nil), disks...)
					clear(visible[:offline])
					return visible
				}
				t.Cleanup(func() { set.getDisks = original })
				if err := z.AbortMultipartUpload(t.Context(), bucket, key, mp.UploadID, ObjectOptions{}); err != nil {
					t.Fatalf("released read-quorum availability regressed: %v", err)
				}
				for _, disk := range disks[offline:] {
					_, err := disk.ReadVersion(t.Context(), bucket, minioMetaMultipartBucket, set.getUploadIDDir(bucket, key, mp.UploadID), "", ReadOptions{})
					if !errors.Is(err, errFileNotFound) {
						t.Fatalf("online replica not cleaned: %v", err)
					}
				}
			})
		}
	}
}

func TestMultipartAbortDefaultPoolOrder(t *testing.T) {
	for _, owner := range []int{0, 1} {
		t.Run(fmt.Sprintf("owner=%d", owner), func(t *testing.T) {
			z, bucket := consistencyPools(t)

			mp, err := z.serverPools[owner].NewMultipartUpload(t.Context(), bucket, "a", ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			emptySet := z.serverPools[1-owner].getHashedSet("a")
			original := emptySet.getDisks
			t.Cleanup(func() { emptySet.getDisks = original })
			emptySet.getDisks = func() []StorageAPI { return make([]StorageAPI, emptySet.setDriveCount) }
			err = z.AbortMultipartUpload(t.Context(), bucket, "a", mp.UploadID, ObjectOptions{})
			if owner == 0 && err != nil {
				t.Fatalf("unrelated later pool blocked cancellation: %v", err)
			}
			if owner == 1 {
				if err == nil || toAPIError(t.Context(), err).HTTPStatusCode != 503 {
					t.Fatalf("unknown earlier pool must retain released error behavior: %v", err)
				}
				if _, err := z.serverPools[owner].GetMultipartInfo(t.Context(), bucket, "a", mp.UploadID, ObjectOptions{}); err != nil {
					t.Fatalf("later pool visited despite earlier error: %v", err)
				}
				emptySet.getDisks = original
				if err := z.AbortMultipartUpload(t.Context(), bucket, "a", mp.UploadID, ObjectOptions{}); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestMultipartAbortWrongTargetKeepsCache(t *testing.T) {
	z, _, bucket := multipartListingFixture(t)

	const other = "multipart-other-bucket"
	if err := z.MakeBucket(t.Context(), other, MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	mp, err := z.NewMultipartUpload(t.Context(), bucket, "valid-key", ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range [][2]string{{bucket, "wrong-key"}, {other, "valid-key"}} {
		err := z.AbortMultipartUpload(t.Context(), target[0], target[1], mp.UploadID, ObjectOptions{})
		var invalid InvalidUploadID
		if !errors.As(err, &invalid) {
			t.Fatalf("wrong target result: %v", err)
		}
		if _, present := z.mpCache.Load(mp.UploadID); !present {
			t.Fatal("wrong-target abort evicted another upload")
		}
		if _, err := z.GetMultipartInfo(t.Context(), bucket, "valid-key", mp.UploadID, ObjectOptions{}); err != nil {
			t.Fatalf("wrong-target abort harmed valid upload: %v", err)
		}
	}
	if err := z.AbortMultipartUpload(t.Context(), bucket, "valid-key", mp.UploadID, ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	var invalid InvalidUploadID
	if err := z.AbortMultipartUpload(t.Context(), bucket, "valid-key", mp.UploadID, ObjectOptions{}); !errors.As(err, &invalid) {
		t.Fatalf("repeat abort: %v", err)
	}
}

func TestMultipartUploadIDRoundTrip(t *testing.T) {
	const bucket, key = "multipart-test", "object"
	const uuid = "01234567-89ab-4cde-8123-456789abcdef"
	var er erasureObjects
	for _, name := range []string{uuid, uuid + "x1700000000000000000", uuid + "x0", uuid + "x-1"} {
		wantID := base64.RawURLEncoding.EncodeToString([]byte(globalDeploymentID() + "." + name))
		info := multipartUploadInfo(bucket, key, name, time.Time{})
		if info.UploadID != wantID {
			t.Fatalf("listed ID = %q, want %q", info.UploadID, wantID)
		}
		want := pathJoin(er.getMultipartSHADir(bucket, key), name)
		if got := er.getUploadIDDir(bucket, key, info.UploadID); got != want {
			t.Fatalf("upload directory = %q, want %q", got, want)
		}
	}
}

func TestMultipartUploadIDValidation(t *testing.T) {
	_, er, bucket := multipartListingFixture(t)
	const key = "object"
	const name = "01234567-89ab-4cde-8123-456789abcdef"
	id := encodeMultipartUploadID(name)
	// For an empty or UUID deployment ID the final 'f' encodes as "Zg".
	prefix, ok := strings.CutSuffix(id, "Zg")
	if !ok {
		t.Fatalf("unexpected ID suffix in %q", id)
	}
	for _, tc := range []struct {
		label, id string
		wantErr   error
	}{
		{"malformed", "!", MalformedUploadID{}},
		{"raw name", name, InvalidUploadID{}},
		{"missing deployment separator", base64.RawURLEncoding.EncodeToString([]byte(name)), InvalidUploadID{}},
		{"other deployment", base64.RawURLEncoding.EncodeToString([]byte("other." + name)), InvalidUploadID{}},
		{"line break", id + "\n", InvalidUploadID{}},
		{"nonzero trailing bits", prefix + "Zh", InvalidUploadID{}},
		{"uppercase UUID", encodeMultipartUploadID(strings.ToUpper(name)), InvalidUploadID{}},
		{"uppercase separator", encodeMultipartUploadID(name + "X1"), InvalidUploadID{}},
		{"missing timestamp", encodeMultipartUploadID(name + "x"), InvalidUploadID{}},
		{"leading zero", encodeMultipartUploadID(name + "x01"), InvalidUploadID{}},
		{"explicit plus", encodeMultipartUploadID(name + "x+1"), InvalidUploadID{}},
		{"negative zero", encodeMultipartUploadID(name + "x-0"), InvalidUploadID{}},
	} {
		t.Run(tc.label, func(t *testing.T) {
			if got := er.getUploadIDDir(bucket, key, tc.id); got != "" {
				t.Fatalf("unexpected upload directory %q", got)
			}
			if _, _, err := er.checkUploadIDExists(t.Context(), bucket, key, tc.id, true); !errors.Is(err, errUploadIDNotFound) {
				t.Fatalf("lookup error = %v, want %v", err, errUploadIDNotFound)
			}
			err := er.AbortMultipartUpload(t.Context(), bucket, key, tc.id, ObjectOptions{NoAuditLog: true})
			if !isSameType(err, tc.wantErr) {
				t.Fatalf("abort error = %T, want %T", err, tc.wantErr)
			}
		})
	}
}

func TestMultipartUploadIDMissingBucket(t *testing.T) {
	for _, drives := range []int{1, 4} {
		t.Run(fmt.Sprintf("drives=%d", drives), func(t *testing.T) {
			obj, dirs, err := prepareErasure(t.Context(), drives)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { obj.Shutdown(context.Background()); removeRoots(dirs) })
			er := obj.(*erasureServerPools).serverPools[0].getHashedSet("key")
			for _, write := range []bool{false, true} {
				for _, id := range []string{"", "abc"} {
					_, _, err := er.checkUploadIDExists(t.Context(), "missing-bucket", "key", id, write)
					if !errors.Is(err, errVolumeNotFound) {
						t.Errorf("write=%v id=%q: got %v, want %v", write, id, err, errVolumeNotFound)
					}
				}
			}
		})
	}
}

func TestMultipartUploadIDLegacyDirectory(t *testing.T) {
	z, er, bucket := multipartListingFixture(t)
	const key = "a"
	ctx := t.Context()
	mp, err := z.NewMultipartUpload(ctx, bucket, key, ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Store an independent copy under the original UUID-only layout.
	fi, metadata, err := er.checkUploadIDExists(ctx, bucket, key, mp.UploadID, true)
	if err != nil {
		t.Fatal(err)
	}
	name := mustGetUUID()
	dir := pathJoin(er.getMultipartSHADir(bucket, key), name)
	if _, err := writeAllMetadata(ctx, er.getDisks(), bucket, minioMetaMultipartBucket, dir,
		metadata, fi.WriteQuorum(er.defaultWQuorum())); err != nil {
		t.Fatal(err)
	}
	id := encodeMultipartUploadID(name)
	if _, err := z.GetMultipartInfo(ctx, bucket, key, id, ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := z.ListObjectParts(ctx, bucket, key, id, 0, 10, ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := z.AbortMultipartUpload(ctx, bucket, key, id, ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := z.AbortMultipartUpload(ctx, bucket, key, mp.UploadID, ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
}

func TestMultipartAbortRejectsUnsafeID(t *testing.T) {
	z, _, bucket := multipartListingFixture(t)

	mp, err := z.NewMultipartUpload(t.Context(), bucket, "keep", ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{".", "..", "../other", "a/b", "a\\b", ""} {
		id := encodeMultipartUploadID(suffix)
		err := z.AbortMultipartUpload(t.Context(), bucket, "keep", id, ObjectOptions{})
		var invalid InvalidUploadID
		if !errors.As(err, &invalid) {
			t.Fatalf("unsafe ID accepted: suffix=%q err=%v", suffix, err)
		}
		if _, err := z.GetMultipartInfo(t.Context(), bucket, "keep", mp.UploadID, ObjectOptions{}); err != nil {
			t.Fatalf("valid upload harmed by rejected ID: %v", err)
		}
	}
}

func setupMultipartCachePeer(t *testing.T, handler func(*grid.MSS) (grid.NoPayload, *grid.RemoteErr)) {
	t.Helper()
	tg, err := grid.SetupTestGrid(2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tg.Cleanup)
	if err := cleanupUploadIDCacheMetaRPC.Register(tg.Managers[1], handler); err != nil {
		t.Fatal(err)
	}
	host, err := xnet.ParseHost(strings.TrimPrefix(tg.Hosts[1], "http://"))
	if err != nil {
		t.Fatal(err)
	}
	previous := globalNotificationSys
	globalNotificationSys = &NotificationSys{peerClients: []*peerRESTClient{{
		host:     host,
		gridConn: func() *grid.Connection { return tg.Managers[0].Connection(tg.Hosts[1]) },
	}}}
	t.Cleanup(func() { globalNotificationSys = previous })
}

func TestMultipartAbortPeerNotification(t *testing.T) {
	z, set, bucket := multipartListingFixture(t)
	var notifications atomic.Int32
	setupMultipartCachePeer(t, func(*grid.MSS) (grid.NoPayload, *grid.RemoteErr) {
		notifications.Add(1)
		return grid.NoPayload{}, nil
	})
	// Use the real distributed lock implementation: Unlock cancels its derived
	// context. Local locks do not, and would hide a broken notification context.
	oldMutex, oldLockers := set.nsMutex, set.getLockers
	lockers := []dsync.NetLocker{newLocker(), newLocker()}
	set.nsMutex = newNSLock(true)
	set.getLockers = func() ([]dsync.NetLocker, string) { return lockers, "multipart-test" }
	t.Cleanup(func() { set.nsMutex, set.getLockers = oldMutex, oldLockers })

	for range 4 {
		mp, err := z.NewMultipartUpload(t.Context(), bucket, "valid", ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		before := notifications.Load()
		var invalid InvalidUploadID
		if err := z.AbortMultipartUpload(t.Context(), bucket, "wrong", mp.UploadID, ObjectOptions{}); !errors.As(err, &invalid) {
			t.Fatalf("wrong target: %v", err)
		}
		if notifications.Load() != before {
			t.Fatal("wrong-target abort sent a destructive peer notification")
		}
		if err := z.AbortMultipartUpload(t.Context(), bucket, "valid", mp.UploadID, ObjectOptions{}); err != nil {
			t.Fatal(err)
		}
		if notifications.Load() != before+1 {
			t.Fatal("successful abort lost peer notification after unlocking")
		}
	}
}

func TestMultipartAbortBestEffortCleanup(t *testing.T) {
	z, set, bucket := multipartListingFixture(t)
	mp, err := z.NewMultipartUpload(t.Context(), bucket, "a", ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	original := set.getDisks
	disks := original()
	set.getDisks = func() []StorageAPI {
		wrapped := append([]StorageAPI(nil), disks...)
		wrapped[0] = multipartListingFaultDisk{StorageAPI: disks[0], delete: func(context.Context, string, string, DeleteOptions) error { return errFaultyDisk }}
		return wrapped
	}
	t.Cleanup(func() { set.getDisks = original })
	if err := z.AbortMultipartUpload(t.Context(), bucket, "a", mp.UploadID, ObjectOptions{}); err != nil {
		t.Fatalf("read-quorum cancellation was tightened: %v", err)
	}
	// Best-effort deletion may leave a remnant. Retrying after recovery cleans
	// it, but the read quorum no longer recognizes it as an active upload.
	if _, err := disks[0].ReadVersion(t.Context(), bucket, minioMetaMultipartBucket, set.getUploadIDDir(bucket, "a", mp.UploadID), "", ReadOptions{}); err != nil {
		t.Fatalf("fault fixture did not leave a remnant: %v", err)
	}
	set.getDisks = original
	var invalid InvalidUploadID
	if err := z.AbortMultipartUpload(t.Context(), bucket, "a", mp.UploadID, ObjectOptions{}); !errors.As(err, &invalid) {
		t.Fatalf("minority retry must preserve default absent-upload result: %v", err)
	}
	if _, err := disks[0].ReadVersion(t.Context(), bucket, minioMetaMultipartBucket, set.getUploadIDDir(bucket, "a", mp.UploadID), "", ReadOptions{}); !errors.Is(err, errFileNotFound) {
		t.Fatalf("best-effort retry did not clean remnant: %v", err)
	}
}

func TestMultipartDataMovement(t *testing.T) {
	ctx := t.Context()
	z, _, bucket := multipartListingFixture(t)
	const key, body = "moving", "part data"
	mover := ObjectOptions{DataMovement: true}
	mp, err := z.NewMultipartUpload(ctx, bucket, key, mover)
	if err != nil {
		t.Fatal(err)
	}
	checkAbsent := func(op string, err error) {
		t.Helper()
		var invalid InvalidUploadID
		if !errors.As(err, &invalid) || invalid.UploadID != mp.UploadID {
			t.Fatalf("%s: want InvalidUploadID for the staging upload, got %v", op, err)
		}
	}
	_, err = z.GetMultipartInfo(ctx, bucket, key, mp.UploadID, ObjectOptions{})
	checkAbsent("lookup", err)
	put := func(opts ObjectOptions) (PartInfo, error) {
		data := strings.NewReader(body)
		r := mustGetPutObjReader(t, data, data.Size(), "", "")
		return z.PutObjectPart(ctx, bucket, key, mp.UploadID, 1, r, opts)
	}
	_, err = put(ObjectOptions{})
	checkAbsent("write part", err)
	part, err := put(mover)
	if err != nil {
		t.Fatal(err)
	}
	list, err := z.ListObjectParts(ctx, bucket, key, mp.UploadID, 0, 1, ObjectOptions{})
	if err != nil || len(list.Parts) != 1 || list.Parts[0].ETag != part.ETag {
		t.Fatalf("read-only part listing: %v, %v", list.Parts, err)
	}
	parts := []CompletePart{{PartNumber: 1, ETag: part.ETag}}
	_, err = z.CompleteMultipartUpload(ctx, bucket, key, mp.UploadID, parts, ObjectOptions{})
	checkAbsent("complete", err)
	checkAbsent("abort", z.AbortMultipartUpload(ctx, bucket, key, mp.UploadID, ObjectOptions{}))

	// Reusing metadata for an ordinary upload must not transfer ownership.
	ordinary, err := z.NewMultipartUpload(ctx, bucket, key, ObjectOptions{UserDefined: list.UserDefined})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := list.UserDefined[multipartMetaDataMovement]; !ok {
		t.Fatal("expected the original staging marker in the caller's metadata")
	}
	if err := z.AbortMultipartUpload(ctx, bucket, key, ordinary.UploadID, ObjectOptions{}); err != nil {
		t.Fatalf("ordinary upload on the same key: %v", err)
	}
	if _, err := z.CompleteMultipartUpload(ctx, bucket, key, mp.UploadID, parts, mover); err != nil {
		t.Fatalf("mover could not finish its upload: %v", err)
	}
}

func TestMultipartDataMovementAbort(t *testing.T) {
	for _, faultOnCleanup := range []bool{false, true} {
		t.Run(fmt.Sprintf("faultOnCleanup=%t", faultOnCleanup), func(t *testing.T) {
			ctx := t.Context()
			z, set, bucket := multipartListingFixture(t)
			const key = "moving"
			mover := ObjectOptions{DataMovement: true}
			mp, err := z.NewMultipartUpload(ctx, bucket, key, mover)
			if err != nil {
				t.Fatal(err)
			}

			// A metadata read failure must leave staging intact for the mover.
			original := set.getDisks
			t.Cleanup(func() { set.getDisks = original })
			dir := set.getUploadIDDir(bucket, key, mp.UploadID)
			disks := append([]StorageAPI(nil), original()...)
			for i, d := range disks {
				disks[i] = consistencyReadFaultDisk{StorageAPI: d, bucket: minioMetaMultipartBucket, object: dir}
			}
			set.getDisks = func() []StorageAPI { return disks }
			err = z.AbortMultipartUpload(ctx, bucket, key, mp.UploadID, ObjectOptions{})
			var quorum InsufficientReadQuorum
			if !errors.As(err, &quorum) {
				t.Fatalf("abort without metadata: %v", err)
			}
			set.getDisks = original
			if _, err := z.GetMultipartInfo(ctx, bucket, key, mp.UploadID, mover); err != nil {
				t.Fatalf("staging lost after metadata read failure: %v", err)
			}

			// The mover still cleans up its own upload if metadata remains unreadable.
			if faultOnCleanup {
				set.getDisks = func() []StorageAPI { return disks }
			}
			err = z.AbortMultipartUpload(ctx, bucket, key, mp.UploadID, mover)
			set.getDisks = original
			if faultOnCleanup {
				if !errors.As(err, &quorum) {
					t.Fatalf("mover cleanup without metadata: %v", err)
				}
			} else if err != nil {
				t.Fatalf("mover cleanup: %v", err)
			}
			var invalid InvalidUploadID
			if _, err := z.GetMultipartInfo(ctx, bucket, key, mp.UploadID, mover); !errors.As(err, &invalid) {
				t.Fatalf("lookup after mover cleanup: %v", err)
			}
		})
	}
}

func TestDeleteBucketMultipartUploads(t *testing.T) {
	ctx := t.Context()
	z, bucket := bulkDeletePools(t, 2)
	other := bucket + "-archive"
	if err := z.MakeBucket(ctx, other, MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	const key = "photos/today"
	keep, err := z.NewMultipartUpload(ctx, other, key, ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Populate each pool directly, independently of the coordinator's cache.
	for _, pool := range z.serverPools {
		for range 2 {
			if _, err := pool.NewMultipartUpload(ctx, bucket, key, ObjectOptions{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	mp, err := z.NewMultipartUpload(ctx, bucket, "photos/new", ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := z.DeleteBucket(ctx, bucket, DeleteBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := z.mpCache.Load(mp.UploadID); ok {
		t.Fatal("deleted bucket still has a cached upload")
	}
	for i, pool := range z.serverPools {
		set := pool.getHashedSet(key)
		for j, disk := range set.getDisks() {
			_, err := disk.ListDir(ctx, "", minioMetaMultipartBucket, set.getMultipartSHADir(bucket, key), -1)
			if !errors.Is(err, errFileNotFound) {
				t.Errorf("pool %d drive %d: expected upload directory to be gone, got %v", i, j, err)
			}
		}
	}
	if _, ok := z.mpCache.Load(keep.UploadID); !ok {
		t.Fatal("other bucket lost its cached upload")
	}
	if _, err := z.GetMultipartInfo(ctx, other, key, keep.UploadID, ObjectOptions{}); err != nil {
		t.Fatalf("other bucket lost its pending upload: %v", err)
	}
}

func TestDeleteBucketMultipartCommit(t *testing.T) {
	ctx := t.Context()
	z, bucket := bulkDeletePools(t, 1)
	const key = "current"
	putConsistencyObject(t, z, bucket, key, 0, "keep", ObjectOptions{})
	checked := false
	mp, err := z.NewMultipartUpload(ctx, bucket, key, ObjectOptions{
		CheckPrecondFn: func(ObjectInfo) bool {
			checked = true
			name := bucket + ".lck"
			if !ldTry(t, z.NewNSLock(minioMetaTmpBucket, name), false) || ldTry(t, z.NewNSLock(minioMetaTmpBucket, name), true) {
				t.Error("initiation should share the name lock with other initiations and exclude deletion")
			}
			return false
		},
	})
	if err != nil || !checked {
		t.Fatalf("conditional initiation: checked=%v, err=%v", checked, err)
	}
	var notEmpty BucketNotEmpty
	if err := z.DeleteBucket(ctx, bucket, DeleteBucketOptions{}); !errors.As(err, &notEmpty) {
		t.Fatalf("expected nonempty bucket, got %v", err)
	}
	if _, ok := z.mpCache.Load(mp.UploadID); !ok {
		t.Fatal("failed deletion evicted the upload")
	}
	if _, err := z.GetMultipartInfo(ctx, bucket, key, mp.UploadID, ObjectOptions{}); err != nil {
		t.Fatalf("failed deletion changed the upload: %v", err)
	}
	if err := z.DeleteBucket(ctx, bucket, DeleteBucketOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	if err := z.MakeBucket(ctx, bucket, MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"", key} {
		got, err := z.ListMultipartUploads(ctx, bucket, prefix, "", "", "", 10)
		if err != nil || len(got.Uploads) != 0 {
			t.Fatalf("new bucket with prefix %q: uploads=%v, err=%v", prefix, got.Uploads, err)
		}
	}
}

func TestDeleteBucketMultipartIdentity(t *testing.T) {
	ctx := t.Context()
	z, set, bucket := multipartListingFixture(t)
	other := bucket + "-archive"
	if err := z.MakeBucket(ctx, other, MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"legacy", "mismatch"} {
		mp, err := z.NewMultipartUpload(ctx, other, key, ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		rewriteMultipartIdentity(t, set, other, key, mp.UploadID, func(m map[string]string) {
			if key == "legacy" {
				removeMultipartIdentity(m)
			} else {
				m[multipartMetaBucket] = bucket
			}
		})
	}
	if err := z.DeleteBucket(ctx, bucket, DeleteBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"legacy", "mismatch"} {
		got, err := z.ListMultipartUploads(ctx, other, key, "", "", "", 10)
		if err != nil || len(got.Uploads) != 1 {
			t.Errorf("unverified directory %q: uploads=%v, err=%v", key, got.Uploads, err)
		}
	}
}

func TestDeleteBucketMultipartPeerCache(t *testing.T) {
	z, bucket := bulkDeletePools(t, 1)
	z.mpCache.Store("keep", MultipartInfo{Bucket: bucket + "-archive"})
	var notified atomic.Bool
	setupMultipartCachePeer(t, func(mss *grid.MSS) (grid.NoPayload, *grid.RemoteErr) {
		// Give the receiving handler an entry absent on the coordinator.
		z.mpCache.Store("old", MultipartInfo{Bucket: bucket})
		notified.Store(true)
		var peer peerRESTServer
		return peer.HandlerClearUploadID(mss)
	})
	if err := z.DeleteBucket(t.Context(), bucket, DeleteBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	if !notified.Load() {
		t.Fatal("peer did not receive cache invalidation")
	}
	if _, ok := z.mpCache.Load("old"); ok {
		t.Error("peer retained the deleted bucket's upload")
	}
	if _, ok := z.mpCache.Load("keep"); !ok {
		t.Error("peer removed another bucket's upload")
	}
}
