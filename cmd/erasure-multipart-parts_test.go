// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"bytes"
	"context"
	"testing"
)

// Alter the second part after the directory listing has already succeeded.
// An expiry sweep can remove part metadata between these two reads.
type partListingDisk struct {
	StorageAPI
	missing  bool
	conflict bool
}

func (d partListingDisk) ReadParts(ctx context.Context, volume string, paths ...string) ([]*ObjectPartInfo, error) {
	parts, err := d.StorageAPI.ReadParts(ctx, volume, paths...)
	for i, p := range parts {
		if p == nil || p.Number != 2 {
			continue
		}
		switch {
		case d.missing:
			parts[i] = &ObjectPartInfo{Number: 2, Error: errFileNotFound.Error()}
		case d.conflict:
			p.ETag = "00000000000000000000000000000000"
		}
	}
	return parts, err
}

func TestListPartsMetadataQuorum(t *testing.T) {
	z, set, bucket := multipartListingFixture(t)
	ctx := t.Context()
	mp, err := z.NewMultipartUpload(ctx, bucket, "a", ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var second PartInfo
	for i, body := range [][]byte{[]byte("first"), nil} {
		reader := mustGetPutObjReader(t, bytes.NewReader(body), int64(len(body)), "", "")
		second, err = z.PutObjectPart(ctx, bucket, "a", mp.UploadID, i+1, reader, ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
	}
	original := set.getDisks
	for _, tc := range []struct {
		name              string
		missing, conflict int
		wantErr           bool
	}{
		{"zero-length", 0, 0, false},
		{"two-missing", 2, 0, false},
		{"lost-quorum", 3, 0, true},
		{"all-missing", 4, 0, true},
		{"minority-differs", 0, 1, false},
		{"split-etags", 0, 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set.getDisks = func() []StorageAPI {
				disks := append([]StorageAPI(nil), original()...)
				for i, d := range disks {
					disks[i] = partListingDisk{StorageAPI: d, missing: i < tc.missing, conflict: i < tc.conflict}
				}
				return disks
			}
			defer func() { set.getDisks = original }()
			page, err := z.ListObjectParts(ctx, bucket, "a", mp.UploadID, 0, 1, ObjectOptions{})
			if err != nil || len(page.Parts) != 1 || page.Parts[0].PartNumber != 1 || !page.IsTruncated || page.NextPartNumberMarker != 1 {
				t.Fatalf("first page: %#v %v", page.Parts, err)
			}
			for _, marker := range []int{0, 1} {
				info, err := z.ListObjectParts(ctx, bucket, "a", mp.UploadID, marker, 2, ObjectOptions{})
				if tc.wantErr {
					if !isErrReadQuorum(err) || len(info.Parts) != 0 {
						t.Fatalf("marker %d: expected a retryable error without a partial page, got %#v, %v", marker, info.Parts, err)
					}
					continue
				}
				if err != nil || len(info.Parts) != 2-marker {
					t.Fatalf("marker %d: got %d parts, %v", marker, len(info.Parts), err)
				}
				p := info.Parts[len(info.Parts)-1]
				if p.PartNumber != 2 || p.Size != 0 || p.ETag == "" || p.ETag != second.ETag {
					t.Fatalf("invalid final part: %#v", p)
				}
			}
		})
	}
}

// Expire the fixture after the first upload lookup, before listing its parts.
type expiredListingDisk struct {
	StorageAPI
	upload string
}

func (d expiredListingDisk) ListDir(ctx context.Context, orig, volume, dir string, count int) ([]string, error) {
	if volume == minioMetaMultipartBucket && d.upload != "" {
		if err := d.Delete(ctx, volume, d.upload, DeleteOptions{Recursive: true}); err != nil {
			return nil, err
		}
	}
	return d.StorageAPI.ListDir(ctx, orig, volume, dir, count)
}

func TestListPartsExpiryDuringLookup(t *testing.T) {
	z, set, bucket := multipartListingFixture(t)
	ctx := t.Context()
	mp, err := z.NewMultipartUpload(ctx, bucket, "a", ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	list := func() (ListPartsInfo, error) {
		return z.ListObjectParts(ctx, bucket, "a", mp.UploadID, 0, 10, ObjectOptions{})
	}
	if page, err := list(); err != nil || len(page.Parts) != 0 {
		t.Fatalf("new upload: %v, %v", page.Parts, err)
	}
	reader := mustGetPutObjReader(t, bytes.NewReader([]byte("x")), 1, "", "")
	if _, err = z.PutObjectPart(ctx, bucket, "a", mp.UploadID, 1, reader, ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	original := set.getDisks
	dir := set.getUploadIDDir(bucket, "a", mp.UploadID)
	set.getDisks = func() []StorageAPI {
		disks := append([]StorageAPI(nil), original()...)
		for i, d := range disks {
			disks[i] = expiredListingDisk{StorageAPI: d, upload: dir}
		}
		return disks
	}
	defer func() { set.getDisks = original }()
	_, err = list()
	if _, ok := err.(InvalidUploadID); !ok {
		t.Fatalf("expired upload returned %v, want NoSuchUpload", err)
	}
}
