// Copyright (c) 2015-2025 MinIO, Inc.
// Copyright (c) 2025-2026 PGSTY
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/hash"
	xhttp "github.com/minio/minio/internal/http"
)

func TestGetBucketQuotaSize(t *testing.T) {
	tests := []struct {
		name  string
		quota *madmin.BucketQuota
		want  uint64
	}{
		{name: "nil"},
		{name: "empty", quota: &madmin.BucketQuota{}},
		{name: "current size", quota: &madmin.BucketQuota{Type: madmin.HardQuota, Size: 1024}, want: 1024},
		{name: "legacy quota", quota: &madmin.BucketQuota{Type: madmin.HardQuota, Quota: 2048}, want: 2048},
		{name: "size takes precedence", quota: &madmin.BucketQuota{Type: madmin.HardQuota, Size: 1024, Quota: 2048}, want: 1024},
		{name: "missing type", quota: &madmin.BucketQuota{Size: 1024}},
		{name: "unsupported type", quota: &madmin.BucketQuota{Type: "fifo", Size: 1024}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := getBucketQuotaSize(tt.quota); got != tt.want {
				t.Fatalf("getBucketQuotaSize() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestIsBktQuotaCfgReplicated(t *testing.T) {
	hardQuota := func(size, legacy uint64) *madmin.BucketQuota {
		return &madmin.BucketQuota{Type: madmin.HardQuota, Size: size, Quota: legacy}
	}

	tests := []struct {
		name   string
		quotas []*madmin.BucketQuota
		want   bool
	}{
		{name: "none configured", quotas: []*madmin.BucketQuota{nil, nil}, want: true},
		{name: "missing from one site", quotas: []*madmin.BucketQuota{hardQuota(1024, 0), nil}},
		{name: "matching size", quotas: []*madmin.BucketQuota{hardQuota(1024, 0), hardQuota(1024, 0)}, want: true},
		{name: "different size", quotas: []*madmin.BucketQuota{hardQuota(1024, 0), hardQuota(2048, 0)}},
		{name: "equivalent representations", quotas: []*madmin.BucketQuota{hardQuota(1024, 0), hardQuota(0, 1024)}, want: true},
		{name: "different typeless size", quotas: []*madmin.BucketQuota{{Size: 1024}, {Size: 2048}}},
		{name: "different type", quotas: []*madmin.BucketQuota{hardQuota(1024, 0), {Type: "fifo", Size: 1024}}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isBktQuotaCfgReplicated(len(tt.quotas), tt.quotas); got != tt.want {
				t.Fatalf("isBktQuotaCfgReplicated() = %v, want %v", got, tt.want)
			}
		})
	}
}

func setMultipartTestQuota(t *testing.T, bucket string, size int) {
	t.Helper()
	config, err := json.Marshal(madmin.BucketQuota{Type: madmin.HardQuota, Size: uint64(size)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = globalBucketMetadataSys.Update(t.Context(), bucket, bucketQuotaConfigFile, config); err != nil {
		t.Fatal(err)
	}
}

// Each part fits under the quota, but publishing both would exceed it.
// A rejected completion must leave the client free to retry or select fewer parts.
func TestCompleteMultipartBucketQuota(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t, endpoints: []string{"NewMultipart", "PutObjectPart", "CompleteMultipart"},
		wrapDisk: func(d StorageAPI) StorageAPI { return plentySpaceStorage{StorageAPI: d} },
		objAPITest: func(obj ObjectLayer, _ string, bucket string, router http.Handler, creds auth.Credentials, t *testing.T) {
			ctx := t.Context()
			data, full := multipartChecksumTestData()
			typ := hash.ChecksumCRC32
			for _, key := range []string{"retry", "subset"} {
				id := newMultipartUploadHTTP(t, router, creds, bucket, key, typ.String(), xhttp.AmzChecksumTypeFullObject)
				etags := uploadPartsHTTP(t, router, creds, bucket, key, id, typ, data)
				complete := func(selected []string, body []byte, want int) {
					t.Helper()
					rec := completeMultipartUploadHTTP(t, router, creds, bucket, key, id, selected, nil, map[string]string{
						typ.Key():             mustChecksum(t, typ, body),
						xhttp.AmzChecksumType: xhttp.AmzChecksumTypeFullObject,
					})
					if rec.Code != want || (want != http.StatusOK && apiError(t, rec).Code != errorCodes.ToAPIErr(ErrAdminBucketQuotaExceeded).Code) {
						t.Fatalf("%s completion returned %d, want %d: %s", key, rec.Code, want, rec.Body.String())
					}
				}
				setMultipartTestQuota(t, bucket, len(data[0])+512)
				complete(etags, full, http.StatusBadRequest)
				if _, err := obj.GetObjectInfo(ctx, bucket, key, ObjectOptions{}); !isErrObjectNotFound(err) {
					t.Fatalf("rejected object is visible: %v", err)
				}
				parts, err := obj.ListObjectParts(ctx, bucket, key, id, 0, 10, ObjectOptions{})
				if err != nil || len(parts.Parts) != len(data) {
					t.Fatalf("lost parts after quota error: %d, %v", len(parts.Parts), err)
				}
				if key == "retry" {
					setMultipartTestQuota(t, bucket, 4*len(full))
					complete(etags, full, http.StatusOK)
				} else {
					complete(etags[:1], data[0], http.StatusOK)
				}
			}
		},
	})
}

func TestCopyPartBucketQuotaUsesRangeLength(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t, endpoints: []string{"CopyObjectPart"},
		wrapDisk: func(d StorageAPI) StorageAPI { return plentySpaceStorage{StorageAPI: d} },
		objAPITest: func(obj ObjectLayer, _ string, bucket string, router http.Handler, creds auth.Credentials, t *testing.T) {
			ctx := t.Context()
			const srcBucket, source, key = "part-copy-source", "original", "range"
			if err := obj.MakeBucket(ctx, srcBucket, MakeBucketOptions{}); err != nil {
				t.Fatal(err)
			}
			src := bytes.Repeat([]byte("ab"), 4096)
			_, err := obj.PutObject(ctx, srcBucket, source, mustGetPutObjReader(t, bytes.NewReader(src), int64(len(src)), "", ""), ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			mp, err := obj.NewMultipartUpload(ctx, bucket, key, ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			setMultipartTestQuota(t, bucket, 4096)
			for _, tc := range []struct {
				span string
				want int
			}{
				{"", http.StatusBadRequest},
				{"bytes=0-6000", http.StatusBadRequest},
				{"bytes=5000-6023", http.StatusOK},
			} {
				headers := map[string]string{xhttp.AmzCopySource: "/" + srcBucket + "/" + source}
				if tc.span != "" {
					headers[xhttp.AmzCopySourceRange] = tc.span
				}
				url := getCopyObjectPartURL("", bucket, key, mp.UploadID, "1")
				req, err := newTestSignedRequestV4(http.MethodPut, url, 0, nil, creds.AccessKey, creds.SecretKey, headers)
				if err != nil {
					t.Fatal(err)
				}
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				if rec.Code != tc.want || (tc.want != http.StatusOK && apiError(t, rec).Code != errorCodes.ToAPIErr(ErrAdminBucketQuotaExceeded).Code) {
					t.Fatalf("range %q: got %d, want %d: %s", tc.span, rec.Code, tc.want, rec.Body.String())
				}
			}
			parts, err := obj.ListObjectParts(ctx, bucket, key, mp.UploadID, 0, 10, ObjectOptions{})
			if err != nil || len(parts.Parts) != 1 || parts.Parts[0].Size != 1024 {
				t.Fatalf("unexpected range parts: %+v, %v", parts.Parts, err)
			}
		},
	})
}
