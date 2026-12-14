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
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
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

func setTestBucketQuota(t *testing.T, bucket string, size int) {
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
				setTestBucketQuota(t, bucket, len(data[0])+512)
				complete(etags, full, http.StatusBadRequest)
				if _, err := obj.GetObjectInfo(ctx, bucket, key, ObjectOptions{}); !isErrObjectNotFound(err) {
					t.Fatalf("rejected object is visible: %v", err)
				}
				parts, err := obj.ListObjectParts(ctx, bucket, key, id, 0, 10, ObjectOptions{})
				if err != nil || len(parts.Parts) != len(data) {
					t.Fatalf("lost parts after quota error: %d, %v", len(parts.Parts), err)
				}
				if key == "retry" {
					setTestBucketQuota(t, bucket, 4*len(full))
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
			setTestBucketQuota(t, bucket, 4096)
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

func TestSelfCopyNeedsQuota(t *testing.T) {
	for _, tc := range []struct {
		name    string
		src     string
		dst     ObjectOptions
		rewrite bool
		want    bool
	}{
		{"unversioned rewrite", "", ObjectOptions{}, true, false},
		{"new version sharing data", "v1", ObjectOptions{Versioned: true}, false, true},
		{"new version from null", "", ObjectOptions{Versioned: true}, true, true},
		{"directory null version", "", ObjectOptions{Versioned: true, VersionID: nullVersionID}, true, false},
		{"same named version", "v1", ObjectOptions{Versioned: true, VersionID: "v1"}, true, false},
		{"different named version", "v1", ObjectOptions{Versioned: true, VersionID: "v2"}, false, true},
		{"suspended null metadata update", "", ObjectOptions{VersionSuspended: true}, false, false},
		{"suspended write to null", "v1", ObjectOptions{VersionSuspended: true}, true, true},
		{"suspended null replacement", nullVersionID, ObjectOptions{VersionSuspended: true}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := selfCopyNeedsQuota(tc.src, tc.dst, tc.rewrite); got != tc.want {
				t.Fatalf("selfCopyNeedsQuota = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCopyObjectVersionQuota(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t, endpoints: []string{"CopyObject", "PutObject"},
		makeBucketOptions: MakeBucketOptions{VersioningEnabled: true},
		wrapDisk:          func(d StorageAPI) StorageAPI { return plentySpaceStorage{StorageAPI: d} },
		objAPITest: func(obj ObjectLayer, _ string, bucket string, router http.Handler, creds auth.Credentials, t *testing.T) {
			// An existing checksum lets a metadata update share non-inline data.
			const key = "versioned"
			data := bytes.Repeat([]byte("abcdefgh"), 256*1024)
			putCopyChecksumSource(t, router, creds, bucket, key, data, map[string]string{
				xhttp.AmzChecksumCRC32: mustChecksum(t, hash.ChecksumCRC32, data),
			})
			current := func() ObjectInfo {
				t.Helper()
				oi, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				return oi
			}
			before := current()
			if before.Inlined || before.VersionID == "" {
				t.Fatal("expected a named version with non-inline data")
			}
			copySelf := func(headers map[string]string, want APIErrorCode) {
				t.Helper()
				rec := copyChecksumRequest(t, router, creds, bucket, key, key, headers)
				if want == ErrNone {
					if rec.Code != http.StatusOK {
						t.Fatalf("CopyObject returned %d: %s", rec.Code, rec.Body.String())
					}
					return
				}
				expected := errorCodes.ToAPIErr(want)
				if rec.Code != expected.HTTPStatusCode || apiErrorCode(t, rec) != expected.Code {
					t.Fatalf("expected %s, got %d: %s", expected.Code, rec.Code, rec.Body.String())
				}
			}

			setTestBucketQuota(t, bucket, len(data))
			replace := map[string]string{xhttp.AmzMetadataDirective: "REPLACE"}
			rewrite := map[string]string{
				xhttp.AmzMetadataDirective: "REPLACE",
				xhttp.AmzChecksumAlgo:      hash.ChecksumSHA256.String(),
			}
			copySelf(nil, ErrInvalidCopyDest)
			copySelf(replace, ErrAdminBucketQuotaExceeded)
			copySelf(rewrite, ErrAdminBucketQuotaExceeded)
			if after := current(); after.VersionID != before.VersionID || after.NumVersions != before.NumVersions {
				t.Fatal("rejected copy changed the stored versions")
			}

			setTestBucketQuota(t, bucket, 4*len(data))
			copySelf(replace, ErrNone)
			added := current()
			if added.VersionID == "" || added.VersionID == before.VersionID {
				t.Fatal("expected a new version after raising the quota")
			}

			// Both copies would add a null version alongside the named version.
			if _, err := globalBucketMetadataSys.Update(t.Context(), bucket, bucketVersioningConfig,
				[]byte(`<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>`)); err != nil {
				t.Fatal(err)
			}
			setTestBucketQuota(t, bucket, len(data))
			copySelf(nil, ErrInvalidCopyDest)
			copySelf(rewrite, ErrAdminBucketQuotaExceeded)
			copySelf(replace, ErrAdminBucketQuotaExceeded)
			if got := current(); got.VersionID != added.VersionID || got.NumVersions != added.NumVersions {
				t.Fatal("rejected copy changed the stored versions after suspension")
			}

			setTestBucketQuota(t, bucket, 4*len(data))
			copySelf(replace, ErrNone)
			if got := current(); normalizeVersionID(got.VersionID) != nullVersionID {
				t.Fatalf("expected a null version after suspension, got %q", got.VersionID)
			}

			// Updating that null version in place needs no additional quota.
			setTestBucketQuota(t, bucket, len(data))
			copySelf(replace, ErrNone)
		},
	})
}

func TestBucketQuotaBudget(t *testing.T) {
	b := bucketQuotaBudget{bucket: "reports", limit: 9}
	if err := b.reserve(4); err != nil {
		t.Fatal(err)
	}
	want := BucketQuotaExceeded{Bucket: b.bucket}
	results := make(chan error, 16)
	for range cap(results) {
		go func() { results <- b.reserve(1) }()
	}
	var accepted int
	for range cap(results) {
		err := <-results
		if err == nil {
			accepted++
		} else if !errors.Is(err, want) {
			t.Errorf("unexpected reservation error: %v", err)
		}
	}
	if accepted != 4 {
		t.Fatalf("accepted %d concurrent bytes, want 4", accepted)
	}
	// A failed write frees its reservation for subsequent entries.
	b.release(4)
	if err := b.reserve(4); err != nil {
		t.Fatal(err)
	}
	if err := b.reserve(1); !errors.Is(err, want) {
		t.Fatalf("at quota: got %v, want %v", err, want)
	}
}

func TestPostPolicyBucketQuota(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t, endpoints: []string{"PostPolicy"},
		wrapDisk: func(d StorageAPI) StorageAPI { return plentySpaceStorage{StorageAPI: d} },
		objAPITest: func(obj ObjectLayer, backend, bucket string, router http.Handler, creds auth.Credentials, t *testing.T) {
			for _, tc := range []struct {
				name string
				size int
			}{
				{"inline", 64},
				{"stream", 1<<20 + 1},
			} {
				t.Run(backend+"/"+tc.name, func(t *testing.T) {
					data := bytes.Repeat([]byte("a"), tc.size)
					key := tc.name + "/upload.txt"
					post := func(quota int) *httptest.ResponseRecorder {
						t.Helper()
						setTestBucketQuota(t, bucket, quota)
						req, err := newPostRequestV4("", bucket, tc.name, data, creds.AccessKey, creds.SecretKey)
						if err != nil {
							t.Fatal(err)
						}
						rec := httptest.NewRecorder()
						router.ServeHTTP(rec, req)
						return rec
					}
					want := errorCodes.ToAPIErr(ErrAdminBucketQuotaExceeded)
					if rec := post(len(data)); rec.Code != want.HTTPStatusCode || apiErrorCode(t, rec) != want.Code {
						t.Fatalf("at quota: %d %s", rec.Code, rec.Body.String())
					}
					if _, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{}); !isErrObjectNotFound(err) {
						t.Fatalf("expected %q to be absent, got %v", key, err)
					}
					// The file fits by one byte, even though the form is larger.
					if rec := post(len(data) + 1); rec.Code != http.StatusNoContent {
						t.Fatalf("below quota: %d %s", rec.Code, rec.Body.String())
					}
					if got := readCopyChecksumObject(t, obj, bucket, key, ObjectOptions{}); !bytes.Equal(got, data) {
						t.Fatalf("unexpected contents of %q (%d bytes)", key, len(got))
					}
				})
			}
		},
	})
}

func TestSnowballBucketQuota(t *testing.T) {
	defer DetectTestLeak(t)()
	// Use two entries large enough for untar to write them in order.
	data := bytes.Repeat([]byte("report "), 32<<10)
	var body bytes.Buffer
	gz := gzip.NewWriter(&body)
	tw := tar.NewWriter(gz)
	for _, key := range []string{"first.txt", "second.txt"} {
		if err := tw.WriteHeader(&tar.Header{Name: key, Size: int64(len(data)), Mode: 0o600}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t:        t,
		wrapDisk: func(d StorageAPI) StorageAPI { return plentySpaceStorage{StorageAPI: d} },
		objAPITest: func(obj ObjectLayer, _ string, bucket string, router http.Handler, creds auth.Credentials, t *testing.T) {
			extract := func(quota int) *httptest.ResponseRecorder {
				t.Helper()
				setTestBucketQuota(t, bucket, quota)
				req, err := newTestSignedRequestV4(http.MethodPut, getPutObjectURL("", bucket, "reports.tar.gz"),
					int64(body.Len()), bytes.NewReader(body.Bytes()), creds.AccessKey, creds.SecretKey,
					map[string]string{xhttp.AmzSnowballExtract: "true"})
				if err != nil {
					t.Fatal(err)
				}
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				return rec
			}
			want := errorCodes.ToAPIErr(ErrAdminBucketQuotaExceeded)
			if rec := extract(body.Len()); rec.Code != want.HTTPStatusCode || apiErrorCode(t, rec) != want.Code {
				t.Fatalf("archive at quota: %d %s", rec.Code, rec.Body.String())
			}
			if _, err := obj.GetObjectInfo(t.Context(), bucket, "first.txt", ObjectOptions{}); !isErrObjectNotFound(err) {
				t.Fatalf("expected no entries after archive rejection, got %v", err)
			}
			if rec := extract(2 * len(data)); rec.Code != want.HTTPStatusCode || apiErrorCode(t, rec) != want.Code {
				t.Fatalf("entries at quota: %d %s", rec.Code, rec.Body.String())
			}
			if _, err := obj.GetObjectInfo(t.Context(), bucket, "first.txt", ObjectOptions{}); err != nil {
				t.Fatalf("missing first entry: %v", err)
			}
			if _, err := obj.GetObjectInfo(t.Context(), bucket, "second.txt", ObjectOptions{}); !isErrObjectNotFound(err) {
				t.Fatalf("expected second entry to be absent, got %v", err)
			}
			if rec := extract(2*len(data) + 1); rec.Code != http.StatusOK {
				t.Fatalf("entries below quota: %d %s", rec.Code, rec.Body.String())
			}
			if got := readCopyChecksumObject(t, obj, bucket, "second.txt", ObjectOptions{}); !bytes.Equal(got, data) {
				t.Fatalf("unexpected contents of second entry (%d bytes)", len(got))
			}
		},
	})
}
