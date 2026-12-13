// Copyright (c) 2015-2025 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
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
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio/internal/auth"
	xhttp "github.com/minio/minio/internal/http"
)

// TestAPICopyObjectHandlerDestinationConditions verifies that CopyObject
// honors If-Match and If-None-Match against the destination object, as
// PutObject does, while the x-amz-copy-source-if-* headers keep applying to
// the source.
func TestAPICopyObjectHandlerDestinationConditions(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPICopyObjectHandlerDestinationConditions, endpoints: []string{"HeadObject", "CopyObject"}})
}

func testAPICopyObjectHandlerDestinationConditions(obj ObjectLayer, instanceType, bucketName string, apiRouter http.Handler,
	credentials auth.Credentials, t *testing.T,
) {
	srcData := []byte("source bytes")
	dstData := []byte("destination bytes")

	put := func(object string, data []byte) string {
		oi, err := obj.PutObject(context.Background(), bucketName, object,
			mustGetPutObjReader(t, bytes.NewReader(data), int64(len(data)), "", ""), ObjectOptions{})
		if err != nil {
			t.Fatalf("%s: failed to put %q: %v", instanceType, object, err)
		}
		return oi.ETag
	}

	read := func(object string) ([]byte, bool) {
		gr, err := obj.GetObjectNInfo(context.Background(), bucketName, object, nil, nil, ObjectOptions{})
		if err != nil {
			return nil, false
		}
		defer gr.Close()
		data, err := io.ReadAll(gr)
		if err != nil {
			t.Fatalf("%s: failed to read %q: %v", instanceType, object, err)
		}
		return data, true
	}

	copyTo := func(dst string, hdrs map[string]string) *httptest.ResponseRecorder {
		h := map[string]string{"X-Amz-Copy-Source": url.QueryEscape(pathJoin(bucketName, "src"))}
		for k, v := range hdrs {
			h[k] = v
		}
		req, err := newTestSignedRequestV4(http.MethodPut, getCopyObjectURL("", bucketName, dst),
			0, nil, credentials.AccessKey, credentials.SecretKey, h)
		if err != nil {
			t.Fatalf("%s: failed to create copy request: %v", instanceType, err)
		}
		rec := httptest.NewRecorder()
		apiRouter.ServeHTTP(rec, req)
		return rec
	}

	srcETag := put("src", srcData)

	// A missing current object is where a mirror decides whether conditional
	// COPY is available. Keep ordinary HEAD metadata unchanged.
	for _, tc := range []struct {
		key    string
		status int
		hint   string
	}{
		{"src", http.StatusOK, ""},
		{"absent", http.StatusNotFound, "*"},
	} {
		req, err := newTestSignedRequestV4(http.MethodHead, getHeadObjectURL("", bucketName, tc.key),
			0, nil, credentials.AccessKey, credentials.SecretKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		apiRouter.ServeHTTP(rec, req)
		if hint := rec.Header().Get("X-Silo-Copy-If-None-Match"); rec.Code != tc.status || hint != tc.hint {
			t.Fatalf("HEAD %q returned %d, copy condition %q", tc.key, rec.Code, hint)
		}
	}

	testCases := []struct {
		name       string
		dst        string
		dstExists  bool
		hdrs       func(dstETag string) map[string]string
		wantStatus int
		wantCopied bool
	}{
		{
			name:       "If-None-Match * on existing destination",
			dst:        "dst-exists-inm",
			dstExists:  true,
			hdrs:       func(string) map[string]string { return map[string]string{xhttp.IfNoneMatch: "*"} },
			wantStatus: http.StatusPreconditionFailed,
		},
		{
			name:       "If-Match wrong ETag on existing destination",
			dst:        "dst-exists-im-wrong",
			dstExists:  true,
			hdrs:       func(string) map[string]string { return map[string]string{xhttp.IfMatch: `"wrong"`} },
			wantStatus: http.StatusPreconditionFailed,
		},
		{
			name:       "If-Match source ETag on existing destination",
			dst:        "dst-exists-im-src",
			dstExists:  true,
			hdrs:       func(string) map[string]string { return map[string]string{xhttp.IfMatch: `"` + srcETag + `"`} },
			wantStatus: http.StatusPreconditionFailed,
		},
		{
			name:       "If-Match current ETag on existing destination",
			dst:        "dst-exists-im-ok",
			dstExists:  true,
			hdrs:       func(etag string) map[string]string { return map[string]string{xhttp.IfMatch: `"` + etag + `"`} },
			wantStatus: http.StatusOK,
			wantCopied: true,
		},
		{
			name:       "If-None-Match * on absent destination",
			dst:        "dst-absent-inm",
			hdrs:       func(string) map[string]string { return map[string]string{xhttp.IfNoneMatch: "*"} },
			wantStatus: http.StatusOK,
			wantCopied: true,
		},
		{
			name:       "If-Match on absent destination",
			dst:        "dst-absent-im",
			hdrs:       func(string) map[string]string { return map[string]string{xhttp.IfMatch: `"` + srcETag + `"`} },
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "no conditions on existing destination",
			dst:        "dst-exists-none",
			dstExists:  true,
			hdrs:       func(string) map[string]string { return nil },
			wantStatus: http.StatusOK,
			wantCopied: true,
		},
		{
			name:      "source If-Match matching with destination If-None-Match *",
			dst:       "dst-exists-src-cond",
			dstExists: true,
			hdrs: func(string) map[string]string {
				return map[string]string{xhttp.AmzCopySourceIfMatch: `"` + srcETag + `"`, xhttp.IfNoneMatch: "*"}
			},
			wantStatus: http.StatusPreconditionFailed,
		},
		{
			name:      "source If-Match mismatch still fails",
			dst:       "dst-exists-src-mismatch",
			dstExists: true,
			hdrs: func(string) map[string]string {
				return map[string]string{xhttp.AmzCopySourceIfMatch: `"wrong"`}
			},
			wantStatus: http.StatusPreconditionFailed,
		},
	}

	for _, tc := range testCases {
		var dstETag string
		if tc.dstExists {
			dstETag = put(tc.dst, dstData)
		}
		rec := copyTo(tc.dst, tc.hdrs(dstETag))
		if n := strings.Count(rec.Body.String(), "<Error>"); n > 1 {
			t.Errorf("%s: %s: got %d error responses, want at most one, body: %s", instanceType, tc.name, n, rec.Body.String())
		}
		if rec.Code != tc.wantStatus {
			t.Errorf("%s: %s: got status %d, want %d, body: %s", instanceType, tc.name, rec.Code, tc.wantStatus, rec.Body.String())
			continue
		}
		if tc.wantStatus == http.StatusPreconditionFailed && !strings.Contains(rec.Body.String(), "PreconditionFailed") {
			t.Errorf("%s: %s: want PreconditionFailed error, body: %s", instanceType, tc.name, rec.Body.String())
		}
		got, ok := read(tc.dst)
		switch {
		case tc.wantCopied:
			if !bytes.Equal(got, srcData) {
				t.Errorf("%s: %s: destination = %q, want source bytes", instanceType, tc.name, got)
			}
		case tc.dstExists:
			if !bytes.Equal(got, dstData) {
				t.Errorf("%s: %s: destination = %q, want it unchanged", instanceType, tc.name, got)
			}
		case ok:
			t.Errorf("%s: %s: destination was created", instanceType, tc.name)
		}
	}
}

// Destination conditions are checked against the current object across pools,
// not only the copy in the pool the copy writes to.
func TestPoolsCopyObjectDestinationConditions(t *testing.T) {
	for _, mode := range []string{"unversioned", "versioned"} {
		t.Run(mode, func(t *testing.T) {
			z, _ := consistencyPools(t)
			bucket, router := conditionalPutBucket(t, z, mode)
			opts := ObjectOptions{Versioned: mode == "versioned"}
			putConsistencyObject(t, z, bucket, "src", 0, "source", opts)
			for _, tc := range []struct {
				name, condition string
				status          int
			}{
				{"stale-etag", "old", http.StatusPreconditionFailed},
				{"create-only", "none", http.StatusPreconditionFailed},
				{"current-etag", "current", http.StatusOK},
			} {
				t.Run(tc.name, func(t *testing.T) {
					object := "dst-" + tc.name
					opts.MTime = UTCNow().Add(-time.Hour)
					old := putConsistencyObject(t, z, bucket, object, 0, "old", opts)
					opts.MTime = UTCNow().Add(-time.Minute)
					current := putConsistencyObject(t, z, bucket, object, 1, "current", opts)
					defer conditionalPutPool(t, z, object, 0)()
					headers := map[string]string{"X-Amz-Copy-Source": url.QueryEscape(pathJoin(bucket, "src"))}
					switch tc.condition {
					case "old":
						headers[xhttp.IfMatch] = fmt.Sprintf("%q", old.ETag)
					case "current":
						headers[xhttp.IfMatch] = fmt.Sprintf("%q", current.ETag)
					case "none":
						headers[xhttp.IfNoneMatch] = "*"
					}
					target := getCopyObjectURL("", bucket, object)
					rec := multipartConditionRequest(t, router, http.MethodPut, target, "", headers)
					if rec.Code != tc.status {
						t.Fatalf("copy status=%d want=%d: %s", rec.Code, tc.status, rec.Body.String())
					}
					want := "current"
					if tc.status == http.StatusOK {
						want = "source"
					}
					get := multipartConditionRequest(t, router, http.MethodGet, target, "", nil)
					if get.Code != http.StatusOK || get.Body.String() != want {
						t.Fatalf("GET=%d bytes=%q want %q", get.Code, get.Body.String(), want)
					}
				})
			}
		})
	}
}
