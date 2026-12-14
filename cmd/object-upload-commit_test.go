// Copyright (c) 2026 Feng Ruohang
//
// This file is part of Silo Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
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
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/event"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/minio/internal/pubsub"
)

func completeSinglePartHTTP(t *testing.T, router http.Handler, cred auth.Credentials,
	bucket, key string, data []byte, partHeaders, completeHeaders map[string]string,
) *httptest.ResponseRecorder {
	t.Helper()
	rec := attributesPartsSignedRequest(t, router, cred, http.MethodPost, getNewMultipartURL("", bucket, key), nil, partHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("initiate %s: %d %s", key, rec.Code, rec.Body.String())
	}
	var init InitiateMultipartUploadResponse
	if err := xml.Unmarshal(rec.Body.Bytes(), &init); err != nil {
		t.Fatal(err)
	}
	etag, _ := uploadPartHTTP(t, router, cred, bucket, key, init.UploadID, 1, data, partHeaders)
	return completeMultipartUploadHTTP(t, router, cred, bucket, key, init.UploadID, []string{etag}, nil, completeHeaders)
}

// Fail only the optional metadata write, leaving the uploaded ZIP readable.
type unavailableZIPIndexLayer struct {
	ObjectLayer
	versionID string
}

func (l *unavailableZIPIndexLayer) PutObjectMetadata(_ context.Context, _, _ string, opts ObjectOptions) (ObjectInfo, error) {
	l.versionID = opts.VersionID
	return ObjectInfo{}, errErasureWriteQuorum
}

func TestAPIUploadWithUnavailableZIPIndex(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t:                 t,
		makeBucketOptions: MakeBucketOptions{VersioningEnabled: true},
		objAPITest:        testAPIUploadWithUnavailableZIPIndex,
	})
}

func testAPIUploadWithUnavailableZIPIndex(obj ObjectLayer, backend, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
	data := testZIPArchive(t).Bytes()
	headers := map[string]string{xMinIOExtract: "true"}
	for _, tc := range []struct {
		key  string
		want event.Name
	}{
		{"single.zip", event.ObjectCreatedPut},
		{"multipart.zip", event.ObjectCreatedCompleteMultipartUpload},
	} {
		t.Run(backend+"/"+tc.key, func(t *testing.T) {
			layer := &unavailableZIPIndexLayer{ObjectLayer: obj}
			setObjectLayer(layer)
			defer setObjectLayer(obj)
			events := make(chan event.Event, 2)
			if err := globalHTTPListen.Subscribe(pubsub.MaskFromMaskable(tc.want), events, t.Context().Done(), nil); err != nil {
				t.Fatal(err)
			}

			var rec *httptest.ResponseRecorder
			if tc.want == event.ObjectCreatedPut {
				rec = attributesPartsSignedRequest(t, router, cred, http.MethodPut, getPutObjectURL("", bucket, tc.key), data, headers)
			} else {
				rec = completeSinglePartHTTP(t, router, cred, bucket, tc.key, data, nil, headers)
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
			}
			info, err := obj.GetObjectInfo(t.Context(), bucket, tc.key, ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if info.VersionID == "" || layer.versionID != info.VersionID || len(info.ArchiveInfo(nil)) != 0 {
				t.Fatalf("expected an uncached version %q, index write targeted %q", info.VersionID, layer.versionID)
			}
			if got := rec.Header()[xhttp.AmzVersionID]; len(got) != 1 || got[0] != info.VersionID {
				t.Fatalf("version header %v, want %q", got, info.VersionID)
			}
			if got := multipartConditionResponseETag(rec); got == "" || got != info.ETag {
				t.Fatalf("response ETag %q, want %q", got, info.ETag)
			}
			if tc.want == event.ObjectCreatedCompleteMultipartUpload {
				var result CompleteMultipartUploadResponse
				if err := xml.Unmarshal(rec.Body.Bytes(), &result); err != nil || result.Key != tc.key || canonicalizeETag(result.ETag) != info.ETag {
					t.Fatalf("completion response: %s (%v)", rec.Body.String(), err)
				}
			}
			select {
			case ev := <-events:
				if ev.EventName != tc.want || ev.S3.Object.Key != tc.key || ev.S3.Object.VersionID != info.VersionID {
					t.Fatalf("unexpected event %s for %s version %s", ev.EventName, ev.S3.Object.Key, ev.S3.Object.VersionID)
				}
			default:
				t.Fatalf("missing %s event", tc.want)
			}
			read := attributesPartsSignedRequest(t, router, cred, http.MethodGet, getGetObjectURL("", bucket, tc.key+"/entry.txt"), nil, headers)
			if read.Code != http.StatusOK || read.Body.String() != "archive content" {
				t.Fatalf("read without a cached index: %d %s", read.Code, read.Body.String())
			}
		})
	}
}

func TestAPICompleteMultipartUsesDestinationKey(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t,
		objAPITest: func(obj ObjectLayer, backend, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
			previousTLS := globalIsTLS
			globalIsTLS = true
			defer func() { globalIsTLS = previousTLS }()

			const key = "document.txt"
			data := []byte("multipart content")
			dst := ssecKeyHeaders(bytes.Repeat([]byte{0x31}, 32), false)
			// A client may retain source headers from a part copy. Only the
			// destination key applies to the completed object.
			headers := maps.Clone(dst)
			maps.Copy(headers, ssecKeyHeaders(bytes.Repeat([]byte{0x32}, 32), true))
			rec := completeSinglePartHTTP(t, router, cred, bucket, key, data, dst, headers)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: complete: %d %s", backend, rec.Code, rec.Body.String())
			}
			assertStoredSSECUncompressed(t, obj, bucket, key)
			assertSSECPlaintext(t, router, cred, bucket, key, dst, data)
		},
	})
}
