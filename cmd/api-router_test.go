// Copyright (c) 2026 PGSTY
//
// This file is part of PGSTY SILO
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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/minio/minio/internal/auth"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/minio/internal/once"
	"github.com/minio/mux"
)

func TestRejectedAPIsPathStyle(t *testing.T) {
	testSubresourceRoutes(t, func(bucket string) string { return "/" + bucket })
}

func TestRejectedAPIsVirtualHost(t *testing.T) {
	savedDomains, savedMetadata := globalDomainNames, globalBucketMetadataSys
	globalDomainNames = []string{"s3.example.org"}
	globalBucketMetadataSys = NewBucketMetadataSys()
	t.Cleanup(func() {
		globalDomainNames, globalBucketMetadataSys = savedDomains, savedMetadata
	})

	// Walk both host and path subrouters. A route with an invalid variable
	// or pattern is silently skipped by mux at request time.
	router := mux.NewRouter().SkipClean(true).UseEncodedPath()
	registerAPIRouter(router)
	router.Use(globalMiddlewares...)
	if err := router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		return route.GetError()
	}); err != nil {
		t.Fatal(err)
	}

	// Exercise an anonymous request without a port and signed requests with one.
	req := httptest.NewRequest(http.MethodDelete, "http://photos.s3.example.org/?inventory&id=daily-all", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	assertAPIErrorResponse(t, rec, http.StatusNotImplemented, "NotImplemented")

	testSubresourceRoutes(t, func(bucket string) string { return "http://" + bucket + ".s3.example.org:9000/" })
}

func TestRejectedObjectAPIs(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t,
		objAPITest: func(obj ObjectLayer, instanceType, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
			const key, data = "object", "original"
			s := subresourceTest{obj: obj, router: router, credentials: credentials, bucket: bucket}
			for _, tc := range []struct {
				name, method, query, body string
				headers                   map[string]string
			}{
				{"ListObjectAnnotations", http.MethodGet, "annotation&annotation-prefix=re", "", nil},
				{"GetObjectAnnotation", http.MethodGet, "annotation&annotationName=review", "", nil},
				{"PutObjectAnnotation", http.MethodPut, "annotation&annotationName=review", "checked by team blue", nil},
				{"DeleteObjectAnnotation", http.MethodDelete, "annotation&annotationName=review", "", nil},
				{"UpdateObjectEncryption", http.MethodPut, "encryption", "<ObjectEncryption><SSE-KMS><KMSKeyArn>key</KMSKeyArn></SSE-KMS></ObjectEncryption>", nil},
				{"RenameObject", http.MethodPut, "renameObject", "", map[string]string{"X-Amz-Rename-Source": "/other"}},
			} {
				t.Run(instanceType+"/"+tc.name, func(t *testing.T) {
					if _, err := obj.PutObject(t.Context(), bucket, key,
						mustGetPutObjReader(t, strings.NewReader(data), int64(len(data)), "", ""), ObjectOptions{}); err != nil {
						t.Fatal(err)
					}
					rec := s.request(t, tc.method, "/"+bucket+"/"+key+"?"+tc.query, tc.body, tc.headers)
					assertObjectContents(t, obj, bucket, key, []byte(data))
					assertAPIErrorResponse(t, rec, http.StatusNotImplemented, "NotImplemented")
				})
			}
		},
	})
}

type subresourceTest struct {
	obj         ObjectLayer
	router      http.Handler
	credentials auth.Credentials
	bucket      string
	bucketURL   func(string) string
}

func testSubresourceRoutes(t *testing.T, bucketURL func(string) string) {
	// The fixture starts no replication workers. Let a normal DeleteBucket
	// finish its resync cleanup even when this test runs in isolation.
	savedPool := globalReplicationPool
	globalReplicationPool = once.NewSingleton[ReplicationPool]()
	globalReplicationPool.Set(nil)
	t.Cleanup(func() { globalReplicationPool = savedPool })

	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t,
		objAPITest: func(obj ObjectLayer, instanceType, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
			t.Run(instanceType, func(t *testing.T) {
				s := subresourceTest{obj, router, credentials, bucket, bucketURL}
				t.Run("empty-bucket", s.testRejectedBucketAPIs)
				t.Run("compatibility", s.testBucketCompatibility)
				t.Run("objects", s.testObjectAPIs)
			})
		},
	})
}

func (s subresourceTest) request(t *testing.T, method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.ReadSeeker
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := newTestSignedRequestV4(method, target, int64(len(body)), reader,
		s.credentials.AccessKey, s.credentials.SecretKey, headers)
	if err != nil {
		t.Fatalf("create %s %s: %v", method, target, err)
	}
	// signRequestV4 canonicalizes RawQuery. Send the original query to mux,
	// including valueless keys, escapes and the client's parameter order.
	_, req.URL.RawQuery, _ = strings.Cut(target, "?")
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)
	return rec
}

func assertAPIErrorResponse(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantCode string) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("status = %d, want %d: %s", rec.Code, wantStatus, rec.Body.String())
	}
	if got := apiErrorCode(t, rec); got != wantCode {
		t.Fatalf("error code = %q, want %s", got, wantCode)
	}
}

// Keep the expected operations independent of the production tables so that
// removing a rejected route cannot also remove its regression test.
var rejectedBucketKeys = map[string][]string{
	http.MethodGet: {
		"inventory", "minio-inventory", "metrics", "publicAccessBlock",
		"ownershipControls", "intelligent-tiering", "analytics",
		"metadataTable", "metadataConfiguration", "abac", "default-storage-class",
	},
	http.MethodPut: {
		"inventory", "minio-inventory", "metrics", "publicAccessBlock",
		"ownershipControls", "intelligent-tiering", "analytics",
		"logging", "accelerate", "requestPayment", "website",
		"metadataInventoryTable", "metadataJournalTable", "metadataAnnotationTable",
		"abac", "default-storage-class",
	},
	http.MethodPost: {"metadataTable", "metadataConfiguration"},
	http.MethodDelete: {
		"inventory", "minio-inventory", "metrics", "publicAccessBlock",
		"ownershipControls", "intelligent-tiering", "analytics",
		"logging", "accelerate", "requestPayment", "acl",
		"metadataTable", "metadataConfiguration",
	},
}

func (s subresourceTest) testRejectedBucketAPIs(t *testing.T) {
	ctx := t.Context()
	// A real configuration makes accidental dispatch to DeleteBucketTagging observable.
	tags := []byte("<Tagging><TagSet><Tag><Key>team</Key><Value>blue</Value></Tag></TagSet></Tagging>")
	if _, err := globalBucketMetadataSys.Update(ctx, s.bucket, bucketTaggingConfig, tags); err != nil {
		t.Fatal(err)
	}
	metadataPath := pathJoin(bucketMetaPrefix, s.bucket, bucketMetadataFile)
	before, err := readConfig(ctx, s.obj, metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	checkBucket := func(t *testing.T) {
		t.Helper()
		if _, err := s.obj.GetBucketInfo(t.Context(), s.bucket, BucketOptions{}); err != nil {
			t.Fatalf("bucket removed: %v", err)
		}
		if after, err := readConfig(t.Context(), s.obj, metadataPath); err != nil || !bytes.Equal(before, after) {
			t.Fatalf("bucket metadata changed or unreadable: %v", err)
		}
	}

	base := s.bucketURL(s.bucket)
	for method, keys := range rejectedBucketKeys {
		for _, key := range keys {
			t.Run(method+"/"+key, func(t *testing.T) {
				for _, query := range []string{key + "=&id=daily-all", "id=daily-all&" + key + "=foo%0Abar"} {
					rec := s.request(t, method, base+"?"+query, "", nil)
					checkBucket(t)
					assertAPIErrorResponse(t, rec, http.StatusNotImplemented, "NotImplemented")
				}
				if method == http.MethodPut {
					missing := getRandomBucketName()
					rec := s.request(t, method, s.bucketURL(missing)+"?"+key, "", nil)
					if _, err := s.obj.GetBucketInfo(ctx, missing, BucketOptions{}); !isErrBucketNotFound(err) {
						t.Fatalf("missing bucket lookup error = %v, want bucket not found", err)
					}
					assertAPIErrorResponse(t, rec, http.StatusNotImplemented, "NotImplemented")
				}
			})
		}
	}

	withSlash := strings.TrimSuffix(base, "/") + "/"
	for _, tc := range []struct {
		name, method, target string
	}{
		{"inventory-list", http.MethodGet, base + "?inventory"},
		{"inventory-pagination", http.MethodGet, base + "?continuation-token=p2&inventory="},
		{"non-empty", http.MethodGet, withSlash + "?inventory=foo&id=daily-all"},
		{"inventory-put", http.MethodPut, base + "?inventory=&id=daily-all"},
		{"newline", http.MethodPut, withSlash + "?inventory=%0A&id=daily-all"},
		{"mc-remove", http.MethodDelete, base + "?id=daily-all&inventory="},
		{"sdk-remove", http.MethodDelete, withSlash + "?id=daily-all&minio-inventory="},
		{"no-equals", http.MethodDelete, base + "?inventory&id=daily-all"},
		{"duplicate", http.MethodDelete, base + "?metrics=%0A&metrics=&id=daily-all"},
		{"encoded-key", http.MethodDelete, base + "?%69nventory=&id=daily-all"},
		{"combined-put", http.MethodPut, base + "?inventory=&tagging="},
		{"combined-delete", http.MethodDelete, base + "?tagging=&metrics="},
		{"combined-policy", http.MethodDelete, base + "?policy=&inventory="},
		{"combined-list", http.MethodGet, base + "?list-type=2&analytics="},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body string
			var headers map[string]string
			if tc.method == http.MethodPut {
				body = "<InventoryConfiguration/>"
				headers = map[string]string{xhttp.ContentType: "application/xml"}
			}
			rec := s.request(t, tc.method, tc.target, body, headers)
			checkBucket(t)
			assertAPIErrorResponse(t, rec, http.StatusNotImplemented, "NotImplemented")
		})
	}

	for _, query := range []string{"inventory=%ZZ&id=daily-all", "metrics=%2", "id=daily-all;inventory=", "acl=;id=x"} {
		t.Run("invalid/"+query, func(t *testing.T) {
			rec := s.request(t, http.MethodDelete, base+"?"+query, "", nil)
			checkBucket(t)
			assertAPIErrorResponse(t, rec, http.StatusBadRequest, "InvalidRequest")
		})
	}
}

func (s subresourceTest) testBucketCompatibility(t *testing.T) {
	base := s.bucketURL(s.bucket)
	for _, tc := range []struct {
		method, key, wantBody string
	}{
		{http.MethodGet, "acl", "<Permission>FULL_CONTROL</Permission>"},
		{http.MethodPut, "acl", ""},
		{http.MethodHead, "acl", ""},
		{http.MethodGet, "website", "NoSuchWebsiteConfiguration"},
		{http.MethodDelete, "website", ""},
		{http.MethodGet, "accelerate", "<AccelerateConfiguration"},
		{http.MethodGet, "requestPayment", "<Payer>BucketOwner</Payer>"},
		{http.MethodGet, "logging", "<BucketLoggingStatus"},
	} {
		t.Run(tc.method+"/"+tc.key, func(t *testing.T) {
			var headers map[string]string
			if tc.method == http.MethodPut {
				headers = map[string]string{xhttp.AmzACL: "private"}
			}
			for _, suffix := range []string{"", "=%0A"} {
				rec := s.request(t, tc.method, base+"?"+tc.key+suffix, "", headers)
				if tc.method == http.MethodGet && tc.key == "website" {
					assertAPIErrorResponse(t, rec, http.StatusNotFound, tc.wantBody)
					continue
				}
				if tc.wantBody == "" && rec.Body.Len() != 0 {
					t.Fatalf("%s ?%s%s: expected empty body, got %s", tc.method, tc.key, suffix, rec.Body)
				}
				if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tc.wantBody) {
					t.Fatalf("%s ?%s%s: unexpected response %d %s", tc.method, tc.key, suffix, rec.Code, rec.Body)
				}
			}
		})
	}
	if _, err := s.obj.GetBucketInfo(t.Context(), s.bucket, BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	// Control requests without a rejected key must still reach the ordinary
	// handlers. HEAD ?acl must report the same bucket existence as HEAD.
	t.Run("ordinary-bucket", func(t *testing.T) {
		url := s.bucketURL(getRandomBucketName())
		for _, tc := range []struct {
			method, query string
			status        int
		}{
			{http.MethodHead, "?acl", http.StatusNotFound},
			{http.MethodPut, "", http.StatusOK},
			{http.MethodHead, "", http.StatusOK},
			{http.MethodGet, "?prefix=inventory", http.StatusOK},
			{http.MethodDelete, "", http.StatusNoContent},
			{http.MethodHead, "?acl", http.StatusNotFound},
		} {
			rec := s.request(t, tc.method, url+tc.query, "", nil)
			if rec.Code != tc.status || (tc.method == http.MethodHead && rec.Body.Len() != 0) {
				t.Fatalf("%s %s: got %d %s, want %d", tc.method, tc.query, rec.Code, rec.Body, tc.status)
			}
		}
	})
}

func (s subresourceTest) testObjectAPIs(t *testing.T) {
	const key, data = "object", "original"
	base := s.bucketURL(s.bucket)
	target := strings.TrimSuffix(base, "/") + "/" + key
	if _, err := s.obj.PutObject(t.Context(), s.bucket, key,
		mustGetPutObjReader(t, strings.NewReader(data), int64(len(data)), "", ""), ObjectOptions{}); err != nil {
		t.Fatal(err)
	}

	// Test force deletion on a non-empty bucket, independently of empty-bucket deletion.
	for _, name := range rejectedBucketKeys[http.MethodDelete] {
		t.Run("force-delete/"+name, func(t *testing.T) {
			rec := s.request(t, http.MethodDelete, base+"?"+name+"=&id=daily-all", "", map[string]string{xhttp.MinIOForceDelete: "true"})
			assertObjectContents(t, s.obj, s.bucket, key, []byte(data))
			assertAPIErrorResponse(t, rec, http.StatusNotImplemented, "NotImplemented")
		})
	}

	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		queries := []string{"torrent", "torrent=foo%0Abar"}
		if method == http.MethodDelete {
			queries = append(queries, "acl=", "acl=%0A")
		}
		for _, query := range queries {
			t.Run(method+"/"+query, func(t *testing.T) {
				rec := s.request(t, method, target+"?"+query, "", nil)
				assertObjectContents(t, s.obj, s.bucket, key, []byte(data))
				assertAPIErrorResponse(t, rec, http.StatusNotImplemented, "NotImplemented")
			})
		}
	}

	for _, query := range []string{"acl", "acl=%0A"} {
		t.Run("object-"+query, func(t *testing.T) {
			rec := s.request(t, http.MethodGet, target+"?"+query, "", nil)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<Permission>FULL_CONTROL</Permission>") {
				t.Fatalf("GET object ACL: got %d %s", rec.Code, rec.Body)
			}
			rec = s.request(t, http.MethodPut, target+"?"+query, "", map[string]string{xhttp.AmzACL: "private"})
			if rec.Code != http.StatusOK {
				t.Fatalf("PUT object ACL: got %d %s", rec.Code, rec.Body)
			}
			assertObjectContents(t, s.obj, s.bucket, key, []byte(data))
		})
	}

	for _, query := range []string{"id=daily-all&inventory=", "minio-inventory=", "metrics=", "metrics=%0A", "metadataTable="} {
		t.Run("ordinary-object/"+query, func(t *testing.T) {
			url := target + "?" + query
			rec := s.request(t, http.MethodPut, url, "replacement", nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("PUT object: got %d %s", rec.Code, rec.Body)
			}
			rec = s.request(t, http.MethodGet, url, "", nil)
			if rec.Code != http.StatusOK || rec.Body.String() != "replacement" {
				t.Fatalf("GET object: got %d %s", rec.Code, rec.Body)
			}
			rec = s.request(t, http.MethodDelete, url, "", nil)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("DELETE object: got %d %s", rec.Code, rec.Body)
			}
			if _, err := s.obj.GetObjectInfo(t.Context(), s.bucket, key, ObjectOptions{}); !isErrObjectNotFound(err) {
				t.Fatalf("object lookup after DELETE error = %v, want object not found", err)
			}
		})
	}
}
