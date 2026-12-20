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
	"net/url"
	"strings"
	"testing"

	"github.com/minio/minio/internal/auth"
	"github.com/minio/mux"
)

func TestRejectedInventoryBucketAPIsAreNonDestructive(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t:          t,
		objAPITest: testRejectedInventoryBucketAPIsAreNonDestructive,
	})
}

func testRejectedInventoryBucketAPIsAreNonDestructive(
	obj ObjectLayer, instanceType, bucketName string, apiRouter http.Handler,
	credentials auth.Credentials, t *testing.T,
) {
	t.Helper()
	t.Run(instanceType, func(t *testing.T) {
		ctx := t.Context()
		metadataPath := pathJoin(bucketMetaPrefix, bucketName, bucketMetadataFile)
		metadataBefore, err := readConfig(ctx, obj, metadataPath)
		if err != nil {
			t.Fatalf("read bucket metadata before request: %v", err)
		}

		const inventoryBody = "<InventoryConfiguration/>"
		cases := []struct {
			name   string
			method string
			target string
			body   string
		}{
			{name: "get-trailing-slash", method: http.MethodGet, target: "/" + bucketName + "/?inventory=&id=daily-all"},
			{name: "put-no-trailing-slash", method: http.MethodPut, target: "/" + bucketName + "?inventory=&id=daily-all", body: inventoryBody},
			{name: "delete-no-trailing-slash", method: http.MethodDelete, target: "/" + bucketName + "?id=daily-all&inventory="},
			{name: "delete-no-equals", method: http.MethodDelete, target: "/" + bucketName + "?inventory&id=daily-all"},
			{name: "get-non-empty-value", method: http.MethodGet, target: "/" + bucketName + "?inventory=foo&id=daily-all"},
			{name: "put-newline-value", method: http.MethodPut, target: "/" + bucketName + "?inventory=%0A&id=daily-all", body: inventoryBody},
			{name: "delete-newline-value", method: http.MethodDelete, target: "/" + bucketName + "?inventory=foo%0Abar&id=daily-all"},
			{name: "get-continuation-token", method: http.MethodGet, target: "/" + bucketName + "?continuation-token=p2&inventory="},
			{name: "put-combination", method: http.MethodPut, target: "/" + bucketName + "?inventory=&tagging=", body: inventoryBody},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var body io.ReadSeeker
				headers := map[string]string(nil)
				if tc.body != "" {
					body = strings.NewReader(tc.body)
					headers = map[string]string{"Content-Type": "application/xml"}
				}
				req, err := newTestSignedRequestV4(tc.method, tc.target, int64(len(tc.body)), body,
					credentials.AccessKey, credentials.SecretKey, headers)
				if err != nil {
					t.Fatalf("create request: %v", err)
				}
				rec := httptest.NewRecorder()
				apiRouter.ServeHTTP(rec, req)
				assertNotImplementedResponse(t, rec)

				assertBucketAndMetadataUnchanged(t, obj, bucketName, metadataPath, metadataBefore)
			})
		}

		t.Run("put-missing-bucket-does-not-create", func(t *testing.T) {
			missingBucket := getRandomBucketName()
			req, err := newTestSignedRequestV4(http.MethodPut,
				"/"+missingBucket+"?inventory=&id=daily-all", int64(len(inventoryBody)),
				strings.NewReader(inventoryBody), credentials.AccessKey, credentials.SecretKey,
				map[string]string{"Content-Type": "application/xml"})
			if err != nil {
				t.Fatalf("create request: %v", err)
			}
			rec := httptest.NewRecorder()
			apiRouter.ServeHTTP(rec, req)
			assertNotImplementedResponse(t, rec)
			if _, err := obj.GetBucketInfo(ctx, missingBucket, BucketOptions{}); !isErrBucketNotFound(err) {
				t.Fatalf("missing bucket lookup error = %v, want bucket not found", err)
			}
		})
	})
}

func assertNotImplementedResponse(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusNotImplemented, rec.Body.String())
	}
	if got := apiErrorCode(t, rec); got != "NotImplemented" {
		t.Fatalf("error code = %q, want NotImplemented", got)
	}
}

func assertBucketAndMetadataUnchanged(t *testing.T, obj ObjectLayer, bucketName, metadataPath string, metadataBefore []byte) {
	t.Helper()
	if _, err := obj.GetBucketInfo(t.Context(), bucketName, BucketOptions{}); err != nil {
		t.Fatalf("bucket was changed or removed: %v", err)
	}
	metadataAfter, err := readConfig(t.Context(), obj, metadataPath)
	if err != nil {
		t.Fatalf("read bucket metadata after request: %v", err)
	}
	if !bytes.Equal(metadataBefore, metadataAfter) {
		t.Fatal("bucket metadata changed")
	}
}

func TestRejectedInventoryBucketAPIsDoNotShadowObjectRoutes(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t:          t,
		objAPITest: testRejectedInventoryBucketAPIsDoNotShadowObjectRoutes,
	})
}

func testRejectedInventoryBucketAPIsDoNotShadowObjectRoutes(
	obj ObjectLayer, instanceType, bucketName string, apiRouter http.Handler,
	credentials auth.Credentials, t *testing.T,
) {
	t.Helper()
	t.Run(instanceType, func(t *testing.T) {
		const (
			objectName = "inventory-object"
			objectData = "payload"
		)
		if _, err := obj.PutObject(t.Context(), bucketName, objectName,
			mustGetPutObjReader(t, strings.NewReader(objectData), int64(len(objectData)), "", getSHA256Hash([]byte(objectData))), ObjectOptions{}); err != nil {
			t.Fatalf("create object: %v", err)
		}

		cases := []struct {
			name       string
			method     string
			body       string
			wantStatus int
		}{
			{name: "get", method: http.MethodGet, wantStatus: http.StatusOK},
			{name: "put", method: http.MethodPut, body: "replacement", wantStatus: http.StatusOK},
			{name: "delete", method: http.MethodDelete, wantStatus: http.StatusNoContent},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var body io.ReadSeeker
				if tc.body != "" {
					body = strings.NewReader(tc.body)
				}
				target := makeTestTargetURL("", bucketName, objectName, url.Values{
					"inventory": {""},
					"id":        {"daily-all"},
				})
				req, err := newTestSignedRequestV4(tc.method, target, int64(len(tc.body)), body,
					credentials.AccessKey, credentials.SecretKey, nil)
				if err != nil {
					t.Fatalf("create request: %v", err)
				}
				rec := httptest.NewRecorder()
				apiRouter.ServeHTTP(rec, req)
				if rec.Code != tc.wantStatus {
					t.Fatalf("status = %d, want %d: %s", rec.Code, tc.wantStatus, rec.Body.String())
				}

				switch tc.method {
				case http.MethodGet:
					if got := rec.Body.String(); got != objectData {
						t.Fatalf("GET body = %q, want %q", got, objectData)
					}
				case http.MethodPut:
					info, err := obj.GetObjectInfo(t.Context(), bucketName, objectName, ObjectOptions{})
					if err != nil || info.Size != int64(len(tc.body)) {
						t.Fatalf("object after PUT = size %d, error %v, want size %d", info.Size, err, len(tc.body))
					}
				case http.MethodDelete:
					if _, err := obj.GetObjectInfo(t.Context(), bucketName, objectName, ObjectOptions{}); !isErrObjectNotFound(err) {
						t.Fatalf("object lookup after DELETE error = %v, want object not found", err)
					}
				}
			})
		}
	})
}

func TestRejectedInventoryVirtualHostRoutes(t *testing.T) {
	saved := globalDomainNames
	globalDomainNames = []string{"s3.example.org"}
	t.Cleanup(func() { globalDomainNames = saved })

	router := mux.NewRouter().SkipClean(true).UseEncodedPath()
	registerAPIRouter(router)

	t.Run("bucket", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodDelete,
			"http://photos.s3.example.org/?inventory=%0A&id=daily-all", nil)
		var match mux.RouteMatch
		if !router.Match(req, &match) {
			t.Fatal("virtual-host bucket Inventory request did not match")
		}
		if match.Vars["bucket"] != "photos" {
			t.Fatalf("bucket variable = %q, want photos", match.Vars["bucket"])
		}
		rec := httptest.NewRecorder()
		match.Handler.ServeHTTP(rec, req)
		assertNotImplementedResponse(t, rec)
	})

	t.Run("object", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet,
			"http://photos.s3.example.org/object?inventory=&id=daily-all", nil)
		var match mux.RouteMatch
		if !router.Match(req, &match) {
			t.Fatal("virtual-host object Inventory request did not match")
		}
		if match.Vars["bucket"] != "photos" || match.Vars["object"] != "object" {
			t.Fatalf("route variables = %v, want photos/object", match.Vars)
		}
	})
}
