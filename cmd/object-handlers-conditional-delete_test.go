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
	"encoding/xml"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dustin/go-humanize"
	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/bucket/replication"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/minio/internal/kms"
	"github.com/minio/minio/internal/once"
)

// TestAPIDeleteObjectHandlerIfMatch verifies conditional DeleteObject behavior
// for the If-Match request header (AWS S3 conditional deletes):
//   - a non-matching ETag must return 412 Precondition Failed and preserve the object,
//   - a matching ETag (or "*") must delete the object and return 204,
//   - a request without If-Match must be unaffected,
//   - If-Match against a missing key must return 404 NoSuchKey (not the idempotent 204).
func TestAPIDeleteObjectHandlerIfMatch(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIDeleteObjectHandlerIfMatch, endpoints: []string{"DeleteObject"}})
}

func testAPIDeleteObjectHandlerIfMatch(obj ObjectLayer, instanceType, bucketName string, apiRouter http.Handler,
	credentials auth.Credentials, t *testing.T,
) {
	// putObject (re)creates an object and returns its ETag.
	putObject := func(object string) string {
		data := generateBytesData(1 * humanize.MiByte)
		oi, err := obj.PutObject(context.Background(), bucketName, object,
			mustGetPutObjReader(t, bytes.NewReader(data), int64(len(data)), "", ""), ObjectOptions{})
		if err != nil {
			t.Fatalf("%s: failed to put object %q: %v", instanceType, object, err)
		}
		return oi.ETag
	}

	// exists reports whether the object is still present.
	exists := func(object string) bool {
		_, err := obj.GetObjectInfo(context.Background(), bucketName, object, ObjectOptions{})
		return err == nil
	}

	// doDelete issues a signed DELETE, optionally with an If-Match header.
	doDelete := func(object, ifMatch, query string) *httptest.ResponseRecorder {
		var hdrs map[string]string
		if ifMatch != "" {
			hdrs = map[string]string{xhttp.IfMatch: ifMatch}
		}
		req, err := newTestSignedRequestV4(http.MethodDelete, getDeleteObjectURL("", bucketName, object)+query,
			0, nil, credentials.AccessKey, credentials.SecretKey, hdrs)
		if err != nil {
			t.Fatalf("%s: failed to create DELETE request: %v", instanceType, err)
		}
		rec := httptest.NewRecorder()
		apiRouter.ServeHTTP(rec, req)
		return rec
	}

	// (1) If-Match with a wrong ETag: 412 Precondition Failed, object preserved.
	t.Run("wrong-etag-412", func(t *testing.T) {
		object := "precond-wrong-etag"
		putObject(object)
		rec := doDelete(object, `"non-matching-etag"`, "")
		if rec.Code != http.StatusPreconditionFailed {
			t.Fatalf("%s: expected %d, got %d (body: %s)", instanceType, http.StatusPreconditionFailed, rec.Code, rec.Body.String())
		}
		if !exists(object) {
			t.Fatalf("%s: object must still exist after a failed conditional delete", instanceType)
		}
	})

	// (2) If-Match with the correct ETag: 204 No Content, object removed.
	t.Run("correct-etag-204", func(t *testing.T) {
		object := "precond-correct-etag"
		etag := putObject(object)
		rec := doDelete(object, `"`+etag+`"`, "")
		if rec.Code != http.StatusNoContent {
			t.Fatalf("%s: expected %d, got %d (body: %s)", instanceType, http.StatusNoContent, rec.Code, rec.Body.String())
		}
		if exists(object) {
			t.Fatalf("%s: object must be removed after a matching conditional delete", instanceType)
		}
	})

	// (3) If-Match "*" on an existing object matches any ETag: 204, object removed.
	t.Run("wildcard-204", func(t *testing.T) {
		object := "precond-wildcard"
		putObject(object)
		rec := doDelete(object, "*", "")
		if rec.Code != http.StatusNoContent {
			t.Fatalf("%s: expected %d, got %d (body: %s)", instanceType, http.StatusNoContent, rec.Code, rec.Body.String())
		}
		if exists(object) {
			t.Fatalf("%s: object must be removed after a wildcard conditional delete", instanceType)
		}
	})

	// (4) No If-Match header: unchanged behavior, 204, object removed.
	t.Run("no-ifmatch-204", func(t *testing.T) {
		object := "precond-none"
		putObject(object)
		rec := doDelete(object, "", "")
		if rec.Code != http.StatusNoContent {
			t.Fatalf("%s: expected %d, got %d (body: %s)", instanceType, http.StatusNoContent, rec.Code, rec.Body.String())
		}
		if exists(object) {
			t.Fatalf("%s: object must be removed after an unconditional delete", instanceType)
		}
	})

	// Directory objects use the null version internally. A caller requesting
	// the current key must not see this internal version selector on a miss.
	for _, tc := range []struct {
		key, query, want string
	}{
		{"missing", "", "NoSuchKey"},
		{"missing/", "", "NoSuchKey"},
		{"missing/", "?versionId=null", "NoSuchVersion"},
		{"missing/", "?versionId=" + mustGetUUID(), "NoSuchVersion"},
		{"missing", "?versionId=null", "NoSuchVersion"},
	} {
		t.Run(tc.key+tc.query, func(t *testing.T) {
			rec := doDelete(tc.key, `"some-etag"`, tc.query)
			var apiErr APIErrorResponse
			if err := xml.Unmarshal(rec.Body.Bytes(), &apiErr); err != nil {
				t.Fatalf("%s: failed to parse error response: %v", instanceType, err)
			}
			if rec.Code != http.StatusNotFound || apiErr.Code != tc.want {
				t.Fatalf("%s: got %d %s, want 404 %s", instanceType, rec.Code, apiErr.Code, tc.want)
			}
		})
	}
}

func bulkDeleteETagItem(key, versionID, etag string) string {
	item := "<Object><Key>" + key + "</Key>"
	if versionID != "" {
		item += "<VersionId>" + versionID + "</VersionId>"
	}
	if etag != "" {
		item += "<ETag>" + etag + "</ETag>"
	}
	return item + "</Object>"
}

func bulkDeleteETagRequest(t *testing.T, router http.Handler, bucket string, items ...string) DeleteObjectsResponse {
	t.Helper()
	rec := r5Request(t, router, globalActiveCred, http.MethodPost, getDeleteMultipleObjectsURL("", bucket),
		"<Delete>"+strings.Join(items, "")+"</Delete>", nil)
	var response DeleteObjectsResponse
	if rec.Code != http.StatusOK || xml.Unmarshal(rec.Body.Bytes(), &response) != nil {
		t.Fatalf("bulk delete returned %d: %s", rec.Code, rec.Body)
	}
	return response
}

func TestBulkDeleteETagCondition(t *testing.T) {
	previousKMS := GlobalKMS
	GlobalKMS = kms.NewStub("bulk-delete-key")
	defer func() { GlobalKMS = previousKMS }()

	const stale = "&quot;00000000000000000000000000000000&quot;"
	for _, pools := range []int{1, 2} {
		for _, versioned := range []bool{false, true} {
			t.Run(fmt.Sprintf("pools=%d/versioned=%v", pools, versioned), func(t *testing.T) {
				z, _ := bulkDeletePools(t, pools)
				bucket, router, err := initAPIHandlerTest(t.Context(), z, nil, MakeBucketOptions{VersioningEnabled: versioned})
				if err != nil {
					t.Fatal(err)
				}
				put := func(key string, headers map[string]string) (etag, versionID string) {
					rec := r5Request(t, router, globalActiveCred, http.MethodPut, getPutObjectURL("", bucket, key), "data of "+key, headers)
					if rec.Code != http.StatusOK {
						t.Fatalf("PUT %s returned %d: %s", key, rec.Code, rec.Body)
					}
					return strings.Trim(rec.Header()[xhttp.ETag][0], `"`), strings.Join(rec.Header()[xhttp.AmzVersionID], "")
				}
				readable := func(key, versionID string) bool {
					target := getGetObjectURL("", bucket, key)
					if versionID != "" {
						target += "?versionId=" + versionID
					}
					rec := r5Request(t, router, globalActiveCred, http.MethodGet, target, "", nil)
					return rec.Code == http.StatusOK && rec.Body.String() == "data of "+key
				}
				encrypted := map[string]string{xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionAES}

				changed, _ := put("changed", nil)
				quoted, _ := put("quoted", nil)
				bare, _ := put("bare", nil)
				sealed, _ := put("sealed", encrypted)
				put("sealed-changed", encrypted)
				put("any", nil)
				put("unconditional", nil)
				put("empty", nil)
				put("empty-pair", nil)
				twice, _ := put("twice", nil)
				put("repeated", nil)
				put("nested", nil)
				put("folder/", nil)

				response := bulkDeleteETagRequest(t, router, bucket,
					bulkDeleteETagItem("changed", "", stale),
					bulkDeleteETagItem("quoted", "", "&quot;"+quoted+"&quot;"),
					bulkDeleteETagItem("bare", "", bare),
					bulkDeleteETagItem("sealed", "", sealed),
					bulkDeleteETagItem("sealed-changed", "", changed),
					bulkDeleteETagItem("any", "", "*"),
					bulkDeleteETagItem("unconditional", "", ""),
					"<Object><Key>unconditional</Key><ETag/></Object>",
					"<Object><Key>empty</Key><ETag/></Object>",
					"<Object><Key>empty-pair</Key><ETag></ETag></Object>",
					"<Object><Key>twice</Key><ETag/><ETag>"+twice+"</ETag></Object>",
					"<Object><Key>repeated</Key><ETag>"+stale+"</ETag><ETag>*</ETag></Object>",
					bulkDeleteETagItem("nested", "", "*<extra/>"),
					bulkDeleteETagItem("folder/", "", stale),
					bulkDeleteETagItem("absent", "", stale),
					bulkDeleteETagItem("absent/", "", stale),
					bulkDeleteETagItem("absent", "", ""),
				)
				var deleted []string
				for _, object := range response.DeletedObjects {
					deleted = append(deleted, object.ObjectName)
					if wantMarker := versioned && object.ObjectName != "absent"; object.DeleteMarker != wantMarker || (object.DeleteMarkerVersionID != "") != wantMarker {
						t.Errorf("deleted %s: %+v", object.ObjectName, object)
					}
				}
				if want := []string{"quoted", "bare", "sealed", "any", "unconditional", "absent"}; !slices.Equal(deleted, want) {
					t.Errorf("deleted %v, want %v", deleted, want)
				}
				refused := make(map[string]string)
				for _, failure := range response.Errors {
					refused[failure.Key] = failure.Code
				}
				if want := map[string]string{
					"changed": "PreconditionFailed", "sealed-changed": "PreconditionFailed", "folder/": "PreconditionFailed",
					"absent": "NoSuchKey", "absent/": "NoSuchKey",
					"unconditional": "PreconditionFailed", "empty": "PreconditionFailed", "empty-pair": "PreconditionFailed",
					"twice": "PreconditionFailed", "repeated": "PreconditionFailed", "nested": "PreconditionFailed",
				}; len(response.Errors) != len(want) || !maps.Equal(refused, want) {
					t.Errorf("errors %v, want %v", refused, want)
				}
				for key, want := range map[string]bool{
					"changed": true, "sealed-changed": true, "folder/": true, "empty": true, "empty-pair": true,
					"twice": true, "repeated": true, "nested": true,
					"quoted": false, "bare": false, "sealed": false, "any": false, "unconditional": false,
				} {
					if got := readable(key, ""); got != want {
						t.Errorf("%s readable = %v, want %v", key, got, want)
					}
				}
				if !versioned {
					return
				}

				rec := r5Request(t, router, globalActiveCred, http.MethodPut, getPutObjectURL("", bucket, "history"), "older", nil)
				olderETag := strings.Trim(rec.Header()[xhttp.ETag][0], `"`)
				older := strings.Join(rec.Header()[xhttp.AmzVersionID], "")
				latestETag, latest := put("history", nil)
				for _, condition := range []string{
					"<ETag/>",
					"<ETag>" + olderETag + "</ETag>",
					"<ETag>" + olderETag + "</ETag><ETag>" + latestETag + "</ETag>",
				} {
					response = bulkDeleteETagRequest(t, router, bucket,
						"<Object><Key>history</Key><VersionId>"+latest+"</VersionId>"+condition+"</Object>")
					if len(response.Errors) != 1 || response.Errors[0].Code != "PreconditionFailed" || response.Errors[0].VersionID != latest || !readable("history", latest) {
						t.Fatalf("version with condition %s: %+v", condition, response)
					}
				}
				response = bulkDeleteETagRequest(t, router, bucket,
					bulkDeleteETagItem("history", older, olderETag), bulkDeleteETagItem("history", mustGetUUID(), latestETag))
				if len(response.DeletedObjects) != 1 || response.DeletedObjects[0].VersionID != older ||
					len(response.Errors) != 1 || response.Errors[0].Code != "NoSuchVersion" {
					t.Errorf("version with its own ETag: %+v", response)
				}
				if !readable("history", latest) || batchVersionExists(t, z, bucket, "history", older) {
					t.Error("the wrong version was removed")
				}
				response = bulkDeleteETagRequest(t, router, bucket, bulkDeleteETagItem("quoted", "", "*"))
				if len(response.Errors) != 1 || response.Errors[0].Code != "PreconditionFailed" {
					t.Errorf("condition on a delete marker: %+v", response)
				}
			})
		}
	}
}

func TestBulkDeleteETagConditionSuspended(t *testing.T) {
	for _, pools := range []int{1, 2} {
		t.Run(fmt.Sprintf("pools=%d", pools), func(t *testing.T) {
			z, _ := bulkDeletePools(t, pools)
			bucket, router := conditionalPutBucket(t, z, "suspended")
			for _, namedFirst := range []bool{false, true} {
				for _, match := range []string{"*", "history", "null"} {
					key := fmt.Sprintf("named-first-%v-%s", namedFirst, match)
					history := putConsistencyObject(t, z, bucket, key, 0, "history", ObjectOptions{Versioned: true, MTime: UTCNow().Add(-time.Hour)})
					current := putConsistencyObject(t, z, bucket, key, pools-1, "current", ObjectOptions{MTime: UTCNow().Add(-time.Minute)})
					etag := map[string]string{"*": "*", "history": history.ETag, "null": current.ETag}[match]
					items := []string{bulkDeleteETagItem(key, "", etag), bulkDeleteETagItem(key, nullVersionID, "")}
					if namedFirst {
						slices.Reverse(items)
					}
					response := bulkDeleteETagRequest(t, router, bucket, items...)
					deleted := response.DeletedObjects
					// The conditional delete must compare with the version now
					// visible under its lock, after the named null was removed.
					if match == "null" {
						if len(deleted) != 1 || deleted[0].VersionID != nullVersionID || len(response.Errors) != 1 ||
							response.Errors[0].Code != "PreconditionFailed" || response.Errors[0].VersionID != "" ||
							bulkDeleteBody(t, z, bucket, key, "") != "history" {
							t.Fatalf("%s: %+v", key, response)
						}
						continue
					}
					if namedFirst {
						slices.Reverse(deleted)
					}
					if len(response.Errors) != 0 || len(deleted) != 2 || !deleted[0].DeleteMarker ||
						deleted[0].DeleteMarkerVersionID != nullVersionID || deleted[1].VersionID != nullVersionID {
						t.Fatalf("%s: %+v", key, response)
					}
					info, err := z.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{VersionSuspended: true})
					if !info.DeleteMarker || !isErrObjectNotFound(err) || bulkDeleteBody(t, z, bucket, key, history.VersionID) != "history" {
						t.Fatalf("%s: lost replacement marker or history: %+v, %v", key, info, err)
					}
				}
			}
		})
	}
}

func TestBulkDeleteETagConditionObjectLock(t *testing.T) {
	z, _ := bulkDeletePools(t, 1)
	bucket, router, err := initAPIHandlerTest(t.Context(), z, nil, MakeBucketOptions{LockEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	rec := r5Request(t, router, globalActiveCred, http.MethodPut, getPutObjectURL("", bucket, "held"), "data",
		map[string]string{xhttp.AmzObjectLockLegalHold: "ON"})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT returned %d: %s", rec.Code, rec.Body)
	}
	etag, versionID := rec.Header()[xhttp.ETag][0], strings.Join(rec.Header()[xhttp.AmzVersionID], "")
	etag = strings.Trim(etag, `"`)

	response := bulkDeleteETagRequest(t, router, bucket, bulkDeleteETagItem("held", versionID, etag))
	if len(response.Errors) != 1 || response.Errors[0].Code != "InvalidRequest" || !strings.Contains(response.Errors[0].Message, "WORM") {
		t.Errorf("held version with a matching ETag: %+v", response)
	}
	response = bulkDeleteETagRequest(t, router, bucket, bulkDeleteETagItem("held", "", etag))
	if len(response.Errors) != 0 || len(response.DeletedObjects) != 1 || !response.DeletedObjects[0].DeleteMarker {
		t.Errorf("delete marker over a held version: %+v", response)
	}
	if _, err := z.GetObjectInfo(t.Context(), bucket, "held", ObjectOptions{VersionID: versionID, Versioned: true}); err != nil {
		t.Errorf("held version: %v", err)
	}
}

func TestBulkDeleteETagConditionReplication(t *testing.T) {
	z, _ := bulkDeletePools(t, 1)
	bucket, router, err := initAPIHandlerTest(t.Context(), z, nil, MakeBucketOptions{VersioningEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	client, err := minio.New("127.0.0.1:1", &minio.Options{Region: "us-east-1", MaxRetries: 1})
	if err != nil {
		t.Fatal(err)
	}
	arn := "arn:minio:replication::" + mustGetUUID() + ":bucket"
	oldTargets, oldPool := globalBucketTargetSys, globalReplicationPool
	defer func() { globalBucketTargetSys, globalReplicationPool = oldTargets, oldPool }()
	globalBucketTargetSys = &BucketTargetSys{
		arnRemotesMap: map[string]arnTarget{arn: {Client: &TargetClient{Client: client, ARN: arn, Bucket: "target"}, lastRefresh: UTCNow()}},
		targetsMap:    map[string][]madmin.BucketTarget{bucket: {{Arn: arn, TargetBucket: "target"}}},
		hc:            map[string]epHealth{client.EndpointURL().Host: {Online: true}},
	}
	worker := make(chan ReplicationWorkerOperation, 8)
	globalReplicationPool = once.NewSingleton[ReplicationPool]()
	globalReplicationPool.Set(&ReplicationPool{
		ctx: t.Context(), objLayer: z, workers: []chan ReplicationWorkerOperation{worker},
		stats: globalReplicationStats.Load(), mrfSaveCh: make(chan MRFReplicateEntry, 8),
	})

	etags := make(map[string]string)
	for _, key := range []string{"matching", "changed", "unconditional"} {
		etags[key] = batchPutVersion(t, z, bucket, key, nil).ETag
	}
	meta, err := globalBucketMetadataSys.Get(bucket)
	if err != nil {
		t.Fatal(err)
	}
	cfg := configs[0]
	cfg.RoleArn = arn
	meta.replicationConfig = &cfg
	globalBucketMetadataSys.Set(bucket, meta)

	response := bulkDeleteETagRequest(t, router, bucket,
		bulkDeleteETagItem("matching", "", etags["matching"]),
		bulkDeleteETagItem("matching", "", etags["matching"]),
		"<Object><Key>changed</Key><ETag/></Object>",
		bulkDeleteETagItem("changed", "", "00000000000000000000000000000000"),
		bulkDeleteETagItem("unconditional", "", ""))
	markers := make(map[string]string)
	for _, object := range response.DeletedObjects {
		markers[object.ObjectName] = object.DeleteMarkerVersionID
	}
	if len(markers) != 2 || len(response.DeletedObjects) != 3 ||
		response.DeletedObjects[0].DeleteMarkerVersionID != response.DeletedObjects[1].DeleteMarkerVersionID ||
		len(response.Errors) != 2 || response.Errors[0].Key != "changed" || response.Errors[1].Key != "changed" {
		t.Fatalf("response: %+v", response)
	}
	if len(worker) != 2 {
		t.Fatalf("scheduled %d replication deletes, want 2", len(worker))
	}
	for range 2 {
		scheduled := (<-worker).(DeletedObjectReplicationInfo)
		if want := markers[scheduled.ObjectName]; want == "" || scheduled.DeleteMarkerVersionID != want ||
			!scheduled.DeleteMarker || scheduled.VersionID != "" || scheduled.DeleteMarkerReplicationStatus() != replication.Pending {
			t.Errorf("scheduled %s: %+v, want marker %q", scheduled.ObjectName, scheduled.DeletedObject, want)
		}
	}
}
