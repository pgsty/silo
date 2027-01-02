// Copyright (c) 2015-2021 MinIO, Inc.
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
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dustin/go-humanize"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/bucket/replication"
	"github.com/minio/minio/internal/crypto"
	"github.com/minio/minio/internal/event"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/minio/internal/kms"
	"github.com/minio/minio/internal/logger"
	"github.com/minio/minio/internal/pubsub"
	"github.com/minio/mux"
)

const (
	iso8601DateFormat = "20060102T150405Z"
)

func newPostPolicyBytesV4WithContentRange(credential, bucketName, objectKey string, t, expiration time.Time) []byte {
	// Add the expiration date.
	expirationStr := fmt.Sprintf(`"expiration": "%s"`, expiration.Format(iso8601TimeFormat))
	// Add the bucket condition, only accept buckets equal to the one passed.
	bucketConditionStr := fmt.Sprintf(`["eq", "$bucket", "%s"]`, bucketName)
	// Add the key condition, only accept keys equal to the one passed.
	keyConditionStr := fmt.Sprintf(`["eq", "$key", "%s/upload.txt"]`, objectKey)
	// Add content length condition, only accept content sizes of a given length.
	contentLengthCondStr := `["content-length-range", 1024, 1048576]`
	// Add the algorithm condition, only accept AWS SignV4 Sha256.
	algorithmConditionStr := `["eq", "$x-amz-algorithm", "AWS4-HMAC-SHA256"]`
	// Use the same timestamp as the signed form.
	dateConditionStr := fmt.Sprintf(`["eq", "$x-amz-date", "%s"]`, t.Format(iso8601DateFormat))
	// Add the credential string, only accept the credential passed.
	credentialConditionStr := fmt.Sprintf(`["eq", "$x-amz-credential", "%s"]`, credential)
	// Add the meta-uuid string, set to 1234
	uuidConditionStr := fmt.Sprintf(`["eq", "$x-amz-meta-uuid", "%s"]`, "1234")
	// Add the content-encoding string, set to gzip.
	contentEncodingConditionStr := fmt.Sprintf(`["eq", "$content-encoding", "%s"]`, "gzip")

	// Combine all conditions into one string.
	conditionStr := fmt.Sprintf(`"conditions":[%s, %s, %s, %s, %s, %s, %s, %s]`, bucketConditionStr,
		keyConditionStr, contentLengthCondStr, algorithmConditionStr, dateConditionStr, credentialConditionStr, uuidConditionStr, contentEncodingConditionStr)
	retStr := "{"
	retStr = retStr + expirationStr + ","
	retStr += conditionStr
	retStr += "}"

	return []byte(retStr)
}

// newPostPolicyBytesV4 - creates a bare bones postpolicy string with key and bucket matches.
func newPostPolicyBytesV4(credential, bucketName, objectKey string, t, expiration time.Time) []byte {
	// Add the expiration date.
	expirationStr := fmt.Sprintf(`"expiration": "%s"`, expiration.Format(iso8601TimeFormat))
	// Add the bucket condition, only accept buckets equal to the one passed.
	bucketConditionStr := fmt.Sprintf(`["eq", "$bucket", "%s"]`, bucketName)
	// Add the key condition, only accept keys equal to the one passed.
	keyConditionStr := fmt.Sprintf(`["eq", "$key", "%s/upload.txt"]`, objectKey)
	// Add the algorithm condition, only accept AWS SignV4 Sha256.
	algorithmConditionStr := `["eq", "$x-amz-algorithm", "AWS4-HMAC-SHA256"]`
	// Use the same timestamp as the signed form.
	dateConditionStr := fmt.Sprintf(`["eq", "$x-amz-date", "%s"]`, t.Format(iso8601DateFormat))
	// Add the credential string, only accept the credential passed.
	credentialConditionStr := fmt.Sprintf(`["eq", "$x-amz-credential", "%s"]`, credential)
	// Add the meta-uuid string, set to 1234
	uuidConditionStr := fmt.Sprintf(`["eq", "$x-amz-meta-uuid", "%s"]`, "1234")
	// Add the content-encoding string, set to gzip
	contentEncodingConditionStr := fmt.Sprintf(`["eq", "$content-encoding", "%s"]`, "gzip")

	// Combine all conditions into one string.
	conditionStr := fmt.Sprintf(`"conditions":[%s, %s, %s, %s, %s, %s, %s]`, bucketConditionStr, keyConditionStr, algorithmConditionStr, dateConditionStr, credentialConditionStr, uuidConditionStr, contentEncodingConditionStr)
	retStr := "{"
	retStr = retStr + expirationStr + ","
	retStr += conditionStr
	retStr += "}"

	return []byte(retStr)
}

// newPostPolicyBytesV2 - creates a bare bones postpolicy string with key and bucket matches.
func newPostPolicyBytesV2(bucketName, objectKey string, expiration time.Time) []byte {
	// Add the expiration date.
	expirationStr := fmt.Sprintf(`"expiration": "%s"`, expiration.Format(iso8601TimeFormat))
	// Add the bucket condition, only accept buckets equal to the one passed.
	bucketConditionStr := fmt.Sprintf(`["eq", "$bucket", "%s"]`, bucketName)
	// Add the key condition, only accept keys equal to the one passed.
	keyConditionStr := fmt.Sprintf(`["starts-with", "$key", "%s/upload.txt"]`, objectKey)

	// Combine all conditions into one string.
	conditionStr := fmt.Sprintf(`"conditions":[%s, %s]`, bucketConditionStr, keyConditionStr)
	retStr := "{"
	retStr = retStr + expirationStr + ","
	retStr += conditionStr
	retStr += "}"

	return []byte(retStr)
}

// Wrapper
func TestPostPolicyReservedBucketExploit(t *testing.T) {
	ExecObjectLayerTestWithDirs(t, testPostPolicyReservedBucketExploit)
}

// testPostPolicyReservedBucketExploit is a test for the exploit fixed in PR
// #16849
func testPostPolicyReservedBucketExploit(obj ObjectLayer, instanceType string, dirs []string, t TestErrHandler) {
	if err := newTestConfig(globalMinioDefaultRegion, obj); err != nil {
		t.Fatalf("Initializing config.json failed")
	}

	// Register the API end points with Erasure/FS object layer.
	apiRouter := initTestAPIEndPoints(obj, []string{"PostPolicy"})

	credentials := globalActiveCred
	bucketName := minioMetaBucket
	objectName := "config/x"

	// This exploit needs browser to be enabled.
	if !globalBrowserEnabled {
		globalBrowserEnabled = true
		defer func() { globalBrowserEnabled = false }()
	}

	// initialize HTTP NewRecorder, this records any mutations to response writer inside the handler.
	rec := httptest.NewRecorder()
	req, perr := newPostRequestV4("", bucketName, objectName, []byte("pwned"), credentials.AccessKey, credentials.SecretKey)
	if perr != nil {
		t.Fatalf("Test %s: Failed to create HTTP request for PostPolicyHandler: <ERROR> %v", instanceType, perr)
	}

	contentTypeHdr := req.Header.Get("Content-Type")
	contentTypeHdr = strings.Replace(contentTypeHdr, "multipart/form-data", "multipart/form-datA", 1)
	req.Header.Set("Content-Type", contentTypeHdr)
	req.Header.Set("User-Agent", "Mozilla")

	// Since `apiRouter` satisfies `http.Handler` it has a ServeHTTP to execute the logic of the handler.
	// Call the ServeHTTP to execute the handler.
	apiRouter.ServeHTTP(rec, req)

	ctx, cancel := context.WithCancel(GlobalContext)
	defer cancel()

	// Now check if we actually wrote to backend (regardless of the response
	// returned by the server).
	z := obj.(*erasureServerPools)
	xl := z.serverPools[0].sets[0]
	erasureDisks := xl.getDisks()
	parts, errs := readAllFileInfo(ctx, erasureDisks, "", bucketName, objectName+"/upload.txt", "", false, false)
	for i := range parts {
		if errs[i] == nil {
			if parts[i].Name == objectName+"/upload.txt" {
				t.Errorf("Test %s: Failed to stop post policy handler from writing to minioMetaBucket", instanceType)
			}
		}
	}
}

// Wrapper for calling TestPostPolicyBucketHandler tests for both Erasure multiple disks and single node setup.
func TestPostPolicyBucketHandler(t *testing.T) {
	ExecObjectLayerTest(t, testPostPolicyBucketHandler)
}

func TestDecodeFanOutEntries(t *testing.T) {
	const first = `{"key":"reports/first.txt"}`
	const last = `{"key":"reports/last.txt"}`
	if entries, err := decodeFanOutEntries([]string{"", " \n"}); err != nil || len(entries) != 0 {
		t.Fatalf("empty lists returned %d entries and %v", len(entries), err)
	}

	list := strings.Repeat(first+"\n", maxFanOutEntries-1)
	entries, err := decodeFanOutEntries([]string{list, last})
	if err != nil || len(entries) != maxFanOutEntries {
		t.Fatalf("at limit got %d entries and %v", len(entries), err)
	}
	if entries[0].Key != "reports/first.txt" || entries[len(entries)-1].Key != "reports/last.txt" {
		t.Fatal("entries out of order")
	}
	if entries, err := decodeFanOutEntries([]string{list, last + "\n" + first}); err == nil || len(entries) != 0 {
		t.Fatalf("over limit got %d entries and %v", len(entries), err)
	}
}

func TestFanOutMetadata(t *testing.T) {
	entry := minio.PutObjectFanOutEntry{
		UserMetadata: map[string]string{
			"Content-Type":         "text/plain",
			"x-amz-meta-team":      "reports",
			"X-Minio-Meta-Week":    "42",
			"X-Other":              "ignored",
			xhttp.AmzObjectTagging: "source=header",
		},
		UserTags: map[string]string{"source": "entry"},
	}
	got, err := fanOutMetadata(t.Context(), entry)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"content-type":         "text/plain",
		"x-amz-meta-team":      "reports",
		"X-Minio-Meta-Week":    "42",
		xhttp.AmzObjectTagging: "source=entry",
	}
	if !maps.Equal(got, want) {
		t.Fatalf("fan-out metadata = %v, want %v", got, want)
	}

	for _, key := range []string{
		ReservedMetadataPrefix + "Example",
		strings.ToUpper(ReservedMetadataPrefix) + "Example",
		xhttp.AmzObjectLockMode,
		strings.ToLower(xhttp.AmzObjectLockRetainUntilDate),
		xhttp.AmzObjectLockLegalHold,
	} {
		entry.UserMetadata = map[string]string{key: "value"}
		if got, err := fanOutMetadata(t.Context(), entry); !errors.Is(err, errInvalidArgument) || got != nil {
			t.Errorf("metadata for %q = %v, %v, want nil, errInvalidArgument", key, got, err)
		}
	}
}

func TestPostPolicyMetadataSize(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t, endpoints: []string{"PostPolicy"},
		wrapDisk: func(d StorageAPI) StorageAPI { return plentySpaceStorage{StorageAPI: d} },
		objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
			// newPostRequestV4Generic supplies the UUID and content encoding.
			// Count the stored tags, excluding the XML wrapper and policy.
			const tagging = "<Tagging><TagSet><Tag><Key>team</Key><Value>ops</Value></Tag></TagSet></Tagging>"
			const tag = "team=ops"
			n := maxHeaderSize - len("x-amz-meta-uuid") - len("1234") - len(xhttp.ContentEncoding) - len("gzip") -
				len(xhttp.ContentDisposition) - len(xhttp.AmzObjectTagging) - len(tag)
			for _, tc := range []struct {
				prefix string
				size   int
				status int
			}{
				{"at-limit", n, http.StatusNoContent},
				{"over-limit", n + 1, http.StatusBadRequest},
			} {
				t.Run(instance+"/"+tc.prefix, func(t *testing.T) {
					now, region := UTCNow(), globalMinioDefaultRegion
					var policy struct {
						Expiration string     `json:"expiration"`
						Conditions [][]string `json:"conditions"`
					}
					if err := json.Unmarshal(buildGenericPolicy(now, cred.AccessKey, region, bucket, tc.prefix, false), &policy); err != nil {
						t.Fatal(err)
					}
					disposition := strings.Repeat("a", tc.size)
					policy.Conditions = append(policy.Conditions,
						[]string{"eq", "$content-disposition", disposition},
						[]string{"eq", "$" + postPolicyBucketTagging, tagging})
					raw, err := json.Marshal(policy)
					if err != nil {
						t.Fatal(err)
					}
					req, err := newPostRequestV4Generic("", bucket, tc.prefix, []byte("report"), cred.AccessKey, cred.SecretKey,
						region, now, raw, map[string]string{xhttp.ContentDisposition: disposition, postPolicyBucketTagging: tagging}, false, false, false)
					if err != nil {
						t.Fatal(err)
					}
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					if rec.Code != tc.status {
						t.Fatalf("POST status %d, want %d: %s", rec.Code, tc.status, rec.Body)
					}
					info, err := obj.GetObjectInfo(t.Context(), bucket, tc.prefix+"/upload.txt", ObjectOptions{})
					if tc.status == http.StatusBadRequest {
						if code := apiErrorCode(t, rec); code != "MetadataTooLarge" || !isErrObjectNotFound(err) {
							t.Fatalf("POST error %q, lookup %v, want MetadataTooLarge and no object", code, err)
						}
					} else if err != nil || info.UserDefined["content-disposition"] != disposition || info.UserTags != tag {
						t.Fatalf("stored disposition length %d, tags %q, %v, want %d and %q", len(info.UserDefined["content-disposition"]), info.UserTags, err, tc.size, tag)
					}
				})
			}
		},
	})
}

func TestFanOutEntryRetention(t *testing.T) {
	until := UTCNow().Add(24 * time.Hour)
	for _, tc := range []struct {
		key     string
		mode    minio.RetentionMode
		date    *time.Time
		wantErr error
	}{
		{"plain.txt", "", nil, nil},
		{"mode.txt", minio.Governance, nil, errFanOutRetentionUnsupported},
		{"date.txt", "", &until, errFanOutRetentionUnsupported},
		{"both.txt", minio.Governance, &until, errFanOutRetentionUnsupported},
	} {
		entry := minio.PutObjectFanOutEntry{
			Key: tc.key, Retention: tc.mode, RetainUntilDate: tc.date,
			UserTags:     map[string]string{"team": "ops"},
			UserMetadata: map[string]string{xhttp.AmzStorageClass: "STANDARD"},
		}
		dst := prepareFanOutObjects(t.Context(), []minio.PutObjectFanOutEntry{entry})[0]
		if !errors.Is(dst.Err, tc.wantErr) {
			t.Errorf("%s: got %v, want %v", tc.key, dst.Err, tc.wantErr)
		}
		if dst.Metadata[xhttp.AmzObjectTagging] != "team=ops" || dst.Metadata[xhttp.AmzStorageClass] != "STANDARD" {
			t.Errorf("%s: missing policy metadata: %v", tc.key, dst.Metadata)
		}
	}
}

func TestFanOutMetadataSize(t *testing.T) {
	const tag = "team=ops"
	padding := strings.Repeat("d", maxHeaderSize-len(xhttp.ContentDisposition)-len(xhttp.AmzObjectTagging)-len(tag))
	entry := minio.PutObjectFanOutEntry{
		UserMetadata: map[string]string{xhttp.ContentDisposition: padding, xhttp.AmzObjectTagging: "team=reports"},
		UserTags:     map[string]string{"team": "ops"},
	}
	if metadata, err := fanOutMetadata(t.Context(), entry); err != nil || metadata[xhttp.AmzObjectTagging] != tag {
		t.Fatalf("entry at limit: %v", err)
	}
	entry.UserTags["team"] = "docs"
	dst := prepareFanOutObjects(t.Context(), []minio.PutObjectFanOutEntry{entry})[0]
	if !errors.Is(dst.Err, errMetadataTooLarge) || dst.Metadata[xhttp.AmzObjectTagging] != "team=docs" {
		t.Fatalf("entry over limit: got tags %q, %v", dst.Metadata[xhttp.AmzObjectTagging], dst.Err)
	}
}

// Capture the request info used by the deferred audit log on a single upload.
type postPolicyAuditLayer struct {
	ObjectLayer
	info *logger.ReqInfo
}

func (l *postPolicyAuditLayer) PutObject(ctx context.Context, bucket, object string, data *PutObjReader, opts ObjectOptions) (ObjectInfo, error) {
	l.info = logger.GetReqInfo(ctx)
	return l.ObjectLayer.PutObject(ctx, bucket, object, data, opts)
}

func subscribePostEvents(t *testing.T, bucket string) <-chan event.Event {
	t.Helper()
	events := make(chan event.Event, 2)
	if err := globalHTTPListen.Subscribe(pubsub.MaskFromMaskable(event.ObjectCreatedPost), events, t.Context().Done(), func(e event.Event) bool {
		return e.S3.Bucket.Name == bucket
	}); err != nil {
		t.Fatal(err)
	}
	return events
}

func checkPostEventPrincipal(t *testing.T, events <-chan event.Event, want string) {
	t.Helper()
	select {
	case e := <-events:
		if e.UserIdentity.PrincipalID != want || e.RequestParameters["principalId"] != want {
			t.Errorf("POST event for %q: expected principal %q, got %q in identity and %q in parameters",
				e.S3.Object.Key, want, e.UserIdentity.PrincipalID, e.RequestParameters["principalId"])
		}
	default:
		t.Fatal("missing POST event")
	}
}

func TestPostPolicyUploadPrincipal(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t, endpoints: []string{"PostPolicy"},
		wrapDisk: func(d StorageAPI) StorageAPI { return plentySpaceStorage{StorageAPI: d} },
		objAPITest: func(obj ObjectLayer, backend, bucket string, _ http.Handler, root auth.Credentials, t *testing.T) {
			user := createTestPolicyUser(t, fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{
				"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/reports/*"
			}]}`, bucket))
			v2, err := newPostRequestV2("", bucket, "archive", root.SecretKey, map[string]string{xhttp.AmzAccessKeyID: root.AccessKey})
			if err != nil {
				t.Fatal(err)
			}
			v4, err := newPostRequestV4("", bucket, "reports", []byte("report"), user.AccessKey, user.SecretKey)
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name  string
				req   *http.Request
				key   string
				owner bool
			}{
				{"V2", v2, root.AccessKey, true},
				{"V4", v4, user.AccessKey, false},
			} {
				t.Run(backend+"/"+tc.name, func(t *testing.T) {
					events := subscribePostEvents(t, bucket)
					layer := &postPolicyAuditLayer{ObjectLayer: obj}
					api := objectAPIHandlers{ObjectAPI: func() ObjectLayer { return layer }}
					rec := httptest.NewRecorder()
					api.PostPolicyBucketHandler(rec, mux.SetURLVars(tc.req, map[string]string{"bucket": bucket}))
					if rec.Code != http.StatusNoContent {
						t.Fatalf("POST status %d: %s", rec.Code, rec.Body.String())
					}
					checkPostEventPrincipal(t, events, tc.key)
					if layer.info == nil {
						t.Fatal("missing audit context")
					}
					layer.info.RLock()
					defer layer.info.RUnlock()
					if layer.info.Cred.AccessKey != tc.key || layer.info.Owner != tc.owner {
						t.Errorf("audit principal = %q, owner = %v, want %q, %v", layer.info.Cred.AccessKey, layer.info.Owner, tc.key, tc.owner)
					}
				})
			}
		},
	})
}

type fanOutResponseRecorder struct {
	*httptest.ResponseRecorder
	events             <-chan event.Event
	eventsAtFirstWrite int
}

func (r *fanOutResponseRecorder) Write(p []byte) (int, error) {
	if r.Body.Len() == 0 {
		r.eventsAtFirstWrite = len(r.events)
	}
	return r.ResponseRecorder.Write(p)
}

func TestPostPolicyFanOutUpload(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t, endpoints: []string{"PostPolicy"},
		wrapDisk: func(d StorageAPI) StorageAPI { return plentySpaceStorage{StorageAPI: d} },
		objAPITest: func(obj ObjectLayer, _ string, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
			user := createTestPolicyUser(t, fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{
				"Effect":"Allow","Action":"s3:PutObjectFanOut","Resource":"arn:aws:s3:::%s/reports/*"
			}]}`, bucket))
			now, region := UTCNow(), globalMinioDefaultRegion
			const prefix = "reports/daily"
			t.Run("per-entry metadata", func(t *testing.T) {
				entries := []minio.PutObjectFanOutEntry{
					{Key: prefix + "/unsupported.txt", UserMetadata: map[string]string{xhttp.AmzObjectLockLegalHold: "OFF"}},
					{Key: prefix + "/report.txt", UserMetadata: map[string]string{"X-Amz-Meta-Team": "reports"}},
					{Key: prefix + "/archive" + globalDirSuffix},
					{Key: prefix + "/labels.txt", UserMetadata: map[string]string{"X-Amz-Meta-Team": strings.Repeat("a", maxUserDataSize)}},
				}
				lockReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
				objects := prepareFanOutObjects(t.Context(), entries)
				infos, errs := fanOutPutObject(lockReq, bucket, obj, objects, []byte("report"), fanOutOptions{})
				if !errors.Is(errs[0], errInvalidArgument) || infos[0].Name != entries[0].Key {
					t.Fatalf("first entry = %q, %v, want its key and errInvalidArgument", infos[0].Name, errs[0])
				}
				if _, err := obj.GetObjectInfo(t.Context(), bucket, entries[0].Key, ObjectOptions{}); !isErrObjectNotFound(err) {
					t.Fatalf("expected rejected entry to be absent, got %v", err)
				}
				if errs[1] != nil || infos[1].UserDefined["X-Amz-Meta-Team"] != "reports" {
					t.Fatalf("second entry metadata = %v, err = %v", infos[1].UserDefined, errs[1])
				}
				if infos[2].Name != entries[2].Key || !errors.Is(errs[2], ObjectNameInvalid{Bucket: bucket, Object: entries[2].Key}) {
					t.Fatalf("third entry = %q, %v, want its key and ObjectNameInvalid", infos[2].Name, errs[2])
				}
				if infos[3].Name != entries[3].Key || !errors.Is(errs[3], errMetadataTooLarge) {
					t.Fatalf("fourth entry = %q, %v, want its key and errMetadataTooLarge", infos[3].Name, errs[3])
				}
				if _, err := obj.GetObjectInfo(t.Context(), bucket, entries[3].Key, ObjectOptions{}); !isErrObjectNotFound(err) {
					t.Fatalf("expected oversized entry to be absent, got %v", err)
				}
			})

			makePolicy := func(keyPrefix string) []byte {
				t.Helper()
				var form struct {
					Expiration string     `json:"expiration"`
					Conditions [][]string `json:"conditions"`
				}
				if err := json.Unmarshal(buildGenericPolicy(now, user.AccessKey, region, bucket, prefix, false), &form); err != nil {
					t.Fatal(err)
				}
				for _, cond := range form.Conditions {
					if cond[1] == "$key" {
						cond[0], cond[2] = "starts-with", keyPrefix
					}
				}
				form.Conditions = append(form.Conditions, []string{"starts-with", "$" + postPolicyFanOutList, ""})
				doc, err := json.Marshal(form)
				if err != nil {
					t.Fatal(err)
				}
				return doc
			}

			daily := makePolicy(prefix + "/")
			checkEvents := func(t *testing.T, encrypted bool) {
				t.Helper()
				until := now.Add(24 * time.Hour)
				entries := []minio.PutObjectFanOutEntry{
					{Key: prefix + "/start.txt"},
					{Key: prefix + "/unsupported.txt", UserMetadata: map[string]string{xhttp.AmzObjectLockLegalHold: "OFF"}},
					{Key: prefix + "/retained.txt", Retention: minio.Governance, RetainUntilDate: &until},
					{Key: prefix + "/end.txt"},
				}
				wantErrs := []error{nil, errInvalidArgument, errFanOutRetentionUnsupported, nil}
				var list strings.Builder
				enc := json.NewEncoder(&list)
				for _, entry := range entries {
					if err := enc.Encode(entry); err != nil {
						t.Fatal(err)
					}
				}
				req, err := newPostRequestV4Generic("", bucket, prefix, []byte("report"),
					user.AccessKey, user.SecretKey, region, now, daily,
					map[string]string{postPolicyFanOutList: list.String()}, false, false, false)
				if err != nil {
					t.Fatal(err)
				}

				// Observe every POST event before any bucket filtering.
				events := make(chan event.Event, len(entries))
				if err := globalHTTPListen.Subscribe(pubsub.MaskFromMaskable(event.ObjectCreatedPost), events, t.Context().Done(), nil); err != nil {
					t.Fatal(err)
				}
				rec := &fanOutResponseRecorder{ResponseRecorder: httptest.NewRecorder(), events: events}
				router.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("POST status %d: %s", rec.Code, rec.Body.String())
				}
				if rec.eventsAtFirstWrite != 2 {
					t.Errorf("got %d POST events before the first response write, want 2", rec.eventsAtFirstWrite)
				}

				dec := json.NewDecoder(rec.Body)
				for i, entry := range entries {
					var resp minio.PutObjectFanOutResponse
					if err := dec.Decode(&resp); err != nil {
						t.Fatal(err)
					}
					if resp.Key != entry.Key {
						t.Fatalf("response %d key = %q, want %q", i, resp.Key, entry.Key)
					}
					if wantErr := wantErrs[i]; wantErr != nil {
						if resp.Error != wantErr.Error() || resp.ETag != "" {
							t.Fatalf("expected %v for %q, got %+v", wantErr, entry.Key, resp)
						}
						if _, err := obj.GetObjectInfo(t.Context(), bucket, entry.Key, ObjectOptions{}); !isErrObjectNotFound(err) {
							t.Fatalf("expected rejected entry %q to be absent, got %v", entry.Key, err)
						}
						continue
					}
					if resp.Error != "" || resp.ETag == "" {
						t.Fatalf("expected successful response for %q, got %+v", entry.Key, resp)
					}
					select {
					case ev := <-events:
						if ev.S3.Object.ETag != resp.ETag {
							t.Errorf("POST event ETag %q, want response ETag %q", ev.S3.Object.ETag, resp.ETag)
						}
						if encrypted {
							stored, err := obj.GetObjectInfo(t.Context(), bucket, entry.Key, ObjectOptions{})
							if err != nil || !crypto.S3.IsEncrypted(stored.UserDefined) || len(resp.ETag) != 32 {
								t.Fatalf("expected an encrypted object with a public ETag: %v", err)
							}
						}
						if ev.S3.Bucket.Name != bucket || ev.S3.Object.Key != entry.Key {
							t.Errorf("POST event for %q/%q, want %q/%q", ev.S3.Bucket.Name, ev.S3.Object.Key, bucket, entry.Key)
						}
					default:
						t.Errorf("missing POST event for %q", entry.Key)
					}
				}
				if len(events) != 0 {
					t.Errorf("got %d extra POST events", len(events))
				}
			}
			t.Run("events for successful entries", func(t *testing.T) {
				checkEvents(t, false)
			})
			t.Run("events for encrypted entries", func(t *testing.T) {
				oldKMS, oldTLS := GlobalKMS, globalIsTLS
				GlobalKMS, globalIsTLS = kms.NewStub("fan-out"), true
				t.Cleanup(func() { GlobalKMS, globalIsTLS = oldKMS, oldTLS })
				setPostDefaultEncryption(t, bucket)
				checkEvents(t, true)
			})

			const first = `{"key":"reports/daily/first.txt"}`
			const second = `{"key":"reports/daily/second.txt"}`
			padded := first + strings.Repeat(" ", int(maxFormFieldSize)-len(first)-len(second))
			// Different field casing lets the request helper emit two list parts.
			other := http.CanonicalHeaderKey(postPolicyFanOutList)
			for _, tc := range []struct {
				name    string
				fields  map[string]string
				wantErr APIErrorCode
			}{
				{"signature before decoding", map[string]string{postPolicyFanOutList: "{", "x-amz-signature": "invalid"}, ErrSignatureDoesNotMatch},
				{"reserved form key", map[string]string{"key": prefix + "/${filename}" + globalDirSuffix, postPolicyFanOutList: first}, ErrInvalidObjectName},
				{"incomplete entry", map[string]string{postPolicyFanOutList: "{"}, ErrMalformedPOSTRequest},
				{"single list over limit", map[string]string{postPolicyFanOutList: padded + second + " "}, ErrMalformedPOSTRequest},
				{"combined lists over limit", map[string]string{postPolicyFanOutList: padded, other: second + " "}, ErrMalformedPOSTRequest},
				{"combined lists at limit", map[string]string{postPolicyFanOutList: padded, other: second}, ErrNone},
			} {
				t.Run(tc.name, func(t *testing.T) {
					req, err := newPostRequestV4Generic("", bucket, prefix, []byte("report"),
						user.AccessKey, user.SecretKey, region, now, daily, tc.fields, false, false, false)
					if err != nil {
						t.Fatal(err)
					}
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					if tc.wantErr != ErrNone {
						want := errorCodes.ToAPIErr(tc.wantErr)
						if rec.Code != want.HTTPStatusCode || apiErrorCode(t, rec) != want.Code {
							t.Fatalf("POST status %d, want %s: %s", rec.Code, want.Code, rec.Body.String())
						}
						return
					}
					if rec.Code != http.StatusOK {
						t.Fatalf("POST status %d: %s", rec.Code, rec.Body.String())
					}
					for _, key := range []string{"reports/daily/first.txt", "reports/daily/second.txt"} {
						if _, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{}); err != nil {
							t.Errorf("expected %q to be stored: %v", key, err)
						}
					}
				})
			}

			const payload = "report"
			for _, tc := range []struct {
				name       string
				policy     []byte
				secondKey  string
				wantStatus int
				quota      int
			}{
				{"policy required", nil, "reports/daily/empty.txt", http.StatusForbidden, 0},
				{"IAM requires reports", makePolicy(""), "summary.txt", http.StatusForbidden, 0},
				{"policy requires daily", daily, "reports/weekly.txt", http.StatusForbidden, 0},
				{"both permitted", daily, "reports/daily/two.txt", http.StatusOK, 0},
				{"copies at quota", daily, "reports/daily/quota.txt", http.StatusBadRequest, 2 * len(payload)},
				{"copies below quota", daily, "reports/daily/fit.txt", http.StatusOK, 2*len(payload) + 1},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if tc.quota > 0 {
						setTestBucketQuota(t, bucket, tc.quota)
					}
					keys := []string{prefix + "/" + mustGetUUID(), tc.secondKey}
					var list strings.Builder
					enc := json.NewEncoder(&list)
					for _, key := range keys {
						if err := enc.Encode(map[string]string{"key": key}); err != nil {
							t.Fatal(err)
						}
					}
					req, err := newPostRequestV4Generic("", bucket, prefix, []byte(payload),
						user.AccessKey, user.SecretKey, region, now, tc.policy,
						map[string]string{postPolicyFanOutList: list.String()}, false, false, false)
					if err != nil {
						t.Fatal(err)
					}
					events := subscribePostEvents(t, bucket)
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					if rec.Code != tc.wantStatus {
						t.Fatalf("POST status %d, want %d: %s", rec.Code, tc.wantStatus, rec.Body.String())
					}
					if tc.wantStatus == http.StatusBadRequest && apiErrorCode(t, rec) != errorCodes.ToAPIErr(ErrAdminBucketQuotaExceeded).Code {
						t.Fatalf("expected quota error: %s", rec.Body.String())
					}
					for _, key := range keys {
						_, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{})
						if tc.wantStatus == http.StatusOK {
							checkPostEventPrincipal(t, events, user.AccessKey)
							if err != nil {
								t.Errorf("expected %q to be stored: %v", key, err)
							}
						} else if !isErrObjectNotFound(err) {
							t.Errorf("expected %q to be absent, got %v", key, err)
						}
					}
				})
			}
		},
	})
}

func TestPostPolicyUploadSignatureConditions(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t, endpoints: []string{"PostPolicy"},
		wrapDisk: func(d StorageAPI) StorageAPI { return plentySpaceStorage{StorageAPI: d} },
		objAPITest: func(_ ObjectLayer, backend, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
			user := createTestPolicyUser(t, fmt.Sprintf(`{"Version":"2012-10-17","Statement":[
				{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%[1]s/archive/*",
				 "Condition":{"StringEquals":{"s3:authType":"POST","s3:signatureversion":"AWS"}}},
				{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%[1]s/reports/*",
				 "Condition":{"StringEquals":{"s3:authType":"POST","s3:signatureversion":"AWS4-HMAC-SHA256"}}}
			]}`, bucket))

			for _, tc := range []struct {
				prefix    string
				version   string
				extraAuth bool
				want      int
			}{
				{"archive", "V2", false, http.StatusNoContent},
				{"reports", "V4", false, http.StatusNoContent},
				{"archive", "V4", false, http.StatusForbidden},
				{"reports", "V2", false, http.StatusForbidden},
				// The router still rejects multiple authentication methods
				// before handing a form to the upload handler.
				{"archive", "V2", true, http.StatusBadRequest},
				{"reports", "V4", true, http.StatusBadRequest},
			} {
				name := backend + "/" + tc.prefix + "/" + tc.version
				if tc.extraAuth {
					name += "/multiple-auth"
				}
				t.Run(name, func(t *testing.T) {
					var req *http.Request
					var err error
					if tc.version == "V2" {
						req, err = newPostRequestV2("", bucket, tc.prefix, user.SecretKey, map[string]string{xhttp.AmzAccessKeyID: user.AccessKey})
					} else {
						req, err = newPostRequestV4("", bucket, tc.prefix, []byte("report"), user.AccessKey, user.SecretKey)
					}
					if err != nil {
						t.Fatal(err)
					}
					if tc.extraAuth {
						req.Header.Set(xhttp.Authorization, jwtAlgorithm+" test")
					}
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					if rec.Code != tc.want {
						t.Fatalf("POST status %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
					}
				})
			}
		},
	})
}

func TestPostPolicyUploadConditions(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t, endpoints: []string{"PostPolicy"},
		wrapDisk: func(d StorageAPI) StorageAPI { return plentySpaceStorage{StorageAPI: d} },
		objAPITest: func(obj ObjectLayer, backend, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
			user := createTestPolicyUser(t, fmt.Sprintf(`{"Version":"2012-10-17","Statement":[
				{"Effect":"Allow","Action":"s3:Put*","Resource":"arn:aws:s3:::%[1]s/*",
				 "Condition":{"StringEquals":{"s3:RequestObjectTag/team":["blue","green","yellow","red"],"s3:x-amz-storage-class":"STANDARD"}}},
				{"Effect":"Deny","Action":"s3:PutObjectTagging","Resource":"arn:aws:s3:::%[1]s/*",
				 "Condition":{"StringEquals":{"s3:RequestObjectTag/team":"red"}}},
				{"Effect":"Deny","Action":"s3:PutObjectTagging",
				 "Resource":["arn:aws:s3:::%[1]s/untagged-only/upload.txt","arn:aws:s3:::%[1]s/copies/upload.txt"]},
				{"Effect":"Deny","Action":"s3:Put*","Resource":"arn:aws:s3:::%[1]s/*/upload.txt",
				 "Condition":{"StringEquals":{"s3:RequestObjectTag/team":"yellow"}}},
				{"Effect":"Deny","Action":"s3:Put*","Resource":"arn:aws:s3:::%[1]s/*/b.txt",
				 "Condition":{"StringEquals":{"s3:RequestObjectTag/team":"blue"}}}
			]}`, bucket))
			for _, tc := range []struct {
				name   string
				fanOut bool
				team   string
				class  string
				status int
			}{
				{"form", false, "blue", "STANDARD", http.StatusNoContent},
				{"form-tag-permission", false, "red", "STANDARD", http.StatusForbidden},
				{"untagged-only", false, "blue", "STANDARD", http.StatusForbidden},
				{"form-tag", false, "yellow", "STANDARD", http.StatusForbidden},
				{"form-class", false, "blue", "REDUCED_REDUNDANCY", http.StatusForbidden},
				// The form key needs only the fan-out action. Both destinations need tagging.
				{"copies", true, "green", "STANDARD", http.StatusOK},
				{"second-tag-permission", true, "red", "STANDARD", http.StatusForbidden},
				{"second-form-key", true, "yellow", "STANDARD", http.StatusForbidden},
				{"second-destination", true, "blue", "STANDARD", http.StatusForbidden},
				{"second-class", true, "green", "REDUCED_REDUNDANCY", http.StatusForbidden},
			} {
				t.Run(backend+"/"+tc.name, func(t *testing.T) {
					now, region := UTCNow(), globalMinioDefaultRegion
					var form struct {
						Expiration string     `json:"expiration"`
						Conditions [][]string `json:"conditions"`
					}
					if err := json.Unmarshal(buildGenericPolicy(now, user.AccessKey, region, bucket, tc.name, false), &form); err != nil {
						t.Fatal(err)
					}
					prefix := tc.name + "/"
					fields := make(map[string]string)
					wantTags := map[string]string{prefix + "upload.txt": "team=" + tc.team}
					if tc.fanOut {
						for _, cond := range form.Conditions {
							if cond[1] == "$key" {
								cond[0], cond[2] = "starts-with", prefix
							}
						}
						form.Conditions = append(form.Conditions, []string{"starts-with", "$" + postPolicyFanOutList, ""})
						var list strings.Builder
						enc := json.NewEncoder(&list)
						for _, entry := range []minio.PutObjectFanOutEntry{
							{
								Key: prefix + "a.txt", UserTags: map[string]string{"team": "blue"},
								UserMetadata: map[string]string{xhttp.AmzStorageClass: "STANDARD"},
							},
							{
								Key: prefix + "b.txt", UserTags: map[string]string{"team": tc.team},
								UserMetadata: map[string]string{"X-Amz-Storage-Class": tc.class},
							},
						} {
							if err := enc.Encode(entry); err != nil {
								t.Fatal(err)
							}
						}
						fields[postPolicyFanOutList] = list.String()
						wantTags = map[string]string{prefix + "a.txt": "team=blue", prefix + "b.txt": "team=" + tc.team}
					} else {
						fields[postPolicyBucketTagging] = "<Tagging><TagSet><Tag><Key>team</Key><Value>" + tc.team + "</Value></Tag></TagSet></Tagging>"
						fields[xhttp.AmzStorageClass] = tc.class
						for name, value := range fields {
							form.Conditions = append(form.Conditions, []string{"eq", "$" + name, value})
						}
					}
					doc, err := json.Marshal(form)
					if err != nil {
						t.Fatal(err)
					}
					req, err := newPostRequestV4Generic("", bucket, tc.name, []byte("report"),
						user.AccessKey, user.SecretKey, region, now, doc, fields, false, false, false)
					if err != nil {
						t.Fatal(err)
					}
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					if rec.Code != tc.status {
						t.Fatalf("POST status %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
					}
					for key, want := range wantTags {
						info, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{})
						if tc.status == http.StatusForbidden {
							if !isErrObjectNotFound(err) {
								t.Errorf("expected %q to be absent, got %v", key, err)
							}
							continue
						}
						if err != nil || info.UserTags != want || info.StorageClass != "STANDARD" {
							t.Errorf("%q: tags=%q, class=%q, err=%v, want %q, STANDARD", key, info.UserTags, info.StorageClass, err, want)
						}
					}
				})
			}
		},
	})
}

func TestPostPolicyUploadWithRequiredKMSKey(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t, endpoints: []string{"PostPolicy"},
		wrapDisk: func(d StorageAPI) StorageAPI { return plentySpaceStorage{StorageAPI: d} },
		objAPITest: func(obj ObjectLayer, _ string, bucket string, router http.Handler, rootCred auth.Credentials, t *testing.T) {
			const keyID = "reports-key"
			k := kms.NewStub("default-key")
			if err := k.CreateKey(t.Context(), &kms.CreateKeyRequest{Name: keyID}); err != nil {
				t.Fatal(err)
			}
			oldKMS, oldTLS := GlobalKMS, globalIsTLS
			GlobalKMS, globalIsTLS = k, true
			defer func() { GlobalKMS, globalIsTLS = oldKMS, oldTLS }()

			user := createTestPolicyUser(t, fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{
				"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/*",
				"Condition":{"StringEquals":{"s3:x-amz-server-side-encryption-aws-kms-key-id":%q}}
			}]}`, bucket, keyID))
			now := UTCNow()
			const prefix = "reports"
			region := globalMinioDefaultRegion

			postSignedForm := func(cred auth.Credentials, fields map[string]string) *httptest.ResponseRecorder {
				var form struct {
					Expiration string `json:"expiration"`
					Conditions []any  `json:"conditions"`
				}
				if err := json.Unmarshal(buildGenericPolicy(now, cred.AccessKey, region, bucket, prefix, false), &form); err != nil {
					t.Fatal(err)
				}
				for name, value := range fields {
					form.Conditions = append(form.Conditions, []string{"eq", "$" + strings.ToLower(name), value})
				}
				signedFields, err := json.Marshal(form)
				if err != nil {
					t.Fatal(err)
				}
				req, err := newPostRequestV4Generic("", bucket, prefix, []byte("daily report"),
					cred.AccessKey, cred.SecretKey, region, now, signedFields, fields, false, false, false)
				if err != nil {
					t.Fatal(err)
				}
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				return rec
			}

			// Spoofing AES256 alongside the required KMS key ID must not satisfy the
			// IAM condition or fall back to default SSE-S3 encryption.
			spoofRec := postSignedForm(user, map[string]string{
				xhttp.AmzServerSideEncryption:      xhttp.AmzEncryptionAES,
				xhttp.AmzServerSideEncryptionKmsID: keyID,
			})
			if spoofRec.Code != http.StatusForbidden {
				t.Fatalf("AES256+KMS key spoof returned %d, want 403: %s", spoofRec.Code, spoofRec.Body.String())
			}

			// Even when IAM allows PutObject unconditionally, incompatible or malformed
			// SSE form fields must be rejected with 400 Bad Request.
			for _, bad := range []struct {
				name   string
				fields map[string]string
			}{
				{
					name: "aes256 with kms key id",
					fields: map[string]string{
						xhttp.AmzServerSideEncryption:      xhttp.AmzEncryptionAES,
						xhttp.AmzServerSideEncryptionKmsID: keyID,
					},
				},
				{
					name: "aes256 with kms context",
					fields: map[string]string{
						xhttp.AmzServerSideEncryption:           xhttp.AmzEncryptionAES,
						xhttp.AmzServerSideEncryptionKmsContext: "eyJ0ZW5hbnQiOiJhIn0=",
					},
				},
				{
					name: "invalid sse algorithm",
					fields: map[string]string{
						xhttp.AmzServerSideEncryption: "bogus-algo",
					},
				},
				{
					name: "lowercase aes256",
					fields: map[string]string{
						xhttp.AmzServerSideEncryption: "aes256",
					},
				},
				{
					name: "ssec combined with sse-s3",
					fields: map[string]string{
						xhttp.AmzServerSideEncryption:                  xhttp.AmzEncryptionAES,
						xhttp.AmzServerSideEncryptionCustomerAlgorithm: xhttp.AmzEncryptionAES,
						xhttp.AmzServerSideEncryptionCustomerKey:       "MzJieXRlc2xvbmdzZWNyZXRrZXltdXN0YmVnaXZlbjE=",
						xhttp.AmzServerSideEncryptionCustomerKeyMD5:    "7PpPLAK26ONlVUGOWlusfg==",
					},
				},
			} {
				rec := postSignedForm(rootCred, bad.fields)
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("%s returned %d, want 400: %s", bad.name, rec.Code, rec.Body.String())
				}
			}

			// A signed form must respect the same encoded context limit as a header.
			raw := `{"tenant":"` + strings.Repeat("a", base64.StdEncoding.DecodedLen(maxHeaderSize)) + `"}`
			tooLarge := postSignedForm(user, map[string]string{
				xhttp.AmzServerSideEncryption:           xhttp.AmzEncryptionKMS,
				xhttp.AmzServerSideEncryptionKmsID:      keyID,
				xhttp.AmzServerSideEncryptionKmsContext: base64.StdEncoding.EncodeToString([]byte(raw)),
			})
			var response APIErrorResponse
			if err := xml.Unmarshal(tooLarge.Body.Bytes(), &response); err != nil || tooLarge.Code != http.StatusBadRequest || response.Code != "InvalidArgument" {
				t.Fatalf("oversized context: got %d %s, want 400 InvalidArgument (decode: %v)", tooLarge.Code, tooLarge.Body.String(), err)
			}
			if _, err := obj.GetObjectInfo(t.Context(), bucket, prefix+"/upload.txt", ObjectOptions{}); !isErrObjectNotFound(err) {
				t.Fatalf("expected no object after rejected upload, got %v", err)
			}

			rec := postSignedForm(user, map[string]string{
				xhttp.AmzServerSideEncryption:      xhttp.AmzEncryptionKMS,
				xhttp.AmzServerSideEncryptionKmsID: keyID,
			})
			if rec.Code != http.StatusNoContent {
				t.Fatalf("upload returned %d: %s", rec.Code, rec.Body.String())
			}
			info, err := obj.GetObjectInfo(t.Context(), bucket, prefix+"/upload.txt", ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if got := info.UserDefined[crypto.MetaKeyID]; got != keyID {
				t.Errorf("stored key ID = %q, want %q", got, keyID)
			}

			// SSE-C form uploads must require TLS and evaluate s3:x-amz-server-side-encryption-customer-algorithm.
			ssecFields := map[string]string{
				xhttp.AmzServerSideEncryptionCustomerAlgorithm: xhttp.AmzEncryptionAES,
				xhttp.AmzServerSideEncryptionCustomerKey:       "MzJieXRlc2xvbmdzZWNyZXRrZXltdXN0YmVnaXZlbjE=",
				xhttp.AmzServerSideEncryptionCustomerKeyMD5:    "7PpPLAK26ONlVUGOWlusfg==",
			}
			if rec := postSignedForm(user, ssecFields); rec.Code != http.StatusForbidden {
				t.Fatalf("SSE-C form by KMS-restricted user returned %d, want 403: %s", rec.Code, rec.Body.String())
			}
			globalIsTLS = false
			if rec := postSignedForm(rootCred, ssecFields); rec.Code != http.StatusBadRequest {
				t.Fatalf("cleartext HTTP SSE-C form returned %d, want 400: %s", rec.Code, rec.Body.String())
			}
			globalIsTLS = true
		},
	})
}

func TestPostPolicyUploadReplication(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t, endpoints: []string{"PostPolicy"},
		wrapDisk: func(d StorageAPI) StorageAPI { return plentySpaceStorage{StorageAPI: d} },
		objAPITest: func(obj ObjectLayer, backend, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
			if _, err := globalBucketMetadataSys.Update(t.Context(), bucket, bucketVersioningConfig, enabledBucketVersioningConfig); err != nil {
				t.Fatal(err)
			}
			queue, cleanup := r5ReplicationFixture(t, obj, bucket, nil)
			defer cleanup()
			meta, err := globalBucketMetadataSys.Get(bucket)
			if err != nil {
				t.Fatal(err)
			}
			rule := configs[0].Rules[0]
			rule.Filter.And = replication.And{Prefix: "reports/", Tags: []replication.Tag{{Key: "team", Value: "blue"}}}
			meta.replicationConfig = &replication.Config{RoleArn: meta.replicationConfig.RoleArn, Rules: []replication.Rule{rule}}
			globalBucketMetadataSys.Set(bucket, meta)

			const prefix = "reports"
			const tagging = "<Tagging><TagSet><Tag><Key>team</Key><Value>%s</Value></Tag></TagSet></Tagging>"
			blue, red := fmt.Sprintf(tagging, "blue"), fmt.Sprintf(tagging, "red")
			for _, tc := range []struct {
				name, field, value string
				condition          []string
				want               map[string]replication.StatusType
			}{
				{
					"form", postPolicyBucketTagging, blue,
					[]string{"eq", "$" + postPolicyBucketTagging, blue},
					map[string]replication.StatusType{prefix + "/upload.txt": replication.Pending},
				},
				{
					"form outside the rule", postPolicyBucketTagging, red,
					[]string{"eq", "$" + postPolicyBucketTagging, red},
					map[string]replication.StatusType{prefix + "/upload.txt": ""},
				},
				{
					"fan-out", postPolicyFanOutList,
					`{"key":"reports/a","tags":{"team":"blue"}} {"key":"reports/b","tags":{"team":"red"}} {"key":"drafts/c","tags":{"team":"blue"}}`,
					[]string{"starts-with", "$" + postPolicyFanOutList, ""},
					map[string]replication.StatusType{"reports/a": replication.Pending, "reports/b": "", "drafts/c": ""},
				},
			} {
				t.Run(backend+"/"+tc.name, func(t *testing.T) {
					now, region := UTCNow(), globalMinioDefaultRegion
					var form struct {
						Expiration string     `json:"expiration"`
						Conditions [][]string `json:"conditions"`
					}
					if err := json.Unmarshal(buildGenericPolicy(now, cred.AccessKey, region, bucket, prefix, false), &form); err != nil {
						t.Fatal(err)
					}
					for _, cond := range form.Conditions {
						if cond[1] == "$key" {
							cond[0], cond[2] = "starts-with", ""
						}
					}
					form.Conditions = append(form.Conditions, tc.condition)
					doc, err := json.Marshal(form)
					if err != nil {
						t.Fatal(err)
					}
					req, err := newPostRequestV4Generic("", bucket, prefix, []byte("report"), cred.AccessKey, cred.SecretKey,
						region, now, doc, map[string]string{tc.field: tc.value}, false, false, false)
					if err != nil {
						t.Fatal(err)
					}
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					if rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
						t.Fatalf("POST status %d: %s", rec.Code, rec.Body)
					}

					queued := make(map[string]bool)
					for len(queue) > 0 {
						queued[(<-queue).(ReplicateObjectInfo).Name] = true
					}
					for key, want := range tc.want {
						info, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{})
						if err != nil {
							t.Fatal(err)
						}
						if info.ReplicationStatus != want || queued[key] != (want != "") {
							t.Errorf("%s: replication status %q, queued %v, want status %q", key, info.ReplicationStatus, queued[key], want)
						}
					}
				})
			}
		},
	})
}

func TestPostPolicyCannotForgeReplicationStatus(t *testing.T) {
	ExecObjectLayerTest(t, testPostPolicyCannotForgeReplicationStatus)
}

func testPostPolicyCannotForgeReplicationStatus(obj ObjectLayer, instanceType string, t TestErrHandler) {
	if err := newTestConfig(globalMinioDefaultRegion, obj); err != nil {
		t.Fatalf("Initializing config.json failed")
	}
	bucketName := getRandomBucketName()
	if err := obj.MakeBucket(context.Background(), bucketName, MakeBucketOptions{}); err != nil {
		t.Fatalf("%s: make bucket: %v", instanceType, err)
	}
	apiRouter := initTestAPIEndPoints(obj, []string{"PostPolicy"})
	credentials := globalActiveCred
	now := UTCNow()
	region := globalMinioDefaultRegion
	objectPrefix := "post-policy-replication-status"
	policyBytes := buildGenericPolicy(now, credentials.AccessKey, region, bucketName, objectPrefix, false)
	policyText := strings.TrimSuffix(string(policyBytes), "]}") +
		`,["eq","$x-amz-replication-status","REPLICA"]]}`
	req, err := newPostRequestV4Generic("", bucketName, objectPrefix, []byte("post policy payload"),
		credentials.AccessKey, credentials.SecretKey, region, now, []byte(policyText),
		map[string]string{xhttp.AmzBucketReplicationStatus: "REPLICA"}, false, false, false)
	if err != nil {
		t.Fatalf("%s: create post request: %v", instanceType, err)
	}
	rec := httptest.NewRecorder()
	apiRouter.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("%s: POST status %d: %s", instanceType, rec.Code, rec.Body.String())
	}
	info, err := obj.GetObjectInfo(context.Background(), bucketName, objectPrefix+"/upload.txt", ObjectOptions{})
	if err != nil {
		t.Fatalf("%s: get object info: %v", instanceType, err)
	}
	if got := info.UserDefined[xhttp.AmzBucketReplicationStatus]; got != "" {
		t.Fatalf("%s: forged replication status persisted as %q", instanceType, got)
	}
	if !info.ReplicationStatus.Empty() {
		t.Fatalf("%s: forged replication status reached ObjectInfo: %q", instanceType, info.ReplicationStatus)
	}
}

// testPostPolicyBucketHandler - Tests validate post policy handler uploading objects.
func testPostPolicyBucketHandler(obj ObjectLayer, instanceType string, t TestErrHandler) {
	if err := newTestConfig(globalMinioDefaultRegion, obj); err != nil {
		t.Fatalf("Initializing config.json failed")
	}

	// get random bucket name.
	bucketName := getRandomBucketName()

	var opts ObjectOptions
	// Register the API end points with Erasure/FS object layer.
	apiRouter := initTestAPIEndPoints(obj, []string{"PostPolicy"})

	credentials := globalActiveCred

	curTime := UTCNow()
	curTimePlus5Min := curTime.Add(time.Minute * 5)

	// bucketnames[0].
	// objectNames[0].
	// uploadIds [0].
	// Create bucket before initiating NewMultipartUpload.
	err := obj.MakeBucket(context.Background(), bucketName, MakeBucketOptions{})
	if err != nil {
		// Failed to create newbucket, abort.
		t.Fatalf("%s : %s", instanceType, err.Error())
	}

	// Test cases for signature-V2.
	testCasesV2 := []struct {
		expectedStatus int
		secretKey      string
		formData       map[string]string
	}{
		{http.StatusForbidden, credentials.SecretKey, map[string]string{"AWSAccessKeyId": "invalidaccesskey"}},
		{http.StatusForbidden, "invalidsecretkey", map[string]string{"AWSAccessKeyId": credentials.AccessKey}},
		{http.StatusNoContent, credentials.SecretKey, map[string]string{"AWSAccessKeyId": credentials.AccessKey}},
		{http.StatusForbidden, credentials.SecretKey, map[string]string{"Awsaccesskeyid": "invalidaccesskey"}},
		{http.StatusForbidden, "invalidsecretkey", map[string]string{"Awsaccesskeyid": credentials.AccessKey}},
		{http.StatusNoContent, credentials.SecretKey, map[string]string{"Awsaccesskeyid": credentials.AccessKey}},
		// Forbidden with key not in policy.conditions for signed requests V2.
		{http.StatusForbidden, credentials.SecretKey, map[string]string{"Awsaccesskeyid": credentials.AccessKey, "AnotherKey": "AnotherContent"}},
	}

	for i, test := range testCasesV2 {
		// initialize HTTP NewRecorder, this records any mutations to response writer inside the handler.
		rec := httptest.NewRecorder()
		req, perr := newPostRequestV2("", bucketName, "testobject", test.secretKey, test.formData)
		if perr != nil {
			t.Fatalf("Test %d: %s: Failed to create HTTP request for PostPolicyHandler: <ERROR> %v", i+1, instanceType, perr)
		}
		// Since `apiRouter` satisfies `http.Handler` it has a ServeHTTP to execute the logic of the handler.
		// Call the ServeHTTP to execute the handler.
		apiRouter.ServeHTTP(rec, req)
		if rec.Code != test.expectedStatus {
			t.Fatalf("Test %d: %s: Expected the response status to be `%d`, but instead found `%d`, Resp: %s", i+1, instanceType, test.expectedStatus, rec.Code, rec.Body)
		}
	}

	// A leading slash is allowed, and dots within a name are ordinary characters.
	req, err := newPostRequestV2("", bucketName, "/.photos/2026..12", credentials.SecretKey,
		map[string]string{xhttp.AmzAccessKeyID: credentials.AccessKey})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	apiRouter.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("%s: dotted key returned %d: %s", instanceType, rec.Code, rec.Body)
	}
	if _, err := obj.GetObjectInfo(context.Background(), bucketName, ".photos/2026..12/upload.txt", opts); err != nil {
		t.Fatalf("%s: reading dotted key: %v", instanceType, err)
	}

	// Validate the expanded key before normalizing a leading slash.
	want := errorCodes[ErrInvalidObjectName]
	for _, tc := range []struct {
		prefix, filename string
	}{
		{"testobject", "upload.txt" + globalDirSuffix},
		{"/photos/.", "upload.txt"},
		{"/photos/..", "upload.txt"},
	} {
		req, err := newPostRequestV2WithFilename("", bucketName, tc.prefix, tc.filename,
			credentials.SecretKey, map[string]string{xhttp.AmzAccessKeyID: credentials.AccessKey})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		apiRouter.ServeHTTP(rec, req)
		var resp APIErrorResponse
		if rec.Code != want.HTTPStatusCode || xmlDecoder(rec.Body, &resp, 0) != nil || resp.Code != want.Code {
			t.Fatalf("%s: expanded key %q returned %d %q, want %d %q", instanceType, tc.prefix+"/"+tc.filename, rec.Code, resp.Code, want.HTTPStatusCode, want.Code)
		}
	}

	// Test cases for signature-V4.
	testCasesV4 := []struct {
		objectName         string
		data               []byte
		expectedHeaders    map[string]string
		expectedRespStatus int
		accessKey          string
		secretKey          string
		malformedBody      bool
	}{
		// Success case.
		{
			objectName:         "test",
			data:               []byte("Hello, World"),
			expectedRespStatus: http.StatusNoContent,
			expectedHeaders:    map[string]string{"X-Amz-Meta-Uuid": "1234"},
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			malformedBody:      false,
		},
		// Bad case invalid request.
		{
			objectName:         "test",
			data:               []byte("Hello, World"),
			expectedRespStatus: http.StatusForbidden,
			accessKey:          "",
			secretKey:          "",
			malformedBody:      false,
		},
		// Bad case malformed input.
		{
			objectName:         "test",
			data:               []byte("Hello, World"),
			expectedRespStatus: http.StatusBadRequest,
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			malformedBody:      true,
		},
	}

	for i, testCase := range testCasesV4 {
		// initialize HTTP NewRecorder, this records any mutations to response writer inside the handler.
		rec := httptest.NewRecorder()
		req, perr := newPostRequestV4("", bucketName, testCase.objectName, testCase.data, testCase.accessKey, testCase.secretKey)
		if perr != nil {
			t.Fatalf("Test %d: %s: Failed to create HTTP request for PostPolicyHandler: <ERROR> %v", i+1, instanceType, perr)
		}
		if testCase.malformedBody {
			// Change the request body.
			req.Body = io.NopCloser(bytes.NewReader([]byte("Hello,")))
		}
		// Since `apiRouter` satisfies `http.Handler` it has a ServeHTTP to execute the logic of the handler.
		// Call the ServeHTTP to execute the handler.
		apiRouter.ServeHTTP(rec, req)
		if rec.Code != testCase.expectedRespStatus {
			t.Errorf("Test %d: %s: Expected the response status to be `%d`, but instead found `%d`", i+1, instanceType, testCase.expectedRespStatus, rec.Code)
		}
		// When the operation is successful, check if sending metadata is successful too
		if rec.Code == http.StatusNoContent {
			objInfo, err := obj.GetObjectInfo(context.Background(), bucketName, testCase.objectName+"/upload.txt", opts)
			if err != nil {
				t.Error("Unexpected error: ", err)
			}
			for k, v := range testCase.expectedHeaders {
				if objInfo.UserDefined[k] != v {
					t.Errorf("Expected to have header %s with value %s, but found value `%s` instead", k, v, objInfo.UserDefined[k])
				}
			}
		}
	}

	region := "us-east-1"
	// Test cases for signature-V4.
	testCasesV4BadData := []struct {
		objectName         string
		data               []byte
		expectedRespStatus int
		accessKey          string
		secretKey          string
		dates              []any
		policy             string
		noFilename         bool
		corruptedBase64    bool
		corruptedMultipart bool
	}{
		// Success case.
		{
			objectName:         "test",
			data:               []byte("Hello, World"),
			expectedRespStatus: http.StatusNoContent,
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			dates:              []any{curTimePlus5Min.Format(iso8601TimeFormat), curTime.Format(iso8601DateFormat), curTime.Format(yyyymmdd)},
			policy:             `{"expiration": "%s","conditions":[["eq", "$bucket", "` + bucketName + `"], ["starts-with", "$key", "test/"], ["eq", "$x-amz-algorithm", "AWS4-HMAC-SHA256"], ["eq", "$x-amz-date", "%s"], ["eq", "$x-amz-credential", "` + credentials.AccessKey + `/%s/us-east-1/s3/aws4_request"],["eq", "$x-amz-meta-uuid", "1234"],["eq", "$content-encoding", "gzip"]]}`,
		},
		// Success case, no multipart filename.
		{
			objectName:         "test",
			data:               []byte("Hello, World"),
			expectedRespStatus: http.StatusNoContent,
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			dates:              []any{curTimePlus5Min.Format(iso8601TimeFormat), curTime.Format(iso8601DateFormat), curTime.Format(yyyymmdd)},
			policy:             `{"expiration": "%s","conditions":[["eq", "$bucket", "` + bucketName + `"], ["starts-with", "$key", "test/"], ["eq", "$x-amz-algorithm", "AWS4-HMAC-SHA256"], ["eq", "$x-amz-date", "%s"], ["eq", "$x-amz-credential", "` + credentials.AccessKey + `/%s/us-east-1/s3/aws4_request"],["eq", "$x-amz-meta-uuid", "1234"],["eq", "$content-encoding", "gzip"]]}`,
			noFilename:         true,
		},
		// Success case, big body.
		{
			objectName:         "test",
			data:               bytes.Repeat([]byte("a"), 10<<20),
			expectedRespStatus: http.StatusNoContent,
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			dates:              []any{curTimePlus5Min.Format(iso8601TimeFormat), curTime.Format(iso8601DateFormat), curTime.Format(yyyymmdd)},
			policy:             `{"expiration": "%s","conditions":[["eq", "$bucket", "` + bucketName + `"], ["starts-with", "$key", "test/"], ["eq", "$x-amz-algorithm", "AWS4-HMAC-SHA256"], ["eq", "$x-amz-date", "%s"], ["eq", "$x-amz-credential", "` + credentials.AccessKey + `/%s/us-east-1/s3/aws4_request"],["eq", "$x-amz-meta-uuid", "1234"],["eq", "$content-encoding", "gzip"]]}`,
		},
		// Corrupted Base 64 result
		{
			objectName:         "test",
			data:               []byte("Hello, World"),
			expectedRespStatus: http.StatusBadRequest,
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			dates:              []any{curTimePlus5Min.Format(iso8601TimeFormat), curTime.Format(iso8601DateFormat), curTime.Format(yyyymmdd)},
			policy:             `{"expiration": "%s","conditions":[["eq", "$bucket", "` + bucketName + `"], ["starts-with", "$key", "test/"], ["eq", "$x-amz-algorithm", "AWS4-HMAC-SHA256"], ["eq", "$x-amz-date", "%s"], ["eq", "$x-amz-credential", "` + credentials.AccessKey + `/%s/us-east-1/s3/aws4_request"]]}`,
			corruptedBase64:    true,
		},
		// Corrupted Multipart body
		{
			objectName:         "test",
			data:               []byte("Hello, World"),
			expectedRespStatus: http.StatusBadRequest,
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			dates:              []any{curTimePlus5Min.Format(iso8601TimeFormat), curTime.Format(iso8601DateFormat), curTime.Format(yyyymmdd)},
			policy:             `{"expiration": "%s","conditions":[["eq", "$bucket", "` + bucketName + `"], ["starts-with", "$key", "test/"], ["eq", "$x-amz-algorithm", "AWS4-HMAC-SHA256"], ["eq", "$x-amz-date", "%s"], ["eq", "$x-amz-credential", "` + credentials.AccessKey + `/%s/us-east-1/s3/aws4_request"]]}`,
			corruptedMultipart: true,
		},

		// Bad case invalid request.
		{
			objectName:         "test",
			data:               []byte("Hello, World"),
			expectedRespStatus: http.StatusForbidden,
			accessKey:          "",
			secretKey:          "",
			dates:              []any{},
			policy:             ``,
		},
		// Expired document
		{
			objectName:         "test",
			data:               []byte("Hello, World"),
			expectedRespStatus: http.StatusForbidden,
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			dates:              []any{curTime.Add(-1 * time.Minute * 5).Format(iso8601TimeFormat), curTime.Format(iso8601DateFormat), curTime.Format(yyyymmdd)},
			policy:             `{"expiration": "%s","conditions":[["eq", "$bucket", "` + bucketName + `"], ["starts-with", "$key", "test/"], ["eq", "$x-amz-algorithm", "AWS4-HMAC-SHA256"], ["eq", "$x-amz-date", "%s"], ["eq", "$x-amz-credential", "` + credentials.AccessKey + `/%s/us-east-1/s3/aws4_request"]]}`,
		},
		// Corrupted policy document
		{
			objectName:         "test",
			data:               []byte("Hello, World"),
			expectedRespStatus: http.StatusForbidden,
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			dates:              []any{curTimePlus5Min.Format(iso8601TimeFormat), curTime.Format(iso8601DateFormat), curTime.Format(yyyymmdd)},
			policy:             `{"3/aws4_request"]]}`,
		},
	}

	for i, testCase := range testCasesV4BadData {
		// initialize HTTP NewRecorder, this records any mutations to response writer inside the handler.
		rec := httptest.NewRecorder()

		testCase.policy = fmt.Sprintf(testCase.policy, testCase.dates...)

		req, perr := newPostRequestV4Generic("", bucketName, testCase.objectName, testCase.data, testCase.accessKey,
			testCase.secretKey, region, curTime, []byte(testCase.policy), nil, testCase.noFilename, testCase.corruptedBase64, testCase.corruptedMultipart)
		if perr != nil {
			t.Fatalf("Test %d: %s: Failed to create HTTP request for PostPolicyHandler: <ERROR> %v", i+1, instanceType, perr)
		}
		// Since `apiRouter` satisfies `http.Handler` it has a ServeHTTP to execute the logic of the handler.
		// Call the ServeHTTP to execute the handler.
		apiRouter.ServeHTTP(rec, req)
		if rec.Code != testCase.expectedRespStatus {
			t.Errorf("Test %d: %s: Expected the response status to be `%d`, but instead found `%d`", i+1, instanceType, testCase.expectedRespStatus, rec.Code)
		}
	}

	testCases2 := []struct {
		objectName          string
		data                []byte
		expectedRespStatus  int
		accessKey           string
		secretKey           string
		malformedBody       bool
		ignoreContentLength bool
	}{
		// Success case.
		{
			objectName:          "test",
			data:                bytes.Repeat([]byte("a"), 1025),
			expectedRespStatus:  http.StatusNoContent,
			accessKey:           credentials.AccessKey,
			secretKey:           credentials.SecretKey,
			malformedBody:       false,
			ignoreContentLength: false,
		},
		// Success with Content-Length not specified.
		{
			objectName:          "test",
			data:                bytes.Repeat([]byte("a"), 1025),
			expectedRespStatus:  http.StatusNoContent,
			accessKey:           credentials.AccessKey,
			secretKey:           credentials.SecretKey,
			malformedBody:       false,
			ignoreContentLength: true,
		},
		// Failed with entity too small.
		{
			objectName:          "test",
			data:                bytes.Repeat([]byte("a"), 1023),
			expectedRespStatus:  http.StatusBadRequest,
			accessKey:           credentials.AccessKey,
			secretKey:           credentials.SecretKey,
			malformedBody:       false,
			ignoreContentLength: false,
		},
		// Failed with entity too large.
		{
			objectName:          "test",
			data:                bytes.Repeat([]byte("a"), (1*humanize.MiByte)+1),
			expectedRespStatus:  http.StatusBadRequest,
			accessKey:           credentials.AccessKey,
			secretKey:           credentials.SecretKey,
			malformedBody:       false,
			ignoreContentLength: false,
		},
	}

	for i, testCase := range testCases2 {
		// initialize HTTP NewRecorder, this records any mutations to response writer inside the handler.
		rec := httptest.NewRecorder()
		var req *http.Request
		var perr error
		if testCase.ignoreContentLength {
			req, perr = newPostRequestV4("", bucketName, testCase.objectName, testCase.data, testCase.accessKey, testCase.secretKey)
		} else {
			req, perr = newPostRequestV4WithContentLength("", bucketName, testCase.objectName, testCase.data, testCase.accessKey, testCase.secretKey)
		}
		if perr != nil {
			t.Fatalf("Test %d: %s: Failed to create HTTP request for PostPolicyHandler: <ERROR> %v", i+1, instanceType, perr)
		}
		// Since `apiRouter` satisfies `http.Handler` it has a ServeHTTP to execute the logic of the handler.
		// Call the ServeHTTP to execute the handler.
		apiRouter.ServeHTTP(rec, req)
		if rec.Code != testCase.expectedRespStatus {
			t.Errorf("Test %d: %s: Expected the response status to be `%d`, but instead found `%d`", i+1, instanceType, testCase.expectedRespStatus, rec.Code)
		}
	}
}

// Wrapper for calling TestPostPolicyBucketHandlerRedirect tests for both Erasure multiple disks and single node setup.
func TestPostPolicyBucketHandlerRedirect(t *testing.T) {
	ExecObjectLayerTest(t, testPostPolicyBucketHandlerRedirect)
}

// testPostPolicyBucketHandlerRedirect tests POST Object when success_action_redirect is specified
func testPostPolicyBucketHandlerRedirect(obj ObjectLayer, instanceType string, t TestErrHandler) {
	if err := newTestConfig(globalMinioDefaultRegion, obj); err != nil {
		t.Fatalf("Initializing config.json failed")
	}

	// get random bucket name.
	bucketName := getRandomBucketName()

	// Key specified in Form data
	keyName := "test/object"

	var opts ObjectOptions

	// The final name of the upload object
	targetObj := keyName + "/upload.txt"

	// The url of success_action_redirect field
	redirectURL, err := url.Parse("http://www.google.com?query=value")
	if err != nil {
		t.Fatal(err)
	}

	// Register the API end points with Erasure/FS object layer.
	apiRouter := initTestAPIEndPoints(obj, []string{"PostPolicy"})

	credentials := globalActiveCred

	curTime := UTCNow()
	curTimePlus5Min := curTime.Add(time.Minute * 5)

	err = obj.MakeBucket(context.Background(), bucketName, MakeBucketOptions{})
	if err != nil {
		// Failed to create newbucket, abort.
		t.Fatalf("%s : %s", instanceType, err.Error())
	}

	// initialize HTTP NewRecorder, this records any mutations to response writer inside the handler.
	rec := httptest.NewRecorder()

	dates := []any{curTimePlus5Min.Format(iso8601TimeFormat), curTime.Format(iso8601DateFormat), curTime.Format(yyyymmdd)}
	policy := `{"expiration": "%s","conditions":[["eq", "$bucket", "` + bucketName + `"], {"success_action_redirect":"` + redirectURL.String() + `"},["starts-with", "$key", "test/"], ["eq", "$x-amz-meta-uuid", "1234"], ["eq", "$x-amz-algorithm", "AWS4-HMAC-SHA256"], ["eq", "$x-amz-date", "%s"], ["eq", "$x-amz-credential", "` + credentials.AccessKey + `/%s/us-east-1/s3/aws4_request"],["eq", "$content-encoding", "gzip"]]}`

	// Generate the final policy document
	policy = fmt.Sprintf(policy, dates...)

	region := "us-east-1"
	// Create a new POST request with success_action_redirect field specified
	req, perr := newPostRequestV4Generic("", bucketName, keyName, []byte("objData"),
		credentials.AccessKey, credentials.SecretKey, region, curTime,
		[]byte(policy), map[string]string{"success_action_redirect": redirectURL.String()}, false, false, false)

	if perr != nil {
		t.Fatalf("%s: Failed to create HTTP request for PostPolicyHandler: <ERROR> %v", instanceType, perr)
	}
	// Since `apiRouter` satisfies `http.Handler` it has a ServeHTTP to execute the logic of the handler.
	// Call the ServeHTTP to execute the handler.
	apiRouter.ServeHTTP(rec, req)

	// Check the status code, which must be 303 because success_action_redirect is specified
	if rec.Code != http.StatusSeeOther {
		t.Errorf("%s: Expected the response status to be `%d`, but instead found `%d`", instanceType, http.StatusSeeOther, rec.Code)
	}

	// Get the uploaded object info
	info, err := obj.GetObjectInfo(context.Background(), bucketName, targetObj, opts)
	if err != nil {
		t.Error("Unexpected error: ", err)
	}

	v := redirectURL.Query()
	v.Add("bucket", info.Bucket)
	v.Add("key", info.Name)
	v.Add("etag", "\""+info.ETag+"\"")
	redirectURL.RawQuery = v.Encode()
	expectedLocation := redirectURL.String()

	// Check the new location url
	if rec.Header().Get("Location") != expectedLocation {
		t.Errorf("Unexpected location, expected = %s, found = `%s`", rec.Header().Get("Location"), expectedLocation)
	}
}

// postPresignSignatureV4 - presigned signature for PostPolicy requests.
func postPresignSignatureV4(policyBase64 string, t time.Time, secretAccessKey, location string) string {
	// Get signining key.
	signingkey := getSigningKey(secretAccessKey, t, location, "s3")
	// Calculate signature.
	signature := getSignature(signingkey, policyBase64)
	return signature
}

func newPostRequestV2(endPoint, bucketName, objectName string, secretKey string, formInputData map[string]string) (*http.Request, error) {
	return newPostRequestV2WithFilename(endPoint, bucketName, objectName, "upload.txt", secretKey, formInputData)
}

func newPostRequestV2WithFilename(endPoint, bucketName, objectName, filename, secretKey string, formInputData map[string]string) (*http.Request, error) {
	// Expire the request five minutes from now.
	expirationTime := UTCNow().Add(time.Minute * 5)
	// Create a new post policy.
	policy := newPostPolicyBytesV2(bucketName, objectName, expirationTime)
	// Only need the encoding.
	encodedPolicy := base64.StdEncoding.EncodeToString(policy)

	// Presign with V4 signature based on the policy.
	signature := calculateSignatureV2(encodedPolicy, secretKey)

	formData := map[string]string{
		"bucket":    bucketName,
		"key":       objectName + "/${filename}",
		"policy":    encodedPolicy,
		"signature": signature,
	}

	maps.Copy(formData, formInputData)

	// Create the multipart form.
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)

	// Set the normal formData
	for k, v := range formData {
		w.WriteField(k, v)
	}
	// Set the File formData
	writer, err := w.CreateFormFile("file", filename)
	if err != nil {
		// return nil, err
		return nil, err
	}
	writer.Write([]byte("hello world"))
	// Close before creating the new request.
	w.Close()

	// Set the body equal to the created policy.
	reader := bytes.NewReader(buf.Bytes())

	req, err := http.NewRequest(http.MethodPost, makeTestTargetURL(endPoint, bucketName, "", nil), reader)
	if err != nil {
		return nil, err
	}

	// Set form content-type.
	req.Header.Set("Content-Type", w.FormDataContentType())
	return req, nil
}

func TestGenericPostPolicyUsesFormTime(t *testing.T) {
	signedAt := time.Date(2025, 7, 1, 23, 59, 59, 0, time.UTC)
	for _, withRange := range []bool{false, true} {
		policy := buildGenericPolicy(signedAt, "example", "test-region", "bucket", "prefix", withRange)
		if !bytes.Contains(policy, []byte(signedAt.Format(iso8601DateFormat))) {
			t.Errorf("content length range %v: mismatched form date in %s", withRange, policy)
		}
	}
}

func buildGenericPolicy(t time.Time, accessKey, region, bucketName, objectName string, contentLengthRange bool) []byte {
	// Expire the request five minutes from now.
	expirationTime := t.Add(time.Minute * 5)

	credStr := getCredentialString(accessKey, region, t)
	// Create a new post policy.
	policy := newPostPolicyBytesV4(credStr, bucketName, objectName, t, expirationTime)
	if contentLengthRange {
		policy = newPostPolicyBytesV4WithContentRange(credStr, bucketName, objectName, t, expirationTime)
	}
	return policy
}

func newPostRequestV4Generic(endPoint, bucketName, objectName string, objData []byte, accessKey, secretKey string, region string,
	t time.Time, policy []byte, addFormData map[string]string, noFilename bool, corruptedB64 bool, corruptedMultipart bool,
) (*http.Request, error) {
	// Get the user credential.
	credStr := getCredentialString(accessKey, region, t)

	// Only need the encoding.
	encodedPolicy := base64.StdEncoding.EncodeToString(policy)

	if corruptedB64 {
		encodedPolicy = "%!~&" + encodedPolicy
	}

	// Presign with V4 signature based on the policy.
	signature := postPresignSignatureV4(encodedPolicy, t, secretKey, region)

	// If there is no filename on multipart, get the filename from the key.
	key := objectName
	if noFilename {
		key += "/upload.txt"
	} else {
		key += "/${filename}"
	}

	formData := map[string]string{
		"bucket":           bucketName,
		"key":              key,
		"x-amz-credential": credStr,
		"policy":           encodedPolicy,
		"x-amz-signature":  signature,
		"x-amz-date":       t.Format(iso8601DateFormat),
		"x-amz-algorithm":  "AWS4-HMAC-SHA256",
		"x-amz-meta-uuid":  "1234",
		"Content-Encoding": "gzip",
	}

	// Add form data
	maps.Copy(formData, addFormData)

	// Create the multipart form.
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)

	// Set the normal formData
	for k, v := range formData {
		w.WriteField(k, v)
	}
	// Set the File formData but don't if we want send an incomplete multipart request
	if !corruptedMultipart {
		var writer io.Writer
		var err error
		if noFilename {
			writer, err = w.CreateFormField("file")
		} else {
			writer, err = w.CreateFormFile("file", "upload.txt")
		}
		if err != nil {
			// return nil, err
			return nil, err
		}
		writer.Write(objData)
		// Close before creating the new request.
		w.Close()
	}

	// Set the body equal to the created policy.
	reader := bytes.NewReader(buf.Bytes())

	req, err := http.NewRequest(http.MethodPost, makeTestTargetURL(endPoint, bucketName, "", nil), reader)
	if err != nil {
		return nil, err
	}

	// Set form content-type.
	req.Header.Set("Content-Type", w.FormDataContentType())
	return req, nil
}

func newPostRequestV4WithContentLength(endPoint, bucketName, objectName string, objData []byte, accessKey, secretKey string) (*http.Request, error) {
	t := UTCNow()
	region := "us-east-1"
	policy := buildGenericPolicy(t, accessKey, region, bucketName, objectName, true)
	return newPostRequestV4Generic(endPoint, bucketName, objectName, objData, accessKey, secretKey, region, t, policy, nil, false, false, false)
}

func newPostRequestV4(endPoint, bucketName, objectName string, objData []byte, accessKey, secretKey string) (*http.Request, error) {
	t := UTCNow()
	region := "us-east-1"
	policy := buildGenericPolicy(t, accessKey, region, bucketName, objectName, false)
	return newPostRequestV4Generic(endPoint, bucketName, objectName, objData, accessKey, secretKey, region, t, policy, nil, false, false, false)
}

func setPostDefaultEncryption(t *testing.T, bucket string) {
	t.Helper()
	const config = `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`
	if _, err := globalBucketMetadataSys.Update(t.Context(), bucket, bucketSSEConfig, []byte(config)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := globalBucketMetadataSys.Delete(context.WithoutCancel(t.Context()), bucket, bucketSSEConfig); err != nil {
			t.Error(err)
		}
	})
}

func TestPostPolicyEncryptedUploadETag(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t, endpoints: []string{"PostPolicy", "HeadObject"},
		wrapDisk:   func(d StorageAPI) StorageAPI { return plentySpaceStorage{StorageAPI: d} },
		objAPITest: testPostPolicyEncryptedUploadETag,
	})
}

func testPostPolicyEncryptedUploadETag(_ ObjectLayer, instanceType, bucketName string, apiRouter http.Handler,
	credentials auth.Credentials, t *testing.T,
) {
	oldKMS, oldTLS := GlobalKMS, globalIsTLS
	GlobalKMS, globalIsTLS = kms.NewStub("post-etag-key"), true
	defer func() { GlobalKMS, globalIsTLS = oldKMS, oldTLS }()

	data := []byte("daily report")
	ssecHeaders := ssecTestHeaders(0x37)
	upload := func(t *testing.T, prefix string, fields map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		now := UTCNow()
		var form struct {
			Expiration string `json:"expiration"`
			Conditions []any  `json:"conditions"`
		}
		if err := json.Unmarshal(buildGenericPolicy(now, credentials.AccessKey, globalMinioDefaultRegion, bucketName, prefix, false), &form); err != nil {
			t.Fatal(err)
		}
		for name, value := range fields {
			form.Conditions = append(form.Conditions, []string{"eq", "$" + strings.ToLower(name), value})
		}
		signed, err := json.Marshal(form)
		if err != nil {
			t.Fatal(err)
		}
		req, err := newPostRequestV4Generic("", bucketName, prefix, data, credentials.AccessKey, credentials.SecretKey,
			globalMinioDefaultRegion, now, signed, fields, false, false, false)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		apiRouter.ServeHTTP(rec, req)
		return rec
	}
	headETag := func(t *testing.T, prefix string, headers map[string]string) string {
		t.Helper()
		rec := attributesPartsSignedRequest(t, apiRouter, credentials, http.MethodHead,
			getHeadObjectURL("", bucketName, prefix+"/upload.txt"), nil, headers)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: HEAD returned %d", instanceType, rec.Code)
		}
		return rec.Header()[xhttp.ETag][0]
	}

	for _, tc := range []struct {
		name          string
		fields        map[string]string
		headHeaders   map[string]string
		bucketDefault bool
	}{
		{name: "plain"},
		{name: "sse-s3", fields: map[string]string{xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionAES}},
		{name: "sse-kms", fields: map[string]string{xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionKMS}},
		{name: "sse-c", fields: ssecHeaders, headHeaders: ssecHeaders},
		{name: "bucket-default", bucketDefault: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.bucketDefault {
				setPostDefaultEncryption(t, bucketName)
			}

			fields := maps.Clone(tc.fields)
			if fields == nil {
				fields = make(map[string]string)
			}
			fields["success_action_status"] = "201"
			events := subscribePostEvents(t, bucketName)
			checkEvent := func(want string) {
				t.Helper()
				select {
				case ev := <-events:
					if ev.S3.Object.ETag != strings.Trim(want, "\"") {
						t.Errorf("POST event ETag %q does not match HEAD %s", ev.S3.Object.ETag, want)
					}
				default:
					t.Fatal("missing POST event")
				}
			}
			prefix := "created-" + tc.name
			rec := upload(t, prefix, fields)
			if rec.Code != http.StatusCreated {
				t.Fatalf("%s: upload returned %d: %s", instanceType, rec.Code, rec.Body)
			}
			var response PostResponse
			if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			want := headETag(t, prefix, tc.headHeaders)
			checkEvent(want)
			if got := rec.Header()[xhttp.ETag][0]; got != want {
				t.Errorf("%s: ETag header = %s, want %s", instanceType, got, want)
			}
			if response.ETag != want {
				t.Errorf("%s: PostResponse ETag = %s, want %s", instanceType, response.ETag, want)
			}
			if response.Bucket != bucketName || response.Key != prefix+"/upload.txt" {
				t.Errorf("%s: PostResponse names %s/%s", instanceType, response.Bucket, response.Key)
			}

			delete(fields, "success_action_status")
			fields["success_action_redirect"] = "https://example.com/done?from=form"
			prefix = "redirected-" + tc.name
			rec = upload(t, prefix, fields)
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("%s: redirected upload returned %d: %s", instanceType, rec.Code, rec.Body)
			}
			location, err := url.Parse(rec.Header().Get(xhttp.Location))
			if err != nil {
				t.Fatal(err)
			}
			query := location.Query()
			want = headETag(t, prefix, tc.headHeaders)
			checkEvent(want)
			if got := query.Get("etag"); got != want {
				t.Errorf("%s: redirect etag = %s, want %s", instanceType, got, want)
			}
			if query.Get("from") != "form" || query.Get("bucket") != bucketName || query.Get("key") != prefix+"/upload.txt" {
				t.Errorf("%s: redirect query = %v", instanceType, query)
			}
		})
	}
}
