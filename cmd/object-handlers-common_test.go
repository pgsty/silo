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
	"crypto/md5"
	"encoding/base64"
	"encoding/xml"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/minio/minio/internal/auth"
	xhttp "github.com/minio/minio/internal/http"
)

// Tests - canonicalizeETag()
func TestCanonicalizeETag(t *testing.T) {
	testCases := []struct {
		etag              string
		canonicalizedETag string
	}{
		{
			etag:              "\"\"\"",
			canonicalizedETag: "",
		},
		{
			etag:              "\"\"\"abc\"",
			canonicalizedETag: "abc",
		},
		{
			etag:              "abcd",
			canonicalizedETag: "abcd",
		},
		{
			etag:              "abcd\"\"",
			canonicalizedETag: "abcd",
		},
	}
	for _, test := range testCases {
		etag := canonicalizeETag(test.etag)
		if test.canonicalizedETag != etag {
			t.Fatalf("Expected %s , got %s", test.canonicalizedETag, etag)
		}
	}
}

// Tests - CheckPreconditions()
func TestCheckPreconditions(t *testing.T) {
	objModTime := time.Date(2024, time.August, 26, 0o2, 0o1, 0o1, 0, time.UTC)
	objInfo := ObjectInfo{ETag: "aa", ModTime: objModTime}
	testCases := []struct {
		name              string
		ifMatch           string
		ifNoneMatch       string
		ifModifiedSince   string
		ifUnmodifiedSince string
		objInfo           ObjectInfo
		expectedFlag      bool
		expectedCode      int
	}{
		// If-None-Match(false) and If-Modified-Since(true)
		{
			name:            "If-None-Match1",
			ifNoneMatch:     "aa",
			ifModifiedSince: "Sun, 26 Aug 2024 02:01:00 GMT",
			objInfo:         objInfo,
			expectedFlag:    true,
			expectedCode:    304,
		},
		// If-Modified-Since(false)
		{
			name:            "If-None-Match2",
			ifNoneMatch:     "aaa",
			ifModifiedSince: "Sun, 26 Aug 2024 02:01:01 GMT",
			objInfo:         objInfo,
			expectedFlag:    true,
			expectedCode:    304,
		},
		{
			name:            "If-None-Match3",
			ifNoneMatch:     "aaa",
			ifModifiedSince: "Sun, 26 Aug 2024 02:01:02 GMT",
			objInfo:         objInfo,
			expectedFlag:    true,
			expectedCode:    304,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodHead, "/bucket/a", bytes.NewReader([]byte{}))
			request.Header.Set(xhttp.IfNoneMatch, tc.ifNoneMatch)
			request.Header.Set(xhttp.IfModifiedSince, tc.ifModifiedSince)
			request.Header.Set(xhttp.IfMatch, tc.ifMatch)
			request.Header.Set(xhttp.IfUnmodifiedSince, tc.ifUnmodifiedSince)
			actualFlag := checkPreconditions(t.Context(), recorder, request, tc.objInfo, ObjectOptions{})
			if tc.expectedFlag != actualFlag {
				t.Errorf("test: %s, got flag: %v, want: %v", tc.name, actualFlag, tc.expectedFlag)
			}
			if tc.expectedCode != recorder.Code {
				t.Errorf("test: %s, got code: %d, want: %d", tc.name, recorder.Code, tc.expectedCode)
			}
			if tc.expectedCode == http.StatusNotModified && (multipartConditionResponseETag(recorder) != tc.objInfo.ETag ||
				recorder.Header().Get(xhttp.LastModified) != tc.objInfo.ModTime.Format(http.TimeFormat)) {
				t.Errorf("conditional HEAD missing object headers: %v", recorder.Header())
			}
		})
	}
	testCases = []struct {
		name              string
		ifMatch           string
		ifNoneMatch       string
		ifModifiedSince   string
		ifUnmodifiedSince string
		objInfo           ObjectInfo
		expectedFlag      bool
		expectedCode      int
	}{
		// If-Match(true) and If-Unmodified-Since(false)
		{
			name:              "If-Match1",
			ifMatch:           "aa",
			ifUnmodifiedSince: "Sun, 26 Aug 2024 02:01:00 GMT",
			objInfo:           objInfo,
			expectedFlag:      false,
			expectedCode:      200,
		},
		// If-Unmodified-Since(true)
		{
			name:              "If-Match2",
			ifMatch:           "aa",
			ifUnmodifiedSince: "Sun, 26 Aug 2024 02:01:01 GMT",
			objInfo:           objInfo,
			expectedFlag:      false,
			expectedCode:      200,
		},
		{
			name:              "If-Match3",
			ifMatch:           "aa",
			ifUnmodifiedSince: "Sun, 26 Aug 2024 02:01:02 GMT",
			objInfo:           objInfo,
			expectedFlag:      false,
			expectedCode:      200,
		},
		// If-Match(true)
		{
			name:         "If-Match4",
			ifMatch:      "aa",
			objInfo:      objInfo,
			expectedFlag: false,
			expectedCode: 200,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodHead, "/bucket/a", bytes.NewReader([]byte{}))
			request.Header.Set(xhttp.IfNoneMatch, tc.ifNoneMatch)
			request.Header.Set(xhttp.IfModifiedSince, tc.ifModifiedSince)
			request.Header.Set(xhttp.IfMatch, tc.ifMatch)
			request.Header.Set(xhttp.IfUnmodifiedSince, tc.ifUnmodifiedSince)
			actualFlag := checkPreconditions(t.Context(), recorder, request, tc.objInfo, ObjectOptions{})
			if tc.expectedFlag != actualFlag {
				t.Errorf("test: %s, got flag: %v, want: %v", tc.name, actualFlag, tc.expectedFlag)
			}
			if tc.expectedCode != recorder.Code {
				t.Errorf("test: %s, got code: %d, want: %d", tc.name, recorder.Code, tc.expectedCode)
			}
		})
	}
}

func TestCheckPreconditionsETagList(t *testing.T) {
	obj := ObjectInfo{ETag: "current", ModTime: time.Unix(100, 0)}
	for _, tc := range []struct {
		name, header string
		values       []string
		wantCode     int
	}{
		{"none-match first", xhttp.IfNoneMatch, []string{`"current", "old"`}, http.StatusNotModified},
		{"none-match last", xhttp.IfNoneMatch, []string{`"old","current"`}, http.StatusNotModified},
		{"none-match unquoted", xhttp.IfNoneMatch, []string{`old, current`}, http.StatusNotModified},
		{"none-match weak", xhttp.IfNoneMatch, []string{`W/"current"`}, http.StatusNotModified},
		{"none-match weak in list", xhttp.IfNoneMatch, []string{`"old", W/"current"`}, http.StatusNotModified},
		{"none-match repeated header", xhttp.IfNoneMatch, []string{`"old"`, `"current"`}, http.StatusNotModified},
		{"none-match absent", xhttp.IfNoneMatch, []string{`"old", "older"`}, http.StatusOK},
		{"none-match comma inside tag", xhttp.IfNoneMatch, []string{`"old,current"`}, http.StatusOK},
		{"none-match unterminated", xhttp.IfNoneMatch, []string{`"old", "curr`}, http.StatusOK},
		{"none-match weak with suffix", xhttp.IfNoneMatch, []string{`W/"current"junk`}, http.StatusOK},
		{"none-match wildcard", xhttp.IfNoneMatch, []string{"*"}, http.StatusNotModified},
		{"match in list", xhttp.IfMatch, []string{`"old", "current"`}, http.StatusOK},
		{"match repeated header", xhttp.IfMatch, []string{`"old"`, `"current"`}, http.StatusOK},
		{"match absent", xhttp.IfMatch, []string{`"old", "older"`}, http.StatusPreconditionFailed},
		{"match weak", xhttp.IfMatch, []string{`W/"current"`}, http.StatusPreconditionFailed},
		{"match after weak and empty items", xhttp.IfMatch, []string{"W/\"current\" \t, , \"current\"\t"}, http.StatusOK},
		{"match missing comma", xhttp.IfMatch, []string{`"old" "current"`}, http.StatusPreconditionFailed},
		{"match trailing junk", xhttp.IfMatch, []string{`"current"junk`}, http.StatusPreconditionFailed},
		{"match extra quote", xhttp.IfMatch, []string{`"current""`}, http.StatusPreconditionFailed},
	} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			t.Run(tc.name+"/"+method, func(t *testing.T) {
				req := httptest.NewRequest(method, "/bucket/object", nil)
				req.Header[http.CanonicalHeaderKey(tc.header)] = tc.values
				rec := httptest.NewRecorder()
				stop := checkPreconditions(t.Context(), rec, req, obj, ObjectOptions{})
				if want := tc.wantCode != http.StatusOK; stop != want {
					t.Errorf("stop = %v, want %v", stop, want)
				}
				if rec.Code != tc.wantCode {
					t.Errorf("status = %d, want %d", rec.Code, tc.wantCode)
				}
			})
		}
	}
}

func TestCheckPreconditionsOrder(t *testing.T) {
	obj := ObjectInfo{ETag: "current", ModTime: time.Unix(100, 0).UTC()}
	before := obj.ModTime.Add(-time.Second).Format(http.TimeFormat)
	same := obj.ModTime.Format(http.TimeFormat)
	for _, tc := range []struct {
		name     string
		headers  http.Header
		wantCode int
	}{
		{"mismatch before weak tag", http.Header{xhttp.IfMatch: {`"old"`}, xhttp.IfNoneMatch: {`W/"current"`}}, http.StatusPreconditionFailed},
		{"mismatch before list", http.Header{xhttp.IfMatch: {`"old"`}, xhttp.IfNoneMatch: {`"old", "current"`}}, http.StatusPreconditionFailed},
		{"mismatch before date", http.Header{xhttp.IfMatch: {`"old"`}, xhttp.IfModifiedSince: {same}}, http.StatusPreconditionFailed},
		{"modified before weak tag", http.Header{xhttp.IfUnmodifiedSince: {before}, xhttp.IfNoneMatch: {`W/"current"`}}, http.StatusPreconditionFailed},
		{"modified before list", http.Header{xhttp.IfUnmodifiedSince: {before}, xhttp.IfNoneMatch: {`"old", "current"`}}, http.StatusPreconditionFailed},
		{"modified before date", http.Header{xhttp.IfUnmodifiedSince: {before}, xhttp.IfModifiedSince: {same}}, http.StatusPreconditionFailed},
		{"match overrides date", http.Header{xhttp.IfMatch: {`"current"`}, xhttp.IfUnmodifiedSince: {before}, xhttp.IfNoneMatch: {`W/"current"`}}, http.StatusNotModified},
	} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			t.Run(tc.name+"/"+method, func(t *testing.T) {
				req := httptest.NewRequest(method, "/bucket/object", nil)
				req.Header = tc.headers
				rec := httptest.NewRecorder()
				if !checkPreconditions(t.Context(), rec, req, obj, ObjectOptions{}) || rec.Code != tc.wantCode {
					t.Errorf("expected request to stop with %d, got %d", tc.wantCode, rec.Code)
				}
			})
		}
	}
}

func TestCheckPreconditionsPUT(t *testing.T) {
	obj := ObjectInfo{ETag: "current", ModTime: time.Unix(100, 0)}
	for _, tc := range []struct {
		method, header, value string
		wantStop              bool
	}{
		{http.MethodPut, xhttp.IfMatch, `"current"`, false},
		{http.MethodPut, xhttp.IfMatch, `"old"`, true},
		{http.MethodPost, xhttp.IfNoneMatch, `"old"`, false},
		{http.MethodPost, xhttp.IfNoneMatch, "*", true},
	} {
		t.Run(tc.method+"/"+tc.header+"/"+tc.value, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "/bucket/object", nil)
			req.Header.Set(tc.header, tc.value)
			rec := httptest.NewRecorder()
			if stop := checkPreconditionsPUT(t.Context(), rec, req, obj, ObjectOptions{}); stop != tc.wantStop {
				t.Fatalf("stop = %v, want %v", stop, tc.wantStop)
			}
			if tc.wantStop {
				checkWritePreconditionFailed(t, rec)
			} else if rec.Code != http.StatusOK || len(rec.Header()) != 0 || rec.Body.Len() != 0 {
				t.Errorf("unexpected response before write: %d %v %s", rec.Code, rec.Header(), rec.Body)
			}
		})
	}
}

func TestAPIConditionalWriteOtherEncryption(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIConditionalWriteOtherEncryption})
}

func testAPIConditionalWriteOtherEncryption(_ ObjectLayer, instanceType, bucket string, router http.Handler,
	_ auth.Credentials, t *testing.T,
) {
	previousTLS := globalIsTLS
	globalIsTLS = true
	defer func() { globalIsTLS = previousTLS }()

	key := bytes.Repeat([]byte{0x11}, 32)
	keyMD5 := md5.Sum(key)
	plain := map[string]string{}
	ssec := map[string]string{
		xhttp.AmzServerSideEncryptionCustomerAlgorithm: xhttp.AmzEncryptionAES,
		xhttp.AmzServerSideEncryptionCustomerKey:       base64.StdEncoding.EncodeToString(key),
		xhttp.AmzServerSideEncryptionCustomerKeyMD5:    base64.StdEncoding.EncodeToString(keyMD5[:]),
	}
	with := func(headers map[string]string, name, value string) map[string]string {
		headers = maps.Clone(headers)
		headers[name] = value
		return headers
	}
	send := func(t *testing.T, method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		rec := multipartConditionRequest(t, router, method, target, body, headers)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s returned %d: %s", method, target, rec.Code, rec.Body)
		}
		return rec
	}
	send(t, http.MethodPut, getPutObjectURL("", bucket, "source"), "source", plain)

	for _, tc := range []struct {
		name            string
		stored, written map[string]string
	}{
		{"plain over SSE-C", ssec, plain},
		{"SSE-C over plain", plain, ssec},
	} {
		for _, api := range []string{"PutObject", "CopyObject", "CreateMultipartUpload", "CompleteMultipartUpload"} {
			t.Run(instanceType+"/"+tc.name+"/"+api, func(t *testing.T) {
				method, target, body, headers := http.MethodPut, getPutObjectURL("", bucket, api), "written", tc.written
				etag := multipartConditionResponseETag(send(t, method, target, "stored", tc.stored))

				switch api {
				case "CopyObject":
					body, headers = "", with(headers, xhttp.AmzCopySource, pathJoin(bucket, "source"))
				case "CreateMultipartUpload":
					method, target, body = http.MethodPost, getNewMultipartURL("", bucket, api), ""
				case "CompleteMultipartUpload":
					var upload InitiateMultipartUploadResponse
					rec := send(t, http.MethodPost, getNewMultipartURL("", bucket, api), "", headers)
					if err := xml.Unmarshal(rec.Body.Bytes(), &upload); err != nil {
						t.Fatal(err)
					}
					rec = send(t, http.MethodPut, getPutObjectPartURL("", bucket, api, upload.UploadID, "1"), body, headers)
					method, target = http.MethodPost, getCompleteMultipartUploadURL("", bucket, api, upload.UploadID)
					body = multipartConditionCompleteBody([]CompletePart{{PartNumber: 1, ETag: multipartConditionResponseETag(rec)}})
				}

				checkWritePreconditionFailed(t, multipartConditionRequest(t, router, method, target, body, with(headers, xhttp.IfNoneMatch, "*")))
				send(t, method, target, body, with(headers, xhttp.IfMatch, `"`+etag+`"`))
			})
		}
	}
}

func TestCheckCopySource(t *testing.T) {
	for _, tc := range []struct {
		bucket, object string
		want           APIErrorCode
	}{
		{"photos", "album/image.jpg", ErrNone},
		{"photos", "album/", ErrNone},
		{"photos", "album" + globalDirSuffix, ErrInvalidCopySource},
		{"photos", "album" + globalDirSuffixWithSlash + "image.jpg", ErrInvalidCopySource},
		{minioReservedBucket + "-archive", "file", ErrNone},
		{"photos", minioMetaBucket, ErrNone},
		{"", "file", ErrInvalidCopySource},
		{"photos", "", ErrInvalidCopySource},
		{minioMetaBucket, "", ErrInvalidCopySource},
		{minioMetaBucket, "file", ErrAllAccessDisabled},
		{minioMetaBucket + "-tmp", "file", ErrAllAccessDisabled},
		{minioReservedBucket, "file", ErrAllAccessDisabled},
	} {
		if got := checkCopySource(tc.bucket, tc.object); got != tc.want {
			t.Errorf("checkCopySource(%q, %q) = %v, want %v", tc.bucket, tc.object, got, tc.want)
		}
	}
}

// CopyObject and UploadPartCopy share the same source conditions.
func TestCheckCopyObjectPreconditions(t *testing.T) {
	objInfo := ObjectInfo{ETag: "aa", ModTime: time.Date(2024, time.August, 26, 2, 1, 1, 999999999, time.UTC)}
	before := objInfo.ModTime.Add(-time.Second).Format(http.TimeFormat)
	same := objInfo.ModTime.Format(http.TimeFormat)
	after := objInfo.ModTime.Add(time.Second).Format(http.TimeFormat)
	testCases := []struct {
		name    string
		headers map[string]string
		skip    bool
	}{
		{"no-conditions", nil, false},
		{"match-true", map[string]string{xhttp.AmzCopySourceIfMatch: `"aa"`}, false},
		{"match-false", map[string]string{xhttp.AmzCopySourceIfMatch: "bb"}, true},
		{"none-match-true", map[string]string{xhttp.AmzCopySourceIfNoneMatch: "bb"}, false},
		{"none-match-false", map[string]string{xhttp.AmzCopySourceIfNoneMatch: "aa"}, true},
		{"modified-since-before", map[string]string{xhttp.AmzCopySourceIfModifiedSince: before}, false},
		{"modified-since-same-second", map[string]string{xhttp.AmzCopySourceIfModifiedSince: same}, true},
		{"unmodified-since-same-second", map[string]string{xhttp.AmzCopySourceIfUnmodifiedSince: same}, false},
		{"unmodified-since-false", map[string]string{xhttp.AmzCopySourceIfUnmodifiedSince: before}, true},
		{"match-true-unmodified-since-false", map[string]string{xhttp.AmzCopySourceIfMatch: `"aa"`, xhttp.AmzCopySourceIfUnmodifiedSince: before}, false},
		{"match-true-unmodified-since-true", map[string]string{xhttp.AmzCopySourceIfMatch: "aa", xhttp.AmzCopySourceIfUnmodifiedSince: same}, false},
		{"match-false-unmodified-since-true", map[string]string{xhttp.AmzCopySourceIfMatch: "bb", xhttp.AmzCopySourceIfUnmodifiedSince: after}, true},
		{"match-false-unmodified-since-false", map[string]string{xhttp.AmzCopySourceIfMatch: "bb", xhttp.AmzCopySourceIfUnmodifiedSince: before}, true},
		{"none-match-false-modified-since-true", map[string]string{xhttp.AmzCopySourceIfNoneMatch: "aa", xhttp.AmzCopySourceIfModifiedSince: before}, true},
		{"none-match-true-modified-since-false", map[string]string{xhttp.AmzCopySourceIfNoneMatch: "bb", xhttp.AmzCopySourceIfModifiedSince: same}, true},
		{"none-match-true-modified-since-true", map[string]string{xhttp.AmzCopySourceIfNoneMatch: "bb", xhttp.AmzCopySourceIfModifiedSince: before}, false},
		{"none-match-false-modified-since-false", map[string]string{xhttp.AmzCopySourceIfNoneMatch: "aa", xhttp.AmzCopySourceIfModifiedSince: same}, true},
		{"match-does-not-skip-modified-since", map[string]string{xhttp.AmzCopySourceIfMatch: "aa", xhttp.AmzCopySourceIfModifiedSince: same}, true},
		{"match-does-not-skip-none-match", map[string]string{xhttp.AmzCopySourceIfMatch: "aa", xhttp.AmzCopySourceIfNoneMatch: "aa"}, true},
		{"destination-match-does-not-skip-source-date", map[string]string{xhttp.IfMatch: "aa", xhttp.AmzCopySourceIfUnmodifiedSince: before}, true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodPut, "/bucket/b", nil)
			for k, v := range tc.headers {
				request.Header.Set(k, v)
			}
			if got := checkCopyObjectPreconditions(t.Context(), recorder, request, objInfo); got != tc.skip {
				t.Fatalf("got skip=%v (code %d), want %v", got, recorder.Code, tc.skip)
			}
			if tc.skip {
				if recorder.Code != http.StatusPreconditionFailed || bytes.Count(recorder.Body.Bytes(), []byte("<Code>PreconditionFailed</Code>")) != 1 {
					t.Errorf("expected one 412 PreconditionFailed, got %d: %s", recorder.Code, recorder.Body)
				}
			} else if recorder.Code != http.StatusOK || recorder.Body.Len() != 0 {
				t.Errorf("unexpected response before copy: %d: %s", recorder.Code, recorder.Body)
			}
		})
	}
}
