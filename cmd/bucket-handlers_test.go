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
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/hash"
	xhttp "github.com/minio/minio/internal/http"
)

type failedBucketRegistration struct{ federationTestDNS }

func (failedBucketRegistration) Put(bucket string) error {
	return InsufficientWriteQuorum{Bucket: bucket}
}

func TestCreateBucketObjectLockRetry(t *testing.T) {
	ctx := t.Context()
	z, ordinary := bulkDeletePools(t, 1)
	locked, router, err := initAPIHandlerTest(ctx, z, nil, MakeBucketOptions{LockEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	withLock := map[string]string{xhttp.AmzObjectLockEnabled: "true"}
	forceLock := map[string]string{xhttp.AmzObjectLockEnabled: "true", xhttp.MinIOForceCreate: "true"}
	checkRetry := func(t *testing.T, bucket string, headers map[string]string, status int, code string) {
		t.Helper()
		req, err := newTestSignedRequestV4(http.MethodPut, "/"+bucket, 0, nil, globalActiveCred.AccessKey, globalActiveCred.SecretKey, headers)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != status {
			t.Fatalf("create %s: got %d %s, want %d", bucket, rec.Code, rec.Body.String(), status)
		}
		if status == http.StatusOK {
			if got := rec.Header().Get(xhttp.Location); got != "/"+bucket {
				t.Fatalf("create %s: unexpected location %q", bucket, got)
			}
		} else if got := apiErrorCode(t, rec); got != code {
			t.Fatalf("create %s: got %s, want %s", bucket, got, code)
		}
	}
	checkRetry(t, locked, withLock, http.StatusConflict, "BucketAlreadyOwnedByYou")
	checkRetry(t, ordinary, nil, http.StatusConflict, "BucketAlreadyOwnedByYou")
	t.Run("forced create", func(t *testing.T) {
		key := pathJoin(bucketMetaPrefix, ordinary, bucketMetadataFile)
		before, err := readConfig(ctx, z, key)
		if err != nil {
			t.Fatal(err)
		}
		checkRetry(t, ordinary, forceLock, http.StatusConflict, "InvalidBucketState")
		if after, err := readConfig(ctx, z, key); err != nil || !bytes.Equal(before, after) {
			t.Fatalf("ordinary bucket metadata changed: %v", err)
		}
		checkRetry(t, ordinary, map[string]string{xhttp.MinIOForceCreate: "true"}, http.StatusOK, "")
		for _, bucket := range []string{locked, getRandomBucketName()} {
			checkRetry(t, bucket, forceLock, http.StatusOK, "")
			meta, err := readBucketMetadata(ctx, z, bucket)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := meta.hasFullObjectLock(); err != nil || !ok {
				t.Fatalf("expected full object lock on %s: %v", bucket, err)
			}
		}
	})
	t.Run("registration failure preserves a verified retry", func(t *testing.T) {
		previous := globalDNSConfig
		globalDNSConfig = failedBucketRegistration{}
		t.Cleanup(func() { globalDNSConfig = previous })
		checkRetry(t, ordinary, forceLock, http.StatusConflict, "InvalidBucketState")
		checkRetry(t, locked, forceLock, http.StatusServiceUnavailable, "SlowDownWrite")
		if _, err := z.GetBucketInfo(ctx, locked, BucketOptions{NoMetadata: true}); err != nil {
			t.Fatalf("existing bucket lost after registration failure: %v", err)
		}
	})
	t.Run("ordinary bucket with site replication", func(t *testing.T) {
		peerEvents := recordBucketConfigPeer(t, globalActiveCred)
		key := pathJoin(bucketMetaPrefix, ordinary, bucketMetadataFile)
		before, err := readConfig(ctx, z, key)
		if err != nil {
			t.Fatal(err)
		}
		checkRetry(t, ordinary, withLock, http.StatusConflict, "InvalidBucketState")
		// The peer fixture starts without a confirmed replication group.
		checkRetry(t, locked, forceLock, http.StatusInternalServerError, "InternalError")
		globalSiteReplicationSys.Lock()
		globalSiteReplicationSys.state.bucketScope = "group"
		globalSiteReplicationSys.Unlock()
		checkRetry(t, ordinary, forceLock, http.StatusConflict, "InvalidBucketState")
		if len(peerEvents()) != 0 {
			t.Fatal("duplicate create sent a configuration update to the peer")
		}
		if after, err := readConfig(ctx, z, key); err != nil || !bytes.Equal(after, before) {
			t.Fatalf("ordinary bucket metadata changed: %v", err)
		}
	})
	t.Run("metadata temporarily unreadable", func(t *testing.T) {
		// Volume peers still see the bucket and its configuration is cached locally.
		pool := z.serverPools[0]
		key := pathJoin(bucketMetaPrefix, locked, bucketMetadataFile)
		online := pool.getHashedSet(key).getDisks()[0]
		t.Cleanup(conditionalPutSwapDisks(pool, key, func(disk StorageAPI) StorageAPI {
			if disk == online {
				return disk
			}
			return OfflineDisk
		}))
		checkRetry(t, locked, withLock, http.StatusServiceUnavailable, "SlowDownRead")
		checkRetry(t, locked, forceLock, http.StatusServiceUnavailable, "SlowDownRead")
	})
	t.Run("bare volume and standalone legacy config", func(t *testing.T) {
		bucket := getRandomBucketName()
		if err := z.s3Peer.MakeBucket(ctx, bucket, MakeBucketOptions{}); err != nil {
			t.Fatal(err)
		}
		checkRetry(t, bucket, withLock, http.StatusConflict, "InvalidBucketState")
		checkRetry(t, bucket, forceLock, http.StatusConflict, "InvalidBucketState")
		key := pathJoin(bucketMetaPrefix, bucket, legacyBucketObjectLockEnabledConfigFile)
		if err := saveConfig(ctx, z, key, []byte(legacyBucketObjectLockEnabledConfig)); err != nil {
			t.Fatal(err)
		}
		checkRetry(t, bucket, withLock, http.StatusConflict, "BucketAlreadyOwnedByYou")
		checkRetry(t, bucket, forceLock, http.StatusOK, "")
		if _, err := readBucketMetadata(ctx, z, bucket); !errors.Is(err, errConfigNotFound) {
			t.Fatalf("expected no consolidated metadata after retry, got %v", err)
		}
		if data, err := readConfig(ctx, z, key); err != nil || string(data) != legacyBucketObjectLockEnabledConfig {
			t.Fatalf("legacy file changed: %v", err)
		}
	})

	meta, err := readBucketMetadata(ctx, z, locked)
	if err != nil {
		t.Fatal(err)
	}
	const lockRule = `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>`
	for _, tc := range []struct {
		name, lockXML, versionsXML, code string
		legacyFlag                       bool
	}{
		{"legacy lock XML", lockRule, "", "BucketAlreadyOwnedByYou", false},
		{"legacy flag alone", "", "", "InvalidBucketState", true},
		{"explicitly suspended", lockRule, `<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>`, "InvalidBucketState", false},
		{"excluded folders", lockRule, `<VersioningConfiguration><Status>Enabled</Status><ExcludeFolders>true</ExcludeFolders></VersioningConfiguration>`, "InvalidBucketState", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Save would normalize versioning. Store the original on-disk representation.
			stored := meta
			stored.ObjectLockConfigXML = []byte(tc.lockXML)
			stored.VersioningConfigXML = []byte(tc.versionsXML)
			stored.LockEnabled = tc.legacyFlag
			header := binary.LittleEndian.AppendUint16(nil, bucketMetadataFormat)
			header = binary.LittleEndian.AppendUint16(header, bucketMetadataVersion)
			raw, err := stored.MarshalMsg(header)
			if err != nil {
				t.Fatal(err)
			}
			key := pathJoin(bucketMetaPrefix, locked, bucketMetadataFile)
			if err := saveConfig(ctx, z, key, raw); err != nil {
				t.Fatal(err)
			}
			checkRetry(t, locked, withLock, http.StatusConflict, tc.code)
			if tc.code == "BucketAlreadyOwnedByYou" {
				checkRetry(t, locked, forceLock, http.StatusOK, "")
			} else {
				checkRetry(t, locked, forceLock, http.StatusConflict, tc.code)
			}
			if after, err := readConfig(ctx, z, key); err != nil || !bytes.Equal(after, raw) {
				t.Fatalf("persisted metadata changed: %v", err)
			}
		})
	}
}

func TestListObjectsNonExistentBucketHandler(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testListObjectsNonExistentBucketHandler})
}

func testListObjectsNonExistentBucketHandler(_ ObjectLayer, instanceType, _ string, apiRouter http.Handler,
	credentials auth.Credentials, t *testing.T,
) {
	const bucket = "missing-bucket"
	testCases := []struct {
		name  string
		query url.Values
	}{
		{name: "ListObjects", query: url.Values{"prefix": {"/"}}},
		{name: "ListObjectsV2", query: url.Values{"list-type": {"2"}, "prefix": {"/"}}},
		{name: "ListObjectVersions", query: url.Values{"versions": {""}, "prefix": {"/"}}},
	}

	for _, tc := range testCases {
		req, err := newTestSignedRequestV4(http.MethodGet, makeTestTargetURL("", bucket, "", tc.query), 0, nil,
			credentials.AccessKey, credentials.SecretKey, nil)
		if err != nil {
			t.Fatalf("%s: %s: failed to create request: %v", instanceType, tc.name, err)
		}
		rec := httptest.NewRecorder()
		apiRouter.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: %s: expected status %d, got %d", instanceType, tc.name, http.StatusNotFound, rec.Code)
		}

		var apiErr APIErrorResponse
		if err = xml.Unmarshal(rec.Body.Bytes(), &apiErr); err != nil {
			t.Fatalf("%s: %s: failed to decode error response: %v", instanceType, tc.name, err)
		}
		if apiErr.Code != "NoSuchBucket" {
			t.Errorf("%s: %s: expected NoSuchBucket, got %q", instanceType, tc.name, apiErr.Code)
		}
	}
}

func TestPutBucketTaggingHandler(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testPutBucketTaggingHandler})
}

func testPutBucketTaggingHandler(_ ObjectLayer, instanceType, bucket string, router http.Handler, owner auth.Credentials, t *testing.T) {
	const doc = `<Tagging><TagSet><Tag><Key>team</Key><Value>storage</Value></Tag></TagSet></Tagging>`
	const missing = "missing-bucket"
	for _, tc := range []struct {
		name, bucket string
		creds        auth.Credentials
		status       int
		code         string
	}{
		{"anonymous", bucket, auth.Credentials{}, http.StatusForbidden, "AccessDenied"},
		{"anonymous missing bucket", missing, auth.Credentials{}, http.StatusForbidden, "AccessDenied"},
		{"owner missing bucket", missing, owner, http.StatusNotFound, "NoSuchBucket"},
		{"owner", bucket, owner, http.StatusOK, ""},
	} {
		t.Run(instanceType+"/"+tc.name, func(t *testing.T) {
			body := strings.NewReader(doc)
			target := makeTestTargetURL("", tc.bucket, "", url.Values{"tagging": {""}})
			req, err := newTestSignedRequestV4(http.MethodPut, target, body.Size(), body, tc.creds.AccessKey, tc.creds.SecretKey, nil)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("got status %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
			}
			if tc.code != "" {
				if got := apiErrorCode(t, rec); got != tc.code {
					t.Errorf("got error %q, want %q", got, tc.code)
				}
				return
			}
			tags, _, err := globalBucketMetadataSys.GetTaggingConfig(tc.bucket)
			if err != nil {
				t.Fatal(err)
			}
			if got := tags.ToMap()["team"]; got != "storage" {
				t.Errorf("got team tag %q, want storage", got)
			}
		})
	}
}

// Wrapper for calling RemoveBucket HTTP handler tests for both Erasure multiple disks and single node setup.
func TestRemoveBucketHandler(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testRemoveBucketHandler, endpoints: []string{"RemoveBucket"}})
}

func testRemoveBucketHandler(obj ObjectLayer, instanceType, bucketName string, apiRouter http.Handler,
	credentials auth.Credentials, t *testing.T,
) {
	_, err := obj.PutObject(GlobalContext, bucketName, "test-object", mustGetPutObjReader(t, bytes.NewReader([]byte{}), int64(0), "", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), ObjectOptions{})
	// if object upload fails stop the test.
	if err != nil {
		t.Fatalf("Error uploading object: <ERROR> %v", err)
	}

	// initialize httptest Recorder, this records any mutations to response writer inside the handler.
	rec := httptest.NewRecorder()
	// construct HTTP request for DELETE bucket.
	req, err := newTestSignedRequestV4(http.MethodDelete, getBucketLocationURL("", bucketName), 0, nil, credentials.AccessKey, credentials.SecretKey, nil)
	if err != nil {
		t.Fatalf("Test %s: Failed to create HTTP request for RemoveBucketHandler: <ERROR> %v", instanceType, err)
	}
	// Since `apiRouter` satisfies `http.Handler` it has a ServeHTTP to execute the logic of the handler.
	// Call the ServeHTTP to execute the handler.
	apiRouter.ServeHTTP(rec, req)
	switch rec.Code {
	case http.StatusOK, http.StatusCreated, http.StatusAccepted, http.StatusNoContent:
		t.Fatalf("Test %v: expected failure, but succeeded with %v", instanceType, rec.Code)
	}

	// Verify response of the V2 signed HTTP request.
	// initialize HTTP NewRecorder, this records any mutations to response writer inside the handler.
	recV2 := httptest.NewRecorder()
	// construct HTTP request for DELETE bucket.
	reqV2, err := newTestSignedRequestV2(http.MethodDelete, getBucketLocationURL("", bucketName), 0, nil, credentials.AccessKey, credentials.SecretKey, nil)
	if err != nil {
		t.Fatalf("Test %s: Failed to create HTTP request for RemoveBucketHandler: <ERROR> %v", instanceType, err)
	}
	// Since `apiRouter` satisfies `http.Handler` it has a ServeHTTP to execute the logic of the handler.
	// Call the ServeHTTP to execute the handler.
	apiRouter.ServeHTTP(recV2, reqV2)
	switch recV2.Code {
	case http.StatusOK, http.StatusCreated, http.StatusAccepted, http.StatusNoContent:
		t.Fatalf("Test %v: expected failure, but succeeded with %v", instanceType, recV2.Code)
	}
}

// Wrapper for calling GetBucketPolicy HTTP handler tests for both Erasure multiple disks and single node setup.
func TestGetBucketLocationHandler(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testGetBucketLocationHandler, endpoints: []string{"GetBucketLocation"}})
}

func testGetBucketLocationHandler(obj ObjectLayer, instanceType, bucketName string, apiRouter http.Handler,
	credentials auth.Credentials, t *testing.T,
) {
	// test cases with sample input and expected output.
	testCases := []struct {
		bucketName string
		accessKey  string
		secretKey  string
		// expected Response.
		expectedRespStatus int
		locationResponse   []byte
		errorResponse      APIErrorResponse
		shouldPass         bool
	}{
		// Test case - 1.
		// Tests for authenticated request and proper response.
		{
			bucketName:         bucketName,
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			expectedRespStatus: http.StatusOK,
			locationResponse: []byte(`<?xml version="1.0" encoding="UTF-8"?>
<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></LocationConstraint>`),
			errorResponse: APIErrorResponse{},
			shouldPass:    true,
		},
		// Test case - 2.
		// Tests for signature mismatch error.
		{
			bucketName:         bucketName,
			accessKey:          "abcd",
			secretKey:          "abcd",
			expectedRespStatus: http.StatusForbidden,
			locationResponse:   []byte(""),
			errorResponse: APIErrorResponse{
				Resource: SlashSeparator + bucketName + SlashSeparator,
				Code:     "InvalidAccessKeyId",
				Message:  "The Access Key Id you provided does not exist in our records.",
			},
			shouldPass: false,
		},
	}

	for i, testCase := range testCases {
		if i != 1 {
			continue
		}
		// initialize httptest Recorder, this records any mutations to response writer inside the handler.
		rec := httptest.NewRecorder()
		// construct HTTP request for Get bucket location.
		req, err := newTestSignedRequestV4(http.MethodGet, getBucketLocationURL("", testCase.bucketName), 0, nil, testCase.accessKey, testCase.secretKey, nil)
		if err != nil {
			t.Fatalf("Test %d: %s: Failed to create HTTP request for GetBucketLocationHandler: <ERROR> %v", i+1, instanceType, err)
		}
		// Since `apiRouter` satisfies `http.Handler` it has a ServeHTTP to execute the logic of the handler.
		// Call the ServeHTTP to execute the handler.
		apiRouter.ServeHTTP(rec, req)
		if rec.Code != testCase.expectedRespStatus {
			t.Errorf("Test %d: %s: Expected the response status to be `%d`, but instead found `%d`", i+1, instanceType, testCase.expectedRespStatus, rec.Code)
		}
		if !bytes.Equal(testCase.locationResponse, rec.Body.Bytes()) && testCase.shouldPass {
			t.Errorf("Test %d: %s: Expected the response to be `%s`, but instead found `%s`", i+1, instanceType, string(testCase.locationResponse), rec.Body.String())
		}
		errorResponse := APIErrorResponse{}
		err = xml.Unmarshal(rec.Body.Bytes(), &errorResponse)
		if err != nil && !testCase.shouldPass {
			t.Fatalf("Test %d: %s: Unable to marshal response body %s", i+1, instanceType, rec.Body.String())
		}
		if errorResponse.Resource != testCase.errorResponse.Resource {
			t.Errorf("Test %d: %s: Expected the error resource to be `%s`, but instead found `%s`", i+1, instanceType, testCase.errorResponse.Resource, errorResponse.Resource)
		}
		if errorResponse.Message != testCase.errorResponse.Message {
			t.Errorf("Test %d: %s: Expected the error message to be `%s`, but instead found `%s`", i+1, instanceType, testCase.errorResponse.Message, errorResponse.Message)
		}
		if errorResponse.Code != testCase.errorResponse.Code {
			t.Errorf("Test %d: %s: Expected the error code to be `%s`, but instead found `%s`", i+1, instanceType, testCase.errorResponse.Code, errorResponse.Code)
		}

		// Verify response of the V2 signed HTTP request.
		// initialize HTTP NewRecorder, this records any mutations to response writer inside the handler.
		recV2 := httptest.NewRecorder()
		// construct HTTP request for PUT bucket policy endpoint.
		reqV2, err := newTestSignedRequestV2(http.MethodGet, getBucketLocationURL("", testCase.bucketName), 0, nil, testCase.accessKey, testCase.secretKey, nil)
		if err != nil {
			t.Fatalf("Test %d: %s: Failed to create HTTP request for PutBucketPolicyHandler: <ERROR> %v", i+1, instanceType, err)
		}
		// Since `apiRouter` satisfies `http.Handler` it has a ServeHTTP to execute the logic of the handler.
		// Call the ServeHTTP to execute the handler.
		apiRouter.ServeHTTP(recV2, reqV2)
		if recV2.Code != testCase.expectedRespStatus {
			t.Errorf("Test %d: %s: Expected the response status to be `%d`, but instead found `%d`", i+1, instanceType, testCase.expectedRespStatus, recV2.Code)
		}

		errorResponse = APIErrorResponse{}
		err = xml.Unmarshal(recV2.Body.Bytes(), &errorResponse)
		if err != nil && !testCase.shouldPass {
			t.Fatalf("Test %d: %s: Unable to marshal response body %s", i+1, instanceType, recV2.Body.String())
		}
		if errorResponse.Resource != testCase.errorResponse.Resource {
			t.Errorf("Test %d: %s: Expected the error resource to be `%s`, but instead found `%s`", i+1, instanceType, testCase.errorResponse.Resource, errorResponse.Resource)
		}
		if errorResponse.Message != testCase.errorResponse.Message {
			t.Errorf("Test %d: %s: Expected the error message to be `%s`, but instead found `%s`", i+1, instanceType, testCase.errorResponse.Message, errorResponse.Message)
		}
		if errorResponse.Code != testCase.errorResponse.Code {
			t.Errorf("Test %d: %s: Expected the error code to be `%s`, but instead found `%s`", i+1, instanceType, testCase.errorResponse.Code, errorResponse.Code)
		}
	}

	// Test for Anonymous/unsigned http request.
	// ListBucketsHandler doesn't support bucket policies, setting the policies shouldn't make any difference.
	anonReq, err := newTestRequest(http.MethodGet, getBucketLocationURL("", bucketName), 0, nil)
	if err != nil {
		t.Fatalf("MinIO %s: Failed to create an anonymous request.", instanceType)
	}

	// ExecObjectLayerAPIAnonTest - Calls the HTTP API handler using the anonymous request, validates the ErrAccessDeniedResponse,
	// sets the bucket policy using the policy statement generated from `getReadOnlyBucketStatement` so that the
	// unsigned request goes through and its validated again.
	ExecObjectLayerAPIAnonTest(t, obj, "TestGetBucketLocationHandler", bucketName, "", instanceType, apiRouter, anonReq, getAnonReadOnlyBucketPolicy(bucketName))

	// HTTP request for testing when `objectLayer` is set to `nil`.
	// There is no need to use an existing bucket and valid input for creating the request
	// since the `objectLayer==nil`  check is performed before any other checks inside the handlers.
	// The only aim is to generate an HTTP request in a way that the relevant/registered end point is evoked/called.

	nilBucket := "dummy-bucket"
	nilReq, err := newTestRequest(http.MethodGet, getBucketLocationURL("", nilBucket), 0, nil)
	if err != nil {
		t.Errorf("MinIO %s: Failed to create HTTP request for testing the response when object Layer is set to `nil`.", instanceType)
	}
	// Executes the object layer set to `nil` test.
	// `ExecObjectLayerAPINilTest` manages the operation.
	ExecObjectLayerAPINilTest(t, nilBucket, "", instanceType, apiRouter, nilReq)
}

// Wrapper for calling HeadBucket HTTP handler tests for both Erasure multiple disks and single node setup.
func TestHeadBucketHandler(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testHeadBucketHandler, endpoints: []string{"HeadBucket"}})
}

func testHeadBucketHandler(obj ObjectLayer, instanceType, bucketName string, apiRouter http.Handler,
	credentials auth.Credentials, t *testing.T,
) {
	// test cases with sample input and expected output.
	testCases := []struct {
		bucketName string
		accessKey  string
		secretKey  string
		// expected Response.
		expectedRespStatus int
	}{
		// Test case - 1.
		// Bucket exists.
		{
			bucketName:         bucketName,
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			expectedRespStatus: http.StatusOK,
		},
		// Test case - 2.
		// Non-existent bucket name.
		{
			bucketName:         "2333",
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			expectedRespStatus: http.StatusNotFound,
		},
		// Test case - 3.
		// Testing for signature mismatch error.
		// setting invalid access and secret key.
		{
			bucketName:         bucketName,
			accessKey:          "abcd",
			secretKey:          "abcd",
			expectedRespStatus: http.StatusForbidden,
		},
	}

	for i, testCase := range testCases {
		// initialize HTTP NewRecorder, this records any mutations to response writer inside the handler.
		rec := httptest.NewRecorder()
		// construct HTTP request for HEAD bucket.
		req, err := newTestSignedRequestV4(http.MethodHead, getHEADBucketURL("", testCase.bucketName), 0, nil, testCase.accessKey, testCase.secretKey, nil)
		if err != nil {
			t.Fatalf("Test %d: %s: Failed to create HTTP request for HeadBucketHandler: <ERROR> %v", i+1, instanceType, err)
		}
		// Since `apiRouter` satisfies `http.Handler` it has a ServeHTTP to execute the logic of the handler.
		// Call the ServeHTTP to execute the handler.
		apiRouter.ServeHTTP(rec, req)
		if rec.Code != testCase.expectedRespStatus {
			t.Errorf("Test %d: %s: Expected the response status to be `%d`, but instead found `%d`", i+1, instanceType, testCase.expectedRespStatus, rec.Code)
		}

		// Verify response the V2 signed HTTP request.
		// initialize HTTP NewRecorder, this records any mutations to response writer inside the handler.
		recV2 := httptest.NewRecorder()
		// construct HTTP request for PUT bucket policy endpoint.
		reqV2, err := newTestSignedRequestV2(http.MethodHead, getHEADBucketURL("", testCase.bucketName), 0, nil, testCase.accessKey, testCase.secretKey, nil)
		if err != nil {
			t.Fatalf("Test %d: %s: Failed to create HTTP request for PutBucketPolicyHandler: <ERROR> %v", i+1, instanceType, err)
		}
		// Since `apiRouter` satisfies `http.Handler` it has a ServeHTTP to execute the logic of the handler.
		// Call the ServeHTTP to execute the handler.
		apiRouter.ServeHTTP(recV2, reqV2)
		if recV2.Code != testCase.expectedRespStatus {
			t.Errorf("Test %d: %s: Expected the response status to be `%d`, but instead found `%d`", i+1, instanceType, testCase.expectedRespStatus, recV2.Code)
		}
	}

	// Test for Anonymous/unsigned http request.
	anonReq, err := newTestRequest(http.MethodHead, getHEADBucketURL("", bucketName), 0, nil)
	if err != nil {
		t.Fatalf("MinIO %s: Failed to create an anonymous request for bucket \"%s\": <ERROR> %v",
			instanceType, bucketName, err)
	}

	// ExecObjectLayerAPIAnonTest - Calls the HTTP API handler using the anonymous request, validates the ErrAccessDeniedResponse,
	// sets the bucket policy using the policy statement generated from `getReadOnlyBucketStatement` so that the
	// unsigned request goes through and its validated again.
	ExecObjectLayerAPIAnonTest(t, obj, "TestHeadBucketHandler", bucketName, "", instanceType, apiRouter, anonReq, getAnonReadOnlyBucketPolicy(bucketName))

	// HTTP request for testing when `objectLayer` is set to `nil`.
	// There is no need to use an existing bucket and valid input for creating the request
	// since the `objectLayer==nil`  check is performed before any other checks inside the handlers.
	// The only aim is to generate an HTTP request in a way that the relevant/registered end point is evoked/called.

	nilBucket := "dummy-bucket"
	nilReq, err := newTestRequest(http.MethodHead, getHEADBucketURL("", nilBucket), 0, nil)
	if err != nil {
		t.Errorf("MinIO %s: Failed to create HTTP request for testing the response when object Layer is set to `nil`.", instanceType)
	}
	// execute the object layer set to `nil` test.
	// `ExecObjectLayerAPINilTest` manages the operation.
	ExecObjectLayerAPINilTest(t, nilBucket, "", instanceType, apiRouter, nilReq)
}

// Wrapper for calling TestListMultipartUploadsHandler tests for both Erasure multiple disks and single node setup.
func TestListMultipartUploadsHandler(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testListMultipartUploadsHandler, endpoints: []string{"ListMultipartUploads"}})
}

// testListMultipartUploadsHandler - Tests validate listing of multipart uploads.
func testListMultipartUploadsHandler(obj ObjectLayer, instanceType, bucketName string, apiRouter http.Handler,
	credentials auth.Credentials, t *testing.T,
) {
	// Collection of non-exhaustive ListMultipartUploads test cases, valid errors
	// and success responses.
	testCases := []struct {
		// Inputs to ListMultipartUploads.
		bucket             string
		prefix             string
		keyMarker          string
		uploadIDMarker     string
		delimiter          string
		maxUploads         string
		accessKey          string
		secretKey          string
		expectedRespStatus int
		shouldPass         bool
	}{
		// Test case - 1.
		// Setting invalid bucket name.
		{
			bucket:             ".test",
			prefix:             "",
			keyMarker:          "",
			uploadIDMarker:     "",
			delimiter:          "",
			maxUploads:         "0",
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			expectedRespStatus: http.StatusBadRequest,
			shouldPass:         false,
		},
		// Test case - 2.
		// Setting a non-existent bucket.
		{
			bucket:             "volatile-bucket-1",
			prefix:             "",
			keyMarker:          "",
			uploadIDMarker:     "",
			delimiter:          "",
			maxUploads:         "0",
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			expectedRespStatus: http.StatusNotFound,
			shouldPass:         false,
		},
		// Test case -3.
		// Delimiter unsupported, but response is empty.
		{
			bucket:             bucketName,
			prefix:             "",
			keyMarker:          "",
			uploadIDMarker:     "",
			delimiter:          "-",
			maxUploads:         "0",
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			expectedRespStatus: http.StatusOK,
			shouldPass:         true,
		},
		// Test case - 4.
		// A key marker outside the prefix is valid and produces an empty page.
		{
			bucket:             bucketName,
			prefix:             "asia",
			keyMarker:          "europe-object",
			uploadIDMarker:     "",
			delimiter:          "",
			maxUploads:         "0",
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			expectedRespStatus: http.StatusOK,
			shouldPass:         true,
		},
		// Test case - 5.
		// Invalid upload id and marker combination.
		{
			bucket:             bucketName,
			prefix:             "asia",
			keyMarker:          "asia/europe/",
			uploadIDMarker:     "abc",
			delimiter:          "",
			maxUploads:         "0",
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			expectedRespStatus: http.StatusNotImplemented,
			shouldPass:         false,
		},
		// Test case - 6.
		// Setting a negative value to max-uploads parameter, should result in http.StatusBadRequest.
		{
			bucket:             bucketName,
			prefix:             "",
			keyMarker:          "",
			uploadIDMarker:     "",
			delimiter:          "",
			maxUploads:         "-1",
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			expectedRespStatus: http.StatusBadRequest,
			shouldPass:         false,
		},
		// Test case - 7.
		// Case with right set of parameters,
		// should result in success 200OK.
		{
			bucket:             bucketName,
			prefix:             "",
			keyMarker:          "",
			uploadIDMarker:     "",
			delimiter:          SlashSeparator,
			maxUploads:         "100",
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			expectedRespStatus: http.StatusOK,
			shouldPass:         true,
		},
		// Test case - 8.
		// Good case without delimiter.
		{
			bucket:             bucketName,
			prefix:             "",
			keyMarker:          "",
			uploadIDMarker:     "",
			delimiter:          "",
			maxUploads:         "100",
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			expectedRespStatus: http.StatusOK,
			shouldPass:         true,
		},
		// Test case - 9.
		// Setting Invalid AccessKey and SecretKey to induce and verify Signature Mismatch error.
		{
			bucket:             bucketName,
			prefix:             "",
			keyMarker:          "",
			uploadIDMarker:     "",
			delimiter:          "",
			maxUploads:         "100",
			accessKey:          "abcd",
			secretKey:          "abcd",
			expectedRespStatus: http.StatusForbidden,
			shouldPass:         true,
		},
	}

	for i, testCase := range testCases {
		// initialize HTTP NewRecorder, this records any mutations to response writer inside the handler.
		rec := httptest.NewRecorder()

		// construct HTTP request for List multipart uploads endpoint.
		u := getListMultipartUploadsURLWithParams("", testCase.bucket, testCase.prefix, testCase.keyMarker, testCase.uploadIDMarker, testCase.delimiter, testCase.maxUploads)
		req, gerr := newTestSignedRequestV4(http.MethodGet, u, 0, nil, testCase.accessKey, testCase.secretKey, nil)
		if gerr != nil {
			t.Fatalf("Test %d: %s: Failed to create HTTP request for ListMultipartUploadsHandler: <ERROR> %v", i+1, instanceType, gerr)
		}
		// Since `apiRouter` satisfies `http.Handler` it has a ServeHTTP to execute the logic of the handler.
		// Call the ServeHTTP to execute the handler.
		apiRouter.ServeHTTP(rec, req)
		if rec.Code != testCase.expectedRespStatus {
			t.Errorf("Test %d: %s: Expected the response status to be `%d`, but instead found `%d`", i+1, instanceType, testCase.expectedRespStatus, rec.Code)
		}

		// Verify response the V2 signed HTTP request.
		// initialize HTTP NewRecorder, this records any mutations to response writer inside the handler.
		recV2 := httptest.NewRecorder()
		// construct HTTP request for PUT bucket policy endpoint.

		// verify response for V2 signed HTTP request.
		reqV2, err := newTestSignedRequestV2(http.MethodGet, u, 0, nil, testCase.accessKey, testCase.secretKey, nil)
		if err != nil {
			t.Fatalf("Test %d: %s: Failed to create HTTP request for PutBucketPolicyHandler: <ERROR> %v", i+1, instanceType, err)
		}
		// Since `apiRouter` satisfies `http.Handler` it has a ServeHTTP to execute the logic of the handler.
		// Call the ServeHTTP to execute the handler.
		apiRouter.ServeHTTP(recV2, reqV2)
		if recV2.Code != testCase.expectedRespStatus {
			t.Errorf("Test %d: %s: Expected the response status to be `%d`, but instead found `%d`", i+1, instanceType, testCase.expectedRespStatus, recV2.Code)
		}
	}

	// initialize HTTP NewRecorder, this records any mutations to response writer inside the handler.
	rec := httptest.NewRecorder()

	// construct HTTP request for List multipart uploads endpoint.
	u := getListMultipartUploadsURLWithParams("", bucketName, "", "", "", "", "")
	req, err := newTestSignedRequestV4(http.MethodGet, u, 0, nil, "", "", nil) // Generate an anonymous request.
	if err != nil {
		t.Fatalf("Test %s: Failed to create HTTP request for ListMultipartUploadsHandler: <ERROR> %v", instanceType, err)
	}
	// Since `apiRouter` satisfies `http.Handler` it has a ServeHTTP to execute the logic of the handler.
	// Call the ServeHTTP to execute the handler.
	apiRouter.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("Test %s: Expected the response status to be `http.StatusForbidden`, but instead found `%d`", instanceType, rec.Code)
	}

	url := getListMultipartUploadsURLWithParams("", testCases[6].bucket, testCases[6].prefix, testCases[6].keyMarker,
		testCases[6].uploadIDMarker, testCases[6].delimiter, testCases[6].maxUploads)
	// Test for Anonymous/unsigned http request.
	anonReq, err := newTestRequest(http.MethodGet, url, 0, nil)
	if err != nil {
		t.Fatalf("MinIO %s: Failed to create an anonymous request for bucket \"%s\": <ERROR> %v",
			instanceType, bucketName, err)
	}

	// ExecObjectLayerAPIAnonTest - Calls the HTTP API handler using the anonymous request, validates the ErrAccessDeniedResponse,
	// sets the bucket policy using the policy statement generated from `getWriteOnlyBucketStatement` so that the
	// unsigned request goes through and its validated again.
	ExecObjectLayerAPIAnonTest(t, obj, "TestListMultipartUploadsHandler", bucketName, "", instanceType, apiRouter, anonReq, getAnonWriteOnlyBucketPolicy(bucketName))

	// HTTP request for testing when `objectLayer` is set to `nil`.
	// There is no need to use an existing bucket and valid input for creating the request
	// since the `objectLayer==nil`  check is performed before any other checks inside the handlers.
	// The only aim is to generate an HTTP request in a way that the relevant/registered end point is evoked/called.

	nilBucket := "dummy-bucket"
	url = getListMultipartUploadsURLWithParams("", nilBucket, "dummy-prefix", testCases[6].keyMarker,
		testCases[6].uploadIDMarker, testCases[6].delimiter, testCases[6].maxUploads)

	nilReq, err := newTestRequest(http.MethodGet, url, 0, nil)
	if err != nil {
		t.Errorf("MinIO %s: Failed to create HTTP request for testing the response when object Layer is set to `nil`.", instanceType)
	}
	// execute the object layer set to `nil` test.
	// `ExecObjectLayerAPINilTest` manages the operation.
	ExecObjectLayerAPINilTest(t, nilBucket, "", instanceType, apiRouter, nilReq)
}

// Wrapper for calling TestListBucketsHandler tests for both Erasure multiple disks and single node setup.
func TestListBucketsHandler(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testListBucketsHandler, endpoints: []string{"ListBuckets"}})
}

// testListBucketsHandler - Tests validate listing of buckets.
func testListBucketsHandler(obj ObjectLayer, instanceType, bucketName string, apiRouter http.Handler,
	credentials auth.Credentials, t *testing.T,
) {
	testCases := []struct {
		bucketName         string
		accessKey          string
		secretKey          string
		expectedRespStatus int
	}{
		// Test case - 1.
		// Validate a good case request succeeds.
		{
			bucketName:         bucketName,
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			expectedRespStatus: http.StatusOK,
		},
		// Test case - 2.
		// Test case with invalid accessKey to produce and validate Signature Mismatch error.
		{
			bucketName:         bucketName,
			accessKey:          "abcd",
			secretKey:          "abcd",
			expectedRespStatus: http.StatusForbidden,
		},
	}

	for i, testCase := range testCases {
		// initialize HTTP NewRecorder, this records any mutations to response writer inside the handler.
		rec := httptest.NewRecorder()
		req, lerr := newTestSignedRequestV4(http.MethodGet, getListBucketURL(""), 0, nil, testCase.accessKey, testCase.secretKey, nil)
		if lerr != nil {
			t.Fatalf("Test %d: %s: Failed to create HTTP request for ListBucketsHandler: <ERROR> %v", i+1, instanceType, lerr)
		}
		// Since `apiRouter` satisfies `http.Handler` it has a ServeHTTP to execute the logic of the handler.
		// Call the ServeHTTP to execute the handler.
		apiRouter.ServeHTTP(rec, req)
		if rec.Code != testCase.expectedRespStatus {
			t.Errorf("Test %d: %s: Expected the response status to be `%d`, but instead found `%d`", i+1, instanceType, testCase.expectedRespStatus, rec.Code)
		}

		// Verify response of the V2 signed HTTP request.
		// initialize HTTP NewRecorder, this records any mutations to response writer inside the handler.
		recV2 := httptest.NewRecorder()
		// construct HTTP request for PUT bucket policy endpoint.

		// verify response for V2 signed HTTP request.
		reqV2, err := newTestSignedRequestV2(http.MethodGet, getListBucketURL(""), 0, nil, testCase.accessKey, testCase.secretKey, nil)
		if err != nil {
			t.Fatalf("Test %d: %s: Failed to create HTTP request for PutBucketPolicyHandler: <ERROR> %v", i+1, instanceType, err)
		}
		// Since `apiRouter` satisfies `http.Handler` it has a ServeHTTP to execute the logic of the handler.
		// Call the ServeHTTP to execute the handler.
		apiRouter.ServeHTTP(recV2, reqV2)
		if recV2.Code != testCase.expectedRespStatus {
			t.Errorf("Test %d: %s: Expected the response status to be `%d`, but instead found `%d`", i+1, instanceType, testCase.expectedRespStatus, recV2.Code)
		}
	}

	// Test for Anonymous/unsigned http request.
	// ListBucketsHandler doesn't support bucket policies, setting the policies shouldn't make a difference.
	anonReq, err := newTestRequest(http.MethodGet, getListBucketURL(""), 0, nil)
	if err != nil {
		t.Fatalf("MinIO %s: Failed to create an anonymous request.", instanceType)
	}

	// ExecObjectLayerAPIAnonTest - Calls the HTTP API handler using the anonymous request, validates the ErrAccessDeniedResponse,
	// sets the bucket policy using the policy statement generated from `getWriteOnlyObjectStatement` so that the
	// unsigned request goes through and its validated again.
	ExecObjectLayerAPIAnonTest(t, obj, "ListBucketsHandler", "", "", instanceType, apiRouter, anonReq, getAnonWriteOnlyBucketPolicy("*"))

	// HTTP request for testing when `objectLayer` is set to `nil`.
	// There is no need to use an existing bucket and valid input for creating the request
	// since the `objectLayer==nil`  check is performed before any other checks inside the handlers.
	// The only aim is to generate an HTTP request in a way that the relevant/registered end point is evoked/called.

	nilReq, err := newTestRequest(http.MethodGet, getListBucketURL(""), 0, nil)
	if err != nil {
		t.Errorf("MinIO %s: Failed to create HTTP request for testing the response when object Layer is set to `nil`.", instanceType)
	}
	// execute the object layer set to `nil` test.
	// `ExecObjectLayerAPINilTest` manages the operation.
	ExecObjectLayerAPINilTest(t, "", "", instanceType, apiRouter, nilReq)
}

func TestDeleteObjectsRequestFields(t *testing.T) {
	const body = `<Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
		<Object>
			<Key>docs/a&amp;b</Key>
			<DeleteMarkerReplicationStatus>ignored</DeleteMarkerReplicationStatus>
			<VersionPurgeStatus>ignored</VersionPurgeStatus>
			<VersionPurgeStatuses>ignored</VersionPurgeStatuses>
			<ReplicateDecisionStr>ignored</ReplicateDecisionStr>
			<VersionId>null</VersionId>
		</Object>
		<Quiet>true</Quiet>
	</Delete>`
	var req DeleteObjectsRequest
	if err := xmlDecoder(strings.NewReader(body), &req, maxDeleteRequestSize); err != nil {
		t.Fatal(err)
	}
	if !req.Quiet || len(req.Objects) != 1 {
		t.Fatalf("quiet=%v, objects=%d", req.Quiet, len(req.Objects))
	}
	want := ObjectToDelete{ObjectV: ObjectV{ObjectName: "docs/a&b", VersionID: nullVersionID}}
	if got := req.Objects[0]; got != want {
		t.Fatalf("decoded object = %+v, want %+v", got, want)
	}
}

func TestDeleteObjectsRequestLimit(t *testing.T) {
	// A full batch of escaped, maximum-length keys and version IDs must fit.
	const version = "384be953-12b9-4be0-88ab-1cbf272db48d"
	entry := "<Object><Key>" + strings.Repeat("&quot;", 1024) + "</Key><VersionId>" + version + "</VersionId></Object>"
	body := `<Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` + strings.Repeat(entry, maxDeleteList) + "<Quiet>true</Quiet></Delete>"
	var req DeleteObjectsRequest
	if err := xmlDecoder(strings.NewReader(body), &req, maxDeleteRequestSize); err != nil {
		t.Fatal(err)
	}
	if !req.Quiet || len(req.Objects) != maxDeleteList {
		t.Fatalf("quiet=%v, objects=%d", req.Quiet, len(req.Objects))
	}
	want := ObjectV{ObjectName: strings.Repeat(`"`, 1024), VersionID: version}
	for i, obj := range req.Objects {
		if obj.ObjectV != want {
			t.Fatalf("unexpected key or version at index %d", i)
		}
	}

	// Stop at the opening tag of the first object beyond the limit.
	prefix := "<Delete>" + strings.Repeat("<Object><Key>item</Key></Object>", maxDeleteList) + "<Object>"
	d := xml.NewDecoder(strings.NewReader(prefix + "<Key>next</Key></Object></Delete>"))
	var over DeleteObjectsRequest
	if err := d.Decode(&over); !errors.Is(err, errTooManyDeleteObjects) {
		t.Fatalf("extra object: got %v, want %v", err, errTooManyDeleteObjects)
	}
	if len(over.Objects) != maxDeleteList || d.InputOffset() != int64(len(prefix)) {
		t.Fatalf("decoded %d objects through byte %d, want %d through byte %d", len(over.Objects), d.InputOffset(), maxDeleteList, len(prefix))
	}
}

func TestAPIDeleteMultipleObjectsLimits(t *testing.T) {
	z, _ := bulkDeletePools(t, 1)
	bucket, router, err := initAPIHandlerTest(t.Context(), z, []string{"DeleteMultipleObjects"}, MakeBucketOptions{})
	if err != nil {
		t.Fatal(err)
	}
	const entry = "<Object><Key>item</Key></Object>"
	full := "<Delete>" + strings.Repeat(entry, maxDeleteList) + "</Delete>"
	extra := "<Delete>" + strings.Repeat(entry, maxDeleteList+1) + "</Delete>"
	for _, tc := range []struct {
		name, body, accessKey string
		declaredSize          int64
		want                  APIErrorCode
	}{
		{"full batch", full, globalActiveCred.AccessKey, 0, ErrNone},
		{"empty batch", "<Delete/>", globalActiveCred.AccessKey, 0, ErrMalformedXML},
		{"incomplete object", "<Delete><Object>", globalActiveCred.AccessKey, 0, ErrMalformedXML},
		{"extra object", extra, globalActiveCred.AccessKey, 0, ErrMalformedXML},
		{"anonymous", extra, "", 0, ErrMalformedXML},
		{"authentication takes precedence", extra, "Invalid-AccessID", 0, ErrInvalidAccessKeyID},
		{"declared size", full, globalActiveCred.AccessKey, maxDeleteRequestSize + 1, ErrEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			size := tc.declaredSize
			if size == 0 {
				size = int64(len(tc.body))
			}
			req, err := newTestSignedRequestV4(http.MethodPost, getDeleteMultipleObjectsURL("", bucket),
				size, strings.NewReader(tc.body), tc.accessKey, globalActiveCred.SecretKey, nil)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if tc.want == ErrNone {
				var resp DeleteObjectsResponse
				if rec.Code != http.StatusOK || xml.Unmarshal(rec.Body.Bytes(), &resp) != nil || len(resp.Errors) != 0 || len(resp.DeletedObjects) != maxDeleteList {
					t.Fatalf("status %d, deleted %d, errors %d", rec.Code, len(resp.DeletedObjects), len(resp.Errors))
				}
				return
			}
			want := errorCodes[tc.want]
			if got := apiErrorCode(t, rec); rec.Code != want.HTTPStatusCode || got != want.Code {
				t.Fatalf("got %d %s, want %d %s", rec.Code, got, want.HTTPStatusCode, want.Code)
			}
		})
	}
}

func TestAPIDeleteMultipleObjectsNames(t *testing.T) {
	z, _ := bulkDeletePools(t, 1)
	bucket, router, err := initAPIHandlerTest(t.Context(), z, []string{"DeleteMultipleObjects"}, MakeBucketOptions{})
	if err != nil {
		t.Fatal(err)
	}
	const reserved = "album" + globalDirSuffix
	body := encodeResponse(DeleteObjectsRequest{Objects: []ObjectToDelete{
		{ObjectV: ObjectV{ObjectName: reserved}},
		{ObjectV: ObjectV{ObjectName: "photos/"}},
		{ObjectV: ObjectV{ObjectName: reserved, VersionID: nullVersionID}},
	}})
	rec := r5Request(t, router, globalActiveCred, http.MethodPost, getDeleteMultipleObjectsURL("", bucket), string(body), nil)
	var resp DeleteObjectsResponse
	if rec.Code != http.StatusOK || xml.Unmarshal(rec.Body.Bytes(), &resp) != nil {
		t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
	}
	if len(resp.Errors) != 2 {
		t.Fatalf("unexpected per-key errors: %+v", resp.Errors)
	}
	for i, version := range []string{"", nullVersionID} {
		got := resp.Errors[i]
		if got.Key != reserved || got.VersionID != version || got.Code != errorCodes[ErrInvalidObjectName].Code {
			t.Errorf("error %d = %+v, want invalid name for %q version %q", i, got, reserved, version)
		}
	}
	if len(resp.DeletedObjects) != 1 || resp.DeletedObjects[0].ObjectName != "photos/" {
		t.Errorf("unexpected successes: %+v", resp.DeletedObjects)
	}
}

func TestAPIDeleteMultipleObjectsChecksum(t *testing.T) {
	z, _ := bulkDeletePools(t, 1)
	bucket, router, err := initAPIHandlerTest(t.Context(), z, []string{"DeleteMultipleObjects"}, MakeBucketOptions{})
	if err != nil {
		t.Fatal(err)
	}
	doc := []byte("<Delete><Object><Key>item</Key></Object></Delete>")
	for _, tc := range []struct {
		name string
		sha  string
		want APIErrorCode
	}{
		{"matching digests", getSHA256Hash(doc), ErrNone},
		{"SHA256 mismatch", getSHA256Hash([]byte("other")), ErrContentSHA256Mismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			src := strings.NewReader("value")
			if _, err := z.PutObject(ctx, bucket, "item", mustGetPutObjReader(t, src, src.Size(), "", ""), ObjectOptions{}); err != nil {
				t.Fatal(err)
			}

			req, err := newTestRequest(http.MethodPost, getDeleteMultipleObjectsURL("", bucket), int64(len(doc)), bytes.NewReader(doc))
			if err != nil {
				t.Fatal(err)
			}
			// A transport checksum and a signed payload digest are independent.
			req.Header.Del(xhttp.ContentMD5)
			req.Header.Set(xhttp.AmzChecksumCRC32, mustChecksum(t, hash.ChecksumCRC32, doc))
			req.Header.Set(xhttp.AmzContentSha256, tc.sha)
			if err := signRequestV4(req, globalActiveCred.AccessKey, globalActiveCred.SecretKey); err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if tc.want != ErrNone {
				want := errorCodes[tc.want]
				if got := apiErrorCode(t, rec); rec.Code != want.HTTPStatusCode || got != want.Code {
					t.Fatalf("got %d %s, want %d %s", rec.Code, got, want.HTTPStatusCode, want.Code)
				}
				if got := bulkDeleteBody(t, z, bucket, "item", ""); got != "value" {
					t.Fatalf("expected original object, got %q", got)
				}
				return
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("delete status %d: %s", rec.Code, rec.Body.String())
			}
			if _, err := z.GetObjectInfo(ctx, bucket, "item", ObjectOptions{}); !isErrObjectNotFound(err) {
				t.Fatalf("expected object to be deleted, got %v", err)
			}
		})
	}
}

// Wrapper for calling DeleteMultipleObjects HTTP handler tests for both Erasure multiple disks and single node setup.
func TestAPIDeleteMultipleObjectsHandler(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIDeleteMultipleObjectsHandler, endpoints: []string{"DeleteMultipleObjects", "PutBucketPolicy"}})
}

func testAPIDeleteMultipleObjectsHandler(obj ObjectLayer, instanceType, bucketName string, apiRouter http.Handler,
	credentials auth.Credentials, t *testing.T,
) {
	var err error

	sha256sum := ""
	var objectNames []string
	for i := range 10 {
		contentBytes := []byte("hello")
		objectName := "test-object-" + strconv.Itoa(i)
		if i == 0 {
			objectName += "/"
			contentBytes = []byte{}
		}
		// uploading the object.
		_, err = obj.PutObject(GlobalContext, bucketName, objectName, mustGetPutObjReader(t, bytes.NewReader(contentBytes), int64(len(contentBytes)), "", sha256sum), ObjectOptions{})
		// if object upload fails stop the test.
		if err != nil {
			t.Fatalf("Put Object %d:  Error uploading object: <ERROR> %v", i, err)
		}

		// object used for the test.
		objectNames = append(objectNames, objectName)
	}

	contentBytes := []byte("hello")
	for _, name := range []string{"private/object", "public/object"} {
		// Uploading the object with retention enabled
		_, err = obj.PutObject(GlobalContext, bucketName, name, mustGetPutObjReader(t, bytes.NewReader(contentBytes), int64(len(contentBytes)), "", sha256sum), ObjectOptions{})
		// if object upload fails stop the test.
		if err != nil {
			t.Fatalf("Put Object %s:  Error uploading object: <ERROR> %v", name, err)
		}
	}

	// The following block will create a bucket policy with delete object to 'public/*'. This is
	// to test a mixed response of a successful & failure while deleting objects in a single request
	policyBytes := fmt.Appendf(nil, `{"Id": "Policy1637752602639", "Version": "2012-10-17", "Statement": [{"Sid": "Stmt1637752600730", "Action": "s3:DeleteObject", "Effect": "Allow", "Resource": "arn:aws:s3:::%s/public/*", "Principal": "*"}]}`, bucketName)
	rec := httptest.NewRecorder()
	req, err := newTestSignedRequestV4(http.MethodPut, getPutPolicyURL("", bucketName), int64(len(policyBytes)), bytes.NewReader(policyBytes),
		credentials.AccessKey, credentials.SecretKey, nil)
	if err != nil {
		t.Fatalf("Failed to create HTTP request for PutBucketPolicyHandler: <ERROR> %v", err)
	}
	apiRouter.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Errorf("Expected the response status to be `%d`, but instead found `%d`", 200, rec.Code)
	}

	getObjectToDeleteList := func(objectNames []string) (objectList []ObjectToDelete) {
		for _, objectName := range objectNames {
			objectList = append(objectList, ObjectToDelete{
				ObjectV: ObjectV{
					ObjectName: objectName,
				},
			})
		}

		return objectList
	}

	getDeleteErrorList := func(objects []ObjectToDelete) (deleteErrorList []DeleteError) {
		for _, obj := range objects {
			deleteErrorList = append(deleteErrorList, DeleteError{
				Code:    errorCodes[ErrAccessDenied].Code,
				Message: errorCodes[ErrAccessDenied].Description,
				Key:     obj.ObjectName,
			})
		}

		return deleteErrorList
	}

	objects := []ObjectToDelete{}
	objects = append(objects, ObjectToDelete{
		ObjectV: ObjectV{
			ObjectName: "private/object",
		},
	})
	objects = append(objects, ObjectToDelete{
		ObjectV: ObjectV{
			ObjectName: "public/object",
		},
	})
	requestList := []DeleteObjectsRequest{
		{Quiet: false, Objects: getObjectToDeleteList(objectNames[:5])},
		{Quiet: true, Objects: getObjectToDeleteList(objectNames[5:])},
		{Quiet: false, Objects: objects},
	}

	// generate multi objects delete response.
	successRequest0 := encodeResponse(requestList[0])

	deletedObjects := make([]DeletedObject, len(requestList[0].Objects))
	for i := range requestList[0].Objects {
		var vid string
		if isDirObject(requestList[0].Objects[i].ObjectName) {
			vid = ""
		}
		deletedObjects[i] = DeletedObject{
			ObjectName: requestList[0].Objects[i].ObjectName,
			VersionID:  vid,
		}
	}

	successResponse0 := generateMultiDeleteResponse(requestList[0].Quiet, deletedObjects, nil)
	encodedSuccessResponse0 := encodeResponse(successResponse0)

	successRequest1 := encodeResponse(requestList[1])

	deletedObjects = make([]DeletedObject, len(requestList[1].Objects))
	for i := range requestList[1].Objects {
		var vid string
		if isDirObject(requestList[0].Objects[i].ObjectName) {
			vid = ""
		}
		deletedObjects[i] = DeletedObject{
			ObjectName: requestList[1].Objects[i].ObjectName,
			VersionID:  vid,
		}
	}

	successResponse1 := generateMultiDeleteResponse(requestList[1].Quiet, deletedObjects, nil)
	encodedSuccessResponse1 := encodeResponse(successResponse1)

	// generate multi objects delete response for errors.
	// errorRequest := encodeResponse(requestList[1])
	errorResponse := generateMultiDeleteResponse(requestList[1].Quiet, deletedObjects, nil)
	encodedErrorResponse := encodeResponse(errorResponse)

	anonRequest := encodeResponse(requestList[0])
	anonResponse := generateMultiDeleteResponse(requestList[0].Quiet, nil, getDeleteErrorList(requestList[0].Objects))
	encodedAnonResponse := encodeResponse(anonResponse)

	anonRequestWithPartialPublicAccess := encodeResponse(requestList[2])
	anonResponseWithPartialPublicAccess := generateMultiDeleteResponse(requestList[2].Quiet,
		[]DeletedObject{
			{ObjectName: "public/object"},
		},
		[]DeleteError{
			{
				Code:    errorCodes[ErrAccessDenied].Code,
				Message: errorCodes[ErrAccessDenied].Description,
				Key:     "private/object",
			},
		})
	encodedAnonResponseWithPartialPublicAccess := encodeResponse(anonResponseWithPartialPublicAccess)

	testCases := []struct {
		bucket             string
		objects            []byte
		accessKey          string
		secretKey          string
		expectedContent    []byte
		expectedRespStatus int
	}{
		// Test case - 0.
		// Delete objects with invalid access key.
		0: {
			bucket:             bucketName,
			objects:            successRequest0,
			accessKey:          "Invalid-AccessID",
			secretKey:          credentials.SecretKey,
			expectedContent:    nil,
			expectedRespStatus: http.StatusForbidden,
		},
		// Test case - 1.
		// Delete valid objects with quiet flag off.
		1: {
			bucket:             bucketName,
			objects:            successRequest0,
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			expectedContent:    encodedSuccessResponse0,
			expectedRespStatus: http.StatusOK,
		},
		// Test case - 2.
		// Delete deleted objects with quiet flag off.
		2: {
			bucket:             bucketName,
			objects:            successRequest0,
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			expectedContent:    encodedSuccessResponse0,
			expectedRespStatus: http.StatusOK,
		},
		// Test case - 3.
		// Delete valid objects with quiet flag on.
		3: {
			bucket:             bucketName,
			objects:            successRequest1,
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			expectedContent:    encodedSuccessResponse1,
			expectedRespStatus: http.StatusOK,
		},
		// Test case - 4.
		// Delete previously deleted objects.
		4: {
			bucket:             bucketName,
			objects:            successRequest1,
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			expectedContent:    encodedErrorResponse,
			expectedRespStatus: http.StatusOK,
		},
		// Test case - 5.
		// Anonymous user access denied response
		// Currently anonymous users cannot delete multiple objects in MinIO server
		5: {
			bucket:             bucketName,
			objects:            anonRequest,
			accessKey:          "",
			secretKey:          "",
			expectedContent:    encodedAnonResponse,
			expectedRespStatus: http.StatusOK,
		},
		// Test case - 6.
		// Anonymous user has access to some public folder, issue removing with
		// another private object as well
		6: {
			bucket:             bucketName,
			objects:            anonRequestWithPartialPublicAccess,
			accessKey:          "",
			secretKey:          "",
			expectedContent:    encodedAnonResponseWithPartialPublicAccess,
			expectedRespStatus: http.StatusOK,
		},
		// Test case - 7.
		// Bucket does not exist.
		7: {
			bucket:             "unknown-bucket-name",
			objects:            successRequest0,
			accessKey:          credentials.AccessKey,
			secretKey:          credentials.SecretKey,
			expectedRespStatus: http.StatusNotFound,
		},
	}

	for i, testCase := range testCases {
		var req *http.Request
		var actualContent []byte

		body := bytes.NewReader(testCase.objects)
		// Generate a signed or anonymous request based on the testCase
		if testCase.accessKey != "" {
			req, err = newTestSignedRequestV4(http.MethodPost, getDeleteMultipleObjectsURL("", testCase.bucket),
				int64(len(testCase.objects)), body, testCase.accessKey, testCase.secretKey, nil)
		} else {
			req, err = newTestRequest(http.MethodPost, getDeleteMultipleObjectsURL("", testCase.bucket),
				int64(len(testCase.objects)), body)
		}
		if err != nil {
			t.Fatalf("Failed to create HTTP request for DeleteMultipleObjects: <ERROR> %v", err)
		}

		rec := httptest.NewRecorder()

		// Since `apiRouter` satisfies `http.Handler` it has a ServeHTTP to execute the logic of the handler.
		// Call the ServeHTTP to executes the registered handler.
		apiRouter.ServeHTTP(rec, req)
		// Assert the response code with the expected status.
		if rec.Code != testCase.expectedRespStatus {
			t.Errorf("Test %d: MinIO %s: Expected the response status to be `%d`, but instead found `%d`", i, instanceType, testCase.expectedRespStatus, rec.Code)
		}

		if testCase.expectedRespStatus == http.StatusForbidden && body.Len() != len(testCase.objects) {
			t.Errorf("Test %d: read the object list before authenticating the request", i)
		}

		// read the response body.
		actualContent, err = io.ReadAll(rec.Body)
		if err != nil {
			t.Fatalf("Test %d : MinIO %s: Failed parsing response body: <ERROR> %v", i, instanceType, err)
		}

		// Verify whether the bucket obtained object is same as the one created.
		if testCase.expectedContent != nil && !bytes.Equal(testCase.expectedContent, actualContent) {
			t.Log(string(testCase.expectedContent), string(actualContent))
			t.Errorf("Test %d : MinIO %s: Object content differs from expected value.", i, instanceType)
		}
	}

	// HTTP request to test the case of `objectLayer` being set to `nil`.
	// There is no need to use an existing bucket or valid input for creating the request,
	// since the `objectLayer==nil`  check is performed before any other checks inside the handlers.
	// The only aim is to generate an HTTP request in a way that the relevant/registered end point is evoked/called.
	// Indicating that all parts are uploaded and initiating completeMultipartUpload.
	nilBucket := "dummy-bucket"
	nilObject := ""

	nilReq, err := newTestSignedRequestV4(http.MethodPost, getDeleteMultipleObjectsURL("", nilBucket), 0, nil, "", "", nil)
	if err != nil {
		t.Errorf("MinIO %s: Failed to create HTTP request for testing the response when object Layer is set to `nil`.", instanceType)
	}
	// execute the object layer set to `nil` test.
	// `ExecObjectLayerAPINilTest` manages the operation.
	ExecObjectLayerAPINilTest(t, nilBucket, nilObject, instanceType, apiRouter, nilReq)
}

func TestAPIDeleteMultipleObjectsVersionIDNullCondition(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t:                 t,
		objAPITest:        testAPIDeleteMultipleObjectsVersionIDNullCondition,
		endpoints:         []string{"DeleteMultipleObjects", "PutBucketPolicy"},
		makeBucketOptions: MakeBucketOptions{VersioningEnabled: true},
	})
}

func testAPIDeleteMultipleObjectsVersionIDNullCondition(obj ObjectLayer, instanceType, bucketName string, apiRouter http.Handler,
	credentials auth.Credentials, t *testing.T,
) {
	versionIDs := make(map[string]string, 4)
	for _, objectName := range []string{
		"without-version-id-before",
		"with-version-id",
		"without-version-id-after",
		"with-null-version-id",
	} {
		data := []byte(objectName)
		info, err := obj.PutObject(t.Context(), bucketName, objectName,
			mustGetPutObjReader(t, bytes.NewReader(data), int64(len(data)), "", ""), ObjectOptions{Versioned: true})
		if err != nil {
			t.Fatalf("%s: put %q: %v", instanceType, objectName, err)
		}
		if info.VersionID == "" {
			t.Fatalf("%s: put %q did not create a version ID", instanceType, objectName)
		}
		versionIDs[objectName] = info.VersionID
	}

	policyBytes := fmt.Appendf(nil, `{
		"Version":"2012-10-17",
		"Statement":[
			{
				"Effect":"Allow",
				"Principal":"*",
				"Action":"s3:DeleteObject",
				"Resource":"arn:aws:s3:::%s/*",
				"Condition":{"Null":{"s3:versionid":"true"}}
			},
			{
				"Effect":"Allow",
				"Principal":"*",
				"Action":"s3:DeleteObjectVersion",
				"Resource":"arn:aws:s3:::%s/*",
				"Condition":{"StringEquals":{"s3:versionid":"%s"}}
			}
		]
	}`, bucketName, bucketName, versionIDs["with-version-id"])
	policyReq, err := newTestSignedRequestV4(http.MethodPut, getPutPolicyURL("", bucketName), int64(len(policyBytes)),
		bytes.NewReader(policyBytes), credentials.AccessKey, credentials.SecretKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	policyRec := httptest.NewRecorder()
	apiRouter.ServeHTTP(policyRec, policyReq)
	if policyRec.Code != http.StatusNoContent {
		t.Fatalf("%s: put policy returned %d: %s", instanceType, policyRec.Code, policyRec.Body.String())
	}

	deleteBody := encodeResponse(DeleteObjectsRequest{Objects: []ObjectToDelete{
		{ObjectV: ObjectV{ObjectName: "without-version-id-before"}},
		{ObjectV: ObjectV{ObjectName: "with-version-id", VersionID: versionIDs["with-version-id"]}},
		{ObjectV: ObjectV{ObjectName: "without-version-id-after"}},
		{ObjectV: ObjectV{ObjectName: "with-null-version-id", VersionID: nullVersionID}},
	}})
	// A query-level versionId is not the version of every XML entry. Each
	// object's optional VersionId remains the effective authorization value.
	deleteURL := getDeleteMultipleObjectsURL("", bucketName) + "&versionId=query-level-decoy"
	deleteReq, err := newTestRequest(http.MethodPost, deleteURL,
		int64(len(deleteBody)), bytes.NewReader(deleteBody))
	if err != nil {
		t.Fatal(err)
	}
	deleteRec := httptest.NewRecorder()
	apiRouter.ServeHTTP(deleteRec, deleteReq)
	if deleteRec.Code != http.StatusOK {
		t.Fatalf("%s: delete returned %d: %s", instanceType, deleteRec.Code, deleteRec.Body.String())
	}

	var response DeleteObjectsResponse
	if err = xml.Unmarshal(deleteRec.Body.Bytes(), &response); err != nil {
		t.Fatalf("%s: decode response: %v: %s", instanceType, err, deleteRec.Body.String())
	}
	deleted := make(map[string]DeletedObject, len(response.DeletedObjects))
	for _, object := range response.DeletedObjects {
		deleted[object.ObjectName] = object
	}
	for _, objectName := range []string{"without-version-id-before", "without-version-id-after"} {
		object, ok := deleted[objectName]
		if !ok || !object.DeleteMarker || object.DeleteMarkerVersionID == "" {
			t.Errorf("%s: %q was not a successful delete-marker creation: %+v", instanceType, objectName, response.DeletedObjects)
		}
	}
	if object, ok := deleted["with-version-id"]; !ok || object.VersionID != versionIDs["with-version-id"] {
		t.Errorf("%s: matching explicit version was not deleted: %+v", instanceType, response.DeletedObjects)
	}
	if len(deleted) != 3 {
		t.Errorf("%s: unexpected deleted objects: %+v", instanceType, response.DeletedObjects)
	}
	errorsByKey := make(map[string]DeleteError, len(response.Errors))
	for _, deleteErr := range response.Errors {
		errorsByKey[deleteErr.Key] = deleteErr
	}
	for objectName, versionID := range map[string]string{"with-null-version-id": nullVersionID} {
		deleteErr, ok := errorsByKey[objectName]
		if !ok || deleteErr.VersionID != versionID || deleteErr.Code != errorCodes[ErrAccessDenied].Code {
			t.Errorf("%s: %q did not return AccessDenied for version %q: %+v", instanceType, objectName, versionID, response.Errors)
		}
	}
	if len(errorsByKey) != 1 {
		t.Errorf("%s: unexpected delete errors: %+v", instanceType, response.Errors)
	}

	// A simple delete adds a marker and keeps the old version. The null-version
	// delete remains denied because its per-entry condition does not match.
	for _, objectName := range []string{"without-version-id-before", "without-version-id-after", "with-null-version-id"} {
		versionID := versionIDs[objectName]
		if _, err = obj.GetObjectInfo(t.Context(), bucketName, objectName, ObjectOptions{VersionID: versionID}); err != nil {
			t.Errorf("%s: version %s of %q was not preserved: %v", instanceType, versionID, objectName, err)
		}
	}
	for _, objectName := range []string{"without-version-id-before", "without-version-id-after"} {
		if _, err = obj.GetObjectInfo(t.Context(), bucketName, objectName, ObjectOptions{}); !isErrObjectNotFound(err) {
			t.Errorf("%s: simple delete of %q did not hide the latest object behind a delete marker: %v", instanceType, objectName, err)
		}
	}
	if _, err = obj.GetObjectInfo(t.Context(), bucketName, "with-version-id", ObjectOptions{VersionID: versionIDs["with-version-id"]}); !isErrVersionNotFound(err) && !isErrObjectNotFound(err) {
		t.Errorf("%s: matching explicit version still exists: %v", instanceType, err)
	}
	for _, objectName := range []string{"with-null-version-id"} {
		if info, err := obj.GetObjectInfo(t.Context(), bucketName, objectName, ObjectOptions{}); err != nil {
			t.Errorf("%s: denied version delete removed latest %q: %v", instanceType, objectName, err)
		} else if info.VersionID != versionIDs[objectName] {
			t.Errorf("%s: latest version of %q changed from %s to %s", instanceType, objectName, versionIDs[objectName], info.VersionID)
		}
	}
}
