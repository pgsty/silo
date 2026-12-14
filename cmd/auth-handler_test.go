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
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/hash"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/minio/internal/logger"
	"github.com/minio/mux"
	"github.com/pgsty/silo-pkg/v3/policy"
)

type nullReader struct{}

func (r *nullReader) Read(b []byte) (int, error) {
	return len(b), nil
}

// Test get request auth type.
func TestGetRequestAuthType(t *testing.T) {
	type testCase struct {
		req   *http.Request
		authT authType
	}
	nopCloser := io.NopCloser(io.LimitReader(&nullReader{}, 1024))
	testCases := []testCase{
		// Test case - 1
		// Check for generic signature v4 header.
		{
			req: &http.Request{
				URL: &url.URL{
					Host:   "127.0.0.1:9000",
					Scheme: httpScheme,
					Path:   SlashSeparator,
				},
				Header: http.Header{
					"Authorization":        []string{"AWS4-HMAC-SHA256 <cred_string>"},
					"X-Amz-Content-Sha256": []string{streamingContentSHA256},
					"Content-Encoding":     []string{streamingContentEncoding},
				},
				Method: http.MethodPut,
				Body:   nopCloser,
			},
			authT: authTypeStreamingSigned,
		},
		// Test case - 2
		// Check for JWT header.
		{
			req: &http.Request{
				URL: &url.URL{
					Host:   "127.0.0.1:9000",
					Scheme: httpScheme,
					Path:   SlashSeparator,
				},
				Header: http.Header{
					"Authorization": []string{"Bearer 12313123"},
				},
			},
			authT: authTypeJWT,
		},
		// Test case - 3
		// Empty authorization header.
		{
			req: &http.Request{
				URL: &url.URL{
					Host:   "127.0.0.1:9000",
					Scheme: httpScheme,
					Path:   SlashSeparator,
				},
				Header: http.Header{
					"Authorization": []string{""},
				},
			},
			authT: authTypeUnknown,
		},
		// Test case - 4
		// Check for presigned.
		{
			req: &http.Request{
				URL: &url.URL{
					Host:     "127.0.0.1:9000",
					Scheme:   httpScheme,
					Path:     SlashSeparator,
					RawQuery: "X-Amz-Credential=EXAMPLEINVALIDEXAMPL%2Fs3%2F20160314%2Fus-east-1",
				},
			},
			authT: authTypePresigned,
		},
		// Test case - 5
		// Check for post policy.
		{
			req: &http.Request{
				URL: &url.URL{
					Host:   "127.0.0.1:9000",
					Scheme: httpScheme,
					Path:   SlashSeparator,
				},
				Header: http.Header{
					"Content-Type": []string{"multipart/form-data"},
				},
				Method: http.MethodPost,
				Body:   nopCloser,
			},
			authT: authTypePostPolicy,
		},
	}

	// .. Tests all request auth type.
	for i, testc := range testCases {
		authT := getRequestAuthType(testc.req)
		if authT != testc.authT {
			t.Errorf("Test %d: Expected %d, got %d", i+1, testc.authT, authT)
		}
	}
}

// Test all s3 supported auth types.
func TestS3SupportedAuthType(t *testing.T) {
	type testCase struct {
		authT authType
		pass  bool
	}
	// List of all valid and invalid test cases.
	testCases := []testCase{
		// Test 1 - supported s3 type anonymous.
		{
			authT: authTypeAnonymous,
			pass:  true,
		},
		// Test 2 - supported s3 type presigned.
		{
			authT: authTypePresigned,
			pass:  true,
		},
		// Test 3 - supported s3 type signed.
		{
			authT: authTypeSigned,
			pass:  true,
		},
		// Test 4 - supported s3 type with post policy.
		{
			authT: authTypePostPolicy,
			pass:  true,
		},
		// Test 5 - supported s3 type with streaming signed.
		{
			authT: authTypeStreamingSigned,
			pass:  true,
		},
		// Test 6 - supported s3 type with signature v2.
		{
			authT: authTypeSignedV2,
			pass:  true,
		},
		// Test 7 - supported s3 type with presign v2.
		{
			authT: authTypePresignedV2,
			pass:  true,
		},
		// Test 8 - JWT is not supported s3 type.
		{
			authT: authTypeJWT,
			pass:  false,
		},
		// Test 9 - unknown auth header is not supported s3 type.
		{
			authT: authTypeUnknown,
			pass:  false,
		},
		// Test 10 - some new auth type is not supported s3 type.
		{
			authT: authType(9),
			pass:  false,
		},
	}
	// Validate all the test cases.
	for i, tt := range testCases {
		ok := isSupportedS3AuthType(tt.authT)
		if ok != tt.pass {
			t.Errorf("Test %d:, Expected %t, got %t", i+1, tt.pass, ok)
		}
	}
}

func TestIsRequestPresignedSignatureV2(t *testing.T) {
	testCases := []struct {
		inputQueryKey   string
		inputQueryValue string
		expectedResult  bool
	}{
		// Test case - 1.
		// Test case with query key "AWSAccessKeyId" set.
		{"", "", false},
		// Test case - 2.
		{"AWSAccessKeyId", "", true},
		// Test case - 3.
		{"X-Amz-Content-Sha256", "", false},
	}

	for i, testCase := range testCases {
		// creating an input HTTP request.
		// Only the query parameters are relevant for this particular test.
		inputReq, err := http.NewRequest(http.MethodGet, "http://example.com", nil)
		if err != nil {
			t.Fatalf("Error initializing input HTTP request: %v", err)
		}
		q := inputReq.URL.Query()
		q.Add(testCase.inputQueryKey, testCase.inputQueryValue)
		inputReq.URL.RawQuery = q.Encode()
		inputReq.ParseForm()

		actualResult := isRequestPresignedSignatureV2(inputReq)
		if testCase.expectedResult != actualResult {
			t.Errorf("Test %d: Expected the result to `%v`, but instead got `%v`", i+1, testCase.expectedResult, actualResult)
		}
	}
}

// TestIsRequestPresignedSignatureV4 - Test validates the logic for presign signature version v4 detection.
func TestIsRequestPresignedSignatureV4(t *testing.T) {
	testCases := []struct {
		inputQueryKey   string
		inputQueryValue string
		expectedResult  bool
	}{
		// Test case - 1.
		// Test case with query key ""X-Amz-Credential" set.
		{"", "", false},
		// Test case - 2.
		{"X-Amz-Credential", "", true},
		// Test case - 3.
		{"X-Amz-Content-Sha256", "", false},
	}

	for i, testCase := range testCases {
		// creating an input HTTP request.
		// Only the query parameters are relevant for this particular test.
		inputReq, err := http.NewRequest(http.MethodGet, "http://example.com", nil)
		if err != nil {
			t.Fatalf("Error initializing input HTTP request: %v", err)
		}
		q := inputReq.URL.Query()
		q.Add(testCase.inputQueryKey, testCase.inputQueryValue)
		inputReq.URL.RawQuery = q.Encode()
		inputReq.ParseForm()

		actualResult := isRequestPresignedSignatureV4(inputReq)
		if testCase.expectedResult != actualResult {
			t.Errorf("Test %d: Expected the result to `%v`, but instead got `%v`", i+1, testCase.expectedResult, actualResult)
		}
	}
}

// Provides a fully populated http request instance, fails otherwise.
func mustNewRequest(method string, urlStr string, contentLength int64, body io.ReadSeeker, t *testing.T) *http.Request {
	req, err := newTestRequest(method, urlStr, contentLength, body)
	if err != nil {
		t.Fatalf("Unable to initialize new http request %s", err)
	}
	return req
}

// This is similar to mustNewRequest but additionally the request
// is signed with AWS Signature V4, fails if not able to do so.
func mustNewSignedRequest(method string, urlStr string, contentLength int64, body io.ReadSeeker, t *testing.T) *http.Request {
	req := mustNewRequest(method, urlStr, contentLength, body, t)
	cred := globalActiveCred
	if err := signRequestV4(req, cred.AccessKey, cred.SecretKey); err != nil {
		t.Fatalf("Unable to initialized new signed http request %s", err)
	}
	return req
}

// This is similar to mustNewRequest but additionally the request
// is signed with AWS Signature V2, fails if not able to do so.
func mustNewSignedV2Request(method string, urlStr string, contentLength int64, body io.ReadSeeker, t *testing.T) *http.Request {
	req := mustNewRequest(method, urlStr, contentLength, body, t)
	cred := globalActiveCred
	if err := signRequestV2(req, cred.AccessKey, cred.SecretKey); err != nil {
		t.Fatalf("Unable to initialized new signed http request %s", err)
	}
	return req
}

// This is similar to mustNewRequest but additionally the request
// is presigned with AWS Signature V2, fails if not able to do so.
func mustNewPresignedV2Request(method string, urlStr string, contentLength int64, body io.ReadSeeker, t *testing.T) *http.Request {
	req := mustNewRequest(method, urlStr, contentLength, body, t)
	cred := globalActiveCred
	if err := preSignV2(req, cred.AccessKey, cred.SecretKey, time.Now().Add(10*time.Minute).Unix()); err != nil {
		t.Fatalf("Unable to initialized new signed http request %s", err)
	}
	return req
}

// This is similar to mustNewRequest but additionally the request
// is presigned with AWS Signature V4, fails if not able to do so.
func mustNewPresignedRequest(method string, urlStr string, contentLength int64, body io.ReadSeeker, t *testing.T) *http.Request {
	req := mustNewRequest(method, urlStr, contentLength, body, t)
	cred := globalActiveCred
	if err := preSignV4(req, cred.AccessKey, cred.SecretKey, time.Now().Add(10*time.Minute).Unix()); err != nil {
		t.Fatalf("Unable to initialized new signed http request %s", err)
	}
	return req
}

func mustNewSignedShortMD5Request(method string, urlStr string, contentLength int64, body io.ReadSeeker, t *testing.T) *http.Request {
	req := mustNewRequest(method, urlStr, contentLength, body, t)
	req.Header.Set("Content-Md5", "invalid-digest")
	cred := globalActiveCred
	if err := signRequestV4(req, cred.AccessKey, cred.SecretKey); err != nil {
		t.Fatalf("Unable to initialized new signed http request %s", err)
	}
	return req
}

func mustNewSignedEmptyMD5Request(method string, urlStr string, contentLength int64, body io.ReadSeeker, t *testing.T) *http.Request {
	req := mustNewRequest(method, urlStr, contentLength, body, t)
	req.Header.Set("Content-Md5", "")
	cred := globalActiveCred
	if err := signRequestV4(req, cred.AccessKey, cred.SecretKey); err != nil {
		t.Fatalf("Unable to initialized new signed http request %s", err)
	}
	return req
}

func mustNewSignedBadMD5Request(method string, urlStr string, contentLength int64,
	body io.ReadSeeker, t *testing.T,
) *http.Request {
	req := mustNewRequest(method, urlStr, contentLength, body, t)
	req.Header.Set("Content-Md5", "YWFhYWFhYWFhYWFhYWFhCg==")
	cred := globalActiveCred
	if err := signRequestV4(req, cred.AccessKey, cred.SecretKey); err != nil {
		t.Fatalf("Unable to initialized new signed http request %s", err)
	}
	return req
}

// Tests is requested authenticated function, tests replies for s3 errors.
func TestIsReqAuthenticated(t *testing.T) {
	ctx, cancel := context.WithCancel(GlobalContext)
	defer cancel()

	objLayer, fsDir, err := prepareFS(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(fsDir)
	if err = newTestConfig(globalMinioDefaultRegion, objLayer); err != nil {
		t.Fatalf("unable initialize config file, %s", err)
	}

	initAllSubsystems(ctx)

	initConfigSubsystem(ctx, objLayer)

	creds, err := auth.CreateCredentials("myuser", "mypassword")
	if err != nil {
		t.Fatalf("unable create credential, %s", err)
	}

	globalActiveCred = creds

	globalIAMSys.Init(ctx, objLayer, globalEtcdClient, 2*time.Second)

	// List of test cases for validating http request authentication.
	testCases := []struct {
		req     *http.Request
		s3Error APIErrorCode
	}{
		// When request is unsigned, access denied is returned.
		{mustNewRequest(http.MethodGet, "http://127.0.0.1:9000", 0, nil, t), ErrAccessDenied},
		// Empty Content-Md5 header.
		{mustNewSignedEmptyMD5Request(http.MethodPut, "http://127.0.0.1:9000/", 5, bytes.NewReader([]byte("hello")), t), ErrInvalidDigest},
		// Short Content-Md5 header.
		{mustNewSignedShortMD5Request(http.MethodPut, "http://127.0.0.1:9000/", 5, bytes.NewReader([]byte("hello")), t), ErrInvalidDigest},
		// When request is properly signed, but has bad Content-MD5 header.
		{mustNewSignedBadMD5Request(http.MethodPut, "http://127.0.0.1:9000/", 5, bytes.NewReader([]byte("hello")), t), ErrBadDigest},
		// When request is properly signed, error is none.
		{mustNewSignedRequest(http.MethodGet, "http://127.0.0.1:9000", 0, nil, t), ErrNone},
	}

	// Validates all testcases.
	for i, testCase := range testCases {
		s3Error := isReqAuthenticated(ctx, testCase.req, globalSite.Region(), serviceS3)
		if s3Error != testCase.s3Error {
			if _, err := io.ReadAll(testCase.req.Body); toAPIErrorCode(ctx, err) != testCase.s3Error {
				t.Fatalf("Test %d: Unexpected S3 error: want %d - got %d (got after reading request %s)", i, testCase.s3Error, s3Error, toAPIError(ctx, err).Code)
			}
		}
	}
}

func TestAuthenticatedRequestBody(t *testing.T) {
	setupSignatureBoundaryTest(t)
	data := []byte("document")
	for _, tc := range []struct {
		name   string
		signer signerType
	}{
		{"V2", signerV2},
		{"V4", signerV4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := bytes.NewReader(data)
			r, err := newTestSignedRequest(http.MethodPut, getPutPolicyURL("", "bucket"), src.Size(), src,
				globalActiveCred.AccessKey, globalActiveCred.SecretKey, tc.signer)
			if err != nil {
				t.Fatal(err)
			}
			r.RequestURI = r.URL.RequestURI()
			ctx := newContext(r, httptest.NewRecorder(), "PutBucketPolicy")
			if code := authenticateRequest(ctx, r, policy.PutBucketPolicyAction); code != ErrNone {
				t.Fatal(niceError(code))
			}
			if n, err := r.Body.Read(nil); n != 0 || err != nil {
				t.Fatalf("empty read = %d, %v", n, err)
			}
			if src.Len() != len(data) {
				t.Fatal("authentication or a zero-length read consumed the request body")
			}

			var first [1]byte
			if n, err := r.Body.Read(first[:]); err != nil || n != 1 || first[0] != data[0] {
				t.Fatalf("first read = %d, %q, %v", n, first, err)
			}
			if src.Len() != 0 {
				t.Fatal("the first byte was returned before reading the full document")
			}
			// A second action check must preserve the current read position.
			if code := authenticateRequest(ctx, r, policy.PutBucketPolicyAction); code != ErrNone {
				t.Fatal(niceError(code))
			}
			rest, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(rest, data[1:]) {
				t.Fatalf("remaining body = %q, %v", rest, err)
			}
		})
	}
}

func TestCreateBucketVerifiedBodyLimit(t *testing.T) {
	setupSignatureBoundaryTest(t)
	document := []byte("<CreateBucketConfiguration><LocationConstraint>" + globalMinioDefaultRegion +
		"</LocationConstraint></CreateBucketConfiguration>")
	for _, tc := range []struct {
		name   string
		signer signerType
		length int64
		want   APIErrorCode
	}{
		{"V2", signerV2, int64(len(document)), ErrNone},
		{"V4", signerV4, int64(len(document)), ErrNone},
		{"V2 over limit", signerV2, maxLocationConstraintSize + 1, ErrEntityTooLarge},
		{"V4 over limit", signerV4, maxLocationConstraintSize + 1, ErrEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := bytes.NewReader(document)
			r, err := newTestSignedRequest(http.MethodPut, "/bucket", tc.length, src,
				globalActiveCred.AccessKey, globalActiveCred.SecretKey, tc.signer)
			if err != nil {
				t.Fatal(err)
			}
			r.RequestURI = r.URL.RequestURI()
			ctx := newContext(r, httptest.NewRecorder(), "PutBucket")
			if code := authenticateRequest(ctx, r, policy.CreateBucketAction); code != tc.want {
				t.Fatalf("got %v, want %v", niceError(code), niceError(tc.want))
			}
			if tc.want != ErrNone {
				if src.Len() != len(document) {
					t.Fatal("read a location constraint with an oversized declared length")
				}
				return
			}
			// The handler parses the same verified document again after authorization.
			if region, code := parseLocationConstraint(r); code != ErrNone || region != globalMinioDefaultRegion {
				t.Fatalf("location constraint = %q, %v", region, niceError(code))
			}
		})
	}
}

func TestRequestBodyDigests(t *testing.T) {
	data := []byte("document")
	other := []byte("other")
	for _, tc := range []struct {
		name    string
		md5     string
		sha     string
		wrapped bool
		want    APIErrorCode
	}{
		{"both", getMD5HashBase64(data), getSHA256Hash(data), false, ErrNone},
		{"MD5", getMD5HashBase64(other), "", false, ErrBadDigest},
		{"SHA256", getMD5HashBase64(data), getSHA256Hash(other), false, ErrContentSHA256Mismatch},
		{"both over hash reader", getMD5HashBase64(data), getSHA256Hash(data), true, ErrNone},
		{"MD5 over hash reader", getMD5HashBase64(other), "", true, ErrBadDigest},
		{"SHA256 over hash reader", getMD5HashBase64(data), getSHA256Hash(other), true, ErrContentSHA256Mismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newRequest := func() *http.Request {
				t.Helper()
				r := httptest.NewRequest(http.MethodPut, "/", bytes.NewReader(data))
				if tc.wrapped {
					inner, err := hash.NewReader(t.Context(), r.Body, -1, "", "", -1)
					if err != nil {
						t.Fatal(err)
					}
					r.Body = inner
				}
				r.Header.Set(xhttp.ContentMD5, tc.md5)
				if tc.sha != "" {
					r.Header.Set(xhttp.AmzContentSha256, tc.sha)
				}
				if code := prepareRequestBody(t.Context(), r, tc.sha != ""); code != ErrNone {
					t.Fatal(niceError(code))
				}
				return r
			}

			r := newRequest()
			if tc.want == ErrNone {
				got, err := io.ReadAll(io.LimitReader(r.Body, r.ContentLength))
				if err != nil || !bytes.Equal(got, data) {
					t.Fatalf("document = %q, %v", got, err)
				}
			} else {
				var buf [1]byte
				for range 2 {
					n, err := r.Body.Read(buf[:])
					if n != 0 || toAPIErrorCode(t.Context(), err) != tc.want {
						t.Fatalf("read = %d, %v, want 0, %v", n, err, tc.want)
					}
				}
			}

			// Archive readers consume the whole body, independent of the document limit.
			r = newRequest()
			setVerifiedBodyLimit(r, 1)
			got, err := io.ReadAll(requestBodyStream(r))
			if toAPIErrorCode(t.Context(), err) != tc.want || (err == nil && !bytes.Equal(got, data)) {
				t.Fatalf("full stream = %q, %v, want %v", got, err, tc.want)
			}
		})
	}

	r := httptest.NewRequest(http.MethodPut, "/", bytes.NewReader(data))
	original := r.Body
	if code := prepareRequestBody(t.Context(), r, false); code != ErrNone || r.Body != original {
		t.Fatalf("expected an unbuffered body without digests, got %T, %v", r.Body, code)
	}

	r.Header.Set(xhttp.AmzContentSha256, "invalid-hex")
	if code := prepareRequestBody(t.Context(), r, true); code != ErrContentSHA256Mismatch {
		t.Fatalf("invalid SHA-256 encoding returned %v", niceError(code))
	}
}

func TestVerifiedRequestBodyLimits(t *testing.T) {
	data := []byte("1234")
	for _, tc := range []struct {
		name  string
		size  int64
		limit int64
		want  APIErrorCode
		body  string
	}{
		{"exact", 4, 4, ErrNone, "1234"},
		{"unknown exact", -1, 4, ErrNone, "1234"},
		{"declared over limit", 4, 3, ErrEntityTooLarge, ""},
		{"unknown over limit", -1, 3, ErrEntityTooLarge, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := bytes.NewReader(data)
			body := &verifiedRequestBody{src: src, size: tc.size, limit: tc.limit}
			got, err := io.ReadAll(body)
			if toAPIErrorCode(t.Context(), err) != tc.want || string(got) != tc.body {
				t.Fatalf("read = %q, %v, want %q, %v", got, err, tc.body, tc.want)
			}
			if tc.size > tc.limit && src.Len() != len(data) {
				t.Fatal("read a body already known to exceed the limit")
			}
		})
	}

	src := io.MultiReader(bytes.NewReader(data), iotest.ErrReader(io.ErrUnexpectedEOF))
	body := &verifiedRequestBody{src: src, size: -1, limit: 4}
	if got, err := io.ReadAll(body); len(got) != 0 || err != io.ErrUnexpectedEOF {
		t.Fatalf("incomplete read = %q, %v", got, err)
	}
}

func TestCheckAdminRequestAuthType(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	objLayer, fsDir, err := prepareFS(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(fsDir)

	if err = newTestConfig(globalMinioDefaultRegion, objLayer); err != nil {
		t.Fatalf("unable initialize config file, %s", err)
	}

	creds, err := auth.CreateCredentials("myuser", "mypassword")
	if err != nil {
		t.Fatalf("unable create credential, %s", err)
	}

	globalActiveCred = creds
	testCases := []struct {
		Request *http.Request
		ErrCode APIErrorCode
	}{
		{Request: mustNewRequest(http.MethodGet, "http://127.0.0.1:9000", 0, nil, t), ErrCode: ErrAccessDenied},
		{Request: mustNewSignedRequest(http.MethodGet, "http://127.0.0.1:9000", 0, nil, t), ErrCode: ErrNone},
		{Request: mustNewSignedV2Request(http.MethodGet, "http://127.0.0.1:9000", 0, nil, t), ErrCode: ErrAccessDenied},
		{Request: mustNewPresignedV2Request(http.MethodGet, "http://127.0.0.1:9000", 0, nil, t), ErrCode: ErrAccessDenied},
		{Request: mustNewPresignedRequest(http.MethodGet, "http://127.0.0.1:9000", 0, nil, t), ErrCode: ErrAccessDenied},
	}
	for i, testCase := range testCases {
		if _, s3Error := checkAdminRequestAuth(ctx, testCase.Request, policy.AllAdminActions, globalSite.Region()); s3Error != testCase.ErrCode {
			t.Errorf("Test %d: Unexpected s3error returned wanted %d, got %d", i, testCase.ErrCode, s3Error)
		}
	}
}

func TestValidateAdminSignature(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	objLayer, fsDir, err := prepareFS(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(fsDir)

	if err = newTestConfig(globalMinioDefaultRegion, objLayer); err != nil {
		t.Fatalf("unable initialize config file, %s", err)
	}

	initAllSubsystems(ctx)

	initConfigSubsystem(ctx, objLayer)

	creds, err := auth.CreateCredentials("admin", "mypassword")
	if err != nil {
		t.Fatalf("unable create credential, %s", err)
	}
	globalActiveCred = creds

	globalIAMSys.Init(ctx, objLayer, globalEtcdClient, 2*time.Second)

	testCases := []struct {
		AccessKey string
		SecretKey string
		ErrCode   APIErrorCode
	}{
		{"", "", ErrInvalidAccessKeyID},
		{"admin", "", ErrSignatureDoesNotMatch},
		{"admin", "wrongpassword", ErrSignatureDoesNotMatch},
		{"wronguser", "mypassword", ErrInvalidAccessKeyID},
		{"", "mypassword", ErrInvalidAccessKeyID},
		{"admin", "mypassword", ErrNone},
	}

	for i, testCase := range testCases {
		req := mustNewRequest(http.MethodGet, "http://localhost:9000/", 0, nil, t)
		if err := signRequestV4(req, testCase.AccessKey, testCase.SecretKey); err != nil {
			t.Fatalf("Unable to initialized new signed http request %s", err)
		}
		_, _, s3Error := validateAdminSignature(ctx, req, globalMinioDefaultRegion)
		if s3Error != testCase.ErrCode {
			t.Errorf("Test %d: Unexpected s3error returned wanted %d, got %d", i+1, testCase.ErrCode, s3Error)
		}
	}
}

func TestObjectRequestListBucketConditions(t *testing.T) {
	ctx, _ := iamAdminFixture(t)
	// Each list field independently permits a listing when present. A
	// separate grant exercises a condition shared with object requests.
	const grants = `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Resource":"arn:aws:s3:::catalog","Action":"s3:ListBucket",
		 "Condition":{"Null":{"s3:prefix":"false"}}},
		{"Effect":"Allow","Resource":"arn:aws:s3:::catalog","Action":"s3:ListBucket",
		 "Condition":{"Null":{"s3:delimiter":"false"}}},
		{"Effect":"Allow","Resource":"arn:aws:s3:::catalog","Action":"s3:ListBucket",
		 "Condition":{"Null":{"s3:max-keys":"false"}}},
		{"Effect":"Allow","Resource":"arn:aws:s3:::catalog","Action":"s3:ListBucket",
		 "Condition":{"StringEquals":{"aws:UserAgent":"catalog-reader"}}}
	]}`
	user := createTestPolicyUser(t, grants)
	doc := strings.ReplaceAll(grants, `"Effect":`, `"Principal":"*","Effect":`)
	meta := newBucketMetadata("catalog")
	bp, err := policy.ParseBucketPolicyConfig(strings.NewReader(doc), meta.Name)
	mustIAM(t, err)
	meta.policyConfig = bp
	globalBucketMetadataSys.Set(meta.Name, meta)

	for name, cred := range map[string]auth.Credentials{"iam": user, "anonymous": auth.AnonymousCredentials} {
		t.Run(name, func(t *testing.T) {
			objectCtx := logger.SetReqInfo(ctx, &logger.ReqInfo{Cred: cred, BucketName: meta.Name, ObjectName: "item"})
			listCtx := logger.SetReqInfo(ctx, &logger.ReqInfo{Cred: cred, BucketName: meta.Name})
			for key, value := range map[string]string{"prefix": "daily/", "delimiter": "/", "max-keys": "25"} {
				query := url.Values{key: {value}}.Encode()
				list := httptest.NewRequest(http.MethodGet, "/catalog?"+query, nil)
				if got := authorizeRequest(listCtx, list, policy.ListBucketAction); got != ErrNone {
					t.Errorf("listing with %s: got %v, want allowed", key, got)
				}
				req := httptest.NewRequest(http.MethodGet, "/catalog/item?"+query, nil)
				if got := authorizeBucketRequest(objectCtx, req, policy.ListBucketAction); got != ErrAccessDenied {
					t.Errorf("bucket check for object with %s: got %v, want access denied", key, got)
				}
				if req.Form.Get(key) != value {
					t.Errorf("bucket check changed request field %s", key)
				}
				req.Header.Set("User-Agent", "catalog-reader")
				if got := authorizeBucketRequest(objectCtx, req, policy.ListBucketAction); got != ErrNone {
					t.Errorf("bucket check with matching user agent: got %v, want allowed", got)
				}
			}
		})
	}
}

func TestListBucketVersionsAuthorization(t *testing.T) {
	ctx, _ := iamAdminFixture(t)
	const grants = `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Resource":"arn:aws:s3:::catalog","Action":"s3:ListBucket",
		 "Condition":{"StringEquals":{"s3:prefix":["current/","archive/"]}}},
		{"Effect":"Deny","Resource":"arn:aws:s3:::catalog","Action":"s3:ListBucketVersions",
		 "Condition":{"StringEquals":{"s3:prefix":"archive/"}}},
		{"Effect":"Allow","Resource":"arn:aws:s3:::catalog","Action":"s3:ListBucketVersions",
		 "Condition":{"StringEquals":{"s3:prefix":"history/"}}}
	]}`
	user := createTestPolicyUser(t, grants)
	// Apply the same statements to anonymous callers through the bucket policy.
	doc := strings.ReplaceAll(grants, `"Effect":`, `"Principal":"*","Effect":`)
	meta := newBucketMetadata("catalog")
	bp, err := policy.ParseBucketPolicyConfig(strings.NewReader(doc), meta.Name)
	mustIAM(t, err)
	meta.policyConfig = bp
	globalBucketMetadataSys.Set(meta.Name, meta)

	check := func(t *testing.T, cred auth.Credentials, action policy.Action, prefix string, want APIErrorCode) {
		t.Helper()
		// The explicit authorization target takes precedence over the request's object.
		reqCtx := logger.SetReqInfo(ctx, &logger.ReqInfo{Cred: cred, BucketName: "other", ObjectName: "item"})
		req := httptest.NewRequest(http.MethodGet, "/catalog?prefix="+url.QueryEscape(prefix), nil)
		if got := authorizeTargetWithTags(reqCtx, req, action, meta.Name, "", "", "", nil); got != want {
			t.Errorf("%s prefix=%q: got %v, want %v", action, prefix, got, want)
		}
	}
	for name, cred := range map[string]auth.Credentials{"iam": user, "anonymous": auth.AnonymousCredentials} {
		t.Run(name, func(t *testing.T) {
			check(t, cred, policy.ListBucketVersionsAction, "current/", ErrNone)
			check(t, cred, policy.ListBucketVersionsAction, "archive/", ErrAccessDenied)
			check(t, cred, policy.ListBucketAction, "archive/", ErrNone)
			check(t, cred, policy.ListBucketVersionsAction, "history/", ErrNone)
			check(t, cred, policy.ListBucketVersionsAction, "other/", ErrAccessDenied)
		})
	}

	t.Run("plugin", func(t *testing.T) {
		startRecordingAuthzPlugin(t, func(args policy.Args) bool { return args.Action != policy.ListBucketAction })
		check(t, user, policy.ListBucketVersionsAction, "archive/", ErrNone)
		check(t, auth.AnonymousCredentials, policy.ListBucketVersionsAction, "archive/", ErrAccessDenied)
	})
}

func TestCopyObjectLockVersionPolicy(t *testing.T) {
	ctx, _ := iamAdminFixture(t)
	const grants = `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Resource":"arn:aws:s3:::catalog/*",
		 "Action":["s3:PutObjectRetention","s3:PutObjectLegalHold"],
		 "Condition":{"Null":{"s3:versionid":"true"}}}
	]}`
	user := createTestPolicyUser(t, grants)
	meta := newBucketMetadata("catalog")
	doc := strings.ReplaceAll(grants, `"Effect":`, `"Principal":"*","Effect":`)
	bp, err := policy.ParseBucketPolicyConfig(strings.NewReader(doc), meta.Name)
	mustIAM(t, err)
	meta.policyConfig = bp
	globalBucketMetadataSys.Set(meta.Name, meta)

	r := httptest.NewRequest(http.MethodPut, "/catalog/copy", nil)
	r.Header.Set(xhttp.AmzCopySource, "/catalog/source?versionId=7f4b6b5f-bf25-4e98-95df-90cba8070dd8")
	r.Header.Set(xhttp.AmzObjectLockLegalHold, "ON")
	r.Header.Set(xhttp.AmzObjectLockMode, "GOVERNANCE")
	r.Header.Set(xhttp.AmzObjectLockRetainUntilDate, UTCNow().Add(24*time.Hour).Format(time.RFC3339))
	_, vid := parseCopySource(r)
	_, r = withCopySourceVersion(ctx, r, vid)

	// A new destination has no named version. A replica may specify one.
	for name, cred := range map[string]auth.Credentials{"iam": user, "anonymous": auth.AnonymousCredentials} {
		t.Run(name, func(t *testing.T) {
			for _, tc := range []struct {
				version string
				want    APIErrorCode
			}{
				{"", ErrNone},
				{"  ", ErrNone},
				{nullVersionID, ErrAccessDenied},
				{"8cde5204-d3f4-4db5-80d8-ebe0f9be39e8", ErrAccessDenied},
			} {
				req := r.Clone(r.Context())
				if tc.version != "" {
					req.URL.RawQuery = url.Values{xhttp.VersionID: {tc.version}}.Encode()
				}
				req.Form = req.URL.Query()
				for _, action := range []policy.Action{policy.PutObjectRetentionAction, policy.PutObjectLegalHoldAction} {
					if got := isPutActionAllowedWithCred(meta.Name, "copy", req, action, nil, cred, false); got != tc.want {
						t.Errorf("%s version=%q: got %v, want %v", action, tc.version, got, tc.want)
					}
				}
			}
		})
	}
}

func TestObjectConditionsPerEvaluation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, cred := range []auth.Credentials{auth.AnonymousCredentials, {AccessKey: "reader"}} {
			query := url.Values{"prefix": {"docs/"}, xhttp.VersionID: {"requested"}}
			if cred.AccessKey != "" {
				query.Set(xhttp.AmzCredential, cred.AccessKey)
				query.Set(xhttp.AmzDate, UTCNow().Format(iso8601Format))
			}
			r := httptest.NewRequest(http.MethodGet, "/bucket?"+query.Encode(), nil)
			r.Form = r.URL.Query()
			r.Header.Set(xhttp.AmzObjectTagging, "team=docs")
			ctx := withObjectConditions(t.Context(), r)

			var prefix *string
			for i, tc := range []struct {
				action        policy.Action
				version, tags string
			}{
				{policy.DeleteObjectVersionAction, "v1", ""},
				{policy.DeleteObjectAction, "", ""},
				{policy.BypassGovernanceRetentionAction, nullVersionID, ""},
				{policy.GetObjectVersionAction, "v2", "team=docs&stage=ready"},
				{policy.GetObjectTaggingAction, "v2", "team=docs&stage=ready"},
				{policy.GetObjectAction, "", "stage=draft"},
				{policy.GetObjectTaggingAction, "", ""},
			} {
				got := buildAuthConditionValues(ctx, r, tc.action, tc.version, "", cred, tc.tags, nil)
				want := buildAuthConditionValues(t.Context(), r.Clone(t.Context()), tc.action, tc.version, "", cred, tc.tags, nil)
				if !maps.EqualFunc(got, want, slices.Equal[[]string]) {
					t.Fatalf("%s version=%q tags=%q: got %v, want %v", tc.action, tc.version, tc.tags, got, want)
				}
				if cred.AccessKey != "" && !slices.Equal(got["signatureAge"], []string{strconv.Itoa(i * 1000)}) {
					t.Fatalf("signatureAge = %v, want %d ms", got["signatureAge"], i*1000)
				}
				// A fresh parse would allocate a new slice for the query field.
				if len(got["prefix"]) != 1 {
					t.Fatalf("prefix = %v, want one value", got["prefix"])
				}
				if prefix != nil && prefix != &got["prefix"][0] {
					t.Fatal("parsed the request again between object checks")
				}
				prefix = &got["prefix"][0]
				time.Sleep(time.Second)
			}
		}
	})
}

func TestObjectConditionsScope(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/bucket?versionId=requested", nil)
	r.Form = r.URL.Query()
	r.Header.Set(xhttp.AmzObjectTagging, "team=docs")
	ctx := withObjectConditions(t.Context(), r)
	cred := auth.Credentials{AccessKey: "reader"}
	check := func(values map[string][]string, key, want string) {
		t.Helper()
		if !slices.Equal(values[key], []string{want}) {
			t.Errorf("%s = %v, want %q", key, values[key], want)
		}
	}

	check(buildAuthConditionValues(ctx, r, policy.GetObjectAction, "v1", "west", auth.AnonymousCredentials, "", nil), "LocationConstraint", "west")
	check(buildAuthConditionValues(ctx, r, policy.GetObjectAction, "", "east", auth.AnonymousCredentials, "", nil), "LocationConstraint", "east")
	check(buildAuthConditionValues(ctx, r, policy.GetObjectAction, "", "east", cred, "", nil), "username", "reader")
	check(buildAuthConditionValues(ctx, r, policy.ListBucketAction, "", "east", cred, "", nil), "versionid", "requested")

	other := r.Clone(ctx)
	other.Header.Set(xhttp.AmzObjectTagging, "team=ops")
	check(buildAuthConditionValues(ctx, other, policy.GetObjectAction, "", "east", cred, "", nil), "RequestObjectTag/team", "ops")
	override := "team=design"
	check(buildAuthConditionValues(ctx, r, policy.PutObjectTaggingAction, "", "east", cred, "", &override), "RequestObjectTag/team", "design")
	check(buildAuthConditionValues(ctx, r, policy.GetObjectAction, "", "east", cred, "", nil), "RequestObjectTag/team", "docs")
}

func TestStreamCredential(t *testing.T) {
	ctx, sys, _ := prepareIAMRevisionFixture(t)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	user := iamAdminUser(ctx, t, sys, "stream-reader", "consoleAdmin")
	if !adminStreamAllowed(req, user, policy.TraceAdminAction) {
		t.Fatal("active reader lost access")
	}

	_, err := sys.SetUserStatus(ctx, user.AccessKey, madmin.AccountDisabled)
	mustIAM(t, err)
	if adminStreamAllowed(req, user, policy.TraceAdminAction) {
		t.Fatal("disabled reader retained access")
	}
	_, err = sys.SetUserStatus(ctx, user.AccessKey, madmin.AccountEnabled)
	mustIAM(t, err)
	mustIAM(t, sys.SetUserSecretKey(ctx, user.AccessKey, "new-stream-reader-secret"))
	if _, _, code := streamCredential(req, user); code != ErrSignatureDoesNotMatch {
		t.Fatalf("old signing key returned %v", code)
	}
	user.SecretKey = "new-stream-reader-secret"
	if !adminStreamAllowed(req, user, policy.TraceAdminAction) {
		t.Fatal("current signing key rejected")
	}

	// Service account policy edits refresh the stored claims while the
	// signing key remains valid for actions still granted.
	svc := iamAdminServiceAccount(ctx, t, sys, user.AccessKey, "stream-service", "")
	if !adminStreamAllowed(req, svc, policy.TraceAdminAction) {
		t.Fatal("inherited permission rejected")
	}
	sp, err := policy.ParseConfig(strings.NewReader(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"admin:ServerInfo"}]}`))
	mustIAM(t, err)
	_, err = sys.UpdateServiceAccount(ctx, svc.AccessKey, updateServiceAccountOpts{sessionPolicy: sp})
	mustIAM(t, err)
	if adminStreamAllowed(req, svc, policy.TraceAdminAction) || !adminStreamAllowed(req, svc, policy.ServerInfoAdminAction) {
		t.Fatal("stream did not use the current service account policy")
	}
}

// The synctest clock starts at midnight UTC on 2000-01-01. Allow each
// stream to run through one full second, then end its grant at the next tick.
func TestStreamPolicyWindow(t *testing.T) {
	ctx, _ := iamAdminFixture(t)
	const window = `"Condition":{"DateLessThan":{"aws:CurrentTime":"2000-01-01T00:00:02Z"}}`
	const bucketGrant = `"Action":"s3:ListenBucketNotification","Resource":"arn:aws:s3:::photos"`
	const events = "?events=s3:ObjectCreated:*&ping=30"
	mustIAM(t, newObjectLayerFn().MakeBucket(ctx, "photos", MakeBucketOptions{}))
	meta := newBucketMetadata("photos")
	doc := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*",` + bucketGrant + `,` + window + `}]}`
	bp, err := policy.ParseBucketPolicyConfig(strings.NewReader(doc), meta.Name)
	mustIAM(t, err)
	meta.policyConfig = bp
	globalBucketMetadataSys.Set(meta.Name, meta)

	admin := adminAPIHandlers{}
	listen := objectAPIHandlers{ObjectAPI: newObjectLayerFn}.ListenNotificationHandler
	for _, tc := range []struct {
		name, path, grant, bucket string
		handler                   http.HandlerFunc
	}{
		{"trace", "/trace?s3=true", `"Action":"admin:ServerTrace"`, "", admin.TraceHandler},
		{"console", "/log", `"Action":"admin:ConsoleLog"`, "", admin.ConsoleLogHandler},
		{"metrics", fmt.Sprintf("/metrics?types=%d&n=4", madmin.MetricsScanner), `"Action":"admin:ServerInfo"`, "", admin.MetricsHandler},
		{"server", "/" + events, `"Action":"s3:ListenNotification","Resource":"arn:aws:s3:::*"`, "", listen},
		{"bucket", "/photos" + events, bucketGrant, "photos", listen},
		{"anonymous", "/photos" + events, "", "photos", listen},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cred auth.Credentials
			if tc.grant != "" {
				cred = createTestPolicyUser(t, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow",`+tc.grant+`,`+window+`}]}`)
			}
			synctest.Test(t, func(t *testing.T) {
				req, err := newTestSignedRequestV4(http.MethodGet, "http://localhost"+tc.path, 0, nil, cred.AccessKey, cred.SecretKey, nil)
				mustIAM(t, err)
				mustIAM(t, req.ParseForm())
				if tc.bucket != "" {
					req = mux.SetURLVars(req, map[string]string{"bucket": tc.bucket})
				}
				if req.Form.Has("events") {
					req.Header.Set(mirrorListenHeader, mirrorListenReady)
				}
				rec := httptest.NewRecorder()
				ctx, cancel := context.WithTimeout(newContext(req, rec, tc.name), 5*time.Second)
				defer cancel()
				if tc.name == "console" {
					// Avoid registering a process-wide log target for this test.
					mustIAM(t, globalConsoleSys.pubsub.Subscribe(madmin.LogMaskAll, nil, ctx.Done(), nil))
				}
				start := time.Now()
				tc.handler(rec, req.WithContext(ctx))
				if rec.Code != http.StatusOK || !rec.Flushed {
					t.Fatalf("stream did not open: %d %q", rec.Code, rec.Body.String())
				}
				if elapsed := time.Since(start); elapsed != 2*time.Second {
					t.Fatalf("stream ended after %v, want 2s", elapsed)
				}
				if tc.name == "metrics" && strings.Count(rec.Body.String(), "\n") != 2 {
					t.Fatalf("expected two samples: %s", rec.Body.String())
				}
				if req.Form.Has("events") && rec.Body.String() != peerListenHeartbeat {
					t.Fatalf("unexpected listener response: %q", rec.Body.String())
				}
			})
		})
	}
}
