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
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/minio/mux"

	xhttp "github.com/minio/minio/internal/http"
)

// Tests for 'func TestResourceListSorting(t *testing.T)'.
func TestResourceListSorting(t *testing.T) {
	sortedResourceList := make([]string, len(resourceList))
	copy(sortedResourceList, resourceList)
	sort.Strings(sortedResourceList)
	for i := range resourceList {
		if resourceList[i] != sortedResourceList[i] {
			t.Errorf("Expected resourceList[%d] = \"%s\", resourceList is not correctly sorted.", i, sortedResourceList[i])
			break
		}
	}
}

func TestV2RouterSubresources(t *testing.T) {
	router := mux.NewRouter()
	registerAPIRouter(router)
	var visited int
	err := router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		templates, err := route.GetQueriesTemplates()
		if err != nil {
			// A valid route without query matchers also returns an error here.
			return route.GetError()
		}
		visited += len(templates)
		for _, tmpl := range templates {
			key, _, _ := strings.Cut(tmpl, "=")
			want := "/bucket?" + key
			if key == "list-type" {
				want = "/bucket"
			}
			if got := canonicalizedResourceV2("/bucket", url.Values{key: {""}}); got != want {
				t.Errorf("route query %q: got %q, want %q", tmpl, got, want)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if visited == 0 {
		t.Fatal("no query templates found in the S3 router")
	}
}

func TestCanonicalizedResourceV2(t *testing.T) {
	const resource = "/bucket/month%20end"
	for _, tc := range []struct {
		rawQuery string
		want     string
	}{
		{"", resource},
		{"prefix=R%26D", resource},
		{"versionId=2&attributes", resource + "?attributes&versionId=2"},
		{"list-type=2&metadata=true&prefix=logs", resource + "?metadata=true"},
		{"versions&metadata=true", resource + "?metadata=true&versions"},
		{"versionId=2&restore=", resource + "?restore&versionId=2"},
		{"events=s3%3AObjectRemoved%3A%2A&prefix=logs&events=s3%3AObjectCreated%3A%2A", resource + "?events=s3:ObjectRemoved:*&events=s3:ObjectCreated:*"},
		{"uploads&acl=", resource + "?acl&uploads"},
		{"response-content-type=text%2Fplain%3B+charset%3Dutf-8", resource + "?response-content-type=text/plain; charset=utf-8"},
		{"versionId=a%2Bb%2526", resource + "?versionId=a+b%26"},
		{"versionId=z&partNumber=2&versionId=&versionId=a", resource + "?partNumber=2&versionId=z&versionId&versionId=a"},
	} {
		query, err := parseV2Query(tc.rawQuery)
		if err != nil {
			t.Errorf("parseV2Query(%q): %v", tc.rawQuery, err)
			continue
		}
		if got := canonicalizedResourceV2(resource, query); got != tc.want {
			t.Errorf("query %q: got %q, want %q", tc.rawQuery, got, tc.want)
		}
	}
}

func TestParseV2QueryInvalid(t *testing.T) {
	for _, rawQuery := range []string{
		"events=R%26D",
		"acl&prefix=%",
		"versionId=R%26D&versionId=final",
		"versionId=draft&versionId=R%26D",
	} {
		if query, err := parseV2Query(rawQuery); err == nil || query != nil {
			t.Errorf("parseV2Query(%q) = (%v, %v), want nil and an error", rawQuery, query, err)
		}
	}
}

func TestPresignedV2RequiresFirstValue(t *testing.T) {
	for _, key := range []string{"AWSAccessKeyId", "Expires", "Signature"} {
		query := url.Values{
			"AWSAccessKeyId": {"example"},
			"Expires":        {"60"},
			"Signature":      {"example"},
		}
		query[key] = []string{"", query.Get(key)}
		req := httptest.NewRequest(http.MethodGet, "/bucket/object?"+query.Encode(), nil)
		if got := doesPresignV2SignatureMatch(req); got != ErrInvalidQueryParams {
			t.Errorf("empty first %s: got %v, want %v", key, got, ErrInvalidQueryParams)
		}
	}
}

// Tests presigned v2 signature.
func TestDoesPresignedV2SignatureMatch(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	obj, fsDir, err := prepareFS(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(fsDir)
	if err = newTestConfig(globalMinioDefaultRegion, obj); err != nil {
		t.Fatal(err)
	}

	now := UTCNow()

	var (
		accessKey = globalActiveCred.AccessKey
		secretKey = globalActiveCred.SecretKey
	)
	testCases := []struct {
		queryParams map[string]string
		expected    APIErrorCode
	}{
		// (0) Should error without a set URL query.
		{
			expected: ErrInvalidQueryParams,
		},
		// (1) Should error on an invalid access key.
		{
			queryParams: map[string]string{
				"Expires":        "60",
				"Signature":      "badsignature",
				"AWSAccessKeyId": "Z7IXGOO6BZ0REAN1Q26I",
			},
			expected: ErrInvalidAccessKeyID,
		},
		// (2) Should error with malformed expires.
		{
			queryParams: map[string]string{
				"Expires":        "60s",
				"Signature":      "badsignature",
				"AWSAccessKeyId": accessKey,
			},
			expected: ErrMalformedExpires,
		},
		// (3) Should give an expired request if it has expired.
		{
			queryParams: map[string]string{
				"Expires":        "60",
				"Signature":      "badsignature",
				"AWSAccessKeyId": accessKey,
			},
			expected: ErrExpiredPresignRequest,
		},
		// (4) Should error when the signature does not match.
		{
			queryParams: map[string]string{
				"Expires":        fmt.Sprintf("%d", now.Unix()+60),
				"Signature":      "badsignature",
				"AWSAccessKeyId": accessKey,
			},
			expected: ErrSignatureDoesNotMatch,
		},
		// (5) Should error when the signature does not match.
		{
			queryParams: map[string]string{
				"Expires":        fmt.Sprintf("%d", now.Unix()+60),
				"Signature":      "zOM2YrY/yAQe15VWmT78OlBrK6g=",
				"AWSAccessKeyId": accessKey,
			},
			expected: ErrSignatureDoesNotMatch,
		},
		// (6) Should not error signature matches with extra query params.
		{
			queryParams: map[string]string{
				"response-content-disposition": "attachment; filename=\"4K%2d4M.txt\"",
			},
			expected: ErrNone,
		},
		// (7) Should not error signature matches with no special query params.
		{
			queryParams: map[string]string{},
			expected:    ErrNone,
		},
	}

	// Run each test case individually.
	for i, testCase := range testCases {
		// Turn the map[string]string into map[string][]string, because Go.
		query := url.Values{}
		for key, value := range testCase.queryParams {
			query.Set(key, value)
		}
		// Create a request to use.
		req, err := http.NewRequest(http.MethodGet, "http://host/a/b?"+query.Encode(), nil)
		if err != nil {
			t.Errorf("(%d) failed to create http.Request, got %v", i, err)
		}
		if testCase.expected != ErrNone {
			// Should be set since we are simulating a http server.
			req.RequestURI = req.URL.RequestURI()
			// Check if it matches!
			errCode := doesPresignV2SignatureMatch(req)
			if errCode != testCase.expected {
				t.Errorf("(%d) expected to get %s, instead got %s", i, niceError(testCase.expected), niceError(errCode))
			}
		} else {
			err = preSignV2(req, accessKey, secretKey, now.Unix()+60)
			if err != nil {
				t.Fatalf("(%d) failed to preSignV2 http request, got %v", i, err)
			}
			// Should be set since we are simulating a http server.
			req.RequestURI = req.URL.RequestURI()
			errCode := doesPresignV2SignatureMatch(req)
			if errCode != testCase.expected {
				t.Errorf("(%d) expected to get success, instead got %s", i, niceError(errCode))
			}
		}
	}
}

func signAndAuthenticateV2(t *testing.T, r *http.Request, presigned bool) APIErrorCode {
	t.Helper()
	cred := globalActiveCred
	var err error
	if presigned {
		err = preSignV2(r, cred.AccessKey, cred.SecretKey, 600)
	} else {
		err = signRequestV2(r, cred.AccessKey, cred.SecretKey)
	}
	if err != nil {
		t.Fatal(err)
	}
	r.RequestURI = r.URL.RequestURI()
	r.Form = r.URL.Query()
	return isReqAuthenticatedV2(r)
}

func TestV2SubresourceSignatures(t *testing.T) {
	setupSignatureBoundaryTest(t)
	cred := globalActiveCred
	now := UTCNow()
	for _, presigned := range []bool{false, true} {
		for _, query := range []string{"replication", "list-type=2&prefix=logs"} {
			r := httptest.NewRequest(http.MethodGet, "/bucket?"+query, nil)
			if got := signAndAuthenticateV2(t, r, presigned); got != ErrNone {
				t.Errorf("presigned=%t query=%q: got %s, want success", presigned, query, niceError(got))
			}
		}

		// Use literal canonical resources so the expected signatures are
		// independent of the server's resourceList in both modes.
		date := now.Format(http.TimeFormat)
		if presigned {
			date = fmt.Sprint(now.Unix() + 600)
		}
		for _, tc := range []struct {
			query, resource string
			want            APIErrorCode
		}{
			{"replication", "/bucket", ErrSignatureDoesNotMatch},
			{"events=s3:ObjectCreated:*", "/bucket?events=s3:ObjectCreated:*", ErrNone},
			{"events=s3:ObjectCreated:*", "/bucket?events=s3:ObjectRemoved:*", ErrSignatureDoesNotMatch},
		} {
			r := httptest.NewRequest(http.MethodGet, "/bucket?"+tc.query, nil)
			sig := calculateSignatureV2("GET\n\n\n"+date+"\n"+tc.resource, cred.SecretKey)
			if presigned {
				q := r.URL.Query()
				q.Set(xhttp.AmzAccessKeyID, cred.AccessKey)
				q.Set(xhttp.Expires, date)
				q.Set(xhttp.AmzSignatureV2, sig)
				r.URL.RawQuery = q.Encode()
				r.RequestURI = r.URL.RequestURI()
			} else {
				r.Header.Set(xhttp.Date, date)
				r.Header.Set(xhttp.Authorization, signV2Algorithm+" "+cred.AccessKey+":"+sig)
			}
			r.Form = r.URL.Query()
			if got := isReqAuthenticatedV2(r); got != tc.want {
				t.Errorf("presigned=%t query=%q resource=%q: got %s, want %s", presigned, tc.query, tc.resource, niceError(got), niceError(tc.want))
			}
		}
	}
}

func TestV2QueryMetadata(t *testing.T) {
	setupSignatureBoundaryTest(t)
	for _, presigned := range []bool{false, true} {
		for _, tc := range []struct {
			name   string
			key    string
			header []string
			query  []string
			want   APIErrorCode
		}{
			{"header only", xhttp.AmzMetaName, []string{"sample"}, nil, ErrNone},
			{"unrelated query", "prefix", nil, []string{"sample"}, ErrNone},
			{"matching content type", "content-type", []string{"text/plain"}, []string{"text/plain"}, ErrNone},
			{"matching metadata", "x-AmZ-MeTa-Name", []string{"one", "two"}, []string{"one", "two"}, ErrNone},
			{"matching storage class", xhttp.AmzStorageClass, []string{"STANDARD"}, []string{"STANDARD"}, ErrNone},
			{"matching tags", xhttp.AmzObjectTagging, []string{"team=docs"}, []string{"team=docs"}, ErrNone},
			{"metadata only in query", "X-Amz-Meta-Color", nil, []string{"blue"}, ErrSignatureDoesNotMatch},
			{"content type only in query", xhttp.ContentType, nil, []string{"text/plain"}, ErrSignatureDoesNotMatch},
			{"storage class only in query", xhttp.AmzStorageClass, nil, []string{"STANDARD"}, ErrSignatureDoesNotMatch},
			{"empty tags only in query", "x-amz-tagging", nil, []string{""}, ErrSignatureDoesNotMatch},
			{"different value", "x-AmZ-MeTa-Name", []string{"one"}, []string{"two"}, ErrSignatureDoesNotMatch},
			{"extra value", xhttp.AmzMetaName, []string{"one"}, []string{"one", "two"}, ErrSignatureDoesNotMatch},
			{"different order", xhttp.AmzMetaName, []string{"one", "two"}, []string{"two", "one"}, ErrSignatureDoesNotMatch},
		} {
			t.Run(fmt.Sprintf("presigned=%t/%s", presigned, tc.name), func(t *testing.T) {
				query := url.Values{tc.key: tc.query}
				r := httptest.NewRequest(http.MethodPut, "/bucket/object?"+query.Encode(), nil)
				for _, value := range tc.header {
					r.Header.Add(tc.key, value)
				}
				if got := signAndAuthenticateV2(t, r, presigned); got != tc.want {
					t.Fatalf("got %s, want %s", niceError(got), niceError(tc.want))
				}
			})
		}
	}
}

func TestV2SingleValueHeaders(t *testing.T) {
	setupSignatureBoundaryTest(t)
	for _, presigned := range []bool{false, true} {
		for _, tc := range []struct {
			name   string
			key    string
			values []string
			want   APIErrorCode
		}{
			{"copy source with comma", xhttp.AmzCopySource, []string{"/source/jan,feb"}, ErrNone},
			{"repeated copy source", xhttp.AmzCopySource, []string{"/source/jan", "/source/feb"}, ErrInvalidCopySource},
			{"prefix with comma", xhttp.MinIOSnowballPrefix, []string{"jan,feb"}, ErrNone},
			{"repeated prefix", xhttp.MinIOSnowballPrefix, []string{"jan", "feb"}, ErrInvalidRequest},
		} {
			t.Run(fmt.Sprintf("presigned=%t/%s", presigned, tc.name), func(t *testing.T) {
				r := httptest.NewRequest(http.MethodPut, "/bucket/object", nil)
				for _, value := range tc.values {
					r.Header.Add(tc.key, value)
				}
				if got := signAndAuthenticateV2(t, r, presigned); got != tc.want {
					t.Fatalf("got %s, want %s", niceError(got), niceError(tc.want))
				}
			})
		}
	}
}

func TestV2ForceDeleteHeader(t *testing.T) {
	setupSignatureBoundaryTest(t)
	for _, presigned := range []bool{false, true} {
		for _, tc := range []struct {
			name    string
			present bool
			value   string
			want    APIErrorCode
		}{
			{"ordinary", false, "", ErrNone},
			{"enabled", true, "true", ErrUnsignedHeaders},
			{"disabled", true, "false", ErrUnsignedHeaders},
			{"empty", true, "", ErrUnsignedHeaders},
		} {
			t.Run(fmt.Sprintf("presigned=%t/%s", presigned, tc.name), func(t *testing.T) {
				r := httptest.NewRequest(http.MethodDelete, "/bucket/object", nil)
				if tc.present {
					r.Header.Set(xhttp.MinIOForceDelete, tc.value)
				}
				if got := signAndAuthenticateV2(t, r, presigned); got != tc.want {
					t.Fatalf("got %s, want %s", niceError(got), niceError(tc.want))
				}
			})
		}
	}
}

// TestValidateV2AuthHeader - Tests validate the logic of V2 Authorization header validator.
func TestValidateV2AuthHeader(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	obj, fsDir, err := prepareFS(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(fsDir)
	if err = newTestConfig(globalMinioDefaultRegion, obj); err != nil {
		t.Fatal(err)
	}

	accessID := globalActiveCred.AccessKey
	testCases := []struct {
		authString    string
		expectedError APIErrorCode
	}{
		// Test case - 1.
		// Case with empty V2AuthString.
		{
			authString:    "",
			expectedError: ErrAuthHeaderEmpty,
		},
		// Test case - 2.
		// Test case with `signV2Algorithm` ("AWS") not being the prefix.
		{
			authString:    "NoV2Prefix",
			expectedError: ErrSignatureVersionNotSupported,
		},
		// Test case - 3.
		// Test case with missing parts in the Auth string.
		// below is the correct format of V2 Authorization header.
		// Authorization = "AWS" + " " + AWSAccessKeyId + ":" + Signature
		{
			authString:    signV2Algorithm,
			expectedError: ErrMissingFields,
		},
		// Test case - 4.
		// Test case with signature part missing.
		{
			authString:    fmt.Sprintf("%s %s", signV2Algorithm, accessID),
			expectedError: ErrMissingFields,
		},
		// Test case - 5.
		// Test case with wrong accessID.
		{
			authString:    fmt.Sprintf("%s %s:%s", signV2Algorithm, "InvalidAccessID", "signature"),
			expectedError: ErrInvalidAccessKeyID,
		},
		// Test case - 6.
		// Case with right accessID and format.
		{
			authString:    fmt.Sprintf("%s %s:%s", signV2Algorithm, accessID, "signature"),
			expectedError: ErrNone,
		},
	}

	for i, testCase := range testCases {
		t.Run(fmt.Sprintf("Case %d AuthStr \"%s\".", i+1, testCase.authString), func(t *testing.T) {
			req := &http.Request{
				Header: make(http.Header),
				URL:    &url.URL{},
			}
			req.Header.Set("Authorization", testCase.authString)
			_, actualErrCode := validateV2AuthHeader(req)

			if testCase.expectedError != actualErrCode {
				t.Errorf("Expected the error code to be %v, got %v.", testCase.expectedError, actualErrCode)
			}
		})
	}
}

func TestDoesPolicySignatureV2Match(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	obj, fsDir, err := prepareFS(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(fsDir)
	if err = newTestConfig(globalMinioDefaultRegion, obj); err != nil {
		t.Fatal(err)
	}

	creds := globalActiveCred
	policy := "policy"
	testCases := []struct {
		accessKey string
		policy    string
		signature string
		errCode   APIErrorCode
	}{
		{"invalidAccessKey", policy, calculateSignatureV2(policy, creds.SecretKey), ErrInvalidAccessKeyID},
		{creds.AccessKey, policy, calculateSignatureV2("random", creds.SecretKey), ErrSignatureDoesNotMatch},
		{creds.AccessKey, policy, calculateSignatureV2(policy, creds.SecretKey), ErrNone},
	}
	for i, test := range testCases {
		formValues := make(http.Header)
		formValues.Set("Awsaccesskeyid", test.accessKey)
		formValues.Set("Signature", test.signature)
		formValues.Set("Policy", test.policy)
		_, errCode := doesPolicySignatureV2Match(formValues)
		if errCode != test.errCode {
			t.Fatalf("(%d) expected to get %s, instead got %s", i+1, niceError(test.errCode), niceError(errCode))
		}
	}
}
