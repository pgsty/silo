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
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/minio/mux"

	"github.com/minio/minio/internal/crypto"
	"github.com/minio/minio/internal/grid"
	xhttp "github.com/minio/minio/internal/http"
)

// Tests request guess function for net/rpc requests.
func TestGuessIsRPC(t *testing.T) {
	if guessIsRPCReq(nil) {
		t.Fatal("Unexpected return for nil request")
	}

	u, err := url.Parse("http://localhost:9000/minio/lock")
	if err != nil {
		t.Fatal(err)
	}

	r := &http.Request{
		Proto:  "HTTP/1.0",
		Method: http.MethodPost,
		URL:    u,
	}
	if !guessIsRPCReq(r) {
		t.Fatal("Test shouldn't fail for a possible net/rpc request.")
	}
	r = &http.Request{
		Proto:  "HTTP/1.1",
		Method: http.MethodGet,
		URL:    u,
	}
	if !guessIsRPCReq(r) {
		t.Fatal("Test shouldn't fail for a possible net/rpc request.")
	}
	r = &http.Request{
		Proto:  "HTTP/1.1",
		Method: http.MethodGet,
		URL:    &url.URL{Path: grid.RoutePath},
	}
	if !guessIsRPCReq(r) {
		t.Fatal("Grid RPC path not detected")
	}
	r = &http.Request{
		Proto:  "HTTP/1.1",
		Method: http.MethodGet,
		URL:    &url.URL{Path: grid.RouteLockPath},
	}
	if !guessIsRPCReq(r) {
		t.Fatal("Grid RPC path not detected")
	}
}

var isHTTPHeaderSizeTooLargeTests = []struct {
	header     http.Header
	shouldFail bool
}{
	{header: generateHeader(0, 0), shouldFail: false},
	{header: generateHeader(1024, 0), shouldFail: false},
	{header: generateHeader(2048, 0), shouldFail: false},
	{header: generateHeader(8*1024+1, 0), shouldFail: true},
	{header: generateHeader(0, 1024), shouldFail: false},
	{header: generateHeader(0, 2048), shouldFail: true},
	{header: generateHeader(0, 2048+1), shouldFail: true},
}

func generateHeader(size, usersize int) http.Header {
	header := http.Header{}
	for i := range size {
		header.Set(strconv.Itoa(i), "")
	}
	userlength := 0
	for i := 0; userlength < usersize; i++ {
		userlength += len(userMetadataKeyPrefixes[0] + strconv.Itoa(i))
		header.Set(userMetadataKeyPrefixes[0]+strconv.Itoa(i), "")
	}
	return header
}

func TestIsHTTPHeaderSizeTooLarge(t *testing.T) {
	for i, test := range isHTTPHeaderSizeTooLargeTests {
		if res := isHTTPHeaderSizeTooLarge(test.header); res != test.shouldFail {
			t.Errorf("Test %d: Expected %v got %v", i, res, test.shouldFail)
		}
	}
}

func TestRequestLimitMiddlewareFormSize(t *testing.T) {
	const prefix = "value="
	body := prefix + strings.Repeat("a", stsRequestBodyLimit+1-len(prefix))
	serve := func(method string, size int64, check func(*http.Request)) {
		t.Helper()
		// Use a stream with no declared length for both forms and uploads.
		req := httptest.NewRequest(method, "/?q=ok", io.LimitReader(strings.NewReader(body), size))
		req.Header.Set(xhttp.ContentType, "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h := setRequestLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			check(r)
			w.WriteHeader(http.StatusNoContent)
		}))
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("middleware returned HTTP %d", rec.Code)
		}
	}

	serve(http.MethodPost, stsRequestBodyLimit, func(r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatalf("form at limit: %v", err)
		}
		if r.Form.Get("q") != "ok" || r.Form.Get("value") != body[len(prefix):stsRequestBodyLimit] {
			t.Error("form at limit did not preserve query and body values")
		}
	})
	serve(http.MethodPost, stsRequestBodyLimit+1, func(r *http.Request) {
		if err := r.ParseForm(); err == nil || len(r.PostForm) != 0 {
			t.Error("expected an oversized form to fail without returning body values")
		}
	})
	serve(http.MethodPut, stsRequestBodyLimit+1, func(r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil || n != stsRequestBodyLimit+1 {
			t.Errorf("streamed upload: read %d bytes, err = %v", n, err)
		}
	})
}

var containsReservedMetadataTests = []struct {
	header     http.Header
	shouldFail bool
}{
	{
		header: http.Header{"X-Minio-Key": []string{"value"}},
	},
	{
		header:     http.Header{crypto.MetaIV: []string{"iv"}},
		shouldFail: false,
	},
	{
		header:     http.Header{crypto.MetaAlgorithm: []string{crypto.InsecureSealAlgorithm}},
		shouldFail: false,
	},
	{
		header:     http.Header{crypto.MetaSealedKeySSEC: []string{"mac"}},
		shouldFail: false,
	},
	{
		header:     http.Header{ReservedMetadataPrefix + "Key": []string{"value"}},
		shouldFail: true,
	},
}

func TestContainsReservedMetadata(t *testing.T) {
	for _, test := range containsReservedMetadataTests {
		t.Run("", func(t *testing.T) {
			contains := containsReservedMetadata(test.header)
			if contains && !test.shouldFail {
				t.Errorf("contains reserved header but should not fail")
			} else if !contains && test.shouldFail {
				t.Errorf("does not contain reserved header but failed")
			}
		})
	}
}

var sseTLSHandlerTests = []struct {
	URL               *url.URL
	Header            http.Header
	IsTLS, ShouldFail bool
}{
	{URL: &url.URL{}, Header: http.Header{}, IsTLS: false, ShouldFail: false},                                                                  // 0
	{URL: &url.URL{}, Header: http.Header{xhttp.AmzServerSideEncryptionCustomerAlgorithm: []string{"AES256"}}, IsTLS: false, ShouldFail: true}, // 1
	{URL: &url.URL{}, Header: http.Header{xhttp.AmzServerSideEncryptionCustomerAlgorithm: []string{"AES256"}}, IsTLS: true, ShouldFail: false}, // 2
	{URL: &url.URL{}, Header: http.Header{xhttp.AmzServerSideEncryptionCustomerKey: []string{""}}, IsTLS: true, ShouldFail: false},             // 3
	{URL: &url.URL{}, Header: http.Header{xhttp.AmzServerSideEncryptionCopyCustomerAlgorithm: []string{""}}, IsTLS: false, ShouldFail: true},   // 4
}

func TestSSETLSHandler(t *testing.T) {
	defer func(isSSL bool) { globalIsTLS = isSSL }(globalIsTLS) // reset globalIsTLS after test

	var okHandler http.HandlerFunc = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}
	for i, test := range sseTLSHandlerTests {
		globalIsTLS = test.IsTLS

		w := httptest.NewRecorder()
		r := new(http.Request)
		r.Header = test.Header
		r.URL = test.URL

		h := setRequestValidityMiddleware(okHandler)
		h.ServeHTTP(w, r)

		switch {
		case test.ShouldFail && w.Code == http.StatusOK:
			t.Errorf("Test %d: should fail but status code is HTTP %d", i, w.Code)
		case !test.ShouldFail && w.Code != http.StatusOK:
			t.Errorf("Test %d: should not fail but status code is HTTP %d and not 200 OK", i, w.Code)
		}
	}
}

func TestRequestObjectNames(t *testing.T) {
	saved := globalDomainNames
	globalDomainNames = []string{"s3.example.org"}
	t.Cleanup(func() { globalDomainNames = saved })

	h := setRequestValidityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, tc := range []struct {
		target string
		want   APIErrorCode
	}{
		{"/photos/album/", ErrNone},
		{"/photos/album" + globalDirSuffix + ".txt", ErrNone},
		{"/photos/album" + globalDirSuffixWithSlash, ErrNone},
		{"/photos?prefix=album" + globalDirSuffix, ErrNone},
		{minioReservedBucketPath + "/storage/" + globalDirSuffix, ErrNone},
		{"/invalid_bucket/album" + globalDirSuffix, ErrInvalidBucketName},
		{"/photos/album" + globalDirSuffix, ErrInvalidObjectName},
		{"/photos/album" + globalDirSuffixWithSlash + "image.jpg", ErrInvalidObjectName},
		{"https://photos.s3.example.org/album" + globalDirSuffix, ErrInvalidObjectName},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.target, nil)
		req.Form = req.URL.Query()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if tc.want == ErrNone {
			if rec.Code != http.StatusNoContent {
				t.Errorf("%s: expected request to pass, got %d", tc.target, rec.Code)
			}
			continue
		}
		want := errorCodes[tc.want]
		if rec.Code != want.HTTPStatusCode || apiErrorCode(t, rec) != want.Code {
			t.Errorf("%s: got %d %s, want %s", tc.target, rec.Code, rec.Body, want.Code)
		}
	}

	t.Run("HEAD", func(t *testing.T) {
		target := "/photos/album" + globalDirSuffix
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, target, nil))
		want := errorCodes[ErrInvalidObjectName]
		if rec.Code != want.HTTPStatusCode || rec.Body.Len() != 0 {
			t.Errorf("HEAD: got status %d and %d body bytes, want %d and no body", rec.Code, rec.Body.Len(), want.HTTPStatusCode)
		}
		if rec.Header().Get(xMinIOErrCodeHeader) != want.Code || rec.Header().Get(xMinIOErrDescHeader) != strconv.Quote(want.Description) {
			t.Errorf("HEAD: unexpected error headers: %v", rec.Header())
		}

		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, target+"/", nil))
		if rec.Code != http.StatusNoContent {
			t.Errorf("HEAD: expected directory request to pass, got %d", rec.Code)
		}
	})
}

func Benchmark_hasBadPathComponent(t *testing.B) {
	tests := []struct {
		name  string
		input string
		want  bool
	}{
		{name: "empty", input: "", want: false},
		{name: "backslashes", input: `\a\a\ \\  \\\\\\\`, want: false},
		{name: "long", input: strings.Repeat("a/", 2000), want: false},
		{name: "long-fail", input: strings.Repeat("a/", 2000) + "../..", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(b *testing.B) {
			b.SetBytes(int64(len(tt.input)))
			b.ReportAllocs()
			for b.Loop() {
				if got := hasBadPathComponent(tt.input); got != tt.want {
					t.Fatalf("hasBadPathComponent() = %v, want %v", got, tt.want)
				}
			}
		})
	}
}

func TestListComparisonParameters(t *testing.T) {
	router := mux.NewRouter()
	registerAPIRouter(router)
	for _, tc := range []struct {
		path, param string
		want        bool
	}{
		{"/bucket?prefix=d/.", "prefix", true},
		{"/bucket?marker=d/.", "marker", true},
		{"/bucket?list-type=2", "start-after", true},
		{"/bucket?versions", "key-marker", true},
		{"/bucket?list-type=2&metadata=true", "prefix", true},
		{"/bucket?versions&metadata=true", "key-marker", true},
		{"/bucket?list-type=2", "marker", false},
		{"/bucket?versions", "start-after", false},
		{"/bucket?list-type=2", "continuation-token", false},
		{"/bucket?versions", "version-id-marker", false},
		{"/bucket?uploads", "key-marker", false},
		{"/bucket?uploads", "prefix", false},
		{"/bucket?policy", "prefix", false},
		{"/bucket/object", "prefix", false},
	} {
		r := httptest.NewRequest(http.MethodGet, tc.path, nil)
		var match mux.RouteMatch
		if !router.Match(r, &match) || listComparisonParam(match.Route, tc.param) != tc.want {
			t.Errorf("route %q parameter %q: want comparison=%v", tc.path, tc.param, tc.want)
		}
	}
	for _, key := range []string{"d/\x00", "\xff", strings.Repeat("a", 32<<10+1)} {
		if !invalidListBound(key) {
			t.Errorf("accepted invalid list bound of length %d", len(key))
		}
	}
}
