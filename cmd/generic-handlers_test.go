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
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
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
		{"/bucket?list-type=2", "continuation-token", false},
		{"/bucket?versions", "version-id-marker", false},
		{"/bucket?uploads", "key-marker", false},
		{"/bucket?policy", "prefix", false},
		{"/bucket/object", "prefix", false},
	} {
		r := httptest.NewRequest(http.MethodGet, tc.path, nil)
		var match mux.RouteMatch
		if !router.Match(r, &match) || listComparisonParam(match.Route, tc.param) != tc.want {
			t.Errorf("route %q parameter %q: want comparison=%v", tc.path, tc.param, tc.want)
		}
	}
	for key, want := range map[string]string{".": "", "d/.": "d/", "d/..": "d/", "d/..hidden": "d/", "d/..hidden/": "d/..hidden/"} {
		if invalidListBound(key) || impossibleListPrefix(key) || baseDirFromPrefix(key) != want {
			t.Errorf("comparison %q: want base %q", key, want)
		}
	}
}

func TestDottedListBoundsHTTP(t *testing.T) {
	z, bucket, router := nullQuorumBackend(t)
	names := []string{"d/..hidden", "d/.hidden", "d/regular"}
	for _, name := range names {
		nullQuorumPut(t, z, bucket, name, nil, ObjectOptions{})
	}
	for _, tc := range []struct {
		query string
		want  []string
	}{
		{"prefix=d/.", names[:2]},
		{"list-type=2&prefix=d/..", names[:1]},
		{"marker=d/.", names},
		{"list-type=2&start-after=d/.hidden", names[2:]},
		{"versions&key-marker=d/.hidden", names[2:]},
		{"prefix=d/.&marker=c", names[:2]},
		{"prefix=d/.&marker=z", nil},
		{"prefix=d//", nil},
	} {
		target := makeTestTargetURL("", bucket, "", nil) + "?" + tc.query
		rec := nullQuorumRequest(t, router, http.MethodGet, target)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: HTTP %d: %s", tc.query, rec.Code, rec.Body)
		}
		var result struct {
			Contents []string `xml:"Contents>Key"`
			Versions []string `xml:"Version>Key"`
		}
		if err := xml.Unmarshal(rec.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if keys := slices.Concat(result.Contents, result.Versions); !slices.Equal(keys, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.query, keys, tc.want)
		}
	}
	missing := makeTestTargetURL("", "missing-bucket", "", nil) + "?prefix=d//"
	if rec := nullQuorumRequest(t, router, http.MethodGet, missing); rec.Code != http.StatusNotFound {
		t.Errorf("missing bucket with empty result: HTTP %d", rec.Code)
	}
}

func TestLiteralStartAfter(t *testing.T) {
	z, bucket, _ := nullQuorumBackend(t)
	key := (listPathOptions{}).encodeMarker("page")
	for _, k := range []string{"page", "page-a", key, "page~"} {
		nullQuorumPut(t, z, bucket, k, nil, ObjectOptions{})
	}
	page, err := z.ListObjectsV2(t.Context(), bucket, "", "", "", 5, false, key)
	if err != nil || len(page.Objects) != 1 || page.Objects[0].Name != "page~" {
		t.Fatalf("literal StartAfter: %+v %v", page, err)
	}
	opt := listPathOptions{ID: mustGetUUID(), pool: 3, set: 4}
	decoded := listPathOptions{Marker: opt.encodeMarker("d/.hidden")}
	decoded.parseMarker()
	if decoded.Marker != "d/.hidden" || decoded.ID != opt.ID || decoded.pool != opt.pool || decoded.set != opt.set {
		t.Fatalf("encoded cache marker: %+v", decoded)
	}
}
