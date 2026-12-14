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
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	xhttp "github.com/minio/minio/internal/http"
)

func TestHTTPStatsCounterSnapshots(t *testing.T) {
	// Exercise the counters as fields of another struct, including on 32-bit builds.
	var stats struct {
		_    uint32
		conn connStats
		http HTTPStats
	}
	const bytes = 1<<32 + 7
	stats.conn.incS3InputBytes(bytes)
	stats.conn.incS3OutputBytes(3)
	stats.conn.incInternodeInputBytes(5)
	stats.conn.incInternodeOutputBytes(9)
	want := serverConnStats{internodeInputBytes: 5, internodeOutputBytes: 9, s3InputBytes: bytes, s3OutputBytes: 3}
	if got := stats.conn.toServerConnStats(); got != want {
		t.Fatalf("connection counters: got %+v, want %+v", got, want)
	}

	stats.http.addRequestsInQueue(2)
	stats.http.incS3RequestsIncoming()
	first := stats.http.toServerHTTPStats(false)
	second := stats.http.toServerHTTPStats(false)
	if first.S3RequestsIncoming != 1 || second.S3RequestsIncoming != 0 || first.S3RequestsInQueue != 2 || second.S3RequestsInQueue != 2 {
		t.Fatalf("successive snapshots: incoming = %d, %d; queued = %d, %d",
			first.S3RequestsIncoming, second.S3RequestsIncoming, first.S3RequestsInQueue, second.S3RequestsInQueue)
	}
}

func TestRedactTraceQuery(t *testing.T) {
	testCases := []struct {
		query         string
		expectedQuery string
	}{
		{"", ""},
		{
			"?Action=AssumeRoleWithLDAPIdentity&LDAPUsername=myusername&LDAPPassword=can+youreadthis%3F&Version=2011-06-15",
			"?Action=AssumeRoleWithLDAPIdentity&LDAPUsername=myusername&LDAPPassword=*REDACTED*&Version=2011-06-15",
		},
		{
			"LDAPPassword=can+youreadthis%3F&Version=2011-06-15&?Action=AssumeRoleWithLDAPIdentity&LDAPUsername=myusername",
			"LDAPPassword=*REDACTED*&Version=2011-06-15&?Action=AssumeRoleWithLDAPIdentity&LDAPUsername=myusername",
		},
		{
			"?Action=AssumeRoleWithLDAPIdentity&LDAPUsername=myusername&Version=2011-06-15&LDAPPassword=can+youreadthis%3F",
			"?Action=AssumeRoleWithLDAPIdentity&LDAPUsername=myusername&Version=2011-06-15&LDAPPassword=*REDACTED*",
		},
		{
			"?x=y&a=b",
			"?x=y&a=b",
		},
		{
			"Token=first&WebIdentityToken=second&WebIdentityAccessToken=third&Token=",
			"Token=*REDACTED*&WebIdentityToken=*REDACTED*&WebIdentityAccessToken=*REDACTED*&Token=*REDACTED*",
		},
		{
			"X-Amz-Signature=a&Signature=b%3D&x-amz-security-token=c",
			"X-Amz-Signature=*REDACTED*&Signature=*REDACTED*&x-amz-security-token=*REDACTED*",
		},
		{
			"prefix=a+b%2Fc&flag&&LDAP%50assword=one&ldappassword=two&continuation-token=x%20y&",
			"prefix=a+b%2Fc&flag&&LDAP%50assword=*REDACTED*&ldappassword=*REDACTED*&continuation-token=x%20y&",
		},
		{
			"foo=Token=example&%zz=raw&%54oken=one=two&Token",
			"foo=Token=example&%zz=raw&%54oken=*REDACTED*&Token",
		},
		{
			"prefix=a%3Bb;LDAPPassword=example&Version=2011-06-15",
			"prefix=a%3Bb;LDAPPassword=*REDACTED*&Version=2011-06-15",
		},
		{
			";Token=one;;%54oken=two&flag;prefix=a%26b;Signature=three;",
			";Token=*REDACTED*&flag;prefix=a%26b;Signature=*REDACTED*",
		},
		{
			"LDAPPassword=first;second&Version=2011-06-15&Token=first%3Bsecond",
			"LDAPPassword=*REDACTED*&Version=2011-06-15&Token=*REDACTED*",
		},
		{
			"prefix=a%3Bb;flag&%54oken=one;two=three&flag=&partNumber=1",
			"prefix=a%3Bb;flag&%54oken=*REDACTED*&flag=&partNumber=1",
		},
	}
	for i, test := range testCases {
		gotQuery := redactTraceQuery(test.query)
		if gotQuery != test.expectedQuery {
			t.Fatalf("test %d: expected %s got %s", i+1, test.expectedQuery, gotQuery)
		}
	}
}

func recordHTTPTrace(t *testing.T, req *http.Request, handler http.Handler) (*httptest.ResponseRecorder, *madmin.TraceHTTPStats) {
	t.Helper()
	path := req.URL.Path
	traces := make(chan madmin.TraceInfo, 1)
	done := make(chan struct{})
	defer close(done)
	if err := globalTrace.Subscribe(madmin.TraceInternal, traces, done, func(tr madmin.TraceInfo) bool {
		return tr.Path == path
	}); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	httpTracerMiddleware(handler).ServeHTTP(rec, req)
	select {
	case tr := <-traces:
		return rec, tr.HTTP
	default:
		t.Fatal("request trace was not published")
		return nil, nil
	}
}

func TestHTTPTracerRequestHeaders(t *testing.T) {
	const query = "prefix=a%2Fb&X-Amz-Signature=example"
	req := httptest.NewRequest(http.MethodGet, "/trace-headers?"+query, nil)
	req.Header[xhttp.Authorization] = []string{"Bearer first", "AWS4-HMAC-SHA256 example", "bEaReR second", "AWS example", "Other example"}
	sensitive := []string{
		xhttp.AmzSecurityToken, xhttp.AmzServerSideEncryptionCustomerKey,
		xhttp.AmzServerSideEncryptionCopyCustomerKey, "Cookie", "cookie",
	}
	for _, key := range sensitive {
		req.Header[key] = []string{"first", "second"}
	}
	req.Header.Set("X-Test", "unchanged")
	original := req.Header.Clone()
	_, trace := recordHTTPTrace(t, req, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !reflect.DeepEqual(r.Header, original) || r.URL.RawQuery != query {
			t.Error("handler did not receive the original request")
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	headers := trace.ReqInfo.Headers
	want := []string{"Bearer **REDACTED**", "AWS4-HMAC-SHA256 **REDACTED**", "Bearer **REDACTED**", "AWS **REDACTED**", "**REDACTED**"}
	if got := headers.Values(xhttp.Authorization); !slices.Equal(got, want) {
		t.Errorf("traced authorization = %q, want %q", got, want)
	}
	for _, key := range sensitive {
		if !slices.Equal(headers[key], []string{"**REDACTED**", "**REDACTED**"}) {
			t.Errorf("expected two redacted values for %s", key)
		}
	}
	if headers.Get("X-Test") != "unchanged" {
		t.Error("trace changed an unrelated header")
	}
	if trace.ReqInfo.RawQuery != "prefix=a%2Fb&X-Amz-Signature=*REDACTED*" {
		t.Error("unexpected traced query")
	}
	if !reflect.DeepEqual(req.Header, original) || req.URL.RawQuery != query {
		t.Error("tracing modified the request")
	}
}

// TestHTTPStatsRaceCondition tests the race condition fix for HTTPStats.
// This test specifically addresses the race between:
// - Write operations via updateStats.
// - Read operations via toServerHTTPStats(false).
func TestRaulStatsRaceCondition(t *testing.T) {
	httpStats := newHTTPStats()
	// Simulate the concurrent scenario from the original race condition:
	// Multiple HTTP request handlers updating stats concurrently,
	// while background processes are reading the stats for persistence.
	const numWriters = 100 // Simulate many HTTP request handlers.
	const numReaders = 50  // Simulate background stats readers.
	const opsPerGoroutine = 100

	var wg sync.WaitGroup
	for i := range numWriters {
		wg.Add(1)
		go func(writerID int) {
			defer wg.Done()
			for j := 0; j < opsPerGoroutine; j++ {
				switch j % 4 {
				case 0:
					httpStats.updateStats("GetObject", &xhttp.ResponseRecorder{})
				case 1:
					httpStats.totalS3Requests.Inc("PutObject")
				case 2:
					httpStats.totalS3Errors.Inc("DeleteObject")
				case 3:
					httpStats.currentS3Requests.Inc("ListObjects")
				}
			}
		}(i)
	}

	for i := range numReaders {
		wg.Add(1)
		go func(readerID int) {
			defer wg.Done()
			for range opsPerGoroutine {
				_ = httpStats.toServerHTTPStats(false)
				_ = httpStats.totalS3Requests.Load(false)
				_ = httpStats.currentS3Requests.Load(false)
				time.Sleep(1 * time.Microsecond)
			}
		}(i)
	}
	wg.Wait()

	finalStats := httpStats.toServerHTTPStats(false)
	totalRequests := 0
	for _, v := range finalStats.TotalS3Requests.APIStats {
		totalRequests += v
	}
	if totalRequests == 0 {
		t.Error("Expected some total requests to be recorded, but got zero")
	}
	t.Logf("Total requests recorded: %d", totalRequests)
	t.Logf("Race condition test passed - no races detected")
}

// TestHTTPAPIStatsRaceCondition tests concurrent access to HTTPAPIStats specifically.
func TestRaulHTTPAPIStatsRaceCondition(t *testing.T) {
	stats := &HTTPAPIStats{}
	const numGoroutines = 50
	const opsPerGoroutine = 1000

	var wg sync.WaitGroup
	for i := range numGoroutines {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < opsPerGoroutine; j++ {
				stats.Inc("TestAPI")
			}
		}(i)
	}

	for i := range numGoroutines / 2 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for range opsPerGoroutine / 2 {
				_ = stats.Load(false)
			}
		}(i)
	}
	wg.Wait()

	finalStats := stats.Load(false)
	expected := numGoroutines * opsPerGoroutine
	actual := finalStats["TestAPI"]
	if actual != expected {
		t.Errorf("Race condition detected: expected %d, got %d (lost %d increments)",
			expected, actual, expected-actual)
	}
}

// TestBucketHTTPStatsRaceCondition tests concurrent access to bucket-level HTTP stats.
func TestRaulBucketHTTPStatsRaceCondition(t *testing.T) {
	bucketStats := newBucketHTTPStats()
	const numGoroutines = 50
	const opsPerGoroutine = 100

	var wg sync.WaitGroup
	for i := range numGoroutines {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			bucketName := "test-bucket"

			for range opsPerGoroutine {
				bucketStats.updateHTTPStats(bucketName, "GetObject", nil)
				recorder := &xhttp.ResponseRecorder{}
				bucketStats.updateHTTPStats(bucketName, "GetObject", recorder)
				_ = bucketStats.load(bucketName)
			}
		}(i)
	}
	wg.Wait()

	stats := bucketStats.load("test-bucket")
	if stats.totalS3Requests == nil {
		t.Error("Expected bucket stats to be initialized")
	}
	t.Logf("Bucket HTTP stats race test passed")
}
