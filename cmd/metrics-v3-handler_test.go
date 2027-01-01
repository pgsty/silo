// Copyright (c) 2027 Dwin Gharibi
//
// This file is part of Silo Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/minio/mux"
)

func scrapeBucketAPIMetrics(t *testing.T, server http.Handler, bucket string) string {
	t.Helper()
	path := string(bucketAPICollectorPath) + "/" + bucket
	req := httptest.NewRequest(http.MethodGet, minioReservedBucketPath+metricsV3Path+path, nil)
	req = mux.SetURLVars(req, map[string]string{"pathComps": path})
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("scrape of %s returned %d: %s", bucket, rec.Code, rec.Body)
	}
	return rec.Body.String()
}

func TestMetricsV3OverlappingBucketScrapes(t *testing.T) {
	buckets := make([]string, 4)
	for i := range buckets {
		buckets[i] = fmt.Sprintf("metrics-v3-%d-%s", i, getRandomBucketName())
		globalBucketConnStats.incS3InputBytes(buckets[i], int64(i+1))
		t.Cleanup(func() { globalBucketConnStats.delete(buckets[i]) })
	}
	check := func(t *testing.T, bucket, body string) {
		t.Helper()
		for _, other := range buckets {
			if got := strings.Contains(body, `bucket="`+other+`"`); got != (other == bucket) {
				t.Errorf("scrape of %s: metrics of %s present = %v", bucket, other, got)
			}
		}
	}

	t.Run("second scrape inside the first", func(t *testing.T) {
		var server *metricsV3Server
		var inner string
		nested := false
		server = newMetricsV3Server(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !nested {
					nested = true
					inner = scrapeBucketAPIMetrics(t, server, buckets[1])
				}
				next.ServeHTTP(w, r)
			})
		})
		check(t, buckets[0], scrapeBucketAPIMetrics(t, server, buckets[0]))
		check(t, buckets[1], inner)
	})

	t.Run("parallel scrapes", func(t *testing.T) {
		server := newMetricsV3Server(NoAuthMiddleware)
		var wg sync.WaitGroup
		for _, bucket := range buckets {
			wg.Go(func() {
				for range 50 {
					check(t, bucket, scrapeBucketAPIMetrics(t, server, bucket))
				}
			})
		}
		wg.Wait()
	})
}
