// Copyright (c) 2026 Dwin Gharibi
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
	"context"
	"testing"
	"time"

	"github.com/minio/minio/internal/cachevalue"
	"github.com/prometheus/client_golang/prometheus"
)

func TestBucketUsageAgeSeconds(t *testing.T) {
	lastUpdate := time.Now().Add(-90500 * time.Millisecond)
	group := NewMetricsGroup(clusterUsageBucketsCollectorPath,
		[]MetricDescriptor{usageSinceLastUpdateSecondsMD}, loadClusterUsageBucketMetrics)
	group.SetCache(&metricsCache{
		dataUsageInfo: cachevalue.NewFromFunc(time.Minute, cachevalue.Opts{}, func(context.Context) (DataUsageInfo, error) {
			return DataUsageInfo{LastUpdate: lastUpdate}, nil
		}),
	})
	registry := prometheus.NewPedanticRegistry()
	registry.MustRegister(group)

	// Bound the sample by the scrape itself, without relying on a fixed tolerance.
	before := time.Since(lastUpdate).Seconds()
	families, err := registry.Gather()
	after := time.Since(lastUpdate).Seconds()
	if err != nil {
		t.Fatal(err)
	}
	if len(families) != 1 || len(families[0].Metric) != 1 {
		t.Fatalf("expected one bucket usage age sample, got %v", families)
	}
	got := families[0].Metric[0].GetGauge().GetValue()
	if got < before || got > after {
		t.Errorf("%s = %g, want between %g and %g seconds", families[0].GetName(), got, before, after)
	}
}
