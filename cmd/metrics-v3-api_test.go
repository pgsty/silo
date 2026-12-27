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
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

func TestBucketAPITrafficDirection(t *testing.T) {
	bucket := getRandomBucketName()
	t.Cleanup(func() { globalBucketConnStats.delete(bucket) })
	globalBucketConnStats.incS3InputBytes(bucket, 8192)
	globalBucketConnStats.incS3OutputBytes(bucket, 37)

	group := NewBucketMetricsGroup(bucketAPICollectorPath,
		[]MetricDescriptor{bucketAPITrafficRecvBytesMD, bucketAPITrafficSentBytesMD}, loadBucketAPIHTTPMetrics)
	unlock := group.LockAndSetBuckets([]string{bucket})
	defer unlock()
	registry := prometheus.NewPedanticRegistry()
	registry.MustRegister(group)
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]float64{
		group.MetricFQN(apiTrafficRecvBytes): 8192,
		group.MetricFQN(apiTrafficSentBytes): 37,
	}
	if len(families) != len(want) {
		t.Fatalf("expected both bucket traffic counters, got %v", families)
	}
	for _, family := range families {
		value, ok := want[family.GetName()]
		if !ok || len(family.Metric) != 1 {
			t.Fatalf("unexpected bucket traffic metric: %v", family)
		}
		if got := family.Metric[0].GetCounter().GetValue(); got != value {
			t.Errorf("%s = %g, want %g", family.GetName(), got, value)
		}
	}
}
