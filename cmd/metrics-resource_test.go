// Copyright (c) 2027 Dwin Gharibi
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import "testing"

func TestCumulativeResourceMetrics(t *testing.T) {
	setCPUResourceMetricsForTest(t, map[MetricSubsystem]ResourceMetrics{})

	labels := map[string]string{"interface": "eth0"}
	for _, sinceBoot := range []float64{5000, 5010, 5040} {
		updateResourceMetrics(interfaceSubsystem, interfaceRxBytes, sinceBoot, labels, true)
	}

	got := resourceMetricsMap[interfaceSubsystem][getResourceKey(interfaceRxBytes, labels)]
	if got.Current != 30 || got.Avg != 20 || got.Max != 30 {
		t.Errorf("got %v, average %v, maximum %v, want 30, 20 and 30", got.Current, got.Avg, got.Max)
	}
}
