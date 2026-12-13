// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"testing"
	"time"
)

func TestBatchReplicateFilterVersions(t *testing.T) {
	now := UTCNow()
	green := []BatchJobKV{{Key: "color", Value: "gre*"}}
	meta := []BatchJobKV{{Key: "x-amz-meta-color", Value: "gre*"}}
	data := map[string]string{"X-Amz-Meta-Color": "green"}
	for _, tc := range []struct {
		name     string
		filter   BatchReplicateFilter
		tags     string
		metadata map[string]string
		want     bool
	}{
		{"all", BatchReplicateFilter{}, "", nil, true},
		{"tag", BatchReplicateFilter{Tags: green}, "color=green", nil, true},
		{"other-tag", BatchReplicateFilter{Tags: green}, "color=blue", nil, false},
		{"absent-tag", BatchReplicateFilter{Tags: green}, "", nil, false},
		{"invalid-tag", BatchReplicateFilter{Tags: green}, "color=%XX", nil, false},
		{"metadata", BatchReplicateFilter{Metadata: meta}, "", data, true},
		{"absent-metadata", BatchReplicateFilter{Metadata: meta}, "", nil, false},
		{"other-metadata", BatchReplicateFilter{Metadata: meta}, "", map[string]string{"X-Amz-Meta-Color": "blue"}, false},
		{"before", BatchReplicateFilter{Tags: green, CreatedBefore: now.Add(-time.Hour)}, "color=green", nil, false},
		{"after", BatchReplicateFilter{Metadata: meta, CreatedAfter: now.Add(time.Hour)}, "", data, false},
		{"tag-precedence", BatchReplicateFilter{Tags: green, Metadata: meta}, "color=blue", data, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, source := range []BatchJobReplicateResourceType{BatchJobReplicateResourceMinIO, BatchJobReplicateResourceS3} {
				for _, target := range []BatchJobReplicateResourceType{BatchJobReplicateResourceMinIO, BatchJobReplicateResourceS3} {
					job := batchPullJob("target")
					job.Source.Type, job.Target.Type, job.Flags.Filter = source, target, tc.filter
					for _, latest := range []bool{true, false} {
						got := job.selectVersion(now, latest, tc.tags, tc.metadata)
						want := tc.want && (latest || source == BatchJobReplicateResourceMinIO && target == BatchJobReplicateResourceMinIO)
						if got != want {
							t.Errorf("%s to %s, latest=%v: selected=%v, want %v", source, target, latest, got, want)
						}
					}
				}
			}
		})
	}
}
