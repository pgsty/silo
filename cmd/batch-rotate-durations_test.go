// Copyright (c) 2026 Dwin Gharibi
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
	"testing"
	"time"

	"github.com/tinylib/msgp/msgp"
	"go.yaml.in/yaml/v3"
)

func TestBatchRotationDayDurations(t *testing.T) {
	for value, want := range map[string]time.Duration{
		"7d":       7 * 24 * time.Hour,
		"7d10h31s": 7*24*time.Hour + 10*time.Hour + 31*time.Second,
		"1w":       7 * 24 * time.Hour,
		"36h":      36 * time.Hour,
	} {
		t.Run(value, func(t *testing.T) {
			var job BatchJobRequest
			if err := yaml.Unmarshal([]byte("keyrotate:\n  apiVersion: v1\n  bucket: bucket\n  flags:\n    filter:\n      newerThan: \""+value+"\"\n      olderThan: \""+value+"\"\n"), &job); err != nil {
				t.Fatal(err)
			}
			filter := job.KeyRotate.Flags.Filter
			if newer, older := time.Duration(filter.NewerThan), time.Duration(filter.OlderThan); newer != want || older != want {
				t.Fatalf("got newerThan %s and olderThan %s, want %s", newer, older, want)
			}
		})
	}
}

func TestBatchRotationReadsStoredDurations(t *testing.T) {
	stored := msgp.AppendMapHeader(nil, 2)
	stored = msgp.AppendString(stored, "NewerThan")
	stored = msgp.AppendDuration(stored, 36*time.Hour)
	stored = msgp.AppendString(stored, "OlderThan")
	stored = msgp.AppendDuration(stored, 90*time.Minute)
	var filter BatchKeyRotateFilter
	if _, err := filter.UnmarshalMsg(stored); err != nil {
		t.Fatal(err)
	}
	if newer, older := time.Duration(filter.NewerThan), time.Duration(filter.OlderThan); newer != 36*time.Hour || older != 90*time.Minute {
		t.Fatalf("got newerThan %s and olderThan %s", newer, older)
	}
}
