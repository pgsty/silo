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
	"encoding/base64"
	"encoding/xml"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio/internal/bucket/lifecycle"
)

func TestMergeExpiryKeepsDelMarkerExpiration(t *testing.T) {
	const (
		expiration = "<Expiration><Days>30</Days></Expiration>"
		marker     = "<DelMarkerExpiration><Days>7</Days></DelMarkerExpiration>"
		transition = "<Transition><Days>10</Days><StorageClass>WARM</StorageClass></Transition>"
		noncurrent = "<NoncurrentVersionExpiration><NoncurrentDays>5</NoncurrentDays></NoncurrentVersionExpiration>"
	)
	config := func(id, actions string) string {
		return "<LifecycleConfiguration><Rule><ID>" + id + "</ID><Status>Enabled</Status><Filter><Prefix></Prefix></Filter>" + actions + "</Rule></LifecycleConfiguration>"
	}
	join := func(a, b string) string {
		return strings.TrimSuffix(a, "</LifecycleConfiguration>") + strings.TrimPrefix(b, "<LifecycleConfiguration>")
	}
	update := time.Date(2026, time.December, 31, 10, 0, 0, 123, time.UTC)
	updated := func(config string, at time.Time) string {
		return strings.Replace(config, "</LifecycleConfiguration>", "<ExpiryUpdatedAt>"+at.Format(time.RFC3339Nano)+"</ExpiryUpdatedAt></LifecycleConfiguration>", 1)
	}
	for _, tc := range []struct {
		name       string
		current    string
		incoming   string
		updatedAt  time.Time
		wantRules  int
		markerDays int
		wantTier   string
	}{
		{"new rule", "", config("a", expiration+marker), update, 1, 7, ""},
		{"marker action only", "", config("a", marker), update, 1, 7, ""},
		{"same rule", config("a", expiration+marker), config("a", noncurrent+marker), update, 1, 7, ""},
		{"changed days", config("a", strings.Replace(marker, "7", "9", 1)), config("a", marker), update, 1, 7, ""},
		{"kept transition", config("a", transition+expiration), config("a", expiration+marker), update, 1, 7, "WARM"},
		{"removed marker action", config("a", expiration+marker), config("a", expiration), update, 1, 0, ""},
		{"removed from transition rule", config("a", transition+marker), "", update, 1, 0, "WARM"},
		{"removed marker rule", config("a", marker), "", update, 0, 0, ""},
		{"same update from an older version", updated(config("a", noncurrent+marker), update), config("a", noncurrent), update, 1, 7, ""},
		{"same update without the marker rule", updated(config("a", marker), update), "", update, 1, 7, ""},
		{"same update with another marker rule", updated(join(config("a", transition+marker), config("b", noncurrent+marker)), update), config("b", noncurrent+marker), update, 2, 7, "WARM"},
		{"later update with another marker rule", updated(join(config("a", transition+marker), config("b", noncurrent+marker)), update.Add(-time.Second)), config("b", noncurrent+marker), update, 2, 0, "WARM"},
		{"no update time", config("a", transition+marker), "", time.Time{}, 1, 7, "WARM"},
		{"later update without the action", updated(config("a", noncurrent+marker), update.Add(-time.Second)), config("a", noncurrent), update, 1, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var incoming *string
			if tc.incoming != "" {
				lc, err := lifecycle.ParseLifecycleConfig(strings.NewReader(tc.incoming))
				if err != nil {
					t.Fatal(err)
				}
				expiry := lifecycle.Lifecycle{XMLName: lc.XMLName}
				for _, rule := range lc.Rules {
					if rule.HasExpiry() {
						expiry.Rules = append(expiry.Rules, rule.CloneNonTransition())
					}
				}
				data, err := xml.Marshal(expiry)
				if err != nil {
					t.Fatal(err)
				}
				encoded := base64.StdEncoding.EncodeToString(data)
				incoming = &encoded
			}
			merged, err := mergeExpiryWithLCConfig("bucket", BucketMetadata{LifecycleConfigXML: []byte(tc.current)}, incoming, tc.updatedAt)
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantRules == 0 {
				if len(merged) != 0 {
					t.Fatalf("unexpected config %s", merged)
				}
				return
			}
			got, err := lifecycle.ParseLifecycleConfig(strings.NewReader(string(merged)))
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Rules) != tc.wantRules {
				t.Fatalf("got %d rules, want %d: %s", len(got.Rules), tc.wantRules, merged)
			}
			rule := got.Rules[slices.IndexFunc(got.Rules, func(rule lifecycle.Rule) bool { return rule.ID == "a" })]
			if days := rule.DelMarkerExpiration.Days; days != tc.markerDays {
				t.Errorf("delete marker expiration is %d days, want %d: %s", days, tc.markerDays, merged)
			}
			if tier := rule.Transition.StorageClass; tier != tc.wantTier {
				t.Errorf("transition tier is %q, want %q", tier, tc.wantTier)
			}
		})
	}
}

func TestDeletedDelMarkerExpirationKeepsUpdateTime(t *testing.T) {
	data, err := lifecycleDeleteConfig([]byte("<LifecycleConfiguration><Rule><ID>a</ID><Status>Enabled</Status><DelMarkerExpiration><Days>7</Days></DelMarkerExpiration></Rule></LifecycleConfiguration>"))
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 {
		t.Fatal("the other sites do not learn that the rule was deleted")
	}
	got, err := lifecycle.ParseLifecycleConfig(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Rules) != 0 || got.ExpiryUpdatedAt == nil {
		t.Errorf("unexpected config %s", data)
	}
}
