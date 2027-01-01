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
	"encoding/xml"
	"testing"

	"github.com/minio/minio/internal/bucket/lifecycle"
)

func TestDeletedLifecycleKeepsExpiryUpdateTime(t *testing.T) {
	for _, tc := range []struct {
		name   string
		action string
		want   bool
	}{
		{"expiration", "<Expiration><Days>30</Days></Expiration>", true},
		{"noncurrent versions", "<NoncurrentVersionExpiration><NoncurrentDays>30</NoncurrentDays></NoncurrentVersionExpiration>", true},
		{"incomplete uploads", "<AbortIncompleteMultipartUpload><DaysAfterInitiation>7</DaysAfterInitiation></AbortIncompleteMultipartUpload>", true},
		{"transition", "<Transition><Days>10</Days><StorageClass>WARM</StorageClass></Transition>", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := lifecycleDeleteConfig([]byte("<LifecycleConfiguration><Rule><ID>a</ID><Status>Enabled</Status>" + tc.action + "</Rule></LifecycleConfiguration>"))
			if err != nil {
				t.Fatal(err)
			}
			var got lifecycle.Lifecycle
			if len(data) > 0 {
				if err := xml.Unmarshal(data, &got); err != nil {
					t.Fatal(err)
				}
			}
			if len(got.Rules) != 0 || (got.ExpiryUpdatedAt != nil) != tc.want {
				t.Errorf("unexpected config %q", data)
			}
		})
	}
}
