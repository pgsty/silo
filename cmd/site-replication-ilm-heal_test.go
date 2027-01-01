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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/minio/madmin-go/v3"
)

func TestHealKeepsTransitionOnlyLifecycle(t *testing.T) {
	site := newSvcAccSite(t)
	c := &globalSiteReplicationSys
	const bucket = "transition-only"
	config := []byte("<LifecycleConfiguration><Rule><ID>warm</ID><Status>Enabled</Status><Filter><Prefix></Prefix></Filter><Transition><Days>30</Days><StorageClass>WARM</StorageClass></Transition></Rule></LifecycleConfiguration>")
	mustIAM(t, site.obj.MakeBucket(site.ctx, bucket, MakeBucketOptions{}))
	_, err := globalBucketMetadataSys.Update(site.ctx, bucket, bucketLifecycleConfig, config)
	mustIAM(t, err)
	remote, err := c.SiteReplicationMetaInfo(site.ctx, site.obj, madmin.SRStatusOptions{Buckets: true})
	mustIAM(t, err)

	peer := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/site-replication/peer/bucket-meta") {
			return
		}
		var item madmin.SRBucketMeta
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			t.Error(err)
			return
		}
		if err := c.PeerBucketLCConfigHandler(site.ctx, item.Bucket, item.ExpiryLCConfig, item.UpdatedAt); err != nil {
			t.Error(err)
		}
	}))
	defer peer.Close()
	c.Lock()
	c.state.Peers = site.peers(peer.URL)
	c.Unlock()

	info := srStatusInfo{
		Sites: site.peers(peer.URL),
		BucketStats: map[string]map[string]srBucketStatsSummary{bucket: {
			globalDeploymentID(): {HasBucket: true},
			"remote":             {HasBucket: true, meta: srBucketMetaInfo{SRBucketInfo: remote.Buckets[bucket]}},
		}},
	}
	for range 32 {
		mustIAM(t, c.healBucketILMExpiry(site.ctx, site.obj, bucket, info))
	}

	got, _, err := globalBucketMetadataSys.GetLifecycleConfig(bucket)
	if err != nil {
		t.Fatalf("the other site lost its lifecycle configuration: %v", err)
	}
	if len(got.Rules) != 1 || got.Rules[0].Transition.StorageClass != "WARM" {
		t.Errorf("unexpected rules %+v", got.Rules)
	}
}
