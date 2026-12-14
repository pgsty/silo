// Copyright (c) 2015-2026 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/auth"
	"github.com/minio/mux"
)

func TestSRBucketObjectLockMetadata(t *testing.T) {
	updatedAt := time.Date(2026, time.August, 29, 8, 0, 0, 0, time.UTC)
	current := "current"
	legacy := "legacy"

	event := newSRBucketObjectLockMeta("bucket", &current, updatedAt)
	if event.Type != madmin.SRBucketMetaTypeObjectLockConfig || event.Bucket != "bucket" ||
		event.ObjectLockConfig == nil || *event.ObjectLockConfig != current || event.Tags != nil || !event.UpdatedAt.Equal(updatedAt) {
		t.Fatalf("unexpected Object Lock event: %#v", event)
	}

	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	var roundTrip madmin.SRBucketMeta
	if err := json.Unmarshal(encoded, &roundTrip); err != nil {
		t.Fatal(err)
	}
	if roundTrip.ObjectLockConfig == nil || *roundTrip.ObjectLockConfig != current || roundTrip.Tags != nil {
		t.Fatalf("unexpected JSON round trip: %#v", roundTrip)
	}

	for _, test := range []struct {
		name string
		item madmin.SRBucketMeta
		want *string
	}{
		{name: "current", item: madmin.SRBucketMeta{ObjectLockConfig: &current}, want: &current},
		{name: "legacy", item: madmin.SRBucketMeta{Tags: &legacy}, want: &legacy},
		{name: "current wins", item: madmin.SRBucketMeta{ObjectLockConfig: &current, Tags: &legacy}, want: &current},
		{name: "missing", item: madmin.SRBucketMeta{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := srObjectLockPayload(test.item)
			if test.want == nil {
				if got != nil {
					t.Fatalf("payload = %q, want nil", *got)
				}
				return
			}
			if got == nil || *got != *test.want {
				t.Fatalf("payload = %v, want %q", got, *test.want)
			}
		})
	}
}

func TestPeerBucketObjectLockMetadataCurrentAndLegacyPayloads(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t:                 t,
		objAPITest:        testPeerBucketObjectLockMetadataCurrentAndLegacyPayloads,
		makeBucketOptions: MakeBucketOptions{LockEnabled: true},
	})
}

func applySRBucketMetaViaAdmin(t *testing.T, credentials auth.Credentials, item madmin.SRBucketMeta) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	adminRouter := mux.NewRouter()
	registerAdminRouter(adminRouter, true)
	path := adminPathPrefix + adminAPIVersionPrefix + "/site-replication/peer/bucket-meta"
	req, err := newTestSignedRequestV4(http.MethodPut, path, int64(len(body)), bytes.NewReader(body),
		credentials.AccessKey, credentials.SecretKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	adminRouter.ServeHTTP(rec, req)
	return rec
}

func testPeerBucketObjectLockMetadataCurrentAndLegacyPayloads(_ ObjectLayer, instanceType, bucketName string,
	_ http.Handler, credentials auth.Credentials, t *testing.T,
) {
	apply := func(item madmin.SRBucketMeta, wantDays uint64) {
		t.Helper()
		rec := applySRBucketMetaViaAdmin(t, credentials, item)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: admin Object Lock apply returned %d: %s", instanceType, rec.Code, rec.Body.String())
		}
		config, _, err := globalBucketMetadataSys.GetObjectLockConfig(bucketName)
		if err != nil {
			t.Fatal(err)
		}
		if config.Rule == nil || config.Rule.DefaultRetention.Mode != "GOVERNANCE" ||
			config.Rule.DefaultRetention.Days == nil || *config.Rule.DefaultRetention.Days != wantDays {
			t.Fatalf("%s: persisted Object Lock config = %s, want GOVERNANCE/%d days", instanceType, config, wantDays)
		}
	}

	config30 := base64.StdEncoding.EncodeToString([]byte(`<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>`))
	apply(newSRBucketObjectLockMeta(bucketName, &config30, UTCNow().Add(time.Hour)), 30)

	config45 := base64.StdEncoding.EncodeToString([]byte(`<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>45</Days></DefaultRetention></Rule></ObjectLockConfiguration>`))
	apply(madmin.SRBucketMeta{
		Type:      madmin.SRBucketMetaTypeObjectLockConfig,
		Bucket:    bucketName,
		Tags:      &config45,
		UpdatedAt: UTCNow().Add(2 * time.Hour),
	}, 45)
}

func TestPeerBucketObjectLockMetadataWithoutLockEnabled(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t:          t,
		objAPITest: testPeerBucketObjectLockMetadataWithoutLockEnabled,
	})
}

func testPeerBucketObjectLockMetadataWithoutLockEnabled(_ ObjectLayer, instanceType, bucketName string,
	_ http.Handler, credentials auth.Credentials, t *testing.T,
) {
	config := base64.StdEncoding.EncodeToString([]byte(`<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>`))
	item := newSRBucketObjectLockMeta(bucketName, &config, UTCNow().Add(time.Hour))
	rec := applySRBucketMetaViaAdmin(t, credentials, item)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: admin Object Lock apply returned %d: %s", instanceType, rec.Code, rec.Body.String())
	}
	meta, err := globalBucketMetadataSys.Get(bucketName)
	if err != nil {
		t.Fatal(err)
	}
	// A lock configuration implies versioning: the bucket was created without
	// lock, so receiving the configuration turns plain Enabled versioning on.
	if meta.objectLockConfig == nil || !bytes.Equal(meta.VersioningConfigXML, enabledBucketVersioningConfig) {
		t.Fatalf("%s: bucket metadata = objectLock:%v versioning:%q", instanceType, meta.objectLockConfig, meta.VersioningConfigXML)
	}
}

func TestHealObjectLockMetadataUsesObjectLockField(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t:          t,
		objAPITest: testHealObjectLockMetadataUsesObjectLockField,
	})
}

func testHealObjectLockMetadataUsesObjectLockField(obj ObjectLayer, instanceType, bucketName string,
	_ http.Handler, credentials auth.Credentials, t *testing.T,
) {
	ctx := t.Context()
	localID := globalDeploymentID()
	remoteID := "remote-object-lock-heal"
	updatedAt := UTCNow().Add(time.Hour)
	createdAt := updatedAt.Add(-time.Hour)
	config := base64.StdEncoding.EncodeToString([]byte(`<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>`))

	remoteApplies := make(chan madmin.SRBucketMeta, 1)
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var applied madmin.SRBucketMeta
		if err := json.NewDecoder(r.Body).Decode(&applied); err != nil {
			t.Errorf("%s: decode remote apply: %v", instanceType, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		remoteApplies <- applied
		w.WriteHeader(http.StatusOK)
	}))
	defer remote.Close()

	serviceCred, err := auth.CreateCredentials("object-lock-heal-svc", "object-lock-heal-service-secret")
	if err != nil {
		t.Fatal(err)
	}
	serviceCred.ParentUser = credentials.AccessKey
	if _, err = globalIAMSys.store.AddServiceAccount(ctx, serviceCred); err != nil {
		t.Fatal(err)
	}
	defer globalIAMSys.DeleteServiceAccount(ctx, serviceCred.AccessKey, false)

	globalSiteReplicationSys.Lock()
	oldEnabled := globalSiteReplicationSys.enabled
	oldState := globalSiteReplicationSys.state
	globalSiteReplicationSys.enabled = true
	globalSiteReplicationSys.state = srState{
		Name:                    "object-lock-heal-test",
		ServiceAccountAccessKey: serviceCred.AccessKey,
		Peers: map[string]madmin.PeerInfo{
			localID:  {Name: "local", DeploymentID: localID},
			remoteID: {Name: "remote", DeploymentID: remoteID, Endpoint: remote.URL},
		},
	}
	globalSiteReplicationSys.Unlock()
	defer func() {
		globalSiteReplicationSys.Lock()
		globalSiteReplicationSys.enabled = oldEnabled
		globalSiteReplicationSys.state = oldState
		globalSiteReplicationSys.Unlock()
	}()

	status := srStatusInfo{
		Sites: map[string]madmin.PeerInfo{
			localID:  {Name: "local", DeploymentID: localID},
			remoteID: {Name: "remote", DeploymentID: remoteID, Endpoint: remote.URL},
		},
		BucketStats: map[string]map[string]srBucketStatsSummary{
			bucketName: {
				localID: {
					SRBucketStatsSummary: madmin.SRBucketStatsSummary{OLockConfigMismatch: true},
					meta: srBucketMetaInfo{SRBucketInfo: madmin.SRBucketInfo{
						Bucket:                    bucketName,
						CreatedAt:                 createdAt,
						ObjectLockConfig:          &config,
						ObjectLockConfigUpdatedAt: updatedAt,
					}, DeploymentID: localID},
				},
				remoteID: {
					SRBucketStatsSummary: madmin.SRBucketStatsSummary{OLockConfigMismatch: true},
					meta: srBucketMetaInfo{SRBucketInfo: madmin.SRBucketInfo{
						Bucket:    bucketName,
						CreatedAt: createdAt,
					}, DeploymentID: remoteID},
				},
			},
		},
	}
	if err := globalSiteReplicationSys.healOLockConfigMetadata(ctx, obj, bucketName, status); err != nil {
		t.Fatal(err)
	}
	select {
	case applied := <-remoteApplies:
		if applied.Type != madmin.SRBucketMetaTypeObjectLockConfig || applied.Bucket != bucketName ||
			applied.ObjectLockConfig == nil || *applied.ObjectLockConfig != config || applied.Tags != nil || !applied.UpdatedAt.Equal(updatedAt) {
			t.Fatalf("%s: remote heal apply = %#v", instanceType, applied)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: remote heal did not dispatch Object Lock metadata", instanceType)
	}
}

const healBucketRetentionXML = `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>`

// Use the peer admin handlers and read back the stored document. A successful
// response alone cannot distinguish an applied update from an ordering no-op.
func TestHealBucketObjectLockReceiver(t *testing.T) {
	site := newRemovalFixture(t, "remote")
	router := mux.NewRouter()
	registerAdminRouter(router, true)
	peer := httptest.NewServer(replicationTestPeerHandler(router.ServeHTTP))
	defer peer.Close()
	client, err := getAdminClient(peer.URL, siteReplicatorSvcAcc, site.key)
	mustIAM(t, err)
	created := UTCNow().Add(-2 * time.Hour)
	for _, tc := range []struct {
		name          string
		updated, want time.Time
	}{
		{"delayed", created.Add(time.Hour), created.Add(time.Hour)},
		{"legacy", time.Time{}, created},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bucket := getRandomBucketName()
			info := bucketConfigTestInfo(bucket, objectLockConfig, []byte(healBucketRetentionXML), tc.updated, created)
			lock, err := bucketConfigStateFromInfo(bucket, objectLockConfig, info.meta.SRBucketInfo)
			mustIAM(t, err)
			mustIAM(t, client.SRPeerBucketOps(t.Context(), bucket, madmin.MakeWithVersioningBktOp, map[string]string{
				"createdAt": created.Format(time.RFC3339Nano), "scope": site.state.bucketScope, "versioningEnabled": "true", "lockEnabled": "true",
			}))
			item := newBucketConfigReplicationEvent(bucket, objectLockConfig, lock)
			mustIAM(t, sendSRBucketMeta(withSRCreation(t.Context(), created), client, item))
			got, err := readBucketMetadata(t.Context(), site.obj, bucket)
			mustIAM(t, err)
			if !got.Created.Equal(created) || !got.ObjectLockConfigUpdatedAt.Equal(tc.want) || string(got.ObjectLockConfigXML) != healBucketRetentionXML {
				t.Fatalf("stored creation %s, lock %q at %s, want retention at %s", got.Created, got.ObjectLockConfigXML, got.ObjectLockConfigUpdatedAt, tc.want)
			}
		})
	}
}

func TestHealBucketObjectLock(t *testing.T) {
	site := newSvcAccSite(t)
	c := &globalSiteReplicationSys
	retention := []byte(healBucketRetentionXML)
	plain := []string{"make", "configure"}
	for _, tc := range []struct {
		name               string
		config             []byte
		reject, disconnect bool
		want, existing     []string
	}{
		{name: "unlocked", want: plain},
		{name: "enabled", config: enabledBucketObjectLockConfig, want: plain},
		{name: "retention", config: retention, want: []string{"make", "lock", "configure"}, existing: plain},
		{name: "rejected", config: retention, reject: true, want: []string{"make", "lock"}, existing: []string{"make"}},
		{name: "disconnected", config: retention, disconnect: true, want: []string{"make"}, existing: plain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bucket := getRandomBucketName()
			locked := len(tc.config) != 0
			mustIAM(t, site.obj.MakeBucket(site.ctx, bucket, MakeBucketOptions{VersioningEnabled: true, LockEnabled: locked}))
			if locked && !bytes.Equal(tc.config, enabledBucketObjectLockConfig) {
				_, err := globalBucketMetadataSys.Update(site.ctx, bucket, objectLockConfig, tc.config)
				mustIAM(t, err)
			}
			meta, err := readBucketMetadata(site.ctx, site.obj, bucket)
			mustIAM(t, err)
			created := meta.Created.UTC().Format(time.RFC3339Nano)
			local := bucketConfigTestInfo(bucket, objectLockConfig, tc.config, meta.ObjectLockConfigUpdatedAt, meta.Created)
			local.HasBucket = true

			newPeer := func(id string, want []string) string {
				var mu sync.Mutex
				var calls []string
				disconnect := tc.disconnect && id == "remote"
				var peer *httptest.Server
				peer = httptest.NewUnstartedServer(replicationTestPeerHandler(func(w http.ResponseWriter, r *http.Request) {
					q := r.URL.Query()
					mu.Lock()
					defer mu.Unlock()
					switch {
					case q.Has("location"):
						_, _ = w.Write([]byte(`<LocationConstraint/>`))
					case q.Has("versioning"):
						_, _ = w.Write(enabledBucketVersioningConfig)
					case q.Has("object-lock"):
						_, _ = w.Write(tc.config)
					case q.Get("operation") == string(madmin.MakeWithVersioningBktOp):
						calls = append(calls, "make")
						if r.Method != http.MethodPut || q.Get("createdAt") != created || (q.Get("lockEnabled") == "true") != locked {
							t.Errorf("%s: unexpected creation options: %v", id, q)
						}
						if disconnect {
							// Finish this request but accept no follow-up connection.
							if err := peer.Listener.Close(); err != nil {
								t.Error(err)
							}
						}
					case strings.HasSuffix(r.URL.Path, "/site-replication/peer/bucket-meta"):
						calls = append(calls, "lock")
						var item madmin.SRBucketMeta
						if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
							t.Error(err)
						}
						if r.Method != http.MethodPut || q.Get("targetCreatedAt") != created || item.Type != madmin.SRBucketMetaTypeObjectLockConfig ||
							item.Bucket != bucket || !item.UpdatedAt.Equal(meta.ObjectLockConfigUpdatedAt) || item.Tags != nil ||
							item.ObjectLockConfig == nil || *item.ObjectLockConfig != base64.StdEncoding.EncodeToString(tc.config) {
							t.Errorf("%s: unexpected lock event for creation %q: %+v", id, q.Get("targetCreatedAt"), item)
						}
						if tc.reject {
							w.WriteHeader(http.StatusConflict)
						}
					case q.Get("operation") == string(madmin.ConfigureReplBktOp):
						calls = append(calls, "configure")
						if r.Method != http.MethodPut || q.Get("targetCreatedAt") != created {
							t.Errorf("%s: unexpected configure options: %v", id, q)
						}
						if ids := q["confirmedPeer"]; tc.disconnect && (len(ids) != 2 || !slices.Contains(ids, globalDeploymentID()) || !slices.Contains(ids, "existing")) {
							t.Errorf("%s: confirmed peers = %v", id, ids)
						}
					case r.Method == http.MethodPut:
						t.Errorf("%s: unexpected update: %s", id, r.URL.Path)
					}
				}))
				if disconnect {
					peer.Config.SetKeepAlivesEnabled(false)
				}
				peer.Start()
				t.Cleanup(func() {
					peer.Close()
					mu.Lock()
					defer mu.Unlock()
					if !slices.Equal(calls, want) {
						t.Errorf("%s: peer operations = %v, want %v", id, calls, want)
					}
				})
				return peer.URL
			}

			peers := site.peers(newPeer("remote", tc.want))
			stats := map[string]srBucketStatsSummary{globalDeploymentID(): local, "remote": {}}
			if tc.existing != nil {
				peers["existing"] = madmin.PeerInfo{Name: "existing", DeploymentID: "existing", Endpoint: newPeer("existing", tc.existing)}
				stats["existing"] = local
			}
			info := srStatusInfo{Sites: peers, BucketStats: map[string]map[string]srBucketStatsSummary{bucket: stats}}
			if tc.existing != nil && !tc.reject && !tc.disconnect {
				// This peer joined after the status snapshot.
				peers = maps.Clone(peers)
				peers["joined"] = madmin.PeerInfo{Name: "joined", DeploymentID: "joined", Endpoint: newPeer("joined", tc.want)}
			}
			c.Lock()
			c.state.Peers = peers
			c.state.bucketScope = "group"
			c.Unlock()
			err = c.healBucket(site.ctx, site.obj, bucket, info)
			if !tc.reject && !tc.disconnect {
				mustIAM(t, err)
				return
			}
			if err == nil || !strings.Contains(err.Error(), replicateBucketMetadata) {
				t.Fatalf("expected metadata error, got %v", err)
			}
			cfg, _, err := globalBucketMetadataSys.GetReplicationConfig(site.ctx, bucket)
			if tc.reject {
				if _, ok := err.(BucketReplicationConfigNotFound); !ok {
					t.Fatalf("expected no local replication after metadata rejection, got %v", err)
				}
			} else if err != nil || cfg == nil || len(cfg.Rules) != 1 || cfg.Rules[0].ID != "site-repl-existing" {
				t.Fatalf("expected only the confirmed peer, got %v, %v", cfg, err)
			}
		})
	}
}

func TestHealBucketObjectLockSource(t *testing.T) {
	site := newSvcAccSite(t)
	peer := httptest.NewServer(replicationTestPeerHandler(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected peer call: %s", r.URL.Path)
	}))
	defer peer.Close()
	c := &globalSiteReplicationSys
	peers := site.peers(peer.URL)
	c.Lock()
	c.state.Peers = peers
	c.state.bucketScope = "group"
	c.Unlock()

	bucket := getRandomBucketName()
	mustIAM(t, site.obj.MakeBucket(site.ctx, bucket, MakeBucketOptions{LockEnabled: true}))
	data := []byte(healBucketRetentionXML)
	updated, err := globalBucketMetadataSys.Update(site.ctx, bucket, objectLockConfig, data)
	mustIAM(t, err)
	meta, err := readBucketMetadata(site.ctx, site.obj, bucket)
	mustIAM(t, err)
	for _, tc := range []struct {
		name     string
		config   []byte
		at       time.Time
		conflict bool
	}{
		{"before creation", data, meta.Created.Add(-time.Second), true},
		{"stale document", enabledBucketObjectLockConfig, meta.Created, true},
		{"stale revision", data, updated.Add(time.Second), true},
		{"invalid document", []byte("invalid"), updated, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local := bucketConfigTestInfo(bucket, objectLockConfig, tc.config, tc.at, meta.Created)
			local.HasBucket = true
			info := srStatusInfo{Sites: peers, BucketStats: map[string]map[string]srBucketStatsSummary{
				bucket: {globalDeploymentID(): local, "remote": {}},
			}}
			err := c.healBucket(site.ctx, site.obj, bucket, info)
			if err == nil || errors.Is(err, errSRBucketConflict) != tc.conflict {
				t.Fatalf("source error = %v, want conflict = %v", err, tc.conflict)
			}
		})
	}
}
