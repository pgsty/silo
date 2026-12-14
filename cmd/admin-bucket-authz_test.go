// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/once"
)

func TestAdminBucketAuthorization(t *testing.T) {
	bed, err := prepareAdminErasureTestBed(t.Context())
	mustIAM(t, err)
	defer bed.TearDown()
	for _, bucket := range []string{"project-a", "project-b"} {
		mustIAM(t, bed.objLayer.MakeBucket(t.Context(), bucket, MakeBucketOptions{}))
	}

	request := func(t *testing.T, user auth.Credentials, method, path string, body []byte, want int) *httptest.ResponseRecorder {
		t.Helper()
		req, err := newTestSignedRequestV4(method, adminPathPrefix+adminAPIVersionPrefix+path,
			int64(len(body)), bytes.NewReader(body), user.AccessKey, user.SecretKey, nil)
		mustIAM(t, err)
		mustIAM(t, req.ParseForm())
		rec := httptest.NewRecorder()
		bed.router.ServeHTTP(rec, req)
		assertIAMAdminStatus(t, path, rec, want)
		return rec
	}

	scoped := createTestPolicyUser(t, `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":["admin:GetBucketQuota","admin:SetBucketQuota","admin:Heal",
		  "admin:ExportBucketMetadata","admin:ImportBucketMetadata","admin:GetBucketTarget","admin:SetBucketTarget","admin:ReplicationDiff"],
		  "Resource":"arn:aws:s3:::project-a"}
	]}`)
	excluded := createTestPolicyUser(t, `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":"admin:GetBucketQuota","NotResource":"arn:aws:s3:::project-b"}
	]}`)
	operator := createTestPolicyUser(t, `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":"admin:*"},
		{"Effect":"Deny","Action":"admin:*","Resource":"arn:aws:s3:::project-b"}
	]}`)

	t.Run("quota scope", func(t *testing.T) {
		quota := []byte(`{"size":1024,"quotatype":"hard"}`)
		request(t, scoped, http.MethodPut, "/set-bucket-quota?bucket=project-a", quota, http.StatusOK)
		for _, user := range []auth.Credentials{scoped, excluded, operator} {
			rec := request(t, user, http.MethodGet, "/get-bucket-quota?bucket=project-a", nil, http.StatusOK)
			var got madmin.BucketQuota
			mustIAM(t, json.Unmarshal(rec.Body.Bytes(), &got))
			if got.Size != 1024 {
				t.Errorf("quota size = %d, want 1024", got.Size)
			}
			request(t, user, http.MethodGet, "/get-bucket-quota?bucket=project-b", nil, http.StatusForbidden)
		}
		request(t, operator, http.MethodGet, "/get-bucket-quota?bucket="+minioReservedBucket, nil, http.StatusBadRequest)
		request(t, operator, http.MethodGet, "/get-bucket-quota?bucket=ab", nil, http.StatusBadRequest)
		request(t, operator, http.MethodGet, "/get-bucket-quota?bucket=", nil, http.StatusBadRequest)
	})

	t.Run("bucket operations respect explicit deny", func(t *testing.T) {
		for _, tc := range []struct{ method, path string }{
			{http.MethodPut, "/set-bucket-quota?bucket=project-b"},
			{http.MethodPut, "/set-remote-target?bucket=project-b"},
			{http.MethodDelete, "/remove-remote-target?bucket=project-b&arn=mirror"},
			{http.MethodGet, "/list-remote-targets?bucket=project-b&type="},
			{http.MethodGet, "/export-bucket-metadata?bucket=project-b"},
			{http.MethodPost, "/replication/diff?bucket=project-b"},
			{http.MethodGet, "/replication/mrf?bucket=project-b"},
			{http.MethodPost, "/heal/project-b"},
			{http.MethodPost, "/heal/"},
		} {
			request(t, operator, tc.method, tc.path, []byte(`{}`), http.StatusForbidden)
		}
	})

	t.Run("named permissions require an explicit bucket", func(t *testing.T) {
		request(t, scoped, http.MethodGet, "/export-bucket-metadata", nil, http.StatusForbidden)
		request(t, scoped, http.MethodPut, "/import-bucket-metadata", nil, http.StatusForbidden)
		request(t, scoped, http.MethodGet, "/list-remote-targets?bucket=&type=", nil, http.StatusForbidden)
		request(t, scoped, http.MethodGet, "/replication/mrf?bucket=&node=all", nil, http.StatusForbidden)
		request(t, scoped, http.MethodPost, "/heal/", []byte(`{"dryRun":true}`), http.StatusForbidden)
	})

	t.Run("dry-run heal", func(t *testing.T) {
		startTestBackgroundHeal(t, bed.objLayer.(*erasureServerPools))
		healer := createTestPolicyUser(t, `{"Version":"2012-10-17","Statement":[
			{"Effect":"Allow","Action":"admin:Heal"}
		]}`)
		listed, err := bed.objLayer.ListBuckets(t.Context(), BucketOptions{})
		mustIAM(t, err)
		for _, tc := range []struct {
			name, bucket string
			user         auth.Credentials
			want         int
		}{
			{"named", "project-a", scoped, 1},
			{"site", "", healer, len(listed)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				path := "/heal/" + tc.bucket
				rec := request(t, tc.user, http.MethodPost, path, []byte(`{"dryRun":true}`), http.StatusOK)
				var start madmin.HealStartSuccess
				mustIAM(t, json.Unmarshal(rec.Body.Bytes(), &start))
				if start.ClientToken == "" {
					t.Fatal("missing heal token")
				}
				defer globalAllHealState.stopHealSequence(pathJoin(tc.bucket, ""))

				var scanned int
				deadline := time.Now().Add(10 * time.Second)
				for {
					rec = request(t, tc.user, http.MethodPost, path+"?clientToken="+start.ClientToken, nil, http.StatusOK)
					var status healSequenceStatus
					mustIAM(t, json.Unmarshal(rec.Body.Bytes(), &status))
					for _, item := range status.Items {
						if tc.bucket != "" && (item.Bucket != tc.bucket || item.Type == madmin.HealItemBucketMetadata) {
							t.Errorf("unexpected %s result for bucket %q", item.Type, item.Bucket)
						}
						if item.Type == madmin.HealItemBucket {
							scanned++
						}
					}
					if status.Summary == healFinishedStatus {
						break
					}
					if status.Summary == healStoppedStatus || time.Now().After(deadline) {
						t.Fatalf("heal did not finish: %s %s", status.Summary, status.FailureDetail)
					}
					time.Sleep(10 * time.Millisecond)
				}
				if scanned != tc.want {
					t.Errorf("scanned %d buckets, want %d", scanned, tc.want)
				}
			})
		}
	})

	t.Run("site heal keeps the initial bucket selection", func(t *testing.T) {
		startTestBackgroundHeal(t, bed.objLayer.(*erasureServerPools))
		// Only project-a was present when the sequence was authorized.
		buckets := []BucketInfo{{Name: "project-a"}}
		seq := newHealSequence(t.Context(), "", "", "localhost", madmin.HealOpts{DryRun: true}, false, buckets)
		defer seq.stop()
		mustIAM(t, seq.healBuckets(bed.objLayer))
		if n := seq.getScannedItemsMap()[madmin.HealItemBucket]; n != 1 {
			t.Errorf("scanned %d buckets, want 1", n)
		}
	})

	t.Run("multi-bucket import and export", func(t *testing.T) {
		quota := []byte(`{"size":2048,"quotatype":"hard"}`)
		archive := corsZip(t, map[string][]byte{
			"ab/quota.json":                       quota,
			"project-a/quota.json":                quota,
			"project-b/quota.json":                quota,
			"project-b/" + bucketCorsConfig:       []byte(testSiteReplicationCORSDoc),
			"project-b/" + bucketVersioningConfig: []byte(`<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`),
			"project-b/" + objectLockConfig:       []byte(`<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`),
		})
		rec := request(t, operator, http.MethodPut, "/import-bucket-metadata", archive, http.StatusOK)
		report := corsImportReport(t, rec)
		if st := report.Buckets["ab"]; st.Err != errorCodes[ErrInvalidBucketName].Description {
			t.Errorf("invalid bucket status = %+v", st)
		}
		if st := report.Buckets["project-a"]; !st.Quota.IsSet || st.Quota.Err != "" || st.Err != "" {
			t.Errorf("allowed import status = %+v", st)
		}
		if st := report.Buckets["project-b"]; st.Err != errorCodes[ErrAccessDenied].Description || st.Quota.IsSet || st.Cors.IsSet ||
			st.Versioning.IsSet || st.ObjectLock.IsSet {
			t.Errorf("excluded import status = %+v", st)
		}
		meta, err := globalBucketMetadataSys.Get("project-b")
		mustIAM(t, err)
		if len(meta.QuotaConfigJSON) != 0 || len(meta.CorsConfigXML) != 0 ||
			len(meta.VersioningConfigXML) != 0 || len(meta.ObjectLockConfigXML) != 0 {
			t.Error("excluded bucket metadata changed")
		}

		request(t, scoped, http.MethodGet, "/export-bucket-metadata?bucket=project-a", nil, http.StatusOK)
		rec = request(t, operator, http.MethodGet, "/export-bucket-metadata", nil, http.StatusOK)
		zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
		mustIAM(t, err)
		data, err := fs.ReadFile(zr, "project-a/"+bucketQuotaConfigFile)
		mustIAM(t, err)
		var got madmin.BucketQuota
		mustIAM(t, json.Unmarshal(data, &got))
		if got.Size != 2048 {
			t.Errorf("exported quota size = %d, want 2048", got.Size)
		}
		for _, f := range zr.File {
			if !strings.HasPrefix(f.Name, "project-a/") {
				t.Errorf("unexpected export entry %q", f.Name)
			}
		}
	})

	t.Run("replication backlog", func(t *testing.T) {
		oldPool := globalReplicationPool
		defer func() { globalReplicationPool = oldPool }()
		pool := &ReplicationPool{ctx: t.Context(), objLayer: bed.objLayer, stats: newDeleteTestStats()}
		globalReplicationPool = once.NewSingleton[ReplicationPool]()
		globalReplicationPool.Set(pool)
		pool.saveMRFEntries(t.Context(), map[string]MRFReplicateEntry{
			mustGetUUID(): {Bucket: "project-a", Object: "first"},
			mustGetUUID(): {Bucket: "project-b", Object: "second"},
		})
		rec := request(t, operator, http.MethodGet, "/replication/mrf?bucket=&node=all", nil, http.StatusOK)
		var entry madmin.ReplicationMRF
		mustIAM(t, json.Unmarshal(rec.Body.Bytes(), &entry))
		if entry.Bucket != "project-a" || entry.Object != "first" {
			t.Errorf("unexpected backlog record %+v", entry)
		}
	})

	t.Run("remote targets use the owning bucket", func(t *testing.T) {
		target := func(name string) madmin.BucketTarget {
			dst := madmin.BucketTarget{
				TargetBucket: name + "-copy", Type: madmin.ReplicationService,
				Endpoint: "127.0.0.1:9000", Credentials: &madmin.Credentials{AccessKey: "mirror"},
			}
			dst.Arn = generateARN(&dst, name)
			return dst
		}
		sys := globalBucketTargetSys
		sys.Lock()
		sys.targetsMap["project-a"] = []madmin.BucketTarget{target("project-a")}
		sys.targetsMap["project-b"] = []madmin.BucketTarget{target("project-b")}
		sys.Unlock()
		defer func() {
			sys.Lock()
			delete(sys.targetsMap, "project-a")
			delete(sys.targetsMap, "project-b")
			sys.Unlock()
		}()
		// Reusing an existing target exercises request decryption without contacting a remote server.
		existing := target("project-a")
		raw, err := json.Marshal(existing)
		mustIAM(t, err)
		body, err := madmin.EncryptData(scoped.SecretKey, raw)
		mustIAM(t, err)
		rec := request(t, scoped, http.MethodPut, "/set-remote-target?bucket=project-a", body, http.StatusOK)
		var arn string
		mustIAM(t, json.Unmarshal(rec.Body.Bytes(), &arn))
		if arn != existing.Arn {
			t.Errorf("existing target ARN = %q, want %q", arn, existing.Arn)
		}

		for _, tc := range []struct {
			user   auth.Credentials
			bucket string
		}{{scoped, "project-a"}, {operator, ""}} {
			rec := request(t, tc.user, http.MethodGet, "/list-remote-targets?bucket="+tc.bucket+"&type=", nil, http.StatusOK)
			var got []madmin.BucketTarget
			mustIAM(t, json.Unmarshal(rec.Body.Bytes(), &got))
			if len(got) != 1 || got[0].SourceBucket != "project-a" || got[0].TargetBucket != "project-a-copy" {
				t.Errorf("listing %q: expected only the project-a target, got %v", tc.bucket, got)
			}
		}
	})
}
