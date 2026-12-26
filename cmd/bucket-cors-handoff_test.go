// Copyright (c) 2026 baisiqi6
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/grid"
	xnet "github.com/pgsty/silo-pkg/v3/net"
	"github.com/tinylib/msgp/msgp"
)

type corsSidecarWriteFault struct {
	ObjectLayer
	key    string
	err    error
	failed atomic.Bool
}

func (f *corsSidecarWriteFault) PutObject(ctx context.Context, bucket, object string, data *PutObjReader, opts ObjectOptions) (ObjectInfo, error) {
	if bucket == minioMetaBucket && object == f.key && f.failed.CompareAndSwap(false, true) {
		return ObjectInfo{}, f.err
	}
	return f.ObjectLayer.PutObject(ctx, bucket, object, data, opts)
}

func TestBucketCorsHandoff(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t:          t,
		objAPITest: testBucketCorsHandoff,
		endpoints:  []string{"PutBucketCors", "GetBucketCors", "DeleteBucketCors", "PutObject", "GetObject"},
	})
}

func testBucketCorsHandoff(obj ObjectLayer, backend, bucket string, api http.Handler, cred auth.Credentials, t *testing.T) {
	t.Run(backend, func(t *testing.T) {
		ctx := t.Context()
		request := func(t *testing.T, method, url, body string, status int) *httptest.ResponseRecorder {
			t.Helper()
			req, err := newTestSignedRequestV4(method, url, int64(len(body)), bytes.NewReader([]byte(body)), cred.AccessKey, cred.SecretKey, nil)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, req)
			if rec.Code != status {
				t.Fatalf("%s %s: got %d, want %d: %s", method, url, rec.Code, status, rec.Body)
			}
			return rec
		}
		makeBucket := func(t *testing.T, suffix string) string {
			t.Helper()
			name := bucket[:40] + "-" + suffix
			if err := obj.MakeBucket(ctx, name, MakeBucketOptions{}); err != nil {
				t.Fatal(err)
			}
			return name
		}
		readMeta := func(t *testing.T, name string) BucketMetadata {
			t.Helper()
			meta, err := readBucketMetadata(ctx, obj, name)
			if err != nil {
				t.Fatal(err)
			}
			return meta
		}
		readFile := func(t *testing.T, name, file string) []byte {
			t.Helper()
			data, err := readConfig(ctx, obj, pathJoin(bucketMetaPrefix, name, file))
			if err != nil {
				t.Fatal(err)
			}
			return data
		}
		readRawMeta := func(t *testing.T, name string) BucketMetadata {
			t.Helper()
			data := readFile(t, name, bucketMetadataFile)
			meta := newBucketMetadata(name)
			if _, err := meta.UnmarshalMsg(data[4:]); err != nil {
				t.Fatal(err)
			}
			return meta
		}
		writeFile := func(t *testing.T, name, file string, data []byte) {
			t.Helper()
			if err := saveConfig(ctx, obj, pathJoin(bucketMetaPrefix, name, file), data); err != nil {
				t.Fatal(err)
			}
		}
		writeMeta := func(t *testing.T, meta BucketMetadata, stripCors bool) []byte {
			t.Helper()
			header := binary.LittleEndian.AppendUint16(nil, bucketMetadataFormat)
			header = binary.LittleEndian.AppendUint16(header, bucketMetadataVersion)
			data, err := meta.MarshalMsg(nil)
			if err != nil {
				t.Fatal(err)
			}
			if stripCors {
				data = msgp.Remove("CorsConfigXML", data)
				data = msgp.Remove("CorsConfigUpdatedAt", data)
			}
			data = append(header, data...)
			writeFile(t, meta.Name, bucketMetadataFile, data)
			return data
		}
		// Simulate a writer that understands tags but skips unknown msgpack keys.
		rewriteTags := func(t *testing.T, name string) {
			t.Helper()
			meta := readMeta(t, name)
			meta.TaggingConfigXML = []byte(`<Tagging><TagSet><Tag><Key>handoff</Key><Value>updated</Value></Tag></TagSet></Tagging>`)
			meta.TaggingConfigUpdatedAt = UTCNow()
			writeMeta(t, meta, true)
		}
		putCors := func(t *testing.T, name string) time.Time {
			t.Helper()
			request(t, http.MethodPut, getBucketCorsURL("", name), testCORSDoc, http.StatusOK)
			return readMeta(t, name).CorsConfigUpdatedAt
		}
		// Evict the cache so the GET must load and publish the persisted state.
		assertCors := func(t *testing.T, name, xml string, at time.Time) {
			t.Helper()
			globalBucketMetadataSys.Remove(name)
			status := http.StatusOK
			if xml == "" {
				status = http.StatusNotFound
			}
			rec := request(t, http.MethodGet, getBucketCorsURL("", name), "", status)
			cfg, residentAt, err := globalBucketMetadataSys.GetResidentCorsConfig(name)
			if xml == "" {
				if !bytes.Contains(rec.Body.Bytes(), []byte("<Code>NoSuchCORSConfiguration</Code>")) || cfg != nil || !errors.Is(err, errConfigNotFound) {
					t.Fatalf("missing CORS: response=%s config=%v err=%v", rec.Body, cfg, err)
				}
			} else if rec.Body.String() != xml || cfg == nil || err != nil || !residentAt.Equal(at) {
				t.Fatalf("CORS mismatch: response=%s config=%v time=%v err=%v", rec.Body, cfg, residentAt, err)
			}
			meta := readRawMeta(t, name)
			if string(meta.CorsConfigXML) != xml || !meta.CorsConfigUpdatedAt.Equal(at) {
				t.Fatalf("persisted CORS = (%q, %v), want (%q, %v)", meta.CorsConfigXML, meta.CorsConfigUpdatedAt, xml, at)
			}
		}
		assertSidecar := func(t *testing.T, name, xml string, at time.Time) {
			t.Helper()
			var sidecar bucketCorsSidecar
			if err := json.Unmarshal(readFile(t, name, bucketCorsSidecarFile), &sidecar); err != nil {
				t.Fatal(err)
			}
			if err := sidecar.validate(); err != nil || sidecar.Bucket != name || !sidecar.BucketCreated.Equal(readMeta(t, name).Created) || string(sidecar.XML) != xml || sidecar.Deleted != (xml == "") || !sidecar.UpdatedAt.Equal(at) {
				t.Fatalf("unexpected sidecar: %+v, err=%v", sidecar, err)
			}
		}
		assertNoSidecar := func(t *testing.T, name string) {
			t.Helper()
			if _, err := readConfig(ctx, obj, pathJoin(bucketMetaPrefix, name, bucketCorsSidecarFile)); !errors.Is(err, errConfigNotFound) {
				t.Fatalf("expected missing sidecar, got %v", err)
			}
		}
		t.Run("three-controls", func(t *testing.T) {
			names := []string{bucket, makeBucket(t, "object"), makeBucket(t, "readonly")}
			times := make([]time.Time, len(names))
			for i, name := range names {
				times[i] = putCors(t, name)
				assertSidecar(t, name, testCORSDoc, times[i])
			}
			rewriteTags(t, names[0])
			objectURL := getPutObjectURL("", names[1], "control-object")
			request(t, http.MethodPut, objectURL, "control content", http.StatusOK)
			for i, name := range names {
				assertCors(t, name, testCORSDoc, times[i])
			}
			tags, _, err := globalBucketMetadataSys.GetTaggingConfig(names[0])
			if err != nil || tags.ToMap()["handoff"] != "updated" {
				t.Fatalf("tag rewrite lost: %v, %v", tags, err)
			}
			if got := request(t, http.MethodGet, objectURL, "", http.StatusOK).Body.String(); got != "control content" {
				t.Fatalf("object control lost: %q", got)
			}
			meta := readRawMeta(t, names[0])
			if err := meta.parseAllConfigs(ctx, obj); err != nil {
				t.Fatal(err)
			}
			if meta.taggingConfig == nil || meta.taggingConfig.ToMap()["handoff"] != "updated" || string(meta.CorsConfigXML) != testCORSDoc || !meta.CorsConfigUpdatedAt.Equal(times[0]) {
				t.Fatal("metadata.bin is missing updated tags or restored CORS")
			}
		})
		t.Run("delete-and-rewrite", func(t *testing.T) {
			name := makeBucket(t, "delete")
			at := putCors(t, name)
			request(t, http.MethodDelete, getBucketCorsURL("", name), "", http.StatusNoContent)
			deletedAt := readMeta(t, name).CorsConfigUpdatedAt
			if !deletedAt.After(at) {
				t.Fatal("delete did not advance CORS timestamp")
			}
			rewriteTags(t, name)
			assertCors(t, name, "", deletedAt)
			assertSidecar(t, name, "", deletedAt)
		})
		for _, stale := range []bool{false, true} {
			name := "recreate"
			if stale {
				name = "stale"
			}
			t.Run(name, func(t *testing.T) {
				name := makeBucket(t, name)
				putCors(t, name)
				old := readMeta(t, name)
				data := readFile(t, name, bucketCorsSidecarFile)
				if err := obj.DeleteBucket(ctx, name, DeleteBucketOptions{}); err != nil {
					t.Fatal(err)
				}
				globalBucketMetadataSys.Remove(name)
				assertNoSidecar(t, name)
				if stale {
					writeFile(t, name, bucketCorsSidecarFile, data)
				}
				if err := obj.MakeBucket(ctx, name, MakeBucketOptions{CreatedAt: old.Created.Add(time.Second)}); err != nil {
					t.Fatal(err)
				}
				assertCors(t, name, "", time.Time{})
				assertNoSidecar(t, name)
			})
		}
		t.Run("upgrade-backfill", func(t *testing.T) {
			name := makeBucket(t, "upgrade")
			meta := readMeta(t, name)
			meta.CorsConfigXML = []byte(testCORSDoc)
			meta.CorsConfigUpdatedAt = UTCNow()
			original := writeMeta(t, meta, false)
			assertNoSidecar(t, name)
			assertCors(t, name, testCORSDoc, meta.CorsConfigUpdatedAt)
			assertSidecar(t, name, testCORSDoc, meta.CorsConfigUpdatedAt)
			if !bytes.Equal(readFile(t, name, bucketMetadataFile), original) {
				t.Fatal("backfill rewrote metadata.bin")
			}
			rewriteTags(t, name)
			assertCors(t, name, testCORSDoc, meta.CorsConfigUpdatedAt)
		})
		t.Run("newer-metadata", func(t *testing.T) {
			name := makeBucket(t, "newer")
			putCors(t, name)
			meta := readMeta(t, name)
			for _, xml := range []string{testSiteReplicationCORSDoc, ""} {
				meta.CorsConfigXML = []byte(xml)
				meta.CorsConfigUpdatedAt = meta.CorsConfigUpdatedAt.Add(time.Second)
				original := writeMeta(t, meta, false)
				assertCors(t, name, xml, meta.CorsConfigUpdatedAt)
				assertSidecar(t, name, xml, meta.CorsConfigUpdatedAt)
				if !bytes.Equal(readFile(t, name, bucketMetadataFile), original) {
					t.Fatal("synchronization rewrote metadata.bin")
				}
				rewriteTags(t, name)
				assertCors(t, name, xml, meta.CorsConfigUpdatedAt)
			}
		})
		t.Run("newer-sidecar", func(t *testing.T) {
			name := makeBucket(t, "newer-sidecar")
			at := putCors(t, name)
			meta := readRawMeta(t, name)
			meta.CorsConfigXML = []byte(testSiteReplicationCORSDoc)
			meta.CorsConfigUpdatedAt = at.Add(-time.Nanosecond)
			writeMeta(t, meta, false)
			assertCors(t, name, testCORSDoc, at)
			assertSidecar(t, name, testCORSDoc, at)
		})
		t.Run("partial-delete-retry", func(t *testing.T) {
			name := makeBucket(t, "partial-delete")
			at := putCors(t, name)
			old, err := globalBucketMetadataSys.Get(name)
			if err != nil {
				t.Fatal(err)
			}
			deletedAt := at.Add(time.Second)
			fault := &corsSidecarWriteFault{
				ObjectLayer: obj,
				key:         pathJoin(bucketMetaPrefix, name, bucketCorsSidecarFile),
				err:         errors.New("injected sidecar write failure"),
			}
			previous := newObjectLayerFn()
			setObjectLayer(fault)
			defer setObjectLayer(previous)
			deleteCors := func() error {
				return globalSiteReplicationSys.PeerBucketCorsConfigHandler(ctx, name, nil, deletedAt)
			}
			assertResidentDeleted := func() {
				t.Helper()
				if cfg, _, err := globalBucketMetadataSys.GetResidentCorsConfig(name); cfg != nil || !errors.Is(err, errConfigNotFound) {
					t.Fatalf("resident CORS after delete: %v, %v", cfg, err)
				}
				meta, err := globalBucketMetadataSys.Get(name)
				if err != nil || len(meta.CorsConfigXML) != 0 || !meta.CorsConfigUpdatedAt.Equal(deletedAt) {
					t.Fatalf("resident tombstone timestamp = %v, err = %v", meta.CorsConfigUpdatedAt, err)
				}
			}
			if err := deleteCors(); !errors.Is(err, fault.err) || !isErrCorsSidecarSync(err) {
				t.Fatalf("delete error = %v, want sidecar write failure", err)
			}
			meta := readRawMeta(t, name)
			if len(meta.CorsConfigXML) != 0 || !meta.CorsConfigUpdatedAt.Equal(deletedAt) {
				t.Fatal("metadata.bin delete did not commit")
			}
			assertSidecar(t, name, testCORSDoc, at)
			assertResidentDeleted()
			// Model a retry arriving on a node whose resident snapshot predates
			// the committed metadata.bin change.
			globalBucketMetadataSys.Set(name, old)
			if cfg, gotAt, err := globalBucketMetadataSys.GetResidentCorsConfig(name); cfg == nil || err != nil || !gotAt.Equal(at) {
				t.Fatalf("expected stale resident snapshot: %v, %v, %v", cfg, gotAt, err)
			}
			if err := deleteCors(); err != nil {
				t.Fatalf("same-timestamp retry: %v", err)
			}
			assertResidentDeleted()
			assertSidecar(t, name, "", deletedAt)
			assertCors(t, name, "", deletedAt)
		})
		t.Run("import-partial-sidecar-failure", func(t *testing.T) {
			name := makeBucket(t, "import-partial")
			oldAt := putCors(t, name)

			tg, err := grid.SetupTestGrid(2)
			if err != nil {
				t.Fatal(err)
			}
			defer tg.Cleanup()
			var peerNotified atomic.Int32
			if err := loadBucketMetadataRPC.Register(tg.Managers[1], func(r *grid.MSS) (grid.NoPayload, *grid.RemoteErr) {
				if r.Get(peerRESTBucket) == name {
					peerNotified.Add(1)
				}
				return grid.NoPayload{}, nil
			}); err != nil {
				t.Fatal(err)
			}
			host, err := xnet.ParseHost(strings.TrimPrefix(tg.Hosts[1], "http://"))
			if err != nil {
				t.Fatal(err)
			}
			oldNotify := globalNotificationSys
			globalNotificationSys = &NotificationSys{peerClients: []*peerRESTClient{{
				host:     host,
				gridConn: func() *grid.Connection { return tg.Managers[0].Connection(tg.Hosts[1]) },
			}}}
			defer func() { globalNotificationSys = oldNotify }()

			fault := &corsSidecarWriteFault{
				ObjectLayer: obj,
				key:         pathJoin(bucketMetaPrefix, name, bucketCorsSidecarFile),
				err:         errors.New("injected import sidecar write failure"),
			}
			previous := newObjectLayerFn()
			setObjectLayer(fault)
			defer setObjectLayer(previous)

			archive := corsZip(t, map[string][]byte{
				name + "/" + bucketCorsConfig:       []byte(testSiteReplicationCORSDoc),
				name + "/" + bucketVersioningConfig: enabledBucketVersioningConfig,
			})
			rec := corsAdminRequest(t, cred, http.MethodPut, "/import-bucket-metadata", archive)
			rpt := corsImportReport(t, rec)
			if !strings.Contains(rpt.Buckets[name].Err, fault.err.Error()) {
				t.Fatalf("import error = %q, want %q", rpt.Buckets[name].Err, fault.err.Error())
			}
			if got := peerNotified.Load(); got != 1 {
				t.Fatalf("peer LoadBucketMetadata notifications = %d, want 1", got)
			}
			if cfg, gotAt, err := globalBucketMetadataSys.GetResidentCorsConfig(name); cfg == nil || err != nil || !gotAt.After(oldAt) {
				t.Fatalf("resident CORS after partial import: %v, %v, %v", cfg, gotAt, err)
			}
			if resident, err := globalBucketMetadataSys.Get(name); err != nil || string(resident.CorsConfigXML) != testSiteReplicationCORSDoc || resident.versioningConfig == nil || !resident.versioningConfig.Enabled() {
				t.Fatalf("resident metadata after partial import: cors=%q versioning=%v err=%v", resident.CorsConfigXML, resident.versioningConfig, err)
			}
			assertSidecar(t, name, testCORSDoc, oldAt)

			// Retrying the import after the transient error completes sidecar sync.
			rec = corsAdminRequest(t, cred, http.MethodPut, "/import-bucket-metadata", archive)
			rpt = corsImportReport(t, rec)
			if rpt.Buckets[name].Err != "" {
				t.Fatalf("retry import error = %q, want empty", rpt.Buckets[name].Err)
			}
			if got := peerNotified.Load(); got != 2 {
				t.Fatalf("peer LoadBucketMetadata notifications after retry = %d, want 2", got)
			}
			finalAt := readRawMeta(t, name).CorsConfigUpdatedAt
			assertSidecar(t, name, testSiteReplicationCORSDoc, finalAt)
			assertCors(t, name, testSiteReplicationCORSDoc, finalAt)
		})
		t.Run("legacy-invalid-xml", func(t *testing.T) {
			const invalid = `<CORSConfiguration><CORSRule><AllowedOrigin>https://app.example.com</AllowedOrigin><AllowedMethod>get</AllowedMethod></CORSRule></CORSConfiguration>`
			for _, method := range []string{http.MethodDelete, http.MethodPut} {
				t.Run(method, func(t *testing.T) {
					name := makeBucket(t, "invalid-"+strings.ToLower(method))
					meta := readRawMeta(t, name)
					meta.CorsConfigXML = []byte(invalid)
					meta.CorsConfigUpdatedAt = UTCNow()
					original := writeMeta(t, meta, false)
					assertNoSidecar(t, name)
					assertInvalid := func() {
						t.Helper()
						globalBucketMetadataSys.Remove(name)
						request(t, http.MethodGet, getBucketCorsURL("", name), "", http.StatusInternalServerError)
						if cfg, gotAt, err := globalBucketMetadataSys.GetResidentCorsConfig(name); cfg != nil || err == nil || errors.Is(err, errConfigNotFound) || !gotAt.Equal(meta.CorsConfigUpdatedAt) {
							t.Fatalf("legacy invalid CORS: %v, %v, %v", cfg, gotAt, err)
						}
						assertSidecar(t, name, invalid, meta.CorsConfigUpdatedAt)
					}
					assertInvalid()
					if !bytes.Equal(original, readFile(t, name, bucketMetadataFile)) {
						t.Fatal("legacy sidecar backfill rewrote metadata.bin")
					}
					rewriteTags(t, name)
					assertInvalid()
					restored := readRawMeta(t, name)
					if err := restored.parseAllConfigs(ctx, obj); err != nil {
						t.Fatal(err)
					}
					if string(restored.CorsConfigXML) != invalid || !restored.CorsConfigUpdatedAt.Equal(meta.CorsConfigUpdatedAt) || restored.corsConfigErr == nil || restored.taggingConfig == nil || restored.taggingConfig.ToMap()["handoff"] != "updated" {
						t.Fatal("legacy invalid CORS or updated tags missing from metadata.bin")
					}
					xml, status := "", http.StatusNoContent
					if method == http.MethodPut {
						xml, status = testCORSDoc, http.StatusOK
					}
					request(t, method, getBucketCorsURL("", name), xml, status)
					repairedAt := readRawMeta(t, name).CorsConfigUpdatedAt
					if !repairedAt.After(meta.CorsConfigUpdatedAt) {
						t.Fatal("repair did not advance CORS timestamp")
					}
					assertCors(t, name, xml, repairedAt)
					assertSidecar(t, name, xml, repairedAt)
				})
			}
		})
		t.Run("corrupt-sidecar-repair", func(t *testing.T) {
			name := makeBucket(t, "corrupt")
			at := putCors(t, name)
			writeFile(t, name, bucketCorsSidecarFile, []byte("{broken"))
			assertCors(t, name, testCORSDoc, at)
			assertSidecar(t, name, testCORSDoc, at)
			for _, method := range []string{http.MethodDelete, http.MethodPut} {
				rewriteTags(t, name)
				writeFile(t, name, bucketCorsSidecarFile, []byte("{broken"))
				globalBucketMetadataSys.Remove(name)
				request(t, http.MethodGet, getBucketCorsURL("", name), "", http.StatusInternalServerError)
				if cfg, _, err := globalBucketMetadataSys.GetResidentCorsConfig(name); cfg != nil || err == nil || errors.Is(err, errConfigNotFound) {
					t.Fatalf("corrupt sidecar resident state: %v, %v", cfg, err)
				}
				tags, _, err := globalBucketMetadataSys.GetTaggingConfig(name)
				if err != nil || tags.ToMap()["handoff"] != "updated" {
					t.Fatalf("corrupt sidecar hid tags: %v, %v", tags, err)
				}
				xml, status := "", http.StatusNoContent
				if method == http.MethodPut {
					xml, status = testCORSDoc, http.StatusOK
				}
				request(t, method, getBucketCorsURL("", name), xml, status)
				meta := readMeta(t, name)
				if meta.CorsConfigUpdatedAt.IsZero() {
					t.Fatal("repair did not store timestamp")
				}
				assertCors(t, name, xml, meta.CorsConfigUpdatedAt)
				assertSidecar(t, name, xml, meta.CorsConfigUpdatedAt)
			}
		})
	})
}
