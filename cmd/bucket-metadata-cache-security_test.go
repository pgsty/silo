// Copyright (c) 2026 Feng Ruohang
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
	"context"
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/event"
	xhttp "github.com/minio/minio/internal/http"
)

type metadataCacheLoadBarrier struct {
	ObjectLayer
	key    string
	onRead func()
	once   sync.Once
}

func (b *metadataCacheLoadBarrier) GetObjectNInfo(ctx context.Context, bucket, key string, rs *HTTPRangeSpec, h http.Header, opts ObjectOptions) (*GetObjectReader, error) {
	r, err := b.ObjectLayer.GetObjectNInfo(ctx, bucket, key, rs, h, opts)
	if bucket == minioMetaBucket && key == b.key {
		b.once.Do(b.onRead)
	}
	return r, err
}

func TestBucketMetadataLoadPreservesConcurrentPublication(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t,
		objAPITest: func(obj ObjectLayer, backend, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
			// Disk has the old unlocked config; a concurrent publication enables
			// lock and versioning after the cache miss has started loading it.
			enableBucketObjectLock(t, bucket)
			newer, err := globalBucketMetadataSys.Get(bucket)
			if err != nil {
				t.Fatal(err)
			}
			globalBucketMetadataSys.Remove(bucket)
			read, resume := make(chan struct{}), make(chan struct{})
			barrier := &metadataCacheLoadBarrier{
				ObjectLayer: obj,
				key:         pathJoin(bucketMetaPrefix, bucket, bucketMetadataFile),
				onRead:      func() { close(read); <-resume },
			}
			previous := newObjectLayerFn()
			setObjectLayer(barrier)
			defer setObjectLayer(previous)
			release := sync.OnceFunc(func() { close(resume) })
			defer release()
			type result struct {
				meta     BucketMetadata
				reloaded bool
				err      error
			}
			done := make(chan result, 1)
			go func() {
				meta, reloaded, err := globalBucketMetadataSys.GetConfig(t.Context(), bucket)
				done <- result{meta, reloaded, err}
			}()
			select {
			case <-read:
			case <-time.After(10 * time.Second):
				t.Fatal("metadata load did not reach disk")
			}
			globalBucketMetadataSys.Set(bucket, newer)
			release()
			select {
			case got := <-done:
				if got.err != nil || got.reloaded || got.meta.objectLockConfig == nil || got.meta.objectLockConfig.ObjectLockEnabled != "Enabled" {
					t.Fatalf("%s: stale load replaced the publication: %+v", backend, got)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("metadata load did not finish")
			}
			cached, err := globalBucketMetadataSys.Get(bucket)
			if err != nil || cached.objectLockConfig == nil || cached.objectLockConfig.ObjectLockEnabled != "Enabled" {
				t.Fatalf("cached lock lost: %+v %v", cached, err)
			}
		},
	})
}

func TestGetNotificationPreservesCachedRules(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t:         t,
		endpoints: []string{"GetBucketNotification"},
		objAPITest: func(_ ObjectLayer, backend, bucket string, api http.Handler, cred auth.Credentials, t *testing.T) {
			meta, err := globalBucketMetadataSys.Get(bucket)
			if err != nil {
				t.Fatal(err)
			}
			// The bucket metadata is available before the target registers.
			id := event.TargetID{ID: "test", Name: "webhook"}
			arn := id.ToARN("us-west-2")
			q := event.Queue{ARN: arn}
			q.Events = []event.Name{event.ObjectCreatedPut}
			meta.notificationConfig = &event.Config{QueueList: []event.Queue{q}}
			globalBucketMetadataSys.Set(bucket, meta)

			req, err := newTestSignedRequestV4(http.MethodGet, getPutNotificationURL("", bucket), 0, nil, cred.AccessKey, cred.SecretKey, nil)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: %d %s", backend, rec.Code, rec.Body)
			}

			var response event.Config
			if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if len(response.QueueList) != 0 {
				t.Fatalf("%s: returned an unregistered target", backend)
			}

			cached, err := globalBucketMetadataSys.Get(bucket)
			if err != nil {
				t.Fatal(err)
			}
			if queues := cached.notificationConfig.QueueList; len(queues) != 1 || queues[0].ARN != arn {
				t.Fatalf("%s: GET changed cached queues: %+v", backend, queues)
			}
			matches := cached.notificationConfig.ToRulesMap().Match(event.ObjectCreatedPut, "a")
			if _, ok := matches[id]; !ok {
				t.Errorf("%s: GET removed cached rule for %v", backend, id)
			}
		},
	})
}

type startupWebhook struct{ event.Target }

func (startupWebhook) ID() event.TargetID       { return event.TargetID{ID: "test", Name: "webhook"} }
func (startupWebhook) Store() event.TargetStore { return nil }
func (startupWebhook) Save(event.Event) error   { return nil }

func TestNotificationStartupAdmission(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t,
		objAPITest: func(obj ObjectLayer, backend, bucket string, api http.Handler, cred auth.Credentials, t *testing.T) {
			target := startupWebhook{}
			queue := event.Queue{ARN: target.ID().ToARN("")}
			queue.Events = []event.Name{event.ObjectCreatedPut}
			config, err := xml.Marshal(event.Config{QueueList: []event.Queue{queue}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = globalBucketMetadataSys.Update(t.Context(), bucket, bucketNotificationConfig, config); err != nil {
				t.Fatal(err)
			}

			// Restart with a registered target, an empty cache and no send workers.
			oldSys, oldEndpoints, oldNotifier := globalBucketMetadataSys, globalEndpoints, globalEventNotifier
			defer func() {
				globalBucketMetadataSys, globalEndpoints, globalEventNotifier = oldSys, oldEndpoints, oldNotifier
			}()
			globalEndpoints = EndpointServerPools{{SetCount: 1}}
			globalEventNotifier = NewEventNotifier(t.Context())
			if err := globalEventNotifier.targetList.Add(target); err != nil {
				t.Fatal(err)
			}
			sys := NewBucketMetadataSys()
			globalBucketMetadataSys = sys
			sys.loadingNotifications.Store(true)

			check := func(method, path string, headers map[string]string, want int) {
				t.Helper()
				req, err := newTestSignedRequestV4(method, path, 0, nil, cred.AccessKey, cred.SecretKey, headers)
				if err != nil {
					t.Fatal(err)
				}
				// POST policy requests carry their signature in the form.
				if isRequestPostPolicySignatureV4(req) {
					req.Header.Del(xhttp.Authorization)
				}
				rec := httptest.NewRecorder()
				api.ServeHTTP(rec, req)
				if rec.Code != want {
					t.Errorf("%s: %s %s %v: got %d, want %d: %s", backend, method, path, headers, rec.Code, want, rec.Body)
					return
				}
				if want == http.StatusServiceUnavailable {
					// HEAD and GetObjectAttributes report the error in headers.
					code := rec.Header().Get(xMinIOErrCodeHeader)
					if code == "" {
						code = apiErrorCode(t, rec)
					}
					if code != "XMinioServerNotInitialized" {
						t.Errorf("%s: %s %s: unexpected startup error %q", backend, method, path, code)
					}
				}
			}

			b := "/" + bucket
			notification := b + "?notification"
			key := b + "/early"
			check(http.MethodGet, "/", nil, http.StatusOK)
			check(http.MethodHead, b, nil, http.StatusOK)
			check(http.MethodGet, b+"?list-type=2", nil, http.StatusOK)
			check(http.MethodGet, b+"?location", nil, http.StatusOK)
			for _, r := range []struct {
				method, path string
				headers      map[string]string
			}{
				{http.MethodGet, notification, nil},
				{http.MethodPut, notification, nil},
				{http.MethodHead, key, nil},
				{http.MethodGet, key + "?attributes", nil},
				{http.MethodGet, key, nil},
				{http.MethodPut, key, nil},
				{http.MethodDelete, key, nil},
				{http.MethodPut, key, map[string]string{xhttp.AmzCopySource: b + "/src"}},
				{http.MethodPut, key, map[string]string{xhttp.AmzSnowballExtract: "true"}},
				{http.MethodPost, key + "?uploadId=id", nil},
				{http.MethodPost, key + "?select&select-type=2", nil},
				{http.MethodPost, key + "?restore", nil},
				{http.MethodPut, key + "?tagging", nil},
				{http.MethodDelete, key + "?tagging", nil},
				{http.MethodGet, key + "?retention", nil},
				{http.MethodPut, key + "?retention", nil},
				{http.MethodGet, key + "?legal-hold", nil},
				{http.MethodPut, key + "?legal-hold", nil},
				{http.MethodPut, b, nil},
				{http.MethodPost, b, map[string]string{xhttp.ContentType: "multipart/form-data; boundary=test"}},
				{http.MethodPost, b + "?delete", nil},
				{http.MethodDelete, "/missing-bucket", nil},
			} {
				check(r.method, r.path, r.headers, http.StatusServiceUnavailable)
			}

			var blockedDuringScan bool
			layer := &metadataCacheLoadBarrier{
				ObjectLayer: obj,
				key:         pathJoin(bucketMetaPrefix, bucket, bucketMetadataFile),
				onRead:      func() { blockedDuringScan = sys.loadingNotifications.Load() },
			}
			if err := sys.Init(t.Context(), []string{bucket}, layer); err != nil {
				t.Fatal(err)
			}
			if !blockedDuringScan {
				t.Fatal("event requests were admitted before the scan read the bucket rules")
			}
			check(http.MethodGet, notification, nil, http.StatusOK)
			check(http.MethodHead, key, nil, http.StatusNotFound)
			check(http.MethodPut, key, nil, http.StatusOK)
			stats := globalEventNotifier.targetList.Stats()
			if got := stats.CurrentQueuedCalls + stats.TotalEvents; got != 1 {
				t.Errorf("%s: got %d events after retry, want 1", backend, got)
			}
		},
	})
}

func TestBucketMetadataStartupLoad(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t,
		objAPITest: func(obj ObjectLayer, backend, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
			sys := NewBucketMetadataSys()
			sys.objAPI = obj
			sys.concurrentLoad(t.Context(), []string{bucket})
			meta, err := sys.Get(bucket)
			if err != nil || meta.Created.IsZero() {
				t.Fatalf("%s: initial load: created=%v err=%v", backend, meta.Created, err)
			}

			// Start again with an empty cache. Publish a notification change
			// while the startup worker is reading the original configuration.
			sys.Reset()
			target := event.TargetID{ID: "photos", Name: "webhook"}
			arn := target.ToARN("us-west-2")
			queue := event.Queue{ARN: arn}
			queue.Events = []event.Name{event.ObjectCreatedPut}
			meta.notificationConfig = &event.Config{QueueList: []event.Queue{queue}}
			defer globalEventNotifier.RemoveNotification(bucket)

			sys.objAPI = &metadataCacheLoadBarrier{
				ObjectLayer: obj,
				key:         pathJoin(bucketMetaPrefix, bucket, bucketMetadataFile),
				onRead:      func() { sys.Set(bucket, meta) },
			}
			sys.concurrentLoad(t.Context(), []string{bucket})

			got, err := sys.Get(bucket)
			if err != nil || got.notificationConfig == nil || len(got.notificationConfig.QueueList) != 1 {
				t.Fatalf("%s: missing published notification configuration: %+v err=%v", backend, got.notificationConfig, err)
			}
			if gotARN := got.notificationConfig.QueueList[0].ARN; gotARN != arn {
				t.Errorf("%s: startup changed the published queue ARN from %v to %v", backend, arn, gotARN)
			}
			targets := globalEventNotifier.rulesForBucket(bucket).Match(event.ObjectCreatedPut, "image.jpg")
			if _, ok := targets[target]; !ok {
				t.Fatalf("%s: startup did not install the published target: %v", backend, targets)
			}
		},
	})
}

// metadataCacheTestLayer models a bucket with no stored metadata files.
type metadataCacheTestLayer struct {
	ObjectLayer
	reads     int
	bucketErr error
}

func (l *metadataCacheTestLayer) GetObjectNInfo(context.Context, string, string, *HTTPRangeSpec, http.Header, ObjectOptions) (*GetObjectReader, error) {
	l.reads++
	return nil, errFileNotFound
}

func (l *metadataCacheTestLayer) GetBucketInfo(_ context.Context, bucket string, opts BucketOptions) (BucketInfo, error) {
	if !opts.NoMetadata {
		return BucketInfo{}, errInvalidArgument
	}
	return BucketInfo{Name: bucket}, l.bucketErr
}

func TestBucketMetadataCacheMiss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const bucket = "new-bucket"
		layer := &metadataCacheTestLayer{bucketErr: BucketNotFound{Bucket: bucket}}
		sys := NewBucketMetadataSys()

		// A full miss cache must still make room for a new lookup.
		for i := range maxBucketMetadataMisses {
			sys.absent[strconv.Itoa(i)] = bucketMetadataMiss{expires: time.Now().Add(bucketMetadataMissTTL)}
		}
		checkDefaults := func() {
			t.Helper()
			meta, reloaded, err := sys.getConfig(t.Context(), layer, bucket)
			if err != nil || reloaded || meta.Name != bucket || meta.versioningConfig == nil || !meta.Created.IsZero() {
				t.Fatalf("expected defaults, got name=%q created=%v reloaded=%v err=%v", meta.Name, meta.Created, reloaded, err)
			}
			if _, err := sys.Get(bucket); !errors.Is(err, errConfigNotFound) || sys.Count() != 0 {
				t.Fatalf("defaults became resident: count=%d err=%v", sys.Count(), err)
			}
		}
		checkDefaults()
		if len(sys.absent) > maxBucketMetadataMisses {
			t.Fatalf("retained %d misses", len(sys.absent))
		}
		reads := layer.reads
		checkDefaults()
		if reads == 0 || layer.reads != reads {
			t.Fatal("repeated lookup reread metadata before expiry")
		}

		// A bucket can exist on disk without a metadata file or a local publication.
		layer.bucketErr = nil
		time.Sleep(bucketMetadataMissTTL)
		meta, reloaded, err := sys.getConfig(t.Context(), layer, bucket)
		if err != nil || !reloaded || meta.Name != bucket || sys.Count() != 1 {
			t.Fatalf("bucket not loaded after expiry: count=%d reloaded=%v err=%v", sys.Count(), reloaded, err)
		}
		if _, err := sys.Get(bucket); err != nil {
			t.Fatal(err)
		}
	})
}

func TestBucketMetadataCacheRetry(t *testing.T) {
	const bucket = "existing-bucket"
	layer := &metadataCacheTestLayer{bucketErr: context.DeadlineExceeded}
	sys := NewBucketMetadataSys()
	sys.initialized = true

	meta, reloaded, err := sys.getConfig(t.Context(), layer, bucket)
	if err != nil || reloaded || meta.Name != bucket {
		t.Fatalf("unexpected result after transient bucket lookup error: reloaded=%v err=%v", reloaded, err)
	}
	if sys.Count() != 0 || len(sys.absent) != 0 {
		t.Fatal("transient bucket lookup error was cached")
	}
	sys.Lock()
	sys.noteLoadFailure(bucket)
	sys.Unlock()
	layer.bucketErr = BucketNotFound{Bucket: bucket}
	if _, reloaded, err := sys.getConfig(t.Context(), layer, bucket); err != nil || reloaded {
		t.Fatalf("unexpected result for failed load: reloaded=%v err=%v", reloaded, err)
	}
	if _, _, err := sys.GetResidentCorsConfig(bucket); !errors.Is(err, errBucketMetadataNotInitialized) {
		t.Fatalf("lost load failure marker: %v", err)
	}
	layer.bucketErr = nil
	if _, reloaded, err := sys.getConfig(t.Context(), layer, bucket); err != nil || !reloaded {
		t.Fatalf("failed load was not retried: reloaded=%v err=%v", reloaded, err)
	}
}

func TestBucketMetadataCachePublication(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t,
		objAPITest: func(_ ObjectLayer, backend, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
			sys := NewBucketMetadataSys()
			meta, reloaded, err := sys.GetConfig(t.Context(), bucket)
			if err != nil || !reloaded || meta.Created.IsZero() {
				t.Fatalf("%s: stored metadata not loaded: reloaded=%v err=%v", backend, reloaded, err)
			}
			const name = "published-bucket"
			if _, _, err := sys.GetConfig(t.Context(), name); err != nil {
				t.Fatal(err)
			}
			if _, ok := sys.absent[name]; !ok {
				t.Fatalf("%s: expected a cached miss", backend)
			}
			published := newBucketMetadata(name)
			published.Created = meta.Created
			sys.Set(name, published)
			if got, reloaded, err := sys.GetConfig(t.Context(), name); err != nil || reloaded || !got.Created.Equal(published.Created) {
				t.Fatalf("%s: publication not visible: created=%v reloaded=%v err=%v", backend, got.Created, reloaded, err)
			}
		},
	})
}

func TestBulkDeleteVersionLockWithStaleBucketCache(t *testing.T) {
	for _, pools := range []int{1, 2} {
		z, _ := bulkDeletePools(t, pools)
		bucket, router, err := initAPIHandlerTest(t.Context(), z, nil, MakeBucketOptions{LockEnabled: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, protection := range batchLockKinds {
			oi := batchPutVersion(t, z, bucket, protection, batchLockMeta(protection))
			saved, err := globalBucketMetadataSys.Get(bucket)
			if err != nil {
				t.Fatal(err)
			}
			globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, bulkDeleteLockRequest(t, bucket, protection, oi.VersionID))
			globalBucketMetadataSys.Set(bucket, saved)
			var response DeleteObjectsResponse
			if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if rec.Code != http.StatusOK || len(response.Errors) != 1 || len(response.DeletedObjects) != 0 || !batchVersionExists(t, z, bucket, protection, oi.VersionID) {
				t.Fatalf("pools=%d %s: stale bucket cache bypassed version lock: %s", pools, protection, rec.Body.String())
			}
		}
	}
}
