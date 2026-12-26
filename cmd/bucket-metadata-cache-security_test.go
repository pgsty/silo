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
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/minio/madmin-go/v3"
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

type startupWebhook struct {
	event.Target
	received chan event.Event
}

func (startupWebhook) ID() event.TargetID       { return event.TargetID{ID: "test", Name: "webhook"} }
func (startupWebhook) Store() event.TargetStore { return nil }

func (target startupWebhook) Save(ev event.Event) error {
	select {
	case target.received <- ev:
	default:
	}
	return nil
}

func TestNotificationStartupAdmission(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t,
		objAPITest: func(obj ObjectLayer, backend, bucket string, api http.Handler, cred auth.Credentials, t *testing.T) {
			target := startupWebhook{}
			config := notificationPutConfig(t, target.ID())
			if _, err := globalBucketMetadataSys.Update(t.Context(), bucket, bucketNotificationConfig, config); err != nil {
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

			// With synchronous boot a PUT can enter maxClients before the scan.
			// It must use the rules available when services unfreeze.
			req, err := newTestSignedRequestV4(http.MethodPut, key, 0, nil, cred.AccessKey, cred.SecretKey, nil)
			if err != nil {
				t.Fatal(err)
			}
			freezeServices()
			resume := sync.OnceFunc(unfreezeServices)
			rec := httptest.NewRecorder()
			done := make(chan struct{})
			incoming := globalHTTPStats.s3RequestsIncoming.Load()
			go func() {
				defer close(done)
				api.ServeHTTP(rec, req)
			}()
			defer func() { resume(); <-done }()
			deadline := time.Now().Add(5 * time.Second)
			for globalHTTPStats.s3RequestsIncoming.Load() == incoming {
				if time.Now().After(deadline) {
					t.Fatal("PUT did not reach maxClients")
				}
				time.Sleep(time.Millisecond)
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
			select {
			case <-done:
				t.Fatal("PUT finished while services were frozen")
			default:
			}
			resume()
			<-done
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: queued PUT returned %d after startup: %s", backend, rec.Code, rec.Body)
			}
			check(http.MethodGet, notification, nil, http.StatusOK)
			check(http.MethodHead, key, nil, http.StatusOK)
			stats := globalEventNotifier.targetList.Stats()
			if got := stats.CurrentQueuedCalls + stats.TotalEvents; got != 1 {
				t.Errorf("%s: got %d events after unfreeze, want 1", backend, got)
			}
		},
	})
}

type notificationMetadataFault struct {
	ObjectLayer
	key     string
	offline atomic.Bool
}

func (l *notificationMetadataFault) GetObjectNInfo(ctx context.Context, bucket, key string, rs *HTTPRangeSpec, h http.Header, opts ObjectOptions) (*GetObjectReader, error) {
	if bucket == minioMetaBucket && key == l.key && l.offline.Load() {
		return nil, errDiskNotFound
	}
	return l.ObjectLayer.GetObjectNInfo(ctx, bucket, key, rs, h, opts)
}

func notificationPutConfig(t *testing.T, target event.TargetID) []byte {
	t.Helper()
	queue := event.Queue{ARN: target.ToARN("")}
	queue.Events = []event.Name{event.ObjectCreatedPut}
	data, err := xml.Marshal(event.Config{QueueList: []event.Queue{queue}})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestNotificationStartupRecovery(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t,
		objAPITest: func(obj ObjectLayer, backend, failed string, api http.Handler, cred auth.Credentials, t *testing.T) {
			const control = "control"
			if err := obj.MakeBucket(t.Context(), control, MakeBucketOptions{}); err != nil {
				t.Fatal(err)
			}
			config := notificationPutConfig(t, (startupWebhook{}).ID())
			for _, bucket := range []string{failed, control} {
				if _, err := globalBucketMetadataSys.Update(t.Context(), bucket, bucketNotificationConfig, config); err != nil {
					t.Fatal(err)
				}
			}

			oldEndpoints := globalEndpoints
			globalEndpoints = EndpointServerPools{{SetCount: 1}}
			globalAPIConfig.mu.Lock()
			oldSyncEvents := globalAPIConfig.syncEvents
			globalAPIConfig.syncEvents = true
			globalAPIConfig.mu.Unlock()
			defer func() {
				globalEndpoints = oldEndpoints
				globalAPIConfig.mu.Lock()
				globalAPIConfig.syncEvents = oldSyncEvents
				globalAPIConfig.mu.Unlock()
			}()

			for _, first := range []string{"PutObject", "GetBucketNotification", "ListBuckets", "ListBucketsDuringStartup"} {
				t.Run(backend+"/"+first, func(t *testing.T) {
					oldSys, oldNotifier, oldLayer := globalBucketMetadataSys, globalEventNotifier, newObjectLayerFn()
					defer func() {
						globalBucketMetadataSys, globalEventNotifier = oldSys, oldNotifier
						setObjectLayer(oldLayer)
					}()
					target := startupWebhook{received: make(chan event.Event, 8)}
					globalEventNotifier = NewEventNotifier(t.Context())
					if err := globalEventNotifier.targetList.Add(target); err != nil {
						t.Fatal(err)
					}
					sys := NewBucketMetadataSys()
					globalBucketMetadataSys = sys
					sys.loadingNotifications.Store(true)
					fault := &notificationMetadataFault{
						ObjectLayer: obj,
						key:         pathJoin(bucketMetaPrefix, failed, bucketMetadataFile),
					}
					fault.offline.Store(true)
					setObjectLayer(fault)

					request := func(method, path string) *http.Request {
						t.Helper()
						req, err := newTestSignedRequestV4(method, path, 0, nil, cred.AccessKey, cred.SecretKey, nil)
						if err != nil {
							t.Fatal(err)
						}
						return req
					}
					serve := func(req *http.Request, want int) *httptest.ResponseRecorder {
						t.Helper()
						rec := httptest.NewRecorder()
						api.ServeHTTP(rec, req)
						if rec.Code != want {
							t.Fatalf("%s %s: status %d, want %d: %s", req.Method, req.URL, rec.Code, want, rec.Body)
						}
						return rec
					}
					put := func(bucket, key string) {
						t.Helper()
						serve(request(http.MethodPut, "/"+bucket+"/"+key), http.StatusOK)
						select {
						case ev := <-target.received:
							if ev.EventName != event.ObjectCreatedPut || ev.S3.Bucket.Name != bucket || ev.S3.Object.Key != key {
								t.Fatalf("unexpected event: %+v", ev)
							}
						default:
							t.Fatalf("no event received for %s/%s", bucket, key)
						}
						if len(target.received) != 0 {
							t.Fatal("received duplicate events")
						}
					}

					var scanLayer ObjectLayer = fault
					var listed *httptest.ResponseRecorder
					var listCacheErr error
					if first == "ListBucketsDuringStartup" {
						list := request(http.MethodGet, "/")
						listed = httptest.NewRecorder()
						scanLayer = &metadataCacheLoadBarrier{
							ObjectLayer: fault,
							key:         fault.key,
							onRead: func() {
								// The scan already has its read error. Let ListBuckets recover
								// from storage before the scan processes that error.
								fault.offline.Store(false)
								api.ServeHTTP(listed, list)
								_, listCacheErr = sys.Get(failed)
							},
						}
					}
					if err := sys.Init(t.Context(), []string{failed, control}, scanLayer); err != nil {
						t.Fatal(err)
					}
					if listed != nil {
						if listed.Code != http.StatusOK || listCacheErr != nil {
							t.Fatalf("early ListBuckets did not load metadata: %d %s, %v", listed.Code, listed.Body, listCacheErr)
						}
					} else if _, err := sys.Get(failed); !errors.Is(err, errConfigNotFound) {
						t.Fatalf("expected a cold cache for %s: %v", failed, err)
					}

					notification := getPutNotificationURL("", failed)
					if first == "PutObject" {
						key := "/" + failed + "/before"
						for _, route := range []struct {
							method, path string
							headersOnly  bool
						}{
							{http.MethodPut, key, false},
							{http.MethodGet, notification, false},
							{http.MethodHead, key, true},
							{http.MethodGet, key + "?attributes", true},
						} {
							rec := serve(request(route.method, route.path), http.StatusServiceUnavailable)
							var code string
							if route.headersOnly {
								if rec.Body.Len() != 0 {
									t.Fatalf("%s %s returned an error body: %s", route.method, route.path, rec.Body)
								}
								code = rec.Header().Get(xMinIOErrCodeHeader)
							} else {
								code = apiErrorCode(t, rec)
							}
							if code != "XMinioServerNotInitialized" {
								t.Fatalf("%s %s: unexpected error code %q", route.method, route.path, code)
							}
						}
						if _, err := obj.GetObjectInfo(t.Context(), failed, "before", ObjectOptions{}); !isErrObjectNotFound(err) {
							t.Fatalf("blocked PUT left an object or an unexpected error: %v", err)
						}
						put(control, "ok")
						if _, err := sys.Get(failed); !errors.Is(err, errConfigNotFound) {
							t.Fatalf("failed bucket became resident while storage was offline: %v", err)
						}
					}

					fault.offline.Store(false)
					switch first {
					case "PutObject":
						// A throttled request must not even start metadata recovery.
						func() {
							globalAPIConfig.mu.Lock()
							pool := globalAPIConfig.requestsPool
							globalAPIConfig.requestsPool = make(chan struct{})
							globalAPIConfig.mu.Unlock()
							defer func() {
								globalAPIConfig.mu.Lock()
								globalAPIConfig.requestsPool = pool
								globalAPIConfig.mu.Unlock()
							}()
							serve(request(http.MethodPut, "/"+failed+"/busy"), http.StatusTooManyRequests)
							if _, err := sys.Get(failed); !errors.Is(err, errConfigNotFound) {
								t.Fatal("throttled PUT loaded bucket metadata")
							}
						}()
					case "GetBucketNotification":
						rec := serve(request(http.MethodGet, notification), http.StatusOK)
						var response event.Config
						if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil {
							t.Fatal(err)
						}
						wantARN := target.ID().ToARN(globalSite.Region())
						if len(response.QueueList) != 1 || response.QueueList[0].ARN != wantARN {
							t.Fatalf("notification queues = %+v, want one queue with ARN %s", response.QueueList, wantARN)
						}
					case "ListBuckets":
						serve(request(http.MethodGet, "/"), http.StatusOK)
					}
					if first != "PutObject" {
						if _, err := sys.Get(failed); err != nil {
							t.Fatalf("expected metadata to be resident before PUT: %v", err)
						}
					}
					put(failed, "after-"+first)
				})
			}
		},
	})
}

// The startup scan marks a listed bucket as failed when another node deletes it
// before its turn. That name must behave like any missing bucket.
func TestNotificationStartupDeletedBucket(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t,
		objAPITest: func(obj ObjectLayer, backend, _ string, api http.Handler, cred auth.Credentials, t *testing.T) {
			const deleted = "deleted"
			oldSys, oldNotifier, oldEndpoints := globalBucketMetadataSys, globalEventNotifier, globalEndpoints
			defer func() {
				globalBucketMetadataSys, globalEventNotifier, globalEndpoints = oldSys, oldNotifier, oldEndpoints
			}()
			globalEndpoints = EndpointServerPools{{SetCount: 1}}
			globalEventNotifier = NewEventNotifier(t.Context())
			if err := globalEventNotifier.targetList.Add(startupWebhook{}); err != nil {
				t.Fatal(err)
			}
			sys := NewBucketMetadataSys()
			globalBucketMetadataSys = sys
			if err := sys.Init(t.Context(), []string{deleted}, obj); err != nil {
				t.Fatal(err)
			}

			// A peer may reuse the name before DeleteObjects runs. Reject
			// the stale request before dispatching it to the object layer.
			gate := &bulkDeleteLockBarrier{ObjectLayer: obj, entered: make(chan struct{}), release: make(chan struct{})}
			close(gate.release)
			setObjectLayer(gate)
			defer setObjectLayer(obj)
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, bulkDeleteLockRequest(t, deleted, "victim", ""))
			select {
			case <-gate.entered:
				t.Fatal("bulk delete reached storage after a confirmed bucket miss")
			default:
			}
			if rec.Code != http.StatusNotFound || apiErrorCode(t, rec) != "NoSuchBucket" {
				t.Fatalf("%s: bulk delete on missing bucket: %d %s", backend, rec.Code, rec.Body)
			}
			rec = httptest.NewRecorder()
			api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/"+deleted+"/key", nil))
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s: anonymous request disclosed bucket status: %d", backend, rec.Code)
			}

			for _, tc := range []struct {
				method, path string
				want         int
			}{
				{http.MethodPut, "/" + deleted + "/key", http.StatusNotFound},
				{http.MethodGet, "/" + deleted + "/key", http.StatusNotFound},
				{http.MethodDelete, "/" + deleted, http.StatusNotFound},
				{http.MethodPut, "/" + deleted, http.StatusOK},
				{http.MethodPut, "/" + deleted + "/key", http.StatusOK},
			} {
				req, err := newTestSignedRequestV4(tc.method, tc.path, 0, nil, cred.AccessKey, cred.SecretKey, nil)
				if err != nil {
					t.Fatal(err)
				}
				rec := httptest.NewRecorder()
				api.ServeHTTP(rec, req)
				if rec.Code != tc.want {
					t.Errorf("%s: %s %s returned %d, want %d: %s", backend, tc.method, tc.path, rec.Code, tc.want, rec.Body)
				}
			}
		},
	})
}

type notificationMetadataSnapshot struct {
	ObjectLayer
	data []byte
}

func (l notificationMetadataSnapshot) GetObjectNInfo(_ context.Context, _ string, key string, _ *HTTPRangeSpec, _ http.Header, _ ObjectOptions) (*GetObjectReader, error) {
	if !bytes.HasSuffix([]byte(key), []byte("/"+bucketMetadataFile)) {
		return nil, errFileNotFound
	}
	return &GetObjectReader{Reader: bytes.NewReader(l.data)}, nil
}

func TestBucketMetadataNotificationRecoveryPreservesPublication(t *testing.T) {
	const bucket = "failed"
	oldTarget := event.TargetID{ID: "old", Name: "webhook"}
	newTarget := event.TargetID{ID: "new", Name: "webhook"}
	old := newBucketMetadata(bucket)
	old.Created = UTCNow()
	old.NotificationConfigXML = notificationPutConfig(t, oldTarget)
	if err := old.parseAllConfigs(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	header := binary.LittleEndian.AppendUint16(nil, bucketMetadataFormat)
	header = binary.LittleEndian.AppendUint16(header, bucketMetadataVersion)
	data, err := old.MarshalMsg(header)
	if err != nil {
		t.Fatal(err)
	}

	for _, change := range []string{"replace", "clear"} {
		t.Run(change, func(t *testing.T) {
			previous := globalEventNotifier
			globalEventNotifier = NewEventNotifier(t.Context())
			defer func() { globalEventNotifier = previous }()
			globalEventNotifier.set(bucket, old)
			sys := NewBucketMetadataSys()
			sys.initialized = true
			sys.Lock()
			sys.noteLoadFailure(bucket)
			sys.Unlock()

			newer := old
			newer.NotificationConfigUpdatedAt = old.Created.Add(time.Second)
			if change == "clear" {
				newer.NotificationConfigXML = nil
			} else {
				newer.NotificationConfigXML = notificationPutConfig(t, newTarget)
			}
			if err := newer.parseAllConfigs(t.Context(), nil); err != nil {
				t.Fatal(err)
			}

			read, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			layer := &metadataCacheLoadBarrier{
				ObjectLayer: notificationMetadataSnapshot{data: data},
				key:         pathJoin(bucketMetaPrefix, bucket, bucketMetadataFile),
				onRead:      func() { close(read); <-resume },
			}
			var recovered BucketMetadata
			var reloaded bool
			var loadErr error
			go func() {
				defer close(done)
				recovered, reloaded, loadErr = sys.getConfig(t.Context(), layer, bucket, false)
			}()
			release := sync.OnceFunc(func() { close(resume) })
			defer func() { release(); <-done }()
			select {
			case <-read:
			case <-time.After(10 * time.Second):
				t.Fatal("recovery did not read the old configuration")
			}
			sys.Set(bucket, newer)
			release()
			<-done
			if loadErr != nil || reloaded || !recovered.NotificationConfigUpdatedAt.Equal(newer.NotificationConfigUpdatedAt) {
				t.Fatalf("recovery did not return the concurrent publication: reloaded=%v err=%v updatedAt=%v", reloaded, loadErr, recovered.NotificationConfigUpdatedAt)
			}
			cached, err := sys.Get(bucket)
			if err != nil || !cached.NotificationConfigUpdatedAt.Equal(newer.NotificationConfigUpdatedAt) || !bytes.Equal(cached.NotificationConfigXML, newer.NotificationConfigXML) {
				t.Fatalf("recovery replaced the cached metadata: %s, %v", cached.NotificationConfigXML, err)
			}
			cachedRules := cached.notificationConfig.ToRulesMap().Match(event.ObjectCreatedPut, "object")
			installedRules := globalEventNotifier.rulesForBucket(bucket).Match(event.ObjectCreatedPut, "object")
			if change == "clear" {
				if len(cachedRules) != 0 || len(installedRules) != 0 || cached.notificationConfig.XMLNS != "http://s3.amazonaws.com/doc/2006-03-01/" {
					t.Fatalf("cleared configuration retained rules: cached=%v installed=%v", cachedRules, installedRules)
				}
			} else if _, cachedNew := cachedRules[newTarget]; !cachedNew || len(cachedRules) != 1 {
				t.Fatalf("cached rules lost the new target: %v", cachedRules)
			} else if _, installedNew := installedRules[newTarget]; !installedNew || len(installedRules) != 1 {
				t.Fatalf("installed rules lost the new target: %v", installedRules)
			}
		})
	}
}

func TestNotificationStartupTrace(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t,
		objAPITest: func(obj ObjectLayer, backend, _ string, api http.Handler, cred auth.Credentials, t *testing.T) {
			const control, failed = "control", "failed"
			for _, bucket := range []string{control, failed} {
				if err := obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			oldSys, oldNotifier, oldEndpoints, oldLayer := globalBucketMetadataSys, globalEventNotifier, globalEndpoints, newObjectLayerFn()
			defer func() {
				globalBucketMetadataSys, globalEventNotifier, globalEndpoints = oldSys, oldNotifier, oldEndpoints
				setObjectLayer(oldLayer)
			}()
			globalEndpoints = EndpointServerPools{{SetCount: 1}}
			globalEventNotifier = NewEventNotifier(t.Context())
			if err := globalEventNotifier.targetList.Add(startupWebhook{}); err != nil {
				t.Fatal(err)
			}
			sys := NewBucketMetadataSys()
			globalBucketMetadataSys = sys
			sys.loadingNotifications.Store(true)
			fault := &notificationMetadataFault{
				ObjectLayer: obj,
				key:         pathJoin(bucketMetaPrefix, failed, bucketMetadataFile),
			}
			fault.offline.Store(true)
			setObjectLayer(fault)
			if err := sys.Init(t.Context(), []string{control, failed}, fault); err != nil {
				t.Fatal(err)
			}

			const controlPath, failedPath = "/" + control + "/key", "/" + failed + "/key"
			traces := make(chan madmin.TraceInfo, 1)
			done := make(chan struct{})
			defer close(done)
			if err := globalTrace.Subscribe(madmin.TraceS3|madmin.TraceInternal, traces, done, func(tr madmin.TraceInfo) bool {
				return tr.Path == controlPath || tr.Path == failedPath
			}); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				path string
				want int
			}{{controlPath, http.StatusOK}, {failedPath, http.StatusServiceUnavailable}} {
				req, err := newTestSignedRequestV4(http.MethodPut, tc.path, 0, nil, cred.AccessKey, cred.SecretKey, nil)
				if err != nil {
					t.Fatal(err)
				}
				rec := httptest.NewRecorder()
				// The fixture runs registerAPIRouter with the production global
				// middleware chain, which includes httpTracerMiddleware.
				api.ServeHTTP(rec, req)
				if rec.Code != tc.want {
					t.Fatalf("%s: PUT %s returned %d, want %d: %s", backend, tc.path, rec.Code, tc.want, rec.Body)
				}
				select {
				case tr := <-traces:
					if tr.Path != tc.path || tr.TraceType != madmin.TraceS3 || tr.FuncName != "s3.PutObject" {
						t.Fatalf("%s: PUT %s trace = path %q, type %v, name %q", backend, tc.path, tr.Path, tr.TraceType, tr.FuncName)
					}
				default:
					t.Fatalf("%s: PUT %s did not publish a trace", backend, tc.path)
				}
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
	buckets   []BucketInfo
}

func (l *metadataCacheTestLayer) ListBuckets(context.Context, BucketOptions) ([]BucketInfo, error) {
	return l.buckets, nil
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
			meta, reloaded, err := sys.getConfig(t.Context(), layer, bucket, false)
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
		meta, reloaded, err := sys.getConfig(t.Context(), layer, bucket, false)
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

	meta, reloaded, err := sys.getConfig(t.Context(), layer, bucket, false)
	if err != nil || reloaded || meta.Name != bucket {
		t.Fatalf("unexpected result after transient bucket lookup error: reloaded=%v err=%v", reloaded, err)
	}
	if sys.Count() != 0 || len(sys.absent) != 0 {
		t.Fatal("transient bucket lookup error was cached")
	}
	if _, _, err := sys.getConfig(t.Context(), layer, bucket, true); !errors.Is(err, errServerNotInitialized) {
		t.Fatalf("unconfirmed bucket admitted for events: %v", err)
	}
	sys.Lock()
	sys.noteLoadFailure(bucket)
	sys.Unlock()
	layer.bucketErr = BucketNotFound{Bucket: bucket}
	if _, reloaded, err := sys.getConfig(t.Context(), layer, bucket, false); err != nil || reloaded {
		t.Fatalf("unexpected result for failed load: reloaded=%v err=%v", reloaded, err)
	}
	if _, _, err := sys.GetResidentCorsConfig(bucket); !errors.Is(err, errBucketMetadataNotInitialized) {
		t.Fatalf("lost load failure marker: %v", err)
	}
	layer.bucketErr = nil
	if _, reloaded, err := sys.getConfig(t.Context(), layer, bucket, false); err != nil || !reloaded {
		t.Fatalf("failed load was not retried: reloaded=%v err=%v", reloaded, err)
	}
}

func TestBucketMetadataCancelledSharedLoad(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const bucket = "failed"
		sys := NewBucketMetadataSys()
		sys.initialized = true
		sys.noteLoadFailure(bucket)
		layer := &metadataCacheTestLayer{}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		// The first request disconnects before it can confirm the bucket exists.
		first := &metadataCacheLoadBarrier{
			ObjectLayer: &metadataCacheTestLayer{bucketErr: context.Canceled},
			key:         pathJoin(bucketMetaPrefix, bucket, bucketMetadataFile),
			onRead:      func() { <-ctx.Done() },
		}
		go func() { _, _, _ = sys.getConfig(ctx, first, bucket, true) }()
		synctest.Wait()
		go func() {
			if _, reloaded, err := sys.getConfig(t.Context(), layer, bucket, true); err != nil || !reloaded {
				t.Errorf("live waiter did not recover metadata: reloaded=%v err=%v", reloaded, err)
			}
		}()
		synctest.Wait()
		cancel()
		synctest.Wait()
	})
}

// A refresh can reach a bucket that was deleted after the refresh listed it.
func TestBucketMetadataRefreshDeletedBucket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sys := NewBucketMetadataSys()
		sys.initialized = true
		sys.noteLoadFailure("deleted")
		sys.objAPI = &metadataCacheTestLayer{
			buckets:   []BucketInfo{{Name: "deleted"}},
			bucketErr: BucketNotFound{Bucket: "deleted"},
		}
		ctx, cancel := context.WithCancel(t.Context())
		go sys.refreshBucketsMetadataLoop(ctx)
		time.Sleep(20 * time.Minute)
		cancel()
		synctest.Wait()
		if sys.Count() != 0 {
			t.Fatal("refresh cached metadata for a deleted bucket")
		}
		if _, failed := sys.loadFailed["deleted"]; !failed {
			t.Fatal("refresh cleared the failure without publishing a snapshot")
		}
	})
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
