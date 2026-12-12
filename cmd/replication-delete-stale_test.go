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
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/bucket/replication"
	"github.com/minio/minio/internal/event"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/minio/internal/once"
	"github.com/minio/minio/internal/pubsub"
)

type staleCreationCase struct {
	name                             string
	purged, pendingPurge, unreadable bool
	repeat                           bool
}

// A queued delete-marker creation must be checked against the source marker
// under the replication lock before it is sent. Between queueing (DELETE
// handler, GET/HEAD/LIST heal, scanner, MRF) and sending, a user purge of the
// same marker can complete and reach the targets; the stale creation would
// then recreate the marker there.
func TestReplicationDeleteMarkerCreationRevalidated(t *testing.T) {
	for _, tc := range []staleCreationCase{
		{name: "current"},
		{name: "repeated-delete", repeat: true},
		{name: "purged", purged: true},
		{name: "purge-pending", pendingPurge: true},
		{name: "unreadable", unreadable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"DeleteObject", "GetObject", "HeadObject"}, objAPITest: func(obj ObjectLayer, backend, bucket string, router http.Handler, creds auth.Credentials, t *testing.T) {
				testReplicationDeleteMarkerCreationRevalidated(t, obj, backend, bucket, router, creds, tc)
			}})
		})
	}
}

type staleCreationTarget struct {
	arn, bucket string
	creations   atomic.Int32
	purges      atomic.Int32
}

func testReplicationDeleteMarkerCreationRevalidated(t *testing.T, obj ObjectLayer, backend, bucket string, router http.Handler, creds auth.Credentials, tc staleCreationCase) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	defer replicationTestCapacity(obj)()
	stats := newDeleteTestStats()
	oldStats := globalReplicationStats.Swap(stats)
	defer globalReplicationStats.Store(oldStats)
	oldPool := globalReplicationPool
	defer func() { globalReplicationPool = oldPool }()
	const name = "marker"
	if _, err := globalBucketMetadataSys.Update(ctx, bucket, bucketVersioningConfig, enabledBucketVersioningConfig); err != nil {
		t.Fatal(err)
	}
	if _, err := obj.PutObject(ctx, bucket, name, mustGetPutObjReader(t, bytes.NewReader([]byte("data")), 4, "", ""), ObjectOptions{Versioned: true}); err != nil {
		t.Fatal(err)
	}
	target := &staleCreationTarget{arn: "arn:minio:replication::" + mustGetUUID() + ":bucket", bucket: getRandomBucketName()}
	if err := obj.MakeBucket(ctx, target.bucket, MakeBucketOptions{VersioningEnabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := obj.PutObject(ctx, target.bucket, name, mustGetPutObjReader(t, bytes.NewReader([]byte("data")), 4, "", ""), ObjectOptions{Versioned: true}); err != nil {
		t.Fatal(err)
	}
	// The remote behaves like a real receiver: a marker lookup and a
	// replicated DELETE applied to the target bucket on the same fixture.
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		opts := ObjectOptions{VersionID: r.URL.Query().Get("versionId"), Versioned: true}
		switch r.Method {
		case http.MethodHead:
			oi, err := obj.GetObjectInfo(r.Context(), target.bucket, name, opts)
			if oi.DeleteMarker {
				w.Header().Set(xhttp.AmzDeleteMarker, "true")
				w.Header().Set(xhttp.AmzVersionID, oi.VersionID)
			}
			if err != nil {
				writeErrorResponseHeadersOnly(w, toAPIError(r.Context(), err))
				return
			}
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			opts.DeleteMarker = r.Header.Get(xhttp.MinIOSourceDeleteMarker) == "true"
			if opts.DeleteMarker {
				target.creations.Add(1)
			} else {
				target.purges.Add(1)
			}
			opts.ReplicationRequest = true
			opts.SetReplicaStatus(replication.Replica)
			if _, err := obj.DeleteObject(r.Context(), target.bucket, name, opts); err != nil && !isErrVersionNotFound(err) && !isErrObjectNotFound(err) {
				writeErrorResponse(r.Context(), w, toAPIError(r.Context(), err), r.URL)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected remote method %s", r.Method)
		}
	}))
	defer remote.Close()
	client, err := minio.New(strings.TrimPrefix(remote.URL, "http://"), &minio.Options{Region: "us-east-1", MaxRetries: 1})
	if err != nil {
		t.Fatal(err)
	}
	globalBucketTargetSys.Lock()
	globalBucketTargetSys.arnRemotesMap[target.arn] = arnTarget{Client: &TargetClient{Client: client, ARN: target.arn, Bucket: target.bucket}, lastRefresh: UTCNow()}
	globalBucketTargetSys.targetsMap[bucket] = append(globalBucketTargetSys.targetsMap[bucket], madmin.BucketTarget{Arn: target.arn, TargetBucket: target.bucket})
	globalBucketTargetSys.Unlock()
	globalBucketTargetSys.hMutex.Lock()
	globalBucketTargetSys.hc[client.EndpointURL().Host] = epHealth{Online: true}
	globalBucketTargetSys.hMutex.Unlock()
	rule := configs[0].Rules[0]
	rule.Destination = replication.Destination{ARN: target.arn, Bucket: target.bucket}
	cfg := replication.Config{RoleArn: target.arn, Rules: []replication.Rule{rule}}
	meta, err := globalBucketMetadataSys.Get(bucket)
	if err != nil {
		t.Fatal(err)
	}
	meta.replicationConfig = &cfg
	globalBucketMetadataSys.Set(bucket, meta)
	p := &ReplicationPool{ctx: ctx, objLayer: obj, workers: []chan ReplicationWorkerOperation{make(chan ReplicationWorkerOperation, 8)}, stats: stats, mrfSaveCh: make(chan MRFReplicateEntry, 8)}
	globalReplicationPool = once.NewSingleton[ReplicationPool]()
	globalReplicationPool.Set(p)

	// The real DELETE handler creates the pending marker and queues the
	// creation task that a worker would later run.
	deleteKey := func() string {
		t.Helper()
		req, err := newTestSignedRequestV4(http.MethodDelete, "/"+bucket+"/"+name, 0, nil, creds.AccessKey, creds.SecretKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent || strings.Join(w.Header()[xhttp.AmzDeleteMarker], "") != "true" {
			t.Fatalf("source DELETE status %d, headers %v: %s", w.Code, w.Header(), w.Body)
		}
		return strings.Join(w.Header()[xhttp.AmzVersionID], "")
	}
	version := deleteKey()
	var creation DeletedObjectReplicationInfo
	select {
	case op := <-p.workers[0]:
		creation = op.(DeletedObjectReplicationInfo)
	case <-time.After(3 * time.Second):
		t.Fatal("handler queued no creation task")
	}
	if version == "" || creation.DeleteMarkerVersionID != version || creation.VersionID != "" || !creation.DeleteMarker {
		t.Fatalf("handler queued a non-creation task: %+v", creation)
	}
	before, err := obj.GetObjectInfo(ctx, bucket, name, ObjectOptions{VersionID: version, Versioned: true})
	if !isErrMethodNotAllowed(err) || !before.DeleteMarker || before.ReplicationStatus != replication.Pending {
		t.Fatalf("source marker not pending: %+v %v", before, err)
	}

	// The fixture owns the only worker queue, so the first task stays
	// pending until we run it below. Reusing its marker needs no new task.
	if tc.repeat {
		if got := deleteKey(); got != version {
			t.Fatalf("repeated DELETE returned version %q, want %q", got, version)
		}
		if n := len(p.workers[0]); n != 0 {
			t.Fatalf("repeated DELETE queued %d extra tasks", n)
		}
		// An older queued task can also run before the real creation.
		checkDeleteReplicationWithoutTargets(t, obj, creation, target.arn)
	}

	// Meanwhile the user purges the marker through another path. The purge is
	// either complete (version gone) or still pending on the source.
	switch {
	case tc.purged:
		if _, err := obj.DeleteObject(ctx, bucket, name, ObjectOptions{VersionID: version, Versioned: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := obj.GetObjectInfo(ctx, bucket, name, ObjectOptions{VersionID: version, Versioned: true}); !isErrVersionNotFound(err) && !isErrObjectNotFound(err) {
			t.Fatalf("source purge left the marker: %v", err)
		}
	case tc.pendingPurge:
		opts := ObjectOptions{VersionID: version, Versioned: true, DeleteReplication: ReplicationState{
			ReplicateDecisionStr:       creation.ReplicationState.ReplicateDecisionStr,
			VersionPurgeStatusInternal: target.arn + "=PENDING;",
			PurgeTargets:               map[string]VersionPurgeStatusType{target.arn: replication.VersionPurgePending},
		}}
		if _, err := obj.DeleteObject(ctx, bucket, name, opts); err != nil {
			t.Fatal(err)
		}
		oi, err := obj.GetObjectInfo(ctx, bucket, name, ObjectOptions{VersionID: version, Versioned: true})
		if !isErrMethodNotAllowed(err) || !oi.DeleteMarker || oi.VersionPurgeStatus != replication.VersionPurgePending {
			t.Fatalf("source marker not pending purge: %+v %v", oi, err)
		}
	}
	source := obj
	if tc.unreadable {
		source = staleLookupLayer{ObjectLayer: obj}
	}
	pending, _ := obj.GetObjectInfo(ctx, bucket, name, ObjectOptions{VersionID: version, Versioned: true})

	result := replicateDelete(ctx, creation, source)

	after, aerr := obj.GetObjectInfo(ctx, bucket, name, ObjectOptions{VersionID: version, Versioned: true})
	_, terr := obj.GetObjectInfo(ctx, target.bucket, name, ObjectOptions{VersionID: version, Versioned: true})
	targetHasMarker := isErrMethodNotAllowed(terr)
	switch {
	case tc.purged, tc.pendingPurge, tc.unreadable:
		if len(result.Targets) != 0 || target.creations.Load() != 0 || target.purges.Load() != 0 {
			t.Fatalf("%s: stale creation was sent: result=%+v creations=%d purges=%d", tc.name, result, target.creations.Load(), target.purges.Load())
		}
		if targetHasMarker {
			t.Fatalf("%s: target marker recreated from the stale creation", tc.name)
		}
		if tc.purged {
			if !isErrVersionNotFound(aerr) && !isErrObjectNotFound(aerr) {
				t.Fatalf("stale creation resurrected the source marker: %+v %v", after, aerr)
			}
		} else if !isErrMethodNotAllowed(aerr) || !after.DeleteMarker ||
			after.ReplicationStatusInternal != pending.ReplicationStatusInternal ||
			after.VersionPurgeStatusInternal != pending.VersionPurgeStatusInternal ||
			after.UserDefined[ReservedMetadataPrefixLower+ReplicationTimestamp] != pending.UserDefined[ReservedMetadataPrefixLower+ReplicationTimestamp] {
			t.Fatalf("skipped creation rewrote the source marker: before=%+v after=%+v %v", pending, after, aerr)
		}
		if tc.unreadable {
			select {
			case entry := <-p.mrfSaveCh:
				if entry.versionID != version || entry.RetryCount != 1 || entry.Bucket != bucket || entry.Object != name {
					t.Fatalf("unverified creation queued wrong MRF entry: %+v", entry)
				}
			default:
				t.Fatal("unverified source read did not queue a retry")
			}
		}
		if len(p.mrfSaveCh) != 0 {
			t.Fatalf("%s: unexpected MRF entries queued: %d", tc.name, len(p.mrfSaveCh))
		}
	default:
		if result.ReplicationStatus() != replication.Completed || target.creations.Load() != 1 || !targetHasMarker {
			t.Fatalf("current creation not replicated: result=%+v creations=%d targetMarker=%v", result, target.creations.Load(), targetHasMarker)
		}
		if !isErrMethodNotAllowed(aerr) || !after.DeleteMarker || replicationStatusesMap(after.ReplicationStatusInternal)[target.arn] != replication.Completed {
			t.Fatalf("source creation state not completed: %+v %v", after, aerr)
		}
		if len(p.mrfSaveCh) != 0 {
			t.Fatal("completed creation queued MRF work")
		}
		if tc.repeat {
			// Work queued before the first task completed must not remove
			// the now completed marker or expose the older data version.
			checkDeleteReplicationWithoutTargets(t, obj, creation, target.arn)
			for _, b := range []string{bucket, target.bucket} {
				oi, err := obj.GetObjectInfo(ctx, b, name, ObjectOptions{Versioned: true})
				if !isErrObjectNotFound(err) || !oi.DeleteMarker || oi.VersionID != version {
					t.Fatalf("%s: expected latest marker %s, got %+v, err=%v", b, version, oi, err)
				}
				list, err := obj.ListObjectVersions(ctx, b, name, "", "", "", 10)
				if err != nil || len(list.Objects) != 2 || list.Objects[0].VersionID != version ||
					!list.Objects[0].DeleteMarker || !list.Objects[0].IsLatest || list.Objects[1].DeleteMarker || list.Objects[1].IsLatest {
					t.Fatalf("%s: unexpected version history: %+v, err=%v", b, list.Objects, err)
				}
				for _, method := range []string{http.MethodGet, http.MethodHead} {
					if r := consistencyRequest(t, router, method, b, name, ""); r.Code != http.StatusNotFound {
						t.Fatalf("%s: %s returned %d, want 404", b, method, r.Code)
					}
				}
				oldID := list.Objects[1].VersionID
				if r := consistencyRequest(t, router, http.MethodGet, b, name, oldID); r.Code != http.StatusOK || r.Body.String() != "data" {
					t.Fatalf("%s: GET of historical version %s returned %d: %s", b, oldID, r.Code, r.Body)
				}
			}
		}
	}
	t.Logf("%s: %s checked; creations=%d purges=%d", backend, tc.name, target.creations.Load(), target.purges.Load())
}

// No target results means no writeback or completion event, even when
// the task was queued with a valid decision.
func checkDeleteReplicationWithoutTargets(t *testing.T, obj ObjectLayer, task DeletedObjectReplicationInfo, arn string) {
	t.Helper()
	if task.ReplicationState.ReplicateDecisionStr == "" {
		t.Fatal("expected a replication decision from the handler")
	}
	events := make(chan event.Event, 1)
	done := make(chan struct{})
	defer close(done)
	if err := globalHTTPListen.Subscribe(pubsub.MaskFromMaskable(event.ObjectReplicationComplete), events, done, nil); err != nil {
		t.Fatal(err)
	}
	check := func(op DeletedObjectReplicationInfo) {
		t.Helper()
		got := replicateDelete(t.Context(), op, noDeleteWriteback{ObjectLayer: obj, t: t})
		if len(got.Targets) != 0 || len(events) != 0 {
			t.Fatalf("unexpected replication results or completion without targets: %+v, events=%d", got, len(events))
		}
	}
	empty := task
	empty.ReplicationState.ReplicateDecisionStr = ""
	check(empty)
	filtered := task
	filtered.TargetArn = "other-target"
	check(filtered)
	retries := globalReplicationPool.Get().mrfSaveCh
	if len(retries) != 0 {
		t.Fatal("empty or out-of-scope decision queued a retry")
	}

	// Keep the original decision but make its only client unavailable
	// without triggering a lazy reload of the bucket's target configuration.
	sys := globalBucketTargetSys
	sys.Lock()
	saved := sys.arnRemotesMap[arn]
	sys.arnRemotesMap[arn] = arnTarget{lastRefresh: UTCNow()}
	sys.Unlock()
	defer func() {
		sys.Lock()
		sys.arnRemotesMap[arn] = saved
		sys.Unlock()
	}()
	check(task)
	// An unavailable client still owes a receipt. Consume its retry here
	// so subsequent checks cover only the successful creation task.
	if len(retries) != 1 {
		t.Fatalf("missing client queued %d retries", len(retries))
	}
	wantVersion := task.DeleteMarkerVersionID
	if wantVersion == "" {
		wantVersion = task.VersionID
	}
	if e := <-retries; e.versionID != wantVersion || e.RetryCount != task.RetryCount+1 {
		t.Fatalf("wrong delete retry: %+v", e)
	}
}

type noDeleteWriteback struct {
	ObjectLayer
	t *testing.T
}

func (l noDeleteWriteback) DeleteObject(_ context.Context, _, _ string, opts ObjectOptions) (ObjectInfo, error) {
	l.t.Fatalf("delete replication without targets wrote back version %q", opts.VersionID)
	return ObjectInfo{}, nil
}

// staleLookupLayer cannot confirm the source marker: the read fails without
// saying whether the version is present.
type staleLookupLayer struct{ ObjectLayer }

func (staleLookupLayer) GetObjectInfo(context.Context, string, string, ObjectOptions) (ObjectInfo, error) {
	return ObjectInfo{}, InsufficientReadQuorum{}
}
