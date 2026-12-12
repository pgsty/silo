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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/bucket/lifecycle"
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
			runMarkerReplicationTest(t, func(f markerReplicationFixture) {
				testReplicationDeleteMarkerCreationRevalidated(t, f, tc)
			})
		})
	}
}

type staleCreationTarget struct {
	arn, bucket string
	creations   atomic.Int32
	purges      atomic.Int32
}

type markerReplicationFixture struct {
	ctx                            context.Context
	obj                            ObjectLayer
	backend, bucket, name, initial string
	router                         http.Handler
	target                         *staleCreationTarget
	pool                           *ReplicationPool
}

func runMarkerReplicationTest(t *testing.T, test func(markerReplicationFixture)) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"DeleteObject", "GetObject", "HeadObject"}, objAPITest: func(obj ObjectLayer, backend, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		withDeleteReplicationTarget(t, markerReplicationFixture{obj: obj, backend: backend, bucket: bucket, name: "marker", router: router}, test)
	}})
}

func withDeleteReplicationTarget(t *testing.T, f markerReplicationFixture, test func(markerReplicationFixture)) {
	obj, bucket, name := f.obj, f.bucket, f.name
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	defer replicationTestCapacity(obj)()
	stats := newDeleteTestStats()
	oldStats := globalReplicationStats.Swap(stats)
	defer globalReplicationStats.Store(oldStats)
	oldPool := globalReplicationPool
	defer func() { globalReplicationPool = oldPool }()
	if _, err := globalBucketMetadataSys.Update(ctx, bucket, bucketVersioningConfig, enabledBucketVersioningConfig); err != nil {
		t.Fatal(err)
	}
	if f.initial == "" {
		initial, err := obj.PutObject(ctx, bucket, name, mustGetPutObjReader(t, bytes.NewReader([]byte("data")), 4, "", ""), ObjectOptions{Versioned: true})
		if err != nil {
			t.Fatal(err)
		}
		f.initial = initial.VersionID
	}
	target := &staleCreationTarget{arn: "arn:minio:replication::" + mustGetUUID() + ":bucket", bucket: getRandomBucketName()}
	if err := obj.MakeBucket(ctx, target.bucket, MakeBucketOptions{VersioningEnabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := obj.PutObject(ctx, target.bucket, name, mustGetPutObjReader(t, bytes.NewReader([]byte("data")), 4, "", ""), ObjectOptions{Versioned: true, VersionID: f.initial}); err != nil {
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
	f.ctx, f.target, f.pool = ctx, target, p
	test(f)
}

func (f markerReplicationFixture) delete(t *testing.T, id string) string {
	t.Helper()
	w := consistencyRequest(t, f.router, http.MethodDelete, f.bucket, f.name, id)
	version := strings.Join(w.Header()[xhttp.AmzVersionID], "")
	if w.Code != http.StatusNoContent || version == "" || (id != "" && version != id) ||
		(id == "" && strings.Join(w.Header()[xhttp.AmzDeleteMarker], "") != "true") {
		t.Fatalf("DELETE %q: %d %v", id, w.Code, w.Header())
	}
	return version
}

func (f markerReplicationFixture) next(t *testing.T) DeletedObjectReplicationInfo {
	t.Helper()
	if n := len(f.pool.workers[0]); n != 1 {
		t.Fatalf("got %d tasks, want one", n)
	}
	return (<-f.pool.workers[0]).(DeletedObjectReplicationInfo)
}

func testReplicationDeleteMarkerCreationRevalidated(t *testing.T, f markerReplicationFixture, tc staleCreationCase) {
	ctx, obj, bucket, name, target, p := f.ctx, f.obj, f.bucket, f.name, f.target, f.pool
	version := f.delete(t, "")
	creation := f.next(t)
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
		if got := f.delete(t, ""); got != version {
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
			f.checkHistory(t, bucket, version)
			f.checkHistory(t, target.bucket, version)
		}
	}
	t.Logf("%s: %s checked; creations=%d purges=%d", f.backend, tc.name, target.creations.Load(), target.purges.Load())
}

func (f markerReplicationFixture) checkHistory(t *testing.T, bucket, marker string) {
	t.Helper()
	count, status := 1, http.StatusOK
	if marker != "" {
		count, status = 2, http.StatusNotFound
		oi, err := f.obj.GetObjectInfo(f.ctx, bucket, f.name, ObjectOptions{Versioned: true})
		if !isErrObjectNotFound(err) || !oi.DeleteMarker || oi.VersionID != marker {
			t.Fatalf("%s: expected latest marker %s, got %+v, err=%v", bucket, marker, oi, err)
		}
	}
	list, err := f.obj.ListObjectVersions(f.ctx, bucket, f.name, "", "", "", 10)
	if err != nil || len(list.Objects) != count {
		t.Fatalf("%s history: %+v %v", bucket, list.Objects, err)
	}
	latest, old := list.Objects[0], list.Objects[count-1]
	if !latest.IsLatest || latest.DeleteMarker != (marker != "") || marker != "" && latest.VersionID != marker ||
		old.VersionID != f.initial || old.DeleteMarker || old.IsLatest != (marker == "") {
		t.Fatalf("%s unexpected history: %+v", bucket, list.Objects)
	}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		w := consistencyRequest(t, f.router, method, bucket, f.name, "")
		if w.Code != status || marker != "" && (strings.Join(w.Header()[xhttp.AmzDeleteMarker], "") != "true" ||
			strings.Join(w.Header()[xhttp.AmzVersionID], "") != marker) {
			t.Fatalf("%s %s returned %d %v, want %d, marker %q", bucket, method, w.Code, w.Header(), status, marker)
		}
	}
	if w := consistencyRequest(t, f.router, http.MethodGet, bucket, f.name, f.initial); w.Code != http.StatusOK || w.Body.String() != "data" {
		t.Fatalf("%s lost historical version: %d", bucket, w.Code)
	}
}

func (f markerReplicationFixture) putVersion(t *testing.T, mtime time.Time) string {
	t.Helper()
	id := mustGetUUID()
	for _, bucket := range []string{f.bucket, f.target.bucket} {
		opts := ObjectOptions{Versioned: true, VersionID: id, MTime: mtime}
		if _, err := f.obj.PutObject(f.ctx, bucket, f.name, mustGetPutObjReader(t, bytes.NewReader([]byte("new")), 3, "", ""), opts); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

// A scanner can enqueue a current-version expiry before a user requests a
// purge. The worker must neither create a marker nor claim a user's marker.
func TestReplicationDeleteDuringPurgeExpiry(t *testing.T) {
	for _, tc := range []struct {
		name       string
		userDelete bool
	}{
		{"purge-only", false},
		{"user-marker", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runMarkerReplicationTest(t, func(f markerReplicationFixture) {
				p := &purgeTest{t: t, z: f.obj.(*erasureServerPools), bucket: f.bucket}
				id := f.putVersion(t, time.Time{})
				setRule := func(status string) {
					t.Helper()
					meta, err := globalBucketMetadataSys.Get(f.bucket)
					if err != nil {
						t.Fatal(err)
					}
					meta.lifecycleConfig, err = lifecycle.ParseLifecycleConfig(strings.NewReader(
						"<LifecycleConfiguration><Rule><ID>expire</ID><Status>" + status + "</Status><Filter/>" +
							"<Expiration><Date>2020-01-01T00:00:00Z</Date></Expiration></Rule></LifecycleConfiguration>"))
					if err != nil {
						t.Fatal(err)
					}
					globalBucketMetadataSys.Set(f.bucket, meta)
				}
				setRule("Enabled")
				ops := p.scanQueue(0, f.name)
				if len(ops) != 1 {
					t.Fatalf("got %d expiry tasks, want one", len(ops))
				}
				task, ok := ops[0].(expiryTask)
				if !ok || task.event.Action != lifecycle.DeleteAction || task.objInfo.VersionID != id {
					t.Fatalf("wrong expiry task: %+v", ops[0])
				}
				setRule("Disabled")
				f.delete(t, id)
				purge := f.next(t)
				var marker string
				var create DeletedObjectReplicationInfo
				if tc.userDelete {
					marker = f.delete(t, "")
					create = f.next(t)
				}
				observer := observePurges(t)
				p.run(ops)
				events, traces := observer.drain()
				if len(events) != 0 || len(traces) != 1 || traces[0]["result"] != "refused" ||
					traces[0]["reason"] != ilmIncompleteNotApplicable || traces[0]["version-id"] != id {
					t.Fatalf("stale expiry events=%v traces=%v", events, traces)
				}
				if len(f.pool.workers[0]) != 0 {
					t.Fatal("expiry queued replication")
				}
				replicateDelete(f.ctx, purge, f.obj)
				if tc.userDelete {
					replicateDelete(f.ctx, create, f.obj)
				}
				f.checkHistory(t, f.bucket, marker)
				f.checkHistory(t, f.target.bucket, marker)
			})
		})
	}
}

func TestReplicationDeleteDuringPurgeConcurrent(t *testing.T) {
	runMarkerReplicationTest(t, func(f markerReplicationFixture) {
		id := f.putVersion(t, time.Time{})
		f.delete(t, id)
		purge := f.next(t)
		var wg sync.WaitGroup
		start := make(chan struct{})
		var replies [8]*httptest.ResponseRecorder
		for i := range replies {
			req, err := newTestSignedRequestV4(http.MethodDelete, "/"+f.bucket+"/"+f.name, 0, nil, globalActiveCred.AccessKey, globalActiveCred.SecretKey, nil)
			if err != nil {
				t.Fatal(err)
			}
			replies[i] = httptest.NewRecorder()
			wg.Go(func() {
				<-start
				f.router.ServeHTTP(replies[i], req)
			})
		}
		close(start)
		wg.Wait()
		create := f.next(t)
		marker := create.DeleteMarkerVersionID
		if marker == "" || marker == id || create.isVersionPurge() {
			t.Fatalf("expected one independent creation: %+v", create)
		}
		for _, w := range replies {
			if w.Code != http.StatusNoContent || strings.Join(w.Header()[xhttp.AmzDeleteMarker], "") != "true" ||
				strings.Join(w.Header()[xhttp.AmzVersionID], "") != marker {
				t.Fatalf("DELETE returned %d %v, want marker %s", w.Code, w.Header(), marker)
			}
		}
		replicateDelete(f.ctx, purge, f.obj)
		replicateDelete(f.ctx, create, f.obj)
		f.checkHistory(t, f.bucket, marker)
		f.checkHistory(t, f.target.bucket, marker)
	})
}

// A replica timestamp ahead of this server must not turn a successful DELETE
// into a hidden marker, or a future marker that would hide subsequent writes.
func TestReplicationDeleteDuringPurgeClock(t *testing.T) {
	runMarkerReplicationTest(t, func(f markerReplicationFixture) {
		id := f.putVersion(t, UTCNow().Add(time.Minute))
		f.delete(t, id)
		purge := f.next(t)
		for range 2 {
			w := consistencyRequest(t, f.router, http.MethodDelete, f.bucket, f.name, "")
			if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "<Code>SlowDown</Code>") ||
				len(w.Header()[xhttp.AmzVersionID]) != 0 || len(w.Header()[xhttp.AmzDeleteMarker]) != 0 {
				t.Fatalf("DELETE while clock behind: %d %v %s", w.Code, w.Header(), w.Body)
			}
		}
		oi, err := f.obj.GetObjectInfo(f.ctx, f.bucket, f.name, ObjectOptions{Versioned: true, VersionID: id})
		if len(f.pool.workers[0]) != 0 || !isErrMethodNotAllowed(err) || oi.VersionPurgeStatusInternal != purge.ReplicationState.VersionPurgeStatusInternal {
			t.Fatalf("rejected DELETE queued work or changed the purge: %+v %v", oi, err)
		}
		replicateDelete(f.ctx, purge, f.obj)
		f.checkHistory(t, f.bucket, "")
		f.checkHistory(t, f.target.bucket, "")
	})
}

type deleteDuringPurgeCase struct {
	name                                                string
	purgeFirst, oldMarker, localOnly, purgeOnly, failed bool
}

// A pending purge hides the object only until the target acknowledges it.
// A subsequent DELETE without a version must survive that acknowledgement.
func TestReplicationDeleteDuringPurge(t *testing.T) {
	for _, tc := range []deleteDuringPurgeCase{
		{name: "purge-first", purgeFirst: true},
		{name: "creation-first"},
		{name: "purging-marker", oldMarker: true},
		{name: "marker-replication-disabled", localOnly: true},
		{name: "purge-only", purgeOnly: true},
		{name: "failed-purge", failed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runMarkerReplicationTest(t, func(f markerReplicationFixture) {
				testDeleteDuringPurge(t, f, tc)
			})
		})
	}
}

func testDeleteDuringPurge(t *testing.T, f markerReplicationFixture, tc deleteDuringPurgeCase) {
	ctx, obj, bucket, name, target := f.ctx, f.obj, f.bucket, f.name, f.target
	var purgedID string
	if tc.oldMarker {
		purgedID = f.delete(t, "")
		replicateDelete(ctx, f.next(t), obj)
	} else {
		purgedID = f.putVersion(t, time.Time{})
	}
	f.delete(t, purgedID)
	purge := f.next(t)
	if purge.VersionID != purgedID || !purge.isVersionPurge() {
		t.Fatalf("wrong purge: %+v", purge)
	}
	if tc.failed {
		state := &purge.ReplicationState
		state.VersionPurgeStatusInternal = target.arn + "=FAILED;"
		state.PurgeTargets = versionPurgeStatusesMap(state.VersionPurgeStatusInternal)
		if _, err := obj.DeleteObject(ctx, bucket, name, ObjectOptions{Versioned: true, VersionID: purgedID, DeleteReplication: *state}); err != nil {
			t.Fatal(err)
		}
	}
	// Change the rule while the original purge is still outstanding.
	if tc.localOnly {
		meta, err := globalBucketMetadataSys.Get(bucket)
		if err != nil {
			t.Fatal(err)
		}
		rule := meta.replicationConfig.Rules[0]
		rule.DeleteMarkerReplication.Status = replication.Disabled
		meta.replicationConfig = &replication.Config{RoleArn: target.arn, Rules: []replication.Rule{rule}}
		globalBucketMetadataSys.Set(bucket, meta)
	}
	var marker string
	var create DeletedObjectReplicationInfo
	if !tc.purgeOnly {
		marker = f.delete(t, "")
		if marker == "" || marker == purgedID || marker == f.initial {
			t.Fatalf("DELETE reused version %q", marker)
		}
		if !tc.localOnly {
			create = f.next(t)
			if create.DeleteMarkerVersionID != marker || create.isVersionPurge() || create.ToMRFEntry().versionID == purge.ToMRFEntry().versionID {
				t.Fatalf("wrong creation: %+v", create)
			}
		}
		if f.delete(t, "") != marker || len(f.pool.workers[0]) != 0 {
			t.Fatal("unexpected marker or extra task on retry")
		}
		oi, err := obj.GetObjectInfo(ctx, bucket, name, ObjectOptions{Versioned: true, VersionID: purgedID})
		if !isErrMethodNotAllowed(err) || oi.VersionPurgeStatusInternal != purge.ReplicationState.VersionPurgeStatusInternal {
			t.Fatalf("original purge changed: %q %v", oi.VersionPurgeStatusInternal, err)
		}
	}
	if tc.purgeFirst {
		replicateDelete(ctx, purge, obj)
	}
	if !tc.localOnly && !tc.purgeOnly {
		replicateDelete(ctx, create, obj)
	}
	if !tc.purgeFirst {
		replicateDelete(ctx, purge, obj)
	}
	f.checkHistory(t, bucket, marker)
	if tc.localOnly {
		marker = ""
	}
	f.checkHistory(t, target.bucket, marker)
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
