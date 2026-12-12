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
	"context"
	"errors"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/bucket/replication"
	"github.com/minio/minio/internal/event"
	"github.com/minio/minio/internal/pubsub"
)

func TestDeleteProgressMerge(t *testing.T) {
	queued := ReplicationState{
		VersionPurgeStatusInternal: "a=PENDING;b=COMPLETE;",
		PurgeTargets:               map[string]VersionPurgeStatusType{"a": replication.VersionPurgePending, "b": replication.VersionPurgeComplete},
	}
	u := deleteReplicationUpdate{
		purge: true, role: "a", queued: queued, selected: map[string]bool{"a": true, "c": true},
		results: replicatedInfos{Targets: []replicatedTargetInfo{{Arn: "a", VersionPurgeStatus: replication.VersionPurgeComplete}}},
	}
	for _, raw := range []string{"PENDING", "a=PENDING;", "a=PENDING;b=FAILED;d=COMPLETE;"} {
		state, err := u.merge(ObjectInfo{VersionPurgeStatusInternal: raw, ReplicationStatusInternal: "other=COMPLETED;"})
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]VersionPurgeStatusType{"a": replication.VersionPurgeComplete, "b": replication.VersionPurgePending, "c": replication.VersionPurgePending}
		if strings.Contains(raw, "d=") {
			want["b"] = replication.VersionPurgeFailed
			want["d"] = replication.VersionPurgeComplete
		}
		if !maps.Equal(state.PurgeTargets, want) || !maps.Equal(versionPurgeStatusesMap(state.VersionPurgeStatusInternal), want) || !state.CompositeReplicationStatus().Empty() || !u.retry {
			t.Fatalf("wrong merged purge: %+v", state)
		}
	}
	if queued.PurgeTargets["a"] != replication.VersionPurgePending || queued.PurgeTargets["b"] != replication.VersionPurgeComplete {
		t.Fatal("changed a shared task snapshot")
	}
	u.role = ""
	for _, raw := range []string{"PENDING", "a=PENDING;b=", "a=COMPLETE;a=PENDING;", "a=unknown;", "a=COMPLETE;tail"} {
		if _, err := u.merge(ObjectInfo{VersionPurgeStatusInternal: raw}); err == nil {
			t.Errorf("accepted ambiguous progress %q", raw)
		}
	}
	u.results.Targets = append(u.results.Targets, u.results.Targets[0])
	if _, err := u.merge(ObjectInfo{}); err == nil {
		t.Error("accepted duplicate results")
	}
	u.results.Targets[1].Arn = "other"
	if _, err := u.merge(ObjectInfo{}); err == nil {
		t.Error("accepted result outside dispatch")
	}
}

func TestPoolsDeleteReplicationProgress(t *testing.T) {
	z, bucket := consistencyPools(t)
	const key = "partial-purge"
	ctx := t.Context()
	id := mustGetUUID()
	opts := ObjectOptions{Versioned: true, VersionID: id}
	for i := range z.serverPools {
		putConsistencyObject(t, z, bucket, key, i, "data", opts)
	}
	d := ReplicateDecision{}
	for _, arn := range []string{"a", "b"} {
		d.Set(newReplicateTargetDecision(arn, true, false))
	}
	start := opts
	start.EvalMetadataFn = func(*ObjectInfo, error) (ReplicateDecision, error) { return d, nil }
	if _, err := z.DeleteObject(ctx, bucket, key, start); err != nil {
		t.Fatal(err)
	}
	progress := func(arn string) ObjectOptions {
		o := opts
		o.deleteUpdate = &deleteReplicationUpdate{purge: true, selected: map[string]bool{arn: true}, results: replicatedInfos{Targets: []replicatedTargetInfo{{Arn: arn, VersionPurgeStatus: replication.VersionPurgeComplete}}}}
		return o
	}
	if _, err := z.DeleteObject(ctx, bucket, key, progress("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := z.DeleteObject(ctx, bucket, key, start); err != nil {
		t.Fatal(err)
	}
	for _, pool := range z.serverPools {
		oi, err := pool.GetObjectInfo(ctx, bucket, key, opts)
		p := oi.ReplicationState().PurgeTargets
		if !isErrMethodNotAllowed(err) || p["a"] != replication.VersionPurgeComplete || p["b"] != replication.VersionPurgePending {
			t.Fatalf("retry lost a receipt: %v %v", p, err)
		}
	}
	// An inconsistent second copy must prevent cleanup of either pool.
	split := opts
	split.SetDeleteReplicationState(d, id)
	if _, err := z.serverPools[1].DeleteObject(ctx, bucket, key, split); err != nil {
		t.Fatal(err)
	}
	if _, err := z.DeleteObject(ctx, bucket, key, progress("b")); !errors.Is(err, errInvalidDeleteProgress) {
		t.Fatalf("split progress accepted: %v", err)
	}
	if _, err := z.serverPools[1].DeleteObject(ctx, bucket, key, progress("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := z.DeleteObject(ctx, bucket, key, progress("b")); err != nil {
		t.Fatal(err)
	}
	for _, pool := range z.serverPools {
		if _, err := pool.GetObjectInfo(ctx, bucket, key, opts); !isErrObjectNotFound(err) && !isErrVersionNotFound(err) {
			t.Fatalf("complete purge left a copy: %v", err)
		}
	}
}

type changeDeleteRules struct {
	ObjectLayer
	change func()
}

func (l changeDeleteRules) NewNSLock(bucket string, objects ...string) RWLocker {
	l.change()
	return l.ObjectLayer.NewNSLock(bucket, objects...)
}

type rejectDeleteProgress struct{ ObjectLayer }

func (rejectDeleteProgress) DeleteObject(context.Context, string, string, ObjectOptions) (ObjectInfo, error) {
	return ObjectInfo{}, InsufficientWriteQuorum{}
}

func TestReplicationDeleteProgress(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"DeleteObject"}, objAPITest: testReplicationDeleteProgress})
}

func testReplicationDeleteProgress(obj ObjectLayer, backend, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
	ctx := t.Context()
	defer replicationTestCapacity(obj)()
	stats := newDeleteTestStats()
	old := globalReplicationStats.Swap(stats)
	defer globalReplicationStats.Store(old)
	restore, receive := newILMTestReplicationPool(ctx, obj, stats)
	defer restore()
	if _, err := globalBucketMetadataSys.Update(ctx, bucket, bucketVersioningConfig, enabledBucketVersioningConfig); err != nil {
		t.Fatal(err)
	}
	const key = "delete-progress"
	a, _ := ilmTestTarget(t, obj, bucket, key, true)
	b, _ := ilmTestTarget(t, obj, bucket, key, true)
	setRules := func(targets ...*ilmDeleteTarget) {
		t.Helper()
		cfg := replication.Config{}
		for i, target := range targets {
			rule := configs[0].Rules[0]
			rule.Priority = i + 1
			rule.ID = target.bucket
			rule.Destination = replication.Destination{ARN: target.arn, Bucket: target.bucket}
			cfg.Rules = append(cfg.Rules, rule)
		}
		if err := cfg.Validate(bucket, false); err != nil {
			t.Fatal(err)
		}
		meta, err := globalBucketMetadataSys.Get(bucket)
		if err != nil {
			t.Fatal(err)
		}
		meta.replicationConfig = &cfg
		globalBucketMetadataSys.Set(bucket, meta)
	}
	setRules(a, b)
	read := func(bucket, id string) (ObjectInfo, bool) {
		t.Helper()
		oi, err := obj.GetObjectInfo(ctx, bucket, key, ObjectOptions{Versioned: true, VersionID: id})
		if isErrVersionNotFound(err) || isErrObjectNotFound(err) {
			return oi, false
		}
		if (err != nil && !isErrMethodNotAllowed(err)) || oi.VersionID != id {
			t.Fatalf("read %s/%s: %v %v", bucket, id, oi.VersionID, err)
		}
		return oi, true
	}
	remove := func(id string) DeletedObjectReplicationInfo {
		t.Helper()
		w := consistencyRequest(t, router, http.MethodDelete, bucket, key, id)
		if w.Code != http.StatusNoContent {
			t.Fatalf("delete %s: %d %s", id, w.Code, w.Body)
		}
		task := receive()
		if task.ObjectName != key || task.VersionID != id {
			t.Fatalf("wrong task: %+v", task)
		}
		return task
	}
	events := make(chan event.Event, 16)
	done := make(chan struct{})
	defer close(done)
	if err := globalHTTPListen.Subscribe(pubsub.MaskFromMaskable(event.ObjectReplicationComplete), events, done, nil); err != nil {
		t.Fatal(err)
	}
	retries := globalReplicationPool.Get().mrfSaveCh
	for _, order := range []string{"a-b", "b-a"} {
		t.Run(backend+"-"+order, func(t *testing.T) {
			first, last := a, b
			if order == "b-a" {
				first, last = b, a
			}
			id := ""
			for _, dst := range []string{bucket, a.bucket, b.bucket} {
				oi, err := obj.PutObject(ctx, dst, key, mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), ObjectOptions{Versioned: true, VersionID: id})
				if err != nil {
					t.Fatal(err)
				}
				id = oi.VersionID
			}
			marker := ""
			for _, op := range []string{"create", "marker-purge", "data-purge"} {
				purge := op != "create"
				version := marker
				if op == "data-purge" {
					version = id
				}
				task := remove(version)
				if !purge {
					marker = task.DeleteMarkerVersionID
					version = marker
				}
				one, two := task, task
				one.TargetArn, two.TargetArn = first.arn, last.arn
				if !purge {
					replicateDelete(ctx, one, rejectDeleteProgress{obj})
					if len(events) != 0 || len(retries) != 1 {
						t.Fatal("failed writeback should retry without completion")
					}
					if entry := <-retries; entry.versionID != version || entry.RetryCount != 1 {
						t.Fatalf("wrong retry: %+v", entry)
					}
				}
				for range 2 {
					got := replicateDelete(ctx, one, obj)
					if len(got.Targets) != 1 || got.Targets[0].Arn != first.arn || len(events) != 0 || len(retries) != 0 {
						t.Fatalf("%s: unexpected partial outcome %+v, events=%d retries=%d", op, got, len(events), len(retries))
					}
					oi, ok := read(bucket, version)
					st := oi.ReplicationState()
					x, y := st.Targets[first.arn], st.Targets[last.arn]
					if purge {
						x, y = purgeReplicationStatus(st.PurgeTargets[first.arn]), purgeReplicationStatus(st.PurgeTargets[last.arn])
					}
					_, p1 := read(first.bucket, version)
					_, p2 := read(last.bucket, version)
					if !ok || x != replication.Completed || y != replication.Pending || p1 == purge || p2 != purge {
						t.Fatalf("%s: premature completion or lost progress, source=%t %s/%s, targets=%t/%t", op, ok, x, y, p1, p2)
					}
				}
				if purge {
					retry := remove(version)
					if retry.ReplicationState.PurgeTargets[first.arn] != replication.VersionPurgeComplete {
						t.Fatal("repeated DELETE reset first target")
					}
				}
				got := replicateDelete(ctx, two, obj)
				oi, kept := read(bucket, version)
				_, p2 := read(last.bucket, version)
				if len(got.Targets) != 1 || got.Targets[0].Arn != last.arn || kept == purge || p2 == purge || len(events) != 1 || len(retries) != 0 || (!purge && oi.ReplicationStatus != replication.Completed) {
					t.Fatalf("%s: stale second snapshot did not converge, stored=%t status=%s events=%d retries=%d", op, kept, oi.ReplicationStatus, len(events), len(retries))
				}
				<-events
			}
		})
	}

	// A queued decision survives removal of a target. A removed rule must
	// not dispatch, whereas an unavailable client merits one bounded retry.
	if _, err := obj.PutObject(ctx, bucket, key, mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), ObjectOptions{Versioned: true}); err != nil {
		t.Fatal(err)
	}
	task := remove("")
	version := task.DeleteMarkerVersionID
	for _, absent := range []bool{false, true} {
		var saved arnTarget
		source := obj
		sys := globalBucketTargetSys
		if absent {
			setRules(a, b)
			sys.Lock()
			saved = sys.arnRemotesMap[b.arn]
			sys.arnRemotesMap[b.arn] = arnTarget{lastRefresh: UTCNow()}
			sys.Unlock()
		} else {
			source = changeDeleteRules{obj, func() { setRules(a) }}
		}
		got := replicateDelete(ctx, task, source)
		if absent {
			sys.Lock()
			sys.arnRemotesMap[b.arn] = saved
			sys.Unlock()
		}
		oi, ok := read(bucket, version)
		_, hasB := read(b.bucket, version)
		if !ok || hasB || len(got.Targets) != 1 || got.Targets[0].Arn != a.arn || len(events) != 0 || oi.ReplicationState().Targets[b.arn] != replication.Pending {
			t.Fatalf("unconfirmed target lost: %v, %v", oi.ReplicationStatusInternal, got)
		}
		if (absent && len(retries) != 1) || (!absent && len(retries) != 0) {
			t.Fatalf("missing client=%t, retries=%d", absent, len(retries))
		}
	}
	entry := <-retries
	if entry.versionID != version || entry.RetryCount != 1 {
		t.Fatalf("retry lost version: %+v", entry)
	}
	// B allows marker creation only, A permits only permanent deletion.
	// Match the operation, but address the actual version on the wire.
	meta, err := globalBucketMetadataSys.Get(bucket)
	if err != nil {
		t.Fatal(err)
	}
	cfg := *meta.replicationConfig
	cfg.Rules = append([]replication.Rule(nil), cfg.Rules...)
	cfg.Rules[0].DeleteMarkerReplication.Status = replication.Disabled
	cfg.Rules[1].DeleteReplication.Status = replication.Disabled
	meta.replicationConfig = &cfg
	globalBucketMetadataSys.Set(bucket, meta)
	oi, _ := read(bucket, version)
	roi := queueReplicationHeal(ctx, bucket, oi, ilmTestReplicationConfig(t, bucket), entry.RetryCount)
	if roi.Dsc.targetsMap[a.arn].Replicate || !roi.Dsc.targetsMap[b.arn].Replicate || roi.VersionID != version {
		t.Fatalf("wrong marker recovery decision: %+v", roi.Dsc)
	}
	got := replicateDelete(ctx, receive(), obj)
	oi, _ = read(bucket, version)
	if len(got.Targets) != 1 || got.Targets[0].Arn != b.arn || oi.ReplicationStatus != replication.Completed || len(events) != 1 || len(retries) != 0 {
		t.Fatalf("reinstated destination failed to converge: %+v, status=%s", got, oi.ReplicationStatus)
	}
	<-events

	// The original marker is complete. A failed reset is a failed attempt,
	// but it must not invalidate either of those original receipts.
	task.OpType = replication.ExistingObjectReplicationType
	task.TargetArn = b.arn
	task.ReplicationState.Targets = oi.ReplicationState().Targets
	sys := globalBucketTargetSys
	host := sys.GetRemoteTargetClient(bucket, b.arn).EndpointURL().Host
	audit, stop := replicationTestAudit(ctx, t, bucket)
	sys.hMutex.Lock()
	sys.hc[host] = epHealth{Online: false}
	sys.hMutex.Unlock()
	got = replicateDelete(ctx, task, obj)
	sys.hMutex.Lock()
	sys.hc[host] = epHealth{Online: true}
	sys.hMutex.Unlock()
	select {
	case status := <-audit:
		if status != "FAILED" {
			t.Errorf("reset failure audited as %q", status)
		}
	case <-time.After(3 * time.Second):
		t.Error("reset failure was not audited")
	}
	stop()
	oi, _ = read(bucket, version)
	if got.ReplicationStatus() != replication.Failed || oi.ReplicationStatus != replication.Completed || len(events) != 0 {
		t.Fatalf("reset affected original confirmation: %v %s events=%d", got, oi.ReplicationStatus, len(events))
	}

	remove(version)
	oi, _ = read(bucket, version)
	roi = queueReplicationHeal(ctx, bucket, oi, ilmTestReplicationConfig(t, bucket), 0)
	if !roi.Dsc.targetsMap[a.arn].Replicate || roi.Dsc.targetsMap[b.arn].Replicate || roi.VersionID != version {
		t.Fatalf("wrong purge recovery decision: %+v", roi.Dsc)
	}
	got = replicateDelete(ctx, receive(), obj)
	_, onSource := read(bucket, version)
	_, onA := read(a.bucket, version)
	_, onB := read(b.bucket, version)
	if len(got.Targets) != 1 || got.Targets[0].Arn != a.arn || onSource || onA || !onB || len(events) != 1 {
		t.Fatalf("purge crossed rule boundary: source=%t A=%t B=%t result=%+v", onSource, onA, onB, got)
	}
}
