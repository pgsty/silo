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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/bucket/replication"
	"github.com/minio/minio/internal/event"
	xhttp "github.com/minio/minio/internal/http"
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
	u.results.Targets[0].Err = InsufficientWriteQuorum{}
	if _, err := u.merge(ObjectInfo{}); err == nil {
		t.Error("accepted an errored result as confirmation")
	}
	u.results.Targets[0].Err = nil
	u.results.Targets = append(u.results.Targets, u.results.Targets[0])
	if _, err := u.merge(ObjectInfo{}); err == nil {
		t.Error("accepted duplicate results")
	}
	u.results.Targets[1].Arn = "other"
	if _, err := u.merge(ObjectInfo{}); err == nil {
		t.Error("accepted result outside dispatch")
	}
}

func TestDeleteProgressPoolCopies(t *testing.T) {
	const common = "a=COMPLETED;"
	oi := ObjectInfo{DeleteMarker: true, ReplicationStatusInternal: common + "b=COMPLETED;c=FAILED;"}
	secondary := PoolObjInfo{ObjInfo: ObjectInfo{DeleteMarker: true, ReplicationStatusInternal: common + "b=PENDING;d=COMPLETED;"}}
	u := deleteReplicationUpdate{}
	state, err := u.merge(oi, secondary)
	want := deleteProgress{"a": replication.Completed, "b": replication.Pending, "c": replication.Failed, "d": replication.Pending}
	if err != nil || !maps.Equal(state.Targets, want) {
		t.Fatalf("lost obligations or promoted a partial receipt: %v %v", state.Targets, err)
	}
	secondary.ObjInfo.ReplicationStatusInternal += "tail"
	if _, err := u.merge(oi, secondary); !errors.Is(err, errInvalidDeleteProgress) {
		t.Fatalf("accepted damaged secondary progress: %v", err)
	}
}

func TestDeleteProgressReusedMarkerID(t *testing.T) {
	id, stamp := mustGetUUID(), UTCNow()
	oi := ObjectInfo{VersionID: id, DeleteMarker: true, ModTime: stamp, ReplicationStatusInternal: "a=COMPLETED;"}
	for _, purge := range []bool{false, true} {
		result := replicatedTargetInfo{Arn: "a", ReplicationStatus: replication.Completed}
		if purge {
			result.ReplicationStatus = ""
			result.VersionPurgeStatus = replication.VersionPurgeComplete
		}
		update := deleteReplicationUpdate{
			purge: purge, selected: map[string]bool{"a": true},
			queued:  deleteProgress{"a": replication.Pending}.state(purge),
			results: replicatedInfos{Targets: []replicatedTargetInfo{result}},
		}
		opts := ObjectOptions{VersionID: id, Versioned: true, MTime: stamp.Add(-time.Minute), deleteUpdate: &update}
		if err := opts.resolveDeleteReplication(oi); !isErrVersionNotFound(err) || len(update.after) != 0 {
			t.Fatalf("old receipt applied to a different marker: purge=%t err=%v", purge, err)
		}
	}
}

func TestDeleteProgressResetTimestamp(t *testing.T) {
	stamp := UTCNow().Truncate(time.Second)
	for _, format := range []string{http.TimeFormat, time.RFC3339Nano} {
		raw := stamp.Format(format)
		oi := ObjectInfo{
			ReplicationStatusInternal: "a=COMPLETED;",
			UserDefined:               map[string]string{ReservedMetadataPrefixLower + ReplicationTimestamp: raw},
		}
		u := deleteReplicationUpdate{
			selected: map[string]bool{"a": true},
			results:  replicatedInfos{Targets: []replicatedTargetInfo{{Arn: "a", ReplicationStatus: replication.Completed, ResyncTimestamp: "stamp;id"}}},
		}
		got, err := u.merge(oi)
		if err != nil || !got.ReplicationTimeStamp.Equal(stamp) || got.ResetStatusesMap[targetResetHeader("a")] != "stamp;id" {
			t.Errorf("reset changed timestamp %s to %v, err=%v", raw, got.ReplicationTimeStamp, err)
		}
	}
}

func TestPoolsDeleteReplicationProgress(t *testing.T) {
	z, bucket := consistencyPools(t)
	const key = "partial-purge"
	ctx := t.Context()
	id := mustGetUUID()
	opts := ObjectOptions{Versioned: true, VersionID: id, MTime: UTCNow().Add(-time.Minute)}
	for i := range z.serverPools {
		putConsistencyObject(t, z, bucket, key, i, "data", opts)
	}
	d := ReplicateDecision{}
	for _, arn := range []string{"a", "b"} {
		d.Set(newReplicateTargetDecision(arn, true, false))
	}
	start := opts
	start.EvalMetadataFn = func(*ObjectInfo, error) (ReplicateDecision, error) { return d, nil }
	// Equal timestamps select pool 0 as primary. Refuse only its writes
	// so the other pool commits, then restore all disks before retrying.
	failPrimary := func(name string, request ObjectOptions) {
		t.Run(name, func(t *testing.T) {
			failCopyDeletes(t, z, 0, key)
			if _, err := z.DeleteObject(ctx, bucket, key, request); err == nil {
				t.Fatal("expected primary write failure")
			}
		})
	}
	progress := func(arn string) ObjectOptions {
		o := opts
		o.deleteUpdate = &deleteReplicationUpdate{
			purge: true, selected: map[string]bool{arn: true},
			results: replicatedInfos{Targets: []replicatedTargetInfo{{Arn: arn, VersionPurgeStatus: replication.VersionPurgeComplete}}},
		}
		return o
	}
	failPrimary("register", start)
	if _, err := z.DeleteObject(ctx, bucket, key, progress("b")); !errors.Is(err, errInvalidDeleteProgress) {
		t.Fatalf("background receipt enrolled live copy: %v", err)
	}
	if _, err := z.DeleteObject(ctx, bucket, key, start); err != nil {
		t.Fatalf("registration retry: %v", err)
	}
	failPrimary("partial", progress("a"))
	for i, pool := range z.serverPools {
		oi, err := pool.GetObjectInfo(ctx, bucket, key, opts)
		p := oi.ReplicationState().PurgeTargets
		if !isErrMethodNotAllowed(err) || len(p) != 2 || p["b"] != replication.VersionPurgePending || (p["a"] == replication.VersionPurgeComplete) != (i == 1) {
			t.Fatalf("pool %d: expected split A receipt: %v %v", i, p, err)
		}
	}
	// Reconcile only the receipts held in both copies. B's fresh receipt
	// cannot promote the A receipt from just one pool to a complete purge.
	if _, err := z.DeleteObject(ctx, bucket, key, progress("b")); err != nil {
		t.Fatal(err)
	}
	if _, err := z.DeleteObject(ctx, bucket, key, start); err != nil {
		t.Fatal(err)
	}
	for _, pool := range z.serverPools {
		oi, err := pool.GetObjectInfo(ctx, bucket, key, opts)
		p := oi.ReplicationState().PurgeTargets
		if !isErrMethodNotAllowed(err) || p["b"] != replication.VersionPurgeComplete || p["a"] != replication.VersionPurgePending {
			t.Fatalf("split writeback lost a debt or removed a copy: %v %v", p, err)
		}
	}
	failPrimary("last", progress("a"))
	if _, err := z.DeleteObject(ctx, bucket, key, progress("a")); err != nil {
		t.Fatal(err)
	}
	for _, pool := range z.serverPools {
		if _, err := pool.GetObjectInfo(ctx, bucket, key, opts); !isErrObjectNotFound(err) && !isErrVersionNotFound(err) {
			t.Fatalf("complete purge left a copy: %v", err)
		}
	}
	// A late task cannot authorize purging a replacement in either pool.
	for i := range z.serverPools {
		putConsistencyObject(t, z, bucket, key, i, "replacement", opts)
	}
	if _, err := z.DeleteObject(ctx, bucket, key, progress("b")); !isErrVersionNotFound(err) {
		t.Fatalf("stale receipt accepted for live data: %v", err)
	}
	for _, pool := range z.serverPools {
		if oi, err := pool.GetObjectInfo(ctx, bucket, key, opts); err != nil || oi.Size != int64(len("replacement")) || !oi.VersionPurgeStatus.Empty() {
			t.Fatalf("altered replacement: size=%d status=%s err=%v", oi.Size, oi.VersionPurgeStatus, err)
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
	// This fixture controls client availability and receipts itself.
	// Keep background endpoint polling out of its request stream.
	oldTargets := globalBucketTargetSys
	globalBucketTargetSys = &BucketTargetSys{
		arnRemotesMap: make(map[string]arnTarget),
		targetsMap:    make(map[string][]madmin.BucketTarget),
		arnErrsMap:    make(map[string]arnErrs),
		hc:            make(map[string]epHealth),
	}
	defer func() { globalBucketTargetSys = oldTargets }()
	const key = "delete-progress"
	a, _ := ilmTestTarget(t, obj, bucket, key, true)
	b, _ := ilmTestTarget(t, obj, bucket, key, true)
	setConfig := func(cfg replication.Config) {
		t.Helper()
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
		setConfig(cfg)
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
	putVersion := func() string {
		t.Helper()
		id := ""
		for _, dst := range []string{bucket, a.bucket, b.bucket} {
			oi, err := obj.PutObject(ctx, dst, key, mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), ObjectOptions{Versioned: true, VersionID: id})
			if err != nil {
				t.Fatal(err)
			}
			id = oi.VersionID
		}
		return id
	}
	for _, order := range []string{"a-b", "b-a"} {
		t.Run(backend+"-"+order, func(t *testing.T) {
			first, last := a, b
			if order == "b-a" {
				first, last = b, a
			}
			id := putVersion()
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
	<-events

	// Exercise registration, dispatch and source commit separately. An ARN
	// omitted by policy has no debt. A client outage does not change policy.
	for _, tc := range []string{"missing-client", "disabled-on-retry", "new-filter", "new-priority", "rejected-reset", "concurrent"} {
		t.Run(backend+"-"+tc, func(t *testing.T) {
			setRules(a, b)
			config := *ilmTestReplicationConfig(t, bucket).Config
			config.Rules = append([]replication.Rule(nil), config.Rules...)
			bRule := &config.Rules[1]
			var restoreClient func()
			switch tc {
			case "disabled-on-retry":
				bRule.DeleteReplication.Status = replication.Disabled
				setConfig(config)
			case "missing-client":
				sys := globalBucketTargetSys
				sys.Lock()
				saved := sys.arnRemotesMap[b.arn]
				sys.arnRemotesMap[b.arn] = arnTarget{lastRefresh: UTCNow()}
				sys.Unlock()
				restoreClient = func() {
					sys.Lock()
					sys.arnRemotesMap[b.arn] = saved
					sys.Unlock()
				}
				defer restoreClient()
			}
			id := putVersion()
			task := remove(id)
			switch tc {
			case "disabled-on-retry":
				task = remove(id)
				if len(task.ReplicationState.PurgeTargets) != 1 {
					t.Fatalf("retry invented a target: %v", task.ReplicationState.PurgeTargets)
				}
			case "new-filter":
				bRule.Filter = replication.Filter{Tag: replication.Tag{Key: "color", Value: "red"}}
				bRule.DeleteMarkerReplication.Status = replication.Disabled
				setConfig(config)
			case "new-priority":
				high := *bRule
				high.ID, high.Priority = "override", 3
				high.DeleteReplication.Status = replication.Disabled
				config.Rules = append(config.Rules, high)
				setConfig(config)
			case "rejected-reset":
				task.OpType, task.TargetArn = replication.ExistingObjectReplicationType, a.arn
				got := replicateDelete(ctx, task, rejectDeleteProgress{obj})
				st := resyncResultFor(got, a.arn, ReplicateObjectInfo{VersionPurgeStatus: replication.VersionPurgePending})
				oi, ok := read(bucket, id)
				if !ok || oi.ReplicationState().PurgeTargets[a.arn] != replication.VersionPurgePending ||
					got.VersionPurgeStatus() != replication.VersionPurgeComplete || st.ReplicatedCount != 0 ||
					st.FailedCount != 1 || len(events) != 0 || len(retries) != 1 || (<-retries).versionID != id {
					t.Fatalf("reset counted an uncommitted receipt: %+v, source=%s", st, oi.VersionPurgeStatusInternal)
				}
				return
			case "concurrent":
				var wg sync.WaitGroup
				for _, arn := range []string{a.arn, b.arn, b.arn, a.arn} {
					d := task
					d.TargetArn = arn
					wg.Go(func() { replicateDelete(ctx, d, obj) })
				}
				wg.Wait()
				for _, dst := range []string{bucket, a.bucket, b.bucket} {
					if _, ok := read(dst, id); ok {
						t.Fatalf("concurrent purge left %s on %s", id, dst)
					}
				}
				if len(events) != 1 || len(retries) != 0 {
					t.Fatalf("duplicate receipts: events=%d retries=%d", len(events), len(retries))
				}
				<-events
				return
			}
			got := replicateDelete(ctx, task, obj)
			oi, ok := read(bucket, id)
			_, pa := read(a.bucket, id)
			_, pb := read(b.bucket, id)
			if len(got.Targets) != 1 || got.Targets[0].Arn != a.arn || pa || !pb {
				t.Fatalf("wrong destinations: %+v, A=%t B=%t", got, pa, pb)
			}
			if tc == "disabled-on-retry" {
				if ok || len(events) != 1 || len(retries) != 0 {
					t.Fatalf("A alone must suffice: source=%t events=%d retries=%d", ok, len(events), len(retries))
				}
				<-events
				return
			}
			p := oi.ReplicationState().PurgeTargets
			if !ok || p[a.arn] != replication.VersionPurgeComplete || p[b.arn] != replication.VersionPurgePending || len(events) != 0 {
				t.Fatalf("lost obligation: %v, events=%d", p, len(events))
			}
			if tc == "missing-client" {
				if len(retries) != 1 || (<-retries).versionID != id {
					t.Fatal("missing client did not schedule recovery")
				}
				queueReplicationHeal(ctx, bucket, oi, ilmTestReplicationConfig(t, bucket), 1)
				got = replicateDelete(ctx, receive(), obj)
				if len(got.Targets) != 0 || len(retries) != 1 || len(events) != 0 {
					t.Fatal("last outstanding client missing without recovery")
				}
				entry := <-retries
				if entry.versionID != id || entry.RetryCount != 2 {
					t.Fatalf("lost retry identity or budget: %+v", entry)
				}
				fresh, exists := read(bucket, id)
				if !exists || fresh.VersionPurgeStatusInternal != oi.VersionPurgeStatusInternal {
					t.Fatal("empty result changed source progress")
				}
				restoreClient()
				queueReplicationHeal(ctx, bucket, fresh, ilmTestReplicationConfig(t, bucket), entry.RetryCount)
				got = replicateDelete(ctx, receive(), obj)
				if len(got.Targets) != 1 || got.Targets[0].Arn != b.arn || len(events) != 1 || len(retries) != 0 {
					t.Fatalf("recovery did not finish only B: %+v", got)
				}
				<-events
				for _, dst := range []string{bucket, a.bucket, b.bucket} {
					if _, ok := read(dst, id); ok {
						t.Fatalf("recovery left version on %s", dst)
					}
				}
			} else if len(retries) != 0 {
				t.Fatal("retired target consumed retries")
			}
		})
	}

	// A single Tag filter rejects marker replication. The persisted And
	// form with tags and a prefix is accepted, and a marker has no tags
	// left to re-evaluate when recovering a recorded destination.
	t.Run(backend+"-recorded-tags", func(t *testing.T) {
		setRules(a)
		cfg := *ilmTestReplicationConfig(t, bucket).Config
		cfg.Rules = slices.Clone(cfg.Rules)
		tag := replication.Tag{Key: "color", Value: "red"}
		cfg.Rules[0].Filter = replication.Filter{Tag: tag}
		if cfg.Validate(bucket, false) == nil {
			t.Fatal("simple tag with delete-marker replication unexpectedly accepted")
		}
		cfg.Rules[0].Filter = replication.Filter{And: replication.And{Prefix: "delete-", Tags: []replication.Tag{tag}}}
		setConfig(cfg)
		if _, err := obj.PutObject(ctx, bucket, key, mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), ObjectOptions{
			Versioned: true, UserDefined: map[string]string{xhttp.AmzObjectTagging: "color=red"},
		}); err != nil {
			t.Fatal(err)
		}
		job := remove("")
		state, _ := read(bucket, job.DeleteMarkerVersionID)
		recovery := getHealReplicateObjectInfo(state, ilmTestReplicationConfig(t, bucket))
		if !recovery.Dsc.targetsMap[a.arn].Replicate {
			t.Error("recovery lost a recorded destination on a marker without tags")
		}
		// A higher-priority unconditional rule can still suspend this ARN.
		override := cfg.Rules[0]
		override.Filter = replication.Filter{}
		override.Priority, override.ID = 2, "block"
		override.DeleteMarkerReplication.Status = replication.Disabled
		disabled := cfg
		disabled.Rules = append(slices.Clone(cfg.Rules), override)
		setConfig(disabled)
		if got := replicateDelete(ctx, job, obj); len(got.Targets) != 0 || len(retries) != 0 {
			t.Fatal("recorded target bypassed the current rule")
		}
		setConfig(cfg)
		got := replicateDelete(ctx, job, obj)
		if _, present := read(a.bucket, job.DeleteMarkerVersionID); !present || len(got.Targets) != 1 || len(events) != 1 {
			t.Fatal("marker not delivered to recorded destination")
		}
		<-events
	})
	// The data version selects only A. Its new marker no longer carries
	// the matching tag. Healing it must not add B as a new obligation.
	setRules(a, b)
	config := *ilmTestReplicationConfig(t, bucket).Config
	config.Rules = append([]replication.Rule(nil), config.Rules...)
	config.Rules[1].ExistingObjectReplication.Status = replication.Disabled
	override := config.Rules[1]
	override.ID, override.Priority = "tagged", 3
	override.Filter = replication.Filter{Tag: replication.Tag{Key: "color", Value: "red"}}
	override.DeleteMarkerReplication.Status = replication.Disabled
	config.Rules = append(config.Rules, override)
	setConfig(config)
	if _, err := obj.PutObject(ctx, bucket, key, mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), ObjectOptions{
		Versioned: true, UserDefined: map[string]string{xhttp.AmzObjectTagging: "color=red"},
	}); err != nil {
		t.Fatal(err)
	}
	task = remove("")
	if len(task.ReplicationState.Targets) != 1 || task.ReplicationState.Targets[a.arn] != replication.Pending {
		t.Fatalf("wrong tagged decision: %v", task.ReplicationState.Targets)
	}
	oi, _ = read(bucket, task.DeleteMarkerVersionID)
	queueReplicationHeal(ctx, bucket, oi, ilmTestReplicationConfig(t, bucket), 0)
	got = replicateDelete(ctx, receive(), obj)
	oi, _ = read(bucket, task.DeleteMarkerVersionID)
	if len(got.Targets) != 1 || got.Targets[0].Arn != a.arn || len(oi.ReplicationState().Targets) != 1 || oi.ReplicationStatus != replication.Completed {
		t.Fatalf("heal expanded the original marker decision: %+v %s", got, oi.ReplicationStatusInternal)
	}

	// The higher priority rule now disables normal marker creation for
	// A, while the existing-object rule still selects it for a reset.
	override = config.Rules[0]
	override.ID, override.Priority = "ordinary", 4
	override.DeleteMarkerReplication.Status = replication.Disabled
	override.ExistingObjectReplication.Status = replication.Disabled
	config.Rules = []replication.Rule{config.Rules[0], override}
	setConfig(config)
	rc := ilmTestReplicationConfig(t, bucket)
	rc.remotes.Targets = slices.Clone(rc.remotes.Targets)
	for i := range rc.remotes.Targets {
		target := &rc.remotes.Targets[i]
		if target.Arn == a.arn {
			target.ResetID, target.ResetBeforeDate = "reset-A", UTCNow()
		}
	}
	sys.Lock()
	original := sys.arnRemotesMap[a.arn]
	dst := original
	client := *dst.Client
	client.ResetID = "reset-A"
	dst.Client = &client
	sys.arnRemotesMap[a.arn] = dst
	sys.Unlock()
	defer func() {
		sys.Lock()
		sys.arnRemotesMap[a.arn] = original
		sys.Unlock()
	}()
	roi = queueReplicationHeal(ctx, bucket, oi, rc, 0)
	task = receive()
	if roi.Dsc.ReplicateAny() || !roi.ExistingObjResync.mustResyncTarget(a.arn) || task.TargetArn != a.arn || task.ResetID != "reset-A" {
		t.Fatalf("ordinary rules shadowed the reset: %+v", task)
	}
	for _, old := range []string{"", "previous"} {
		outdated := task
		outdated.ResetID = old
		result := replicateDelete(ctx, outdated, obj)
		after, _ := read(bucket, task.DeleteMarkerVersionID)
		if old != "" && len(result.Targets) != 0 || after.UserDefined[targetResetHeader(a.arn)] != "" {
			t.Fatalf("outdated reset %q claimed the new receipt", old)
		}
	}
	got = replicateDelete(ctx, task, obj)
	after, _ := read(bucket, task.DeleteMarkerVersionID)
	if len(got.Targets) != 1 || got.Targets[0].Arn != a.arn || got.ReplicationStatus() != replication.Completed ||
		!strings.HasSuffix(after.UserDefined[targetResetHeader(a.arn)], ";reset-A") || !after.ModTime.Equal(oi.ModTime) {
		t.Fatalf("reset did not get a fresh receipt: %+v", got)
	}

	// Simulate a replacement between registration and the worker's
	// writeback. The original UUID alone cannot authorize deletion.
	enableBucketObjectLock(t, bucket)
	setRules(a)
	id := putVersion()
	task = remove(id)
	current, ok := read(bucket, id)
	if !ok || !current.VersionPurgeStatus.Pending() {
		t.Fatal("purge was not registered")
	}
	if _, err := obj.DeleteObject(ctx, bucket, key, ObjectOptions{VersionID: id, Versioned: true}); err != nil {
		t.Fatal(err)
	}
	replacement, err := obj.PutObject(ctx, bucket, key, mustGetPutObjReader(t, strings.NewReader("new"), 3, "", ""), ObjectOptions{
		Versioned: true, VersionID: id, UserDefined: batchLockMeta("COMPLIANCE"),
	})
	if err != nil {
		t.Fatal(err)
	}
	got = replicateDelete(ctx, task, obj)
	after, ok = read(bucket, id)
	if !isErrVersionNotFound(got.deleteCommitErr) || !ok || after.ETag != replacement.ETag ||
		!after.VersionPurgeStatus.Empty() || storedObjectLockState(after.UserDefined).mode != "COMPLIANCE" {
		t.Fatalf("stale purge changed replacement: exists=%t status=%s err=%v", ok, after.VersionPurgeStatus, got.deleteCommitErr)
	}
}
