// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later
package cmd

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	polplugin "github.com/minio/minio/internal/config/policy/plugin"
	"github.com/minio/minio/internal/crypto"
	xnet "github.com/pgsty/silo-pkg/v3/net"
	"github.com/pgsty/silo-pkg/v3/policy"
	"github.com/tinylib/msgp/msgp"
)

func waitBatchState(t *testing.T, pool *BatchJobPool, id, state string) {
	t.Helper()
	timeout := time.NewTimer(10 * time.Second)
	defer timeout.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		pool.jmu.Lock()
		owner := pool.jobOwners[id]
		ready := owner == nil && state == ""
		if owner != nil {
			ready = owner.state == state
		}
		pool.jmu.Unlock()
		if ready {
			return
		}
		select {
		case <-timeout.C:
			t.Fatalf("job did not reach %q", state)
		case <-tick.C:
		}
	}
}

func TestBatchPluginPauseRecoversInProcess(t *testing.T) {
	for _, midrun := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-start", true: "during-delete"}[midrun], func(t *testing.T) {
			f := newBatchAuthzFixture(t)
			older := f.putVersions(t, "data/key")
			var unavailable atomic.Bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request struct {
					Input policy.Args `json:"input"`
				}
				_ = json.NewDecoder(r.Body).Decode(&request)
				if unavailable.Load() && (!midrun || request.Input.Action == policy.DeleteObjectVersionAction) {
					w.WriteHeader(503)
					io.WriteString(w, `{"result":true}`)
					return
				}
				io.WriteString(w, `{"result":true}`)
			}))
			defer server.Close()
			url, err := xnet.ParseHTTPURL(server.URL)
			mustIAM(t, err)
			previous := newGlobalAuthZPluginFn()
			setGlobalAuthZPlugin(polplugin.New(polplugin.Args{URL: url, CloseRespFn: func(r io.ReadCloser) { r.Close() }}))
			defer setGlobalAuthZPlugin(previous)
			rec, job := f.submit(t, globalActiveCred, f.expireYAML("data/"))
			if job == nil {
				t.Fatalf("submit %d: %s", rec.Code, rec.Body.String())
			}
			pool := globalBatchJobPool
			ctx, cancel := context.WithCancel(f.ctx)
			pool.ctx = ctx
			// Re-admit the fixture's consumed request with a context owned by this worker.
			pool.jmu.Lock()
			pool.jobOwners[job.ID].cancel()
			delete(pool.jobOwners, job.ID)
			pool.jmu.Unlock()
			mustIAM(t, pool.queueJob(job))
			unavailable.Store(true)
			done := make(chan struct{})
			go func() { defer close(done); pool.AddWorker() }()
			defer func() { cancel(); <-done }()
			waitBatchState(t, pool, job.ID, "paused")
			ri := f.jobInfo(t, job)
			if ri.Failed || ri.Complete || ri.FailureReason != "" || ri.PausedReason == "" || ri.Object != "" {
				t.Fatalf("paused report: %+v", ri)
			}
			if !f.versionExists(t, "data/key", older) {
				t.Fatal("outage authorized a deletion")
			}
			unavailable.Store(false)
			pool.retryDue(time.Now().Add(time.Hour))
			waitBatchState(t, pool, job.ID, "terminal")
			ri = f.jobInfo(t, job)
			if !ri.Complete || ri.Failed || ri.PausedReason != "" || ri.Objects != 1 || f.versionExists(t, "data/key", older) {
				t.Fatalf("resumed report: %+v", ri)
			}
		})
	}
}

func TestBatchSubmissionUnavailableIs503(t *testing.T) {
	f := newBatchAuthzFixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503); io.WriteString(w, `{"result":true}`) }))
	defer server.Close()
	url, err := xnet.ParseHTTPURL(server.URL)
	mustIAM(t, err)
	previous := newGlobalAuthZPluginFn()
	setGlobalAuthZPlugin(polplugin.New(polplugin.Args{URL: url, CloseRespFn: func(r io.ReadCloser) { r.Close() }}))
	defer setGlobalAuthZPlugin(previous)
	rec, job := f.submit(t, globalActiveCred, f.expireYAML("data/"))
	if rec.Code != 503 || job != nil {
		t.Fatalf("outage submission: %d %s", rec.Code, rec.Body.String())
	}
}

func TestBatchPoolOwnershipAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	pool := &BatchJobPool{ctx: ctx, jobCh: make(chan *BatchJobRequest, 1)}
	first, second := &BatchJobRequest{ID: "first"}, &BatchJobRequest{ID: "second"}
	mustIAM(t, pool.queueJob(first))
	mustIAM(t, pool.queueJob(second))
	if pool.jobOwners[second.ID].state != "paused" {
		t.Fatal("full queue lost pending owner")
	}
	original := second.ctx
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := pool.queueJob(&BatchJobRequest{ID: "second"}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if second.ctx != original || len(pool.jobCh) != 1 {
		t.Fatal("duplicate changed ownership")
	}
	if !pool.beginJob(<-pool.jobCh) {
		t.Fatal("first not owned")
	}
	pool.finishJob(first, nil)
	mustIAM(t, pool.queueJob(&BatchJobRequest{ID: first.ID}))
	if len(pool.jobCh) != 0 {
		t.Fatal("late discovery re-admitted a terminal job")
	}
	pool.retryDue(time.Now())
	next := <-pool.jobCh
	if next != second || !pool.beginJob(next) {
		t.Fatal("pending handoff lost ownership")
	}
	for range 2 {
		pool.finishJob(second, batchUnavailable("test", errors.New("outage")))
		pool.retryDue(time.Now().Add(time.Hour))
		if !pool.beginJob(<-pool.jobCh) {
			t.Fatal("retry lost owner")
		}
	}
	if pool.jobOwners[second.ID].retries != 2 {
		t.Fatal("retry count reset during handoff")
	}
	mustIAM(t, pool.cancelJob(second.ID))
	mustIAM(t, pool.cancelJob(second.ID))
	pool.finishJob(second, batchUnavailable("late", errors.New("outage")))
	pool.retryDue(time.Now().Add(time.Hour))
	if len(pool.jobCh) != 0 || second.ctx.Err() == nil {
		t.Fatal("cancel lost to retry")
	}
	if err := pool.queueJob(&BatchJobRequest{ID: second.ID}); !errors.Is(err, context.Canceled) {
		t.Fatalf("stale admission: %v", err)
	}
	// A cancellation before this node admitted a manifest is a tombstone too.
	mustIAM(t, pool.cancelJob("not-loaded"))
	mustIAM(t, pool.cancelJob("not-loaded"))
	if err := pool.queueJob(&BatchJobRequest{ID: "not-loaded"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("stale resume: %v", err)
	}
	cancel()
	if err := pool.queueJob(&BatchJobRequest{ID: "shutdown"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("shutdown admission: %v", err)
	}
	pool.retryDue(time.Now().Add(time.Hour)) // channel remains open; no send/close race.
}

// A cancellation of a job this node does not own leaves a record only while
// startup discovery may still admit its manifest. Once discovery has
// finished, canceling unknown IDs must not grow the ownership table.
func TestBatchCancelUnknownJobAfterDiscovery(t *testing.T) {
	pool := &BatchJobPool{ctx: t.Context(), jobCh: make(chan *BatchJobRequest, 1)}
	// Before discovery finished, the record fences the manifest it may admit.
	mustIAM(t, pool.cancelJob("expire-before-discovery"))
	if err := pool.queueJob(&BatchJobRequest{ID: "expire-before-discovery"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("admission of a job canceled during discovery: %v", err)
	}
	pool.finishDiscovery()
	for i := range 1000 {
		mustIAM(t, pool.cancelJob(fmt.Sprintf("expire-unknown-%d", i)))
	}
	pool.jmu.Lock()
	owners := len(pool.jobOwners)
	pool.jmu.Unlock()
	if owners != 1 {
		t.Fatalf("%d owner records after canceling unknown jobs, want only the record from discovery", owners)
	}
	// An owned job is still canceled and fenced.
	job := &BatchJobRequest{ID: "expire-owned"}
	mustIAM(t, pool.queueJob(job))
	mustIAM(t, pool.cancelJob(job.ID))
	if job.ctx.Err() == nil {
		t.Fatal("cancellation did not stop the owned job")
	}
	if err := pool.queueJob(&BatchJobRequest{ID: job.ID}); !errors.Is(err, context.Canceled) {
		t.Fatalf("stale admission of a canceled job: %v", err)
	}
}

type batchPolicyOutage struct {
	IAMStorageAPI
	failed string
	err    error
}

func (s *batchPolicyOutage) loadPolicyDoc(ctx context.Context, name string, out map[string]PolicyDoc) error {
	if name == s.failed {
		return s.err
	}
	return s.IAMStorageAPI.loadPolicyDoc(ctx, name, out)
}

func TestBatchPolicySnapshotKeepsUnavailableDeny(t *testing.T) {
	f := newBatchAuthzFixture(t)
	batchAuthzPolicy(f.ctx, t, f.sys, "retry-allow", batchAuthzFullAccess)
	batchAuthzPolicy(f.ctx, t, f.sys, "retry-deny", `{"Effect":"Deny","Action":["s3:DeleteObjectVersion"],"Resource":["arn:aws:s3:::batch-authz/*"]}`)
	cred := iamAdminUser(f.ctx, t, f.sys, "retry-user", "retry-allow,retry-deny")
	sub, err := newBatchJobSubmitter(cred)
	mustIAM(t, err)
	store := f.sys.store
	original := store.IAMStorageAPI
	defer func() { store.IAMStorageAPI = original }()
	cache := store.lock()
	delete(cache.iamPolicyDocsMap, "retry-deny")
	store.unlock()
	store.IAMStorageAPI = &batchPolicyOutage{IAMStorageAPI: original, failed: "retry-deny", err: errErasureReadQuorum}
	request := batchAuthzRequest{action: policy.DeleteObjectVersionAction, bucket: f.bucket, object: "key", versionID: mustGetUUID()}
	if err := sub.authorize(f.ctx, request); !isBatchJobUnavailable(err) {
		t.Fatalf("missing Deny must pause, got %v", err)
	}
	store.IAMStorageAPI = original
	if err := sub.authorize(f.ctx, request); !isBatchJobAuthzError(err) {
		t.Fatalf("recovered Deny was not enforced: %v", err)
	}
	// Root also waits for IAM readiness; startup must not bypass the pause gate.
	root, err := newBatchJobSubmitter(globalActiveCred)
	mustIAM(t, err)
	f.sys.Lock()
	f.sys.store = nil
	f.sys.Unlock()
	_, err = root.principal(f.ctx)
	f.sys.Lock()
	f.sys.store = store
	f.sys.Unlock()
	if !isBatchJobUnavailable(err) {
		t.Fatalf("root before IAM readiness: %v", err)
	}
}

func TestBatchPausedReportCompatibility(t *testing.T) {
	before := &batchJobInfo{JobID: "paused", Object: "cursor", PausedReason: "IAM unavailable"}
	data, err := before.MarshalMsg(nil)
	mustIAM(t, err)
	var after batchJobInfo
	_, err = after.UnmarshalMsg(data)
	mustIAM(t, err)
	if after.PausedReason != before.PausedReason || after.clone().PausedReason != before.PausedReason || after.statusMetric().PausedReason != before.PausedReason {
		t.Fatal("paused reason lost")
	}
	old := msgp.AppendMapHeader(nil, 2)
	old = msgp.AppendString(old, "jid")
	old = msgp.AppendString(old, "legacy")
	old = msgp.AppendString(old, "cmp")
	old = msgp.AppendBool(old, true)
	var legacy batchJobInfo
	_, err = legacy.UnmarshalMsg(old)
	mustIAM(t, err)
	if legacy.PausedReason != "" || !legacy.Complete {
		t.Fatal("old report decode changed")
	}
	after.refuse(errBatchJobInvalid)
	if after.PausedReason != "" || !after.Failed {
		t.Fatal("terminal denial retained pause")
	}
}

func TestBatchPersistenceFencesOlderExecutors(t *testing.T) {
	f := newBatchAuthzFixture(t)
	rec, job := f.submit(t, globalActiveCred, f.expireYAML("data/"))
	if job == nil {
		t.Fatalf("submit: %d %s", rec.Code, rec.Body.String())
	}
	raw, err := readConfig(f.ctx, f.obj, getJobPath(*job))
	mustIAM(t, err)
	if !bytes.HasPrefix(raw, []byte(batchJobEnvelope)) {
		t.Fatal("new manifest has no executor version fence")
	}
	var oldDecoder BatchJobRequest
	if _, err := oldDecoder.UnmarshalMsg(raw); err == nil {
		t.Fatal("old bare-msgpack executor could decode new manifest")
	}
	var loaded BatchJobRequest
	mustIAM(t, loaded.load(f.ctx, f.obj, getJobPath(*job)))
	if loaded.Submitter == nil {
		t.Fatal("new executor lost submitter")
	}
	ri := &batchJobInfo{JobID: job.ID, JobType: string(job.Type()), StartTime: job.Started}
	outage := batchUnavailable("test", errErasureReadQuorum)
	if err := ri.savePaused(f.ctx, f.obj, *job, outage); !errors.Is(err, outage) {
		t.Fatal(err)
	}
	reportPath, err := job.getJobReportPath()
	mustIAM(t, err)
	report, err := readConfig(f.ctx, f.obj, reportPath)
	mustIAM(t, err)
	if binary.LittleEndian.Uint16(report[2:4]) == batchExpireVersionV1 {
		t.Fatal("old executor would accept paused report")
	}
	mustIAM(t, ri.load(f.ctx, f.obj, *job))
	if ri.PausedReason == "" || ri.Failed {
		t.Fatal("restart lost pause")
	}
	// A stale resume loaded the manifest before cancellation.
	mustIAM(t, globalBatchJobPool.cancelJob(job.ID))
	mustIAM(t, job.delete(f.ctx, f.obj))
	if err := globalBatchJobPool.queueJob(&loaded); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled job re-admitted: %v", err)
	}
	if err := loaded.load(f.ctx, f.obj, getJobPath(*job)); !errors.Is(err, errNoSuchJob) {
		t.Fatalf("canceled manifest recreated: %v", err)
	}
}

// batchRetryLayer lists one version. Object reads fail transiently, and a
// delete succeeds on its second attempt. Keep report I/O off the fake clock.
type batchRetryLayer struct {
	ObjectLayer
	item     ObjectInfo
	attempts atomic.Int32
}

func (a *batchRetryLayer) Walk(_ context.Context, _, _ string, results chan<- itemOrErr[ObjectInfo], _ WalkOptions) error {
	results <- itemOrErr[ObjectInfo]{Item: a.item}
	close(results)
	return nil
}

func (a *batchRetryLayer) GetObjectNInfo(_ context.Context, bucket, _ string, _ *HTTPRangeSpec, _ http.Header, _ ObjectOptions) (*GetObjectReader, error) {
	if bucket != a.item.Bucket {
		return nil, errConfigNotFound
	}
	a.attempts.Add(1)
	return nil, errErasureReadQuorum
}

func (a *batchRetryLayer) PutObject(context.Context, string, string, *PutObjReader, ObjectOptions) (ObjectInfo, error) {
	return ObjectInfo{}, nil
}

func (a *batchRetryLayer) GetObjectInfo(context.Context, string, string, ObjectOptions) (ObjectInfo, error) {
	a.attempts.Add(1)
	return ObjectInfo{}, errErasureReadQuorum
}

func (a *batchRetryLayer) DeleteObject(context.Context, string, string, ObjectOptions) (ObjectInfo, error) {
	if a.attempts.Add(1) == 1 {
		return ObjectInfo{}, errErasureWriteQuorum
	}
	return a.item, nil
}

func TestBatchRetryDelay(t *testing.T) {
	f := newBatchAuthzFixture(t)
	vc, err := globalBucketVersioningSys.Get(f.bucket)
	mustIAM(t, err)
	item := ObjectInfo{
		Bucket: f.bucket, Name: "key", VersionID: mustGetUUID(),
		UserDefined: map[string]string{crypto.MetaSealedKeyS3: "test-key"},
	}
	// A remote delete marker lets a pull exercise the same local delete
	// as expiration, without network or disk I/O during the retry.
	// This test stays serial because it replaces the shared transport.
	previous := getRemoteInstanceTransport()
	remoteInstanceTransport = atomic.Value{}
	t.Cleanup(func() {
		remoteInstanceTransport = atomic.Value{}
		if previous != nil {
			setRemoteInstanceTransport(previous)
		}
	})
	setRemoteInstanceTransport(batchLockTransport(func(r *http.Request) (*http.Response, error) {
		var body string
		switch {
		case r.URL.Query().Has("location"):
			body = "<LocationConstraint>us-east-1</LocationConstraint>"
		case r.URL.Query().Has("versions"):
			body = "<ListVersionsResult><DeleteMarker><Key>key</Key><VersionId>" + item.VersionID + "</VersionId><IsLatest>true</IsLatest></DeleteMarker></ListVersionsResult>"
		default:
			return nil, fmt.Errorf("unexpected request: %s %s", r.Method, r.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewBufferString(body)), ContentLength: int64(len(body)), Request: r}, nil
	}))

	unavailable := batchUnavailable("test", errErasureReadQuorum)
	for _, tc := range []struct {
		name, mode string
		attempts   int
		cancelWith error
	}{
		{"expire", "expire", 2, context.Canceled},
		{"rotate", "rotate", 2, context.Canceled},
		{"push", "push", 2, context.Canceled},
		{"pull", "pull", 2, context.Canceled},
		{"push-final", "push", 1, context.Canceled},
		{"pull-final", "pull", 1, context.Canceled},
		{"push-pause", "push", 2, unavailable},
		{"pull-pause", "pull", 2, unavailable},
		{"push-final-pause", "push", 1, unavailable},
		{"pull-final-pause", "pull", 1, unavailable},
		{"pull-retry", "pull", 2, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				api := &batchRetryLayer{ObjectLayer: f.obj, item: item}
				job := BatchJobRequest{ID: tc.name, Started: UTCNow(), Submitter: batchRootSubmitter(t)}
				retry := BatchJobRetry{Attempts: tc.attempts, Delay: 5 * time.Second}
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				start := time.Now()
				if tc.cancelWith != nil {
					time.AfterFunc(time.Second, func() { cancel(tc.cancelWith) })
				}

				var err error
				switch tc.mode {
				case "expire":
					job.Expire = &BatchJobExpire{Bucket: f.bucket}
					ri := &batchJobInfo{JobID: job.ID}
					var counts batchCounts
					err = job.Expire.expireVersions(ctx, api, vc, job, ri, expireObjInfo{ObjectInfo: item}, retry.Attempts, retry.Delay, &counts)
					if counts != (batchCounts{}) || ri.Objects != 0 {
						t.Errorf("canceled expiration counted an outcome: %+v, removed %d", counts, ri.Objects)
					}
				case "rotate":
					job.KeyRotate = &BatchJobKeyRotateV1{Bucket: f.bucket, Encryption: BatchJobKeyRotateEncryption{Type: sses3}}
					job.KeyRotate.Flags.Retry = retry
					err = job.KeyRotate.Start(ctx, api, job)
					m := globalBatchJobsMetrics.report(job.ID).Jobs[job.ID]
					if m.Complete || m.Failed || m.KeyRotate == nil || m.KeyRotate.Object != "" || m.KeyRotate.ObjectsFailed != 0 {
						t.Errorf("canceled rotation advanced progress: %+v", m)
					}
				case "push":
					job.Replicate = &BatchJobReplicateV1{
						Source: BatchJobReplicateSource{Type: BatchJobReplicateResourceMinIO, Bucket: f.bucket},
						Target: BatchJobReplicateTarget{Type: BatchJobReplicateResourceS3, Bucket: "remote", Endpoint: "https://target.invalid"},
					}
					job.Replicate.Flags.Retry = retry
					err = job.Replicate.Start(ctx, api, job)
				case "pull":
					pull := batchPullJob(f.bucket)
					pull.Source.Endpoint = "https://source.invalid"
					pull.Source.Creds = BatchJobReplicateCredentials{AccessKey: "ak", SecretKey: "sk"}
					pull.Flags.Retry = retry
					job.Replicate = &pull
					err = pull.StartFromSource(ctx, api, job)
				}

				elapsed := time.Since(start)
				attempts := api.attempts.Load()
				if tc.cancelWith == nil {
					// Finishing the first pass cancels only the attempt context.
					mustIAM(t, err)
					m := globalBatchJobsMetrics.report(job.ID).Jobs[job.ID]
					if !m.Complete || m.Failed || attempts != 2 || elapsed < retry.Delay || elapsed >= 2*retry.Delay {
						t.Fatalf("live job made %d attempts in %v, want success after one retry delay: %+v", attempts, elapsed, m)
					}
					return
				}
				if attempts != 1 || elapsed != time.Second {
					t.Fatalf("got %d attempts in %v, want one attempt and an interrupted wait at 1s", attempts, elapsed)
				}
				if job.Replicate != nil {
					m := globalBatchJobsMetrics.report(job.ID).Jobs[job.ID]
					if m.Complete || m.RetryAttempts != 1 {
						t.Fatalf("unexpected replication progress: %+v", m)
					}
					if tc.attempts == 1 {
						// The final failed pass has already reported its outcome.
						mustIAM(t, err)
						if !m.Failed || m.PausedReason != "" {
							t.Fatalf("interrupted final delay changed failure: %+v", m)
						}
						return
					}
					if isBatchJobUnavailable(tc.cancelWith) {
						if m.PausedReason == "" || m.Failed {
							t.Fatalf("interrupted retry did not pause: %+v", m)
						}
					} else if m.PausedReason != "" {
						t.Fatalf("ordinary cancellation paused the job: %+v", m)
					}
				}
				if !errors.Is(err, tc.cancelWith) {
					t.Fatalf("got %v, want %v", err, tc.cancelWith)
				}
			})
		})
	}
}
