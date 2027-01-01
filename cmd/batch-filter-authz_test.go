// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	polplugin "github.com/minio/minio/internal/config/policy/plugin"
	xhttp "github.com/minio/minio/internal/http"
	xnet "github.com/pgsty/silo-pkg/v3/net"
	"github.com/pgsty/silo-pkg/v3/policy"
	"github.com/pgsty/silo-pkg/v3/xtime"
)

func TestBatchFilterReadActions(t *testing.T) {
	tags := []BatchJobKV{{Key: "state", Value: "ready"}}
	hold := []BatchJobKV{{Key: "X-Amz-Object-Lock-Legal-Hold", Value: "OFF"}}
	read := []policy.Action{policy.GetObjectAction, policy.GetObjectVersionAction}
	tagged := slices.Concat(read, []policy.Action{policy.GetObjectTaggingAction, policy.GetObjectVersionTaggingAction})
	for _, tc := range []struct {
		name           string
		tags, metadata []BatchJobKV
		want           []policy.Action
	}{
		{"listing", nil, nil, nil},
		{"user", nil, []BatchJobKV{{Key: "x-amz-meta-state"}}, read},
		{"tags-first", tags, hold, tagged},
		{"tag-header", nil, []BatchJobKV{{Key: "X-Amz-Tagging"}}, tagged},
		{"tag-lower", nil, []BatchJobKV{{Key: "x-amz-tagging"}}, tagged},
		{"count", nil, []BatchJobKV{{Key: "X-aMz-TaGgInG-CoUnT"}}, tagged},
		{"mode", nil, []BatchJobKV{{Key: "x-amz-object-lock-mode"}}, append(read, policy.GetObjectRetentionAction)},
		{"until", nil, []BatchJobKV{{Key: "x-AMZ-Object-Lock-Retain-Until-Date"}}, append(read, policy.GetObjectRetentionAction)},
		{"hold-mixed", nil, []BatchJobKV{{Key: "X-amZ-OBJECT-lock-Legal-Hold"}}, append(read, policy.GetObjectLegalHoldAction)},
		{"hold", nil, hold, append(read, policy.GetObjectLegalHoldAction)},
		{"retention", nil, []BatchJobKV{{Key: xhttp.AmzObjectLockRetainUntilDate}, {Key: xhttp.AmzObjectLockMode}}, append(read, policy.GetObjectRetentionAction)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := batchWalkFilterReads(tc.tags, tc.metadata)
			var actions []policy.Action
			for _, req := range reads.requests("docs", "dir/", "", "state=ready") {
				if req.bucket != "docs" || req.object != "dir/" || req.versionID != nullVersionID || req.tags != "state=ready" {
					t.Fatalf("incorrect version context: %+v", req)
				}
				actions = append(actions, req.action)
			}
			if !slices.Equal(actions, tc.want) {
				t.Fatalf("actions %v, want %v", actions, tc.want)
			}
		})
	}
}

const batchFilterListPolicy = `{"Effect":"Allow","Action":["s3:ListBucket","s3:ListBucketVersions"],"Resource":"arn:aws:s3:::batch-authz"}`

func runBatchFilterJob(t *testing.T, f *batchAuthzFixture, job BatchJobRequest) *batchJobInfo {
	t.Helper()
	switch {
	case job.Replicate != nil:
		mustIAM(t, job.Replicate.Start(f.ctx, f.obj, job))
	case job.KeyRotate != nil:
		mustIAM(t, job.KeyRotate.Start(f.ctx, f.obj, job))
	case job.Expire != nil:
		mustIAM(t, job.Expire.Start(f.ctx, f.obj, job))
	default:
		t.Fatal("missing batch job")
	}
	return f.jobInfo(t, &job)
}

// A filter needs read access even when the requested field is absent.
// Check the persisted result from each local walk before any work is scheduled.
func TestBatchFilterAuthorization(t *testing.T) {
	t.Setenv("_MINIO_BATCH_REPLICATION_WORKERS", "2")
	t.Setenv("_MINIO_BATCH_KEYROTATION_WORKERS", "2")
	t.Setenv("_MINIO_BATCH_EXPIRATION_WORKERS", "2")
	f := newBatchAuthzFixture(t)
	_, lister := batchContextUser(t, f, "filter-list", batchFilterListPolicy)
	_, reader := batchContextUser(t, f, "filter-read", batchFilterListPolicy+`,
{"Effect":"Allow","Action":["s3:GetObject","s3:GetObjectVersion"],"Resource":"arn:aws:s3:::batch-authz/*"}`)
	oi := batchPutVersion(t, f.obj, f.bucket, "docs/item", nil)
	tags := []BatchJobKV{{Key: "state", Value: "ready"}}
	meta := []BatchJobKV{{Key: "x-amz-meta-state", Value: "ready"}}
	for _, tc := range []struct {
		name           string
		sub            *batchJobSubmitter
		tags, metadata []BatchJobKV
		denied         policy.Action
	}{
		{"metadata", lister, nil, meta, policy.GetObjectAction},
		{"tags", reader, tags, nil, policy.GetObjectTaggingAction},
		{"retention", reader, nil, []BatchJobKV{{Key: xhttp.AmzObjectLockMode, Value: "GOVERNANCE"}}, policy.GetObjectRetentionAction},
		{"allowed", reader, nil, meta, ""},
	} {
		push := batchPullJob("target")
		push.Source.Bucket, push.Target.Endpoint = f.bucket, "https://target.invalid"
		push.Flags.Filter = BatchReplicateFilter{Tags: tc.tags, Metadata: tc.metadata}
		rotate := &BatchJobKeyRotateV1{Bucket: f.bucket, Encryption: BatchJobKeyRotateEncryption{Type: sses3}}
		rotate.Flags.Filter = BatchKeyRotateFilter{Tags: tc.tags, Metadata: tc.metadata}
		expire := &BatchJobExpire{Bucket: f.bucket, Rules: []BatchJobExpireFilter{{Type: BatchJobExpireObject, Tags: tc.tags, Metadata: tc.metadata}}}
		for _, job := range []BatchJobRequest{{Replicate: &push}, {KeyRotate: rotate}, {Expire: expire}} {
			t.Run(tc.name+"/"+string(job.Type()), func(t *testing.T) {
				job.ID, job.Started, job.Submitter = string(job.Type())+"-"+tc.name+getKeySeparator()+"0", UTCNow(), tc.sub
				ri := runBatchFilterJob(t, f, job)
				var reason string
				if tc.denied != "" {
					reason = batchDeniedReason(batchAuthzRequest{action: tc.denied, bucket: f.bucket, object: oi.Name, versionID: oi.VersionID})
				}
				if ri.Complete != (reason == "") || ri.Failed != (reason != "") || ri.FailureReason != reason || ri.Objects != 0 || ri.PausedReason != "" {
					t.Fatalf("complete=%v failed=%v objects=%d error=%q paused=%q, want error %q", ri.Complete, ri.Failed, ri.Objects, ri.FailureReason, ri.PausedReason, reason)
				}
			})
		}
	}

	rotate := &BatchJobKeyRotateV1{Bucket: f.bucket, Encryption: BatchJobKeyRotateEncryption{Type: sses3}}
	rotate.Flags.Filter.KMSKeyID = "archive"
	job := BatchJobRequest{ID: "keyrotate-filter-key" + getKeySeparator() + "0", Started: UTCNow(), Submitter: lister, KeyRotate: rotate}
	mustIAM(t, rotate.Start(f.ctx, f.obj, job))
	if ri := f.jobInfo(t, &job); !ri.refused() {
		t.Fatal("expected an object read for the KMS key filter")
	}
}

func TestBatchExpireFilterRules(t *testing.T) {
	f := newBatchAuthzFixture(t)
	_, sub := batchContextUser(t, f, "filter-rules", `{"Effect":"Allow","Action":["s3:GetObject","s3:GetObjectVersion"],
"Resource":"arn:aws:s3:::batch-authz/docs/*","Condition":{"StringEquals":{"s3:ExistingObjectTag/state":"ready"}}}`)
	now := UTCNow()
	obj := ObjectInfo{Name: "docs/item", ModTime: now, Size: 12, UserTags: "state=ready", UserDefined: map[string]string{"X-Amz-Meta-Format": "png"}}
	tagRule := BatchJobExpireFilter{Type: BatchJobExpireObject, Tags: []BatchJobKV{{Key: "state", Value: "ready"}}}
	byName, byAge, bySize := tagRule, tagRule, tagRule
	byName.Name = "logs/*"
	byAge.CreatedBefore = ptr(now.Add(-time.Hour))
	bySize.Size.LowerBound = 100
	first := BatchJobExpireFilter{Type: BatchJobExpireObject, Metadata: []BatchJobKV{{Key: "x-amz-meta-format", Value: "png"}}}
	fallback := BatchJobExpireFilter{Type: BatchJobExpireObject}
	expire := BatchJobExpire{Bucket: f.bucket, Rules: []BatchJobExpireFilter{byName, byAge, bySize, first, fallback, tagRule}}
	got, err := expire.matchRule(f.ctx, sub, obj, now)
	mustIAM(t, err)
	if got != &expire.Rules[3] {
		t.Fatal("expected the first matching rule, ignoring excluded and unreachable rules")
	}
	obj.UserDefined = nil
	got, err = expire.matchRule(f.ctx, sub, obj, now)
	mustIAM(t, err)
	if got != &expire.Rules[4] {
		t.Fatal("expected the listing-only fallback")
	}
	expire.Rules = []BatchJobExpireFilter{first, tagRule}
	obj.UserDefined = map[string]string{"X-Amz-Meta-Format": "png"}
	if got, err = expire.matchRule(f.ctx, sub, obj, now); !isBatchJobAuthzError(err) || got != nil {
		t.Fatalf("expected authorization for all candidate rules, got %v, %v", got, err)
	}
}

// A listing-only submitter can finish walks with no work to perform.
// A real copy, rotation or deletion still requires its own permissions.
func TestBatchFilterListingOnly(t *testing.T) {
	t.Setenv("_MINIO_BATCH_REPLICATION_WORKERS", "2")
	t.Setenv("_MINIO_BATCH_KEYROTATION_WORKERS", "2")
	t.Setenv("_MINIO_BATCH_EXPIRATION_WORKERS", "2")
	f := newBatchAuthzFixture(t)
	_, sub := batchContextUser(t, f, "filter-list", batchFilterListPolicy)
	plain := batchPutVersion(t, f.obj, f.bucket, "docs/item", nil)
	for _, name := range []string{"hidden/item", "marker/item"} {
		data := batchPutVersion(t, f.obj, f.bucket, name, nil)
		oi, err := f.obj.DeleteObject(f.ctx, f.bucket, name, ObjectOptions{Versioned: true})
		mustIAM(t, err)
		if !oi.DeleteMarker {
			t.Fatalf("expected a delete marker for %q", name)
		}
		if name == "marker/item" {
			_, err = f.obj.DeleteObject(f.ctx, f.bucket, name, ObjectOptions{Versioned: true, VersionID: data.VersionID})
			mustIAM(t, err)
			if ids := batchPurgeVersionIDs(t, f, name); len(ids) != 1 || ids[0] != oi.VersionID {
				t.Fatalf("expected only the marker version, got %v", ids)
			}
		}
	}

	tags := []BatchJobKV{{Key: "state", Value: "ready"}}
	for _, tc := range []struct {
		name, prefix string
		tags         []BatchJobKV
		olderThan    time.Duration
	}{
		{"unfiltered", "docs/", nil, 0},
		{"date", "docs/", tags, time.Hour},
		{"marker", "marker/", tags, 0},
	} {
		push := batchPullJob("target")
		push.Source.Bucket, push.Source.Prefix = f.bucket, BatchJobPrefix{tc.prefix}
		push.Target.Type, push.Target.Endpoint = BatchJobReplicateResourceS3, "https://target.invalid"
		push.Flags.Filter = BatchReplicateFilter{Tags: tc.tags, OlderThan: xtime.Duration(tc.olderThan)}
		if tc.name == "unfiltered" {
			// Only the latest is eligible for a generic S3 target.
			push.Source.Prefix = BatchJobPrefix{"hidden/"}
		}
		rotate := &BatchJobKeyRotateV1{Bucket: f.bucket, Prefix: tc.prefix, Encryption: BatchJobKeyRotateEncryption{Type: sses3}}
		rotate.Flags.Filter = BatchKeyRotateFilter{Tags: tc.tags, OlderThan: xtime.Duration(tc.olderThan)}
		rule := BatchJobExpireFilter{Type: BatchJobExpireObject, Tags: tc.tags, OlderThan: xtime.Duration(tc.olderThan), Purge: BatchJobExpirePurge{RetainVersions: 1}}
		expire := &BatchJobExpire{Bucket: f.bucket, Prefix: BatchJobPrefix{tc.prefix}, Rules: []BatchJobExpireFilter{rule}}
		for _, job := range []BatchJobRequest{{Replicate: &push}, {KeyRotate: rotate}, {Expire: expire}} {
			t.Run(tc.name+"/"+string(job.Type()), func(t *testing.T) {
				job.ID, job.Started, job.Submitter = string(job.Type())+"-"+tc.name+getKeySeparator()+"0", UTCNow(), sub
				ri := runBatchFilterJob(t, f, job)
				if !ri.Complete || ri.Failed || ri.FailureReason != "" || ri.PausedReason != "" || ri.Objects != 0 || ri.DeleteMarkers != 0 {
					t.Fatalf("expected completed walk with no work, got %+v", ri)
				}
			})
		}
	}

	t.Run("s3-current-only", func(t *testing.T) {
		push := batchPullJob("target")
		push.Source.Bucket, push.Source.Prefix = f.bucket, BatchJobPrefix{"hidden/"}
		push.Target.Type, push.Target.Endpoint = BatchJobReplicateResourceS3, "https://target.invalid"
		push.Flags.Filter.Tags = tags
		job := BatchJobRequest{ID: "replicate-current" + getKeySeparator() + "0", Started: UTCNow(), Submitter: sub, Replicate: &push}
		if ri := runBatchFilterJob(t, f, job); !ri.Complete || ri.Failed || ri.Objects != 0 {
			t.Fatalf("expected the noncurrent version to be skipped, got %+v", ri)
		}
	})

	t.Run("resume", func(t *testing.T) {
		rotate := &BatchJobKeyRotateV1{Bucket: f.bucket, Prefix: "docs/", Encryption: BatchJobKeyRotateEncryption{Type: sses3}}
		rotate.Flags.Filter.Tags = tags
		job := BatchJobRequest{ID: "keyrotate-resume" + getKeySeparator() + "0", Started: UTCNow(), Submitter: sub, KeyRotate: rotate}
		ri := &batchJobInfo{JobID: job.ID, JobType: string(job.Type()), StartTime: job.Started, Bucket: f.bucket, Object: plain.Name, Objects: 1}
		mustIAM(t, ri.updateAfter(f.ctx, f.obj, 0, job))
		if got := runBatchFilterJob(t, f, job); !got.Complete || got.Failed || got.Object != plain.Name || got.Objects != 1 {
			t.Fatalf("completed key should remain at the cursor, got %+v", got)
		}
	})
}

func TestBatchFilterUnavailable(t *testing.T) {
	t.Setenv("_MINIO_BATCH_REPLICATION_WORKERS", "2")
	f := newBatchAuthzFixture(t)
	batchPutVersion(t, f.obj, f.bucket, "docs/item", nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Input policy.Args `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if request.Input.Action == policy.GetObjectTaggingAction {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		io.WriteString(w, `{"result":true}`)
	}))
	defer srv.Close()
	url, err := xnet.ParseHTTPURL(srv.URL)
	mustIAM(t, err)
	previous := newGlobalAuthZPluginFn()
	setGlobalAuthZPlugin(polplugin.New(polplugin.Args{URL: url, CloseRespFn: func(r io.ReadCloser) { r.Close() }}))
	defer setGlobalAuthZPlugin(previous)

	push := batchPullJob("target")
	push.Source.Bucket, push.Target.Endpoint = f.bucket, "https://target.invalid"
	push.Flags.Filter.Tags = []BatchJobKV{{Key: "state", Value: "ready"}}
	job := BatchJobRequest{ID: "replicate-paused" + getKeySeparator() + "0", Started: UTCNow(), Submitter: batchRootSubmitter(t), Replicate: &push}
	if err := push.Start(f.ctx, f.obj, job); !isBatchJobUnavailable(err) {
		t.Fatalf("expected a temporary failure, got %v", err)
	}
	if ri := f.jobInfo(t, &job); ri.PausedReason == "" || ri.FailureReason != "" || ri.Failed || ri.Complete || ri.Objects != 0 {
		t.Fatalf("expected a paused job, got %+v", ri)
	}
}
