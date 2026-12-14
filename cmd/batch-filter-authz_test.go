// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"slices"
	"testing"
	"time"

	xhttp "github.com/minio/minio/internal/http"
	"github.com/pgsty/silo-pkg/v3/policy"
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
		{"count", nil, []BatchJobKV{{Key: xhttp.AmzTagCount}}, tagged},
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

// A filter needs read access even when the requested field is absent.
// Check the persisted result from each local walk before any work is scheduled.
func TestBatchFilterAuthorization(t *testing.T) {
	t.Setenv("_MINIO_BATCH_REPLICATION_WORKERS", "2")
	t.Setenv("_MINIO_BATCH_KEYROTATION_WORKERS", "2")
	t.Setenv("_MINIO_BATCH_EXPIRATION_WORKERS", "2")
	f := newBatchAuthzFixture(t)
	const list = `{"Effect":"Allow","Action":["s3:ListBucket","s3:ListBucketVersions"],"Resource":"arn:aws:s3:::batch-authz"}`
	_, lister := batchContextUser(t, f, "filter-list", list)
	_, reader := batchContextUser(t, f, "filter-read", list+`,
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
				switch {
				case job.Replicate != nil:
					mustIAM(t, push.Start(f.ctx, f.obj, job))
				case job.KeyRotate != nil:
					mustIAM(t, rotate.Start(f.ctx, f.obj, job))
				case job.Expire != nil:
					mustIAM(t, expire.Start(f.ctx, f.obj, job))
				}
				ri := f.jobInfo(t, &job)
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
