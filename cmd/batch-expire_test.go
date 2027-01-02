// Copyright (c) 2015-2023 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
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
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/minio/internal/bucket/replication"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/minio/internal/kms"
	"github.com/minio/minio/internal/logger"
	"github.com/minio/minio/internal/logger/target/testlogger"
	"go.yaml.in/yaml/v3"
)

func TestParseBatchJobExpire(t *testing.T) {
	expireYaml := `
expire: # Expire objects that match a condition
  apiVersion: v1
  bucket: mybucket # Bucket where this batch job will expire matching objects from
  prefix: myprefix # (Optional) Prefix under which this job will expire objects matching the rules below.
  rules:
    - type: object  # regular objects with zero or more older versions
      name: NAME # match object names that satisfy the wildcard expression.
      olderThan: 7d10h # match objects older than this value
      createdBefore: "2006-01-02T15:04:05.00Z" # match objects created before "date"
      tags:
        - key: name
          value: pick* # match objects with tag 'name', all values starting with 'pick'
      metadata:
        - key: content-type
          value: image/* # match objects with 'content-type', all values starting with 'image/'
      size:
        lessThan: "10MiB" # match objects with size less than this value (e.g. 10MiB)
        greaterThan: 1MiB # match objects with size greater than this value (e.g. 1MiB)
      purge:
          # retainVersions: 0 # (default) delete all versions of the object. This option is the fastest.
          # retainVersions: 5 # keep the latest 5 versions of the object.
  
    - type: deleted # objects with delete marker as their latest version
      name: NAME # match object names that satisfy the wildcard expression.
      olderThan: 10h # match objects older than this value (e.g. 7d10h31s)
      createdBefore: "2006-01-02T15:04:05.00Z" # match objects created before "date"
      purge:
          # retainVersions: 0 # (default) delete all versions of the object. This option is the fastest.
          # retainVersions: 5 # keep the latest 5 versions of the object including delete markers.

  notify:
    endpoint: https://notify.endpoint # notification endpoint to receive job completion status
    token: Bearer xxxxx # optional authentication token for the notification endpoint
  
  retry:
    attempts: 10 # number of retries for the job before giving up
    delay: 500ms # least amount of delay between each retry
`
	var job BatchJobRequest
	err := yaml.Unmarshal([]byte(expireYaml), &job)
	if err != nil {
		t.Fatal("Failed to parse batch-job-expire yaml", err)
	}
	if !slices.Equal(job.Expire.Prefix.F(), []string{"myprefix"}) {
		t.Fatal("Failed to parse batch-job-expire yaml")
	}

	multiPrefixExpireYaml := `
expire: # Expire objects that match a condition
  apiVersion: v1
  bucket: mybucket # Bucket where this batch job will expire matching objects from
  prefix: # (Optional) Prefix under which this job will expire objects matching the rules below.
    - myprefix
    - myprefix1
  rules:
    - type: object  # regular objects with zero or more older versions
      name: NAME # match object names that satisfy the wildcard expression.
      olderThan: 7d10h # match objects older than this value
      createdBefore: "2006-01-02T15:04:05.00Z" # match objects created before "date"
      tags:
        - key: name
          value: pick* # match objects with tag 'name', all values starting with 'pick'
      metadata:
        - key: content-type
          value: image/* # match objects with 'content-type', all values starting with 'image/'
      size:
        lessThan: "10MiB" # match objects with size less than this value (e.g. 10MiB)
        greaterThan: 1MiB # match objects with size greater than this value (e.g. 1MiB)
      purge:
          # retainVersions: 0 # (default) delete all versions of the object. This option is the fastest.
          # retainVersions: 5 # keep the latest 5 versions of the object.
  
    - type: deleted # objects with delete marker as their latest version
      name: NAME # match object names that satisfy the wildcard expression.
      olderThan: 10h # match objects older than this value (e.g. 7d10h31s)
      createdBefore: "2006-01-02T15:04:05.00Z" # match objects created before "date"
      purge:
          # retainVersions: 0 # (default) delete all versions of the object. This option is the fastest.
          # retainVersions: 5 # keep the latest 5 versions of the object including delete markers.

  notify:
    endpoint: https://notify.endpoint # notification endpoint to receive job completion status
    token: Bearer xxxxx # optional authentication token for the notification endpoint
  
  retry:
    attempts: 10 # number of retries for the job before giving up
    delay: 500ms # least amount of delay between each retry
`
	var multiPrefixJob BatchJobRequest
	err = yaml.Unmarshal([]byte(multiPrefixExpireYaml), &multiPrefixJob)
	if err != nil {
		t.Fatal("Failed to parse batch-job-expire yaml", err)
	}
	if !slices.Equal(multiPrefixJob.Expire.Prefix.F(), []string{"myprefix", "myprefix1"}) {
		t.Fatal("Failed to parse batch-job-expire yaml")
	}
}

func TestBatchExpireVersionPurgeStatus(t *testing.T) {
	now := UTCNow()
	job := BatchJobExpire{Rules: []BatchJobExpireFilter{
		{Type: BatchJobExpireObject},
		{Type: BatchJobExpireDeleted},
	}}
	for _, tc := range []struct {
		marker bool
		purge  VersionPurgeStatusType
		want   *BatchJobExpireFilter
	}{
		{false, "", &job.Rules[0]},
		{true, "", &job.Rules[1]},
		{true, replication.VersionPurgePending, nil},
		{true, replication.VersionPurgeFailed, nil},
		{true, replication.VersionPurgeComplete, nil},
	} {
		obj := ObjectInfo{IsLatest: true, DeleteMarker: tc.marker, VersionPurgeStatus: tc.purge, ModTime: now}
		got, err := job.matchRule(t.Context(), nil, obj, now)
		if err != nil || got != tc.want {
			t.Errorf("marker=%t purge=%q: matchRule = %v, %v, want %v, nil", tc.marker, tc.purge, got, err, tc.want)
		}
		for i := range job.Rules {
			rule := &job.Rules[i]
			if match := rule.Matches(obj, now); match != (rule == tc.want) {
				t.Errorf("marker=%t purge=%q: %s.Matches = %t", tc.marker, tc.purge, rule.Type, match)
			}
		}
	}
}

func TestBatchExpireSizeLimits(t *testing.T) {
	f := newBatchAuthzFixture(t)
	for _, limit := range []string{
		"null", "{}", "{lessThan: 0B}", "{greaterThan: 0}", "{lessThan: 10EiB}",
		"{lessThan: 9223372036854775808}", "{lessThan: null}", "{lessthan: 1KiB}",
		"{lessThan: -1}", "{greaterThan: 1, lessThan: 0}", "{lessThan: 2, greaterThan: null}",
	} {
		spec := strings.Replace(f.purgeYAML("a/"), "      purge:", "      size: "+limit+"\n      purge:", 1)
		if rec, job := f.submit(t, globalActiveCred, spec); job != nil || rec.Code != http.StatusBadRequest {
			t.Errorf("%s: got HTTP %d, want rejection before enqueue", limit, rec.Code)
		}
	}
	for _, rule := range []string{"type: object", "type: object\nsize: {lessThan: 1KiB}", "type: object\nsize: {greaterThan: 2B}", "type: object\nsize: {lessThan: 9223372036854775807}"} {
		var before, after BatchJobExpireFilter
		mustIAM(t, yaml.Unmarshal([]byte(rule), &before))
		data, err := yaml.Marshal(before)
		mustIAM(t, err)
		mustIAM(t, yaml.Unmarshal(data, &after))
		if before.Size.UpperBound != after.Size.UpperBound || before.Size.LowerBound != after.Size.LowerBound {
			t.Fatalf("size filter changed after YAML round trip: %s", data)
		}
	}
}

func TestBatchExpireSizeSelection(t *testing.T) {
	f := newBatchAuthzFixture(t)
	router := initTestAPIEndPoints(f.obj, []string{"NewMultipart", "PutObjectPart", "CompleteMultipart", "PutObject", "HeadObject"})
	oldKMS, oldTLS := GlobalKMS, globalIsTLS
	GlobalKMS, globalIsTLS = kms.NewStub("expire-size"), true
	t.Cleanup(func() { GlobalKMS, globalIsTLS = oldKMS, oldTLS })
	t.Cleanup(setCopyChecksumCompression(false))
	for _, tc := range []struct {
		name, limit        string
		size, wantVersions int
	}{
		{"empty.bin", "lessThan", 0, 0},
		{"below.bin", "lessThan", 1023, 0},
		{"equal.bin", "lessThan", 1024, 2},
		{"equal.bin", "greaterThan", 1024, 2},
		{"above.bin", "greaterThan", 1025, 0},
		{"compressed.txt", "lessThan", 65536, 2},
		{"compressed.txt", "greaterThan", 65536, 0},
		{"encrypted.bin", "greaterThan", 1010, 2},
		{"encrypted.bin", "lessThan", 1010, 0},
		{"multipart.txt", "lessThan", 5<<20 + 129, 2},
		{"multipart.bin", "greaterThan", 5<<20 + 127, 2},
		{"multipart.bin", "lessThan", 5<<20 + 127, 0},
	} {
		t.Run(tc.limit+"/"+tc.name, func(t *testing.T) {
			prefix := t.Name() + "/"
			name := prefix + tc.name
			batchPutVersion(t, f.obj, f.bucket, name, nil)
			var headers map[string]string
			if tc.name == "encrypted.bin" || tc.name == "multipart.bin" {
				headers = map[string]string{xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionAES}
			}
			limit := 1024
			body := bytes.Repeat([]byte("a"), tc.size)
			if strings.HasPrefix(tc.name, "multipart.") {
				limit = 5<<20 + 128
				attributesPartsUpload(t, router, globalActiveCred, f.bucket, name, headers, [][]byte{body[:5<<20], body[5<<20:]}, []int{1, 3})
			} else {
				put := attributesPartsSignedRequest(t, router, globalActiveCred, http.MethodPut, getPutObjectURL("", f.bucket, name), body, headers)
				if put.Code != http.StatusOK {
					t.Fatalf("PUT: %d %s", put.Code, put.Body)
				}
			}
			head := attributesPartsSignedRequest(t, router, globalActiveCred, http.MethodHead, getHeadObjectURL("", f.bucket, name), nil, nil)
			if head.Code != http.StatusOK || head.Header().Get("Content-Length") != fmt.Sprint(tc.size) {
				t.Fatalf("HEAD: %d %v", head.Code, head.Header())
			}
			oi, err := f.obj.GetObjectInfo(f.ctx, f.bucket, name, ObjectOptions{})
			mustIAM(t, err)
			if headers != nil && oi.Size <= int64(limit) || strings.HasSuffix(tc.name, ".txt") && oi.Size >= int64(limit) {
				t.Fatalf("stored length %d did not cross the filter threshold", oi.Size)
			}
			if len(batchPurgeVersionIDs(t, f, name)) != 2 {
				t.Fatal("expected two versions before expiration")
			}
			spec := strings.Replace(f.purgeYAML(prefix), "      purge:", fmt.Sprintf("      size: {%s: %dB}\n      purge:", tc.limit, limit), 1)
			rec, job := f.submit(t, globalActiveCred, spec)
			if job == nil {
				t.Fatalf("submit: %d %s", rec.Code, rec.Body)
			}
			var saved BatchJobRequest
			mustIAM(t, saved.load(f.ctx, f.obj, getJobPath(*job)))
			mustIAM(t, saved.Expire.Start(f.ctx, f.obj, saved))
			if info := f.jobInfo(t, job); !info.Complete || info.Failed {
				t.Fatalf("expiration failed: %+v", info)
			}
			if got := len(batchPurgeVersionIDs(t, f, name)); got != tc.wantVersions {
				t.Fatalf("remaining versions = %d, want %d", got, tc.wantVersions)
			}
		})
	}
}

func TestBatchExpireInvalidSizeStopsRuleSelection(t *testing.T) {
	job := BatchJobExpire{Rules: []BatchJobExpireFilter{
		{Type: BatchJobExpireObject, Size: BatchJobSizeFilter{UpperBound: 1024}},
		{Type: BatchJobExpireObject},
	}}
	for _, actual := range []string{"invalid", "-1"} {
		obj := ObjectInfo{Size: 29, UserDefined: map[string]string{
			ReservedMetadataPrefix + "compression": "klauspost/compress/s2",
			ReservedMetadataPrefix + "actual-size": actual,
		}}
		if rule, err := job.matchRule(t.Context(), nil, obj, time.Now()); rule != nil || err == nil {
			t.Fatalf("actual size %q: rule=%v, error=%v", actual, rule, err)
		}
	}
}

type expireLogCapture struct {
	testing.TB
	lines atomic.Int32
}

func (c *expireLogCapture) Logf(format string, args ...any) {
	if strings.Contains(fmt.Sprintf(format, args...), "no latest version found") {
		c.lines.Add(1)
	}
}

func TestBatchExpireUnmatchedVersionsLog(t *testing.T) {
	f := newBatchAuthzFixture(t)
	f.putVersions(t, "kept")
	capture := &expireLogCapture{TB: t}
	defer testlogger.T.SetLogTB(capture)()
	disabled := logger.DisableLog.Swap(false)
	defer logger.DisableLog.Store(disabled)
	job := BatchJobRequest{
		ID: "expire-unmatched" + getKeySeparator() + "0", Started: UTCNow(), Submitter: batchRootSubmitter(t),
		Expire: &BatchJobExpire{Bucket: f.bucket, Rules: []BatchJobExpireFilter{{Type: BatchJobExpireObject, Name: "*.tmp"}}},
	}
	mustIAM(t, job.Expire.Start(f.ctx, f.obj, job))
	if lines := capture.lines.Load(); lines != 0 {
		t.Errorf("the job logged %d older versions of an object that no rule matches", lines)
	}
}
