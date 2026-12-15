// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio/internal/bucket/lifecycle"
)

func TestMultipartLifecycleSweep(t *testing.T) {
	ctx := t.Context()
	z, bucket := migrationTestPools(t)
	p := z.serverPools[0]
	er := p.getHashedSet("keep/file")
	sys := NewBucketMetadataSys()
	if sys.needsUploadIdentity() {
		t.Fatal("unconfigured sweep needs no metadata reads")
	}
	const xmlPolicy = `<LifecycleConfiguration><Rule><Status>Enabled</Status><Filter><Prefix>keep/</Prefix></Filter><AbortIncompleteMultipartUpload><DaysAfterInitiation>7</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule></LifecycleConfiguration>`
	cfg, err := lifecycle.ParseLifecycleConfig(strings.NewReader(xmlPolicy))
	mustIAM(t, err)
	sys.Set(bucket, BucketMetadata{lifecycleConfig: cfg})
	if !sys.needsUploadIdentity() {
		t.Fatal("enabled rule did not activate policy lookup")
	}
	type upload struct {
		key, id string
		keep    bool
	}
	var checks []upload
	for _, tc := range []struct {
		key  string
		age  time.Duration
		keep bool
	}{
		{"keep/file", 2 * 24 * time.Hour, true},
		{"keep/file", 9 * 24 * time.Hour, false},
		{"ordinary/file", 2 * 24 * time.Hour, false},
		{"ordinary/file", time.Minute, true},
	} {
		u, err := er.NewMultipartUpload(ctx, bucket, tc.key, ObjectOptions{MTime: UTCNow().Add(-tc.age)})
		mustIAM(t, err)
		checks = append(checks, upload{tc.key, u.UploadID, tc.keep})
	}
	// The same key can have a completed object as well.
	oi := putConsistencyObject(t, z, bucket, "keep/file", 0, "completed", ObjectOptions{Versioned: true})
	for _, disk := range er.getDisks() {
		er.cleanupStaleUploadsOnDisk(ctx, disk, sys)
	}
	for _, tc := range checks {
		_, err = er.GetMultipartInfo(ctx, bucket, tc.key, tc.id, ObjectOptions{})
		var invalid InvalidUploadID
		if (err == nil) != tc.keep || (err != nil && !errors.As(err, &invalid)) {
			t.Errorf("%s keep=%t: %v", tc.key, tc.keep, err)
		}
	}
	if got := migrationTestBody(t, p.GetObjectNInfo, bucket, "keep/file", oi.VersionID); got != "completed" {
		t.Fatalf("completed object changed: %q", got)
	}
}

type expiryMetadataDisk struct {
	StorageAPI
	fi    FileInfo
	reads int
}

func (d *expiryMetadataDisk) ReadVersion(context.Context, string, string, string, string, ReadOptions) (FileInfo, error) {
	d.reads++
	return d.fi, nil
}

func TestMultipartLifecycleOwnership(t *testing.T) {
	const bucket = "test-multipart-expiry"
	er := erasureObjects{}
	sha := er.getMultipartSHADir(bucket, "one")
	now := UTCNow()
	sys := NewBucketMetadataSys()
	d := &expiryMetadataDisk{fi: FileInfo{Metadata: map[string]string{multipartMetaBucket: bucket, multipartMetaObject: "one"}}}
	check := func(age time.Duration, want bool) {
		t.Helper()
		id := fmt.Sprintf("%sx%d", mustGetUUID(), now.Add(-age).UnixNano())
		if got := er.staleUpload(t.Context(), d, sys, sha, id, now, 60*24*time.Hour); got != want {
			t.Errorf("age=%v expired=%t, want %t", age, got, want)
		}
	}
	check(time.Hour, false)
	if d.reads != 0 {
		t.Fatal("new upload caused an unnecessary metadata read")
	}
	check(90*24*time.Hour, false)
	cfg := &lifecycle.Lifecycle{Rules: []lifecycle.Rule{{Status: lifecycle.Enabled, AbortIncompleteMultipartUpload: &lifecycle.AbortIncompleteMultipartUpload{DaysAfterInitiation: 1}}}}
	sys.Set(bucket, BucketMetadata{lifecycleConfig: cfg})
	check(3*24*time.Hour, true)
	d.fi.Metadata[multipartMetaObject] = "different"
	check(90*24*time.Hour, false)
	delete(d.fi.Metadata, multipartMetaObject)
	check(90*24*time.Hour, false)
	delete(d.fi.Metadata, multipartMetaBucket)
	check(3*24*time.Hour, false)
	check(90*24*time.Hour, true)
}
