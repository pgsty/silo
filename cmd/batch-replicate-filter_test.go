// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"bytes"
	"maps"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/minio/minio/internal/config/storageclass"
	xhttp "github.com/minio/minio/internal/http"
)

func TestBatchReplicateFilterVersions(t *testing.T) {
	now := UTCNow()
	green := []BatchJobKV{{Key: "color", Value: "gre*"}}
	meta := []BatchJobKV{{Key: "x-amz-meta-color", Value: "gre*"}}
	data := map[string]string{"X-Amz-Meta-Color": "green"}
	for _, tc := range []struct {
		name     string
		filter   BatchReplicateFilter
		tags     string
		metadata map[string]string
		want     bool
	}{
		{"all", BatchReplicateFilter{}, "", nil, true},
		{"tag", BatchReplicateFilter{Tags: green}, "color=green", nil, true},
		{"other-tag", BatchReplicateFilter{Tags: green}, "color=blue", nil, false},
		{"absent-tag", BatchReplicateFilter{Tags: green}, "", nil, false},
		{"invalid-tag", BatchReplicateFilter{Tags: green}, "color=%XX", nil, false},
		{"metadata", BatchReplicateFilter{Metadata: meta}, "", data, true},
		{"absent-metadata", BatchReplicateFilter{Metadata: meta}, "", nil, false},
		{"other-metadata", BatchReplicateFilter{Metadata: meta}, "", map[string]string{"X-Amz-Meta-Color": "blue"}, false},
		{"before", BatchReplicateFilter{Tags: green, CreatedBefore: now.Add(-time.Hour)}, "color=green", nil, false},
		{"after", BatchReplicateFilter{Metadata: meta, CreatedAfter: now.Add(time.Hour)}, "", data, false},
		{"tag-precedence", BatchReplicateFilter{Tags: green, Metadata: meta}, "color=blue", data, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, source := range []BatchJobReplicateResourceType{BatchJobReplicateResourceMinIO, BatchJobReplicateResourceS3} {
				for _, target := range []BatchJobReplicateResourceType{BatchJobReplicateResourceMinIO, BatchJobReplicateResourceS3} {
					job := batchPullJob("target")
					job.Source.Type, job.Target.Type, job.Flags.Filter = source, target, tc.filter
					for _, latest := range []bool{true, false} {
						got := job.selectVersion(&ObjectInfo{ModTime: now, IsLatest: latest, UserTags: tc.tags, UserDefined: tc.metadata})
						want := tc.want && (latest || source == BatchJobReplicateResourceMinIO && target == BatchJobReplicateResourceMinIO)
						if got != want {
							t.Errorf("%s to %s, latest=%v: selected=%v, want %v", source, target, latest, got, want)
						}
					}
				}
			}
		})
	}
}

func TestBatchReplicateWalkStorageClass(t *testing.T) {
	job := batchPullJob("target")
	for _, tc := range []struct {
		name string
		info FileInfo
		want string
	}{
		{"implicit", FileInfo{}, storageclass.STANDARD},
		{"explicit", FileInfo{Metadata: map[string]string{xhttp.AmzStorageClass: storageclass.STANDARD}}, storageclass.STANDARD},
		{"header-case", FileInfo{Metadata: map[string]string{"X-Amz-Storage-Class": storageclass.RRS}}, storageclass.RRS},
		{"transitioned", FileInfo{TransitionTier: "COLD", Metadata: map[string]string{xhttp.AmzStorageClass: storageclass.RRS}}, "COLD"},
		{"marker", FileInfo{Deleted: true}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := maps.Clone(tc.info.Metadata)
			for _, class := range []string{storageclass.STANDARD, storageclass.RRS, "COLD", "*"} {
				job.Flags.Filter.Metadata = []BatchJobKV{{Key: xhttp.AmzStorageClass, Value: class}}
				want := tc.want != "" && (class == "*" || class == tc.want)
				if got := job.Flags.Filter.matchesFileMetadata(&tc.info); got != want {
					t.Errorf("class %q selected=%v, want %v", class, got, want)
				}
			}
			if !maps.Equal(before, tc.info.Metadata) {
				t.Error("selection changed stored metadata")
			}
		})
	}
}

// Exercise selection before Walk converts FileInfo to ObjectInfo, and through
// both LIST and HEAD on a pull. Check the destination independently of progress.
func TestBatchReplicateStorageClass(t *testing.T) {
	t.Setenv("_MINIO_BATCH_REPLICATION_WORKERS", "2")
	f := newBatchAuthzFixture(t)
	const dst = "filtered"
	makeVersionedBucket(t, f.obj, dst)
	handler, err := configureServerHandler(globalEndpoints)
	mustIAM(t, err)
	srv := httptest.NewServer(handler)
	defer srv.Close()
	creds := BatchJobReplicateCredentials{AccessKey: globalActiveCred.AccessKey, SecretKey: globalActiveCred.SecretKey}

	// A user field named after the system header must keep its prefix.
	// Give it the opposite value on both classes to detect either mix-up.
	const userClass = "x-amz-meta-x-amz-storage-class"
	implicit := batchPutVersion(t, f.obj, f.bucket, "implicit", nil)
	explicit := batchPutVersion(t, f.obj, f.bucket, "explicit", map[string]string{
		xhttp.AmzStorageClass: storageclass.STANDARD,
		userClass:             storageclass.RRS,
	})
	older := putVersionedObjectBytes(t, f.obj, f.bucket, "changed", []byte("older"))
	reduced := batchPutVersion(t, f.obj, f.bucket, "changed", map[string]string{
		xhttp.AmzStorageClass:  storageclass.RRS,
		userClass:              storageclass.STANDARD,
		xhttp.AmzObjectTagging: "color=green",
	})
	hidden := batchPutVersion(t, f.obj, f.bucket, "deleted", nil)
	marker, err := f.obj.DeleteObject(f.ctx, f.bucket, hidden.Name, ObjectOptions{Versioned: true})
	mustIAM(t, err)
	if implicit.StorageClass != storageclass.STANDARD || explicit.StorageClass != storageclass.STANDARD || reduced.StorageClass != storageclass.RRS {
		t.Fatalf("unexpected source classes: %q, %q, %q", implicit.StorageClass, explicit.StorageClass, reduced.StorageClass)
	}

	class := func(pattern string) BatchReplicateFilter {
		return BatchReplicateFilter{Metadata: []BatchJobKV{{Key: xhttp.AmzStorageClass, Value: pattern}}}
	}
	user := func(pattern string) BatchReplicateFilter {
		return BatchReplicateFilter{Metadata: []BatchJobKV{{Key: userClass, Value: pattern}}}
	}
	standard := class(storageclass.STANDARD)
	mixed := func(pattern string) BatchReplicateFilter {
		return BatchReplicateFilter{Metadata: []BatchJobKV{
			{Key: "x-amz-meta-missing", Value: "*"},
			{Key: "X-Amz-Storage-Class", Value: pattern},
		}}
	}
	tagged := BatchReplicateFilter{Tags: []BatchJobKV{{Key: "color", Value: "gre*"}}, Metadata: standard.Metadata}
	for _, tc := range []struct {
		name   string
		filter BatchReplicateFilter
		native bool
		want   []ObjectInfo
		marker bool
	}{
		{"standard", standard, false, []ObjectInfo{implicit, explicit}, false},
		{"reduced", class(storageclass.RRS), false, []ObjectInfo{reduced}, false},
		{"no-match", class("COLD"), false, nil, false},
		{"mixed", mixed("STAND*"), false, []ObjectInfo{implicit, explicit}, false},
		{"mixed-reduced", mixed("REDUCED*"), false, []ObjectInfo{reduced}, false},
		{"user-standard", user(storageclass.STANDARD), false, []ObjectInfo{reduced}, false},
		{"user-reduced", user(storageclass.RRS), false, []ObjectInfo{explicit}, false},
		{"tags-first", tagged, false, []ObjectInfo{reduced}, false},
		{"versions", standard, true, []ObjectInfo{implicit, explicit, older, hidden}, false},
		{"unfiltered", BatchReplicateFilter{}, true, []ObjectInfo{implicit, explicit, older, reduced, hidden}, true},
	} {
		for _, direction := range []string{"push", "pull"} {
			prefix := direction + "-" + tc.name
			t.Run(prefix, func(t *testing.T) {
				r := batchPullJob(dst)
				r.Source.Bucket, r.Target.Prefix = f.bucket, prefix
				r.Flags.Filter, r.Flags.Retry.Attempts = tc.filter, 1
				start := r.Start
				if direction == "push" {
					r.Target.Endpoint, r.Target.Creds, r.Target.Path = srv.URL, creds, "on"
					if !tc.native {
						r.Target.Type = BatchJobReplicateResourceS3
					}
				} else {
					r.Source.Endpoint, r.Source.Creds, r.Source.Path = srv.URL, creds, "on"
					if !tc.native {
						r.Source.Type = BatchJobReplicateResourceS3
					}
					start = r.StartFromSource
				}
				job := BatchJobRequest{
					ID: "replicate-" + prefix + getKeySeparator() + "0", Started: UTCNow(),
					Submitter: batchRootSubmitter(t), Replicate: &r,
				}
				mustIAM(t, start(f.ctx, f.obj, job))
				report := f.jobInfo(t, &job)
				var markers int64
				if tc.marker {
					markers = 1
				}
				if !report.Complete || report.Failed || report.Objects != int64(len(tc.want)) || report.DeleteMarkers != markers {
					t.Errorf("complete=%t failed=%t objects=%d markers=%d, want %d objects and %d markers", report.Complete, report.Failed, report.Objects, report.DeleteMarkers, len(tc.want), markers)
				}
				list, err := f.obj.ListObjectVersions(f.ctx, dst, prefix+"/", "", "", "", 100)
				mustIAM(t, err)
				if len(list.Objects) != len(tc.want)+int(markers) {
					t.Errorf("destination has %d versions, want %d", len(list.Objects), len(tc.want)+int(markers))
				}
				for _, src := range tc.want {
					id := ""
					if tc.native {
						id = src.VersionID
					}
					want, _ := readVersionedObjectBytes(t, f.obj, f.bucket, src.Name, src.VersionID)
					got, info := readVersionedObjectBytes(t, f.obj, dst, prefix+"/"+src.Name, id)
					if value, _ := caseInsensitiveMap(info.UserDefined).Lookup(userClass); value != src.UserDefined[userClass] {
						t.Errorf("%s: %s=%q, want %q", src.Name, userClass, value, src.UserDefined[userClass])
					}
					if !bytes.Equal(got, want) || info.StorageClass != src.StorageClass || info.UserTags != src.UserTags {
						t.Errorf("%s: body=%q class=%q tags=%q, want %q %q %q", src.Name, got, info.StorageClass, info.UserTags, want, src.StorageClass, src.UserTags)
					}
				}
				if tc.marker {
					info, err := f.obj.GetObjectInfo(f.ctx, dst, prefix+"/"+hidden.Name, ObjectOptions{VersionID: marker.VersionID})
					if !isErrMethodNotAllowed(err) || !info.DeleteMarker {
						t.Errorf("missing delete marker %s: %v", marker.VersionID, err)
					}
				}
			})
		}
	}
}
