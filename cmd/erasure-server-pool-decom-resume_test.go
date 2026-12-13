// Copyright (c) 2015-2026 MinIO, Inc.
// Copyright (c) 2026 PGSTY
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package cmd

import (
	"context"
	"errors"
	"strings"
	"testing"

	xhttp "github.com/minio/minio/internal/http"
)

func TestDecommissionInterruptedSourceRetirement(t *testing.T) {
	for _, tc := range []string{"published", "no-target", "changed-tags", "wrong-body", "missing-drive", "partial-source", "canceled"} {
		t.Run(tc, func(t *testing.T) {
			ctx := t.Context()
			z, bucket := migrationTestPools(t)
			const key = "entry"
			body := strings.Repeat("data", 150000)
			oi := putConsistencyObject(t, z, bucket, key, 0, body, ObjectOptions{
				Versioned: true, UserDefined: map[string]string{xhttp.AmzObjectTagging: "stage=blue"},
			})
			src := z.serverPools[0]
			disks := src.getHashedSet(key).getDisks()
			move := migrationTestMover(t, z, 0, "decommission")
			if tc == "changed-tags" || tc == "wrong-body" {
				data, tags := body, "stage=red"
				if tc == "wrong-body" {
					data, tags = strings.Repeat("x", len(body)), "stage=blue"
				}
				dst := putConsistencyObject(t, z, bucket, key, 1, data, ObjectOptions{
					VersionID: oi.VersionID, MTime: oi.ModTime, PreserveETag: oi.ETag,
					UserDefined: map[string]string{xhttp.AmzObjectTagging: tags},
				})
				if dst.ETag != oi.ETag {
					t.Fatal("fixture did not preserve the source ETag")
				}
			} else if tc != "no-target" {
				mustIAM(t, move(ctx, 0, bucket, migrationTestReader(t, z, 0, oi)))
			}

			// Simulate a stopped server after unlinking part.1 but before
			// publishing the metadata change on the source drives.
			var snapshot FileInfo
			for i, disk := range disks {
				fi, err := disk.ReadVersion(ctx, "", bucket, key, oi.VersionID, ReadOptions{})
				mustIAM(t, err)
				if fi.InlineData() || fi.DataDir == "" {
					t.Fatal("expected an external shard on the source")
				}
				snapshot = fi
				if i != 0 || tc != "partial-source" {
					mustIAM(t, disk.Delete(ctx, bucket, pathJoin(key, fi.DataDir, "part.1"), DeleteOptions{}))
				}
			}
			if tc == "missing-drive" {
				first := true
				t.Cleanup(conditionalPutSwapDisks(z.serverPools[1], key, func(d StorageAPI) StorageAPI {
					if first {
						first = false
						return unreadableMoveDisk{StorageAPI: d}
					}
					return d
				}))
			}
			var n int64
			switch tc {
			case "wrong-body":
				if err := z.resumeDecommissionRetirement(ctx, 0, bucket, snapshot); !errors.Is(err, errHealInconsistent) {
					t.Fatalf("unverified body accepted: %v", err)
				}
			case "partial-source", "canceled":
				// Exercise only recovery. The regular data read may already
				// remove dangling versions when some shards are still present.
				opctx, cancel := context.WithCancel(ctx)
				defer cancel()
				if tc == "canceled" {
					cancel()
				}
				err := z.resumeDecommissionRetirement(opctx, 0, bucket, snapshot)
				if tc == "partial-source" {
					mustIAM(t, err)
				} else if !errors.Is(err, context.Canceled) {
					t.Fatalf("canceled retirement: %v", err)
				}
			default:
				migrationProgressPrepare(t, z, "decommission")
				var err error
				n, err = z.decommissionPoolWalk(ctx, 0, src, decomBucketInfo{Name: bucket})
				mustIAM(t, err)
			}
			if tc != "published" {
				if n != 0 {
					t.Fatalf("unverified move retired %d versions", n)
				}
				for _, disk := range disks {
					_, err := disk.ReadVersion(ctx, "", bucket, key, oi.VersionID, ReadOptions{})
					mustIAM(t, err)
				}
				return
			}
			if n != 1 {
				t.Fatalf("retired %d versions, want 1", n)
			}
			for _, version := range []string{"", oi.VersionID} {
				if got := migrationTestBody(t, z.GetObjectNInfo, bucket, key, version); got != body {
					t.Fatalf("wrong data for %q, got %d bytes", version, len(got))
				}
			}
		})
	}
}

type unreadableMoveDisk struct{ StorageAPI }

func (d unreadableMoveDisk) ReadVersion(context.Context, string, string, string, string, ReadOptions) (FileInfo, error) {
	return FileInfo{}, errDiskNotFound
}
