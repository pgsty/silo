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
	"fmt"
	"net/http"
	"testing"
	"time"
)

// All drives initially held v1. A client then committed a version or delete
// marker on six of eight drives. After a change in the online set, three
// drives have both generations and two still have only v1. Counting all
// copies of v1 must not make it the current value.
func TestLatestReadWithOfflineVersionHistory(t *testing.T) {
	const drives = 8
	for _, deleted := range []bool{false, true} {
		for _, tc := range []struct {
			name          string
			online, newer int
			retry, latest bool
		}{
			{"changed online set", 5, 3, true, false},
			{"new version readable", 5, 4, false, true},
			{"fully reconnected", 8, 6, false, true},
			{"unanimous surviving history", 5, 0, false, false},
			{"incomplete write on healthy set", 8, 3, false, false},
			{"too few copies even after recovery", 7, 1, false, false},
		} {
			t.Run(fmt.Sprintf("%s/delete=%t", tc.name, deleted), func(t *testing.T) {
				v1, v2 := mustGetUUID(), mustGetUUID()
				raw := make([]RawFileInfo, drives)
				errs := make([]error, drives)
				for i := range drives {
					if i >= tc.online {
						errs[i] = errDiskNotFound
						if i%2 == 0 {
							errs[i] = errDiskOngoingReq
						}
						continue
					}
					fi := newFileInfo("object", 4, 4)
					fi.Erasure.Index = i + 1
					fi.ModTime = time.Unix(100, 0)
					fi.VersionID = v1
					fi.Metadata = map[string]string{"etag": "old"}
					var xl xlMetaV2
					if err := xl.AddVersion(fi); err != nil {
						t.Fatal(err)
					}
					if i < tc.newer {
						fi.VersionID = v2
						fi.ModTime = fi.ModTime.Add(time.Minute)
						fi.Metadata = map[string]string{"etag": "new"}
						fi.Deleted = deleted
						if err := xl.AddVersion(fi); err != nil {
							t.Fatal(err)
						}
					}
					buf, err := xl.AppendTo(nil)
					if err != nil {
						t.Fatal(err)
					}
					raw[i] = RawFileInfo{Buf: buf}
				}
				meta, errs := pickLatestQuorumFilesInfo(t.Context(), raw, errs, "bucket", "object", true, false)
				_, _, err := objectQuorumFromMeta(t.Context(), meta, errs, 4)
				if tc.retry {
					if api := toAPIError(t.Context(), toObjectErr(err, "bucket", "object")); api.HTTPStatusCode != http.StatusServiceUnavailable {
						t.Fatalf("expected a retryable read, got %v, status %d, selected version %s", err, api.HTTPStatusCode, meta[0].VersionID)
					}
					return
				}
				want := v1
				if tc.latest {
					want = v2
				}
				if err != nil || meta[0].VersionID != want || meta[0].Deleted != (deleted && tc.latest) {
					t.Fatalf("got version %q, delete=%t, err=%v, want version %q", meta[0].VersionID, meta[0].Deleted, err, want)
				}
			})
		}
	}
}

func TestNewerVersionQuorumEvidence(t *testing.T) {
	version := func(id byte, stamp int64) xlMetaV2ShallowVersion {
		return xlMetaV2ShallowVersion{header: xlMetaV2VersionHeader{Type: ObjectType, VersionID: [16]byte{id}, ModTime: stamp}}
	}
	selected, a, b := version(1, 10), version(2, 20), version(3, 30)
	free := version(4, 40)
	free.header.Flags |= xlFlagFreeVersion
	null := version(0, 30)
	for _, tc := range []struct {
		name string
		x, y []xlMetaV2ShallowVersion
		want bool
	}{
		{"same version on two drives", []xlMetaV2ShallowVersion{a}, []xlMetaV2ShallowVersion{a}, true},
		{"different versions", []xlMetaV2ShallowVersion{b}, []xlMetaV2ShallowVersion{a}, false},
		{"newer orphan ahead of candidate", []xlMetaV2ShallowVersion{b, a}, []xlMetaV2ShallowVersion{a}, true},
		{"ignore free versions", []xlMetaV2ShallowVersion{free}, []xlMetaV2ShallowVersion{free}, false},
		{"same null generation", []xlMetaV2ShallowVersion{null}, []xlMetaV2ShallowVersion{null}, true},
		{"distinct null generations", []xlMetaV2ShallowVersion{null}, []xlMetaV2ShallowVersion{version(0, 31)}, false},
		{"same ID", []xlMetaV2ShallowVersion{version(1, 30)}, []xlMetaV2ShallowVersion{version(1, 30)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			merged := []xlMetaV2ShallowVersion{free, selected}
			streams := [][]xlMetaV2ShallowVersion{tc.x, tc.y, {selected}, {selected}, {selected}, {selected}, nil, nil}
			if got := newerVersionMayReachQuorum(merged, streams, 4, 2); got != tc.want {
				t.Fatalf("got %t, want %t", got, tc.want)
			}
		})
	}
}
