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
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/auth"
)

func TestRemoteTargetClientLazyRefresh(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testRemoteTargetClientLazyRefresh})
}

func testRemoteTargetClientLazyRefresh(_ ObjectLayer, _ string, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
	ctx := t.Context()
	sys := globalBucketTargetSys
	defer sys.Delete(bucket)
	target := func(name string) madmin.BucketTarget {
		tgt := madmin.BucketTarget{
			SourceBucket: bucket, TargetBucket: name, Endpoint: name + ".example.org",
			Type: madmin.ReplicationService, Credentials: &madmin.Credentials{AccessKey: "test"},
		}
		tgt.Arn = generateARN(&tgt, "")
		return tgt
	}
	a, b := target("mirror"), target("archive")
	data, err := json.Marshal(madmin.BucketTargets{Targets: []madmin.BucketTarget{a, b}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := globalBucketMetadataSys.Update(ctx, bucket, bucketTargetsFile, data); err != nil {
		t.Fatal(err)
	}

	// A cold miss loads the entire bucket for subsequent lookups.
	if sys.GetRemoteTargetClient(bucket, a.Arn) != nil {
		t.Fatal("expected an initial miss")
	}
	for _, tgt := range []madmin.BucketTarget{a, b} {
		if got := sys.GetRemoteTargetClient(bucket, tgt.Arn); got == nil || got.Endpoint != tgt.Endpoint {
			t.Fatalf("missing client for %s after lazy load", tgt.TargetBucket)
		}
	}

	// An explicit update replaces existing clients. The persisted metadata
	// still holds the original endpoints and both targets.
	b.Endpoint = "updated.example.org"
	sys.UpdateAllTargets(bucket, &madmin.BucketTargets{Targets: []madmin.BucketTarget{a, b}})
	updated := sys.GetRemoteTargetClient(bucket, b.Arn)
	if updated == nil || updated.Endpoint != b.Endpoint {
		t.Fatal("explicit update did not replace the archive client")
	}
	if err := sys.RemoveTarget(ctx, bucket, a.Arn); err != nil {
		t.Fatal(err)
	}
	sys.GetRemoteTargetClient(bucket, a.Arn)
	if sys.GetRemoteTargetClient(bucket, a.Arn) != nil {
		t.Fatal("lookup reinstalled the removed mirror client")
	}
	if sys.GetRemoteTargetClient(bucket, b.Arn) != updated {
		t.Fatal("lookup replaced the updated archive client")
	}
	if got, err := sys.ListBucketTargets(ctx, bucket); err != nil || len(got.Targets) != 1 || got.Targets[0].Arn != b.Arn {
		t.Fatalf("expected only the archive target after removal, err = %v", err)
	}

	// A missing client for a listed target is rebuilt from its current settings.
	sys.Lock()
	delete(sys.arnRemotesMap, b.Arn)
	sys.Unlock()
	sys.GetRemoteTargetClient(bucket, b.Arn)
	if got := sys.GetRemoteTargetClient(bucket, b.Arn); got == nil || got.Endpoint != b.Endpoint {
		t.Fatal("did not recover the current archive client")
	}

	// Even a reload from disk must respect the explicitly empty list.
	if err := sys.RemoveTarget(ctx, bucket, b.Arn); err != nil {
		t.Fatal(err)
	}
	globalBucketMetadataSys.Remove(bucket)
	sys.GetRemoteTargetClient(bucket, b.Arn)
	meta, err := globalBucketMetadataSys.Get(bucket)
	if err != nil || meta.bucketTargetConfig == nil || len(meta.bucketTargetConfig.Targets) != 2 {
		t.Fatalf("expected both targets in reloaded metadata, err = %v", err)
	}
	if sys.GetRemoteTargetClient(bucket, b.Arn) != nil || sys.GetRemoteTargetClient(bucket, a.Arn) != nil {
		t.Fatal("lookup reinstalled a removed client")
	}
	if got, err := sys.ListBucketTargets(ctx, bucket); err != nil || !got.Empty() {
		t.Fatalf("expected an empty target list after the last removal, err = %v", err)
	}
}
