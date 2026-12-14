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
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io/fs"
	"net/http"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/auth"
)

func TestAdminBucketMetadataExportTargets(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(_ ObjectLayer, instanceType, bucket string, _ http.Handler, cred auth.Credentials, t *testing.T) {
		meta, _, err := globalBucketMetadataSys.GetConfig(t.Context(), bucket)
		if err != nil {
			t.Fatal(err)
		}
		defer globalBucketMetadataSys.Set(bucket, meta)

		// The archive keeps target order, settings and access key IDs.
		targets := madmin.BucketTargets{Targets: []madmin.BucketTarget{
			{
				SourceBucket: bucket, TargetBucket: "mirror", Endpoint: "mirror.example.org", Secure: true,
				Type: madmin.ReplicationService, Credentials: &madmin.Credentials{AccessKey: "mirror-user"},
			},
			{SourceBucket: bucket, TargetBucket: "offline", Endpoint: "offline.example.org", Type: madmin.ReplicationService},
			{
				SourceBucket: bucket, TargetBucket: "archive", Endpoint: "archive.example.org", Region: "us-east-1",
				Type: madmin.ReplicationService, Credentials: &madmin.Credentials{AccessKey: "archive-user"},
			},
		}}
		want, err := xml.Marshal(targets)
		if err != nil {
			t.Fatal(err)
		}
		for _, target := range targets.Targets {
			if c := target.Credentials; c != nil {
				c.SecretKey = "test-secret-" + c.AccessKey
				c.SessionToken = "test-session-" + c.AccessKey
				c.Expiration = time.Unix(1900000000, 0).UTC()
			}
		}
		before, err := xml.Marshal(targets)
		if err != nil {
			t.Fatal(err)
		}
		meta.bucketTargetConfig = &targets
		globalBucketMetadataSys.Set(bucket, meta)

		rec := corsAdminRequest(t, cred, http.MethodGet, "/export-bucket-metadata?bucket="+bucket, nil)
		zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
		if err != nil {
			t.Fatal(err)
		}
		got, err := fs.ReadFile(zr, bucket+"/"+bucketTargetsFile)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: exported targets differ from the access-key-only view", instanceType)
		}
		cached, err := globalBucketMetadataSys.GetBucketTargetsConfig(bucket)
		if err != nil {
			t.Fatal(err)
		}
		after, err := xml.Marshal(cached)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(after, before) {
			t.Errorf("%s: export changed the cached targets", instanceType)
		}
	}})
}
