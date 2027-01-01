// Copyright (c) 2026 Dwin Gharibi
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
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/minio/minio/internal/crypto"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/minio/internal/kms"
)

func TestBatchRotationKMSKeyFilter(t *testing.T) {
	previous := GlobalKMS
	t.Cleanup(func() { GlobalKMS = previous })
	configured, err := kms.NewBuiltin("rotation-key", bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	const tags = "\n      tags:\n        - key: state\n          value: ready"
	for _, tc := range []struct {
		name   string
		filter string
		want   int64
	}{
		{"key", "kmskey: rotation-key", 1},
		{"key ARN", "kmskey: arn:aws:kms:rotation-key", 1},
		{"key and tag", "kmskey: rotation-key" + tags, 1},
		{"unused key", "kmskey: missing-key", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBatchAuthzFixture(t)
			GlobalKMS = configured
			dataKeys := map[string]string{}
			for name, kind := range map[string]crypto.Type{"selected": crypto.S3KMS, "other-key": crypto.S3KMS, "sse-s3": crypto.S3} {
				metadata := map[string]string{xhttp.AmzObjectTagging: "state=ready"}
				key, err := newEncryptMetadata(f.ctx, kind, "rotation-key", nil, f.bucket, name, metadata, kms.Context{})
				mustIAM(t, err)
				if name == "other-key" {
					metadata[crypto.MetaKeyID] = "other-key"
				}
				data, err := io.ReadAll(crypto.EncryptSinglePart(strings.NewReader(name), key))
				mustIAM(t, err)
				dataKeys[name] = metadata[crypto.MetaDataEncryptionKey]
				_, err = f.obj.PutObject(f.ctx, f.bucket, name, mustGetPutObjReader(t, bytes.NewReader(data), int64(len(data)), "", ""), ObjectOptions{Versioned: true, UserDefined: metadata})
				mustIAM(t, err)
			}
			rec, job := f.submit(t, globalActiveCred, fmt.Sprintf("keyrotate:\n  apiVersion: v1\n  bucket: %s\n  encryption:\n    type: sse-kms\n    key: rotation-key\n  flags:\n    filter:\n      %s\n    retry:\n      attempts: 1\n", f.bucket, tc.filter))
			if job == nil {
				t.Fatalf("submit: %d %s", rec.Code, rec.Body.String())
			}
			mustIAM(t, job.KeyRotate.Start(f.ctx, f.obj, *job))
			if progress := f.jobInfo(t, job); !progress.Complete || progress.Failed || progress.Objects != tc.want {
				t.Errorf("rotated %d objects, want %d: %+v", progress.Objects, tc.want, progress)
			}
			for name, before := range dataKeys {
				oi, err := f.obj.GetObjectInfo(f.ctx, f.bucket, name, ObjectOptions{})
				mustIAM(t, err)
				want := name == "selected" && tc.want == 1
				if rotated := oi.UserDefined[crypto.MetaDataEncryptionKey] != before; rotated != want {
					t.Errorf("object %q rotated=%v, want %v", name, rotated, want)
				}
			}
		})
	}
}
