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
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/minio/minio/internal/crypto"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/minio/internal/kms"
	"go.yaml.in/yaml/v3"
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
		{"legacy key", "kmskeyid: rotation-key", 1},
		{"legacy key and tag", "kmskeyid: missing-key" + tags, 0},
		{"key and wrong tag", "kmskey: rotation-key" + strings.Replace(tags, "ready", "pending", 1), 0},
		{"key and date", "kmskey: rotation-key\n      createdBefore: 2020-01-01T00:00:00Z", 0},
		{"both spellings", "kmskeyid: rotation-key\n      kmskey: arn:aws:kms:rotation-key", 1},
		{"aliased key", "kmskey: &source rotation-key\n      kmskeyid: *source", 1},
		{"null key", "kmskey: null", -1},
		{"empty legacy key", "kmskeyid: ''", -1},
		{"empty alias", "unused: &source ''\n      kmskey: *source", -1},
		{"blank key", "kmskey: ' '", -1},
		{"conflict", "kmskey: rotation-key\n      kmskeyid: other-key", -1},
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
			if tc.want < 0 {
				if job != nil || rec.Code != http.StatusBadRequest {
					t.Fatalf("invalid filters: got HTTP %d, want rejection before enqueue", rec.Code)
				}
				return
			}
			if job == nil {
				t.Fatalf("submit: %d %s", rec.Code, rec.Body.String())
			}
			var saved BatchJobRequest
			mustIAM(t, saved.load(f.ctx, f.obj, getJobPath(*job)))
			filter := saved.KeyRotate.Flags.Filter
			if filter.KMSKeyID == "" || filter.KMSKeyID != job.KeyRotate.Flags.Filter.KMSKeyID {
				t.Fatal("missing or changed key filter after reload")
			}
			exported, err := yaml.Marshal(filter)
			mustIAM(t, err)
			if !bytes.Contains(exported, []byte("kmskey:")) || bytes.Contains(exported, []byte("kmskeyid:")) {
				t.Fatalf("expected canonical key filter, got %s", exported)
			}
			mustIAM(t, saved.KeyRotate.Start(f.ctx, f.obj, saved))
			if progress := f.jobInfo(t, job); !progress.Complete || progress.Failed || progress.Objects != tc.want {
				t.Errorf("rotated %d objects, want %d: %+v", progress.Objects, tc.want, progress)
			}
			for name, before := range dataKeys {
				oi, err := f.obj.GetObjectInfo(f.ctx, f.bucket, name, ObjectOptions{})
				mustIAM(t, err)
				if name == "selected" && tc.name == "unused key" {
					// Simulate a walk that saw the requested key, followed by a concurrent rotation.
					listed := oi.Clone()
					listed.UserDefined[crypto.MetaKeyID] = "missing-key"
					if err := saved.KeyRotate.KeyRotate(f.ctx, f.obj, listed, saved.Submitter); !errors.Is(err, errBatchRotationFilterChanged) {
						t.Fatalf("stale source key: %v", err)
					}
					oi, err = f.obj.GetObjectInfo(f.ctx, f.bucket, name, ObjectOptions{})
					mustIAM(t, err)
				}
				want := name == "selected" && tc.want == 1
				if rotated := oi.UserDefined[crypto.MetaDataEncryptionKey] != before; rotated != want {
					t.Errorf("object %q rotated=%v, want %v", name, rotated, want)
				}
			}
		})
	}
}
