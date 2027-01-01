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
	"time"

	"github.com/minio/minio/internal/crypto"
	"github.com/minio/minio/internal/kms"
)

func TestBatchRotationCreatedDates(t *testing.T) {
	previous := GlobalKMS
	t.Cleanup(func() { GlobalKMS = previous })
	configured, err := kms.NewBuiltin("rotation-key", bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	now := UTCNow().Truncate(time.Second)
	date := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	for _, tc := range []struct {
		name   string
		filter string
		want   []string
	}{
		{"after", "createdAfter: " + date(-24*time.Hour), []string{"new"}},
		{"before", "createdBefore: " + date(-24*time.Hour), []string{"old"}},
		{"at lower bound", "createdAfter: " + date(-time.Hour), nil},
		{"at upper bound", "createdBefore: " + date(-48*time.Hour), nil},
		{"range", "createdAfter: " + date(-72*time.Hour) + "\n      createdBefore: " + date(-24*time.Hour), []string{"old"}},
		{"both", "createdAfter: " + date(-72*time.Hour), []string{"old", "new"}},
		{"none", "createdBefore: " + date(-72*time.Hour), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBatchAuthzFixture(t)
			GlobalKMS = configured
			sealed := map[string]string{}
			for name, modTime := range map[string]time.Time{"old": now.Add(-48 * time.Hour), "new": now.Add(-time.Hour)} {
				metadata := map[string]string{}
				key, err := newEncryptMetadata(f.ctx, crypto.S3KMS, "rotation-key", nil, f.bucket, name, metadata, kms.Context{})
				mustIAM(t, err)
				data, err := io.ReadAll(crypto.EncryptSinglePart(strings.NewReader(name), key))
				mustIAM(t, err)
				_, err = f.obj.PutObject(f.ctx, f.bucket, name, mustGetPutObjReader(t, bytes.NewReader(data), int64(len(data)), "", ""), ObjectOptions{Versioned: true, MTime: modTime, UserDefined: metadata})
				mustIAM(t, err)
				sealed[name] = metadata[crypto.MetaSealedKeyKMS]
			}
			rec, job := f.submit(t, globalActiveCred, fmt.Sprintf("keyrotate:\n  apiVersion: v1\n  bucket: %s\n  encryption:\n    type: sse-kms\n    key: rotation-key\n  flags:\n    filter:\n      %s\n", f.bucket, tc.filter))
			if job == nil {
				t.Fatalf("submit: %d %s", rec.Code, rec.Body.String())
			}
			mustIAM(t, job.KeyRotate.Start(f.ctx, f.obj, *job))
			if progress := f.jobInfo(t, job); !progress.Complete || progress.Failed || progress.Objects != int64(len(tc.want)) {
				t.Errorf("rotated %d objects, want %d: %+v", progress.Objects, len(tc.want), progress)
			}
			for name, before := range sealed {
				oi, err := f.obj.GetObjectInfo(f.ctx, f.bucket, name, ObjectOptions{})
				mustIAM(t, err)
				want := false
				for _, selected := range tc.want {
					want = want || selected == name
				}
				if rotated := oi.UserDefined[crypto.MetaSealedKeyKMS] != before; rotated != want {
					t.Errorf("object %q rotated=%v, want %v", name, rotated, want)
				}
			}
		})
	}
}
