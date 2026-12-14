// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/minio/minio/internal/crypto"
	"github.com/minio/minio/internal/kms"
)

func TestBatchRotationContextValidation(t *testing.T) {
	previous := GlobalKMS
	GlobalKMS = nil
	t.Cleanup(func() { GlobalKMS = previous })
	for _, encoded := range []string{"not-base64!", base64.StdEncoding.EncodeToString([]byte(`{`)), base64.StdEncoding.EncodeToString([]byte(`{"tenant":1}`)), base64.StdEncoding.EncodeToString([]byte(`[]`))} {
		enc := BatchJobKeyRotateEncryption{Type: ssekms, Key: "key", Context: encoded}
		if err := enc.Validate(); err == nil {
			t.Fatalf("accepted invalid context %q", encoded)
		}
	}
	maxTenant := strings.Repeat("a", base64.StdEncoding.DecodedLen(maxHeaderSize)-len(`{"tenant":""}`))
	oversized := base64.StdEncoding.EncodeToString([]byte(`{"tenant":"` + maxTenant + `a"}`))
	if err := (BatchJobKeyRotateEncryption{Type: ssekms, Key: "key", Context: oversized}).Validate(); !errors.Is(err, errInvalidArgument) {
		t.Fatalf("oversized context: got %v, want errInvalidArgument", err)
	}
	for _, raw := range []string{"", `{}`, `null`, `{"tenant":"acme"}`, `{"tenant":"` + maxTenant + `"}`} {
		encoded := base64.StdEncoding.EncodeToString([]byte(raw))
		if raw == "" {
			encoded = ""
		}
		if err := (BatchJobKeyRotateEncryption{Type: ssekms, Key: "key", Context: encoded}).Validate(); err != nil {
			t.Fatalf("context %q: %v", raw, err)
		}
	}
}

func TestBatchRotationContextInitialRetryAndReload(t *testing.T) {
	for _, mode := range []string{"initial", "retry", "reload"} {
		t.Run(mode, func(t *testing.T) {
			f := newBatchAuthzFixture(t)
			previous := GlobalKMS
			t.Cleanup(func() { GlobalKMS = previous })
			configured, err := kms.NewBuiltin("context-key", bytes.Repeat([]byte{0x42}, 32))
			mustIAM(t, err)
			GlobalKMS = configured
			const object = "rotation/context"
			const payload = "a context-bound encryption key keeps this readable"
			metadata := map[string]string{}
			key, err := newEncryptMetadata(f.ctx, crypto.S3KMS, "context-key", nil, f.bucket, object, metadata, kms.Context{"tenant": "old"})
			mustIAM(t, err)
			ciphertext, err := io.ReadAll(crypto.EncryptSinglePart(strings.NewReader(payload), key))
			mustIAM(t, err)
			original, err := f.obj.PutObject(f.ctx, f.bucket, object, mustGetPutObjReader(t, bytes.NewReader(ciphertext), int64(len(ciphertext)), "", ""), ObjectOptions{Versioned: true, UserDefined: metadata})
			mustIAM(t, err)
			contextJSON := `{"tenant":"acme","purpose":"batch-rotation","区域":"杭州","�":"replacement","emoji":"🔑"}`
			encoded := base64.StdEncoding.EncodeToString([]byte(contextJSON))
			rec, job := f.submit(t, globalActiveCred, fmt.Sprintf("keyrotate:\n  apiVersion: v1\n  bucket: %s\n  prefix: rotation/\n  encryption:\n    type: sse-kms\n    key: context-key\n    context: %s\n", f.bucket, encoded))
			if job == nil {
				t.Fatalf("submit: %d %s", rec.Code, rec.Body.String())
			}
			if mode == "retry" {
				GlobalKMS = nil
				err := job.KeyRotate.KeyRotate(f.ctx, f.obj, original, job.Submitter)
				GlobalKMS = configured
				if err == nil {
					t.Fatal("rotation succeeded while KMS was unavailable")
				}
				before, err := f.obj.GetObjectInfo(f.ctx, f.bucket, object, ObjectOptions{VersionID: original.VersionID})
				mustIAM(t, err)
				if before.UserDefined[crypto.MetaContext] != metadata[crypto.MetaContext] {
					t.Fatal("failed attempt changed context")
				}
			}
			if mode == "reload" {
				loaded := &BatchJobRequest{}
				mustIAM(t, loaded.load(f.ctx, f.obj, getJobPath(*job)))
				job = loaded
			}
			mustIAM(t, job.KeyRotate.Start(f.ctx, f.obj, *job))
			progress := f.jobInfo(t, job)
			if !progress.Complete || progress.Failed || progress.Objects != 1 {
				t.Fatalf("rotation incomplete: %+v", progress)
			}
			after, err := f.obj.GetObjectInfo(f.ctx, f.bucket, object, ObjectOptions{VersionID: original.VersionID})
			mustIAM(t, err)
			raw, err := base64.StdEncoding.DecodeString(after.UserDefined[crypto.MetaContext])
			mustIAM(t, err)
			var got kms.Context
			mustIAM(t, json.Unmarshal(raw, &got))
			if !maps.Equal(got, kms.Context{"tenant": "acme", "purpose": "batch-rotation", "区域": "杭州", "�": "replacement", "emoji": "🔑"}) {
				t.Fatalf("stored context %v", got)
			}
			actual, err := crypto.S3KMS.UnsealObjectKey(configured, after.UserDefined, f.bucket, object)
			mustIAM(t, err)
			if actual != key {
				t.Fatal("rotation changed the plaintext data key")
			}
			if got := readCopyChecksumObject(t, f.obj, f.bucket, object, ObjectOptions{VersionID: original.VersionID}); string(got) != payload {
				t.Fatal("rotated object is unreadable")
			}
		})
	}
}

func TestBatchRotationInvalidUTF8LeavesObjectReadable(t *testing.T) {
	for _, tc := range []struct{ name, raw string }{
		{"colliding-keys", "{\"\xff\":\"a\",\"\xfe\":\"b\"}"},
		{"replacement-key", "{\"\xff\":\"a\",\"�\":\"b\"}"},
		{"invalid-value", "{\"tenant\":\"\xff\"}"},
	} {
		for _, phase := range []string{"submit", "reload"} {
			t.Run(tc.name+"/"+phase, func(t *testing.T) {
				f := newBatchAuthzFixture(t)
				previous := GlobalKMS
				t.Cleanup(func() { GlobalKMS = previous })
				configured, err := kms.NewBuiltin("context-key", bytes.Repeat([]byte{0x42}, 32))
				mustIAM(t, err)
				GlobalKMS = configured
				const object, payload = "rotation/context", "the original encrypted payload must remain readable"
				metadata := map[string]string{}
				key, err := newEncryptMetadata(f.ctx, crypto.S3KMS, "context-key", nil, f.bucket, object, metadata, kms.Context{"tenant": "old"})
				mustIAM(t, err)
				ciphertext, err := io.ReadAll(crypto.EncryptSinglePart(strings.NewReader(payload), key))
				mustIAM(t, err)
				original, err := f.obj.PutObject(f.ctx, f.bucket, object, mustGetPutObjReader(t, bytes.NewReader(ciphertext), int64(len(ciphertext)), "", ""), ObjectOptions{Versioned: true, UserDefined: metadata})
				mustIAM(t, err)
				encoded := base64.StdEncoding.EncodeToString([]byte(tc.raw))
				submitContext := encoded
				if phase == "reload" {
					submitContext = base64.StdEncoding.EncodeToString([]byte(`{"tenant":"safe"}`))
				}
				rec, job := f.submit(t, globalActiveCred, fmt.Sprintf("keyrotate:\n  apiVersion: v1\n  bucket: %s\n  prefix: rotation/\n  encryption:\n    type: sse-kms\n    key: context-key\n    context: %s\n", f.bucket, submitContext))
				if phase == "submit" {
					if job != nil || rec.Code != http.StatusBadRequest {
						t.Fatalf("invalid UTF-8 context accepted: %d %s", rec.Code, rec.Body.String())
					}
				} else {
					if job == nil {
						t.Fatalf("valid submit: %d %s", rec.Code, rec.Body.String())
					}
					// Simulate a manifest saved by a version which accepted these
					// bytes. Execution must validate again before changing the key.
					job.KeyRotate.Encryption.Context = encoded
					job.KeyRotate.Flags.Retry.Attempts = 1
					manifest, err := job.MarshalMsg([]byte(batchJobEnvelope))
					mustIAM(t, err)
					mustIAM(t, saveConfig(f.ctx, f.obj, getJobPath(*job), manifest))
					loaded := &BatchJobRequest{}
					mustIAM(t, loaded.load(f.ctx, f.obj, getJobPath(*job)))
					mustIAM(t, loaded.KeyRotate.Start(f.ctx, f.obj, *loaded))
					progress := f.jobInfo(t, loaded)
					if progress.Complete || !progress.Failed || progress.Objects != 0 || progress.ObjectsFailed != 1 {
						t.Fatalf("invalid context reported as success: %+v", progress)
					}
				}
				after, err := f.obj.GetObjectInfo(f.ctx, f.bucket, object, ObjectOptions{VersionID: original.VersionID})
				mustIAM(t, err)
				if after.UserDefined[crypto.MetaContext] != metadata[crypto.MetaContext] {
					t.Fatal("rejected rotation changed stored context")
				}
				actual, err := crypto.S3KMS.UnsealObjectKey(configured, after.UserDefined, f.bucket, object)
				mustIAM(t, err)
				if actual != key {
					t.Fatal("rejected rotation changed data key")
				}
				if got := readCopyChecksumObject(t, f.obj, f.bucket, object, ObjectOptions{VersionID: original.VersionID}); string(got) != payload {
					t.Fatal("rejected rotation damaged stored content")
				}
			})
		}
	}
}

func TestBatchRotationRechecksSourceEncryption(t *testing.T) {
	f := newBatchAuthzFixture(t)
	previous := GlobalKMS
	t.Cleanup(func() { GlobalKMS = previous })
	configured, err := kms.NewBuiltin("rotation-key", bytes.Repeat([]byte{0x42}, 32))
	mustIAM(t, err)
	GlobalKMS = configured
	sub := batchRootSubmitter(t)
	payload := []byte("keep the current version readable")

	for _, tc := range []struct {
		name    string
		source  crypto.Type
		target  BatchKeyRotationType
		wantErr error
	}{
		{"unencrypted", nil, ssekms, errInvalidEncryptionParameters},
		{"kms-to-s3", crypto.S3KMS, sses3, errInvalidEncryptionParameters},
		{"kms-to-kms", crypto.S3KMS, ssekms, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			object := "rotation/" + tc.name
			metadata := make(map[string]string)
			body := payload
			if tc.source != nil {
				key, err := newEncryptMetadata(f.ctx, tc.source, "rotation-key", nil, f.bucket, object, metadata, kms.Context{"tenant": "current"})
				mustIAM(t, err)
				body, err = io.ReadAll(crypto.EncryptSinglePart(bytes.NewReader(payload), key))
				mustIAM(t, err)
			}
			reader := mustGetPutObjReader(t, bytes.NewReader(body), int64(len(body)), "", "")
			stored, err := f.obj.PutObject(f.ctx, f.bucket, object, reader, ObjectOptions{Versioned: true, UserDefined: metadata})
			mustIAM(t, err)
			opts := ObjectOptions{VersionID: stored.VersionID}
			before, err := f.obj.GetObjectInfo(f.ctx, f.bucket, object, opts)
			mustIAM(t, err)

			// The walk saw SSE-S3 for this version before its encryption changed.
			listed := before
			listed.UserDefined = map[string]string{crypto.MetaSealedKeyS3: "listed"}
			job := BatchJobKeyRotateV1{Bucket: f.bucket, Encryption: BatchJobKeyRotateEncryption{Type: tc.target}}
			if err := job.KeyRotate(f.ctx, f.obj, listed, sub); !errors.Is(err, tc.wantErr) {
				t.Fatalf("KeyRotate returned %v, want %v", err, tc.wantErr)
			}
			after, err := f.obj.GetObjectInfo(f.ctx, f.bucket, object, opts)
			mustIAM(t, err)
			if tc.wantErr == nil {
				if seal := after.UserDefined[crypto.MetaSealedKeyKMS]; seal == "" || seal == before.UserDefined[crypto.MetaSealedKeyKMS] {
					t.Fatal("expected a new SSE-KMS seal")
				}
				if after.UserDefined[crypto.MetaContext] != before.UserDefined[crypto.MetaContext] {
					t.Fatal("rotation lost the current KMS context")
				}
			} else if !after.ModTime.Equal(before.ModTime) || !maps.Equal(after.UserDefined, before.UserDefined) {
				t.Fatal("rejected rotation changed the version")
			}
			if got := readCopyChecksumObject(t, f.obj, f.bucket, object, opts); !bytes.Equal(got, payload) {
				t.Fatal("object content changed")
			}
		})
	}
}
