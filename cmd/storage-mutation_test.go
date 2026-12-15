// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestDriveMutationExclusion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var m driveMutations
		unlock, err := m.acquire(t.Context(), "a", "b")
		if err != nil {
			t.Fatal(err)
		}
		var other driveMutations
		for _, tc := range []struct {
			registry *driveMutations
			key      string
		}{{&m, "a-child"}, {&other, "a"}} {
			release, err := tc.registry.acquire(t.Context(), tc.key, "")
			if err != nil {
				t.Fatal(err)
			}
			release()
		}
		blocked, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := m.acquire(blocked, "b", "a"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("overlapping move: %v", err)
		}
		done := make(chan error, 1)
		go func() {
			release, err := m.acquire(t.Context(), "b", "b")
			if err == nil {
				release()
			}
			done <- err
		}()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("guard did not cover stage")
		default:
		}
		unlock()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if len(m.busy) != 0 {
			t.Fatal("idle reservations retained")
		}
	})
}

func TestRenameDataManifestPrecondition(t *testing.T) {
	disk, _, err := newXLStorageTestSetup(t)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	ctx := t.Context()
	const bucket, key = "test-bucket", "object"
	if err := disk.MakeVol(ctx, bucket); err != nil {
		t.Fatal(err)
	}
	fi := newFileInfo(key, 2, 2)
	fi.DataDir, fi.Erasure.Index, fi.ModTime = mustGetUUID(), 1, UTCNow()
	fi.Data, fi.Size = bytes.Repeat([]byte("a"), 8192), 8192
	fi.AddObjectPart(1, "", fi.Size, fi.Size, fi.ModTime, nil, nil)
	fi.SetInlineData()
	commit := func(match []byte) error {
		t.Helper()
		params := RenameDataHandlerParams{Opts: RenameOptions{IfMatch: match, RetireID: mustGetUUID()}}
		buf, err := params.MarshalMsg(nil)
		if err != nil {
			t.Fatal(err)
		}
		var rpc RenameDataHandlerParams
		if _, err := rpc.UnmarshalMsg(buf); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(rpc.Opts.IfMatch, match) {
			t.Fatal("wire lost precondition")
		}
		_, err = disk.RenameData(ctx, minioMetaTmpBucket, mustGetUUID(), fi, bucket, key, rpc.Opts)
		return err
	}
	absent := manifestDigest(nil)
	if err := commit(absent); err != nil {
		t.Fatal(err)
	}
	if err := commit(absent); !errors.Is(err, errErasureWriteQuorum) {
		t.Fatalf("stale create: %v", err)
	}
	snapshot := func() []byte {
		t.Helper()
		raw, err := disk.ReadXL(ctx, bucket, key, false)
		if err != nil {
			t.Fatal(err)
		}
		return manifestDigest(raw.Buf)
	}
	old := snapshot()
	if err := disk.UpdateMetadata(ctx, bucket, key, FileInfo{Metadata: map[string]string{"x-amz-meta-owner": "successor"}}, UpdateMetadataOpts{}); err != nil {
		t.Fatal(err)
	}
	now := snapshot()
	if err := commit(old); !errors.Is(err, errErasureWriteQuorum) {
		t.Fatalf("stale metadata: %v", err)
	}
	if !bytes.Equal(snapshot(), now) {
		t.Fatal("rejected commit changed the manifest")
	}
	// Caller-provided modification times may go backwards. Ownership
	// must not depend on synchronized clocks or object timestamps.
	fi.ModTime = fi.ModTime.Add(-time.Hour)
	fi.DataDir = mustGetUUID()
	if err := commit(now); err != nil {
		t.Fatalf("current precondition rejected: %v", err)
	}
}
