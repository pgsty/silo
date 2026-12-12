// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/minio/minio/internal/grid"
)

type cancelableRenameDisk struct {
	StorageAPI
	entered chan<- struct{}
	release <-chan struct{}
}

func (d cancelableRenameDisk) RenameData(ctx context.Context, _, _ string, _ FileInfo, _, _ string, _ RenameOptions) (RenameDataResp, error) {
	d.entered <- struct{}{}
	select {
	case <-ctx.Done():
		return RenameDataResp{}, ctx.Err()
	case <-d.release:
		return RenameDataResp{}, errDiskNotFound
	}
}

func TestStorageTimeoutCoordinatorCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		entered, release := make(chan struct{}, 4), make(chan struct{})
		defer close(release)
		disks := make([]StorageAPI, 4)
		metadata := make([]FileInfo, 4)
		for i := range disks {
			disks[i] = cancelableRenameDisk{entered: entered, release: release}
			metadata[i] = FileInfo{Deleted: true}
		}
		done := make(chan error, 1)
		go func() {
			_, _, err := (erasureObjects{}).renameData(ctx, disks, minioMetaTmpBucket, "staged", metadata, "bucket", "object", 3)
			done <- err
		}()
		for range disks {
			<-entered
		}
		cancel()
		synctest.Wait()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("canceled commit unexpectedly succeeded")
			}
		default:
			t.Fatal("coordinator did not propagate cancellation to disk calls")
		}
	})
}

type rollbackOptionsDisk struct {
	StorageAPI
	mu       sync.Mutex
	opts     DeleteOptions
	deadline time.Time
	ctxErr   error
}

func (d *rollbackOptionsDisk) DeleteVersion(ctx context.Context, _, _ string, _ FileInfo, _ bool, opts DeleteOptions) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.opts = opts
	d.deadline, _ = ctx.Deadline()
	d.ctxErr = ctx.Err()
	return nil
}

func TestStorageRollbackRPCOptions(t *testing.T) {
	endpoint, err := NewEndpoint(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	disk := &rollbackOptionsDisk{}
	globalLocalDrivesMu.Lock()
	oldDrives, oldSets := globalLocalDrivesMap, globalLocalSetDrives
	globalLocalDrivesMap = map[string]StorageAPI{endpoint.String(): disk}
	globalLocalSetDrives = nil
	globalLocalDrivesMu.Unlock()
	defer func() {
		globalLocalDrivesMu.Lock()
		globalLocalDrivesMap, globalLocalSetDrives = oldDrives, oldSets
		globalLocalDrivesMu.Unlock()
	}()
	tg, err := grid.SetupTestGrid(2)
	if err != nil {
		t.Fatal(err)
	}
	defer tg.Cleanup()
	server := storageRESTServer{endpoint: endpoint}
	const route = "/rollback-options"
	if err := storageDeleteVersionRPC.Register(tg.Managers[1], server.DeleteVersionHandler, route); err != nil {
		t.Fatal(err)
	}
	client := &storageRESTClient{gridConn: tg.Managers[0].Connection(tg.Hosts[1]).Subroute(route)}
	client.diskID.Store(new(string))
	budget := globalDriveConfig.GetMaxTimeout() / 2
	before := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), budget)
	defer cancel()
	want := DeleteOptions{UndoWrite: true, OldDataDir: mustGetUUID(), RetireID: mustGetUUID()}
	if err := client.DeleteVersion(ctx, "bucket", "object", FileInfo{}, false, want); err != nil {
		t.Fatal(err)
	}
	after := time.Now()
	disk.mu.Lock()
	gotOpts, gotDeadline, gotErr := disk.opts, disk.deadline, disk.ctxErr
	disk.mu.Unlock()
	if gotErr != nil {
		t.Fatalf("live rollback RPC arrived with context error: %v", gotErr)
	}
	if gotOpts.Timeout <= 0 || gotOpts.Timeout > budget {
		t.Fatalf("remote handler relative timeout: got %v, want (0, %v]", gotOpts.Timeout, budget)
	}
	if gotDeadline.Before(before.Add(gotOpts.Timeout)) || gotDeadline.After(after.Add(gotOpts.Timeout)) {
		t.Fatalf("remote disk deadline %v outside relative window [%v, %v]", gotDeadline, before.Add(gotOpts.Timeout), after.Add(gotOpts.Timeout))
	}
	want.Timeout = gotOpts.Timeout
	if gotOpts != want {
		t.Fatalf("remote handler lost rollback options: got %+v, want %+v", gotOpts, want)
	}
	// Sender and receiver wall clocks can differ by more than a full disk
	// timeout. Only the duration computed on the sender crosses the wire.
	for _, skew := range []time.Duration{-31 * time.Second, 31 * time.Second} {
		before = time.Now()
		senderNow := before.Add(skew)
		const remaining = 250 * time.Millisecond
		opts := DeleteOptions{Timeout: remainingDeleteTimeout(senderNow.Add(remaining), senderNow)}
		_, err := storageDeleteVersionRPC.Call(t.Context(), client.gridConn, &DeleteVersionHandlerParams{
			DiskID: *client.diskID.Load(), Volume: "bucket", FilePath: "object", Opts: opts,
		})
		if err != nil {
			t.Fatal(err)
		}
		after = time.Now()
		disk.mu.Lock()
		dl, ctxErr := disk.deadline, disk.ctxErr
		disk.mu.Unlock()
		if ctxErr != nil || dl.Before(before.Add(remaining)) || dl.After(after.Add(remaining)) {
			t.Fatalf("sender skew %v: remote deadline %v, ctx error %v", skew, dl, ctxErr)
		}
	}
	// An oversized relative timeout from a peer is clamped to the drive limit,
	// and a negative relative timeout arrives already expired.
	before = time.Now()
	_, err = storageDeleteVersionRPC.Call(t.Context(), client.gridConn, &DeleteVersionHandlerParams{
		DiskID: *client.diskID.Load(), Volume: "bucket", FilePath: "object",
		Opts: DeleteOptions{Timeout: 10 * globalDriveConfig.GetMaxTimeout()},
	})
	if err != nil {
		t.Fatal(err)
	}
	after = time.Now()
	disk.mu.Lock()
	clampedDeadline := disk.deadline
	disk.mu.Unlock()
	maxTimeout := globalDriveConfig.GetMaxTimeout()
	if clampedDeadline.Before(before.Add(maxTimeout)) || clampedDeadline.After(after.Add(maxTimeout)) {
		t.Fatalf("oversized timeout not clamped to drive limit %v: got deadline %v", maxTimeout, clampedDeadline)
	}
	_, err = storageDeleteVersionRPC.Call(t.Context(), client.gridConn, &DeleteVersionHandlerParams{
		DiskID: *client.diskID.Load(), Volume: "bucket", FilePath: "object",
		Opts: DeleteOptions{Timeout: -time.Second},
	})
	if err != nil {
		t.Fatal(err)
	}
	disk.mu.Lock()
	expiredErr := disk.ctxErr
	disk.mu.Unlock()
	if !errors.Is(expiredErr, context.DeadlineExceeded) {
		t.Fatalf("negative relative timeout context err: got %v, want %v", expiredErr, context.DeadlineExceeded)
	}
}

func TestStoragePrereleaseMetadataHidden(t *testing.T) {
	disk, _, err := newXLStorageTestSetup(t)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	if err := disk.MakeVol(t.Context(), "bucket"); err != nil {
		t.Fatal(err)
	}
	fi := newFileInfo("object", 2, 2)
	fi.DataDir, fi.ModTime, fi.Erasure.Index = mustGetUUID(), UTCNow(), 1
	fi.Metadata = map[string]string{rollbackIDKey: mustGetUUID(), "user-key": "value"}
	if err := disk.WriteMetadata(t.Context(), "", "bucket", "object", fi); err != nil {
		t.Fatal(err)
	}
	got, err := disk.ReadVersion(t.Context(), "", "bucket", "object", "", ReadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	public := cleanMetadata(got.Metadata)
	if _, ok := public[rollbackIDKey]; ok || public["user-key"] != "value" {
		t.Fatalf("pre-release metadata exposed or user metadata lost: %+v", public)
	}
}
