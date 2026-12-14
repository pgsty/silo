// Copyright (c) 2015-2022 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

func prepareErasurePools() (ObjectLayer, []string, error) {
	return prepareErasurePoolsWithContext(context.Background())
}

func prepareErasurePoolsWithContext(ctx context.Context) (ObjectLayer, []string, error) {
	nDisks := 32
	fsDirs, err := getRandomDisks(nDisks)
	if err != nil {
		return nil, nil, err
	}

	pools := mustGetPoolEndpoints(0, fsDirs[:16]...)
	pools = append(pools, mustGetPoolEndpoints(1, fsDirs[16:]...)...)

	objLayer, _, err := initObjectLayer(ctx, pools)
	if err != nil {
		removeRoots(fsDirs)
		return nil, nil, err
	}
	return objLayer, fsDirs, nil
}

func TestPoolMetaValidate(t *testing.T) {
	objLayer1, fsDirs, err := prepareErasurePools()
	if err != nil {
		t.Fatal(err)
	}
	defer removeRoots(fsDirs)

	meta := objLayer1.(*erasureServerPools).poolMeta
	pools := objLayer1.(*erasureServerPools).serverPools

	objLayer2, fsDirs, err := prepareErasurePools()
	if err != nil {
		t.Fatalf("Initialization of object layer failed for Erasure setup: %s", err)
	}
	defer removeRoots(fsDirs)

	newPools := objLayer2.(*erasureServerPools).serverPools
	reducedPools := pools[1:]
	orderChangePools := []*erasureSets{
		pools[1],
		pools[0],
	}

	var nmeta1 poolMeta
	nmeta1.Version = poolMetaVersion
	nmeta1.Pools = append(nmeta1.Pools, meta.Pools...)
	for i, pool := range nmeta1.Pools {
		if i == 0 {
			nmeta1.Pools[i] = PoolStatus{
				CmdLine:    pool.CmdLine,
				ID:         i,
				LastUpdate: UTCNow(),
				Decommission: &PoolDecommissionInfo{
					Complete: true,
				},
			}
		}
	}

	var nmeta2 poolMeta
	nmeta2.Version = poolMetaVersion
	nmeta2.Pools = append(nmeta2.Pools, meta.Pools...)
	for i, pool := range nmeta2.Pools {
		if i == 0 {
			nmeta2.Pools[i] = PoolStatus{
				CmdLine:    pool.CmdLine,
				ID:         i,
				LastUpdate: UTCNow(),
				Decommission: &PoolDecommissionInfo{
					Complete: false,
				},
			}
		}
	}

	testCases := []struct {
		meta           poolMeta
		pools          []*erasureSets
		expectedUpdate bool
		expectedErr    bool
		name           string
	}{
		{
			meta:           meta,
			pools:          pools,
			name:           "Correct",
			expectedErr:    false,
			expectedUpdate: false,
		},
		{
			meta:           meta,
			pools:          newPools,
			name:           "Correct-Update",
			expectedErr:    false,
			expectedUpdate: true,
		},
		{
			meta:           meta,
			pools:          reducedPools,
			name:           "Correct-Update",
			expectedErr:    false,
			expectedUpdate: true,
		},
		{
			meta:           meta,
			pools:          orderChangePools,
			name:           "Invalid-Orderchange",
			expectedErr:    false,
			expectedUpdate: true,
		},
		{
			meta:           nmeta1,
			pools:          pools,
			name:           "Invalid-Completed-Pool-Not-Removed",
			expectedErr:    false,
			expectedUpdate: false,
		},
		{
			meta:           nmeta2,
			pools:          pools,
			name:           "Correct-Decom-Pending",
			expectedErr:    false,
			expectedUpdate: false,
		},
		{
			meta:           nmeta2,
			pools:          reducedPools,
			name:           "Invalid-Decom-Pending-Pool-Removal",
			expectedErr:    false,
			expectedUpdate: true,
		},
		{
			meta:           nmeta1,
			pools:          reducedPools,
			name:           "Correct-Decom-Pool-Removed",
			expectedErr:    false,
			expectedUpdate: true,
		},
		{
			meta:           poolMeta{}, // no-pool info available fresh setup.
			pools:          pools,
			name:           "Correct-Fresh-Setup",
			expectedErr:    false,
			expectedUpdate: true,
		},
		{
			meta:           nmeta2,
			pools:          orderChangePools,
			name:           "Invalid-Orderchange-Decom",
			expectedErr:    false,
			expectedUpdate: true,
		},
	}

	t.Parallel()
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			update, err := testCase.meta.validate(testCase.pools)
			if testCase.expectedErr {
				t.Log(err)
			}
			if err != nil && !testCase.expectedErr {
				t.Errorf("Expected success, but found %s", err)
			}
			if err == nil && testCase.expectedErr {
				t.Error("Expected error, but got `nil`")
			}
			if update != testCase.expectedUpdate {
				t.Errorf("Expected %t, got %t", testCase.expectedUpdate, update)
			}
		})
	}
}

func TestPoolMetaDecommissionCancellationIsTerminal(t *testing.T) {
	t.Parallel()

	canceled := poolMeta{Pools: []PoolStatus{{Decommission: &PoolDecommissionInfo{}}}}
	if !canceled.DecommissionCancel(0) {
		t.Fatal("failed to record cancellation")
	}
	if canceled.DecommissionFailed(0) {
		t.Fatal("a canceled decommission was changed to failed")
	}
	if canceled.DecommissionComplete(0) {
		t.Fatal("a canceled decommission was changed to complete")
	}
	if got := canceled.returnResumablePools(); len(got) != 0 {
		t.Fatalf("canceled decommission is resumable: %+v", got)
	}

	failed := poolMeta{Pools: []PoolStatus{{Decommission: &PoolDecommissionInfo{}}}}
	if !failed.DecommissionFailed(0) {
		t.Fatal("failed to record failure")
	}
	if got := failed.returnResumablePools(); len(got) != 1 {
		t.Fatalf("failed decommission is not resumable: %+v", got)
	}
}

func TestStartDecommissionKeepsActivePool(t *testing.T) {
	z, _ := migrationTestPools(t)
	ctx := t.Context()
	wantRefused := func(indices ...int) {
		t.Helper()
		err := z.StartDecommission(ctx, indices...)
		if !errors.Is(err, errDecommissionLastActivePool) {
			t.Fatalf("decommission %v: got %v, want %v", indices, err, errDecommissionLastActivePool)
		}
		if got := toAdminAPIErr(ctx, err); got.HTTPStatusCode != http.StatusBadRequest || got.Code != "XMinioDecommissionNotAllowed" {
			t.Fatalf("unexpected admin error: %+v", got)
		}
		if z.IsSuspended(1) || z.IsDecommissionRunning() {
			t.Fatalf("decommission %v changed pool state on refusal", indices)
		}
	}

	wantRefused(0, 1)
	if z.IsSuspended(0) {
		t.Fatal("first pool was suspended despite refusal of the batch")
	}

	// An existing source may be retried, but cannot serve as a destination.
	if err := z.StartDecommission(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if err := z.DecommissionFailed(ctx, 0); err != nil {
		t.Fatal(err)
	}
	wantRefused(1)
	if err := z.StartDecommission(ctx, 0); err != nil {
		t.Fatalf("retry after failure: %v", err)
	}

	// Persist the cancellation as a worker would before the next start.
	_, cancel := context.WithCancel(ctx)
	defer cancel()
	z.decommissionCancelers[0] = cancel
	if err := z.DecommissionCancel(ctx, 0); err != nil {
		t.Fatal(err)
	}
	wantRefused(1)
	wantRefused(0, 1)
	if err := z.StartDecommission(ctx, 0); err != nil {
		t.Fatalf("restart after cancellation: %v", err)
	}
	if err := z.CompleteDecommission(ctx, 0); err != nil {
		t.Fatal(err)
	}
	wantRefused(1)
}

func TestStartDecommissionUsesPersistedState(t *testing.T) {
	z, _ := migrationTestThreePools(t)
	defer r5Capacity(z)()
	ctx := t.Context()

	// Another node started a drain before this node received its reload.
	// There would still be a destination even if both starts were accepted.
	peer := newPoolMeta(z, poolMeta{})
	if err := peer.Decommission(1, poolSpaceInfo{}); err != nil {
		t.Fatal(err)
	}
	peer.CountItem(1, 42, false)
	if err := peer.save(ctx, z.serverPools); err != nil {
		t.Fatal(err)
	}

	if err := z.StartDecommission(ctx, 0); !errors.Is(err, errDecommissionAlreadyRunning) {
		t.Fatalf("start with active peer: %v", err)
	}
	if z.IsSuspended(0) || !z.IsSuspended(1) || !z.IsDecommissionRunning() {
		t.Fatal("local state does not reflect the active peer")
	}
	for i, pool := range z.serverPools {
		var saved poolMeta
		if err := saved.load(ctx, pool, z.serverPools); err != nil {
			t.Fatal(err)
		}
		if len(saved.Pools) != 3 || saved.IsSuspended(0) || saved.IsSuspended(2) {
			t.Fatalf("pool %d: unexpected snapshot %+v", i, saved.Pools)
		}
		if pd := saved.Pools[1].Decommission; !pd.isRunning() || pd.BytesDone != 42 {
			t.Fatalf("pool %d: changed peer progress %+v", i, pd)
		}
	}
}

func TestStartDecommissionBatch(t *testing.T) {
	z, _ := migrationTestThreePools(t)
	defer r5Capacity(z)()
	ctx := t.Context()

	if err := z.StartDecommission(ctx, 0, 0); !errors.Is(err, errDecommissionAlreadyRunning) {
		t.Fatalf("duplicate source: %v", err)
	}
	if z.IsSuspended(0) {
		t.Fatal("rejected batch suspended a pool")
	}
	if err := z.StartDecommission(ctx, 0, 1); err != nil {
		t.Fatal(err)
	}
	if !z.IsSuspended(0) || !z.IsSuspended(1) || z.IsSuspended(2) {
		t.Fatal("expected two sources and one active destination")
	}

	// An extra start must not replace progress since the last checkpoint.
	z.poolMetaMutex.Lock()
	z.poolMeta.CountItem(0, 17, false)
	z.poolMetaMutex.Unlock()
	if err := z.StartDecommission(ctx, 2); !errors.Is(err, errDecommissionAlreadyRunning) {
		t.Fatalf("start during local batch: %v", err)
	}
	status, err := z.Status(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if status.Decommission.BytesDone != 17 || z.IsSuspended(2) {
		t.Fatal("refused start changed the running batch")
	}
}

func TestDecommissionWithoutRecord(t *testing.T) {
	z, bucket := migrationTestPools(t)
	if z.poolMeta.isBucketDecommissioned(0, bucket) {
		t.Fatal("unexpected bucket progress without a record")
	}
	z.doDecommissionInRoutine(t.Context(), 0)
	if z.IsSuspended(0) {
		t.Fatal("worker created a record during finalization")
	}
}

func TestDecommissionReloadChecksPoolOrder(t *testing.T) {
	z, _ := migrationTestPools(t)
	ctx := t.Context()
	peer := newPoolMeta(z, poolMeta{})
	peer.Pools[0], peer.Pools[1] = peer.Pools[1], peer.Pools[0]
	if err := peer.save(ctx, z.serverPools); err != nil {
		t.Fatal(err)
	}
	if err := z.StartDecommission(ctx, 0); err == nil {
		t.Fatal("accepted pool indices from a different configuration")
	}
	if z.IsSuspended(0) || z.poolMeta.Pools[0].CmdLine != z.serverPools[0].endpoints.CmdLine {
		t.Fatal("mismatched snapshot changed local pool state")
	}
}
