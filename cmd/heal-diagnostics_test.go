// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"errors"
	"reflect"
	"testing"

	"github.com/minio/madmin-go/v3"
)

func TestHealBucketDryRunReportsMissingDrives(t *testing.T) {
	z, bucket := consistencyPools(t)
	disk := z.serverPools[1].getHashedSet("key").getDisks()[0]
	if err := disk.DeleteVol(t.Context(), bucket, false); err != nil {
		t.Fatal(err)
	}
	offline := z.serverPools[0].getHashedSet("key").getDisks()[0]
	offlineEndpoint := offline.Endpoint().String()
	globalLocalDrivesMu.Lock()
	globalLocalDrivesMap[offlineEndpoint] = nil
	globalLocalDrivesMu.Unlock()
	t.Cleanup(func() {
		globalLocalDrivesMu.Lock()
		globalLocalDrivesMap[offlineEndpoint] = offline
		globalLocalDrivesMu.Unlock()
	})
	result, err := healBucketLocal(t.Context(), bucket, madmin.HealOpts{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Before.Drives) != result.DiskCount || !reflect.DeepEqual(result.Before.Drives, result.After.Drives) {
		t.Fatalf("missing drive diagnostics: %+v", result)
	}
	states := make(map[string]string)
	for _, drive := range result.Before.Drives {
		states[drive.Endpoint] = drive.State
	}
	if states[disk.Endpoint().String()] != madmin.DriveStateMissing || states[offlineEndpoint] != madmin.DriveStateOffline {
		t.Fatalf("wrong states for missing volume or offline drive: %v", states)
	}
	if _, err := disk.StatVol(t.Context(), bucket); !errors.Is(err, errVolumeNotFound) {
		t.Fatalf("dry run modified the missing volume: %v", err)
	}
}
