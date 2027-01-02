// Copyright (c) 2026 Dwin Gharibi
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/cachevalue"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

func gatherMetricsGroupForTest(t *testing.T, mg *MetricsGroup, c *metricsCache) []*dto.MetricFamily {
	t.Helper()
	mg.SetCache(c)
	reg := prometheus.NewRegistry()
	reg.MustRegister(mg)
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	return families
}

func TestErasureSetHealthMetricsReportZero(t *testing.T) {
	type values map[string]float64
	all := []MetricDescriptor{
		erasureSetOverallWriteQuorumMD, erasureSetOverallHealthMD, erasureSetReadQuorumMD, erasureSetWriteQuorumMD,
		erasureSetOnlineDrivesCountMD, erasureSetHealingDrivesCountMD, erasureSetHealthMD, erasureSetReadToleranceMD,
		erasureSetWriteToleranceMD, erasureSetReadHealthMD, erasureSetWriteHealthMD,
	}
	for _, tc := range []struct {
		name    string
		online  int
		healing int
		want    values
	}{
		{"all offline", 0, 0, values{"overall_health": 0, "health": 0, "read_health": 0, "write_health": 0, "read_tolerance": -2, "write_tolerance": -3, "online_drives_count": 0}},
		{"all drives online", 4, 0, values{"overall_health": 1, "health": 1, "read_health": 1, "write_health": 1, "read_tolerance": 2, "write_tolerance": 1, "online_drives_count": 4}},
		{"no tolerance left", 3, 0, values{"overall_health": 1, "health": 1, "read_health": 1, "write_health": 1, "read_tolerance": 1, "write_tolerance": 0, "online_drives_count": 3}},
		{"write quorum lost", 2, 0, values{"overall_health": 0, "health": 0, "read_health": 1, "write_health": 0, "read_tolerance": 0, "write_tolerance": -1, "online_drives_count": 2}},
		{"read quorum lost", 1, 0, values{"overall_health": 0, "health": 0, "read_health": 0, "write_health": 0, "read_tolerance": -1, "write_tolerance": -2, "online_drives_count": 1}},
		{"write quorum lost while healing", 2, 1, values{"overall_health": 0, "health": 0, "read_health": 1, "write_health": 0, "read_tolerance": 0, "write_tolerance": -1, "online_drives_count": 2, "healing_drives_count": 1}},
		{"at write quorum while healing", 3, 1, values{"overall_health": 1, "health": 1, "read_health": 1, "write_health": 1, "read_tolerance": 1, "write_tolerance": 0, "online_drives_count": 3, "healing_drives_count": 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &metricsCache{esetHealthResult: cachevalue.NewFromFunc(time.Hour, cachevalue.Opts{},
				func(context.Context) (r HealthResult, err error) {
					r = HealthResult{Healthy: tc.online >= 3, WriteQuorum: 3, ReadQuorum: 2}
					r.ESHealth = append(r.ESHealth, struct {
						Maintenance                  bool
						PoolID, SetID                int
						Healthy                      bool
						HealthyRead                  bool
						HealthyDrives, HealingDrives int
						ReadQuorum, WriteQuorum      int
					}{Healthy: tc.online >= 3, HealthyRead: tc.online >= 2, HealthyDrives: tc.online, HealingDrives: tc.healing, ReadQuorum: 2, WriteQuorum: 3})
					return r, nil
				})}
			got := values{}
			for _, mf := range gatherMetricsGroupForTest(t, NewMetricsGroup(clusterErasureSetCollectorPath, all, loadClusterErasureSetMetrics), c) {
				if len(mf.Metric) != 1 {
					t.Fatalf("%s has %d series", mf.GetName(), len(mf.Metric))
				}
				_, name, ok := strings.Cut(mf.GetName(), "_erasure_set_")
				if !ok {
					t.Fatalf("unexpected metric %s", mf.GetName())
				}
				got[name] = mf.Metric[0].GetGauge().GetValue()
			}
			tc.want["overall_write_quorum"], tc.want["read_quorum"], tc.want["write_quorum"] = 3, 2, 3
			if !maps.Equal(got, tc.want) {
				t.Fatalf("got %v, expected %v", got, tc.want)
			}
		})
	}

	t.Run("health not known yet", func(t *testing.T) {
		c := &metricsCache{esetHealthResult: cachevalue.NewFromFunc(time.Hour, cachevalue.Opts{},
			func(context.Context) (r HealthResult, err error) { return r, nil })}
		if got := gatherMetricsGroupForTest(t, NewMetricsGroup(clusterErasureSetCollectorPath, all, loadClusterErasureSetMetrics), c); len(got) != 0 {
			t.Fatalf("reported %v before the health is known", got)
		}
	})
}

func TestDriveHealthMetricReportsOffline(t *testing.T) {
	c := &metricsCache{driveMetrics: cachevalue.NewFromFunc(time.Hour, cachevalue.Opts{},
		func(context.Context) (storageMetrics, error) {
			return storageMetrics{storageInfo: madmin.StorageInfo{Disks: []madmin.Disk{
				{DrivePath: "/d0", DiskIndex: 0, State: madmin.DriveStateOk, TotalSpace: 10, UsedSpace: 4},
				{DrivePath: "/d1", DiskIndex: 1, State: madmin.DriveStateOk, Healing: true},
				{DrivePath: "/d2", DiskIndex: 2, State: madmin.DriveStateOffline},
				{DiskIndex: 3, State: madmin.DriveStateOffline},
			}}}, nil
		})}
	descriptors := []MetricDescriptor{
		driveUsedBytesMD, driveFreeBytesMD, driveTotalBytesMD, driveUsedInodesMD, driveFreeInodesMD, driveTotalInodesMD,
		driveHealthMD, driveOfflineCountMD, driveOnlineCountMD, driveCountMD,
	}
	got := map[string]map[string]float64{}
	for _, mf := range gatherMetricsGroupForTest(t, NewMetricsGroup(systemDriveCollectorPath, descriptors, loadDriveMetrics), c) {
		series := map[string]float64{}
		for _, metric := range mf.Metric {
			for _, label := range metric.Label {
				if label.GetName() == driveIndexL {
					series[label.GetValue()] = metric.GetGauge().GetValue()
				}
			}
		}
		got[strings.TrimPrefix(mf.GetName(), "minio_")] = series
	}
	if want := map[string]float64{"0": 1, "1": 2, "2": 0, "3": 0}; !maps.Equal(got["system_drive_health"], want) {
		t.Fatalf("drive health %v, expected %v", got["system_drive_health"], want)
	}
	if want := map[string]float64{"0": 4}; !maps.Equal(got["system_drive_used_bytes"], want) {
		t.Fatalf("used bytes %v, expected %v", got["system_drive_used_bytes"], want)
	}
}

type drivesObjectLayer struct {
	ObjectLayer
	drives []madmin.Disk
}

func (l drivesObjectLayer) LocalStorageInfo(context.Context, bool) StorageInfo {
	return StorageInfo{Disks: l.drives}
}

func TestDriveIOStatMetricsWithURLEndpoint(t *testing.T) {
	drives := []madmin.Disk{{Endpoint: "http://127.0.0.1:9000/d0", DrivePath: "/d0", State: madmin.DriveStateOk}}
	previous := newObjectLayerFn()
	setObjectLayer(drivesObjectLayer{drives: drives})
	defer setObjectLayer(previous)

	c := &metricsCache{driveMetrics: cachevalue.NewFromFunc(time.Hour, cachevalue.Opts{},
		func(context.Context) (storageMetrics, error) {
			ioStats := map[string]driveIOStatMetrics{}
			for d := range getCurrentDriveIOStats() {
				ioStats[d] = driveIOStatMetrics{writesPerSec: 5}
			}
			return storageMetrics{storageInfo: StorageInfo{Disks: drives}, ioStats: ioStats}, nil
		})}
	descriptors := []MetricDescriptor{
		driveUsedBytesMD, driveFreeBytesMD, driveTotalBytesMD, driveUsedInodesMD, driveFreeInodesMD, driveTotalInodesMD,
		driveHealthMD, driveOfflineCountMD, driveOnlineCountMD, driveCountMD,
		driveReadsPerSecMD, driveReadsKBPerSecMD, driveReadsAwaitMD,
		driveWritesPerSecMD, driveWritesKBPerSecMD, driveWritesAwaitMD, drivePercUtilMD,
	}
	for _, mf := range gatherMetricsGroupForTest(t, NewMetricsGroup(systemDriveCollectorPath, descriptors, loadDriveMetrics), c) {
		if strings.HasSuffix(mf.GetName(), driveWritesPerSec) {
			return
		}
	}
	t.Error("no I/O statistics for a drive with a URL endpoint")
}

func TestMetricValuesSetOmitsZero(t *testing.T) {
	m := newMetricValues(map[MetricName]MetricDescriptor{
		"plain": NewGaugeMD("plain", ""),
		"state": NewGaugeMD("state", ""),
	})
	for _, v := range []float64{0, -1, 3} {
		m.Set("plain", v)
		m.setState("state", v)
	}
	if got := len(m.values["plain"]); got != 1 {
		t.Fatalf("Set kept %d values, expected 1", got)
	}
	if got := len(m.values["state"]); got != 3 {
		t.Fatalf("setState kept %d values, expected 3", got)
	}
}

func TestDriveDiffStatsWithoutCounters(t *testing.T) {
	counters := madmin.DiskIOStats{ReadIOs: 500, WriteIOs: 700, TotalTicks: 900}
	offline := madmin.DiskIOStats{}
	if got := getDiffStats(counters, offline); got != offline {
		t.Errorf("drive went offline: %+v", got)
	}
	if got := getDiffStats(offline, counters); got != offline {
		t.Errorf("drive came back: %+v", got)
	}
}
