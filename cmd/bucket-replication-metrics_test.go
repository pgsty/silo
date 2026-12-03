// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"testing"

	"github.com/minio/minio/internal/once"
	"github.com/rcrowley/go-metrics"
)

func TestReplicationProxyStatsSnapshots(t *testing.T) {
	stats := ReplicationStats{pCache: newProxyStatsCache()}
	const updates = 100
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range updates {
			stats.incProxy("first", getObjectAPI, false)
			stats.incProxy("second", headObjectAPI, true)
		}
	}()

	for range updates {
		// The site snapshot can fall between the two updates of one iteration.
		site := stats.pCache.getSiteStats()
		if site.GetTotal != site.HeadFailedTotal && site.GetTotal != site.HeadFailedTotal+1 {
			t.Errorf("inconsistent site snapshot: %+v", site)
			break
		}
	}
	<-done
	if got, want := stats.getProxyStats("first"), (ProxyMetric{GetTotal: updates}); got != want {
		t.Errorf("first bucket: got %+v, want %+v", got, want)
	}
	if got, want := stats.getProxyStats("second"), (ProxyMetric{HeadFailedTotal: updates}); got != want {
		t.Errorf("second bucket: got %+v, want %+v", got, want)
	}
	if got, want := stats.pCache.getSiteStats(), (ProxyMetric{GetTotal: updates, HeadFailedTotal: updates}); got != want {
		t.Errorf("site: got %+v, want %+v", got, want)
	}
}

func TestReplicationWorkerMetricsWithoutPool(t *testing.T) {
	previous := globalReplicationPool
	t.Cleanup(func() { globalReplicationPool = previous })

	globalReplicationPool = once.NewSingleton[ReplicationPool]()
	globalReplicationPool.Set(&ReplicationPool{activeWorkers: 8})
	stat := newActiveWorkerStat(metrics.NewRegistry())
	stat.update()
	if got := stat.get(); got.Curr != 8 || got.Avg != 8 || got.Max != 8 {
		t.Fatalf("active pool metrics = %+v, want current/average/maximum 8", got)
	}

	// A collector may still run after replication has been disabled.
	globalReplicationPool = once.NewSingleton[ReplicationPool]()
	globalReplicationPool.Set(nil)
	stat.update()
	if got := stat.get(); got.Curr != 0 || got.Avg != 4 || got.Max != 8 {
		t.Fatalf("disabled pool metrics = %+v, want current 0, average 4, maximum 8", got)
	}
}
