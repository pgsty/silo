// Copyright (c) 2026 Dwin Gharibi
// SPDX-License-Identifier: AGPL-3.0-or-later

package scanner

import (
	"testing"
	"time"

	"github.com/minio/minio/internal/config"
)

func TestLookupConfigPacing(t *testing.T) {
	type pacing struct {
		delay   float64
		maxWait time.Duration
		cycle   time.Duration
	}
	def := pacing{2, time.Second, time.Minute}
	for _, tc := range []struct {
		name string
		kvs  map[string]string
		env  map[string]string
		want pacing
	}{
		{name: "default", want: def},
		{name: "documented delay", kvs: map[string]string{Delay: "30.0"}, want: pacing{30, time.Second, time.Minute}},
		{name: "zero delay", kvs: map[string]string{Delay: "0"}, want: pacing{0, time.Second, time.Minute}},
		{name: "max wait", kvs: map[string]string{MaxWait: "15s"}, want: pacing{2, 15 * time.Second, time.Minute}},
		{name: "cycle", kvs: map[string]string{Cycle: "5m"}, want: pacing{2, time.Second, 5 * time.Minute}},
		{name: "delay and max wait", kvs: map[string]string{Delay: "10", MaxWait: "15s"}, want: pacing{10, 15 * time.Second, time.Minute}},
		{name: "all", kvs: map[string]string{Delay: "10", MaxWait: "15s", Cycle: "2m"}, want: pacing{10, 15 * time.Second, 2 * time.Minute}},
		{name: "environment", env: map[string]string{EnvDelay: "4", EnvMaxWait: "3s", EnvCycle: "7m"}, want: pacing{4, 3 * time.Second, 7 * time.Minute}},
		{name: "legacy environment", env: map[string]string{EnvDelayLegacy: "5", EnvMaxWaitLegacy: "6s"}, want: pacing{5, 6 * time.Second, time.Minute}},
		{name: "environment over stored", kvs: map[string]string{Delay: "10"}, env: map[string]string{EnvDelay: "4"}, want: pacing{4, time.Second, time.Minute}},
		{name: "speed", kvs: map[string]string{Speed: "slow"}, want: pacing{10, 15 * time.Second, time.Minute}},
		{name: "stored speed wins", kvs: map[string]string{Speed: "fast", Delay: "30", MaxWait: "15s", Cycle: "5m"}, want: pacing{1, 100 * time.Millisecond, time.Minute}},
		{name: "environment speed wins", kvs: map[string]string{Delay: "30", MaxWait: "15s"}, env: map[string]string{EnvSpeed: "fastest"}, want: pacing{0, 0, time.Second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := lookupForTest(t, tc.kvs, tc.env)
			if err != nil {
				t.Fatal(err)
			}
			if got := (pacing{cfg.Delay, cfg.MaxWait, cfg.Cycle}); got != tc.want {
				t.Fatalf("got %+v, expected %+v", got, tc.want)
			}
			if cfg.ExcessVersions != 100 || cfg.ExcessFolders != 50000 || cfg.IdleMode != 0 {
				t.Fatalf("unrelated settings changed: %+v", cfg)
			}
		})
	}

	for _, kvs := range []map[string]string{
		{Delay: "abc"},
		{MaxWait: "15"},
		{Cycle: "often"},
		{Speed: "warp"},
	} {
		if cfg, err := lookupForTest(t, kvs, nil); err == nil {
			t.Fatalf("%v accepted as %+v", kvs, cfg)
		}
	}
}

func lookupForTest(t *testing.T, stored, environ map[string]string) (Config, error) {
	t.Helper()
	for _, name := range []string{EnvSpeed, EnvIdleSpeed, EnvExcessVersions, EnvExcessFolders, EnvDelay, EnvCycle, EnvDelayLegacy, EnvMaxWait, EnvMaxWaitLegacy} {
		t.Setenv(name, environ[name])
	}
	kvs := append(config.KVS{}, DefaultKVS...)
	for k, v := range stored {
		kvs.Set(k, v)
	}
	return LookupConfig(kvs)
}
