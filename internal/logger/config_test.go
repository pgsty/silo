// Copyright (c) 2027 Dwin Gharibi
// SPDX-License-Identifier: AGPL-3.0-or-later

package logger

import (
	"reflect"
	"testing"

	"github.com/minio/minio/internal/config"
	"github.com/minio/minio/internal/logger/target/http"
)

func TestLegacyWebhookEndpoint(t *testing.T) {
	const url = "http://localhost:8080/logs"

	for _, tc := range []struct {
		subSys, legacy, enable, endpoint string
		targets                          func(Config) map[string]http.Config
	}{
		{
			config.LoggerWebhookSubSys, legacyEnvLoggerHTTPEndpoint, EnvLoggerWebhookEnable, EnvLoggerWebhookEndpoint,
			func(cfg Config) map[string]http.Config { return cfg.HTTP },
		},
		{
			config.AuditWebhookSubSys, legacyEnvAuditLoggerHTTPEndpoint, EnvAuditWebhookEnable, EnvAuditWebhookEndpoint,
			func(cfg Config) map[string]http.Config { return cfg.AuditWebhook },
		},
	} {
		for _, target := range []string{"", "_second"} {
			t.Run(tc.legacy+target, func(t *testing.T) {
				lookup := func() map[string]http.Config {
					t.Helper()
					cfg, err := LookupConfigForSubSys(t.Context(), config.Config{}, tc.subSys)
					if err != nil {
						t.Fatal(err)
					}
					if len(tc.targets(cfg)) != 1 {
						t.Fatalf("got targets %+v, want one", tc.targets(cfg))
					}
					return tc.targets(cfg)
				}

				t.Setenv(tc.enable+target, config.EnableOn)
				t.Setenv(tc.endpoint+target, url)
				want := lookup()

				t.Setenv(tc.enable+target, config.EnableOff)
				t.Setenv(tc.legacy+target, url)
				if got := lookup(); !reflect.DeepEqual(got, want) {
					t.Errorf("got %+v, want the same target as from %s: %+v", got, tc.endpoint+target, want)
				}
			})
		}
	}
}
