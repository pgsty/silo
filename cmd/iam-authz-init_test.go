// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/minio/minio/internal/config/policy/opa"
	polplugin "github.com/minio/minio/internal/config/policy/plugin"
)

func TestIAMAuthZPluginConfig(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	t.Setenv(polplugin.EnvPolicyPluginEnableHTTP2, "off")
	t.Setenv(polplugin.EnvPolicyPluginAuthToken, "plugin")
	t.Setenv(opa.EnvIamOpaURL, "")
	t.Setenv(opa.EnvIamOpaAuthToken, "")
	t.Setenv(opa.EnvPolicyOpaAuthToken, "legacy")

	pluginURL, opaURL := server.URL+"/plugin", server.URL+"/opa"
	for _, tt := range []struct {
		name, plugin, opa  string
		ready              bool
		wantURL, wantToken string
	}{
		{"disabled", "", "", true, "", ""},
		{"plugin takes precedence", pluginURL, opaURL, true, pluginURL, "plugin"},
		{"unused legacy config", pluginURL, "invalid url", true, pluginURL, "plugin"},
		{"legacy only", "", opaURL, true, opaURL, "legacy"},
		{"retry plugin", "invalid url", opaURL, false, "", ""},
		{"retry legacy", "", "invalid url", false, "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(polplugin.EnvPolicyPluginURL, tt.plugin)
			t.Setenv(opa.EnvPolicyOpaURL, tt.opa)
			cfg, ready := lookupAuthZPluginConfig(t.Context(), newServerConfig())
			if ready != tt.ready {
				t.Fatalf("ready = %v, want %v", ready, tt.ready)
			}
			if tt.wantURL == "" {
				if cfg.URL != nil {
					t.Fatalf("unexpected plugin URL %v", cfg.URL)
				}
				return
			}
			if cfg.URL == nil || cfg.URL.String() != tt.wantURL {
				t.Fatalf("plugin URL = %v, want %s", cfg.URL, tt.wantURL)
			}
			if cfg.AuthToken != tt.wantToken || cfg.Transport == nil || cfg.CloseRespFn == nil {
				t.Fatal("incomplete plugin settings")
			}
		})
	}
}
