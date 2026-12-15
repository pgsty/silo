// Copyright (c) 2026 Ruohang Feng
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

package kms

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/minio/kms-go/kes"
	"github.com/minio/madmin-go/v3"
)

func TestKESStatusReflectsKeyStore(t *testing.T) {
	var endpoints []string
	want := make(map[string]madmin.ItemState)
	for _, tc := range []struct {
		body  string
		state madmin.ItemState
	}{
		{`{"keystore_latency":42000000}`, madmin.ItemOnline},
		{`{"keystore_unavailable":true}`, madmin.ItemOffline},
		{`{"keystore_unreachable":true,"keystore_unavailable":true}`, madmin.ItemOffline},
		{`{"keystore_unreachable":true}`, madmin.ItemOffline},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, tc.body)
		}))
		defer srv.Close()
		c := &kesConn{client: &kes.Client{Endpoints: []string{srv.URL}}}
		got, err := c.Status(t.Context())
		if err != nil || got[srv.URL] != tc.state {
			t.Fatalf("single endpoint %s: %v %v", tc.body, got, err)
		}
		endpoints = append(endpoints, srv.URL)
		want[srv.URL] = tc.state
	}
	c := &kesConn{client: &kes.Client{Endpoints: endpoints}}
	got, err := c.Status(t.Context())
	if err != nil || len(got) != len(want) {
		t.Fatalf("multi-endpoint status: %v %v", got, err)
	}
	for url, state := range want {
		if got[url] != state {
			t.Errorf("endpoint %s: got %v, want %v", url, got[url], state)
		}
	}
}
