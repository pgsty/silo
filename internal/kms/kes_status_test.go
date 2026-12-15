// Copyright (c) 2026 PGSTY contributors
// SPDX-License-Identifier: AGPL-3.0-only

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
