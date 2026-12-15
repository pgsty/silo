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
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/kms-go/kes"
)

// A node that just recovered can still be in the SDK's backoff window
// when the next KES node goes down for maintenance.
func TestKESAlternatingOutage(t *testing.T) {
	var recovering atomic.Int32
	var servers [2]*httptest.Server
	for i := range servers {
		servers[i] = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/version":
				if recovering.CompareAndSwap(0, int32(i+1)) {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				_, _ = io.WriteString(w, `{"version":"test"}`)
			case "/v1/key/decrypt/key":
				_, _ = io.WriteString(w, `{"plaintext":"b2s="}`)
			default:
				t.Errorf("unexpected path %s", r.URL.Path)
				w.WriteHeader(http.StatusBadRequest)
			}
		}))
		defer servers[i].Close()
	}
	c := &kesConn{client: &kes.Client{Endpoints: []string{servers[0].URL, servers[1].URL}}}
	if v, err := c.Version(t.Context()); err != nil || v != "test" {
		t.Fatalf("initial failover: %q %v", v, err)
	}
	servers[2-recovering.Load()].Close()
	got, err := c.Decrypt(t.Context(), &DecryptRequest{Name: "key", Ciphertext: []byte("ciphertext")})
	if err != nil || string(got) != "ok" {
		t.Fatalf("decrypt after failover: %q %v", got, err)
	}
}

func TestKESCryptoRetryBounds(t *testing.T) {
	connErr := &kes.ConnError{Host: "kes-a", Err: io.EOF}
	for _, tc := range []struct {
		name      string
		endpoints int
		err       error
		cancel    bool
		calls     int
	}{
		{"success", 2, nil, false, 1},
		{"single", 1, connErr, false, 1},
		{"permission", 2, kes.ErrNotAllowed, false, 1},
		{"invalid ciphertext", 2, kes.ErrDecrypt, false, 1},
		{"canceled", 2, connErr, true, 1},
		{"network", 2, connErr, false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			c := &kesConn{client: &kes.Client{Endpoints: make([]string, tc.endpoints)}}
			calls := 0
			_, err := kesCrypto(ctx, c, func(attempt context.Context) (int, error) {
				calls++
				if calls == 2 {
					if d, ok := attempt.Deadline(); !ok || time.Until(d) > 5*time.Second {
						t.Error("retry has no bounded deadline")
					}
				}
				if tc.cancel {
					cancel()
				}
				return 0, tc.err
			})
			if calls != tc.calls || !errors.Is(err, tc.err) {
				t.Fatalf("got %d calls, %v, want %d calls, %v", calls, err, tc.calls, tc.err)
			}
		})
	}
}

func TestKESMACFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "backend unavailable", http.StatusInternalServerError)
	}))
	defer srv.Close()
	c := &kesConn{client: &kes.Client{Endpoints: []string{srv.URL}}}
	req := &MACRequest{Name: "key", Message: []byte("data")}
	if _, err := c.MAC(t.Context(), req); err == nil {
		t.Error("expected a failed MAC operation to return an error")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.MAC(ctx, req); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled MAC: got %v", err)
	}
}
