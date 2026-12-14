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
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	xhttp "github.com/minio/minio/internal/http"
)

func TestNeedsPreAuthSlot(t *testing.T) {
	const v4 = signV4Algorithm + " Credential=example"
	for _, tc := range []struct {
		name, query, auth, payload string
		want                       bool
	}{
		{"anonymous", "", "", "", true},
		{"bearer", "", "Bearer example", "", true},
		{"STS", "?Action=AssumeRole", "", "", true},
		{"anonymous trailer", "", "", unsignedPayloadTrailer, true},
		{"signed header with unsigned trailer", "", v4, unsignedPayloadTrailer, false},
		{"streaming", "", v4, streamingContentSHA256, false},
		{"streaming trailer", "", v4, streamingContentSHA256Trailer, false},
		{"signed V4", "", v4, "", false},
		{"signed V2", "", "AWS example:signature", "", false},
		{"presigned V4", "?X-Amz-Credential=example", "", "", false},
		{"presigned V2", "?AWSAccessKeyId=example", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, "/bucket/object"+tc.query, strings.NewReader("data"))
			if tc.auth != "" {
				req.Header.Set(xhttp.Authorization, tc.auth)
			}
			if tc.payload != "" {
				req.Header.Set(xhttp.AmzContentSha256, tc.payload)
			}
			if got := needsPreAuthSlot(req); got != tc.want {
				t.Fatalf("needsPreAuthSlot = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestMaxClientsPreAuthLimit(t *testing.T) {
	var cfg apiConfig
	cfg.setRequestLimitLocked(4)
	all, preAuth := cfg.getRequestPools()
	serve := cfg.maxClients(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	check := func(req *http.Request, want int) {
		t.Helper()
		rec := httptest.NewRecorder()
		serve(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s: got status %d, want %d", req.Method, req.URL, rec.Code, want)
		}
		if want == http.StatusTooManyRequests && apiErrorCode(t, rec) != "TooManyRequests" {
			t.Fatalf("unexpected throttle response: %s", rec.Body)
		}
	}
	put := func() *http.Request {
		return httptest.NewRequest(http.MethodPut, "/bucket/object", strings.NewReader("data"))
	}

	// Issue requests inside a form upload so its slots stay occupied without
	// scheduling goroutines or waiting for a timer.
	form := httptest.NewRequest(http.MethodPost, "/bucket", strings.NewReader("form"))
	form.Header.Set(xhttp.ContentType, "multipart/form-data; boundary=example")
	rec := httptest.NewRecorder()
	cfg.maxClients(func(w http.ResponseWriter, _ *http.Request) {
		if len(all) != 1 || len(preAuth) != 1 {
			t.Fatalf("form holds %d shared and %d pre-auth slots", len(all), len(preAuth))
		}
		check(put(), http.StatusTooManyRequests)
		chunked := put()
		chunked.ContentLength = -1
		check(chunked, http.StatusTooManyRequests)
		signed := put()
		signed.Header.Set(xhttp.Authorization, signV4Algorithm+" Credential=example")
		check(signed, http.StatusNoContent)
		check(httptest.NewRequest(http.MethodGet, "/bucket/object", nil), http.StatusNoContent)
		w.WriteHeader(http.StatusNoContent)
	}).ServeHTTP(rec, form)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("form upload: got status %d", rec.Code)
	}

	check(put(), http.StatusNoContent)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	check(put().WithContext(ctx), 499)
	if len(all) != 0 || len(preAuth) != 0 {
		t.Fatalf("after cancellation: %d shared and %d pre-auth slots in use", len(all), len(preAuth))
	}
	for range cap(all) {
		all <- struct{}{}
	}
	check(put(), http.StatusTooManyRequests)
	if len(preAuth) != 0 {
		t.Fatal("pre-auth slot was not released")
	}
}

func TestRequestPoolReload(t *testing.T) {
	var cfg apiConfig
	for _, tc := range []struct{ limit, share int }{{1, 1}, {3, 1}, {8, 2}, {11, 2}} {
		cfg.setRequestLimitLocked(tc.limit)
		all, preAuth := cfg.getRequestPools()
		if cap(all) != tc.limit || cap(preAuth) != tc.share {
			t.Fatalf("limit %d: got capacities %d and %d, want %d and %d", tc.limit, cap(all), cap(preAuth), tc.limit, tc.share)
		}
		cfg.setRequestLimitLocked(tc.limit)
		if a, p := cfg.getRequestPools(); a != all || p != preAuth {
			t.Fatal("unchanged limit replaced request pools")
		}
	}
}
