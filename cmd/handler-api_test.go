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

	"github.com/minio/minio/internal/config/api"
	"github.com/minio/minio/internal/config/ilm"
	xhttp "github.com/minio/minio/internal/http"
)

func TestNeedsPreAuthSlot(t *testing.T) {
	const (
		v4      = signV4Algorithm + " Credential=example"
		v2      = "AWS example:signature"
		queryV4 = "?X-Amz-Credential=example"
		queryV2 = "?AWSAccessKeyId=example"
	)
	for _, tc := range []struct {
		name, query, auth, payload string
		want                       bool
	}{
		{"anonymous", "", "", "", true},
		{"bearer", "", "Bearer example", "", true},
		{"STS", "?Action=AssumeRole", "", "", true},
		{"anonymous trailer", "", "", unsignedPayloadTrailer, true},
		{"streaming without header", "", "", streamingContentSHA256, true},
		{"streaming trailer without header", "", "", streamingContentSHA256Trailer, true},
		{"signed header with unsigned trailer", "", v4, unsignedPayloadTrailer, false},
		{"streaming", "", v4, streamingContentSHA256, false},
		{"streaming trailer", "", v4, streamingContentSHA256Trailer, false},
		{"signed V4", "", v4, "", false},
		{"signed V2", "", v2, "", false},
		{"presigned V4", queryV4, "", "", false},
		{"presigned V2", queryV2, "", "", false},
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

	for _, tc := range []struct{ name, query, auth string }{
		{"form", "", ""},
		{"form with V4 header", "", v4},
		{"form with V2 header", "", v2},
		{"form with V4 query", queryV4, ""},
		{"form with V2 query", queryV2, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/bucket"+tc.query, strings.NewReader("form"))
			req.Header.Set(xhttp.ContentType, "multipart/form-data; boundary=example")
			if tc.auth != "" {
				req.Header.Set(xhttp.Authorization, tc.auth)
			}
			if !needsPreAuthSlot(req) {
				t.Fatal("form must use a pre-auth slot")
			}
		})
	}

	if needsPreAuthSlot(httptest.NewRequest(http.MethodPut, "/bucket/object", nil)) {
		t.Error("empty request should not use a pre-auth slot")
	}
	chunked := httptest.NewRequest(http.MethodPut, "/bucket/object", strings.NewReader("data"))
	chunked.ContentLength = -1
	if !needsPreAuthSlot(chunked) {
		t.Error("unknown body length should use a pre-auth slot")
	}
}

func TestMaxClientsPreAuthLimit(t *testing.T) {
	var cfg apiConfig
	serve := cfg.maxClients(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	check := func(req *http.Request, want int) http.Header {
		t.Helper()
		rec := httptest.NewRecorder()
		serve(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s: got status %d, want %d", req.Method, req.URL, rec.Code, want)
		}
		if want == http.StatusTooManyRequests && apiErrorCode(t, rec) != "TooManyRequests" {
			t.Fatalf("unexpected throttle response: %s", rec.Body)
		}
		return rec.Header()
	}
	put := func() *http.Request {
		return httptest.NewRequest(http.MethodPut, "/bucket/object", strings.NewReader("data"))
	}

	if h := check(put(), http.StatusNoContent); h.Get("X-RateLimit-Limit") != "" {
		t.Error("uninitialized pool reported a rate limit")
	}
	cfg.setRequestLimitLocked(4)
	all, preAuth := cfg.getRequestPools()

	// Issue requests inside a form upload so its slots stay occupied without
	// scheduling goroutines or waiting for a timer.
	form := httptest.NewRequest(http.MethodPost, "/bucket", strings.NewReader("form"))
	form.Header.Set(xhttp.ContentType, "multipart/form-data; boundary=example")
	rec := httptest.NewRecorder()
	cfg.maxClients(func(w http.ResponseWriter, _ *http.Request) {
		if len(all) != 1 || len(preAuth) != 1 {
			t.Fatalf("form holds %d shared and %d pre-auth slots", len(all), len(preAuth))
		}
		h := check(put(), http.StatusTooManyRequests)
		if h.Get("X-RateLimit-Limit") != "4" || h.Get("X-RateLimit-Remaining") != "3" {
			t.Fatalf("expected shared pool limits on 429, got %v", h)
		}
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
	cfg.setRequestLimitLocked(1)
	all, preAuth := cfg.getRequestPools()
	req := httptest.NewRequest(http.MethodPut, "/bucket/object", strings.NewReader("data"))
	rec := httptest.NewRecorder()
	cfg.maxClients(func(w http.ResponseWriter, _ *http.Request) {
		if len(all) != 1 || len(preAuth) != 1 {
			t.Fatal("one-slot node must admit an anonymous upload into both pools")
		}
		cfg.mu.Lock()
		cfg.setRequestLimitLocked(8)
		cfg.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}).ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || len(all) != 0 || len(preAuth) != 0 {
		t.Fatalf("status %d, original slots still in use: %d shared, %d pre-auth", rec.Code, len(all), len(preAuth))
	}
	if a, p := cfg.getRequestPools(); cap(a) != 8 || cap(p) != 2 || len(a) != 0 || len(p) != 0 {
		t.Fatal("expected empty replacement pools after the reload")
	}
}

func TestRequestPoolCapacity(t *testing.T) {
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

func TestAPIConfigTransitionWorkers(t *testing.T) {
	prevState, prevILM := globalTransitionState, globalILMConfig.cfg
	defer func() {
		globalTransitionState = prevState
		globalILMConfig.update(prevILM)
	}()
	globalILMConfig.update(ilm.Config{TransitionWorkers: 10, ExpirationWorkers: 100})
	globalTransitionState = newTransitionState(t.Context())

	var cfg apiConfig
	cfg.init(api.Config{RequestsMax: 10, TransitionWorkers: 100}, []int{4}, false)
	globalTransitionState.Init(&erasureServerPools{})

	cfg.init(api.Config{RequestsMax: 20, TransitionWorkers: 100}, []int{4}, false)
	if got := globalTransitionState.numWorkers; got != 10 {
		t.Errorf("requests_max changed: got %d transition workers, want 10", got)
	}
	cfg.init(api.Config{RequestsMax: 20, TransitionWorkers: 50}, []int{4}, false)
	if got := globalTransitionState.numWorkers; got != 50 {
		t.Errorf("transition_workers changed: got %d transition workers, want 50", got)
	}
}
