// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package http

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/minio/minio/internal/store"
	xnet "github.com/pgsty/silo-pkg/v3/net"
)

type cancelTestTransport struct{ entered chan struct{} }

func (r cancelTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	close(r.entered)
	<-req.Context().Done()
	return nil, req.Context().Err()
}

func TestWebhookGrownQueueCancel(t *testing.T) {
	endpoint, err := xnet.ParseURL("http://localhost:1/audit")
	if err != nil {
		t.Fatal(err)
	}
	old, err := New(Config{Name: "codex-growth", QueueSize: 1, BatchSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	next, err := New(Config{Name: "codex-growth", QueueSize: 100, BatchSize: 1, Endpoint: endpoint, HTTPTimeout: time.Minute, Transport: cancelTestTransport{entered}, LogOnceIf: func(context.Context, error, string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	CreateOrAdjustGlobalBuffer(old, next)
	buffer := logChBuffers[next.Name()]
	t.Cleanup(func() { logChLock.Lock(); delete(logChBuffers, next.Name()); logChLock.Unlock() })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	next.storeCtxCancel = cancel
	next.logCh <- "first"
	next.startQueueProcessor(ctx, true)
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("transport did not start")
	}
	for i := 0; i < 100; i++ {
		next.logCh <- i
	}
	done := make(chan struct{})
	go func() { next.Cancel(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		// Unblock an unfixed worker before failing the test.
		go func() {
			for {
				select {
				case <-done:
					return
				case <-buffer:
				}
			}
		}()
		t.Fatal("Cancel blocked on a full migration buffer")
	}
	if next.failedMessages.Load() == 0 {
		t.Fatal("dropped memory messages were not counted")
	}
}

func TestWebhookCancelledBatchCountedOnce(t *testing.T) {
	endpoint, err := xnet.ParseURL("http://localhost:1/audit")
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	next, err := New(Config{
		Name:        "codex-cancel-count",
		QueueSize:   1,
		BatchSize:   1,
		Endpoint:    endpoint,
		HTTPTimeout: time.Minute,
		Transport:   cancelTestTransport{entered},
		LogOnceIf:   func(context.Context, error, string, ...any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	next.storeCtxCancel = cancel
	next.logCh <- "one"
	next.startQueueProcessor(ctx, true)
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("transport did not start")
	}
	next.Cancel()
	if got := next.failedMessages.Load(); got != 1 {
		t.Fatalf("canceled batch counted %d failures, want 1", got)
	}
}

func TestWebhookConcurrentCancelWithoutWorker(t *testing.T) {
	h, err := New(Config{Name: "codex-unstarted", QueueSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	_, cancel := context.WithCancel(t.Context())
	h.storeCtxCancel = cancel
	for i := range 10 {
		h.logCh <- i
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(h.Cancel)
	}
	wg.Wait()
	if got := h.failedMessages.Load(); got != 10 {
		t.Fatalf("counted %d discarded memory messages, want 10", got)
	}
}

func TestWebhookDiskQueueSurvivesCancel(t *testing.T) {
	delivered := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		delivered <- string(body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	endpoint, err := xnet.ParseURL(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Name: "codex-durable", QueueDir: t.TempDir(), QueueSize: 10, BatchSize: 1, Endpoint: endpoint, HTTPTimeout: time.Second}
	old, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	q := store.NewQueueStore[any](filepath.Join(cfg.QueueDir, old.Name()), uint64(cfg.QueueSize), httpLoggerExtension)
	if err := q.Open(); err != nil {
		t.Fatal(err)
	}
	key, err := q.PutMultiple([]any{"durable-message"})
	if err != nil {
		t.Fatal(err)
	}
	old.store = q
	_, cancel := context.WithCancel(t.Context())
	old.storeCtxCancel = cancel
	old.Cancel()
	if old.failedMessages.Load() != 0 {
		t.Fatal("persisted entries counted as discarded")
	}
	// A replacement reopens the same directory and uses the real replay path.
	next, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	reopened := store.NewQueueStore[any](filepath.Join(cfg.QueueDir, next.Name()), uint64(cfg.QueueSize), httpLoggerExtension)
	if err := reopened.Open(); err != nil {
		t.Fatal(err)
	}
	next.store = reopened
	if err := next.SendFromStore(key); err != nil {
		t.Fatal(err)
	}
	select {
	case body := <-delivered:
		if !strings.Contains(body, "durable-message") {
			t.Fatalf("wrong replay payload: %s", body)
		}
	case <-time.After(time.Second):
		t.Fatal("durable message not replayed")
	}
	if _, err := reopened.GetRaw(key); err == nil {
		t.Fatal("acknowledged entry remains in queue")
	}
}

func TestWebhookImmediateShutdown(t *testing.T) {
	for range 100 {
		target, err := New(Config{Name: "immediate-shutdown", QueueSize: 4, BatchSize: 2})
		if err != nil {
			t.Fatal(err)
		}
		if err := target.Init(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := target.Send(t.Context(), "line"); err != nil {
			t.Fatal(err)
		}
		target.Cancel()
	}
}
