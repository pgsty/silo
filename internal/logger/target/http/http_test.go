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
	"testing/synctest"
	"time"

	xhttp "github.com/minio/minio/internal/http"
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

func TestWebhookStoredBatchCount(t *testing.T) {
	counts := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		counts <- r.Header.Get(xhttp.WebhookEventPayloadCount)
	}))
	defer srv.Close()
	endpoint, err := xnet.ParseURL(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	target, err := New(Config{Endpoint: endpoint, HTTPTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	queue := store.NewQueueStore[any](t.TempDir(), 1, httpLoggerExtension)
	if err := queue.Open(); err != nil {
		t.Fatal(err)
	}
	if _, err := queue.PutMultiple([]any{"first", "second", "third"}); err != nil {
		t.Fatal(err)
	}
	target.store = queue
	if err := target.SendFromStore(queue.List()[0]); err != nil {
		t.Fatal(err)
	}
	if got := <-counts; got != "3" {
		t.Errorf("payload count %s for a batch of 3 entries", got)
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

func TestWebhookCancelBeforeInit(t *testing.T) {
	h, err := New(Config{Name: "codex-cancel-before-init", QueueSize: 8})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 4 {
		h.logCh <- i
	}
	h.Cancel()
	if got := h.failedMessages.Load(); got != 4 {
		t.Fatalf("counted %d discarded memory messages, want 4", got)
	}
}

func TestWebhookWorkerScaleUpNoDataRace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		time.Sleep(5 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	endpoint, err := xnet.ParseURL(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	target, err := New(Config{
		Name:        "codex-scaleup-race",
		QueueSize:   4,
		BatchSize:   1,
		Endpoint:    endpoint,
		HTTPTimeout: time.Second,
		LogOnceIf:   func(context.Context, error, string, ...any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logChLock.Lock(); delete(logChBuffers, target.Name()); logChLock.Unlock() })
	if err := target.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	for i := range 40 {
		_ = target.Send(t.Context(), i)
		time.Sleep(3 * time.Millisecond)
	}
	target.Cancel()
}

type gatedWebhookTransport chan struct{}

func (g gatedWebhookTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	select {
	case <-g:
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(""))}, nil
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
}

func TestWebhookWorkerScaleDownUsesElapsedTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := make(gatedWebhookTransport)
		endpoint, err := xnet.ParseURL("http://localhost/audit")
		if err != nil {
			t.Fatal(err)
		}
		h, err := New(Config{
			Name: "elapsed", QueueSize: 8, BatchSize: 1, Endpoint: endpoint,
			HTTPTimeout: time.Hour, Transport: gate, LogOnceIf: func(context.Context, error, string, ...any) {},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.Init(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer h.Cancel()
		h.logCh <- 0
		synctest.Wait() // main worker is sending
		for i := range cap(h.logCh) {
			h.logCh <- i
		}
		time.Sleep(12 * time.Millisecond)
		gate <- struct{}{}
		synctest.Wait()
		if h.workers.Load() != 2 || time.Duration(h.lastStarted.Load()) != 12*time.Millisecond {
			t.Fatalf("after scale-up: workers=%d last start=%v", h.workers.Load(), time.Duration(h.lastStarted.Load()))
		}
		// Leave both workers sending their last entry with an empty queue.
		for range 6 {
			gate <- struct{}{}
			synctest.Wait()
		}
		time.Sleep(31 * time.Second)
		close(gate)
		synctest.Wait()
		if n := h.workers.Load(); n != 1 {
			t.Fatalf("after idle interval: %d workers, want only main worker", n)
		}
	})
}
