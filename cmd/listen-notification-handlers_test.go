// Copyright (c) 2026 PGSTY
//
// This file is part of PGSTY SILO
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package cmd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"testing/synctest"
	"time"

	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/event"
	"github.com/minio/minio/internal/grid"
	"github.com/minio/minio/internal/pubsub"
)

func TestMirrorListenPeerBarrier(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if !waitForListenPeers(ctx, nil, 0) {
			t.Fatal("standalone server waited for peers")
		}
		ready := make(chan struct{}, 2)
		done := make(chan bool, 1)
		go func() { done <- waitForListenPeers(ctx, ready, 2) }()
		ready <- struct{}{}
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("returned before the second peer subscribed")
		default:
		}
		ready <- struct{}{}
		if !<-done {
			t.Fatal("ready peers rejected")
		}
		if waitForListenPeers(ctx, ready, 1) {
			t.Fatal("silent peer accepted")
		}
		cancel()
		if waitForListenPeers(ctx, ready, 1) || waitForListenPeers(ctx, nil, 0) {
			t.Fatal("canceled listener accepted")
		}
	})
}

func TestMirrorListenPeerAck(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	values := grid.NewURLValuesWith(url.Values{peerRESTListenEvents: {"s3:ObjectCreated:*"}, peerRESTListenReady: {mirrorListenReady}})
	out := make(chan *grid.Bytes)
	done := make(chan *grid.RemoteErr, 1)
	go func() { done <- (&peerRESTServer{}).ListenHandler(ctx, values, out) }()
	select {
	case frame := <-out:
		defer frame.Recycle()
		if string(*frame) != peerListenHeartbeat || globalHTTPListen.NumSubscribers(pubsub.MaskFromMaskable(event.ObjectCreatedPut)) == 0 {
			t.Fatal("expected an empty heartbeat after the local subscription")
		}
	case err := <-done:
		t.Fatalf("peer stopped before ready: %v", err)
	case <-ctx.Done():
		t.Fatal("peer did not acknowledge")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("peer did not stop")
	}
}

// Stop on the first flush. Without an opt-in, an idle stream only
// flushes on its first regular tick.
type listenRecorder struct {
	*httptest.ResponseRecorder
	cancel context.CancelFunc
}

func (w listenRecorder) Flush() {
	w.ResponseRecorder.Flush()
	w.cancel()
}

func TestAPIMirrorListenReady(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIMirrorListenReady})
}

func testAPIMirrorListenReady(_ ObjectLayer, instanceType, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
	for _, tc := range []struct {
		name, hint, params string
		status             int
	}{
		{"ready", mirrorListenReady, "ping=30", 200},
		{"rescan", mirrorListenReady, "ping=30", 200},
		{"rescan-only", "", "ping=1", 200},
		{"ordinary", "", "listen-ready=ready-v1&ping=1", 200},
		{"invalid", mirrorListenReady, "ping=0", 400},
		{"denied", mirrorListenReady, "ping=30", 403},
	} {
		t.Run(instanceType+"/"+tc.name, func(t *testing.T) {
			u := getListenNotificationURL("", bucket, nil, nil, []string{"s3:ObjectCreated:*"}) + "&" + tc.params
			user := cred
			if tc.name == "denied" {
				user = auth.Credentials{}
			}
			req, err := newTestSignedRequestV4(http.MethodGet, u, 0, nil, user.AccessKey, user.SecretKey, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.hint != "" {
				req.Header.Set(mirrorListenHeader, tc.hint)
			}
			if tc.name == "rescan" || tc.name == "rescan-only" {
				req.Header.Set(mirrorRescanHeader, mirrorRescanPeer)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			rec := listenRecorder{httptest.NewRecorder(), cancel}
			router.ServeHTTP(rec, req.WithContext(ctx))
			if rec.Code != tc.status {
				t.Fatalf("status %d want %d", rec.Code, tc.status)
			}
			want := ""
			if got := rec.Header().Get(mirrorRescanHeader); (got == mirrorRescanPeer) != (tc.name == "rescan") {
				t.Fatalf("rescan response %q", got)
			}
			if tc.name == "ready" || tc.name == "rescan" {
				want = mirrorListenReady
			}
			if got := rec.Header().Get(mirrorListenHeader); got != want {
				t.Fatalf("readiness %q want %q", got, want)
			}
			if tc.status == http.StatusOK && (!rec.Flushed || rec.Body.String() != peerListenHeartbeat) {
				t.Fatalf("unexpected heartbeat %q", rec.Body.String())
			}
		})
	}
}

func TestMirrorListenPeerLoss(t *testing.T) {
	for _, rescan := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var end context.CancelFunc
			if rescan {
				end = cancel
			}
			ready := make(chan struct{}, 2)
			calls := 0
			listenOnPeer(ctx, ready, end, func(ack func()) {
				calls++
				switch calls {
				case 1:
					// A failed initial dial has no established stream.
				case 2:
					ack()
					ack()
				case 3:
					ack()
					cancel()
				default:
					t.Fatal("listener continued after cancellation")
				}
			})
			if ctx.Err() == nil || len(ready) != 1 || (rescan && calls != 2) || (!rescan && calls != 3) {
				t.Fatalf("rescan=%t context=%v acknowledgments=%d attempts=%d", rescan, ctx.Err(), len(ready), calls)
			}
		})
	}
}
