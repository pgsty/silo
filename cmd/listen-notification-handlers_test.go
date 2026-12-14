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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"testing/synctest"
	"time"

	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/event"
	"github.com/minio/minio/internal/grid"
	"github.com/minio/minio/internal/logger"
	"github.com/minio/minio/internal/pubsub"
)

func TestListenNotificationBuffers(t *testing.T) {
	const perHost = 256
	if got := cap(newListenEventChannel()); got != perHost {
		t.Errorf("event buffer capacity = %d, want %d", got, perHost)
	}
	for _, hosts := range []int{1, 4} {
		if got, want := cap(newListenMergeChannel(hosts)), perHost*hosts; got != want {
			t.Errorf("merge buffer capacity for %d hosts = %d, want %d", hosts, got, want)
		}
	}
}

func TestListenNotificationBucketPolicy(t *testing.T) {
	ctx, iam, _ := prepareIAMRevisionFixture(t)
	cred := createTestPolicyUser(t, `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":"s3:ListenNotification","NotResource":"arn:aws:s3:::backups"},
		{"Effect":"Deny","Action":"s3:ListenNotification","Resource":"arn:aws:s3:::archive"}
	]}`)
	info := &logger.ReqInfo{Cred: cred}
	ctx = logger.SetReqInfo(ctx, info)
	req := httptest.NewRequest(http.MethodGet, "/", nil)

	frame := func(buckets ...string) []byte {
		t.Helper()
		records := make([]event.Event, len(buckets))
		for i, bucket := range buckets {
			records[i].EventName = event.ObjectCreatedPut
			records[i].S3.Bucket.Name = bucket
		}
		data, err := json.Marshal(struct{ Records []event.Event }{records})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	for _, tc := range []struct {
		name string
		data []byte
		want bool
	}{
		{"allowed", frame("photos"), true},
		{"denied", frame("archive"), false},
		{"excluded", frame("backups"), false},
		{"all allowed", frame("photos", "music"), true},
		{"mixed", frame("photos", "archive"), false},
		{"empty bucket", frame("photos", ""), false},
		{"missing bucket", []byte(`{"Records":[{}]}`), false},
		{"empty records", frame(), false},
		{"invalid JSON", []byte(`{"Records":`), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := allowListenNotification(ctx, req, tc.data); got != tc.want {
				t.Errorf("allowed = %t, want %t", got, tc.want)
			}
			if info.BucketName != "" {
				t.Errorf("listener request bucket changed to %q", info.BucketName)
			}
		})
	}

	if _, err := iam.PolicyDBSet(ctx, cred.AccessKey, "", regUser, false); err != nil {
		t.Fatal(err)
	}
	if allowListenNotification(ctx, req, frame("photos")) {
		t.Error("listener retained access after policy removal")
	}
}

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

func TestPeerListenFilter(t *testing.T) {
	rules := event.NewRulesMap([]event.Name{event.ObjectCreatedAll}, event.NewPattern("images/", ".jpg"), event.TargetID{ID: "listener"})
	req := grid.NewURLValues()
	all := newPeerListenFilter(req.Values(), rules)
	req.Values().Set(peerRESTListenBucket, "photos")
	photos := newPeerListenFilter(req.Values(), rules)
	req.Recycle()

	for _, tc := range []struct {
		bucket, key         string
		name                event.Name
		wantPhotos, wantAll bool
	}{
		{"photos", "images/a.jpg", event.ObjectCreatedPut, true, true},
		{"archive", "images/a.jpg", event.ObjectCreatedPut, false, true},
		{"", "images/a.jpg", event.ObjectCreatedPut, false, true},
		{"photos", "docs/a.jpg", event.ObjectCreatedPut, false, false},
		{"photos", "images/a.png", event.ObjectCreatedPut, false, false},
		{"photos", "images/a.jpg", event.ObjectRemovedDelete, false, false},
	} {
		ev := event.Event{EventName: tc.name}
		ev.S3.Bucket.Name = tc.bucket
		ev.S3.Object.Key = tc.key
		if got := photos(ev); got != tc.wantPhotos {
			t.Errorf("photos filter for %v %q/%q = %t, want %t", tc.name, tc.bucket, tc.key, got, tc.wantPhotos)
		}
		if got := all(ev); got != tc.wantAll {
			t.Errorf("all buckets filter for %v %q/%q = %t, want %t", tc.name, tc.bucket, tc.key, got, tc.wantAll)
		}
	}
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

	// Publish a short burst before reading either frame.
	keys := []string{"first.jpg", "second.jpg"}
	for _, key := range keys {
		ev := event.Event{EventName: event.ObjectCreatedPut}
		ev.S3.Bucket.Name = "photos"
		ev.S3.Object.Key = key
		globalHTTPListen.Publish(ev)
	}
	for _, key := range keys {
		select {
		case frame := <-out:
			var msg struct{ Records []event.Event }
			err := json.Unmarshal(*frame, &msg)
			frame.Recycle()
			if err != nil {
				t.Fatal(err)
			}
			if len(msg.Records) != 1 || msg.Records[0].S3.Object.Key != key {
				t.Fatalf("expected one event for %q, got %+v", key, msg.Records)
			}
		case err := <-done:
			t.Fatalf("peer stopped before forwarding %q: %v", key, err)
		case <-ctx.Done():
			t.Fatalf("peer did not forward %q", key)
		}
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
