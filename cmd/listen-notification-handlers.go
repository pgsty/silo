// Copyright (c) 2015-2023 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"strconv"
	"time"

	"github.com/minio/minio/internal/event"
	"github.com/minio/minio/internal/grid"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/minio/internal/logger"
	"github.com/minio/minio/internal/pubsub"
	"github.com/minio/mux"
	"github.com/pgsty/silo-pkg/v3/policy"
)

// Publishers send without blocking. Allow a short burst per host for each
// listener, independent of the server's request concurrency.
const listenEventsPerHost = 256

func newListenEventChannel() chan event.Event {
	return make(chan event.Event, listenEventsPerHost)
}

func newListenMergeChannel(hosts int) chan []byte {
	return make(chan []byte, listenEventsPerHost*hosts)
}

func newListenFilter(bucket string, rules event.RulesMap) func(event.Event) bool {
	return func(ev event.Event) bool {
		if bucket != "" && ev.S3.Bucket.Name != bucket {
			return false
		}
		return rules.MatchSimple(ev.EventName, ev.S3.Object.Key)
	}
}

// The SDK starts its listener asynchronously. A mirror must know when the
// source is subscribed before it inventories either side. Keep this opt-in:
// ordinary watchers can still observe the available nodes during an outage.
const (
	mirrorListenHeader = "X-Silo-Mirror-Listen"
	mirrorListenReady  = "ready-v1"
	mirrorRescanHeader = "X-Silo-Mirror-Rescan"
	mirrorRescanPeer   = "peer-v1"
)

func waitForListenPeers(ctx context.Context, ready <-chan struct{}, peers int) bool {
	if peers == 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for range peers {
		select {
		case <-ready:
		case <-ctx.Done():
			return false
		case <-timer.C:
			return false
		}
	}
	return ctx.Err() == nil
}

// A server-wide listener receives local and peer records in the same frame
// format. Check every bucket before forwarding the original frame intact.
// Reevaluate policy on each frame since a stream can stay open indefinitely.
func allowListenNotification(ctx context.Context, r *http.Request, data []byte) bool {
	var frame struct {
		Records []struct {
			S3 struct {
				Bucket struct {
					Name string `json:"name"`
				} `json:"bucket"`
			} `json:"s3"`
		}
	}
	if err := json.Unmarshal(data, &frame); err != nil || len(frame.Records) == 0 {
		return false
	}
	for _, record := range frame.Records {
		bucket := record.S3.Bucket.Name
		if bucket == "" || authorizeTargetWithTags(ctx, r, policy.ListenNotificationAction, bucket, "", "", "", nil) != ErrNone {
			return false
		}
	}
	return true
}

func (api objectAPIHandlers) ListenNotificationHandler(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithCancel(newContext(r, w, "ListenNotification"))
	defer cancel()

	defer logger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))

	// Validate if bucket exists.
	objAPI := api.ObjectAPI()
	if objAPI == nil {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	vars := mux.Vars(r)
	bucketName := vars["bucket"]

	var action policy.Action = policy.ListenBucketNotificationAction
	if bucketName == "" {
		action = policy.ListenNotificationAction
	}
	if s3Error := checkRequestAuthType(ctx, r, action, bucketName, ""); s3Error != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
		return
	}

	values := maps.Clone(r.Form)

	var prefix string
	if len(values[peerRESTListenPrefix]) > 1 {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrFilterNamePrefix), r.URL)
		return
	}

	if len(values[peerRESTListenPrefix]) == 1 {
		if err := event.ValidateFilterRuleValue(values[peerRESTListenPrefix][0]); err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}

		prefix = values[peerRESTListenPrefix][0]
	}

	var suffix string
	if len(values[peerRESTListenSuffix]) > 1 {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrFilterNameSuffix), r.URL)
		return
	}

	if len(values[peerRESTListenSuffix]) == 1 {
		if err := event.ValidateFilterRuleValue(values[peerRESTListenSuffix][0]); err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}

		suffix = values[peerRESTListenSuffix][0]
	}

	pattern := event.NewPattern(prefix, suffix)

	var eventNames []event.Name
	var mask pubsub.Mask
	for _, s := range values[peerRESTListenEvents] {
		eventName, err := event.ParseName(s)
		if err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
		mask.MergeMaskable(eventName)
		eventNames = append(eventNames, eventName)
	}

	if bucketName != "" {
		if _, err := objAPI.GetBucketInfo(ctx, bucketName, BucketOptions{}); err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
	}

	rulesMap := event.NewRulesMap(eventNames, pattern, event.TargetID{ID: mustGetUUID()})

	setEventStreamHeaders(w)

	mergeCh := newListenMergeChannel(len(globalEndpoints.Hostnames()))
	localCh := newListenEventChannel()

	// Convert local messages to JSON and send to mergeCh
	go func() {
		buf := bytes.NewBuffer(grid.GetByteBuffer()[:0])
		enc := json.NewEncoder(buf)
		tmpEvt := struct{ Records []event.Event }{[]event.Event{{}}}
		for {
			select {
			case ev := <-localCh:
				buf.Reset()
				tmpEvt.Records[0] = ev
				if err := enc.Encode(tmpEvt); err != nil {
					bugLogIf(ctx, err, "event: Encode failed")
					continue
				}
				data := grid.GetByteBuffer()
				data = append(data[:0], buf.Bytes()...)
				select {
				case mergeCh <- data:
				case <-ctx.Done():
					grid.PutByteBuffer(data)
					grid.PutByteBuffer(buf.Bytes())
					return
				}
			case <-ctx.Done():
				grid.PutByteBuffer(buf.Bytes())
				return
			}
		}
	}()
	peers, _ := newPeerRestClients(globalEndpoints)
	err := globalHTTPListen.Subscribe(mask, localCh, ctx.Done(), newListenFilter(bucketName, rulesMap))
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	if bucketName != "" {
		values.Set(peerRESTListenBucket, bucketName)
	}
	var (
		emptyEventTicker <-chan time.Time
		keepAliveTicker  <-chan time.Time
	)

	if p := values.Get("ping"); p != "" {
		pingInterval, err := strconv.Atoi(p)
		if err != nil {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidQueryParams), r.URL)
			return
		}
		if pingInterval < 1 {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidQueryParams), r.URL)
			return
		}
		t := time.NewTicker(time.Duration(pingInterval) * time.Second)
		defer t.Stop()
		emptyEventTicker = t.C
	} else {
		// Deprecated Apr 2023
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		keepAliveTicker = t.C
	}

	// The private grid request flag must not come from the public query.
	values.Del(peerRESTListenReady)
	peerCtx := ctx
	var endStream context.CancelFunc
	var ready chan struct{}
	if r.Header.Get(mirrorListenHeader) == mirrorListenReady {
		ready = make(chan struct{}, len(peers))
		values.Set(peerRESTListenReady, mirrorListenReady)
		// Only clients that can rescan on EOF should lose an established
		// stream when one of its remote subscriptions ends.
		if r.Header.Get(mirrorRescanHeader) == mirrorRescanPeer {
			peerCtx, endStream = context.WithCancel(ctx)
			defer endStream()
		}
	}
	for _, peer := range peers {
		if peer != nil {
			peer.Listen(peerCtx, mergeCh, values, ready, endStream)
		}
	}

	enc := json.NewEncoder(w)
	if ready != nil {
		if !waitForListenPeers(peerCtx, ready, len(peers)) {
			if ctx.Err() == nil {
				writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrSlowDown), r.URL)
			}
			return
		}
		// Flush the existing empty heartbeat immediately. No object event
		// is synthesized and the normal periodic ping cadence is unchanged.
		if endStream != nil {
			w.Header().Set(mirrorRescanHeader, mirrorRescanPeer)
		}
		w.Header().Set(mirrorListenHeader, mirrorListenReady)
		if err := enc.Encode(struct{ Records []event.Event }{}); err != nil {
			return
		}
		xhttp.Flush(w)
	}

	// Keep refreshed credentials local to the policy checks. Peer goroutines
	// and the audit log share the original request context.
	info := logger.GetReqInfo(ctx)
	listener := &logger.ReqInfo{Cred: info.Cred, Owner: info.Owner, BucketName: bucketName}
	authCtx := logger.SetReqInfo(ctx, listener)
	// The client's ping interval can be arbitrarily long.
	authTicker := time.NewTicker(time.Second)
	defer authTicker.Stop()
	for {
		select {
		case <-authTicker.C:
			if info.Cred.AccessKey != "" {
				cred, owner, code := streamCredential(r, info.Cred)
				if code != ErrNone {
					return
				}
				listener.Cred, listener.Owner = cred, owner
			}
			if authorizeRequest(authCtx, r, action) != ErrNone {
				return
			}
		case ev := <-mergeCh:
			var writeErr error
			if bucketName != "" || allowListenNotification(authCtx, r, ev) {
				_, writeErr = w.Write(ev)
			}
			grid.PutByteBuffer(ev)
			if writeErr != nil {
				return
			}
			if len(mergeCh) == 0 {
				// Flush if nothing is queued
				xhttp.Flush(w)
			}
		case <-emptyEventTicker:
			if err := enc.Encode(struct{ Records []event.Event }{}); err != nil {
				return
			}
			xhttp.Flush(w)
		case <-keepAliveTicker:
			if _, err := w.Write([]byte(" ")); err != nil {
				return
			}
			xhttp.Flush(w)
		case <-peerCtx.Done():
			return
		}
	}
}
