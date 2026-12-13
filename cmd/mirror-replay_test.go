// Copyright (c) 2015-2026 MinIO, Inc.
// Copyright (c) 2026 PGSTY
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package cmd

import (
	"bytes"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/event"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/minio/internal/pubsub"
)

func TestAPIMirrorDeleteReplay(t *testing.T) {
	defer DetectTestLeak(t)()
	for _, locked := range []bool{false, true} {
		ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
			t: t, objAPITest: testAPIMirrorDeleteReplay,
			makeBucketOptions: MakeBucketOptions{VersioningEnabled: locked, LockEnabled: locked},
		})
	}
}

func testAPIMirrorDeleteReplay(obj ObjectLayer, instanceType, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
	deleter := newObjectAttributesAuthzUser(t, instanceType, bucket, `"s3:DeleteObject"`)
	replicator := newObjectAttributesAuthzUser(t, instanceType, bucket, `"s3:ReplicateDelete"`)
	mirror := newObjectAttributesAuthzUser(t, instanceType, bucket, `"s3:DeleteObject","s3:ReplicateDelete"`)
	events := make(chan event.Event, 8)
	done := make(chan struct{})
	defer close(done)
	if err := globalHTTPListen.Subscribe(pubsub.MaskFromMaskable(event.ObjectRemovedAll), events, done, nil); err != nil {
		t.Fatal(err)
	}
	versioned := globalBucketVersioningSys.Enabled(bucket)
	// Webhooks and other targets receive their own escaped notification.
	external := eventArgs{EventName: event.ObjectRemovedDelete, mirrorReplay: true}.ToEvent(true)
	if _, ok := external.ResponseElements[mirrorReplayHeader]; ok {
		t.Fatal("leaked live replay field into external notification")
	}
	const header = "X-Silo-Mirror-Replay"
	for _, tc := range []struct {
		name   string
		user   auth.Credentials
		status int
		origin string
	}{
		{"authorized", mirror, 204, "aa-v1"},
		{"directory", mirror, 204, "aa-v1"},
		{"anonymous", mirror, 403, ""},
		{"signature v2", mirror, 403, ""},
		{"presigned", mirror, 403, ""},
		{"replica", mirror, 400, ""},
		{"local with mirror agent", deleter, 204, "local"},
		{"missing ordinary permission", replicator, 403, ""},
		{"missing replay permission", deleter, 403, ""},
		{"unsigned origin", mirror, 403, ""},
		{"unsigned condition", mirror, 403, ""},
		{"unconditional", mirror, 400, ""},
		{"version", mirror, 400, ""},
		{"force", mirror, 400, ""},
		{"peer request", mirror, 400, ""},
		{"unknown origin", mirror, 400, ""},
		{"tampered origin", mirror, 403, ""},
		{"duplicate origin", mirror, 400, ""},
		{"duplicate condition", mirror, 400, ""},
		{"specific ETag", mirror, 400, ""},
		{"bypass", mirror, 400, ""},
		{"peer check", mirror, 400, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := "test-mirror"
			data := []byte("x")
			if tc.name == "directory" {
				key, data = "prefix/", nil
			}
			keepVersion := versioned && !isDirObject(key)
			original, err := obj.PutObject(t.Context(), bucket, key, mustGetPutObjReader(t, bytes.NewReader(data), int64(len(data)), "", ""), ObjectOptions{Versioned: keepVersion})
			if err != nil {
				t.Fatal(err)
			}
			target := getDeleteObjectURL("", bucket, key)
			headers := map[string]string{header: "aa-v1", xhttp.IfMatch: "*"}
			switch tc.name {
			case "local with mirror agent", "unsigned origin":
				delete(headers, header)
			case "unsigned condition", "unconditional":
				delete(headers, xhttp.IfMatch)
			case "version":
				target += "?versionId=null"
			case "force":
				headers[xhttp.MinIOForceDelete] = "true"
			case "replica":
				headers[xhttp.AmzBucketReplicationStatus] = "REPLICA"
			case "peer request":
				headers[xhttp.MinIOSourceReplicationRequest] = "true"
			case "specific ETag":
				headers[xhttp.IfMatch] = `"etag"`
			case "bypass":
				headers[xhttp.AmzObjectLockBypassGovernance] = "true"
			case "peer check":
				headers[xhttp.MinIOSourceReplicationCheck] = "true"
			case "unknown origin":
				headers[header] = "unknown"
			}
			sign := newTestSignedRequestV4
			if tc.name == "signature v2" {
				sign = newTestSignedRequestV2
			}
			req, err := sign(http.MethodDelete, target, 0, nil, tc.user.AccessKey, tc.user.SecretKey, headers)
			if err != nil {
				t.Fatal(err)
			}
			switch tc.name {
			case "anonymous", "presigned":
				req.Header.Del(xhttp.Authorization)
				req.Header.Del(xhttp.AmzDate)
				req.Header.Del(xhttp.AmzContentSha256)
				if tc.name == "presigned" {
					if err = preSignV4(req, tc.user.AccessKey, tc.user.SecretKey, 300); err != nil {
						t.Fatal(err)
					}
				}
			case "local with mirror agent":
				req.Header.Set("User-Agent", "mc-mirror:remote/aa-v1")
			case "duplicate origin", "duplicate condition":
				if tc.name == "duplicate origin" {
					req.Header.Add(header, "aa-v1")
				} else {
					req.Header.Add(xhttp.IfMatch, "*")
				}
				req.Header.Del(xhttp.Authorization)
				if err = signRequestV4(req, tc.user.AccessKey, tc.user.SecretKey); err != nil {
					t.Fatal(err)
				}
			case "unsigned origin", "tampered origin":
				req.Header.Add(header, "aa-v1")
			case "unsigned condition":
				req.Header.Set(xhttp.IfMatch, "*")
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status %d, want %d", rec.Code, tc.status)
			}
			if tc.status != http.StatusNoContent {
				if _, err = obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{}); err != nil {
					t.Fatalf("rejected request removed object: %v", err)
				}
			}
			if keepVersion {
				if _, err = obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{VersionID: original.VersionID}); err != nil {
					t.Fatalf("lost protected history: %v", err)
				}
			}
			select {
			case ev := <-events:
				if keepVersion != (ev.EventName == event.ObjectRemovedDeleteMarkerCreated) {
					t.Fatalf("unexpected event %s for versioned=%t", ev.EventName, keepVersion)
				}
				if tc.origin == "" || ev.S3.Object.Key != key || ev.ResponseElements["x-silo-mirror-replay"] != tc.origin {
					t.Fatalf("unexpected delete event for %s with origin %q", ev.S3.Object.Key, ev.ResponseElements["x-silo-mirror-replay"])
				}
			default:
				if tc.origin != "" {
					t.Fatal("missing live delete event")
				}
			}
			if tc.origin == "aa-v1" {
				retry, err := newTestSignedRequestV4(http.MethodDelete, target, 0, nil, tc.user.AccessKey, tc.user.SecretKey, headers)
				if err != nil {
					t.Fatal(err)
				}
				rec = httptest.NewRecorder()
				router.ServeHTTP(rec, retry)
				status, code := http.StatusNotFound, "NoSuchKey"
				if keepVersion {
					status, code = http.StatusPreconditionFailed, "PreconditionFailed"
				}
				var apiErr APIErrorResponse
				if err = xml.Unmarshal(rec.Body.Bytes(), &apiErr); err != nil {
					t.Fatal(err)
				}
				if rec.Code != status || apiErr.Code != code || len(events) != 0 {
					t.Fatalf("repeat delete returned %d %s, want %d %s without another notification", rec.Code, apiErr.Code, status, code)
				}
			}
		})
	}
}
