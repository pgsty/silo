// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"net/http"
	"testing"

	"github.com/minio/minio/internal/event"
	"github.com/minio/minio/internal/pubsub"
)

// A missing key can have a proposed marker ID even though no disk stored it.
// The success response and notifications must describe the storage result.
func TestBulkDeleteMissingMarker(t *testing.T) {
	for _, pools := range []int{1, 2} {
		for _, quiet := range []bool{false, true} {
			t.Run(fmt.Sprintf("pools=%d/quiet=%v", pools, quiet), func(t *testing.T) {
				z, _ := bulkDeletePools(t, pools)
				bucket, router, err := initAPIHandlerTest(t.Context(), z, nil, MakeBucketOptions{VersioningEnabled: true})
				if err != nil {
					t.Fatal(err)
				}
				old := batchPutVersion(t, z, bucket, "present", nil)
				events := make(chan event.Event, 8)
				done := make(chan struct{})
				defer close(done)
				if err := globalHTTPListen.Subscribe(pubsub.MaskFromMaskable(event.ObjectRemovedAll), events, done, nil); err != nil {
					t.Fatal(err)
				}
				missing := ObjectToDelete{ObjectV: ObjectV{ObjectName: "absent"}}
				data := encodeResponse(DeleteObjectsRequest{Quiet: quiet, Objects: []ObjectToDelete{
					missing, {ObjectV: ObjectV{ObjectName: "present"}}, missing,
				}})
				rec := r5Request(t, router, globalActiveCred, http.MethodPost, getDeleteMultipleObjectsURL("", bucket), string(data), nil)
				var out DeleteObjectsResponse
				if rec.Code != http.StatusOK || xml.Unmarshal(rec.Body.Bytes(), &out) != nil || len(out.Errors) != 0 {
					t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
				}

				// Live events are published synchronously, once per distinct key.
				if len(events) != 2 {
					t.Fatalf("got %d events, want 2", len(events))
				}
				first, second := <-events, <-events
				if first.S3.Object.Key != "absent" || first.EventName != event.ObjectRemovedNoOP || first.S3.Object.VersionID != "" {
					t.Errorf("missing key reported %v for %q version %q", first.EventName, first.S3.Object.Key, first.S3.Object.VersionID)
				}
				if second.S3.Object.Key != "present" || second.EventName != event.ObjectRemovedDeleteMarkerCreated || second.S3.Object.VersionID == "" {
					t.Errorf("present key reported %v for %q version %q", second.EventName, second.S3.Object.Key, second.S3.Object.VersionID)
				}
				if !batchVersionExists(t, z, bucket, "present", old.VersionID) {
					t.Fatal("original version lost")
				}
				if quiet {
					if len(out.DeletedObjects) != 0 {
						t.Errorf("quiet response: %s", rec.Body.String())
					}
					return
				}
				if len(out.DeletedObjects) != 3 {
					t.Fatalf("response: %s", rec.Body.String())
				}
				for _, i := range []int{0, 2} {
					d := out.DeletedObjects[i]
					if d.ObjectName != "absent" || d.DeleteMarker || d.DeleteMarkerVersionID != "" || d.VersionID != "" {
						t.Errorf("absent key at %d: %+v", i, d)
					}
				}
				if d := out.DeletedObjects[1]; d.ObjectName != "present" || !d.DeleteMarker || d.DeleteMarkerVersionID != second.S3.Object.VersionID {
					t.Errorf("inconsistent marker: %+v", d)
				}
			})
		}
	}
}

func TestDeleteMarkerRemovalEvent(t *testing.T) {
	for _, bulk := range []bool{false, true} {
		t.Run(fmt.Sprintf("bulk=%v", bulk), func(t *testing.T) {
			z, _ := bulkDeletePools(t, 1)
			bucket, router, err := initAPIHandlerTest(t.Context(), z, nil, MakeBucketOptions{VersioningEnabled: true})
			if err != nil {
				t.Fatal(err)
			}
			batchPutVersion(t, z, bucket, "object", nil)
			events := make(chan event.Event, 8)
			done := make(chan struct{})
			defer close(done)
			if err := globalHTTPListen.Subscribe(pubsub.MaskFromMaskable(event.ObjectRemovedAll), events, done, nil); err != nil {
				t.Fatal(err)
			}
			remove := func(versionID string) event.Event {
				t.Helper()
				method, target, body := http.MethodDelete, getDeleteObjectURL("", bucket, "object"), ""
				if versionID != "" {
					target += "?versionId=" + versionID
				}
				if bulk {
					method, target = http.MethodPost, getDeleteMultipleObjectsURL("", bucket)
					body = string(encodeResponse(DeleteObjectsRequest{Objects: []ObjectToDelete{
						{ObjectV: ObjectV{ObjectName: "object", VersionID: versionID}},
					}}))
				}
				rec := r5Request(t, router, globalActiveCred, method, target, body, nil)
				if rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
					t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
				}
				if len(events) != 1 {
					t.Fatalf("got %d events, want 1", len(events))
				}
				return <-events
			}

			created := remove("")
			if created.EventName != event.ObjectRemovedDeleteMarkerCreated || created.S3.Object.VersionID == "" {
				t.Fatalf("creating the marker reported %v for version %q", created.EventName, created.S3.Object.VersionID)
			}
			removed := remove(created.S3.Object.VersionID)
			if removed.EventName != event.ObjectRemovedDelete || removed.S3.Object.VersionID != created.S3.Object.VersionID {
				t.Errorf("removing the marker reported %v for version %q", removed.EventName, removed.S3.Object.VersionID)
			}
			if _, err := z.GetObjectInfo(t.Context(), bucket, "object", ObjectOptions{}); err != nil {
				t.Errorf("object was not restored: %v", err)
			}
		})
	}
}

func TestBulkDeleteMissingData(t *testing.T) {
	for _, pools := range []int{1, 2} {
		for _, versioned := range []bool{false, true} {
			t.Run(fmt.Sprintf("pools=%d/versioned=%v", pools, versioned), func(t *testing.T) {
				z, _ := bulkDeletePools(t, pools)
				bucket, router, err := initAPIHandlerTest(t.Context(), z, nil, MakeBucketOptions{VersioningEnabled: versioned})
				if err != nil {
					t.Fatal(err)
				}
				before := mustGetPutObjReader(t, bytes.NewReader([]byte("ok")), 2, "", "")
				oi, err := z.PutObject(t.Context(), bucket, "present", before, ObjectOptions{Versioned: versioned})
				if err != nil {
					t.Fatal(err)
				}
				missing := ObjectToDelete{ObjectV: ObjectV{ObjectName: "absent"}}
				present := ObjectToDelete{ObjectV: ObjectV{ObjectName: "present"}}
				if versioned {
					missing.VersionID = mustGetUUID()
					present.VersionID = oi.VersionID
				}
				events := make(chan event.Event, 8)
				done := make(chan struct{})
				defer close(done)
				if err := globalHTTPListen.Subscribe(pubsub.MaskFromMaskable(event.ObjectRemovedAll), events, done, nil); err != nil {
					t.Fatal(err)
				}
				data := encodeResponse(DeleteObjectsRequest{Objects: []ObjectToDelete{missing, present, missing}})
				rec := r5Request(t, router, globalActiveCred, http.MethodPost, getDeleteMultipleObjectsURL("", bucket), string(data), nil)
				var out DeleteObjectsResponse
				if rec.Code != http.StatusOK || xml.Unmarshal(rec.Body.Bytes(), &out) != nil || len(out.Errors) != 0 || len(out.DeletedObjects) != 3 {
					t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
				}
				for i, obj := range []ObjectToDelete{missing, present, missing} {
					if d := out.DeletedObjects[i]; d.ObjectName != obj.ObjectName || d.VersionID != obj.VersionID || d.DeleteMarker || d.DeleteMarkerVersionID != "" {
						t.Errorf("item %d: %+v", i, d)
					}
				}
				if len(events) != 2 {
					t.Fatalf("got %d events, want 2", len(events))
				}
				first, second := <-events, <-events
				if first.EventName != event.ObjectRemovedNoOP || first.S3.Object.Key != "absent" || first.S3.Object.VersionID != missing.VersionID {
					t.Errorf("missing key: %v, %q, %q", first.EventName, first.S3.Object.Key, first.S3.Object.VersionID)
				}
				if second.EventName != event.ObjectRemovedDelete || second.S3.Object.Key != "present" || second.S3.Object.VersionID != present.VersionID {
					t.Errorf("present key: %v, %q, %q", second.EventName, second.S3.Object.Key, second.S3.Object.VersionID)
				}
				if _, err = z.GetObjectInfo(t.Context(), bucket, "present", ObjectOptions{}); !isErrObjectNotFound(err) {
					t.Errorf("present key survived removal: %v", err)
				}
			})
		}
	}
}

// Absence can help a physical retry reach quorum. Preserve a real
// removal notification even when the remaining disks already lacked it.
func TestBulkDeletePhysicalEvidence(t *testing.T) {
	for _, tc := range []struct {
		name    string
		replies []error
		noOp    bool
	}{
		{"all removed", []error{nil, nil, nil, nil}, false},
		{"partial retry", []error{nil, errFileNotFound, errFileVersionNotFound, errDiskNotFound}, false},
		{"all absent", []error{errFileNotFound, errFileNotFound, errFileVersionNotFound, errFileNotFound}, true},
		{"absent quorum", []error{errFileNotFound, errFileNotFound, errFileNotFound, errDiskNotFound}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			disks := make([]StorageAPI, len(tc.replies))
			for i, err := range tc.replies {
				disks[i] = bulkDeleteReplyDisk{err: err}
			}
			er := erasureObjects{getDisks: func() []StorageAPI { return disks }}
			objects := []ObjectToDelete{{ObjectV: ObjectV{ObjectName: "object"}}}
			deleted, errs := er.DeleteObjects(t.Context(), "bucket", objects, ObjectOptions{NoAuditLog: true})
			if errs[0] != nil || deleted[0].noOp != tc.noOp {
				t.Fatalf("got noOp=%v err=%v, want noOp=%v and success", deleted[0].noOp, errs[0], tc.noOp)
			}
		})
	}
}
