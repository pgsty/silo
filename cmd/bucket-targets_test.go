// Copyright (c) 2026 Feng Ruohang
//
// This file is part of Silo Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/bucket/bandwidth"
	"github.com/minio/minio/internal/bucket/replication"
)

func TestReplicationTransportError(t *testing.T) {
	request := func(err error) error {
		return &url.Error{Op: "Head", URL: "https://target.example.org", Err: err}
	}
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"success", nil, false},
		{"canceled", request(&net.OpError{Op: "dial", Err: context.Canceled}), false},
		{"request deadline", request(context.DeadlineExceeded), false},
		{"service reply", minio.ErrorResponse{Code: "ServiceUnavailable", StatusCode: http.StatusServiceUnavailable, Message: "503 Service Unavailable"}, false},
		{"request error", request(errors.New("invalid request")), false},
		{"wrapped peer dial", fmt.Errorf("peer: %w", request(&net.OpError{Op: "dial", Err: errors.New("unreachable")})), true},
		{"DNS", request(&net.DNSError{IsNotFound: true}), true},
		{"unknown network", request(net.UnknownNetworkError("unknown")), true},
		{"certificate", request(&tls.CertificateVerificationError{Err: errors.New("untrusted")}), true},
		{"network timeout", os.ErrDeadlineExceeded, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isReplicationTransportError(tc.err); got != tc.want {
				t.Errorf("isReplicationTransportError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestUploadReplicaObjectTargetHealth(t *testing.T) {
	oldSys, oldMonitor := globalBucketTargetSys, globalBucketMonitor
	defer func() { globalBucketTargetSys, globalBucketMonitor = oldSys, oldMonitor }()
	globalBucketMonitor = bandwidth.NewMonitor(t.Context(), 1)

	// Both errors have the same message. Only the typed timeout should
	// affect other requests to this host.
	for _, tc := range []struct {
		name    string
		err     error
		offline bool
	}{
		{"message only", errors.New(os.ErrDeadlineExceeded.Error()), false},
		{"transport timeout", os.ErrDeadlineExceeded, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core, err := minio.NewCore("target.example.org", &minio.Options{
				Region: "us-east-1", MaxRetries: 1,
				Transport: batchLockTransport(func(r *http.Request) (*http.Response, error) {
					if r.Body != nil {
						r.Body.Close()
					}
					return nil, tc.err
				}),
			})
			if err != nil {
				t.Fatal(err)
			}
			ep := core.EndpointURL()
			globalBucketTargetSys = &BucketTargetSys{hc: map[string]epHealth{ep.Host: {Online: true}}}
			tgt := &TargetClient{Client: core.Client, Bucket: "archive", ARN: "arn1"}
			obj := ObjectInfo{Bucket: "source", Name: "object", Size: 1}
			result := replicatedTargetInfo{ReplicationStatus: replication.Completed}
			uploadReplicaObject(t.Context(), core, tgt, obj.Bucket, obj.Name, strings.NewReader("x"), obj, obj.Size, &result)
			if result.ReplicationStatus != replication.Failed || !errors.Is(result.Err, tc.err) {
				t.Fatalf("upload status = %s, error = %v, want failed with %v", result.ReplicationStatus, result.Err, tc.err)
			}
			if got := globalBucketTargetSys.isOffline(ep); got != tc.offline {
				t.Errorf("offline = %v, want %v", got, tc.offline)
			}
		})
	}
}

func TestRemoteTargetClientBucketScope(t *testing.T) {
	target := madmin.BucketTarget{SourceBucket: "source", TargetBucket: "archive", Type: madmin.ReplicationService}
	target.Arn = generateARN(&target, "")
	client := &TargetClient{ARN: target.Arn, Bucket: target.TargetBucket}
	sys := &BucketTargetSys{
		targetsMap: map[string][]madmin.BucketTarget{
			target.SourceBucket: {target},
			"other":             {{Arn: "other-arn"}},
			"empty":             {},
		},
		arnRemotesMap: map[string]arnTarget{target.Arn: {Client: client}},
		// Keep cache misses local to this test without loading bucket metadata.
		arnErrsMap: map[string]arnErrs{target.Arn: {updateInProgress: true}},
	}

	if got := sys.GetRemoteTargetClient(target.SourceBucket, target.Arn); got != client {
		t.Fatal("configured target did not return its cached client")
	}
	for _, bucket := range []string{"other", "empty", "missing", ""} {
		if sys.GetRemoteTargetClient(bucket, target.Arn) != nil {
			t.Fatalf("bucket %q returned a client for an unlisted target", bucket)
		}
	}

	old := globalBucketTargetSys
	globalBucketTargetSys = sys
	defer func() { globalBucketTargetSys = old }()

	dst := replication.Destination{ARN: target.Arn, Bucket: target.TargetBucket}
	want := errorCodes.ToAPIErr(ErrRemoteTargetNotFoundError)
	for name, cfg := range map[string]replication.Config{
		"role": {RoleArn: target.Arn},
		"rule": {Rules: []replication.Rule{{Destination: dst}}},
	} {
		_, got := validateReplicationDestination(t.Context(), "other", &cfg, nil)
		if got.Code != want.Code || got.HTTPStatusCode != want.HTTPStatusCode {
			t.Errorf("%s destination returned %q (%d), want %q (%d)", name, got.Code, got.HTTPStatusCode, want.Code, want.HTTPStatusCode)
		}
	}
}

func TestRemoteTargetClientLazyRefresh(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testRemoteTargetClientLazyRefresh})
}

func testRemoteTargetClientLazyRefresh(_ ObjectLayer, _ string, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
	ctx := t.Context()
	sys := globalBucketTargetSys
	defer sys.Delete(bucket)
	target := func(name string) madmin.BucketTarget {
		tgt := madmin.BucketTarget{
			SourceBucket: bucket, TargetBucket: name, Endpoint: name + ".example.org",
			Type: madmin.ReplicationService, Credentials: &madmin.Credentials{AccessKey: "test"},
		}
		tgt.Arn = generateARN(&tgt, "")
		return tgt
	}
	a, b := target("mirror"), target("archive")
	data, err := json.Marshal(madmin.BucketTargets{Targets: []madmin.BucketTarget{a, b}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := globalBucketMetadataSys.Update(ctx, bucket, bucketTargetsFile, data); err != nil {
		t.Fatal(err)
	}

	// A cold miss loads the entire bucket for subsequent lookups.
	if sys.GetRemoteTargetClient(bucket, a.Arn) != nil {
		t.Fatal("expected an initial miss")
	}
	for _, tgt := range []madmin.BucketTarget{a, b} {
		if got := sys.GetRemoteTargetClient(bucket, tgt.Arn); got == nil || got.Endpoint != tgt.Endpoint {
			t.Fatalf("missing client for %s after lazy load", tgt.TargetBucket)
		}
	}

	// An explicit update replaces existing clients. The persisted metadata
	// still holds the original endpoints and both targets.
	b.Endpoint = "updated.example.org"
	sys.UpdateAllTargets(bucket, &madmin.BucketTargets{Targets: []madmin.BucketTarget{a, b}})
	updated := sys.GetRemoteTargetClient(bucket, b.Arn)
	if updated == nil || updated.Endpoint != b.Endpoint {
		t.Fatal("explicit update did not replace the archive client")
	}
	if err := sys.RemoveTarget(ctx, bucket, a.Arn); err != nil {
		t.Fatal(err)
	}
	sys.GetRemoteTargetClient(bucket, a.Arn)
	if sys.GetRemoteTargetClient(bucket, a.Arn) != nil {
		t.Fatal("lookup reinstalled the removed mirror client")
	}
	if sys.GetRemoteTargetClient(bucket, b.Arn) != updated {
		t.Fatal("lookup replaced the updated archive client")
	}
	if got, err := sys.ListBucketTargets(ctx, bucket); err != nil || len(got.Targets) != 1 || got.Targets[0].Arn != b.Arn {
		t.Fatalf("expected only the archive target after removal, err = %v", err)
	}

	// A missing client for a listed target is rebuilt from its current settings.
	sys.Lock()
	delete(sys.arnRemotesMap, b.Arn)
	sys.Unlock()
	sys.GetRemoteTargetClient(bucket, b.Arn)
	if got := sys.GetRemoteTargetClient(bucket, b.Arn); got == nil || got.Endpoint != b.Endpoint {
		t.Fatal("did not recover the current archive client")
	}

	// Even a reload from disk must respect the explicitly empty list.
	if err := sys.RemoveTarget(ctx, bucket, b.Arn); err != nil {
		t.Fatal(err)
	}
	globalBucketMetadataSys.Remove(bucket)
	sys.GetRemoteTargetClient(bucket, b.Arn)
	meta, err := globalBucketMetadataSys.Get(bucket)
	if err != nil || meta.bucketTargetConfig == nil || len(meta.bucketTargetConfig.Targets) != 2 {
		t.Fatalf("expected both targets in reloaded metadata, err = %v", err)
	}
	if sys.GetRemoteTargetClient(bucket, b.Arn) != nil || sys.GetRemoteTargetClient(bucket, a.Arn) != nil {
		t.Fatal("lookup reinstalled a removed client")
	}
	if got, err := sys.ListBucketTargets(ctx, bucket); err != nil || !got.Empty() {
		t.Fatalf("expected an empty target list after the last removal, err = %v", err)
	}
}

func TestBucketTargetUpdates(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t, objAPITest: testBucketTargetUpdates,
		makeBucketOptions: MakeBucketOptions{VersioningEnabled: true},
	})
}

func testBucketTargetUpdates(_ ObjectLayer, instanceType, bucket string, _ http.Handler, cred auth.Credentials, t *testing.T) {
	sys := globalBucketTargetSys
	newTarget := func() madmin.BucketTarget {
		target := madmin.BucketTarget{
			SourceBucket: bucket, TargetBucket: "archive", Type: madmin.ReplicationService,
			Credentials: &madmin.Credentials{AccessKey: "original", SecretKey: "test-secret"},
			Region:      "us-east-1",
		}
		target.Arn = generateARN(&target, "")
		return target
	}

	// The first HEAD runs an intervening edit before completing verification.
	// Liveness and versioning still use the normal client code.
	remote := func(t *testing.T, onHead func()) string {
		t.Helper()
		server := httptest.NewServer(replicationTestPeerHandler(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodHead:
				onHead()
				w.WriteHeader(http.StatusOK)
			case r.Method == http.MethodGet && r.URL.Query().Has("versioning"):
				fmt.Fprint(w, "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>")
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(server.Close)
		return server.Listener.Addr().String()
	}
	t.Run(instanceType+"/merge", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		defer sys.Delete(bucket)
		target := newTarget()
		var checks atomic.Int32
		updated := remote(t, func() { checks.Add(1) })
		other := newTarget()
		target.Endpoint = remote(t, sync.OnceFunc(func() {
			other.Endpoint = sys.GetRemoteBucketTargetByArn(ctx, bucket, target.Arn).Endpoint
			err := sys.UpdateTarget(ctx, bucket, target.Arn, func(current *madmin.BucketTarget) error {
				current.Endpoint = updated
				current.Credentials.AccessKey = "updated"
				current.BandwidthLimit = 100_000_000
				current.ReplicationSync = true
				current.ResetID = "daily"
				return nil
			})
			if err != nil {
				t.Errorf("changing endpoint: %v", err)
				return
			}
			// The old endpoint is now in use by an earlier entry. The edit
			// should follow the original ARN to its new endpoint.
			moved := sys.GetRemoteBucketTargetByArn(ctx, bucket, target.Arn)
			sys.UpdateAllTargets(bucket, &madmin.BucketTargets{Targets: []madmin.BucketTarget{other, moved}})
		}))
		sys.UpdateAllTargets(bucket, &madmin.BucketTargets{Targets: []madmin.BucketTarget{target}})
		defer globalBucketMonitor.DeleteBucketThrottle(bucket, target.Arn)
		// Only selected operations apply. A rejected bandwidth update must
		// not prevent a proxy-only edit using the same request fields.
		edit := target
		edit.DisableProxy = true
		edit.BandwidthLimit = 1
		request := func(op string) *httptest.ResponseRecorder {
			path := adminPathPrefix + adminAPIVersionPrefix + "/set-remote-target?bucket=" + bucket + "&update=true&" + op + "=true"
			return iamAdminCall(t, cred, http.MethodPut, path, edit, map[string]string{"bucket": bucket}, adminAPIHandlers{}.SetRemoteTargetHandler)
		}
		rec := request("bandwidth")
		var apiErr APIErrorResponse
		if rec.Code != http.StatusBadRequest || json.Unmarshal(rec.Body.Bytes(), &apiErr) != nil || apiErr.Code != errorCodes.ToAPIErr(ErrReplicationBandwidthLimitError).Code {
			t.Fatalf("unexpected bandwidth response: %d %s", rec.Code, rec.Body)
		}
		rec = request("proxy")
		var arn string
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &arn) != nil || arn != target.Arn {
			t.Fatalf("unexpected edit response: %d %s", rec.Code, rec.Body)
		}
		if target.Credentials.AccessKey != "original" || checks.Load() < 2 {
			t.Fatal("expected an immutable original and verification of the merged settings")
		}
		current := sys.GetRemoteBucketTargetByArn(ctx, bucket, target.Arn)
		if current.Endpoint != updated || current.Credentials.AccessKey != "updated" || current.ResetID != "daily" || !current.ReplicationSync || !current.DisableProxy {
			t.Fatal("expected both endpoint and proxy edits")
		}
		client := sys.GetRemoteTargetClient(bucket, target.Arn)
		if client == nil || client.Endpoint != updated || client.ResetID != current.ResetID || !client.replicateSync || !client.disableProxy || !globalBucketMonitor.IsThrottled(bucket, target.Arn) {
			t.Fatal("cached client and throttle must reflect the merged target")
		}
		meta, err := globalBucketMetadataSys.GetConfigFromDisk(ctx, bucket)
		if err != nil || meta.bucketTargetConfig == nil || len(meta.bucketTargetConfig.Targets) != 2 || meta.bucketTargetConfig.Targets[0].Arn != other.Arn {
			t.Fatalf("expected both stored targets: %v", err)
		}
		saved := meta.bucketTargetConfig.Targets[1]
		if !saved.DisableProxy || saved.Endpoint != updated || saved.Credentials.AccessKey != "updated" || saved.ResetID != current.ResetID || saved.BandwidthLimit != 100_000_000 {
			t.Fatal("stored target differs from the merged target")
		}
	})

	t.Run(instanceType+"/remove", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		defer sys.Delete(bucket)
		target, other := newTarget(), newTarget()
		target.Endpoint = remote(t, sync.OnceFunc(func() {
			other.Endpoint = sys.GetRemoteBucketTargetByArn(ctx, bucket, target.Arn).Endpoint
			if err := sys.RemoveTarget(ctx, bucket, target.Arn); err != nil {
				t.Errorf("removing target: %v", err)
				return
			}
			sys.UpdateAllTargets(bucket, &madmin.BucketTargets{Targets: []madmin.BucketTarget{other}})
		}))
		sys.UpdateAllTargets(bucket, &madmin.BucketTargets{Targets: []madmin.BucketTarget{target}})
		err := sys.UpdateTarget(ctx, bucket, target.Arn, func(current *madmin.BucketTarget) error {
			current.ResetID = "daily"
			current.BandwidthLimit = 100_000_000
			return nil
		})
		if !errors.Is(err, BucketRemoteTargetNotFound{Bucket: bucket}) {
			t.Fatalf("expected missing target, got %v", err)
		}
		sys.RLock()
		defer sys.RUnlock()
		if _, ok := sys.arnRemotesMap[target.Arn]; ok || len(sys.targetsMap[bucket]) != 1 || sys.targetsMap[bucket][0].Arn != other.Arn || globalBucketMonitor.IsThrottled(bucket, target.Arn) {
			t.Fatal("a removed target must stay removed")
		}
	})

	t.Run(instanceType+"/repair credentials", func(t *testing.T) {
		ctx := t.Context()
		defer sys.Delete(bucket)
		target := newTarget()
		target.Endpoint = remote(t, func() {})
		target.Credentials = nil
		// BucketTargets.Empty discards an entirely unconfigured list.
		// A mixed list retains the record that needs an account.
		other := newTarget()
		other.Endpoint = remote(t, func() { t.Error("unexpected edit of the other target") })
		sys.UpdateAllTargets(bucket, &madmin.BucketTargets{Targets: []madmin.BucketTarget{other, target}})
		listed := sys.ListTargets(ctx, bucket, "")
		if len(listed) != 2 || listed[0].Credentials == nil || listed[0].Credentials.SecretKey != "" || listed[1].Credentials != nil || listed[1].Arn != target.Arn {
			t.Fatal("expected a redacted listing including the incomplete target")
		}
		replacement := &madmin.Credentials{AccessKey: "replacement", SecretKey: "test-secret"}
		candidate := target
		candidate.Credentials = replacement
		arn, exists := sys.getRemoteARN(bucket, &candidate, "")
		if exists || arn == "" || arn == target.Arn {
			t.Fatal("an incomplete target must not match an account")
		}
		candidate.Arn = arn
		if err := sys.SetTarget(ctx, bucket, &candidate); !errors.Is(err, BucketRemoteAlreadyExists{Bucket: target.TargetBucket}) {
			t.Fatalf("expected an endpoint conflict, got %v", err)
		}
		err := sys.UpdateTarget(ctx, bucket, target.Arn, func(current *madmin.BucketTarget) error {
			current.Credentials = replacement
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if arn, ok := sys.getRemoteARN(bucket, &candidate, ""); !ok || arn != target.Arn {
			t.Fatal("expected the repaired target to match its account")
		}
		if _, ok := sys.getRemoteARN(bucket, &target, ""); ok {
			t.Fatal("a request without credentials must not match an account")
		}
		replacement.AccessKey = "changed"
		current := sys.GetRemoteBucketTargetByArn(ctx, bucket, target.Arn)
		if current.Credentials == nil || current.Credentials.AccessKey != "replacement" || sys.GetRemoteTargetClient(bucket, target.Arn) == nil {
			t.Fatal("expected a repaired target with private credentials")
		}
	})

	t.Run(instanceType+"/superseded cancellation", func(t *testing.T) {
		ctx := t.Context()
		defer sys.Delete(bucket)
		target := newTarget()
		target.ResetID = "current"
		target.Endpoint = remote(t, func() { t.Error("unexpected verification") })
		sys.UpdateAllTargets(bucket, &madmin.BucketTargets{Targets: []madmin.BucketTarget{target}})
		client := sys.GetRemoteTargetClient(bucket, target.Arn)
		hook := func(name string) {
			if name == bucket {
				t.Error("unexpected metadata write")
			}
		}
		lockBucketMetadataAcquireHook.Store(&hook)
		defer lockBucketMetadataAcquireHook.Store(nil)
		if err := clearTargetReset(ctx, bucket, target.Arn, "previous"); err != nil {
			t.Fatal(err)
		}
		if sys.GetRemoteTargetClient(bucket, target.Arn) != client || sys.GetRemoteBucketTargetByArn(ctx, bucket, target.Arn).ResetID != "current" {
			t.Fatal("cancellation changed a later resync")
		}
	})

	t.Run(instanceType+"/site bandwidth", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		defer sys.Delete(bucket)
		target := newTarget()
		target.TargetBucket = bucket
		target.Arn = generateARN(&target, "")
		target.Endpoint = remote(t, func() {})
		sys.UpdateAllTargets(bucket, &madmin.BucketTargets{Targets: []madmin.BucketTarget{target}})
		defer globalBucketMonitor.DeleteBucketThrottle(bucket, target.Arn)
		moved := remote(t, sync.OnceFunc(func() {
			err := sys.UpdateTarget(ctx, bucket, target.Arn, func(current *madmin.BucketTarget) error {
				current.BandwidthLimit = 200_000_000
				return nil
			})
			if err != nil {
				t.Errorf("setting explicit bandwidth: %v", err)
			}
		}))
		before := madmin.PeerInfo{Endpoint: target.URL().String()}
		after := madmin.PeerInfo{
			Endpoint:         "http://" + moved,
			DefaultBandwidth: madmin.BucketBandwidth{IsSet: true, Limit: 100_000_000},
		}
		if err := globalSiteReplicationSys.updateTargetEndpoints(ctx, before, after); err != nil {
			t.Fatal(err)
		}
		current := sys.GetRemoteBucketTargetByArn(ctx, bucket, target.Arn)
		if current.Endpoint != moved || current.BandwidthLimit != 200_000_000 {
			t.Fatal("expected the new site address with the explicit bandwidth")
		}
	})

	t.Run(instanceType+"/superseded site address", func(t *testing.T) {
		ctx := t.Context()
		defer sys.Delete(bucket)
		target := newTarget()
		target.TargetBucket = bucket
		target.Arn = generateARN(&target, "")
		target.Endpoint = remote(t, func() {})
		sys.UpdateAllTargets(bucket, &madmin.BucketTargets{Targets: []madmin.BucketTarget{target}})
		newer := target
		newer.Endpoint = remote(t, func() { t.Error("unexpected verification of a newer address") })
		proposed := remote(t, sync.OnceFunc(func() {
			sys.UpdateAllTargets(bucket, &madmin.BucketTargets{Targets: []madmin.BucketTarget{newer}})
		}))
		hook := func(name string) {
			if name == bucket {
				t.Error("unexpected save of a superseded address")
			}
		}
		lockBucketMetadataAcquireHook.Store(&hook)
		defer lockBucketMetadataAcquireHook.Store(nil)
		before := madmin.PeerInfo{Endpoint: target.URL().String()}
		after := madmin.PeerInfo{Endpoint: "http://" + proposed}
		if err := globalSiteReplicationSys.updateTargetEndpoints(ctx, before, after); err != nil {
			t.Fatal(err)
		}
		if sys.GetRemoteBucketTargetByArn(ctx, bucket, target.Arn).Endpoint != newer.Endpoint {
			t.Fatal("expected the latest address to remain configured")
		}
	})

	t.Run(instanceType+"/queued save", func(t *testing.T) {
		ctx := t.Context()
		defer sys.Delete(bucket)
		target := newTarget()
		target.Endpoint = remote(t, func() {})
		if err := sys.SetTarget(ctx, bucket, &target); err != nil {
			t.Fatal(err)
		}
		if err := sys.SetTarget(ctx, bucket, &target); !errors.Is(err, BucketRemoteAlreadyExists{Bucket: target.TargetBucket}) {
			t.Fatalf("expected duplicate target, got %v", err)
		}
		// Complete a removal and its save immediately before the first
		// writer acquires metadata.lock. Its save must also see the removal.
		hook := func(name string) {
			if name != bucket || lockBucketMetadataAcquireHook.Swap(nil) == nil {
				return
			}
			if err := sys.RemoveTarget(ctx, bucket, target.Arn); err != nil {
				t.Fatal(err)
			}
			if err := globalBucketMetadataSys.UpdateBucketTargets(ctx, bucket); err != nil {
				t.Fatal(err)
			}
		}
		lockBucketMetadataAcquireHook.Store(&hook)
		defer lockBucketMetadataAcquireHook.Store(nil)
		if err := globalBucketMetadataSys.UpdateBucketTargets(ctx, bucket); err != nil {
			t.Fatal(err)
		}
		meta, err := globalBucketMetadataSys.GetConfigFromDisk(ctx, bucket)
		if err != nil || meta.bucketTargetConfig == nil || !meta.bucketTargetConfig.Empty() || len(meta.BucketTargetsConfigJSON) == 0 {
			t.Fatalf("expected an explicitly empty list after both saves: %v", err)
		}
		if lockBucketMetadataAcquireHook.Load() != nil || meta.BucketTargetsConfigUpdatedAt.IsZero() || !meta.BucketTargetsConfigUpdatedAt.Equal(meta.BucketTargetsConfigMetaUpdatedAt) {
			t.Fatal("expected a locked save with matching timestamps")
		}
	})
}
