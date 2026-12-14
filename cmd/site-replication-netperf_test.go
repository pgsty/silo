// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/auth"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/mux"
	"github.com/pgsty/silo-pkg/v3/policy"
)

func setSiteNetPerfTestState(t *testing.T, enabled bool, state srState) {
	t.Helper()
	c := &globalSiteReplicationSys
	c.Lock()
	oldEnabled, oldState := c.enabled, c.state
	c.enabled, c.state = enabled, state
	c.Unlock()
	t.Cleanup(func() {
		c.Lock()
		c.enabled, c.state = oldEnabled, oldState
		c.Unlock()
		globalSiteNetPerfRX.Reset()
	})
}

func TestSiteNetPerfAuthorization(t *testing.T) {
	ctx, sys := iamAdminFixture(t)
	user := iamAdminUser(ctx, t, sys, "netperf-user", "readwrite")
	setSiteNetPerfTestState(t, false, srState{})
	const priorRX = 42
	atomic.StoreUint64(&globalSiteNetPerfRX.RX, priorRX)
	api := adminAPIHandlers{}
	for _, op := range []struct {
		path    string
		handler http.HandlerFunc
	}{
		{adminAPISiteReplicationDevNull, api.SiteReplicationDevNull},
		{adminAPISiteReplicationNetPerf, api.SiteReplicationNetPerf},
	} {
		path := adminPathPrefix + adminAPIVersionPrefix + op.path
		for _, cred := range []auth.Credentials{{}, user} {
			rec := iamAdminCall(t, cred, http.MethodPost, path, nil, nil, op.handler)
			assertIAMAdminStatus(t, op.path, rec, http.StatusForbidden)
		}
		rec := iamAdminCall(t, globalActiveCred, http.MethodPost, path, nil, nil, op.handler)
		assertIAMAdminStatus(t, op.path, rec, http.StatusNotImplemented)
	}
	if globalSiteNetPerfRX.ActiveConnections() != 0 || atomic.LoadUint64(&globalSiteNetPerfRX.RX) != priorRX {
		t.Fatal("rejected requests changed the receive counters")
	}
	if got := siteNetperf(ctx, time.Second); got.Error != errSRNotEnabled.Error() {
		t.Fatalf("disabled site returned %+v", got)
	}
}

func TestSiteNetPerfSignedPeerRequests(t *testing.T) {
	ctx, sys := iamAdminFixture(t)
	batchAuthzPolicy(ctx, t, sys, "netperf-peer", fmt.Sprintf(`{"Effect":"Allow","Action":["%s"]}`, policy.SiteReplicationOperationAction))
	parent := iamAdminUser(ctx, t, sys, "netperf-parent", "netperf-peer")
	cred, _, err := sys.NewServiceAccount(ctx, parent.AccessKey, nil, newServiceAccountOpts{
		accessKey: siteReplicatorSvcAcc, secretKey: "netperf-test-secret", allowSiteReplicatorAccount: true,
	})
	mustIAM(t, err)

	oldDuration := globalNetPerfMinDuration
	globalNetPerfMinDuration = time.Millisecond
	defer func() { globalNetPerfMinDuration = oldDuration }()

	// Use a single local site so the two real peer calls exercise the admin
	// router without starting additional senders.
	router := mux.NewRouter()
	registerAdminRouter(router, true)
	peer := httptest.NewServer(replicationTestPeerHandler(router.ServeHTTP))
	defer peer.Close()
	id := globalDeploymentID()
	state := srState{
		ServiceAccountAccessKey: cred.AccessKey,
		Peers:                   map[string]madmin.PeerInfo{id: {DeploymentID: id, Endpoint: peer.URL}},
	}
	setSiteNetPerfTestState(t, true, state)

	const prefix = adminPathPrefix + adminAPIVersionPrefix
	const size = 256*1024 + 1
	stream := io.LimitReader(&netperfReader{buf: make([]byte, 32*1024)}, size)
	result := perfNetRequest(ctx, id, prefix+adminAPISiteReplicationDevNull, stream)
	if rx := atomic.LoadUint64(&globalSiteNetPerfRX.RX); result.Error != "" || rx != size {
		t.Fatalf("peer received %d bytes, want %d, result %+v", rx, size, result)
	}
	result = perfNetRequest(ctx, id, prefix+adminAPISiteReplicationNetPerf, nil)
	if result.Error != "" || result.RX != size || result.TXTotalDuration != globalNetPerfMinDuration {
		t.Fatalf("unexpected peer sample %+v", result)
	}

	const data = "site performance sample"
	for _, tc := range []struct {
		name, sha256, md5 string
		want              int
	}{
		{"valid MD5", unsignedPayload, getMD5HashBase64([]byte(data)), http.StatusNoContent},
		{"MD5 mismatch", unsignedPayload, getMD5HashBase64(nil), http.StatusBadRequest},
		{"SHA256 mismatch", getSHA256Hash([]byte("another sample")), "", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, peer.URL+prefix+adminAPISiteReplicationDevNull, strings.NewReader(data))
			req.Header.Set(xhttp.AmzContentSha256, tc.sha256)
			if tc.md5 != "" {
				req.Header.Set(xhttp.ContentMD5, tc.md5)
			}
			mustIAM(t, signRequestV4(req, cred.AccessKey, cred.SecretKey))
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			assertIAMAdminStatus(t, tc.name, rec, tc.want)
		})
	}

	t.Run("disabled peer", func(t *testing.T) {
		setSiteNetPerfTestState(t, false, state)
		result := perfNetRequest(ctx, id, prefix+adminAPISiteReplicationNetPerf, nil)
		if !strings.Contains(result.Error, "501") {
			t.Fatalf("expected peer HTTP status, got %+v", result)
		}
	})
}

func TestSiteNetPerfCancellation(t *testing.T) {
	id := globalDeploymentID()
	setSiteNetPerfTestState(t, true, srState{Peers: map[string]madmin.PeerInfo{id: {DeploymentID: id}}})
	for _, tc := range []struct {
		name     string
		duration time.Duration
	}{
		{"sampling", time.Minute},
		{"waiting for receivers", time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rx := &globalSiteNetPerfRX
				rx.Connect()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				const delay = 1500 * time.Millisecond
				start := time.Now()
				time.AfterFunc(delay, cancel)
				result := siteNetperf(ctx, tc.duration)
				// The canceled receiver finishes after the sample has returned.
				atomic.AddUint64(&rx.RX, 10)
				rx.Disconnect()
				if elapsed := time.Since(start); elapsed != delay || result.Error != context.Canceled.Error() {
					t.Fatalf("site sample returned after %v with %+v", elapsed, result)
				}

				time.Sleep(time.Second)
				rx.Connect()
				atomic.AddUint64(&rx.RX, 123)
				time.Sleep(time.Second)
				rx.Disconnect()
				if sample, elapsed := rx.Reset(); sample != 123 || elapsed != time.Second {
					t.Fatalf("next sample got %d bytes in %v", sample, elapsed)
				}
			})
		})
	}
}
