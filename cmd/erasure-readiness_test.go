// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/minio/minio/internal/dsync"
	xhttp "github.com/minio/minio/internal/http"
)

type readinessLocker struct {
	dsync.NetLocker
	online bool
}

func (l readinessLocker) IsOnline() bool { return l.online }

func TestReadinessLocalQuorum(t *testing.T) {
	z := configPools(t, 4, 4)
	p := z.serverPools[1]
	if !p.localQuorumReady(2, false) || p.hasUnattachedDisk() {
		t.Fatal("freshly attached pool lacks quorum")
	}
	restore := offlineDrives(z, 1, 0)
	defer restore()
	if !p.localQuorumReady(2, false) || !p.hasUnattachedDisk() || p.localQuorumReady(0, false) {
		t.Fatal("require write quorum for the configured parity, not every drive")
	}
	online := readinessLocker{online: true}
	offline := readinessLocker{}
	previous := p.erasureLockers
	defer func() { p.erasureLockers = previous }()
	p.erasureLockers = setsDsyncLockers{{online, online, offline, offline}}
	if p.localQuorumReady(2, true) {
		t.Fatal("only half of write lockers are connected")
	}
	p.erasureLockers[0][2] = online
	if !p.localQuorumReady(2, true) {
		t.Fatal("degraded pool with lock and data quorum should be available")
	}
	defer offlineDrives(z, 1, 1)()
	if p.localQuorumReady(2, true) {
		t.Fatal("read quorum alone must not be sufficient")
	}
}

func TestReadinessBootstrap(t *testing.T) {
	z := configPools(t, 4, 4)
	setTestStandardParity(t, 2)
	metadata, iam := globalBucketMetadataSys, globalIAMSys
	defer func() { globalBucketMetadataSys, globalIAMSys = metadata, iam }()
	globalBucketMetadataSys = NewBucketMetadataSys()
	globalIAMSys = NewIAMSys()
	probe := func(handler http.HandlerFunc, peer bool, want int) {
		t.Helper()
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			r := httptest.NewRequest(method, "/minio/health/ready", nil)
			if peer {
				r.Header.Set(xhttp.MinIOPeerCall, "true")
			}
			w := httptest.NewRecorder()
			handler(w, r)
			if w.Code != want {
				t.Fatalf("%s: got HTTP %d, want %d, headers %v", method, w.Code, want, w.Header())
			}
		}
	}
	setObjectLayer(nil)
	defer setObjectLayer(z)
	probe(ReadinessCheckHandler, false, http.StatusServiceUnavailable)
	probe(ReadinessCheckHandler, true, http.StatusOK)
	probe(LivenessCheckHandler, false, http.StatusOK)
	setObjectLayer(z)
	probe(ReadinessCheckHandler, false, http.StatusServiceUnavailable)
	globalBucketMetadataSys.initialized = true
	probe(ReadinessCheckHandler, false, http.StatusServiceUnavailable)
	globalIAMSys.store = &IAMStoreSys{}
	probe(ReadinessCheckHandler, false, http.StatusServiceUnavailable)
	close(globalIAMSys.configLoaded)
	probe(ReadinessCheckHandler, false, http.StatusOK)
	func() {
		freezeServices()
		defer unfreezeServices()
		probe(ReadinessCheckHandler, false, http.StatusServiceUnavailable)
		probe(LivenessCheckHandler, false, http.StatusOK)
	}()
	func() {
		defer offlineDrives(z, 1, 0, 1)()
		probe(ReadinessCheckHandler, false, http.StatusServiceUnavailable)
		probe(ReadinessCheckHandler, true, http.StatusOK)
		probe(LivenessCheckHandler, false, http.StatusOK)
	}()
	probe(ReadinessCheckHandler, false, http.StatusOK)
}
