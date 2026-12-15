// Copyright (c) 2026 Feng Ruohang
//
// This file is part of Silo Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio/internal/auth"
	objectlock "github.com/minio/minio/internal/bucket/object/lock"
	xhttp "github.com/minio/minio/internal/http"
)

// configPools starts one pool per entry, each a single set of that many drives.
func configPools(t *testing.T, drives ...int) *erasureServerPools {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	total := 0
	for _, n := range drives {
		total += n
	}
	dirs, err := getRandomDisks(total)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	var endpoints EndpointServerPools
	next := 0
	for i, n := range drives {
		endpoints = append(endpoints, mustGetPoolEndpoints(i, dirs[next:next+n]...)...)
		next += n
	}
	// Initialization installs the new object layer; restore the one before.
	previous := newObjectLayerFn()
	obj, _, err := initObjectLayer(ctx, endpoints)
	if err != nil {
		cancel()
		removeRoots(dirs)
		setObjectLayer(previous)
		t.Fatal(err)
	}
	z := obj.(*erasureServerPools)
	setObjectLayer(z)
	t.Cleanup(func() { cancel(); z.Shutdown(context.Background()); removeRoots(dirs); setObjectLayer(previous) })
	return z
}

// offlineDrives takes the given drives of a pool's first set offline.
func offlineDrives(z *erasureServerPools, pool int, drives ...int) (restore func()) {
	p := z.serverPools[pool]
	p.erasureDisksMu.Lock()
	saved := append([]StorageAPI(nil), p.erasureDisks[0]...)
	for _, i := range drives {
		p.erasureDisks[0][i] = OfflineDisk
	}
	p.erasureDisksMu.Unlock()
	return func() {
		p.erasureDisksMu.Lock()
		copy(p.erasureDisks[0], saved)
		p.erasureDisksMu.Unlock()
	}
}

// A configuration object is rewritten in the pool that holds it, and a read
// never returns an older copy while a pool that may hold a newer one cannot
// answer. A rewrite placed by capacity left the previous revision in the other
// pool; with the pool holding the new revision unreadable, an update read the
// previous one and saved it back as the newest revision.
func TestConfigRewriteStaysInItsPool(t *testing.T) {
	z := configPools(t, 4, 4)
	ctx := t.Context()
	read := func(store objectIO, object string) (string, error) {
		data, err := readConfig(ctx, store, object)
		return string(data), err
	}

	// Copies left in two pools by an earlier release, the newer one in pool 1.
	const object = "config/rewrite-test/split"
	now := UTCNow()
	for p, body := range []string{"rev1", "rev2"} {
		opts := ObjectOptions{MaxParity: true, MTime: now.Add(time.Duration(p-2) * time.Minute)}
		if err := saveConfigWithOpts(ctx, z.serverPools[p], object, []byte(body), opts); err != nil {
			t.Fatal(err)
		}
	}
	// Pool 1 below read quorum: the read fails, so an update that reads
	// before it writes saves nothing.
	restore := offlineDrives(z, 1, 0, 1, 2)
	visible, lookupErr := read(z, object)
	var updateErr error
	if lookupErr == nil {
		updateErr = saveConfig(ctx, z, object, []byte(visible+"-edited"))
	}
	restore()
	if !isErrReadQuorum(lookupErr) {
		t.Fatalf("newer copy unreadable: read %q err=%v (update err=%v), want a read quorum error", visible, lookupErr, updateErr)
	}
	if body, err := read(z, object); err != nil || body != "rev2" {
		t.Fatalf("after recovery: body=%q err=%v, want rev2", body, err)
	}
	// The next rewrite retires the older copy.
	if err := saveConfig(ctx, z, object, []byte("rev3")); err != nil {
		t.Fatal(err)
	}
	if _, err := read(z.serverPools[0], object); !errors.Is(err, errConfigNotFound) {
		t.Fatalf("pool 0 still holds the older revision: err=%v", err)
	}
	if body, err := read(z.serverPools[1], object); err != nil || body != "rev3" {
		t.Fatalf("pool 1: body=%q err=%v", body, err)
	}

	// The only copy is unreadable: an error, never an older revision.
	restore = offlineDrives(z, 1, 0, 1, 2)
	_, readErr := read(z, object)
	writeErr := saveConfig(ctx, z, object, []byte("rev4"))
	restore()
	if !isErrReadQuorum(readErr) || !isErrWriteQuorum(writeErr) {
		t.Fatalf("home pool below quorum: read err=%v, rewrite err=%v", readErr, writeErr)
	}
	if body, err := read(z, object); err != nil || body != "rev3" {
		t.Fatalf("after recovery: body=%q err=%v", body, err)
	}

	// Half of the drives offline in a pool without a copy: a MaxParity write
	// needs a majority, so the silent drives cannot hold one. Reads and
	// rewrites proceed.
	restore = offlineDrives(z, 0, 0, 1)
	writeErr = saveConfig(ctx, z, object, []byte("rev5"))
	body, readErr := read(z, object)
	restore()
	if writeErr != nil || readErr != nil || body != "rev5" {
		t.Fatalf("other pool half offline: rewrite err=%v, body=%q read err=%v", writeErr, body, readErr)
	}

	// Half of the home set's drives offline: the copy stays readable, but a
	// rewrite needs a majority of that set, as with one pool, and is not
	// placed in another pool.
	restore = offlineDrives(z, 1, 0, 1)
	body, readErr = read(z, object)
	writeErr = saveConfig(ctx, z, object, []byte("rev-half"))
	restore()
	if readErr != nil || body != "rev5" || !isErrWriteQuorum(writeErr) {
		t.Fatalf("home set half offline: body=%q read err=%v, rewrite err=%v; want rev5 and a write quorum error", body, readErr, writeErr)
	}
	if _, err := read(z.serverPools[0], object); !errors.Is(err, errConfigNotFound) {
		t.Fatalf("rewrite with the home set half offline left a copy in pool 0: err=%v", err)
	}

	// Another pool below read quorum may hold a newer copy: the read fails.
	restore = offlineDrives(z, 0, 0, 1, 2)
	_, readErr = read(z, object)
	restore()
	if !isErrReadQuorum(readErr) {
		t.Fatalf("other pool below read quorum: read err=%v, want a read quorum error", readErr)
	}

	// Rebalance never moves the metadata bucket, so a rewrite stays in a
	// rebalancing pool instead of leaving its previous revision there.
	z.rebalMu.Lock()
	z.rebalMeta = &rebalanceMeta{PoolStats: []*rebalanceStats{
		{},
		{Participating: true, Info: rebalanceInfo{Status: rebalStarted}},
	}}
	z.rebalMu.Unlock()
	writeErr = saveConfig(ctx, z, object, []byte("rev6"))
	z.rebalMu.Lock()
	z.rebalMeta = nil
	z.rebalMu.Unlock()
	if writeErr != nil {
		t.Fatalf("rewrite during rebalance: %v", writeErr)
	}
	if _, err := read(z.serverPools[0], object); !errors.Is(err, errConfigNotFound) {
		t.Fatalf("rewrite during rebalance left a copy in pool 0: err=%v", err)
	}
	if body, err := read(z.serverPools[1], object); err != nil || body != "rev6" {
		t.Fatalf("pool 1 after rewrite during rebalance: body=%q err=%v", body, err)
	}
}

// A pool counts as holding no copy only if ceil(N/2) of its set's drives
// report the object missing: a MaxParity write commits on floor(N/2)+1
// drives. Half of an even set offline stays readable; on an odd set one more
// drive must answer, since the silent ones can hold a committed copy.
func TestConfigReadProvesAbsence(t *testing.T) {
	const key = "config/absence-test/weekday"
	run := func(t *testing.T, drives int, offline []int, wantReadable bool) {
		z := configPools(t, drives, drives)
		ctx := t.Context()
		if err := saveConfig(ctx, z.serverPools[0], key, []byte("monday")); err != nil {
			t.Fatal(err)
		}
		restore := offlineDrives(z, 1, offline...)
		data, err := readConfig(ctx, z, key)
		restore()
		if wantReadable && (err != nil || string(data) != "monday") {
			t.Fatalf("%d of %d drives offline in the pool without a copy: read %q err=%v, want monday", len(offline), drives, data, err)
		}
		if !wantReadable && !isErrReadQuorum(err) {
			t.Fatalf("%d of %d drives offline in the pool without a copy: read %q err=%v, want a read quorum error", len(offline), drives, data, err)
		}
	}
	t.Run("even set, half offline", func(t *testing.T) { run(t, 8, []int{0, 1, 2, 3}, true) })
	t.Run("odd set, four of nine offline", func(t *testing.T) { run(t, 9, []int{0, 1, 2, 3}, true) })
	t.Run("odd set, five of nine offline", func(t *testing.T) { run(t, 9, []int{0, 1, 2, 3, 4}, false) })

	// The five silent drives of a nine-drive set can hold a committed copy.
	t.Run("odd set, copy on the silent drives", func(t *testing.T) {
		z := configPools(t, 9, 9)
		ctx := t.Context()
		now := UTCNow()
		if err := saveConfigWithOpts(ctx, z.serverPools[0], key, []byte("rev1"), ObjectOptions{MaxParity: true, MTime: now.Add(-2 * time.Minute)}); err != nil {
			t.Fatal(err)
		}
		restore := offlineDrives(z, 1, 0, 1, 2, 3)
		err := saveConfigWithOpts(ctx, z.serverPools[1], key, []byte("rev2"), ObjectOptions{MaxParity: true, MTime: now.Add(-time.Minute)})
		restore()
		if err != nil {
			t.Fatalf("commit rev2 on five of nine drives: %v", err)
		}
		restore = offlineDrives(z, 1, 4, 5, 6, 7, 8)
		data, err := readConfig(ctx, z, key)
		restore()
		if !isErrReadQuorum(err) {
			t.Fatalf("drives holding rev2 offline: read %q err=%v, want a read quorum error", data, err)
		}
		if data, err := readConfig(ctx, z, key); err != nil || string(data) != "rev2" {
			t.Fatalf("after recovery: read %q err=%v, want rev2", data, err)
		}
	})
}

// An identity left in two pools by an earlier release: pool 0 holds the older
// revision with the key enabled, pool 1 the newer one that disabled it. While
// pool 1 is unreadable, an unrelated edit must not save the enabled revision
// back as the newest one.
func TestConfigSplitIdentityStaysDisabled(t *testing.T) {
	z := configPools(t, 4, 4)
	ctx := t.Context()
	store := newIAMObjectStore(z, MinIOUsersSysType)
	const accessKey = "leakedkey"
	identity := getUserIdentityPath(accessKey, regUser)
	now := UTCNow()
	for p, status := range []string{auth.AccountOn, auth.AccountOff} {
		at := now.Add(time.Duration(p-2) * time.Minute)
		data, err := json.Marshal(UserIdentity{Version: 1, UpdatedAt: at, Credentials: auth.Credentials{
			AccessKey: accessKey, SecretKey: "secretsecretsecret", Status: status,
		}})
		if err != nil {
			t.Fatal(err)
		}
		if err := saveConfigWithOpts(ctx, z.serverPools[p], identity, data, ObjectOptions{MaxParity: true, MTime: at}); err != nil {
			t.Fatal(err)
		}
	}

	restore := offlineDrives(z, 1, 0, 1, 2)
	var during UserIdentity
	loadErr := store.loadIAMConfig(ctx, &during, identity)
	editErr := saveIAMRevision(ctx, store, identity, &iamIdentityEdit{accessKey: accessKey, edit: func(u *UserIdentity) error {
		u.Credentials.Description = "unrelated edit"
		return nil
	}})
	restore()
	if !isErrReadQuorum(loadErr) || editErr == nil {
		t.Fatalf("newer identity unreadable: load status=%q err=%v, edit err=%v; want both to fail", during.Credentials.Status, loadErr, editErr)
	}
	var after UserIdentity
	if err := store.loadIAMConfig(ctx, &after, identity); err != nil || after.Credentials.Status != auth.AccountOff {
		t.Fatalf("after recovery: status=%q err=%v, want the key still disabled", after.Credentials.Status, err)
	}
}

type usageReadErrors struct {
	ObjectLayer
	errs map[string]error
}

func (u usageReadErrors) GetObjectNInfo(_ context.Context, bucket, object string, _ *HTTPRangeSpec, _ http.Header, _ ObjectOptions) (*GetObjectReader, error) {
	return nil, u.errs[object]
}

// Usage that cannot be read is not zero usage: hard quotas would then admit
// every write. Without a backup the read error is returned, and the quota
// cache keeps its last value.
func TestDataUsageUnreadableIsNotEmpty(t *testing.T) {
	ctx := t.Context()
	missing := ObjectNotFound{Bucket: minioMetaBucket}
	unreadable := InsufficientReadQuorum{Bucket: minioMetaBucket, Err: errErasureReadQuorum, Type: RQInsufficientOnlineDrives}
	if _, err := loadDataUsageFromBackend(ctx, usageReadErrors{errs: map[string]error{
		dataUsageObjNamePath: unreadable, dataUsageObjNamePath + ".bkp": missing,
	}}); !isErrReadQuorum(err) {
		t.Fatalf("unreadable usage without a backup: err=%v, want a read quorum error", err)
	}
	if usage, err := loadDataUsageFromBackend(ctx, usageReadErrors{errs: map[string]error{
		dataUsageObjNamePath: missing, dataUsageObjNamePath + ".bkp": missing,
	}}); err != nil || usage.ObjectsTotalCount != 0 {
		t.Fatalf("no usage yet: usage=%+v err=%v, want empty usage", usage, err)
	}
}

// A bucket's Object Lock configuration left in two pools by an earlier
// release: pool 0 without a default retention, pool 1 with 30 days
// COMPLIANCE. While pool 1 is unreadable, updates and uploads that would rely
// on the older configuration fail; after recovery both the rule and the new tag
// apply, and new versions carry the retention.
func TestMultiPoolLegacySplitBucketObjectLockHTTP(t *testing.T) {
	z := configPools(t, 4, 4)
	ctx := t.Context()

	bucket, router, err := initAPIHandlerTest(ctx, z, nil, MakeBucketOptions{LockEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	signedReq := func(method, rawURL string, body []byte, extraHeaders map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		req, err := newTestSignedRequestV4(method, rawURL, int64(len(body)), bytes.NewReader(body), globalActiveCred.AccessKey, globalActiveCred.SecretKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range extraHeaders {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req.WithContext(ctx))
		return rec
	}
	versionID := func(rec *httptest.ResponseRecorder) string {
		if vals := rec.Header()[xhttp.AmzVersionID]; len(vals) > 0 {
			return vals[0]
		}
		return rec.Header().Get(xhttp.AmzVersionID)
	}

	// Seed the split: rev1 (lock enabled, no rule) in pool 0, rev2 (30 days
	// COMPLIANCE) in pool 1, then drop the cached metadata.
	metaKey := path.Join(bucketMetaPrefix, bucket, bucketMetadataFile)
	rev1, err := readConfig(ctx, z, metaKey)
	if err != nil {
		t.Fatal(err)
	}
	const lock30d = `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>`
	if _, err := globalBucketMetadataSys.Update(ctx, bucket, objectLockConfig, []byte(lock30d)); err != nil {
		t.Fatal(err)
	}
	rev2, err := readConfig(ctx, z, metaKey)
	if err != nil {
		t.Fatal(err)
	}
	base := UTCNow().Add(-2 * time.Minute)
	if err := saveConfigWithOpts(ctx, z.serverPools[0], metaKey, rev1, ObjectOptions{MaxParity: true, MTime: base}); err != nil {
		t.Fatal(err)
	}
	if err := saveConfigWithOpts(ctx, z.serverPools[1], metaKey, rev2, ObjectOptions{MaxParity: true, MTime: base.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	globalBucketMetadataSys.Remove(bucket)

	tagXML := []byte(`<Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><TagSet><Tag><Key>env</Key><Value>prod</Value></Tag></TagSet></Tagging>`)
	tagMD5 := md5.Sum(tagXML)
	tagHeaders := map[string]string{xhttp.ContentMD5: base64.StdEncoding.EncodeToString(tagMD5[:])}

	// Pool 1 below read quorum, nothing cached: neither the tag update nor an
	// upload may proceed on the older configuration.
	restore := offlineDrives(z, 1, 0, 1, 2)
	tagResp := signedReq(http.MethodPut, getMakeBucketURL("", bucket)+"?tagging", tagXML, tagHeaders)
	coldPut := signedReq(http.MethodPut, getPutObjectURL("", bucket, "cold-during-outage"), []byte("backup-cold"), nil)
	restore()
	if tagResp.Code != http.StatusServiceUnavailable {
		t.Fatalf("PutBucketTagging while the newer configuration is unreadable: HTTP %d %s, want 503", tagResp.Code, tagResp.Body.String())
	}
	// Refused because the configuration cannot be loaded, not because of
	// where the object itself would be written.
	if coldPut.Code != http.StatusServiceUnavailable || !strings.Contains(coldPut.Body.String(), "XMinioBucketMetadataNotInitialized") {
		t.Fatalf("PutObject with no cached configuration: HTTP %d %s, want 503 XMinioBucketMetadataNotInitialized", coldPut.Code, coldPut.Body.String())
	}

	// The cached configuration and a named version remain available.
	// Without the other pool, the latest version cannot be established.
	if resp := signedReq(http.MethodGet, getMakeBucketURL("", bucket)+"?object-lock", nil, nil); resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), "<Days>30</Days>") {
		t.Fatalf("GetObjectLockConfiguration after recovery: HTTP %d %s", resp.Code, resp.Body.String())
	}
	restoreCap := conditionalPutPool(t, z, "existing-backup", 0)
	existingBefore := UTCNow().Truncate(time.Second)
	existingPut := signedReq(http.MethodPut, getPutObjectURL("", bucket, "existing-backup"), []byte("backup-existing"), nil)
	restoreCap()
	existingVID := versionID(existingPut)
	if existingPut.Code != http.StatusOK || existingVID == "" {
		t.Fatalf("PutObject existing-backup: HTTP %d version=%q %s", existingPut.Code, existingVID, existingPut.Body.String())
	}
	restore = offlineDrives(z, 1, 0, 1, 2)
	warmURL := getPutObjectURL("", bucket, "existing-backup")
	warmLatest := signedReq(http.MethodGet, warmURL, nil, nil)
	warmGet := signedReq(http.MethodGet, warmURL+"?versionId="+existingVID, nil, nil)
	warmLock := signedReq(http.MethodGet, getMakeBucketURL("", bucket)+"?object-lock", nil, nil)
	restore()
	if warmLatest.Code != http.StatusServiceUnavailable {
		t.Fatalf("latest GET while a pool cannot answer: HTTP %d, want 503", warmLatest.Code)
	}
	if warmGet.Code != http.StatusOK || warmGet.Body.String() != "backup-existing" {
		t.Fatalf("GetObject from the healthy pool during the outage: HTTP %d %q", warmGet.Code, warmGet.Body.String())
	}
	if warmLock.Code != http.StatusOK || !strings.Contains(warmLock.Body.String(), "<Days>30</Days>") {
		t.Fatalf("cached GetObjectLockConfiguration during the outage: HTTP %d %s", warmLock.Code, warmLock.Body.String())
	}

	// After recovery the retried tag update succeeds, retires the older copy
	// and keeps the rule.
	if resp := signedReq(http.MethodPut, getMakeBucketURL("", bucket)+"?tagging", tagXML, tagHeaders); resp.Code != http.StatusOK && resp.Code != http.StatusNoContent {
		t.Fatalf("PutBucketTagging after recovery: HTTP %d %s", resp.Code, resp.Body.String())
	}
	if _, err := readConfig(ctx, z.serverPools[0], metaKey); !errors.Is(err, errConfigNotFound) {
		t.Fatalf("older .metadata.bin left in pool 0: err=%v", err)
	}
	if resp := signedReq(http.MethodGet, getMakeBucketURL("", bucket)+"?tagging", nil, nil); resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), "<Value>prod</Value>") {
		t.Fatalf("GetBucketTagging after recovery: HTTP %d %s", resp.Code, resp.Body.String())
	}
	if resp := signedReq(http.MethodGet, getMakeBucketURL("", bucket)+"?object-lock", nil, nil); resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), "<Mode>COMPLIANCE</Mode>") || !strings.Contains(resp.Body.String(), "<Days>30</Days>") {
		t.Fatalf("GetObjectLockConfiguration after the tag update: HTTP %d %s", resp.Code, resp.Body.String())
	}

	// A version written after a cold load carries the default retention.
	globalBucketMetadataSys.Remove(bucket)
	putBefore := UTCNow().Truncate(time.Second)
	put := signedReq(http.MethodPut, getPutObjectURL("", bucket, "backup-after-recovery"), []byte("backup-payload"), nil)
	putAfter := UTCNow().Add(time.Second)
	vid := versionID(put)
	if put.Code != http.StatusOK || vid == "" {
		t.Fatalf("PutObject after recovery: HTTP %d version=%q %s", put.Code, vid, put.Body.String())
	}
	checkRetention := func(key, versionID string, start, end time.Time) {
		t.Helper()
		resp := signedReq(http.MethodGet, getPutObjectURL("", bucket, key)+"?retention&versionId="+versionID, nil, nil)
		if resp.Code != http.StatusOK {
			t.Fatalf("GetObjectRetention(%s, %s): HTTP %d %s", key, versionID, resp.Code, resp.Body.String())
		}
		var ret objectlock.ObjectRetention
		if err := xml.Unmarshal(resp.Body.Bytes(), &ret); err != nil {
			t.Fatalf("parse retention %q: %v", resp.Body.String(), err)
		}
		lo, hi := start.Add(30*24*time.Hour), end.Add(30*24*time.Hour)
		if ret.Mode != objectlock.RetCompliance || ret.RetainUntilDate.Before(lo) || ret.RetainUntilDate.After(hi) {
			t.Fatalf("retention of %s/%s = %s until %v, want COMPLIANCE until [%v, %v]", key, versionID, ret.Mode, ret.RetainUntilDate.Time, lo, hi)
		}
	}
	checkRetention("existing-backup", existingVID, existingBefore, putAfter)
	checkRetention("backup-after-recovery", vid, putBefore, putAfter)

	// The refused upload left neither a version nor a delete marker.
	list := signedReq(http.MethodGet, getMakeBucketURL("", bucket)+"?versions&prefix=cold-during-outage", nil, nil)
	if list.Code != http.StatusOK || strings.Contains(list.Body.String(), "<Version>") || strings.Contains(list.Body.String(), "<DeleteMarker>") {
		t.Fatalf("refused upload left versions or markers: HTTP %d %s", list.Code, list.Body.String())
	}
}
