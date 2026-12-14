// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"archive/tar"
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	polplugin "github.com/minio/minio/internal/config/policy/plugin"
	xhttp "github.com/minio/minio/internal/http"
	xnet "github.com/pgsty/silo-pkg/v3/net"
	"github.com/pgsty/silo-pkg/v3/policy"
)

type recordedAuthzCall struct {
	Action     policy.Action
	BucketName string
	ObjectName string
}

type recordedHTTPReq struct {
	Method     string
	RequestURI string
	Path       string
	Query      string
	Snowball   bool
}

func startRecordingAuthzPlugin(t *testing.T, denyFn func(policy.Args) bool) *[]recordedAuthzCall {
	t.Helper()
	var mu sync.Mutex
	var calls []recordedAuthzCall
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Input policy.Args `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode authz plugin input: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		calls = append(calls, recordedAuthzCall{
			Action:     payload.Input.Action,
			BucketName: payload.Input.BucketName,
			ObjectName: payload.Input.ObjectName,
		})
		mu.Unlock()
		allowed := denyFn == nil || !denyFn(payload.Input)
		if allowed {
			io.WriteString(w, `{"result":true}`)
		} else {
			io.WriteString(w, `{"result":false}`)
		}
	}))
	t.Cleanup(srv.Close)
	pluginURL, err := xnet.ParseHTTPURL(srv.URL)
	mustIAM(t, err)
	prev := newGlobalAuthZPluginFn()
	setGlobalAuthZPlugin(polplugin.New(polplugin.Args{
		URL:         pluginURL,
		CloseRespFn: func(rc io.ReadCloser) { rc.Close() },
	}))
	t.Cleanup(func() { setGlobalAuthZPlugin(prev) })
	return &calls
}

func putVersionedObjectBytes(t *testing.T, obj ObjectLayer, bucket, key string, data []byte) ObjectInfo {
	t.Helper()
	oi, err := obj.PutObject(t.Context(), bucket, key,
		mustGetPutObjReader(t, bytes.NewReader(data), int64(len(data)), "", ""),
		ObjectOptions{Versioned: true})
	if err != nil {
		t.Fatalf("PutObject(%s, %q): %v", bucket, key, err)
	}
	return oi
}

func putVersionedMultipartObject(t *testing.T, obj ObjectLayer, bucket, key string, parts ...[]byte) ObjectInfo {
	t.Helper()
	res, err := obj.NewMultipartUpload(t.Context(), bucket, key, ObjectOptions{Versioned: true})
	if err != nil {
		t.Fatalf("NewMultipartUpload(%s, %q): %v", bucket, key, err)
	}
	completed := make([]CompletePart, 0, len(parts))
	for i, p := range parts {
		pi, err := obj.PutObjectPart(t.Context(), bucket, key, res.UploadID, i+1,
			mustGetPutObjReader(t, bytes.NewReader(p), int64(len(p)), "", ""), ObjectOptions{})
		if err != nil {
			t.Fatalf("PutObjectPart(%s, %q, part=%d): %v", bucket, key, i+1, err)
		}
		completed = append(completed, CompletePart{PartNumber: pi.PartNumber, ETag: pi.ETag})
	}
	oi, err := obj.CompleteMultipartUpload(t.Context(), bucket, key, res.UploadID, completed, ObjectOptions{Versioned: true})
	if err != nil {
		t.Fatalf("CompleteMultipartUpload(%s, %q): %v", bucket, key, err)
	}
	return oi
}

func readVersionedObjectBytes(t *testing.T, obj ObjectLayer, bucket, key, versionID string) ([]byte, ObjectInfo) {
	t.Helper()
	gr, err := obj.GetObjectNInfo(t.Context(), bucket, key, nil, nil, ObjectOptions{VersionID: versionID})
	if err != nil {
		t.Fatalf("GetObjectNInfo(%s, %q, ver=%q): %v", bucket, key, versionID, err)
	}
	defer gr.Close()
	b, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("ReadAll(%s, %q): %v", bucket, key, err)
	}
	return b, gr.ObjInfo
}

func makeVersionedBucket(t *testing.T, obj ObjectLayer, bucket string) {
	t.Helper()
	mustIAM(t, obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{VersioningEnabled: true}))
	_, err := globalBucketMetadataSys.Update(t.Context(), bucket, bucketVersioningConfig, enabledBucketVersioningConfig)
	mustIAM(t, err)
}

// batchServerSupportedKeys lists object keys that SILO stores natively and must
// survive push, pull, Snowball, multipart, retry, and delete-marker paths
// without modification.
var batchServerSupportedKeys = []struct {
	key  string
	body string
}{
	{"plain/a", "plain-a"},
	{"sp a/b+c", "space-and-plus"},
	{"lead /space", "leading-space-seg"},
	{"trail/space ", "trailing-space-seg"},
	{"pct/a%20b%2Fc%25d", "literal-percent-escapes"},
	{"res/a#b?c&d=1", "url-reserved-chars"},
	{"utf8/é/中文对象", "utf8-content"},
	{".hidden", "dot-leading"},
	{"..hidden", "dotdot-leading"},
	{"dots/.../file.", "triple-dot-and-trailing-dot"},
	{"dots/file..", "trailing-double-dot"},
	{"adj/dir", "sibling-regular-file"},
	{"adj/item", "adjacent-plain"},
	{"adj/item ", "adjacent-trailing-space"},
	{"adj/.dot", "adjacent-single-dot-prefix"},
	{"adj/..dot", "adjacent-double-dot-prefix"},
}

func TestBatchTargetKeyAndSnowballPredicate(t *testing.T) {
	for _, tc := range []struct {
		prefix, source, target string
	}{
		{"", "d//x", "d//x"},
		{"", "/leading", "/leading"},
		{"p", "d//x", "p/d//x"},
		{"p", "/leading", "p//leading"},
		{"p/", "/leading", "p//leading"},
		{"p/", "d/x", "p/d/x"},
		{"p//", "d/x", "p//d/x"},
		{"/p", "d/x", "/p/d/x"},
		{"/p//q", "d/x", "/p//q/d/x"},
		{"/", "d/x", "/d/x"},
		{"p", "dir/", "p/dir/"},
		{"p", "é/.hidden", "p/é/.hidden"},
		{"p/..", "a", "p/../a"},
		{"..", "a", "../a"},
	} {
		if got := batchTargetKey(tc.prefix, tc.source); got != tc.target {
			t.Errorf("batchTargetKey(%q, %q) = %q, want %q", tc.prefix, tc.source, got, tc.target)
		}
	}

	for _, key := range []string{
		"a", "p/a", "p/é/.hidden", "p/..hidden", "p/.../file.", "p/file..", "a" + globalDirSuffix + "-suffix/b",
		"p/sp a/b+c", "p/pct/a%20b%2Fc%25d", "p/res/a#b?c&d=1", "p/utf8/中文",
	} {
		if !batchSnowballPreservesKey(key) {
			t.Errorf("batchSnowballPreservesKey(%q) = false, want true", key)
		}
	}

	for _, key := range []string{
		"", ".", "..", "./a", "../a", "a/./b", "a/../b", "a/ . /b", "a/ .. /b",
		`a\..\b`, "d//x", "p//q/a", "/a", "/p/a", "/", "dir/", "p/dir/",
		"a\x00b", "bad/\xff/utf8", strings.Repeat("a", 1025), "d" + globalDirSuffix, "a" + globalDirSuffix + "/b",
	} {
		if batchSnowballPreservesKey(key) {
			t.Errorf("batchSnowballPreservesKey(%q) = true, want false", key)
		}
	}

	// writeAsArchive rejects every unsafe key before touching objAPI or remoteClnt.
	for _, tc := range []struct{ prefix, name string }{
		{"p", ""},
		{"", "."},
		{"", ".."},
		{"..", "foo"},
		{"../escape", "foo"},
		{"a/ . ", "foo"},
		{"p", "d//x"},
		{"p", "dir/"},
		{"/p", "foo"},
		{"p", strings.Repeat("x", 1024)},
	} {
		job := BatchJobReplicateV1{Target: BatchJobReplicateTarget{Bucket: "target-bucket", Prefix: tc.prefix}}
		err := job.writeAsArchive(t.Context(), nil, nil, []ObjectInfo{{Name: tc.name}}, tc.prefix, nil)
		var invalid ObjectNameInvalid
		wantObj := batchTargetKey(tc.prefix, tc.name)
		if !errors.As(err, &invalid) || invalid.Object != wantObj {
			t.Errorf("writeAsArchive(prefix=%q, name=%q) = %v, want ObjectNameInvalid(%q)", tc.prefix, tc.name, err, wantObj)
		}
	}
}

func TestBatchReplicatePushRealSILO(t *testing.T) {
	f := newBatchAuthzFixture(t)
	dstBucket := "target-push-real"
	makeVersionedBucket(t, f.obj, dstBucket)

	// Start a real SILO HTTP server serving dstBucket.
	handler, err := configureServerHandler(globalEndpoints)
	mustIAM(t, err)
	srv := httptest.NewServer(handler)
	defer srv.Close()

	// Record authz decisions on local source reads.
	authzCalls := startRecordingAuthzPlugin(t, nil)

	// Install a recording transport that can inject one transient error per path.
	var (
		reqMu      sync.Mutex
		reqs       []recordedHTTPReq
		failOnceMu sync.Mutex
		failOnce   = map[string]bool{}
	)
	rt := batchLockTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodHead && r.Header.Get(xhttp.MinIOSourceProxyRequest) != "false" {
			t.Errorf("retry HEAD for %q may be proxied", r.URL.Path)
		}
		rec := recordedHTTPReq{
			Method:     r.Method,
			RequestURI: r.URL.RequestURI(),
			Path:       r.URL.Path,
			Query:      r.URL.RawQuery,
			Snowball:   r.Header.Get(xhttp.AmzSnowballExtract) == "true",
		}
		reqMu.Lock()
		reqs = append(reqs, rec)
		reqMu.Unlock()

		key := r.Method + " " + r.URL.Path
		failOnceMu.Lock()
		shouldFail := failOnce[key]
		if shouldFail {
			delete(failOnce, key)
		}
		failOnceMu.Unlock()
		if shouldFail {
			if r.Body != nil {
				io.Copy(io.Discard, r.Body)
				r.Body.Close()
			}
			body := `<Error><Code>InternalError</Code><Message>injected transient failure</Message></Error>`
			return &http.Response{
				StatusCode:    http.StatusInternalServerError,
				Header:        http.Header{"Content-Type": []string{"application/xml"}},
				Body:          io.NopCloser(strings.NewReader(body)),
				ContentLength: int64(len(body)),
				Request:       r,
			}, nil
		}
		return http.DefaultTransport.RoundTrip(r)
	})

	core, err := minio.NewCore(strings.TrimPrefix(srv.URL, "http://"), &minio.Options{
		Creds:        credentials.NewStaticV4(globalActiveCred.AccessKey, globalActiveCred.SecretKey, ""),
		Secure:       false,
		Transport:    rt,
		BucketLookup: minio.BucketLookupPath,
	})
	mustIAM(t, err)

	sub := batchRootSubmitter(t)
	prefix := "out/.stage"

	// 1. Seed distinct control objects on dstBucket under cleaned/alternate names.
	controls := map[string]string{
		"p/foo":         "CTRL-P-FOO",
		"p/q/foo":       "CTRL-P-Q-FOO",
		"foo":           "CTRL-ROOT-FOO",
		"q/foo":         "CTRL-Q-FOO",
		"out/.stage/p/": "CTRL-EMPTY-SRC-DIR",
	}
	for k, v := range controls {
		putVersionedObjectBytes(t, f.obj, dstBucket, k, []byte(v))
	}
	// Ensure source objects have newer ModTime than controls so any accidental
	// write onto a control key would overwrite its latest version.
	time.Sleep(5 * time.Millisecond)

	// 2. Single-part push across all server-supported keys + trailing-slash dir object.
	srcInfos := make(map[string]ObjectInfo)
	for _, tc := range batchServerSupportedKeys {
		srcInfos[tc.key] = putVersionedObjectBytes(t, f.obj, f.bucket, tc.key, []byte(tc.body))
	}
	dirObj := putVersionedObjectBytes(t, f.obj, f.bucket, "adj/dir/", nil)
	srcInfos["adj/dir/"] = dirObj

	pushJob := BatchJobReplicateV1{
		Source: BatchJobReplicateSource{Type: BatchJobReplicateResourceMinIO, Bucket: f.bucket},
		Target: BatchJobReplicateTarget{Type: BatchJobReplicateResourceMinIO, Bucket: dstBucket, Prefix: prefix},
	}

	for _, key := range append(func() []string {
		ks := make([]string, 0, len(batchServerSupportedKeys))
		for _, tc := range batchServerSupportedKeys {
			ks = append(ks, tc.key)
		}
		return ks
	}(), "adj/dir/") {
		if err := pushJob.ReplicateToTarget(f.ctx, f.obj, core, srcInfos[key], false, sub); err != nil {
			t.Fatalf("push single-part %q: %v", key, err)
		}
	}

	// Verify target readback matches content and VersionID byte-for-byte.
	for _, tc := range batchServerSupportedKeys {
		wantKey := batchTargetKey(prefix, tc.key)
		gotBytes, gotInfo := readVersionedObjectBytes(t, f.obj, dstBucket, wantKey, srcInfos[tc.key].VersionID)
		if string(gotBytes) != tc.body {
			t.Errorf("target %q content = %q, want %q", wantKey, string(gotBytes), tc.body)
		}
		if gotInfo.Name != wantKey {
			t.Errorf("target info.Name = %q, want %q", gotInfo.Name, wantKey)
		}
	}
	gotDirBytes, gotDirInfo := readVersionedObjectBytes(t, f.obj, dstBucket, batchTargetKey(prefix, "adj/dir/"), dirObj.VersionID)
	if len(gotDirBytes) != 0 || gotDirInfo.Name != batchTargetKey(prefix, "adj/dir/") {
		t.Errorf("target dir/ mismatch: len=%d name=%q", len(gotDirBytes), gotDirInfo.Name)
	}

	// Verify authz calls used exact literal source keys.
	seenAuthz := map[string]bool{}
	for _, c := range *authzCalls {
		if c.BucketName == f.bucket && c.Action == policy.GetObjectAction {
			seenAuthz[c.ObjectName] = true
		}
	}
	for k := range srcInfos {
		if !seenAuthz[k] {
			t.Errorf("missing GetObject authz for literal source key %q", k)
		}
	}

	// Verify outgoing PUT URL paths matched literal target keys.
	seenPuts := map[string]bool{}
	reqMu.Lock()
	for _, r := range reqs {
		if r.Method == http.MethodPut && r.Query == "" || (r.Method == http.MethodPut && strings.HasPrefix(r.Query, "versionId=")) {
			seenPuts[r.Path] = true
		}
	}
	reqMu.Unlock()
	for k := range srcInfos {
		wantPath := "/" + dstBucket + "/" + batchTargetKey(prefix, k)
		if !seenPuts[wantPath] {
			t.Errorf("missing outgoing PUT path %q", wantPath)
		}
	}

	// 3. Multipart push with special characters and dot segments.
	mpKey := "mp/a b+c%20#?é/.hidden"
	part1 := bytes.Repeat([]byte("A"), 5<<20)
	part2 := []byte("tail-part-2")
	mpSrc := putVersionedMultipartObject(t, f.obj, f.bucket, mpKey, part1, part2)
	if err := pushJob.ReplicateToTarget(f.ctx, f.obj, core, mpSrc, false, sub); err != nil {
		t.Fatalf("push multipart %q: %v", mpKey, err)
	}
	mpWantKey := batchTargetKey(prefix, mpKey)
	mpGotBytes, mpGotInfo := readVersionedObjectBytes(t, f.obj, dstBucket, mpWantKey, mpSrc.VersionID)
	if len(mpGotBytes) != len(part1)+len(part2) || !bytes.HasSuffix(mpGotBytes, part2) || mpGotInfo.ETag != mpSrc.ETag {
		t.Errorf("multipart target %q mismatch: len=%d etag=%q want etag=%q", mpWantKey, len(mpGotBytes), mpGotInfo.ETag, mpSrc.ETag)
	}
	mpWantPath := "/" + dstBucket + "/" + mpWantKey
	var sawInit, sawPart1, sawPart2, sawComplete bool
	reqMu.Lock()
	for _, r := range reqs {
		if r.Path != mpWantPath {
			continue
		}
		switch {
		case r.Method == http.MethodPost && strings.Contains(r.Query, "uploads"):
			sawInit = true
		case r.Method == http.MethodPut && strings.Contains(r.Query, "partNumber=1"):
			sawPart1 = true
		case r.Method == http.MethodPut && strings.Contains(r.Query, "partNumber=2"):
			sawPart2 = true
		case r.Method == http.MethodPost && strings.Contains(r.Query, "uploadId="):
			sawComplete = true
		}
	}
	reqMu.Unlock()
	if !sawInit || !sawPart1 || !sawPart2 || !sawComplete {
		t.Errorf("multipart wire requests for %q incomplete: init=%v part1=%v part2=%v complete=%v", mpWantPath, sawInit, sawPart1, sawPart2, sawComplete)
	}

	// 4. Retry path: a 0-byte sibling "retry/dir" already exists on target, while
	// "retry/dir/" does not. Retry HEAD for "retry/dir/" must check "retry/dir/"
	// (404) and still PUT "retry/dir/", and a second retry HEAD must skip PUT.
	retrySiblingKey := batchTargetKey(prefix, "retry/dir")
	putVersionedObjectBytes(t, f.obj, dstBucket, retrySiblingKey, nil)
	retryDirSrc := putVersionedObjectBytes(t, f.obj, f.bucket, "retry/dir/", nil)
	retryTargetPath := "/" + dstBucket + "/" + batchTargetKey(prefix, "retry/dir/")
	reqMu.Lock()
	reqs = reqs[:0]
	reqMu.Unlock()
	if err := pushJob.ReplicateToTarget(f.ctx, f.obj, core, retryDirSrc, true, sub); err != nil {
		t.Fatalf("retry push of missing dir/ failed: %v", err)
	}
	if _, err := f.obj.GetObjectInfo(f.ctx, dstBucket, batchTargetKey(prefix, "retry/dir/"), ObjectOptions{VersionID: retryDirSrc.VersionID}); err != nil {
		t.Fatalf("retry push did not create %q: %v", batchTargetKey(prefix, "retry/dir/"), err)
	}
	// Second retry must hit HEAD 200 on exact target key and skip PUT.
	reqMu.Lock()
	reqs = reqs[:0]
	reqMu.Unlock()
	if err := pushJob.ReplicateToTarget(f.ctx, f.obj, core, retryDirSrc, true, sub); err != nil {
		t.Fatalf("second retry push of existing dir/ failed: %v", err)
	}
	var headHits, putHits int
	reqMu.Lock()
	for _, r := range reqs {
		if r.Path == retryTargetPath {
			if r.Method == http.MethodHead {
				headHits++
			}
			if r.Method == http.MethodPut {
				putHits++
			}
		}
	}
	reqMu.Unlock()
	if headHits != 1 || putHits != 0 {
		t.Errorf("second retry on %q: head=%d put=%d, want head=1 put=0", retryTargetPath, headHits, putHits)
	}

	// Matching content at the same key under another version is not a hit.
	const sameKey = "retry/é +%2F"
	first := putVersionedObjectBytes(t, f.obj, f.bucket, sameKey, []byte("same"))
	second := putVersionedObjectBytes(t, f.obj, f.bucket, sameKey, []byte("same"))
	mustIAM(t, pushJob.ReplicateToTarget(f.ctx, f.obj, core, second, false, sub))
	mustIAM(t, pushJob.ReplicateToTarget(f.ctx, f.obj, core, first, true, sub))
	mustIAM(t, pushJob.ReplicateToTarget(f.ctx, f.obj, core, first, true, sub))
	for _, version := range []string{first.VersionID, second.VersionID} {
		got, info := readVersionedObjectBytes(t, f.obj, dstBucket, prefix+"/"+sameKey, version)
		if info.VersionID != version || string(got) != "same" {
			t.Errorf("retry of %q: got version %q content %q, want %q", sameKey, info.VersionID, got, version)
		}
	}

	// 5. Delete marker push + retry on special key and dir object.
	for _, dmKey := range []string{"pct/a%20b%2Fc%25d", "adj/dir/"} {
		dmInfo, err := f.obj.DeleteObject(f.ctx, f.bucket, dmKey, ObjectOptions{Versioned: true})
		mustIAM(t, err)
		dmInfo.DeleteMarker = true
		dmTargetPath := "/" + dstBucket + "/" + batchTargetKey(prefix, dmKey)

		// Inject one failure on DELETE, verify error, then retry succeeds, then
		// second retry skips DELETE via HEAD 405 on the exact literal key.
		failOnceMu.Lock()
		failOnce[http.MethodDelete+" "+dmTargetPath] = true
		failOnceMu.Unlock()
		if err := pushJob.ReplicateToTarget(f.ctx, f.obj, core, dmInfo, false, sub); err == nil {
			t.Fatalf("delete marker %q expected injected failure", dmKey)
		}
		if err := pushJob.ReplicateToTarget(f.ctx, f.obj, core, dmInfo, true, sub); err != nil {
			t.Fatalf("delete marker retry %q failed: %v", dmKey, err)
		}
		// Verify delete marker exists under exact target key with matching VersionID.
		goi, gerr := f.obj.GetObjectInfo(f.ctx, dstBucket, batchTargetKey(prefix, dmKey), ObjectOptions{VersionID: dmInfo.VersionID})
		if !goi.DeleteMarker || !isErrMethodNotAllowed(gerr) {
			t.Fatalf("target delete marker %q missing: oi=%+v err=%v", batchTargetKey(prefix, dmKey), goi, gerr)
		}
		// Second retry must HEAD exact target key (405) and skip DELETE.
		reqMu.Lock()
		reqs = reqs[:0]
		reqMu.Unlock()
		if err := pushJob.ReplicateToTarget(f.ctx, f.obj, core, dmInfo, true, sub); err != nil {
			t.Fatalf("second delete marker retry %q failed: %v", dmKey, err)
		}
		var dmHeads, dmDels int
		reqMu.Lock()
		for _, r := range reqs {
			if r.Path == dmTargetPath {
				if r.Method == http.MethodHead {
					dmHeads++
				}
				if r.Method == http.MethodDelete {
					dmDels++
				}
			}
		}
		reqMu.Unlock()
		if dmHeads != 1 || dmDels != 0 {
			t.Errorf("second delete marker retry %q: head=%d delete=%d, want head=1 delete=0", dmTargetPath, dmHeads, dmDels)
		}
	}
	// Sibling "out/.stage/adj/dir" must remain readable (not deleted by "adj/dir/" marker!).
	gotSibling, _ := readVersionedObjectBytes(t, f.obj, dstBucket, batchTargetKey(prefix, "adj/dir"), "")
	if string(gotSibling) != "sibling-regular-file" {
		t.Errorf("sibling adj/dir affected by adj/dir/ delete marker: got %q", string(gotSibling))
	}

	// 6. Unrepresentable keys on a MinIO target must fail explicitly with ZERO
	// HTTP requests and NEVER overwrite or delete control objects (especially
	// leading-slash prefixes where remote unescapePath/trimLeadingSlash would
	// otherwise silently rename /p/foo -> p/foo and /p//q/foo -> p/q/foo).
	srcFoo := putVersionedObjectBytes(t, f.obj, f.bucket, "foo", []byte("SHOULD-NEVER-OVERWRITE-CONTROL"))
	srcFooDM, err := f.obj.DeleteObject(f.ctx, f.bucket, "foo", ObjectOptions{Versioned: true})
	mustIAM(t, err)
	srcFooDM.DeleteMarker = true
	srcFooMP := putVersionedMultipartObject(t, f.obj, f.bucket, "foo", bytes.Repeat([]byte("M"), 5<<20), []byte("end"))

	reqMu.Lock()
	reqs = reqs[:0]
	reqMu.Unlock()

	badPrefixes := []string{
		"/p", "/p//q", "/", "//p", "p//q", "p//", "p/./q", "p/../q", "../p", "p/ . /q",
		strings.Repeat("a", 1022), "p" + globalDirSuffix,
	}
	for _, badPrefix := range badPrefixes {
		badJob := BatchJobReplicateV1{
			Source: BatchJobReplicateSource{Type: BatchJobReplicateResourceMinIO, Bucket: f.bucket},
			Target: BatchJobReplicateTarget{Type: BatchJobReplicateResourceMinIO, Bucket: dstBucket, Prefix: badPrefix},
		}
		for _, tc := range []struct {
			label string
			info  ObjectInfo
			retry bool
		}{
			{"single", srcFoo, false},
			{"retry", srcFoo, true},
			{"multipart", srcFooMP, false},
			{"deletemarker", srcFooDM, false},
			{"deletemarker-retry", srcFooDM, true},
		} {
			err := badJob.ReplicateToTarget(f.ctx, f.obj, core, tc.info, tc.retry, sub)
			if err == nil {
				t.Errorf("minio push prefix=%q mode=%s unexpectedly succeeded", badPrefix, tc.label)
			}
		}
	}
	// Also reject empty source key with non-empty prefix.
	emptyErr := pushJob.ReplicateToTarget(f.ctx, f.obj, core, ObjectInfo{Name: "", DeleteMarker: true}, false, sub)
	if emptyErr == nil {
		t.Errorf("minio push of empty source key with prefix unexpectedly succeeded")
	}

	reqMu.Lock()
	unwantedReqs := len(reqs)
	reqMu.Unlock()
	if unwantedReqs != 0 {
		t.Errorf("unrepresentable MinIO target keys sent %d HTTP requests, want 0: %+v", unwantedReqs, reqs)
	}
	for k, want := range controls {
		got, _ := readVersionedObjectBytes(t, f.obj, dstBucket, k, "")
		if string(got) != want {
			t.Errorf("control object %q corrupted: got %q, want %q", k, string(got), want)
		}
	}
}

func TestBatchReplicatePushS3LiteralKeys(t *testing.T) {
	f := newBatchAuthzFixture(t)
	authzCalls := startRecordingAuthzPlugin(t, nil)

	var (
		mu   sync.Mutex
		reqs []recordedHTTPReq
	)
	rt := batchLockTransport(func(r *http.Request) (*http.Response, error) {
		if r.Body != nil {
			io.Copy(io.Discard, r.Body)
			r.Body.Close()
		}
		mu.Lock()
		reqs = append(reqs, recordedHTTPReq{
			Method:     r.Method,
			RequestURI: r.URL.RequestURI(),
			Path:       r.URL.Path,
			Query:      r.URL.RawQuery,
		})
		mu.Unlock()
		h := http.Header{"Etag": []string{`"s3etag"`}}
		body := ""
		switch {
		case r.Method == http.MethodPost && strings.Contains(r.URL.RawQuery, "uploads"):
			body = `<InitiateMultipartUploadResult><Bucket>s3-dst</Bucket><Key>k</Key><UploadId>up-1</UploadId></InitiateMultipartUploadResult>`
		case r.Method == http.MethodPost && strings.Contains(r.URL.RawQuery, "uploadId="):
			body = `<CompleteMultipartUploadResult><Bucket>s3-dst</Bucket><Key>k</Key><ETag>"mp-2"</ETag></CompleteMultipartUploadResult>`
		}
		status := http.StatusOK
		if r.Method == http.MethodDelete {
			status = http.StatusNoContent
		}
		return &http.Response{
			StatusCode:    status,
			Header:        h,
			Body:          io.NopCloser(strings.NewReader(body)),
			ContentLength: int64(len(body)),
			Request:       r,
		}, nil
	})

	core, err := minio.NewCore("s3-target.invalid", &minio.Options{
		Region:       "us-east-1",
		Creds:        credentials.NewStaticV4("ak", "sk", ""),
		Transport:    rt,
		BucketLookup: minio.BucketLookupPath,
	})
	mustIAM(t, err)

	srcSingle := putVersionedObjectBytes(t, f.obj, f.bucket, "sub/file", []byte("s3-body"))
	srcMP := putVersionedMultipartObject(t, f.obj, f.bucket, "sub/mp", bytes.Repeat([]byte("S"), 5<<20), []byte("tail"))
	putVersionedObjectBytes(t, f.obj, f.bucket, "sub/dm", []byte("to-delete"))
	srcDM, err := f.obj.DeleteObject(f.ctx, f.bucket, "sub/dm", ObjectOptions{Versioned: true})
	mustIAM(t, err)
	srcDM.DeleteMarker = true
	sub := batchRootSubmitter(t)

	for _, prefix := range []string{"export//daily", "/leading", "a/./b", "a/../b", "p//"} {
		job := BatchJobReplicateV1{
			Source: BatchJobReplicateSource{Type: BatchJobReplicateResourceMinIO, Bucket: f.bucket},
			Target: BatchJobReplicateTarget{Type: BatchJobReplicateResourceS3, Bucket: "s3-dst", Prefix: prefix},
		}
		mu.Lock()
		reqs = reqs[:0]
		mu.Unlock()

		if err := job.ReplicateToTarget(f.ctx, f.obj, core, srcSingle, false, sub); err != nil {
			t.Fatalf("S3 push single prefix=%q: %v", prefix, err)
		}
		if err := job.ReplicateToTarget(f.ctx, f.obj, core, srcMP, false, sub); err != nil {
			t.Fatalf("S3 push multipart prefix=%q: %v", prefix, err)
		}
		if err := job.ReplicateToTarget(f.ctx, f.obj, core, srcDM, false, sub); err != nil {
			t.Fatalf("S3 push delete marker prefix=%q: %v", prefix, err)
		}

		wantSingle := "/s3-dst/" + batchTargetKey(prefix, "sub/file")
		wantMP := "/s3-dst/" + batchTargetKey(prefix, "sub/mp")
		wantDM := "/s3-dst/" + batchTargetKey(prefix, "sub/dm")

		var gotSingle, gotMPInit, gotMPPart1, gotMPPart2, gotMPComplete, gotDM bool
		mu.Lock()
		for _, r := range reqs {
			switch {
			case r.Method == http.MethodPut && r.Path == wantSingle && r.Query == "":
				gotSingle = true
			case r.Method == http.MethodPost && r.Path == wantMP && strings.Contains(r.Query, "uploads"):
				gotMPInit = true
			case r.Method == http.MethodPut && r.Path == wantMP && strings.Contains(r.Query, "partNumber=1"):
				gotMPPart1 = true
			case r.Method == http.MethodPut && r.Path == wantMP && strings.Contains(r.Query, "partNumber=2"):
				gotMPPart2 = true
			case r.Method == http.MethodPost && r.Path == wantMP && strings.Contains(r.Query, "uploadId="):
				gotMPComplete = true
			case r.Method == http.MethodDelete && r.Path == wantDM:
				gotDM = true
			}
		}
		mu.Unlock()
		if !gotSingle || !gotMPInit || !gotMPPart1 || !gotMPPart2 || !gotMPComplete || !gotDM {
			t.Errorf("S3 push prefix=%q missing literal requests: single=%v mp=(%v,%v,%v,%v) dm=%v reqs=%+v",
				prefix, gotSingle, gotMPInit, gotMPPart1, gotMPPart2, gotMPComplete, gotDM, reqs)
		}
	}

	// Verify local authz still checked the literal source keys.
	seen := map[string]bool{}
	for _, c := range *authzCalls {
		if c.BucketName == f.bucket {
			seen[c.ObjectName] = true
		}
	}
	for _, k := range []string{"sub/file", "sub/mp", "sub/dm"} {
		if !seen[k] {
			t.Errorf("missing local read authz for %q", k)
		}
	}
}

func TestBatchReplicateListingTagLimits(t *testing.T) {
	limit := strings.Repeat("a", 256)
	for _, tc := range []struct {
		name       string
		tags       minio.URLMap
		header     string
		wantTags   string
		keepHeader bool
	}{
		{"at-limit", minio.URLMap{"stage": limit}, "stage=old", "stage=" + limit, false},
		{"over-limit", minio.URLMap{"stage": limit + "a"}, "stage=old", "", false},
		{"encoded-header", nil, "stage=in%20review", "", true},
		{"empty-header", nil, "", "", true},
		{"invalid-header", nil, "stage=" + limit + "a", "", false},
	} {
		for _, source := range []string{"LIST", "HEAD"} {
			t.Run(source+"/"+tc.name, func(t *testing.T) {
				listed := minio.ObjectInfo{UserTags: tc.tags}
				if source == "LIST" {
					listed.UserMetadata = minio.StringMap{"x-amz-tagging": tc.header, "X-Amz-Meta-Origin": "source"}
				} else {
					listed.Metadata = http.Header{xhttp.AmzObjectTagging: {tc.header}, "X-Amz-Meta-Origin": {"source"}}
				}
				oi := toObjectInfo("bucket", "object", listed)
				if oi.UserTags != tc.wantTags {
					t.Errorf("tags = %q, want %q", oi.UserTags, tc.wantTags)
				}
				if got, ok := caseInsensitiveMap(oi.UserDefined).Lookup(xhttp.AmzObjectTagging); ok != tc.keepHeader || (ok && got != tc.header) {
					t.Errorf("tag header = %q, present = %t, want original header present = %t", got, ok, tc.keepHeader)
				}
				if oi.UserDefined["X-Amz-Meta-Origin"] != "source" {
					t.Error("lost unrelated metadata")
				}
			})
		}
	}
}

// LIST with metadata carries tags separately from user metadata. Each
// version must keep its own tags through the pull and the destination write.
func TestBatchReplicatePullVersionTags(t *testing.T) {
	f := newBatchAuthzFixture(t)
	job := batchPullJob(f.bucket)
	sub := batchRootSubmitter(t)
	core := batchLockRemote(t, "payload")
	const key = "pull/tagged"
	for _, value := range []string{"first", "second", ""} {
		listed := minio.ObjectInfo{
			VersionID: mustGetUUID(), LastModified: UTCNow(), ETag: "batchetag",
			UserMetadata: minio.StringMap{"X-Amz-Meta-Origin": "source"},
		}
		if value != "" {
			listed.UserTags = minio.URLMap{"stage": value}
		}
		src := toObjectInfo(job.Source.Bucket, key, listed)
		if err := job.ReplicateFromSource(f.ctx, f.obj, core, src, false, sub); err != nil {
			t.Fatal(err)
		}
		got, err := f.obj.GetObjectInfo(f.ctx, f.bucket, key, ObjectOptions{VersionID: listed.VersionID})
		if err != nil {
			t.Fatal(err)
		}
		want := ""
		if value != "" {
			want = "stage=" + value
		}
		if got.UserTags != want || got.UserDefined["X-Amz-Meta-Origin"] != "source" {
			t.Errorf("pull tags = %q, want %q, origin = %q", got.UserTags, want, got.UserDefined["X-Amz-Meta-Origin"])
		}
		if _, ok := src.UserDefined[xhttp.AmzObjectTagging]; ok {
			t.Error("pull changed source metadata")
		}
	}
}

func TestBatchReplicatePullLiteralKeys(t *testing.T) {
	md5Hex := func(b []byte) string {
		s := md5.Sum(b)
		return hex.EncodeToString(s[:])
	}

	type mockRemoteObj struct {
		key          string
		versionID    string
		etag         string
		parts        [][]byte
		deleteMarker bool
	}

	installPullMock := func(t *testing.T, items []mockRemoteObj, failOnceKey string) *[]string {
		t.Helper()
		byKeyVer := map[string]mockRemoteObj{}
		for _, it := range items {
			byKeyVer[it.key+"|"+it.versionID] = it
		}
		var (
			getMu    sync.Mutex
			getPaths []string
			failOnce atomic.Bool
		)
		if failOnceKey != "" {
			failOnce.Store(true)
		}
		prev := remoteInstanceTransport
		remoteInstanceTransport = atomic.Value{}
		setRemoteInstanceTransport(batchLockTransport(func(r *http.Request) (*http.Response, error) {
			q := r.URL.Query()
			h := make(http.Header)
			switch {
			case q.Has("location"):
				body := `<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>`
				h.Set("Content-Length", strconv.Itoa(len(body)))
				return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: r}, nil
			case q.Has("versions"):
				var sb strings.Builder
				sb.WriteString(`<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>remote-src</Name><EncodingType>url</EncodingType><IsTruncated>false</IsTruncated>`)
				for _, it := range items {
					encKey := url.QueryEscape(it.key)
					if it.deleteMarker {
						fmt.Fprintf(&sb, `<DeleteMarker><Key>%s</Key><VersionId>%s</VersionId><IsLatest>true</IsLatest><LastModified>2026-12-12T00:00:00.000Z</LastModified></DeleteMarker>`, encKey, it.versionID)
					} else {
						var sz int
						for _, p := range it.parts {
							sz += len(p)
						}
						fmt.Fprintf(&sb, `<Version><Key>%s</Key><VersionId>%s</VersionId><IsLatest>true</IsLatest><LastModified>2026-12-12T00:00:00.000Z</LastModified><ETag>"%s"</ETag><Size>%d</Size><StorageClass>STANDARD</StorageClass></Version>`, encKey, it.versionID, it.etag, sz)
					}
				}
				sb.WriteString(`</ListVersionsResult>`)
				body := sb.String()
				h.Set("Content-Length", strconv.Itoa(len(body)))
				return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: r}, nil
			case r.Method == http.MethodGet:
				objKey := strings.TrimPrefix(r.URL.Path, "/remote-src/")
				ver := q.Get("versionId")
				getMu.Lock()
				getPaths = append(getPaths, objKey)
				getMu.Unlock()

				if failOnceKey != "" && objKey == failOnceKey && failOnce.Swap(false) {
					body := `<Error><Code>InternalError</Code><Message>transient read error</Message></Error>`
					return &http.Response{StatusCode: http.StatusInternalServerError, Header: h, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: r}, nil
				}
				it, ok := byKeyVer[objKey+"|"+ver]
				if !ok {
					body := `<Error><Code>NoSuchKey</Code><Message>not found</Message></Error>`
					return &http.Response{StatusCode: http.StatusNotFound, Header: h, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: r}, nil
				}
				var payload []byte
				if pn := q.Get("partNumber"); pn != "" {
					idx, _ := strconv.Atoi(pn)
					payload = it.parts[idx-1]
				} else {
					payload = it.parts[0]
				}
				h.Set("Etag", `"`+it.etag+`"`)
				h.Set("Last-Modified", UTCNow().Format(http.TimeFormat))
				h.Set("X-Amz-Version-Id", it.versionID)
				h.Set("Content-Length", strconv.Itoa(len(payload)))
				return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(bytes.NewReader(payload)), ContentLength: int64(len(payload)), Request: r}, nil
			default:
				return nil, fmt.Errorf("unexpected pull request: %s %s", r.Method, r.URL)
			}
		}))
		t.Cleanup(func() { remoteInstanceTransport = prev })
		return &getPaths
	}

	prefix := "in/.pull"

	t.Run("valid_single_multipart_deletemarker_and_authz", func(t *testing.T) {
		f := newBatchAuthzFixture(t)
		authzCalls := startRecordingAuthzPlugin(t, nil)

		// Sibling control "in/.pull/adj/dir" must not be overwritten by "adj/dir/".
		putVersionedObjectBytes(t, f.obj, f.bucket, "in/.pull/adj/dir", []byte("CTRL-PULL-ADJ-DIR"))

		var items []mockRemoteObj
		validSingle := map[string]mockRemoteObj{}
		for _, tc := range batchServerSupportedKeys {
			if tc.key == "adj/dir" {
				continue
			}
			it := mockRemoteObj{
				key:       tc.key,
				versionID: mustGetUUID(),
				etag:      md5Hex([]byte(tc.body)),
				parts:     [][]byte{[]byte(tc.body)},
			}
			items = append(items, it)
			validSingle[tc.key] = it
		}
		dirItem := mockRemoteObj{key: "adj/dir/", versionID: mustGetUUID(), etag: md5Hex(nil), parts: [][]byte{{}}}
		items = append(items, dirItem)

		mpP1 := bytes.Repeat([]byte("P"), 5<<20)
		mpP2 := []byte("mp-pull-tail")
		mpItem := mockRemoteObj{
			key:       "mp/a b+c%20#?é/.hidden",
			versionID: mustGetUUID(),
			etag:      md5Hex(append(append([]byte{}, mpP1...), mpP2...)) + "-2",
			parts:     [][]byte{mpP1, mpP2},
		}
		items = append(items, mpItem)

		dmItem := mockRemoteObj{key: "dm/é/.hidden", versionID: mustGetUUID(), deleteMarker: true}
		items = append(items, dmItem)

		getPaths := installPullMock(t, items, "")

		job := BatchJobRequest{
			ID:        "replicate-pull-valid" + getKeySeparator() + "0",
			Started:   UTCNow(),
			Submitter: batchRootSubmitter(t),
			Replicate: &BatchJobReplicateV1{
				APIVersion: batchReplJobAPIVersion,
				Source: BatchJobReplicateSource{
					Type:     BatchJobReplicateResourceMinIO,
					Bucket:   "remote-src",
					Endpoint: "http://remote-src.invalid",
					Path:     "on",
					Creds:    BatchJobReplicateCredentials{AccessKey: "ak", SecretKey: "sk"},
				},
				Target: BatchJobReplicateTarget{Type: BatchJobReplicateResourceMinIO, Bucket: f.bucket, Prefix: prefix},
				Flags:  BatchJobReplicateFlags{Retry: BatchJobRetry{Attempts: 1, Delay: time.Millisecond}},
			},
		}
		if err := job.Replicate.StartFromSource(f.ctx, f.obj, job); err != nil {
			t.Fatalf("StartFromSource: %v", err)
		}
		report := f.jobInfo(t, &job)
		wantObjects := int64(len(validSingle) + 2)
		if !report.Complete || report.Failed || report.Objects != wantObjects || report.DeleteMarkers != 1 || report.ObjectsFailed != 0 || report.DeleteMarkersFailed != 0 {
			t.Fatalf("pull valid report = %+v, want complete objects=%d dm=1", report, wantObjects)
		}

		// Read back every single-part, dir, multipart, and delete-marker target by original key.
		for k, it := range validSingle {
			tgtKey := batchTargetKey(prefix, k)
			got, info := readVersionedObjectBytes(t, f.obj, f.bucket, tgtKey, it.versionID)
			if !bytes.Equal(got, it.parts[0]) || info.Name != tgtKey {
				t.Errorf("pull target %q mismatch: got=%q info.Name=%q", tgtKey, string(got), info.Name)
			}
		}
		gotDir, dirInfo := readVersionedObjectBytes(t, f.obj, f.bucket, batchTargetKey(prefix, dirItem.key), dirItem.versionID)
		if len(gotDir) != 0 || dirInfo.Name != batchTargetKey(prefix, dirItem.key) {
			t.Errorf("pull dir/ mismatch: len=%d name=%q", len(gotDir), dirInfo.Name)
		}
		gotCtrl, _ := readVersionedObjectBytes(t, f.obj, f.bucket, "in/.pull/adj/dir", "")
		if string(gotCtrl) != "CTRL-PULL-ADJ-DIR" {
			t.Errorf("pull dir/ overwrote sibling adj/dir: got %q", string(gotCtrl))
		}
		gotMP, mpInfo := readVersionedObjectBytes(t, f.obj, f.bucket, batchTargetKey(prefix, mpItem.key), mpItem.versionID)
		if len(gotMP) != len(mpP1)+len(mpP2) || !bytes.HasSuffix(gotMP, mpP2) || mpInfo.Name != batchTargetKey(prefix, mpItem.key) {
			t.Errorf("pull multipart mismatch: len=%d name=%q", len(gotMP), mpInfo.Name)
		}
		dmGot, dmErr := f.obj.GetObjectInfo(f.ctx, f.bucket, batchTargetKey(prefix, dmItem.key), ObjectOptions{VersionID: dmItem.versionID})
		if !dmGot.DeleteMarker || !isErrMethodNotAllowed(dmErr) {
			t.Errorf("pull delete marker %q missing: oi=%+v err=%v", batchTargetKey(prefix, dmItem.key), dmGot, dmErr)
		}

		// Verify outgoing GET paths used exact literal source keys.
		for k := range validSingle {
			if !slices.Contains(*getPaths, k) {
				t.Errorf("missing remote GET for literal source key %q", k)
			}
		}
		if !slices.Contains(*getPaths, mpItem.key) {
			t.Errorf("missing remote GET for literal multipart source key %q", mpItem.key)
		}

		// Verify AuthZ plugin received exact literal target keys for writes & delete marker.
		seenPutAuthz := map[string]bool{}
		seenDelAuthz := map[string]bool{}
		for _, c := range *authzCalls {
			if c.BucketName != f.bucket {
				continue
			}
			if c.Action == policy.PutObjectAction {
				seenPutAuthz[c.ObjectName] = true
			}
			if c.Action == policy.DeleteObjectAction {
				seenDelAuthz[c.ObjectName] = true
			}
		}
		for k := range validSingle {
			if want := batchTargetKey(prefix, k); !seenPutAuthz[want] {
				t.Errorf("missing PutObject authz for literal target key %q", want)
			}
		}
		if want := batchTargetKey(prefix, dirItem.key); !seenPutAuthz[want] {
			t.Errorf("missing PutObject authz for literal dir target key %q", want)
		}
		if want := batchTargetKey(prefix, mpItem.key); !seenPutAuthz[want] {
			t.Errorf("missing PutObject authz for literal multipart target key %q", want)
		}
		if want := batchTargetKey(prefix, dmItem.key); !seenDelAuthz[want] {
			t.Errorf("missing DeleteObject authz for literal delete marker target key %q", want)
		}
	})

	t.Run("retry_transient_failure_keeps_literal_key", func(t *testing.T) {
		f := newBatchAuthzFixture(t)
		retryKey := "pct/a%20b%2Fc%25d"
		body := []byte("retry-literal-body")
		it := mockRemoteObj{key: retryKey, versionID: mustGetUUID(), etag: md5Hex(body), parts: [][]byte{body}}
		getPaths := installPullMock(t, []mockRemoteObj{it}, retryKey)

		job := BatchJobRequest{
			ID:        "replicate-pull-retry" + getKeySeparator() + "0",
			Started:   UTCNow(),
			Submitter: batchRootSubmitter(t),
			Replicate: &BatchJobReplicateV1{
				APIVersion: batchReplJobAPIVersion,
				Source: BatchJobReplicateSource{
					Type:     BatchJobReplicateResourceMinIO,
					Bucket:   "remote-src",
					Endpoint: "http://remote-src.invalid",
					Path:     "on",
					Creds:    BatchJobReplicateCredentials{AccessKey: "ak", SecretKey: "sk"},
				},
				Target: BatchJobReplicateTarget{Type: BatchJobReplicateResourceMinIO, Bucket: f.bucket, Prefix: prefix},
				Flags:  BatchJobReplicateFlags{Retry: BatchJobRetry{Attempts: 2, Delay: time.Millisecond}},
			},
		}
		if err := job.Replicate.StartFromSource(f.ctx, f.obj, job); err != nil {
			t.Fatalf("StartFromSource retry: %v", err)
		}
		report := f.jobInfo(t, &job)
		if !report.Complete || report.Failed || report.RetryAttempts != 2 || report.Objects != 1 || report.ObjectsFailed != 0 {
			t.Fatalf("pull retry report = %+v, want complete after 2 attempts", report)
		}
		got, info := readVersionedObjectBytes(t, f.obj, f.bucket, batchTargetKey(prefix, retryKey), it.versionID)
		if !bytes.Equal(got, body) || info.Name != batchTargetKey(prefix, retryKey) {
			t.Errorf("pull retry target mismatch: got=%q name=%q", string(got), info.Name)
		}
		if len(*getPaths) != 2 || (*getPaths)[0] != retryKey || (*getPaths)[1] != retryKey {
			t.Errorf("pull retry GET paths = %q, want two literal GETs of %q", *getPaths, retryKey)
		}
	})

	t.Run("unrepresentable_keys_fail_explicitly_without_overwriting_controls", func(t *testing.T) {
		f := newBatchAuthzFixture(t)
		controls := map[string]string{
			"in/.pull/d/x":     "CTRL-PULL-D-X",
			"in/.pull/a/b":     "CTRL-PULL-A-B",
			"in/.pull/b":       "CTRL-PULL-B",
			"in/.pull/a":       "CTRL-PULL-A",
			"in/.pull/foo":     "CTRL-PULL-FOO",
			"in/.pull/":        "CTRL-PULL-DIR",
			"in/.pull/adj/dir": "CTRL-PULL-ADJ-DIR",
			"in/.pull/alias/":  "CTRL-PULL-DIRECTORY",
			"p/foo":            "CTRL-ROOT-P-FOO",
		}
		for k, v := range controls {
			putVersionedObjectBytes(t, f.obj, f.bucket, k, []byte(v))
		}

		mpP1 := bytes.Repeat([]byte("P"), 5<<20)
		mpP2 := []byte("tail")
		goodItem := mockRemoteObj{key: "plain/good", versionID: mustGetUUID(), etag: md5Hex([]byte("good")), parts: [][]byte{[]byte("good")}}
		badKeys := []mockRemoteObj{
			{key: "alias" + globalDirSuffix, versionID: mustGetUUID(), etag: md5Hex([]byte("alias")), parts: [][]byte{[]byte("alias")}},
			{key: "alias" + globalDirSuffix + "/child", versionID: mustGetUUID(), deleteMarker: true},
			{key: "d//x", versionID: mustGetUUID(), etag: md5Hex([]byte("bad1")), parts: [][]byte{[]byte("bad1")}},
			{key: "a/./b", versionID: mustGetUUID(), etag: md5Hex([]byte("bad2")), parts: [][]byte{[]byte("bad2")}},
			{key: "a/../b", versionID: mustGetUUID(), etag: md5Hex([]byte("bad3")), parts: [][]byte{[]byte("bad3")}},
			{key: "./a", versionID: mustGetUUID(), etag: md5Hex([]byte("bad4")), parts: [][]byte{[]byte("bad4")}},
			{key: "../foo", versionID: mustGetUUID(), etag: md5Hex([]byte("bad5")), parts: [][]byte{[]byte("bad5")}},
			{key: ".", versionID: mustGetUUID(), etag: md5Hex([]byte("bad6")), parts: [][]byte{[]byte("bad6")}},
			{key: "..", versionID: mustGetUUID(), etag: md5Hex([]byte("bad7")), parts: [][]byte{[]byte("bad7")}},
			{key: "a/ . /b", versionID: mustGetUUID(), etag: md5Hex([]byte("bad8")), parts: [][]byte{[]byte("bad8")}},
			{key: "/foo", versionID: mustGetUUID(), etag: md5Hex([]byte("bad9")), parts: [][]byte{[]byte("bad9")}},
			{key: "/p/foo", versionID: mustGetUUID(), deleteMarker: true},
			{key: "", versionID: mustGetUUID(), deleteMarker: true},
			{key: strings.Repeat("z", 1020), versionID: mustGetUUID(), etag: md5Hex([]byte("long")), parts: [][]byte{[]byte("long")}},
			{key: "adj/dir/", versionID: mustGetUUID(), etag: md5Hex([]byte("mpdir")) + "-2", parts: [][]byte{mpP1, mpP2}},
		}
		allItems := append([]mockRemoteObj{goodItem}, badKeys...)
		getPaths := installPullMock(t, allItems, "")

		traceCh := make(chan madmin.TraceInfo, 200)
		traceDone := make(chan struct{})
		defer close(traceDone)
		globalTrace.Subscribe(madmin.TraceBatchReplication, traceCh, traceDone, func(madmin.TraceInfo) bool {
			return true
		})

		job := BatchJobRequest{
			ID:        "replicate-pull-bad" + getKeySeparator() + "0",
			Started:   UTCNow(),
			Submitter: batchRootSubmitter(t),
			Replicate: &BatchJobReplicateV1{
				APIVersion: batchReplJobAPIVersion,
				Source: BatchJobReplicateSource{
					Type:     BatchJobReplicateResourceMinIO,
					Bucket:   "remote-src",
					Endpoint: "http://remote-src.invalid",
					Path:     "on",
					Creds:    BatchJobReplicateCredentials{AccessKey: "ak", SecretKey: "sk"},
				},
				Target: BatchJobReplicateTarget{Type: BatchJobReplicateResourceMinIO, Bucket: f.bucket, Prefix: prefix},
				Flags:  BatchJobReplicateFlags{Retry: BatchJobRetry{Attempts: 1, Delay: time.Millisecond}},
			},
		}
		if err := job.Replicate.StartFromSource(f.ctx, f.obj, job); err != nil {
			t.Fatalf("StartFromSource bad: %v", err)
		}

		var traces []madmin.TraceInfo
	drainTraces:
		for {
			select {
			case ti := <-traceCh:
				traces = append(traces, ti)
			default:
				break drainTraces
			}
		}

		report := f.jobInfo(t, &job)
		var wantBadObj, wantBadDM int64
		for _, b := range badKeys {
			if b.deleteMarker {
				wantBadDM++
			} else {
				wantBadObj++
			}
		}
		if report.Complete || !report.Failed || report.Objects != 1 || report.ObjectsFailed != wantBadObj || report.DeleteMarkersFailed != wantBadDM {
			t.Errorf("pull bad report = %+v, want failed=true objects=1 objFailed=%d dmFailed=%d", report, wantBadObj, wantBadDM)
		}

		// Valid key succeeded; ONLY valid key triggered a remote GET!
		gotGood, _ := readVersionedObjectBytes(t, f.obj, f.bucket, batchTargetKey(prefix, goodItem.key), goodItem.versionID)
		if string(gotGood) != "good" {
			t.Errorf("good item mismatch: got %q", string(gotGood))
		}
		if !slices.Equal(*getPaths, []string{goodItem.key}) {
			t.Errorf("remote GETs = %q, want only [%q] (zero GETs for rejected keys)", *getPaths, goodItem.key)
		}

		// ZERO control objects corrupted or deleted.
		for k, want := range controls {
			got, _ := readVersionedObjectBytes(t, f.obj, f.bucket, k, "")
			if string(got) != want {
				t.Errorf("pull corrupted control object %q: got %q, want %q", k, string(got), want)
			}
		}

		// Trace reports name exact original source keys and exact literal target keys in errors.
		failedTraces := map[string]string{}
		for _, ti := range traces {
			if ti.Error != "" {
				failedTraces[ti.Path] = ti.Error
			}
		}
		for _, b := range badKeys {
			traceKey := fmt.Sprintf("%s (versionID=%s)", b.key, b.versionID)
			errMsg, ok := failedTraces[traceKey]
			if !ok {
				t.Errorf("missing failure trace for %q", traceKey)
				continue
			}
			wantTarget := batchTargetKey(prefix, b.key)
			if !strings.Contains(errMsg, wantTarget) {
				t.Errorf("failure trace error for %q = %q, want literal target %q", b.key, errMsg, wantTarget)
			}
		}

		// Verify batchDeniedReason preserves literal object keys without pathJoin cleaning.
		for _, rawKey := range []string{"in/.pull/d//x", "in/.pull/a/../b", "in/.pull/adj/dir/", "in/.pull/é/.hidden"} {
			reason := batchDeniedReason(batchAuthzRequest{action: policy.PutObjectAction, bucket: f.bucket, object: rawKey})
			want := f.bucket + "/" + rawKey
			if !strings.Contains(reason, want) {
				t.Errorf("batchDeniedReason(%q) = %q, want %q", rawKey, reason, want)
			}
		}

		// Local pull with unrepresentable target prefixes (/p, p//q) must reject
		// before writing and leave control objects untouched.
		for _, badPref := range []string{"/p", "p//q"} {
			badPull := BatchJobReplicateV1{
				Source: BatchJobReplicateSource{Type: BatchJobReplicateResourceMinIO, Bucket: "remote-src"},
				Target: BatchJobReplicateTarget{Type: BatchJobReplicateResourceMinIO, Bucket: f.bucket, Prefix: badPref},
			}
			for _, marker := range []bool{false, true} {
				src := ObjectInfo{Name: "foo", VersionID: mustGetUUID(), DeleteMarker: marker}
				err := badPull.ReplicateFromSource(f.ctx, f.obj, nil, src, false, batchRootSubmitter(t))
				if err == nil || !strings.Contains(err.Error(), badPref+"/foo") {
					t.Errorf("pull prefix %q, marker=%v: %v", badPref, marker, err)
				}
			}
		}
		gotRootCtrl, _ := readVersionedObjectBytes(t, f.obj, f.bucket, "p/foo", "")
		if string(gotRootCtrl) != "CTRL-ROOT-P-FOO" {
			t.Errorf("bad prefix pull corrupted p/foo: got %q", string(gotRootCtrl))
		}
	})

	t.Run("iam_policy_distinguishes_adjacent_dir_and_reports_literal_denial", func(t *testing.T) {
		f := newBatchAuthzFixture(t)
		// Allow PutObject/ReplicateObject on "in/.pull/adj/dir" ONLY, deny "in/.pull/adj/dir/".
		batchAuthzPolicy(f.ctx, t, f.sys, "exact-dir-policy", fmt.Sprintf(
			`{"Effect":"Allow","Action":["s3:PutObject","s3:ReplicateObject"],"Resource":["arn:aws:s3:::%s/in/.pull/adj/dir"]},
{"Effect":"Deny","Action":["s3:PutObject","s3:ReplicateObject"],"Resource":["arn:aws:s3:::%s/in/.pull/adj/dir/"]}`, f.bucket, f.bucket))
		cred := iamAdminUser(f.ctx, t, f.sys, "exact-dir-user", "exact-dir-policy")
		sub, err := newBatchJobSubmitter(cred)
		mustIAM(t, err)

		pullJob := BatchJobReplicateV1{
			Source: BatchJobReplicateSource{Type: BatchJobReplicateResourceMinIO, Bucket: "remote-src"},
			Target: BatchJobReplicateTarget{Type: BatchJobReplicateResourceMinIO, Bucket: f.bucket, Prefix: prefix},
		}
		// Allowed: "adj/dir" -> "in/.pull/adj/dir".
		if err := pullJob.ReplicateFromSource(f.ctx, f.obj, batchLockRemote(t, "allowed-file"), ObjectInfo{
			Name: "adj/dir", VersionID: mustGetUUID(), ModTime: UTCNow(), ETag: md5Hex([]byte("allowed-file")), UserDefined: map[string]string{},
		}, false, sub); err != nil {
			t.Fatalf("allowed key adj/dir failed: %v", err)
		}
		// Denied: "adj/dir/" -> "in/.pull/adj/dir/" must fail with authz error naming literal trailing slash!
		err = pullJob.ReplicateFromSource(f.ctx, f.obj, batchLockRemote(t, ""), ObjectInfo{
			Name: "adj/dir/", VersionID: mustGetUUID(), ModTime: UTCNow(), ETag: md5Hex(nil), UserDefined: map[string]string{},
		}, false, sub)
		if !isBatchJobAuthzError(err) || !strings.Contains(err.Error(), f.bucket+"/in/.pull/adj/dir/") {
			t.Fatalf("denied adj/dir/ returned %v, want authz error naming %s/in/.pull/adj/dir/", err, f.bucket)
		}
	})
}

func TestBatchReplicateSnowballKeyPreservation(t *testing.T) {
	f := newBatchAuthzFixture(t)
	handler, err := configureServerHandler(globalEndpoints)
	mustIAM(t, err)
	srv := httptest.NewServer(handler)
	defer srv.Close()

	// Include explicit directories, even one whose name ends in the internal suffix.
	srcInfos := map[string]ObjectInfo{}
	srcBodies := map[string]string{}
	for _, tc := range batchServerSupportedKeys {
		srcInfos[tc.key] = putVersionedObjectBytes(t, f.obj, f.bucket, tc.key, []byte(tc.body))
		srcBodies[tc.key] = tc.body
	}
	dirKeys := []string{"adj/dir/", "sub/empty/", "sub/dir" + globalDirSuffix + "/"}
	for _, dk := range dirKeys {
		srcInfos[dk] = putVersionedObjectBytes(t, f.obj, f.bucket, dk, nil)
		srcBodies[dk] = ""
	}

	runPushJob := func(t *testing.T, id, dstBucket, prefix string, snowball bool) (*batchJobInfo, []recordedHTTPReq, [][]string) {
		t.Helper()
		makeVersionedBucket(t, f.obj, dstBucket)
		var (
			mu          sync.Mutex
			reqs        []recordedHTTPReq
			archiveKeys [][]string
		)
		prevTransport := remoteInstanceTransport
		remoteInstanceTransport = atomic.Value{}
		setRemoteInstanceTransport(batchLockTransport(func(r *http.Request) (*http.Response, error) {
			isSnowball := r.Header.Get(xhttp.AmzSnowballExtract) == "true"
			if isSnowball && r.Body != nil {
				raw, rerr := io.ReadAll(r.Body)
				r.Body.Close()
				if rerr != nil {
					return nil, rerr
				}
				tarPayload := raw
				if strings.Contains(r.Header.Get(xhttp.ContentEncoding), "aws-chunked") {
					var unchunked bytes.Buffer
					rest := raw
					for len(rest) > 0 {
						lineEnd := bytes.Index(rest, []byte("\r\n"))
						if lineEnd < 0 {
							break
						}
						headerLine := string(rest[:lineEnd])
						if semi := strings.IndexByte(headerLine, ';'); semi >= 0 {
							headerLine = headerLine[:semi]
						}
						chunkLen, perr := strconv.ParseInt(strings.TrimSpace(headerLine), 16, 64)
						if perr != nil {
							return nil, fmt.Errorf("parse aws-chunked size %q: %w", headerLine, perr)
						}
						rest = rest[lineEnd+2:]
						if chunkLen == 0 {
							break
						}
						unchunked.Write(rest[:chunkLen])
						rest = rest[chunkLen+2:]
					}
					tarPayload = unchunked.Bytes()
				}
				var names []string
				tr := tar.NewReader(bytes.NewReader(tarPayload))
				for {
					hdr, terr := tr.Next()
					if terr == io.EOF {
						break
					}
					if terr != nil {
						return nil, terr
					}
					names = append(names, hdr.Name)
				}
				mu.Lock()
				archiveKeys = append(archiveKeys, names)
				mu.Unlock()
				r.Body = io.NopCloser(bytes.NewReader(raw))
				r.ContentLength = int64(len(raw))
			}
			mu.Lock()
			reqs = append(reqs, recordedHTTPReq{
				Method:     r.Method,
				RequestURI: r.URL.RequestURI(),
				Path:       r.URL.Path,
				Query:      r.URL.RawQuery,
				Snowball:   isSnowball,
			})
			mu.Unlock()
			return http.DefaultTransport.RoundTrip(r)
		}))
		defer func() { remoteInstanceTransport = prevTransport }()

		job := BatchJobRequest{
			ID:        id + getKeySeparator() + "0",
			Started:   UTCNow(),
			Submitter: batchRootSubmitter(t),
			Replicate: &BatchJobReplicateV1{
				APIVersion: batchReplJobAPIVersion,
				Source: BatchJobReplicateSource{
					Type:   BatchJobReplicateResourceMinIO,
					Bucket: f.bucket,
					Snowball: BatchJobSnowball{
						Disable:     ptr(!snowball),
						Batch:       ptr(100),
						InMemory:    ptr(true),
						Compress:    ptr(false),
						SmallerThan: ptr("5MiB"),
						SkipErrs:    ptr(false),
					},
				},
				Target: BatchJobReplicateTarget{
					Type:     BatchJobReplicateResourceMinIO,
					Bucket:   dstBucket,
					Prefix:   prefix,
					Endpoint: srv.URL,
					Path:     "on",
					Creds: BatchJobReplicateCredentials{
						AccessKey: globalActiveCred.AccessKey,
						SecretKey: globalActiveCred.SecretKey,
					},
				},
				Flags: BatchJobReplicateFlags{Retry: BatchJobRetry{Attempts: 1, Delay: time.Millisecond}},
			},
		}
		if err := job.Replicate.Start(f.ctx, f.obj, job); err != nil {
			t.Fatalf("Start(%s): %v", id, err)
		}
		return f.jobInfo(t, &job), reqs, archiveKeys
	}

	prefix := "exp/.v1"
	// 1. Run with Snowball enabled on mixed bucket (normal keys + trailing-slash dir keys).
	snowReport, snowReqs, archiveKeys := runPushJob(t, "replicate-snow-mixed", "dst-snow-mixed", prefix, true)
	// 2. Run with Snowball disabled (per-object baseline) on identical source.
	indivReport, indivReqs, _ := runPushJob(t, "replicate-indiv-mixed", "dst-indiv-mixed", prefix, false)

	wantTotal := int64(len(srcInfos))
	if !snowReport.Complete || snowReport.Failed || snowReport.Objects != wantTotal || snowReport.ObjectsFailed != 0 {
		t.Fatalf("snowball mixed report = %+v, want complete objects=%d", snowReport, wantTotal)
	}
	if !indivReport.Complete || indivReport.Failed || indivReport.Objects != wantTotal || indivReport.ObjectsFailed != 0 {
		t.Fatalf("individual mixed report = %+v, want complete objects=%d", indivReport, wantTotal)
	}

	// Count Snowball vs individual PUT requests.
	var snowArchivePuts, snowIndivPuts, indivPuts int
	var snowIndivPaths []string
	for _, r := range snowReqs {
		if r.Method != http.MethodPut {
			continue
		}
		if r.Snowball {
			snowArchivePuts++
		} else {
			snowIndivPuts++
			snowIndivPaths = append(snowIndivPaths, r.Path)
		}
	}
	for _, r := range indivReqs {
		if r.Method == http.MethodPut {
			indivPuts++
		}
	}
	if snowArchivePuts != 1 {
		t.Errorf("mixed snowball archive PUTs = %d, want 1", snowArchivePuts)
	}
	if snowIndivPuts != len(dirKeys) {
		t.Errorf("mixed snowball individual PUTs = %d (%q), want %d (only trailing-slash dir objects)", snowIndivPuts, snowIndivPaths, len(dirKeys))
	}
	if indivPuts != len(srcInfos) {
		t.Errorf("individual baseline PUTs = %d, want %d", indivPuts, len(srcInfos))
	}
	// Verify every normal key was packed into the single archive and NO dir key was.
	if len(archiveKeys) != 1 || len(archiveKeys[0]) != len(batchServerSupportedKeys) {
		t.Errorf("archive entries = %q, want 1 archive with %d normal entries", archiveKeys, len(batchServerSupportedKeys))
	}
	for _, dk := range dirKeys {
		wantPath := "/dst-snow-mixed/" + batchTargetKey(prefix, dk)
		if !slices.Contains(snowIndivPaths, wantPath) {
			t.Errorf("expected dir key %q on individual PUT path, got %q", wantPath, snowIndivPaths)
		}
	}

	// Read back EVERY original key from both target buckets and assert byte-for-byte
	// equality in content and VersionID between source, Snowball, and individual copy.
	for k, srcInfo := range srcInfos {
		tgtKey := batchTargetKey(prefix, k)
		snowBytes, snowInfo := readVersionedObjectBytes(t, f.obj, "dst-snow-mixed", tgtKey, srcInfo.VersionID)
		indivBytes, indivInfo := readVersionedObjectBytes(t, f.obj, "dst-indiv-mixed", tgtKey, srcInfo.VersionID)
		if string(snowBytes) != srcBodies[k] || snowInfo.Name != tgtKey || snowInfo.VersionID != srcInfo.VersionID {
			t.Errorf("snowball target %q mismatch: body=%q name=%q ver=%q", tgtKey, string(snowBytes), snowInfo.Name, snowInfo.VersionID)
		}
		if !bytes.Equal(snowBytes, indivBytes) || snowInfo.Name != indivInfo.Name || snowInfo.VersionID != indivInfo.VersionID {
			t.Errorf("snowball vs individual mismatch on %q", tgtKey)
		}
	}

	// 3. Pure normal prefix (source prefix "pct/") must pack in 1 Snowball PUT with 0 individual PUTs.
	dstPure := "dst-snow-pure"
	makeVersionedBucket(t, f.obj, dstPure)
	var pureSnowPuts, pureIndivPuts atomic.Int32
	prevTransport := remoteInstanceTransport
	remoteInstanceTransport = atomic.Value{}
	setRemoteInstanceTransport(batchLockTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPut {
			if r.Header.Get(xhttp.AmzSnowballExtract) == "true" {
				pureSnowPuts.Add(1)
			} else {
				pureIndivPuts.Add(1)
			}
		}
		return http.DefaultTransport.RoundTrip(r)
	}))
	pureJob := BatchJobRequest{
		ID:        "replicate-snow-pure" + getKeySeparator() + "0",
		Started:   UTCNow(),
		Submitter: batchRootSubmitter(t),
		Replicate: &BatchJobReplicateV1{
			APIVersion: batchReplJobAPIVersion,
			Source: BatchJobReplicateSource{
				Type:   BatchJobReplicateResourceMinIO,
				Bucket: f.bucket,
				Prefix: BatchJobPrefix{"pct/"},
				Snowball: BatchJobSnowball{
					Disable: ptr(false), Batch: ptr(10), InMemory: ptr(true),
					Compress: ptr(false), SmallerThan: ptr("5MiB"), SkipErrs: ptr(false),
				},
			},
			Target: BatchJobReplicateTarget{
				Type:     BatchJobReplicateResourceMinIO,
				Bucket:   dstPure,
				Prefix:   prefix,
				Endpoint: srv.URL,
				Path:     "on",
				Creds: BatchJobReplicateCredentials{
					AccessKey: globalActiveCred.AccessKey,
					SecretKey: globalActiveCred.SecretKey,
				},
			},
			Flags: BatchJobReplicateFlags{Retry: BatchJobRetry{Attempts: 1, Delay: time.Millisecond}},
		},
	}
	err = pureJob.Replicate.Start(f.ctx, f.obj, pureJob)
	remoteInstanceTransport = prevTransport
	if err != nil {
		t.Fatalf("pure snowball Start: %v", err)
	}
	if pureSnowPuts.Load() != 1 || pureIndivPuts.Load() != 0 {
		t.Errorf("pure normal snowball batch: snowballPuts=%d indivPuts=%d, want 1 and 0", pureSnowPuts.Load(), pureIndivPuts.Load())
	}

	t.Run("archive_applied_before_fallback", func(t *testing.T) {
		const dst = "dst-snow-applied"
		const key = "applied/a%2Fb +é"
		makeVersionedBucket(t, f.obj, dst)
		first := putVersionedObjectBytes(t, f.obj, f.bucket, key, []byte("first"))
		second := putVersionedObjectBytes(t, f.obj, f.bucket, key, []byte("second"))

		// Lose the success response after SILO has unpacked both versions.
		var archives, duplicates, heads atomic.Int32
		prev := remoteInstanceTransport
		remoteInstanceTransport = atomic.Value{}
		defer func() { remoteInstanceTransport = prev }()
		setRemoteInstanceTransport(batchLockTransport(func(r *http.Request) (*http.Response, error) {
			resp, err := http.DefaultTransport.RoundTrip(r)
			if err != nil {
				return nil, err
			}
			switch {
			case r.Header.Get(xhttp.AmzSnowballExtract) == "true" && resp.StatusCode == http.StatusOK:
				archives.Add(1)
				resp.Body.Close()
				return nil, errors.New("lost archive acknowledgement")
			case r.Method == http.MethodHead:
				heads.Add(1)
			case r.Method == http.MethodPut && resp.StatusCode == http.StatusPreconditionFailed:
				duplicates.Add(1)
			}
			return resp, nil
		}))

		job, repl := pureJob, *pureJob.Replicate
		job.ID, job.Replicate = "replicate-snow-applied"+getKeySeparator()+"0", &repl
		repl.Source.Prefix, repl.Target.Bucket = BatchJobPrefix{"applied/"}, dst
		mustIAM(t, repl.Start(f.ctx, f.obj, job))
		rep := f.jobInfo(t, &job)
		if !rep.Complete || rep.Failed || rep.Objects != 2 || rep.ObjectsFailed != 0 || rep.BytesTransferred != first.Size+second.Size {
			t.Errorf("fallback after applied archive: %+v", rep)
		}
		if archives.Load() != 1 || duplicates.Load() != 2 || heads.Load() != 0 {
			t.Errorf("got %d archives, %d duplicate PUTs, %d HEADs", archives.Load(), duplicates.Load(), heads.Load())
		}
		for id, body := range map[string]string{first.VersionID: "first", second.VersionID: "second"} {
			got, oi := readVersionedObjectBytes(t, f.obj, dst, prefix+"/"+key, id)
			if string(got) != body || oi.VersionID != id || oi.Name != prefix+"/"+key {
				t.Errorf("version %q: got %q, %q, %q", id, got, oi.Name, oi.VersionID)
			}
		}
	})

	// 4. Unrepresentable prefix with Snowball enabled must NOT send any Snowball
	// archive or individual PUT, must NOT overwrite control objects, and must
	// report all items as failed.
	for _, badPrefix := range []string{"/p", "/p//q", "p//q", "../escape"} {
		dstBad := "dst-snow-bad-" + mustGetUUID()[:8]
		makeVersionedBucket(t, f.obj, dstBad)
		ctrlKey := "p/plain/a"
		putVersionedObjectBytes(t, f.obj, dstBad, ctrlKey, []byte("CTRL-SNOW-UNTOUCHED"))

		var anyHTTP atomic.Int32
		prevT := remoteInstanceTransport
		remoteInstanceTransport = atomic.Value{}
		setRemoteInstanceTransport(batchLockTransport(func(r *http.Request) (*http.Response, error) {
			anyHTTP.Add(1)
			return http.DefaultTransport.RoundTrip(r)
		}))
		badJob := BatchJobRequest{
			ID:        "replicate-snow-bad-" + mustGetUUID()[:6] + getKeySeparator() + "0",
			Started:   UTCNow(),
			Submitter: batchRootSubmitter(t),
			Replicate: &BatchJobReplicateV1{
				APIVersion: batchReplJobAPIVersion,
				Source: BatchJobReplicateSource{
					Type:   BatchJobReplicateResourceMinIO,
					Bucket: f.bucket,
					Prefix: BatchJobPrefix{"plain/"},
					Snowball: BatchJobSnowball{
						Disable: ptr(false), Batch: ptr(10), InMemory: ptr(true),
						Compress: ptr(false), SmallerThan: ptr("5MiB"), SkipErrs: ptr(false),
					},
				},
				Target: BatchJobReplicateTarget{
					Type:     BatchJobReplicateResourceMinIO,
					Bucket:   dstBad,
					Prefix:   badPrefix,
					Endpoint: srv.URL,
					Path:     "on",
					Creds: BatchJobReplicateCredentials{
						AccessKey: globalActiveCred.AccessKey,
						SecretKey: globalActiveCred.SecretKey,
					},
				},
				Flags: BatchJobReplicateFlags{Retry: BatchJobRetry{Attempts: 1, Delay: time.Millisecond}},
			},
		}
		err := badJob.Replicate.Start(f.ctx, f.obj, badJob)
		remoteInstanceTransport = prevT
		if err != nil {
			t.Fatalf("badPrefix=%q Start: %v", badPrefix, err)
		}
		rep := f.jobInfo(t, &badJob)
		if rep.Complete || !rep.Failed || rep.Objects != 0 || rep.ObjectsFailed != 1 {
			t.Errorf("badPrefix=%q report = %+v, want failed=true objects=0 objectsFailed=1", badPrefix, rep)
		}
		if anyHTTP.Load() != 0 {
			t.Errorf("badPrefix=%q sent %d unnecessary HTTP requests, want 0", badPrefix, anyHTTP.Load())
		}
		gotCtrl, _ := readVersionedObjectBytes(t, f.obj, dstBad, ctrlKey, "")
		if string(gotCtrl) != "CTRL-SNOW-UNTOUCHED" {
			t.Errorf("badPrefix=%q corrupted control %q: got %q", badPrefix, ctrlKey, string(gotCtrl))
		}
	}

	// 5. Real archive-failure fallback + push retry end-to-end through Start():
	// inject 500 on the Snowball archive PUT so writeAsArchive fails and falls
	// back every entry in batch to slowCh -> ReplicateToTarget (verifying keys
	// are NOT double-prefixed), and inject one transient 500 on an individual
	// PUT so Attempt 2 retries with retry=true using the exact literal target key.
	t.Run("archive_failure_fallback_and_retry_no_double_prefix", func(t *testing.T) {
		dstFB := "dst-snow-fallback"
		makeVersionedBucket(t, f.obj, dstFB)

		// Add a second version to "pct/a%20b%2Fc%25d" to verify multi-version preservation.
		v2Body := "literal-percent-escapes-v2"
		v2Info := putVersionedObjectBytes(t, f.obj, f.bucket, "pct/a%20b%2Fc%25d", []byte(v2Body))

		var (
			fbMu          sync.Mutex
			snowballFails int
			putPaths      []string
			headPaths     []string
			failOncePut   atomic.Bool
		)
		failOncePut.Store(true)
		retryPath := "/" + dstFB + "/" + batchTargetKey(prefix, "adj/dir/")

		prevT := remoteInstanceTransport
		remoteInstanceTransport = atomic.Value{}
		setRemoteInstanceTransport(batchLockTransport(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get(xhttp.AmzSnowballExtract) == "true" {
				if r.Body != nil {
					io.Copy(io.Discard, r.Body)
					r.Body.Close()
				}
				fbMu.Lock()
				snowballFails++
				fbMu.Unlock()
				body := `<Error><Code>InternalError</Code><Message>forced archive failure</Message></Error>`
				return &http.Response{
					StatusCode:    http.StatusInternalServerError,
					Header:        http.Header{"Content-Type": []string{"application/xml"}},
					Body:          io.NopCloser(strings.NewReader(body)),
					ContentLength: int64(len(body)),
					Request:       r,
				}, nil
			}
			if r.Method == http.MethodHead {
				fbMu.Lock()
				headPaths = append(headPaths, r.URL.Path)
				fbMu.Unlock()
			}
			if r.Method == http.MethodPut {
				fbMu.Lock()
				putPaths = append(putPaths, r.URL.Path)
				fbMu.Unlock()
				if r.URL.Path == retryPath && failOncePut.Swap(false) {
					if r.Body != nil {
						io.Copy(io.Discard, r.Body)
						r.Body.Close()
					}
					body := `<Error><Code>InternalError</Code><Message>transient dir put error</Message></Error>`
					return &http.Response{
						StatusCode:    http.StatusInternalServerError,
						Header:        http.Header{"Content-Type": []string{"application/xml"}},
						Body:          io.NopCloser(strings.NewReader(body)),
						ContentLength: int64(len(body)),
						Request:       r,
					}, nil
				}
			}
			return http.DefaultTransport.RoundTrip(r)
		}))
		defer func() { remoteInstanceTransport = prevT }()

		fbJob := BatchJobRequest{
			ID:        "replicate-snow-fb" + getKeySeparator() + "0",
			Started:   UTCNow(),
			Submitter: batchRootSubmitter(t),
			Replicate: &BatchJobReplicateV1{
				APIVersion: batchReplJobAPIVersion,
				Source: BatchJobReplicateSource{
					Type:   BatchJobReplicateResourceMinIO,
					Bucket: f.bucket,
					Prefix: BatchJobPrefix{"pct/", "adj/"},
					Snowball: BatchJobSnowball{
						Disable: ptr(false), Batch: ptr(10), InMemory: ptr(true),
						Compress: ptr(false), SmallerThan: ptr("5MiB"), SkipErrs: ptr(false),
					},
				},
				Target: BatchJobReplicateTarget{
					Type:     BatchJobReplicateResourceMinIO,
					Bucket:   dstFB,
					Prefix:   prefix,
					Endpoint: srv.URL,
					Path:     "on",
					Creds: BatchJobReplicateCredentials{
						AccessKey: globalActiveCred.AccessKey,
						SecretKey: globalActiveCred.SecretKey,
					},
				},
				Flags: BatchJobReplicateFlags{Retry: BatchJobRetry{Attempts: 2, Delay: time.Millisecond}},
			},
		}
		if err := fbJob.Replicate.Start(f.ctx, f.obj, fbJob); err != nil {
			t.Fatalf("fallback Start: %v", err)
		}
		rep := f.jobInfo(t, &fbJob)
		// Both pct/ versions and all six adj/ keys count on the final pass.
		// Only the failed directory PUT needs to be sent again.
		if !rep.Complete || rep.Failed || rep.RetryAttempts != 2 || rep.Objects != 8 || rep.ObjectsFailed != 0 {
			t.Fatalf("fallback report = %+v, want complete after 2 attempts with 8 counted objects", rep)
		}
		if len(headPaths) != 8 || len(putPaths) != 9 || putPaths[8] != retryPath {
			t.Errorf("unexpected fallback requests: HEAD %q PUT %q", headPaths, putPaths)
		}
		if snowballFails != 2 {
			t.Errorf("snowball archive attempts = %d, want 2 (1 per job attempt)", snowballFails)
		}
		// No PUT path may contain a double prefix "exp/.v1/exp/.v1/".
		doublePrefix := "/" + dstFB + "/" + prefix + "/" + prefix + "/"
		for _, p := range putPaths {
			if strings.HasPrefix(p, doublePrefix) {
				t.Errorf("fallback double-prefixed PUT path: %q", p)
			}
		}
		// Attempt 2 must have checked retry HEAD on the exact literal target key.
		if !slices.Contains(headPaths, retryPath) {
			t.Errorf("retry HEAD paths = %q, want %q", headPaths, retryPath)
		}
		// Verify both versions of "pct/a%20b%2Fc%25d" and sibling "adj/dir" + "adj/dir/" exist intact.
		v1Key := batchTargetKey(prefix, "pct/a%20b%2Fc%25d")
		v1Bytes, _ := readVersionedObjectBytes(t, f.obj, dstFB, v1Key, srcInfos["pct/a%20b%2Fc%25d"].VersionID)
		v2Bytes, _ := readVersionedObjectBytes(t, f.obj, dstFB, v1Key, v2Info.VersionID)
		if string(v1Bytes) != srcBodies["pct/a%20b%2Fc%25d"] || string(v2Bytes) != v2Body {
			t.Errorf("multi-version fallback mismatch: v1=%q v2=%q", string(v1Bytes), string(v2Bytes))
		}
		sibBytes, _ := readVersionedObjectBytes(t, f.obj, dstFB, batchTargetKey(prefix, "adj/dir"), srcInfos["adj/dir"].VersionID)
		if string(sibBytes) != srcBodies["adj/dir"] {
			t.Errorf("fallback corrupted sibling adj/dir: %q", string(sibBytes))
		}
		dirBytes, _ := readVersionedObjectBytes(t, f.obj, dstFB, batchTargetKey(prefix, "adj/dir/"), srcInfos["adj/dir/"].VersionID)
		if len(dirBytes) != 0 {
			t.Errorf("fallback dir/ content len = %d, want 0", len(dirBytes))
		}
	})
}
