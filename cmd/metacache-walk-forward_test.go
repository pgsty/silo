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
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/logger"
)

func TestWalkDirForwardTo(t *testing.T) {
	disk, root, err := newXLStorageTestSetup(t)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	const bucket = "forward-test"
	s := disk.storage
	if err := s.MakeVol(t.Context(), bucket); err != nil {
		t.Fatal(err)
	}
	put := func(key string) {
		t.Helper()
		fi := newFileInfo(key, 2, 2)
		fi.ModTime, fi.Erasure.Index, fi.Fresh = UTCNow(), 1, true
		if err := s.WriteMetadata(t.Context(), "", bucket, encodeDirObject(key), fi); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range []string{"tree/a/", "tree/a/1", "tree/a/2", "tree/a0/1", "punct/a-5", "punct/a/1", "file.blk/!", "dash/z"} {
		put(key)
	}
	for i := range 10 {
		put("dash/" + strings.Repeat("-", i+1))
		put(fmt.Sprintf("tree/a.x/nested/%02d", i))
	}
	walk := func(t *testing.T, base, marker string, limit int, want ...string) {
		t.Helper()
		var stream bytes.Buffer
		opts := WalkDirOptions{Bucket: bucket, BaseDir: base, ForwardTo: marker, Limit: limit, Recursive: true}
		if err := s.WalkDir(t.Context(), opts, &stream); err != nil {
			t.Fatal(err)
		}
		r := newMetacacheReader(&stream)
		defer r.Close()
		var got []string
		err := r.readFn(func(e metaCacheEntry) bool {
			if e.isObject() {
				got = append(got, e.name)
			}
			return true
		})
		if err != io.EOF || !slices.Equal(got, want) {
			t.Errorf("base %q, marker %q: got %q (%v), want %q", base, marker, got, err, want)
		}
	}

	t.Run("prune before reading metadata", func(t *testing.T) {
		earlyDir := filepath.Join(root, bucket, "tree", "a.x")
		earlyObject := filepath.Join(root, bucket, encodeDirObject("tree/a/"), xlStorageFormatFile)
		firstObject := filepath.Join(root, bucket, "tree", "a", "1", xlStorageFormatFile)
		var visitedFirst atomic.Bool
		traceOSCalls(t, func(tr madmin.TraceInfo) {
			path := filepath.Clean(tr.Path)
			if path == earlyDir || strings.HasPrefix(path, earlyDir+string(filepath.Separator)) || path == earlyObject {
				t.Errorf("walk visited earlier entry: %s %s", tr.FuncName, tr.Path)
			}
			if path == firstObject {
				visitedFirst.Store(true)
			}
		})
		walk(t, "tree/", "tree/a/1", 0, "tree/a/1", "tree/a/2", "tree/a0/1")
		walk(t, "tree", "z", 0)
		if !visitedFirst.Load() {
			t.Fatal("did not observe the first eligible object's metadata read")
		}
	})
	walk(t, "punct/", "punct/a-5", 0, "punct/a-5", "punct/a/1")
	walk(t, "file.blk", "file.blk-2", 0, "file.blk/!")
	walk(t, "tree/a/", "tree/a/2", 1, "tree/a/2")
	walk(t, "tree/", "tree/a/", 0, "tree/a/", "tree/a/1", "tree/a/2", "tree/a0/1")
	walk(t, "dash/", "dash/"+strings.Repeat("-", 11), 10, "dash/z")

	t.Run("legacy directory object", func(t *testing.T) {
		const key = "legacy/dir/"
		dir := encodeDirObject(key)
		if err := s.WriteAll(t.Context(), bucket, pathJoin(dir, xlStorageFormatFileV1), getXLMetaBytes(1)); err != nil {
			t.Fatal(err)
		}
		s.Lock()
		s.formatLegacy = true
		s.Unlock()
		walk(t, "legacy/", key, 0, key)
		walk(t, dir, key, 0, key)
	})
}

func TestWalkDirLimit(t *testing.T) {
	disk, _, err := newXLStorageTestSetup(t)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	const bucket = "limit-test"
	s := disk.storage
	if err := s.MakeVol(t.Context(), bucket); err != nil {
		t.Fatal(err)
	}
	// The directory object "k/" and a literal prefix share a disk directory.
	// Their keys must be returned in logical order, even across page limits.
	const literal = "k" + globalDirSuffixWithSlash
	// In walk order. "p-q/" and "p/" are on the directory stack together.
	keys := []string{
		"d/1", "d/2", "d/3", "d/4", "e", "f", "g/h/1", "g/h/2", "g/i", "g/j/1",
		"k/", "k/1", "k0", literal + "1", literal + "sub" + globalDirSuffixWithSlash + "2",
		"p-q/1", "p-q/2", "p/1", "p/2", "z",
	}
	for _, key := range keys {
		fi := newFileInfo(key, 2, 2)
		fi.ModTime, fi.Erasure.Index, fi.Fresh = UTCNow(), 1, true
		if err := s.WriteMetadata(t.Context(), "", bucket, encodeDirObject(key), fi); err != nil {
			t.Fatal(err)
		}
	}
	// A drive that stops at its limit must return a prefix of the full walk:
	// the merge across drives treats every name it skipped as missing there.
	for _, marker := range []string{"", "d/2", "d/5", "g/h/2", "k/", "k0", literal + "1", literal + "sub/", "p-q/2", "p/2"} {
		first, _ := slices.BinarySearch(keys, marker)
		for limit := 0; limit <= len(keys)-first; limit++ {
			var stream bytes.Buffer
			opts := WalkDirOptions{Bucket: bucket, ForwardTo: marker, Limit: limit, Recursive: true}
			if err := s.WalkDir(t.Context(), opts, &stream); err != nil {
				t.Fatal(err)
			}
			r := newMetacacheReader(&stream)
			var got []string
			err := r.readFn(func(e metaCacheEntry) bool {
				if e.isObject() {
					got = append(got, e.name)
				}
				return true
			})
			r.Close()
			want := keys[first:]
			if limit > 0 {
				want = want[:limit]
			}
			if err != io.EOF || !slices.Equal(got, want) {
				t.Errorf("marker %q, limit %d: got %q (%v), want %q", marker, limit, got, err, want)
			}
		}
	}
}

func TestListObjectsForwardPagination(t *testing.T) {
	z, bucket, router := nullQuorumBackend(t)
	tail := []string{"a/1", "a/2", "a/3", "a/sub/1", "a0/1", "b-end", "z/1"}
	keys := append([]string{
		"a-00", "a-01", "a-02", "a-03", "a-04", "a-05", "a-06", "a-07",
		"a.x/01", "a.x/02", "a.x/03", "a.x/04",
	}, tail...)
	for _, key := range keys {
		nullQuorumPut(t, z, bucket, key, nil, ObjectOptions{})
	}
	type page struct {
		Keys                  []string `xml:"Contents>Key"`
		Prefixes              []string `xml:"CommonPrefixes>Prefix"`
		IsTruncated           bool
		KeyCount              int
		NextMarker            string
		NextContinuationToken string
	}
	list := func(t *testing.T, query url.Values) page {
		t.Helper()
		rec := nullQuorumRequest(t, router, http.MethodGet, makeTestTargetURL("", bucket, "", query))
		var p page
		if rec.Code != http.StatusOK || xml.Unmarshal(rec.Body.Bytes(), &p) != nil {
			t.Fatalf("list %v: HTTP %d: %s", query, rec.Code, rec.Body.String())
		}
		if query.Has("list-type") && p.KeyCount != len(p.Keys)+len(p.Prefixes) {
			t.Fatalf("list %v: incorrect KeyCount in %+v", query, p)
		}
		return p
	}
	advance := func(t *testing.T, q url.Values, p page) {
		t.Helper()
		param, next := "marker", p.NextMarker
		if q.Has("list-type") {
			param, next = "continuation-token", p.NextContinuationToken
			q.Del("start-after")
		}
		if next == "" || next == q.Get(param) {
			t.Fatalf("list %v: cursor did not advance: %+v", q, p)
		}
		q.Set(param, next)
	}
	for _, marker := range []string{"marker", "start-after"} {
		for _, tc := range []struct {
			after, prefix, delimiter, limit string
			keys, prefixes                  []string
			more                            bool
		}{
			{"a/", "", "", "5", tail[:5], nil, true},
			{"a/", "", "", "10", tail, nil, false},
			{"a/1", "", "", "5", tail[1:6], nil, true},
			{"a/11", "", "", "5", tail[1:6], nil, true},
			{"a/1", "", "/", "3", []string{"b-end"}, []string{"a0/", "z/"}, false},
			{"a/1", "a/", "/", "5", []string{"a/2", "a/3"}, []string{"a/sub/"}, false},
			{"a/1", "", "", "0", nil, nil, false},
			{"z/1", "", "", "2", nil, nil, false},
		} {
			q := url.Values{marker: {tc.after}, "prefix": {tc.prefix}, "delimiter": {tc.delimiter}, "max-keys": {tc.limit}}
			if marker == "start-after" {
				q.Set("list-type", "2")
			}
			p := list(t, q)
			if !slices.Equal(p.Keys, tc.keys) || !slices.Equal(p.Prefixes, tc.prefixes) || p.IsTruncated != tc.more {
				t.Errorf("list %v: got %+v, want keys %q, prefixes %q, truncated %t", q, p, tc.keys, tc.prefixes, tc.more)
			}
		}
	}

	q := url.Values{"list-type": {"2"}, "max-keys": {"5"}}
	for start := 0; start < len(keys); start += 5 {
		end := min(start+5, len(keys))
		p := list(t, q)
		if !slices.Equal(p.Keys, keys[start:end]) || len(p.Prefixes) != 0 || p.IsTruncated != (end < len(keys)) {
			t.Fatalf("continuation at %d: got %+v, want %q", start, p, keys[start:end])
		}
		if p.IsTruncated && (p.NextContinuationToken == "" || p.NextContinuationToken == q.Get("continuation-token")) {
			t.Fatal("continuation token did not advance")
		}
		q.Set("continuation-token", p.NextContinuationToken)
	}

	t.Run("directory object and implicit prefix share a marker", func(t *testing.T) {
		const prefix = "overlap/"
		for _, key := range []string{"a/", "a/1", "b/", "b/1", "c/", "c/1", "z"} {
			nullQuorumPut(t, z, bucket, prefix+key, nil, ObjectOptions{})
		}
		want := []string{prefix + "a/", prefix + "b/", prefix + "c/", prefix + "z"}
		for _, marker := range []string{"marker", "start-after"} {
			for _, start := range []int{0, 1} {
				q := url.Values{"prefix": {prefix}, "delimiter": {"/"}, "max-keys": {"1"}}
				if marker == "start-after" {
					q.Set("list-type", "2")
				}
				if start > 0 {
					q.Set(marker, want[start-1])
				}
				for i := start; i < len(want); i++ {
					p := list(t, q)
					var keys, prefixes []string
					more := i < len(want)-1
					if more {
						prefixes = want[i : i+1]
					} else {
						keys = want[i : i+1]
					}
					if !slices.Equal(p.Keys, keys) || !slices.Equal(p.Prefixes, prefixes) || p.IsTruncated != more {
						t.Fatalf("list %v: got %+v, want keys %q, prefixes %q, truncated %t", q, p, keys, prefixes, more)
					}
					if more {
						advance(t, q, p)
					}
				}
			}
		}
	})

	t.Run("folder marker pages", func(t *testing.T) {
		const root = "marker-pages/"
		const literal = "d" + globalDirSuffixWithSlash
		for _, k := range []string{"d/", "d/0", "d/1", literal + "x", "e/x", "e/y", "f", "g/a/b", "h", "i/", "j"} {
			nullQuorumPut(t, z, bucket, root+k, nil, ObjectOptions{})
		}
		for _, tc := range []struct {
			prefix, delimiter string
			want              []string
		}{
			{"d/", "", []string{"d/", "d/0", "d/1"}},
			{"d/", "/", []string{"d/", "d/0", "d/1"}},
			{"", "/", []string{"d/", literal, "e/", "f", "g/", "h", "i/", "j"}},
			{"d", "/", []string{"d/", literal}},
			{"d_", "/", []string{literal}},
			{"d_", "", []string{literal + "x"}},
		} {
			for _, v := range []int{1, 2} {
				for _, size := range []int{1, 2, 3} {
					t.Run(fmt.Sprintf("v%d/%q/%q/%d", v, tc.prefix, tc.delimiter, size), func(t *testing.T) {
						q := url.Values{"prefix": {root + tc.prefix}, "delimiter": {tc.delimiter}, "max-keys": {fmt.Sprint(size)}}
						if v == 2 {
							q.Set("list-type", "2")
						}
						for start := 0; start < len(tc.want); start += size {
							end := min(start+size, len(tc.want))
							var keys, prefixes []string
							for _, name := range tc.want[start:end] {
								if tc.delimiter == "/" && strings.Contains(strings.TrimPrefix(name, tc.prefix), "/") {
									prefixes = append(prefixes, root+name)
								} else {
									keys = append(keys, root+name)
								}
							}
							p := list(t, q)
							if !slices.Equal(p.Keys, keys) || !slices.Equal(p.Prefixes, prefixes) || p.IsTruncated != (end < len(tc.want)) {
								t.Fatalf("page at %d: got %+v, want keys %q, prefixes %q, truncated %t", start, p, keys, prefixes, end < len(tc.want))
							}
							if p.IsTruncated {
								advance(t, q, p)
							}
						}
					})
				}
			}
		}
	})

	t.Run("prefix is also an object", func(t *testing.T) {
		for _, key := range []string{"exact/k", "exact/k.more", "exact/d/", "exact/d/child", "exact/only"} {
			nullQuorumPut(t, z, bucket, key, nil, ObjectOptions{})
		}
		for _, tc := range []struct{ prefix, delimiter, next string }{
			{"exact/k", "", "exact/k.more"},
			{"exact/d/", "/", "exact/d/child"},
			{"exact/only", "", ""},
		} {
			for _, version := range []int{1, 2} {
				q := url.Values{"prefix": {tc.prefix}, "delimiter": {tc.delimiter}, "max-keys": {"1"}}
				if version == 2 {
					q.Set("list-type", "2")
				}
				p := list(t, q)
				if !slices.Equal(p.Keys, []string{tc.prefix}) || len(p.Prefixes) != 0 || p.IsTruncated != (tc.next != "") {
					t.Fatalf("list %v: got %+v, want object %q, next %q", q, p, tc.prefix, tc.next)
				}
				if tc.next != "" {
					advance(t, q, p)
					p = list(t, q)
					if !slices.Equal(p.Keys, []string{tc.next}) || len(p.Prefixes) != 0 || p.IsTruncated {
						t.Fatalf("list %v: got %+v, want final object %q", q, p, tc.next)
					}
				}
			}
		}
	})
}

func TestListObjectVersionsForwardIncludesMarker(t *testing.T) {
	z, _, _ := nullQuorumBackend(t)
	const bucket, key = "versioned-forward", "a/1"
	if err := z.MakeBucket(t.Context(), bucket, MakeBucketOptions{VersioningEnabled: true}); err != nil {
		t.Fatal(err)
	}
	put := func() string {
		t.Helper()
		info, err := z.PutObject(t.Context(), bucket, key, mustGetPutObjReader(t, bytes.NewReader(nil), 0, "", ""), ObjectOptions{Versioned: true})
		if err != nil {
			t.Fatal(err)
		}
		return info.VersionID
	}
	older := put()
	newer := put()
	empty, err := z.ListObjectVersions(t.Context(), bucket, "", key, newer, "", 0)
	if err != nil || empty.IsTruncated || len(empty.Objects) != 0 {
		t.Fatalf("zero-size page after %s: got %+v (%v)", newer, empty, err)
	}
	page, err := z.ListObjectVersions(t.Context(), bucket, "", key, newer, "", 1)
	if err != nil || page.IsTruncated || len(page.Objects) != 1 || page.Objects[0].Name != key || page.Objects[0].VersionID != older {
		t.Fatalf("resume after %s: got %+v (%v), want %s version %s", newer, page, err, key, older)
	}
}

func TestListObjectVersionsForwardPagination(t *testing.T) {
	z, _, router := nullQuorumBackend(t)
	const bucket, overlap, multi = "versioned-paging", "overlap/", "multi/"
	if err := z.MakeBucket(t.Context(), bucket, MakeBucketOptions{VersioningEnabled: true}); err != nil {
		t.Fatal(err)
	}
	put := func(key string) string {
		t.Helper()
		info, err := z.PutObject(t.Context(), bucket, key, mustGetPutObjReader(t, bytes.NewReader(nil), 0, "", ""), ObjectOptions{Versioned: true})
		if err != nil {
			t.Fatal(err)
		}
		if info.VersionID == "" {
			return key + "@" + nullVersionID
		}
		return key + "@" + info.VersionID
	}
	// Each directory object shares its name with the prefix of its child.
	var overlapping []string
	for _, key := range []string{"a/", "a/1", "b/", "b/1", "c/", "c/1", "z"} {
		overlapping = append(overlapping, put(overlap+key))
	}
	dir, child := put(multi+"d/"), put(multi+"d/1")
	oldest, older, newest := put(multi+"k"), put(multi+"k"), put(multi+"k")
	last := put(multi + "l")

	type page struct {
		Versions []struct {
			Key       string
			VersionID string `xml:"VersionId"`
		} `xml:"Version"`
		Prefixes            []string `xml:"CommonPrefixes>Prefix"`
		IsTruncated         bool
		NextKeyMarker       string
		NextVersionIDMarker string `xml:"NextVersionIdMarker"`
	}
	for _, tc := range []struct {
		prefix, delimiter  string
		prefixes, versions []string
	}{
		{overlap, "/", []string{overlap + "a/", overlap + "b/", overlap + "c/"}, overlapping[6:]},
		{overlap, "", nil, overlapping},
		// Pages that end inside multi/k resume with its version-id-marker.
		{multi, "/", []string{multi + "d/"}, []string{newest, older, oldest, last}},
		{multi, "", nil, []string{dir, child, newest, older, oldest, last}},
	} {
		for _, maxKeys := range []int{1, 2} {
			q := url.Values{"versions": {""}, "prefix": {tc.prefix}, "delimiter": {tc.delimiter}, "max-keys": {fmt.Sprint(maxKeys)}}
			var prefixes, versions []string
			for pages := 0; ; pages++ {
				rec := nullQuorumRequest(t, router, http.MethodGet, makeTestTargetURL("", bucket, "", q))
				var p page
				if rec.Code != http.StatusOK || xml.Unmarshal(rec.Body.Bytes(), &p) != nil {
					t.Fatalf("list %v: HTTP %d: %s", q, rec.Code, rec.Body.String())
				}
				n := len(p.Prefixes) + len(p.Versions)
				if n > maxKeys || pages > len(tc.prefixes)+len(tc.versions) || p.IsTruncated && (n == 0 || p.NextKeyMarker == "") {
					t.Fatalf("list %v: page %d: unexpected %+v", q, pages, p)
				}
				prefixes = append(prefixes, p.Prefixes...)
				for _, v := range p.Versions {
					versions = append(versions, v.Key+"@"+v.VersionID)
				}
				if !p.IsTruncated {
					break
				}
				q.Set("key-marker", p.NextKeyMarker)
				q.Set("version-id-marker", p.NextVersionIDMarker)
			}
			if !slices.Equal(prefixes, tc.prefixes) || !slices.Equal(versions, tc.versions) {
				t.Errorf("list %v:\ngot  prefixes %q, versions %q\nwant prefixes %q, versions %q", q, prefixes, versions, tc.prefixes, tc.versions)
			}
		}
	}
}

func TestListStoredParentAndChild(t *testing.T) {
	z, bucket, _ := nullQuorumBackend(t)
	ctx := t.Context()
	data := bytes.Repeat([]byte("data"), 1<<18)
	for _, key := range []string{"a", "a-", "a/x", "a0", "large"} {
		nullQuorumPut(t, z, bucket, key, data, ObjectOptions{})
	}
	var keys []string
	marker := ""
	for range 6 {
		page, err := z.ListObjectsV2(ctx, bucket, "", marker, "", 1, false, "")
		if err != nil || len(page.Objects) != 1 {
			t.Fatalf("page: %+v %v", page, err)
		}
		keys = append(keys, page.Objects[0].Name)
		if !page.IsTruncated {
			break
		}
		marker = page.NextContinuationToken
	}
	if !slices.Equal(keys, []string{"a", "a-", "a/x", "a0", "large"}) {
		t.Fatalf("flat pages: %q", keys)
	}
	page, err := z.ListObjects(ctx, bucket, "", "", "/", 100)
	if err != nil || !slices.Equal(page.Prefixes, []string{"a/"}) {
		t.Fatalf("prefixes: %q %v", page.Prefixes, err)
	}
	page, err = z.ListObjects(ctx, bucket, "a/", "", "", 10)
	if err != nil || len(page.Objects) != 1 || page.Objects[0].Name != "a/x" {
		t.Fatalf("prefix a/: %+v %v", page, err)
	}
	_, err = z.DeleteObject(ctx, bucket, "a/x", ObjectOptions{Versioned: true})
	if err != nil {
		t.Fatal(err)
	}
	page, err = z.ListObjects(ctx, bucket, "", "", "/", 100)
	if err != nil || len(page.Prefixes) != 0 {
		t.Fatalf("deleted child in current listing: %q %v", page.Prefixes, err)
	}
	versions, err := z.ListObjectVersions(ctx, bucket, "", "", "", "/", 100)
	if err != nil || !slices.Equal(versions.Prefixes, []string{"a/"}) {
		t.Fatalf("version prefixes: %q %v", versions.Prefixes, err)
	}
}

func TestHadoopListsStoredParent(t *testing.T) {
	z, bucket, _ := nullQuorumBackend(t)
	for _, key := range []string{"report.json", "report.json/details"} {
		nullQuorumPut(t, z, bucket, key, nil, ObjectOptions{})
	}
	ctx := logger.SetReqInfo(t.Context(), &logger.ReqInfo{UserAgent: "Hadoop 3.3 scala/2.12"})
	page, err := z.ListObjectsV2(ctx, bucket, "report.json/", "", "/", 2, false, "")
	if err != nil || len(page.Objects) != 1 || page.Objects[0].Name != "report.json/details" {
		t.Fatalf("directory probe: %+v %v", page, err)
	}
	// A deleted completion marker can itself have a surviving child.
	for _, key := range []string{"out/_SUCCESS", "out/_SUCCESS/x"} {
		nullQuorumPut(t, z, bucket, key, nil, ObjectOptions{Versioned: true})
	}
	if _, err := z.DeleteObject(ctx, bucket, "out/_SUCCESS", ObjectOptions{Versioned: true}); err != nil {
		t.Fatal(err)
	}
	page, err = z.ListObjectsV2(ctx, bucket, "out/", "", "/", 2, false, "")
	if err != nil || !slices.Equal(page.Prefixes, []string{"out/_SUCCESS/"}) {
		t.Fatalf("deleted marker hid child: %+v %v", page, err)
	}
}

func TestStoredMetadataNameConflict(t *testing.T) {
	z, bucket, router := nullQuorumBackend(t)
	for _, pair := range [][2]string{{"p/xl.meta", "p"}, {"q", "q/xl.meta"}} {
		nullQuorumPut(t, z, bucket, pair[0], []byte("existing"), ObjectOptions{})
		rec := nullQuorumRequest(t, router, http.MethodPut, makeTestTargetURL("", bucket, pair[1], nil))
		var apiErr APIErrorResponse
		if err := xml.Unmarshal(rec.Body.Bytes(), &apiErr); err != nil || rec.Code != http.StatusBadRequest || apiErr.Code != "XMinioObjectExistsAsDirectory" {
			t.Errorf("conflicting name %q: HTTP %d, body %s", pair[1], rec.Code, rec.Body)
		}
		kept := nullQuorumRequest(t, router, http.MethodGet, makeTestTargetURL("", bucket, pair[0], nil))
		if kept.Code != http.StatusOK || kept.Body.String() != "existing" {
			t.Fatalf("existing key %q: HTTP %d", pair[0], kept.Code)
		}
	}
}

func TestListInsideDataDirectory(t *testing.T) {
	z, bucket, _ := nullQuorumBackend(t)
	const parent = "stored"
	nullQuorumPut(t, z, bucket, parent, bytes.Repeat([]byte("data"), 1<<20), ObjectOptions{})
	disk := z.serverPools[0].getHashedSet(parent).getDisks()[0]
	fi, err := disk.ReadVersion(t.Context(), "", bucket, parent, "", ReadOptions{})
	if err != nil || fi.DataDir == "" {
		t.Fatalf("parent data directory: %q, %v", fi.DataDir, err)
	}
	page, err := z.ListObjects(t.Context(), bucket, parent+"/", "", "/", 10)
	if err != nil || len(page.Prefixes) != 0 || len(page.Objects) != 0 {
		t.Fatalf("part-only directory: %+v, %v", page, err)
	}
	child := pathJoin(parent, fi.DataDir)
	nullQuorumPut(t, z, bucket, child, nil, ObjectOptions{})
	page, err = z.ListObjects(t.Context(), bucket, "", "", "/", 10)
	if err != nil || !slices.Equal(page.Prefixes, []string{parent + "/"}) {
		t.Fatalf("shared directory: %+v, %v", page, err)
	}
	nullQuorumPut(t, z, bucket, child+"/details", nil, ObjectOptions{})
	flat, err := z.ListObjects(t.Context(), bucket, parent+"/", "", "", 10)
	if err != nil || len(flat.Objects) != 2 || flat.Objects[0].Name != child || flat.Objects[1].Name != child+"/details" {
		t.Fatalf("mixed contents: %+v, %v", flat, err)
	}
}

// A prefix need not contain its own xl.meta. Only descendants visible
// to the requested kind of listing can establish a common prefix.
func TestListNestedDeletedPrefixBelowStoredParent(t *testing.T) {
	z, bucket, _ := nullQuorumBackend(t)
	ctx := t.Context()
	for _, key := range []string{"stored/sub/x", "stored"} {
		nullQuorumPut(t, z, bucket, key, []byte(key), ObjectOptions{Versioned: true})
	}
	check := func(want ...string) {
		t.Helper()
		v1, err := z.ListObjects(ctx, bucket, "stored/", "", "/", 1)
		if err != nil || !slices.Equal(v1.Prefixes, want) || len(v1.Objects) != 0 || v1.IsTruncated {
			t.Errorf("current v1 prefixes %q, objects %d, truncated %t, err %v, want %q", v1.Prefixes, len(v1.Objects), v1.IsTruncated, err, want)
		}
		v2, err := z.ListObjectsV2(ctx, bucket, "stored/", "", "/", 1, false, "")
		if err != nil || !slices.Equal(v2.Prefixes, want) || len(v2.Objects) != 0 || v2.IsTruncated {
			t.Errorf("current v2 prefixes %q, objects %d, truncated %t, err %v, want %q", v2.Prefixes, len(v2.Objects), v2.IsTruncated, err, want)
		}
		versions, err := z.ListObjectVersions(ctx, bucket, "stored/", "", "", "/", 1)
		if err != nil || !slices.Equal(versions.Prefixes, []string{"stored/sub/"}) || versions.IsTruncated {
			t.Errorf("version prefixes %q, truncated %t, err %v", versions.Prefixes, versions.IsTruncated, err)
		}
	}
	check("stored/sub/")
	if _, err := z.DeleteObject(ctx, bucket, "stored/sub/x", ObjectOptions{Versioned: true}); err != nil {
		t.Fatal(err)
	}
	check()
	nullQuorumPut(t, z, bucket, "stored/sub/deep/y", []byte("live"), ObjectOptions{Versioned: true})
	check("stored/sub/")
}

func TestWalkDirPrefixProbeDepthFirst(t *testing.T) {
	root := t.TempDir()
	for i := range 12 {
		for j := range 12 {
			dir := filepath.Join(root, fmt.Sprintf("d%02d", i), fmt.Sprintf("o%02d", j), "sub", "deeper", "key")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, xlStorageFormatFile), []byte("live"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	var visits atomic.Int32
	traceOSCalls(t, func(tr madmin.TraceInfo) {
		if filepath.Dir(tr.Path) == root && strings.HasPrefix(filepath.Base(tr.Path), "d") {
			visits.Add(1)
		}
	})
	ok, err := namespaceDirectory(t.Context(), root, false, false, func(string) (bool, error) {
		return true, nil
	})
	if err != nil || !ok || visits.Load() > 1 {
		t.Fatalf("live prefix visited %d sibling directories, visible=%t, err=%v", visits.Load(), ok, err)
	}
}

// Exercise the bounded-descriptor path with more than one batch of
// candidates. Filesystem enumeration order is deliberately unspecified.
func TestWalkDirPrefixProbeResume(t *testing.T) {
	root := t.TempDir()
	const width = 24
	for i := range width {
		for j := range width {
			dir := filepath.Join(root, "a", "b", "c", fmt.Sprint(i), fmt.Sprint(j))
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, xlStorageFormatFile), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name    string
		visits  int
		visible bool
		err     error
	}{
		{"first", 1, true, nil},
		{"after hidden subtrees", width*12 + 1, true, nil},
		{"all hidden", width * width, false, nil},
		{"read failure", width*12 + 1, false, syscall.EIO},
		{"canceled", width*12 + 1, false, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			seen := make(map[string]bool)
			ok, err := namespaceDirectory(ctx, root, false, false, func(path string) (bool, error) {
				if seen[path] {
					t.Fatalf("metadata visited twice: %s", path)
				}
				seen[path] = true
				if len(seen) != tc.visits {
					return false, nil
				}
				if tc.err == context.Canceled {
					cancel()
					return false, nil
				}
				return tc.visible, tc.err
			})
			if ok != tc.visible || !errors.Is(err, tc.err) || len(seen) != tc.visits {
				t.Fatalf("visible=%t, err=%v, visited %d metadata files, want %t, %v, %d", ok, err, len(seen), tc.visible, tc.err, tc.visits)
			}
		})
	}
}

// A wide prefix with a live first child should cost roughly the same at
// either side of the open directory limit. Setup is outside the timed loop.
func BenchmarkWalkDirWidePrefix(b *testing.B) {
	for _, depth := range []int{1, 4, 7} {
		b.Run(fmt.Sprintf("depth%d", depth), func(b *testing.B) {
			root := b.TempDir()
			parent := filepath.Join(root, strings.Repeat("level/", depth-1))
			for i := range 4096 {
				leaf := filepath.Join(parent, fmt.Sprintf("object-%08d", i))
				if err := os.MkdirAll(leaf, 0o700); err != nil {
					b.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(leaf, xlStorageFormatFile), nil, 0o600); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportAllocs()
			for b.Loop() {
				ok, err := namespaceDirectory(b.Context(), root, false, false, func(string) (bool, error) { return true, nil })
				if !ok || err != nil {
					b.Fatal(ok, err)
				}
			}
		})
	}
}

func TestWalkDirDamagedParent(t *testing.T) {
	disk, root, err := newXLStorageTestSetup(t)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	s := disk.storage
	ctx := t.Context()
	put := func(bucket, key string) {
		t.Helper()
		fi := newFileInfo(key, 2, 2)
		fi.ModTime, fi.Erasure.Index, fi.Fresh = UTCNow(), 1, true
		if err := s.WriteMetadata(ctx, "", bucket, key, fi); err != nil {
			t.Fatal(err)
		}
	}
	for i, parent := range []string{"a", "p/a", "p/q/r/a"} {
		bucket := fmt.Sprintf("damaged-%d", i)
		if err := s.MakeVol(ctx, bucket); err != nil {
			t.Fatal(err)
		}
		child := parent + "/x"
		put(bucket, parent)
		put(bucket, child)
		file := filepath.Join(root, bucket, parent, xlStorageFormatFile)
		original, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		check := func(t *testing.T, base string, recursive bool, want ...string) {
			t.Helper()
			var buf bytes.Buffer
			if err := s.WalkDir(ctx, WalkDirOptions{Bucket: bucket, BaseDir: base, Recursive: recursive}, &buf); err != nil {
				t.Errorf("base %q, recursive %t: %v", base, recursive, err)
				return
			}
			r := newMetacacheReader(&buf)
			defer r.Close()
			var got []string
			err := r.readFn(func(e metaCacheEntry) bool {
				if !recursive || e.isObject() {
					got = append(got, e.name)
				}
				return true
			})
			if err != io.EOF || !slices.Equal(got, want) {
				t.Errorf("base %q, recursive %t: got %q (%v), want %q", base, recursive, got, err, want)
			}
		}
		check(t, "", true, parent, child)
		// A zero-sized object can still have an inline data segment.
		// Cut into the CRC immediately before it.
		_, inline, err := isIndexedMetaV2(original)
		if err != nil {
			t.Fatal(err)
		}
		for _, length := range []int{0, 7, 10, 16, len(original) - len(inline) - 1} {
			t.Run(fmt.Sprintf("%s/length=%d", parent, length), func(t *testing.T) {
				if err := os.WriteFile(file, original[:length], 0o600); err != nil {
					t.Fatal(err)
				}
				check(t, "", true, child)
				check(t, "", false, strings.Split(parent, "/")[0]+"/")
				if base := strings.TrimSuffix(parent, "a"); base != "" {
					check(t, base, true, child)
					check(t, base, false, parent+"/")
				}
				check(t, parent+"/", false, child)
			})
		}
		// A parent written in an unsupported format also has independent children.
		original[6] = 0xff
		if err := os.WriteFile(file, original, 0o600); err != nil {
			t.Fatal(err)
		}
		check(t, "", true, child)
		check(t, "", false, strings.Split(parent, "/")[0]+"/")
		// Broken metadata alone must not establish a common prefix.
		if err := os.Remove(filepath.Join(root, bucket, child, xlStorageFormatFile)); err != nil {
			t.Fatal(err)
		}
		check(t, "", false)
	}
}

func TestWalkDirErrorHandling(t *testing.T) {
	disk, root, err := newXLStorageTestSetup(t)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	ctx := t.Context()
	const bucket = "walk-errors"
	s := disk.storage
	if err := s.MakeVol(ctx, bucket); err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{bucket, minioMetaBucket} {
		dir := filepath.Join(root, b, "prefix", "branch")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		buf := append(xlHeader[:], xlVersionCurrent[:]...)
		buf = append(buf, 0xc6, 0)
		if err := os.WriteFile(filepath.Join(dir, xlStorageFormatFile), buf, 0o600); err != nil {
			t.Fatal(err)
		}
		for _, recursive := range []bool{false, true} {
			err := s.WalkDir(ctx, WalkDirOptions{Bucket: b, Recursive: recursive}, io.Discard)
			if b == minioMetaBucket && !errors.Is(err, errFileCorrupt) || b == bucket && err != nil {
				t.Errorf("%s recursive %t: %v", b, recursive, err)
			}
		}
	}
	dir := filepath.Join(root, bucket, "prefix")
	for _, failure := range []error{syscall.EIO, context.Canceled, context.DeadlineExceeded, io.ErrUnexpectedEOF} {
		if ok, err := namespaceDirectory(ctx, dir, false, false, func(string) (bool, error) {
			return false, failure
		}); ok || !errors.Is(err, failure) {
			t.Errorf("probe with %v: visible=%t err=%v", failure, ok, err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.WalkDir(canceled, WalkDirOptions{Bucket: bucket}, io.Discard); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled walk: %v", err)
	}
	// A failure before output can use a fallback. After a stream has
	// started, even a valid end marker cannot override its final error.
	opts := listPathRawOptions{
		bucket: bucket, minDisks: 1, fallbackDisks: []StorageAPI{disk},
		disks: []StorageAPI{&failedMetadataWalkDisk{disk}},
	}
	if err := listPathRaw(ctx, opts); err != nil {
		t.Fatalf("fallback before output: %v", err)
	}
	opts.disks[0] = configWalkLateError{disk}
	if err := listPathRaw(ctx, opts); err == nil {
		t.Fatal("terminal drive error reported as successful empty list")
	}

	t.Run("directory marker errors", func(t *testing.T) {
		var limit int
		switch runtime.GOOS {
		case "linux":
			limit = 4096
		case "darwin":
			limit = 1016 // checkPathLength
		default:
			t.Skip("Linux and macOS path limits")
		}
		walk := func(base string) error {
			return s.WalkDir(ctx, WalkDirOptions{Bucket: bucket, BaseDir: base}, io.Discard)
		}
		// Only the full metadata path is too long. The unencoded base
		// fits and would otherwise look like an empty prefix.
		base := strings.Repeat("d/", (limit-1-len(filepath.Join(root, bucket, xlStorageFormatFile)))/2)
		if err := walk(base); err != errFileNameTooLong && !isSysErrTooLong(err) {
			t.Errorf("full marker path: %v", err)
		}
		// An actual marker lookup failure must still fail the walk.
		marker := encodeDirObject("loop/")
		if err := os.Symlink(marker, filepath.Join(root, bucket, marker)); err != nil {
			t.Fatal(err)
		}
		if err := walk("loop/"); !isSysErrTooManySymlinks(err) {
			t.Errorf("marker symlink loop: %v", err)
		}
	})
}
