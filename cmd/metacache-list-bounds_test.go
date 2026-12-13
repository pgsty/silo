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
	"encoding/xml"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestListWalkRoot(t *testing.T) {
	for key, want := range map[string]string{".": "", "d/.": "d/", "d/..": "d/", "d/..hidden": "d/", "d/..hidden/": "d/..hidden/"} {
		if dir, ok := listWalkRoot(key); invalidListBound(key) || !ok || dir != want {
			t.Errorf("comparison %q: got (%q, %v), want base %q", key, dir, ok, want)
		}
	}
	for _, key := range []string{"/", "./", "d//", "d/./", "d/../x"} {
		if dir, ok := listWalkRoot(key); ok || dir != "" {
			t.Errorf("unexpected walk root %q for %q", dir, key)
		}
	}
}

func TestListMarkerForms(t *testing.T) {
	opt := listPathOptions{ID: mustGetUUID(), pool: 3, set: 4}
	key := (listPathOptions{}).encodeMarker("d/.hidden")
	full := opt.encodeMarker(key)
	decoded := listPathOptions{Marker: full}
	decoded.parseMarker()
	if decoded.Marker != key || decoded.ID != opt.ID || decoded.pool != opt.pool || decoded.set != opt.set || decoded.Create {
		t.Fatalf("encoded cache marker: %+v", decoded)
	}
	// V1 and version markers cannot distinguish this exact suffix from
	// an old continuation. Strip exactly one complete server tag.
	decoded = listPathOptions{Marker: key}
	decoded.parseMarker()
	if decoded.Marker != "d/.hidden" || decoded.ID == "" || !decoded.Create {
		t.Fatalf("return marker: %+v", decoded)
	}
	for _, literal := range []string{
		key + "tail", key + "[other]", strings.TrimSuffix(key, "]"),
		strings.Replace(full, opt.ID, "other", 1),
		strings.Replace(full, "p:3", "p:03", 1),
		strings.Replace(full, "s:4", "s:+4", 1),
		strings.Replace(full, "s:4", "s:-1", 1),
	} {
		o := listPathOptions{Marker: literal}
		o.parseMarker()
		if o.Marker != literal || o.ID != "" || o.Create {
			t.Errorf("parsed literal %q as a cache marker", literal)
		}
	}
}

func TestDottedListBoundsHTTP(t *testing.T) {
	z, bucket, router := nullQuorumBackend(t)
	tag := (listPathOptions{}).encodeMarker("p")
	idTag := (listPathOptions{ID: mustGetUUID()}).encodeMarker("p")
	keys := []string{"d/.文", "d/.hidden", "d/..hidden", "d/regular", "d0", "p-a", tag, idTag, tag + "tail", "p~"}
	for _, name := range keys {
		nullQuorumPut(t, z, bucket, name, nil, ObjectOptions{})
	}
	slices.Sort(keys)
	for _, tc := range []struct {
		query string
		want  []string
	}{
		{"prefix=d/.", keys[:3]},
		{"list-type=2&prefix=d/..", keys[:1]},
		{"marker=d/.&prefix=d/", keys[:4]},
		{"list-type=2&start-after=d/.hidden&prefix=d/.", keys[2:3]},
		{"versions&key-marker=d/.hidden&prefix=d/.", keys[2:3]},
		{"versions&key-marker=d/.&version-id-marker=null&prefix=d/.", keys[:3]},
		{"versions&key-marker=d/..hidden&version-id-marker=null&prefix=d/.", keys[1:3]},
		{"prefix=d/.&marker=c", keys[:3]},
		{"prefix=d/.&marker=z", nil},
		{"prefix=d//", nil},
		{"prefix=d/../", nil},
		{"list-type=2&start-after=" + url.QueryEscape(tag), keys[8:]},
		{"list-type=2&start-after=" + url.QueryEscape(idTag), keys[7:]},
		{"prefix=p-&marker=" + url.QueryEscape(tag), keys[5:6]},
		{"versions&prefix=p-&key-marker=" + url.QueryEscape(idTag), keys[5:6]},
	} {
		target := makeTestTargetURL("", bucket, "", nil) + "?" + tc.query
		rec := nullQuorumRequest(t, router, http.MethodGet, target)
		var result struct {
			Contents    []string `xml:"Contents>Key"`
			Versions    []string `xml:"Version>Key"`
			IsTruncated bool
		}
		if rec.Code != http.StatusOK || xml.Unmarshal(rec.Body.Bytes(), &result) != nil {
			t.Fatalf("%s: HTTP %d: %s", tc.query, rec.Code, rec.Body)
		}
		if got := slices.Concat(result.Contents, result.Versions); !slices.Equal(got, tc.want) || result.IsTruncated {
			t.Errorf("%s: got %q (truncated %v), want %q", tc.query, got, result.IsTruncated, tc.want)
		}
	}
	for _, q := range []string{"prefix=d//", "list-type=2&prefix=d/.&start-after=z", "versions&prefix=d/../"} {
		target := makeTestTargetURL("", "missing-bucket", "", nil) + "?" + q
		if rec := nullQuorumRequest(t, router, http.MethodGet, target); rec.Code != http.StatusNotFound {
			t.Errorf("missing bucket with %s: HTTP %d", q, rec.Code)
		}
	}
}

func TestListBoundsPaginationHTTP(t *testing.T) {
	z, bucket, router := nullQuorumBackend(t)
	keys := []string{"d/.tree/a", "d/.tree/b", "d/0", "d/a.1", "d/a.2", "d/b.1", "d/b.2", "d/雪"}
	// More keys in one group than the initial disk read limit.
	for _, suffix := range []string{"1", "2", "3", "4", "5", "6"} {
		keys = append(keys, "d/.."+suffix)
	}
	for _, name := range keys {
		nullQuorumPut(t, z, bucket, name, nil, ObjectOptions{})
	}
	checkListPages(t, router, bucket, "d/", ".", []string{"d/.", "d/0", "d/a.", "d/b.", "d/雪"})
}

func TestListLongDirectoryPrefixHTTP(t *testing.T) {
	z := configPools(t, 4)
	bucket, router, err := initAPIHandlerTest(t.Context(), z, nil, MakeBucketOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Check the mount directly. APFS can store more than 255 UTF-8 bytes.
	canStore := func(name string) bool {
		t.Helper()
		err := os.Mkdir(filepath.Join(t.TempDir(), name), 0o700)
		if err != nil && !isSysErrTooLong(err) {
			t.Fatal(err)
		}
		return err == nil
	}
	unicode := strings.Repeat("界", 85)
	wide := strings.Repeat("𠮷", 124) // 248 UTF-16 code units on APFS.
	if !canStore(wide) {
		wide = strings.Repeat("𠮷", 63) // 252 UTF-8 bytes.
	}
	for _, tc := range []struct {
		name, dir string
		explicit  bool
	}{
		{"246", strings.Repeat("a", 246), true},
		{"247", strings.Repeat("b", 247), false},
		{"255", strings.Repeat("c", 255), false},
		{"nested", "outer/" + strings.Repeat("d", 247), false},
		{"long parent", strings.Repeat("e", 255) + "/short", true},
		{"UTF-8", unicode, canStore(encodeDirObject(unicode + "/"))},
		{"supplementary", "outer/" + wide, canStore(encodeDirObject(wide + "/"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefix := tc.dir + "/"
			keys := []string{prefix + "file.txt", prefix + "sub/file"}
			if tc.explicit {
				keys = append([]string{prefix}, keys...)
			}
			// A stored parent without the slash is a separate object.
			for _, key := range append([]string{tc.dir}, keys...) {
				nullQuorumPut(t, z, bucket, key, nil, ObjectOptions{})
			}
			checkListPages(t, router, bucket, prefix, "", keys)
			keys[len(keys)-1] = prefix + "sub/"
			checkListPages(t, router, bucket, prefix, "/", keys)
		})
	}
}

func checkListPages(t *testing.T, router http.Handler, bucket, prefix, delimiter string, want []string) {
	t.Helper()
	for _, api := range []string{"v1", "v2", "versions"} {
		q := url.Values{"prefix": {prefix}, "delimiter": {delimiter}, "max-keys": {"1"}}
		switch api {
		case "v2":
			q.Set("list-type", "2")
		case "versions":
			q.Set("versions", "")
		}
		for i, name := range want {
			rec := nullQuorumRequest(t, router, http.MethodGet, makeTestTargetURL("", bucket, "", q))
			var p struct {
				Contents              []string `xml:"Contents>Key"`
				Versions              []string `xml:"Version>Key"`
				Prefixes              []string `xml:"CommonPrefixes>Prefix"`
				IsTruncated           bool
				NextMarker            string
				NextKeyMarker         string
				NextContinuationToken string
				NextVersionIDMarker   string `xml:"NextVersionIdMarker"`
			}
			if rec.Code != http.StatusOK || xml.Unmarshal(rec.Body.Bytes(), &p) != nil {
				t.Fatalf("%v: HTTP %d: %s", q, rec.Code, rec.Body)
			}
			got := slices.Concat(p.Contents, p.Versions, p.Prefixes)
			wantPrefix := delimiter != "" && strings.Contains(strings.TrimPrefix(name, prefix), delimiter)
			if !slices.Equal(got, want[i:i+1]) || (len(p.Prefixes) == 1) != wantPrefix || p.IsTruncated != (i+1 < len(want)) {
				t.Fatalf("%v: page %d got %+v, want %q", q, i, p, name)
			}
			switch api {
			case "v1":
				q.Set("marker", p.NextMarker)
			case "v2":
				q.Set("continuation-token", p.NextContinuationToken)
				q.Set("start-after", "z") // A supplied token takes precedence.
			case "versions":
				q.Set("key-marker", p.NextKeyMarker)
				q.Set("version-id-marker", p.NextVersionIDMarker)
			}
		}
	}
}
