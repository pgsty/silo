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
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/crypto"
	"github.com/minio/minio/internal/logger"
	"github.com/minio/zipindex"
)

func testZIPArchive(t *testing.T) *bytes.Buffer {
	t.Helper()
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	file, err := zw.Create("entry.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = file.Write([]byte("archive content")); err != nil {
		t.Fatal(err)
	}
	if err = zw.Close(); err != nil {
		t.Fatal(err)
	}
	return &archive
}

func TestAPIArchiveHeadContentType(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t,
		objAPITest: func(obj ObjectLayer, backend, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
			var archive bytes.Buffer
			zw := zip.NewWriter(&archive)
			for _, name := range []string{"index.html", "image.png", "empty.html"} {
				file, err := zw.Create(name)
				if err != nil {
					t.Fatal(err)
				}
				if name == "empty.html" {
					continue
				}
				if _, err = file.Write([]byte("archive content")); err != nil {
					t.Fatal(err)
				}
			}
			if err := zw.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := obj.PutObject(t.Context(), bucket, "site.zip", mustGetPutObjReader(t, bytes.NewReader(archive.Bytes()), int64(archive.Len()), "", ""), ObjectOptions{}); err != nil {
				t.Fatal(err)
			}
			for name, want := range map[string]string{
				"index.html": "text/html; charset=utf-8",
				"image.png":  "image/png",
				"empty.html": "text/html; charset=utf-8",
			} {
				for _, method := range []string{http.MethodGet, http.MethodHead} {
					req, err := newTestSignedRequestV4(method, getGetObjectURL("", bucket, "site.zip/"+name), 0, nil, cred.AccessKey, cred.SecretKey, map[string]string{xMinIOExtract: "true"})
					if err != nil {
						t.Fatal(err)
					}
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					if rec.Code != http.StatusOK {
						t.Fatalf("%s %s %s: %d %s", backend, method, name, rec.Code, rec.Body.String())
					}
					if got := rec.Header().Get("Content-Type"); got != want {
						t.Errorf("%s %s %s: Content-Type %q, want %q", backend, method, name, got, want)
					}
				}
			}
		},
	})
}

func TestAPIArchiveReadsDoNotPersistMetadata(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t, makeBucketOptions: MakeBucketOptions{LockEnabled: true},
		objAPITest: func(obj ObjectLayer, backend, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
			archive := testZIPArchive(t)
			reader := newObjectAttributesAuthzUser(t, backend, bucket, `"s3:GetObject","s3:ListBucket"`)
			policy := fmt.Appendf(nil, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["s3:GetObject","s3:ListBucket"],"Resource":["arn:aws:s3:::%s","arn:aws:s3:::%s/*"]}]}`, bucket, bucket)
			if _, err := globalBucketMetadataSys.Update(t.Context(), bucket, bucketPolicyConfig, policy); err != nil {
				t.Fatal(err)
			}
			for _, anonymous := range []bool{false, true} {
				for _, method := range []string{http.MethodGet, http.MethodHead, "LIST"} {
					key := fmt.Sprintf("archive-%v-%s.zip", anonymous, method)
					before, err := obj.PutObject(t.Context(), bucket, key, mustGetPutObjReader(t, bytes.NewReader(archive.Bytes()), int64(archive.Len()), "", ""), ObjectOptions{Versioned: true, UserDefined: batchLockMeta("COMPLIANCE")})
					if err != nil {
						t.Fatal(err)
					}
					before, err = obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{VersionID: before.VersionID})
					if err != nil {
						t.Fatal(err)
					}
					url := getGetObjectURL("", bucket, key+"/entry.txt")
					verb := method
					if method == "LIST" {
						verb = http.MethodGet
						url = "/" + bucket + "?list-type=2&prefix=" + key + "/"
					}
					req, err := newTestSignedRequestV4(verb, url, 0, nil, reader.AccessKey, reader.SecretKey, map[string]string{xMinIOExtract: "true"})
					if err != nil {
						t.Fatal(err)
					}
					if anonymous {
						req.Header.Del("Authorization")
					}
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					if rec.Code != http.StatusOK {
						t.Fatalf("%s anonymous=%v %s: %d %s", backend, anonymous, method, rec.Code, rec.Body.String())
					}
					if method == http.MethodGet && rec.Body.String() != "archive content" {
						t.Fatalf("wrong archive entry: %s", rec.Body.String())
					}
					if method == "LIST" && !bytes.Contains(rec.Body.Bytes(), []byte("entry.txt")) {
						t.Fatal("archive listing omitted entry")
					}
					after, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{VersionID: before.VersionID})
					if err != nil || !maps.Equal(before.UserDefined, after.UserDefined) || !after.ModTime.Equal(before.ModTime) || after.ETag != before.ETag {
						t.Fatalf("%s anonymous=%v %s changed stored metadata: before=%v after=%v err=%v", backend, anonymous, method, before.UserDefined, after.UserDefined, err)
					}
				}
			}
			// Explicit extraction during an authorized upload still builds and
			// persists the index for subsequent reads.
			req, err := newTestSignedRequestV4(http.MethodPut, getPutObjectURL("", bucket, "indexed.zip"), int64(archive.Len()), bytes.NewReader(archive.Bytes()), cred.AccessKey, cred.SecretKey, map[string]string{xMinIOExtract: "true"})
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			oi, err := obj.GetObjectInfo(t.Context(), bucket, "indexed.zip", ObjectOptions{})
			if rec.Code != http.StatusOK || err != nil || len(oi.ArchiveInfo(nil)) == 0 {
				t.Fatalf("explicit extraction lost index: %d %s %v", rec.Code, rec.Body.String(), err)
			}
		},
	})
}

type archiveIndexLayer struct {
	ObjectLayer
	archive *bytes.Buffer
	stored  map[string]string
}

func (l *archiveIndexLayer) GetObjectNInfo(_ context.Context, _, _ string, _ *HTTPRangeSpec, _ http.Header, opts ObjectOptions) (*GetObjectReader, error) {
	oi := ObjectInfo{Size: int64(l.archive.Len())}
	return NewGetObjectReaderFromReader(bytes.NewReader(l.archive.Bytes()), oi, opts)
}

func (l *archiveIndexLayer) PutObjectMetadata(_ context.Context, _, _ string, opts ObjectOptions) (ObjectInfo, error) {
	l.stored = make(map[string]string)
	oi := ObjectInfo{UserDefined: l.stored}
	_, err := opts.EvalMetadataFn(&oi, nil)
	return oi, err
}

func TestArchiveIndexStoredSize(t *testing.T) {
	archive := testZIPArchive(t)
	for _, size := range []int{maxArchiveInfoSize, maxArchiveInfoSize + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			layer := &archiveIndexLayer{archive: archive}
			// Control the encoded size independently of ZIP compression.
			encoded := bytes.Repeat([]byte{'z'}, size)
			opts := ObjectOptions{EncryptFn: func(key string, data []byte) []byte {
				if key != archiveTypeEnc || len(data) == 0 {
					t.Fatal("expected a plaintext ZIP index to encrypt")
				}
				return encoded
			}}
			index, err := updateObjectMetadataWithZipInfo(t.Context(), layer, "bucket", "archive.zip", opts)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := zipindex.FindSerialized(index, "entry.txt"); err != nil {
				t.Fatalf("returned index is unusable: %v", err)
			}
			if size > maxArchiveInfoSize {
				if layer.stored != nil {
					t.Fatal("unexpected metadata write above the limit")
				}
			} else if layer.stored[archiveTypeMetadataKey] != archiveTypeEnc || layer.stored[archiveInfoMetadataKey] != string(encoded) {
				t.Fatal("expected the encoded index and its type at the limit")
			}
		})
	}
}

func TestCopyArchiveIndexMetadata(t *testing.T) {
	for _, size := range []int{maxArchiveInfoSize, maxArchiveInfoSize + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			src := map[string]string{
				archiveTypeMetadataKey: archiveType,
				archiveInfoMetadataKey: strings.Repeat("i", size),
				"content-type":         "application/zip",
			}
			before := maps.Clone(src)
			req := httptest.NewRequest(http.MethodPut, "/bucket/copy.zip", nil)
			got, err := getCpObjMetadataFromHeader(t.Context(), req, src, false)
			if err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(src, before) {
				t.Fatal("copy changed the source metadata")
			}
			want := before
			if size > maxArchiveInfoSize {
				want = map[string]string{"content-type": "application/zip"}
			}
			if !maps.Equal(got, want) {
				t.Fatal("unexpected copy metadata for archive index size", size)
			}
		})
	}
}

func TestArchiveInfoSSEC(t *testing.T) {
	const index = "cached index"
	oi := ObjectInfo{Bucket: "bucket", Name: "archive.zip", UserDefined: map[string]string{
		archiveInfoMetadataKey: index,
		archiveTypeMetadataKey: archiveType,
	}}
	if got := string(oi.ArchiveInfo(nil)); got != index {
		t.Fatal("expected the original index for a plain archive")
	}

	key := bytes.Repeat([]byte{0x31}, 32)
	objectKey, err := newEncryptMetadata(t.Context(), crypto.SSEC, "", key, oi.Bucket, oi.Name, oi.UserDefined, nil)
	if err != nil {
		t.Fatal(err)
	}
	headers := make(http.Header)
	for k, v := range copyChecksumSSECHeaders(key) {
		headers.Set(k, v)
	}
	// A legacy plaintext index is always a cache miss, even with a key.
	for _, kind := range []string{archiveType, "", "unknown"} {
		oi.UserDefined[archiveTypeMetadataKey] = kind
		if oi.ArchiveInfo(nil) != nil || oi.ArchiveInfo(headers) != nil {
			t.Fatalf("used an unencrypted SSE-C archive index of type %q", kind)
		}
	}

	oi.UserDefined[archiveTypeMetadataKey] = archiveTypeEnc
	oi.UserDefined[archiveInfoMetadataKey] = string(metadataEncrypter(objectKey)(archiveTypeEnc, []byte(index)))
	if got := string(oi.ArchiveInfo(headers)); got != index {
		t.Fatal("expected the decrypted archive index")
	}
}

func TestAPICopyArchiveIndexSSEC(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t,
		objAPITest: func(obj ObjectLayer, backend, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
			previousTLS := globalIsTLS
			globalIsTLS = true
			defer func() { globalIsTLS = previousTLS }()

			const src, dst = "indexed.zip", "copy.zip"
			putCopyChecksumSource(t, router, cred, bucket, src, testZIPArchive(t).Bytes(), map[string]string{xMinIOExtract: "true"})
			source, err := obj.GetObjectInfo(t.Context(), bucket, src, ObjectOptions{})
			if err != nil || source.UserDefined[archiveTypeMetadataKey] != archiveType || len(source.ArchiveInfo(nil)) == 0 {
				t.Fatalf("%s: expected an indexed source: %v", backend, err)
			}

			headers := copyChecksumSSECHeaders(bytes.Repeat([]byte{0x42}, 32))
			rec := copyChecksumRequest(t, router, cred, bucket, src, dst, headers)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: copy: %d %s", backend, rec.Code, rec.Body.String())
			}
			copied, err := obj.GetObjectInfo(t.Context(), bucket, dst, ObjectOptions{})
			if err != nil || !crypto.SSEC.IsEncrypted(copied.UserDefined) {
				t.Fatalf("%s: expected an SSE-C copy: %v", backend, err)
			}
			for _, k := range []string{archiveTypeMetadataKey, archiveInfoMetadataKey} {
				if _, ok := copied.UserDefined[k]; ok {
					t.Fatalf("%s: copied plaintext index field %q", backend, k)
				}
			}

			rec = attributesPartsSignedRequest(t, router, cred, http.MethodHead, getGetObjectURL("", bucket, dst), nil, headers)
			tag := multipartConditionResponseETag(rec)
			if rec.Code != http.StatusOK || tag == "" {
				t.Fatalf("%s: expected the public archive ETag, got %d %q", backend, rec.Code, tag)
			}
			tag = `"` + tag + `"`

			// The customer can still read the archive without a cached index.
			headers[xMinIOExtract] = "true"
			entry := getGetObjectURL("", bucket, dst+"/entry.txt")
			rec = attributesPartsSignedRequest(t, router, cred, http.MethodHead, entry, nil, headers)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: HEAD entry: %d", backend, rec.Code)
			}
			rec = attributesPartsSignedRequest(t, router, cred, http.MethodGet, entry, nil, headers)
			if rec.Code != http.StatusOK || rec.Body.String() != "archive content" {
				t.Fatalf("%s: GET entry: %d %s", backend, rec.Code, rec.Body.String())
			}
			for _, tc := range []struct {
				header, value string
				want          int
			}{
				{"If-Match", `"other", ` + tag, http.StatusOK},
				{"If-None-Match", `"other", ` + tag, http.StatusNotModified},
				{"If-None-Match", "W/" + tag, http.StatusNotModified},
			} {
				h := maps.Clone(headers)
				h[tc.header] = tc.value
				for _, method := range []string{http.MethodGet, http.MethodHead} {
					rec = attributesPartsSignedRequest(t, router, cred, method, entry, nil, h)
					if rec.Code != tc.want {
						t.Errorf("%s: %s entry with %s %s: got %d, want %d", backend, method, tc.header, tc.value, rec.Code, tc.want)
					}
				}
			}
			rec = attributesPartsSignedRequest(t, router, cred, http.MethodGet, "/"+bucket+"?list-type=2&prefix="+dst+"/", nil, headers)
			if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("entry.txt")) {
				t.Fatalf("%s: list archive: %d %s", backend, rec.Code, rec.Body.String())
			}
			after, err := obj.GetObjectInfo(t.Context(), bucket, dst, ObjectOptions{})
			if err != nil || !maps.Equal(copied.UserDefined, after.UserDefined) {
				t.Fatalf("%s: read changed archive metadata: %v", backend, err)
			}
		},
	})
}

type archiveListingLayer struct {
	ObjectLayer
	index string
}

func (l archiveListingLayer) GetObjectInfo(_ context.Context, bucket, object string, _ ObjectOptions) (ObjectInfo, error) {
	return ObjectInfo{
		Bucket:      bucket,
		Name:        object,
		UserDefined: map[string]string{archiveInfoMetadataKey: l.index},
	}, nil
}

func TestListObjectsV2InArchivePageLimit(t *testing.T) {
	const prefix = "archive.zip/"
	fileName := func(i int) string { return fmt.Sprintf("file-%04d.txt", i) }
	files := make(zipindex.Files, maxObjectList+1)
	files[0].Name = "docs/readme.txt"
	for i := 1; i < len(files); i++ {
		files[i].Name = fileName(i)
	}
	index, err := files.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	layer := archiveListingLayer{index: string(index)}
	list := func(maxKeys int, token, delimiter string) ListObjectsV2Info {
		t.Helper()
		ctx := logger.SetReqInfo(t.Context(), &logger.ReqInfo{BucketName: "bucket", Cred: globalActiveCred, Owner: true})
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/bucket", nil)
		page, err := listObjectsV2InArchive(ctx, layer, "bucket", prefix, token, delimiter, maxKeys, "", req)
		if err != nil {
			t.Fatal(err)
		}
		return page
	}

	first := list(maxObjectList+1, "", "/")
	if len(first.Prefixes) != 1 || first.Prefixes[0] != prefix+"docs/" || len(first.Objects) != maxObjectList-1 {
		t.Fatalf("first page: %d objects, prefixes %v", len(first.Objects), first.Prefixes)
	}
	if !first.IsTruncated || first.NextContinuationToken != prefix+fileName(maxObjectList-1) {
		t.Fatalf("first page: truncated=%v, next=%q", first.IsTruncated, first.NextContinuationToken)
	}
	last := list(maxObjectList+1, first.NextContinuationToken, "/")
	if len(last.Objects) != 1 || len(last.Prefixes) != 0 {
		t.Fatalf("last page: %d objects, prefixes %v", len(last.Objects), last.Prefixes)
	}
	if last.Objects[0].Name != prefix+fileName(maxObjectList) || last.IsTruncated || last.NextContinuationToken != "" {
		t.Fatalf("last page: key=%q, truncated=%v, next=%q", last.Objects[0].Name, last.IsTruncated, last.NextContinuationToken)
	}

	small := list(1, "", "")
	if len(small.Objects) != 1 || small.Objects[0].Name != prefix+"docs/readme.txt" {
		t.Fatalf("single entry page: expected just the first file, got %d objects", len(small.Objects))
	}
	if !small.IsTruncated || small.NextContinuationToken != small.Objects[0].Name {
		t.Fatalf("single entry page: truncated=%v, next=%q", small.IsTruncated, small.NextContinuationToken)
	}
	if empty := list(0, "", "/"); len(empty.Objects)+len(empty.Prefixes) != 0 || empty.IsTruncated || empty.NextContinuationToken != "" {
		t.Fatal("max-keys=0 returned entries or a continuation")
	}
}

func TestListObjectsV2InArchiveCommonPrefixPages(t *testing.T) {
	const prefix = "archive.zip/"
	var files zipindex.Files
	for _, name := range []string{"a/1", "a/2", "a/3", "b.txt", "c/1", "c/2"} {
		files = append(files, zipindex.File{Name: name})
	}
	index, err := files.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	layer := archiveListingLayer{index: string(index)}
	want := []string{prefix + "a/", prefix + "b.txt", prefix + "c/"}

	for _, after := range []string{prefix + "a/", prefix + "a/1"} {
		ctx := logger.SetReqInfo(t.Context(), &logger.ReqInfo{BucketName: "bucket", Cred: globalActiveCred, Owner: true})
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/bucket", nil)
		page, err := listObjectsV2InArchive(ctx, layer, "bucket", prefix, "", "/", 1, after, req)
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Prefixes) != 0 || len(page.Objects) != 1 || page.Objects[0].Name != prefix+"b.txt" || !page.IsTruncated {
			t.Errorf("start-after=%q: expected b.txt followed by another page, got %+v", after, page)
		}
	}

	for maxKeys := 1; maxKeys <= len(want)+1; maxKeys++ {
		var (
			got   []string
			token string
			pages int
		)
		for {
			ctx := logger.SetReqInfo(t.Context(), &logger.ReqInfo{BucketName: "bucket", Cred: globalActiveCred, Owner: true})
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/bucket", nil)
			page, err := listObjectsV2InArchive(ctx, layer, "bucket", prefix, token, "/", maxKeys, "", req)
			if err != nil {
				t.Fatal(err)
			}
			pages++
			got = append(got, page.Prefixes...)
			for _, object := range page.Objects {
				got = append(got, object.Name)
			}
			if !page.IsTruncated {
				break
			}
			if page.NextContinuationToken <= token {
				t.Fatalf("max-keys=%d: token did not advance from %q to %q", maxKeys, token, page.NextContinuationToken)
			}
			token = page.NextContinuationToken
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("max-keys=%d: listed %v, want %v", maxKeys, got, want)
		}
		if wantPages := (len(want) + maxKeys - 1) / maxKeys; pages != wantPages {
			t.Errorf("max-keys=%d: %d pages, want %d", maxKeys, pages, wantPages)
		}
	}
}

func TestListObjectsV2InArchiveUTF8Delimiter(t *testing.T) {
	const prefix = "a.zip/"
	// è and é share their first UTF-8 byte. A token for aè0 must not suppress aé.
	files := zipindex.Files{{Name: "aè0"}, {Name: "aé1"}}
	index, err := files.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	layer := archiveListingLayer{index: string(index)}
	checkPage := func(maxKeys int, token string, wantObjects, wantPrefixes []string, wantNext string) string {
		t.Helper()
		ctx := logger.SetReqInfo(t.Context(), &logger.ReqInfo{BucketName: "bucket", Cred: globalActiveCred, Owner: true})
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/bucket", nil)
		page, err := listObjectsV2InArchive(ctx, layer, "bucket", prefix, token, "é", maxKeys, "", req)
		if err != nil {
			t.Fatal(err)
		}
		var objects []string
		for _, obj := range page.Objects {
			objects = append(objects, obj.Name)
		}
		if !slices.Equal(objects, wantObjects) || !slices.Equal(page.Prefixes, wantPrefixes) ||
			page.IsTruncated != (wantNext != "") || page.NextContinuationToken != wantNext {
			t.Errorf("max-keys=%d token=%q: objects=%q prefixes=%q truncated=%v next=%q", maxKeys, token,
				objects, page.Prefixes, page.IsTruncated, page.NextContinuationToken)
		}
		return page.NextContinuationToken
	}

	objects := []string{prefix + "aè0"}
	prefixes := []string{prefix + "aé"}
	next := checkPage(1, "", objects, nil, objects[0])
	checkPage(1, next, nil, prefixes, "")
	checkPage(2, "", objects, prefixes, "")
}
