// Copyright (c) 2026 Feng Ruohang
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
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/hash"
	xhttp "github.com/minio/minio/internal/http"
)

func TestUntarEntryNames(t *testing.T) {
	// Exercise untar's name checks independently of archive/tar's optional path check.
	t.Setenv("GODEBUG", os.Getenv("GODEBUG")+",tarinsecurepath=1")

	dir := tar.Header{Name: "./docs/", Typeflag: tar.TypeDir}
	file := tar.Header{Name: "tmp/../docs/readme..txt", Typeflag: tar.TypeReg}
	parentDir := tar.Header{Name: "../", Typeflag: tar.TypeDir}
	parentFile := tar.Header{Name: "..", Typeflag: tar.TypeReg}
	for _, tc := range []struct {
		name    string
		opts    untarOptions
		entries []tar.Header
		want    []string
		wantErr error
	}{
		{
			name:    "clean names and preserve directory markers",
			opts:    untarOptions{prefixAll: "import/"},
			entries: []tar.Header{{Name: "./", Typeflag: tar.TypeDir}, dir, file},
			want:    []string{"import/docs/", "import/docs/readme..txt"},
		},
		{
			name:    "validate the complete destination",
			opts:    untarOptions{prefixAll: "import" + globalDirSuffixWithSlash},
			entries: []tar.Header{file},
			wantErr: ObjectNameInvalid{Object: "import" + globalDirSuffixWithSlash + "docs/readme..txt"},
		},
		{
			name:    "skip reserved file and keep explicit directory",
			opts:    untarOptions{ignoreErrs: true},
			entries: []tar.Header{{Name: "file" + globalDirSuffix}, {Name: "docs" + globalDirSuffixWithSlash, Typeflag: tar.TypeDir}},
			want:    []string{"docs" + globalDirSuffixWithSlash},
		},
		{
			name:    "stop on invalid file",
			opts:    untarOptions{prefixAll: "import/"},
			entries: []tar.Header{dir, parentFile, file},
			want:    []string{"import/docs/"},
			wantErr: ObjectNameInvalid{Object: ".."},
		},
		{
			name:    "invalid directory without prefix",
			entries: []tar.Header{parentDir},
			wantErr: ObjectNameInvalid{Object: "../"},
		},
		{
			name:    "skip invalid entries and continue",
			opts:    untarOptions{prefixAll: "import/", ignoreErrs: true},
			entries: []tar.Header{parentDir, parentFile, file},
			want:    []string{"import/docs/readme..txt"},
		},
		{
			name:    "skip directories before validation",
			opts:    untarOptions{ignoreDirs: true},
			entries: []tar.Header{parentDir, dir, file},
			want:    []string{"docs/readme..txt"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			tw := tar.NewWriter(&buf)
			for i := range tc.entries {
				if err := tw.WriteHeader(&tc.entries[i]); err != nil {
					t.Fatal(err)
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}

			var mu sync.Mutex
			var got []string
			err := untar(t.Context(), &buf, func(_ io.Reader, _ os.FileInfo, name string) error {
				mu.Lock()
				got = append(got, name)
				mu.Unlock()
				return nil
			}, tc.opts)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("untar returned %v, want %v", err, tc.wantErr)
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("uploaded names = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSnowballArchiveDigests(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t:          t,
		wrapDisk:   func(d StorageAPI) StorageAPI { return plentySpaceStorage{StorageAPI: d} },
		objAPITest: testSnowballArchiveDigests,
	})
}

func testSnowballArchiveDigests(obj ObjectLayer, backend, bucket string, router http.Handler, creds auth.Credentials, t *testing.T) {
	url := getPutObjectURL("", bucket, "archive.tar")
	data := []byte("daily report\n")
	for _, tc := range []struct {
		name, header string
		wantErr      APIErrorCode
	}{
		{"md5", xhttp.ContentMD5, ErrBadDigest},
		{"sha256", xhttp.AmzContentSha256, ErrContentSHA256Mismatch},
		{"crc32", xhttp.AmzChecksumCRC32, ErrContentChecksumMismatch},
		{"verified", xhttp.AmzChecksumCRC32, ErrNone},
		{"stream", "", ErrNone},
		{"trailer", xhttp.AmzTrailer, ErrNone},
	} {
		t.Run(backend+"/"+tc.name, func(t *testing.T) {
			key := tc.name + ".txt"
			body, err := newTestTarArchive(key, data)
			if err != nil {
				t.Fatal(err)
			}
			// Record padding after the tar end marker is part of the upload.
			body = append(body, make([]byte, (64<<10)-len(body))...)
			var req *http.Request
			if tc.header == xhttp.AmzTrailer {
				req, err = newStreamingUnsignedTrailerRequest(http.MethodPut, url, body, UTCNow())
			} else {
				req, err = http.NewRequest(http.MethodPut, url, bytes.NewReader(body))
			}
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set(xhttp.AmzSnowballExtract, "true")
			if tc.header != xhttp.AmzTrailer {
				req.Header.Set(xhttp.AmzContentSha256, unsignedPayload)
				// Only a digest of the entire archive is valid for this PUT.
				input := body
				if tc.wantErr != ErrNone {
					input = data
					req.Header.Set(xhttp.MinIOSnowballIgnoreErrors, "true")
				}
				switch tc.header {
				case xhttp.ContentMD5:
					req.Header.Set(tc.header, getMD5HashBase64(input))
				case xhttp.AmzContentSha256:
					req.Header.Set(tc.header, getSHA256Hash(input))
				case xhttp.AmzChecksumCRC32:
					req.Header.Set(tc.header, crc32Base64(input))
				}
			}
			if err := signRequestV4(req, creds.AccessKey, creds.SecretKey); err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if tc.wantErr != ErrNone {
				want := errorCodes.ToAPIErr(tc.wantErr)
				if rec.Code != want.HTTPStatusCode || apiErrorCode(t, rec) != want.Code {
					t.Fatalf("got %d %s, want %s", rec.Code, rec.Body, want.Code)
				}
				if _, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{}); !isErrObjectNotFound(err) {
					t.Fatalf("expected no entry after failed verification, got %v", err)
				}
				return
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("got %d: %s", rec.Code, rec.Body)
			}
			// The recorder preserves the literal wire spelling of ETag.
			if got, want := rec.Header()[xhttp.ETag], `"`+getMD5Hash(body)+`"`; len(got) != 1 || got[0] != want {
				t.Errorf("archive ETag = %q, want %q", got, want)
			}
			if tc.header == xhttp.AmzChecksumCRC32 || tc.header == xhttp.AmzTrailer {
				if got, want := rec.Header().Get(xhttp.AmzChecksumCRC32), crc32Base64(body); got != want {
					t.Errorf("archive CRC32 = %q, want %q", got, want)
				}
			}
			if got := readCopyChecksumObject(t, obj, bucket, key, ObjectOptions{}); !bytes.Equal(got, data) {
				t.Errorf("entry = %q, want %q", got, data)
			}
		})
	}
	t.Run(backend+"/stage-cleanup", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		archive := bytes.Repeat(data, 1<<17)
		size := int64(len(archive))
		src, err := hash.NewReader(ctx, bytes.NewReader(archive), size, getMD5Hash(archive), "", size)
		if err != nil {
			t.Fatal(err)
		}
		body := &snowballBody{src: src}
		staged, err := body.stage(ctx, obj)
		if err != nil {
			t.Fatal(err)
		}
		defer staged.Close()
		name := staged.ObjInfo.Name
		sealed := readCopyChecksumObject(t, obj, minioMetaTmpBucket, name, ObjectOptions{})
		if len(sealed) <= len(archive) || bytes.Contains(sealed, archive[:64]) {
			t.Error("expected encrypted temporary data")
		}
		got, err := io.ReadAll(staged)
		if err != nil || !bytes.Equal(got, archive) {
			t.Fatalf("reading staged upload: got %d bytes, err %v", len(got), err)
		}
		cancel()
		staged.Close()
		if _, err := obj.GetObjectInfo(t.Context(), minioMetaTmpBucket, name, ObjectOptions{}); !isErrObjectNotFound(err) {
			t.Fatalf("expected removal after cancellation, got %v", err)
		}
	})
}

func TestSnowballBodyFinalRead(t *testing.T) {
	// A buffered consumer can use the last bytes without seeing their error.
	data := []byte("last block")
	size := int64(len(data))
	r := iotest.DataErrReader(iotest.TimeoutReader(bytes.NewReader(data)))
	src, err := hash.NewReader(t.Context(), r, size, "", "", size)
	if err != nil {
		t.Fatal(err)
	}
	body := &snowballBody{src: src}
	if _, err := io.ReadFull(body, make([]byte, len(data))); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, body); !errors.Is(err, iotest.ErrTimeout) {
		t.Fatalf("final read error = %v, want %v", err, iotest.ErrTimeout)
	}
}
