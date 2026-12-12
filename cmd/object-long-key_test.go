// Copyright (c) 2026 PGSTY
//
// This file is part of Silo Object Storage.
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
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/minio/minio/internal/grid"
)

func TestObjectSegmentQuorumErrors(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("Linux component errors and macOS compatibility")
	}
	ascii, unicode := strings.Repeat("a", 255), strings.Repeat("界", 85)
	keys := []string{ascii, ascii + "q", unicode, unicode + "q", unicode + "q/child", strings.Repeat("界", 175)}
	z := configPools(t, 4)
	bucket, router, err := initAPIHandlerTest(t.Context(), z, nil, MakeBucketOptions{})
	if err != nil {
		t.Fatal(err)
	}
	versioned := getRandomBucketName()
	if err = z.MakeBucket(t.Context(), versioned, MakeBucketOptions{VersioningEnabled: true}); err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, key string, invalid bool) {
		t.Helper()
		payload := "stored data"
		if strings.HasSuffix(key, "/") {
			payload = ""
		}
		for _, b := range []string{bucket, versioned} {
			target := makeTestTargetURL("", b, key, nil)
			for _, method := range []string{"PUT", "GET", "HEAD", "DELETE"} {
				body := ""
				if method == "PUT" {
					body = payload
				}
				req := mustNewSignedRequest(method, target, int64(len(body)), strings.NewReader(body), t)
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req.WithContext(t.Context()))
				if invalid {
					code := rec.Header().Get("X-Minio-Error-Code")
					if method != "HEAD" {
						var response APIErrorResponse
						if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil {
							t.Fatalf("%s: HTTP %d: %v", method, rec.Code, err)
						}
						code = response.Code
					}
					if rec.Code != 400 || code != "XMinioInvalidObjectName" {
						t.Errorf("%s %d bytes versioned=%t: HTTP %d %s", method, len(key), b == versioned, rec.Code, code)
					}
					continue
				}
				want := 200
				if method == "DELETE" {
					want = 204
				}
				if rec.Code != want || method == "GET" && rec.Body.String() != payload {
					t.Errorf("%s %d bytes versioned=%t: HTTP %d body %q", method, len(key), b == versioned, rec.Code, rec.Body)
				}
				if method == "PUT" && b == versioned {
					// Directory objects always use the null version.
					hasVersion := len(rec.Header()["x-amz-version-id"]) != 0
					if hasVersion == isDirObject(key) {
						t.Errorf("version header present=%t for directory=%t", hasVersion, isDirObject(key))
					}
				}
			}
		}
	}
	offlineKey := ascii + "q"
	for _, key := range keys {
		// APFS (including a Linux bind mount) can accept more than 255 UTF-8 bytes.
		err := os.MkdirAll(filepath.Join(t.TempDir(), key), 0o700)
		if err != nil && !isSysErrTooLong(err) {
			t.Fatal(err)
		}
		if err != nil && key == unicode+"q" {
			offlineKey = key
		}
		// The existing 255-rune storage check also applies on a mount
		// allowing longer ASCII names.
		check(t, key, err != nil || key == ascii+"q")
	}
	t.Run("directory objects", func(t *testing.T) {
		// The terminal slash is encoded as a nine-character suffix.
		// The existing 255-rune rule rejects 247 ASCII characters plus
		// that suffix, even when the underlying mount accepts long names.
		check(t, strings.Repeat("d", 246)+"/", false)
		check(t, strings.Repeat("d", 247)+"/", true)
		check(t, strings.Repeat("d", 250)+globalDirSuffix, true)
		for _, n := range []int{82, 83, 85} {
			key := strings.Repeat("界", n) + "/"
			err := os.Mkdir(filepath.Join(t.TempDir(), encodeDirObject(key)), 0o700)
			if err != nil && !isSysErrTooLong(err) {
				t.Fatal(err)
			}
			check(t, key, err != nil)
		}
	})
	t.Run("1024 bytes", func(t *testing.T) {
		key := strings.Repeat(strings.Repeat("界", 67)+"ab/", 4) + strings.Repeat("z", 208)
		requireLongMetadataPath(t, key)
		check(t, key, false)
	})
	// Two offline drives might hold a readable copy on another filesystem.
	// A permanent name error must not hide that outage.
	for _, offline := range [][]int{{0, 1}, {0, 1, 2}} {
		restore := offlineDrives(z, 0, offline...)
		for _, method := range []string{"PUT", "GET", "HEAD", "DELETE"} {
			if rec := nullQuorumRequest(t, router, method, makeTestTargetURL("", bucket, offlineKey, nil)); rec.Code != 503 {
				t.Errorf("%s with %d drives offline: HTTP %d, want 503", method, len(offline), rec.Code)
			}
		}
		restore()
	}
}

func TestObjectSegmentErrorSource(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux ENAMETOOLONG")
	}
	const bucket = "bucket"
	s := xlStorage{drivePath: t.TempDir()}
	dir := filepath.Join(s.drivePath, bucket)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	wire := func(err error) error {
		rec := httptest.NewRecorder()
		(&storageRESTServer{}).writeErrorResponse(rec, err)
		return toStorageErr(errors.New(rec.Body.String()))
	}
	// A raw ENAMETOOLONG has the same text as the storage sentinel on Linux.
	checkStorage := func(err error) {
		t.Helper()
		if err == nil || err == errFileNameTooLong || wire(err) == errFileNameTooLong {
			t.Fatalf("storage failure became an object name error: %v", err)
		}
		if _, ok := toObjectErr(err, bucket, "short").(ObjectNameInvalid); ok {
			t.Fatalf("local storage failure became ObjectNameInvalid: %v", err)
		}
	}
	key := strings.Repeat("界", 85) + "q"
	meta := filepath.Join(dir, key, xlStorageFormatFile)
	// RenameFile and Delete can propagate a rename error directly to Grid.
	renameErr := RenameSys(filepath.Join(dir, strings.Repeat("dir/", 1024), xlStorageFormatFile), meta)
	if !isSysErrTooLong(renameErr) || toStorageErr(*grid.NewRemoteErr(renameErr)) == errFileNameTooLong {
		t.Fatalf("rename: %v", renameErr)
	}
	checkStorage(renameErr)
	checkStorage(syscall.ENAMETOOLONG)
	ambiguous := s.objectPathError(syscall.ENAMETOOLONG, bucket, key)
	checkStorage(ambiguous)
	remote := grid.RemoteErr(ambiguous.Error())
	if toStorageErr(remote) == errFileNameTooLong {
		t.Fatal("bare errno became a key error over grid")
	}
	// Grid carries errors as comparable strings. Distinct path failures
	// on two peers must not acquire a read quorum by sharing that string.
	for _, failure := range []error{ambiguous, renameErr, &os.PathError{Op: "open", Path: meta, Err: syscall.ENAMETOOLONG}} {
		peer := *grid.NewRemoteErr(failure)
		errs := []error{toStorageErr(peer), toStorageErr(peer), errFaultyDisk, errDiskNotFound}
		if got := reduceReadQuorumErrs(t.Context(), errs, objectOpIgnoredErrs, 2); got != errErasureReadQuorum {
			t.Fatalf("unrelated path errors over grid: %v", got)
		}
	}
	for _, known := range []error{errFileNameTooLong, errFaultyDisk, errDiskNotFound} {
		if got := toStorageErr(*grid.NewRemoteErr(known)); got != known {
			t.Fatalf("Grid round trip: got %v, want %v", got, known)
		}
	}
	for _, err := range []error{
		&os.PathError{Op: "open", Path: meta, Err: syscall.EIO},
		&os.PathError{Op: "open", Path: dir, Err: syscall.ENAMETOOLONG},
		&os.PathError{Op: "open", Path: filepath.Join(dir, "other", key), Err: syscall.ENAMETOOLONG},
		&os.LinkError{Op: "rename", Old: filepath.Join(s.drivePath, minioMetaTmpBucket, key), New: meta, Err: syscall.ENAMETOOLONG},
	} {
		if got := s.objectPathError(err, bucket, key); got != err {
			t.Fatalf("changed ambiguous failure %v to %v", err, got)
		}
		checkStorage(err)
	}

	// Even an exact metadata path can fail while resolving a symlink,
	// before the kernel reaches a long component further down the key.
	if err := os.Symlink(strings.Repeat("x", 256), filepath.Join(dir, "parent")); err != nil {
		t.Fatal(err)
	}
	_, err := s.ReadXL(t.Context(), bucket, "parent/"+key, false)
	if !isSysErrTooLong(err) {
		t.Fatalf("parent path: %v", err)
	}
	checkStorage(err)

	// The older rune-count precheck also sees physical path components.
	badRoot := xlStorage{drivePath: filepath.Join(s.drivePath, strings.Repeat("x", 256))}
	_, err = badRoot.ReadXL(t.Context(), bucket, "short", true)
	checkStorage(err)

	// The entire path is too long even though every component is legal.
	deep := xlStorage{drivePath: filepath.Join(s.drivePath, strings.Repeat("dir/", 1024))}
	_, err = deep.ReadXL(t.Context(), bucket, "short", true)
	if !isSysErrTooLong(err) {
		t.Fatalf("deep drive: %v", err)
	}
	checkStorage(err)
	_, err = s.RenameData(t.Context(), minioMetaTmpBucket, strings.Repeat("x", 256), FileInfo{}, bucket, "short", RenameOptions{})
	checkStorage(err)
	// Fail in the staging directory itself, after the destination lookup.
	if err := os.MkdirAll(filepath.Join(s.drivePath, minioMetaTmpBucket), 0o700); err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(s.drivePath, minioMetaTmpBucket, "stage")
	if err := os.Symlink(strings.Repeat("x", 256), stage); err != nil {
		t.Fatal(err)
	}
	_, err = s.RenameData(t.Context(), minioMetaTmpBucket, "stage", FileInfo{Deleted: true, ModTime: UTCNow()}, bucket, "short", RenameOptions{})
	if !isSysErrTooLong(err) {
		t.Fatalf("staging path: %v", err)
	}
	checkStorage(err)
	if got := wire(errFileNameTooLong); got != errFileNameTooLong {
		t.Fatalf("lost name error over HTTP: %v", got)
	}
	// A missing prefix may defer the failure from opening xl.meta to mkdir.
	if err := os.Mkdir(filepath.Join(dir, key), 0o700); isSysErrTooLong(err) {
		if got := s.objectPathError(err, bucket, key+"/leaf"); got != errFileNameTooLong {
			t.Fatalf("mkdir ancestor: %v", got)
		}
		// Forced marker creation calls WriteMetadata inside DeleteVersion.
		marker := FileInfo{Deleted: true, VersionID: mustGetUUID(), ModTime: UTCNow()}
		if got := s.DeleteVersion(t.Context(), bucket, "missing/"+key, marker, true, DeleteOptions{}); got != errFileNameTooLong {
			t.Fatalf("new marker below missing prefix: %v", got)
		}
	} else if err != nil {
		t.Fatal(err)
	}
}

func TestObjectSegmentMixedQuorum(t *testing.T) {
	name := errFileNameTooLong
	for _, n := range []int{2, 3, 4, 5, 6, 16} {
		errs := make([]error, n)
		for i := range errs {
			errs[i] = errDiskNotFound
			if i < n/2 {
				errs[i] = name
			}
		}
		for _, want := range []error{errErasureReadQuorum, name} {
			_, _, got := objectQuorumFromMeta(t.Context(), make([]FileInfo, n), errs, min(n/2, 4))
			if got != want {
				t.Errorf("lookup %v: got %v, want %v", errs, got, want)
			}
			errs[n/2] = name // now a strict majority rejects the name
		}
	}
	// A metadata lookup has to distinguish a tied result from missing
	// drives. This also governs the initial lookup for writes and deletes.
	for _, tc := range []struct {
		errs []error
		want error
	}{
		{[]error{name, name, errFileNotFound, errFileNotFound}, errFileNotFound},
		{[]error{errDiskFull, errDiskFull, name, name}, errDiskFull},
		{[]error{name, name, errFaultyDisk, errDiskNotFound}, errErasureReadQuorum},
		{[]error{name, name, errDiskOngoingReq, errErasureReadQuorum}, errErasureReadQuorum},
		{[]error{name, name, name, errDiskNotFound}, name},
	} {
		_, _, got := objectQuorumFromMeta(t.Context(), make([]FileInfo, len(tc.errs)), tc.errs, 2)
		if got != tc.want {
			t.Errorf("lookup %v: %v, want %v", tc.errs, got, tc.want)
		}
	}
	for _, tc := range []struct {
		errs        []error
		read, write error
	}{
		{[]error{name, errDiskNotFound, errFaultyDisk, errDiskFull}, errErasureReadQuorum, errErasureWriteQuorum},
		{[]error{name, name, errDiskNotFound, errFaultyDisk}, name, errErasureWriteQuorum},
		{[]error{name, name, name, errDiskNotFound}, name, name},
		{[]error{name, errDiskFull, errDiskFull, errDiskFull}, errDiskFull, errDiskFull},
		{[]error{name, name, nil, nil}, nil, errErasureWriteQuorum},
		{[]error{name, nil, nil, nil}, nil, nil},
	} {
		if got := reduceReadQuorumErrs(t.Context(), tc.errs, objectOpIgnoredErrs, 2); got != tc.read {
			t.Errorf("read %v: %v, want %v", tc.errs, got, tc.read)
		}
		if got := reduceWriteQuorumErrs(t.Context(), tc.errs, objectOpIgnoredErrs, 3); got != tc.write {
			t.Errorf("write %v: %v, want %v", tc.errs, got, tc.write)
		}
	}
}

// Some mounts accept each component but cannot open the full xl.meta path.
func requireLongMetadataPath(t *testing.T, key string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("1024-byte key with Linux storage paths")
	}
	dir := filepath.Join(t.TempDir(), key)
	err := os.MkdirAll(dir, 0o700)
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, xlStorageFormatFile), nil, 0o600)
	}
	if isSysErrTooLong(err) {
		t.Skip("filesystem cannot open a metadata path for a 1024-byte key")
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestSegmentedLongKeyPagination(t *testing.T) {
	z := configPools(t, 4)
	bucket, _, err := initAPIHandlerTest(t.Context(), z, nil, MakeBucketOptions{VersioningEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, segment := range []string{strings.Repeat("a", 203), strings.Repeat("界", 67) + "ab"} {
		prefix := strings.Repeat(segment+"/", 4)
		first := prefix + strings.Repeat("z", 1023-len(prefix)) + "a"
		requireLongMetadataPath(t, first)
		next := first[:len(first)-1] + "b"
		for _, key := range []string{first, next} {
			nullQuorumPut(t, z, bucket, key, nil, ObjectOptions{Versioned: true})
		}
		v1, err := z.ListObjects(t.Context(), bucket, prefix, "", "", 1)
		if err != nil || !v1.IsTruncated || len(v1.Objects) != 1 || v1.Objects[0].Name != first {
			t.Fatalf("V1 first page: %+v %v", v1, err)
		}
		v1, err = z.ListObjects(t.Context(), bucket, prefix, v1.NextMarker, "", 1)
		if err != nil || v1.IsTruncated || len(v1.Objects) != 1 || v1.Objects[0].Name != next {
			t.Fatalf("V1 marker: %+v %v", v1, err)
		}
		page, err := z.ListObjectsV2(t.Context(), bucket, prefix, "", "", 1, false, "")
		if err != nil || !page.IsTruncated || len(page.Objects) != 1 || page.Objects[0].Name != first {
			t.Fatalf("V2 first page: %+v %v", page, err)
		}
		for _, cursor := range []struct{ token, start string }{{page.NextContinuationToken, ""}, {"", first}} {
			last, err := z.ListObjectsV2(t.Context(), bucket, prefix, cursor.token, "", 1, false, cursor.start)
			if err != nil || last.IsTruncated || len(last.Objects) != 1 || last.Objects[0].Name != next {
				t.Fatalf("V2 last page: %+v %v", last, err)
			}
		}
		v, err := z.ListObjectVersions(t.Context(), bucket, prefix, "", "", "", 1)
		if err != nil || !v.IsTruncated || len(v.Objects) != 1 || v.Objects[0].Name != first {
			t.Fatalf("versions first: %+v %v", v, err)
		}
		v, err = z.ListObjectVersions(t.Context(), bucket, prefix, v.NextMarker, v.NextVersionIDMarker, "", 1)
		if err != nil || v.IsTruncated || len(v.Objects) != 1 || v.Objects[0].Name != next {
			t.Fatalf("versions last: %+v %v", v, err)
		}
	}
}
