// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func TestObjectSegmentQuorumErrors(t *testing.T) {
	key := strings.Repeat("界", 85) + "q"
	_, bucket, router := nullQuorumBackend(t)
	target := makeTestTargetURL("", bucket, key, nil)
	if runtime.GOOS == "darwin" {
		// APFS can store this component. Probe the actual test volume.
		if err := os.WriteFile(filepath.Join(t.TempDir(), key), nil, 0o600); err != nil {
			t.Skipf("filesystem cannot store Unicode control: %v", err)
		}
		for _, method := range []string{"PUT", "GET", "HEAD"} {
			if rec := nullQuorumRequest(t, router, method, target); rec.Code != 200 {
				t.Fatalf("%s: HTTP %d", method, rec.Code)
			}
		}
		return
	}
	if runtime.GOOS != "linux" {
		t.Skip("Linux component limit")
	}
	for _, method := range []string{"PUT", "GET", "HEAD", "DELETE"} {
		rec := nullQuorumRequest(t, router, method, target)
		code := rec.Header().Get("X-Minio-Error-Code")
		if method != "HEAD" {
			var response APIErrorResponse
			if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			code = response.Code
		}
		if rec.Code != 400 || code != "XMinioInvalidObjectName" {
			t.Errorf("%s: HTTP %d %s", method, rec.Code, code)
		}
	}
	s := xlStorage{drivePath: "/drive"}
	wrap := func(path string) error { return &os.PathError{Op: "open", Path: path, Err: syscall.ENAMETOOLONG} }
	for _, p := range []string{"/drive", "/different/" + key, "/drive/bucket/short/" + key} {
		raw := wrap(p)
		if s.objectPathError(raw, "bucket", key) != raw {
			t.Errorf("misclassified infrastructure error %v", raw)
		}
	}
	typed := s.objectPathError(wrap("/drive/bucket/"+key+"/xl.meta"), "bucket", key)
	if typed != errFileNameTooLong || toStorageErr(errors.New(typed.Error())) != typed {
		t.Fatal("length error did not survive storage RPC")
	}
	errs := []error{typed, errDiskNotFound, errDiskNotFound, errDiskNotFound}
	if got := reduceWriteQuorumErrs(t.Context(), errs, objectOpIgnoredErrs, 3); got != errErasureWriteQuorum {
		t.Errorf("mixed failures: %v", got)
	}
}

func TestSegmentedLongKeyPagination(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("1024 logical bytes require a longer physical path")
	}
	z, bucket, _ := nullQuorumBackend(t)
	for _, segment := range []string{strings.Repeat("a", 203), strings.Repeat("界", 67) + "ab"} {
		prefix := strings.Repeat(segment+"/", 4)
		first := prefix + strings.Repeat("z", 1023-len(prefix)) + "a"
		next := first[:len(first)-1] + "b"
		for _, key := range []string{first, next} {
			nullQuorumPut(t, z, bucket, key, nil, ObjectOptions{})
		}
		v1, err := z.ListObjects(t.Context(), bucket, prefix, first, "", 1)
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
