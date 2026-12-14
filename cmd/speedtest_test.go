// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dustin/go-humanize"
	"github.com/google/uuid"
	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/minio/internal/auth"
	objectlock "github.com/minio/minio/internal/bucket/object/lock"
	"github.com/pgsty/silo-pkg/v3/policy"
)

func TestValidateSpeedTestParams(t *testing.T) {
	for _, tc := range []struct {
		name       string
		size       int64
		concurrent int
		duration   time.Duration
		valid      bool
	}{
		{"defaults", 64 * humanize.MiByte, 32, 10 * time.Second, true},
		{"minimum", 1, 1, time.Second, true},
		{"fractional seconds", 1024, 2, 1500 * time.Millisecond, true},
		{"maximum concurrency", 1, speedTestMaxConcurrency, time.Minute, true},
		{"maximum size", globalMaxObjectSize, 1, time.Minute, true},
		{"oversized object", globalMaxObjectSize + 1, 1, time.Second, false},
		{"empty object", 0, 1, time.Second, false},
		{"negative size", -1, 1, time.Second, false},
		{"negative concurrency", 1, -1, time.Second, false},
		{"zero concurrency", 1, 0, time.Second, false},
		{"excess concurrency", 1, speedTestMaxConcurrency + 1, time.Second, false},
		{"negative duration", 1, 1, -time.Second, false},
		{"zero duration", 1, 1, 0, false},
		{"below one second", 1, 1, time.Second - time.Nanosecond, false},
	} {
		if tc.size > math.MaxInt {
			continue // The request parser uses int on this platform.
		}
		err := validateSpeedTestParams(int(tc.size), tc.concurrent, tc.duration)
		if (err == nil) != tc.valid {
			t.Errorf("%s: expected valid=%t, got %v", tc.name, tc.valid, err)
		}
	}
}

func TestValidateDriveSpeedTestOpts(t *testing.T) {
	for _, tc := range []struct {
		blockSize uint64
		valid     bool
	}{
		{4 * humanize.MiByte, true},
		{1, true},
		{driveSpeedTestMaxBlockSize, true},
		{0, false},
		{driveSpeedTestMaxBlockSize + 1, false},
		{math.MaxUint64, false},
	} {
		opts := madmin.DriveSpeedTestOpts{BlockSize: tc.blockSize, FileSize: humanize.GiByte}
		if err := validateDriveSpeedTestOpts(opts); (err == nil) != tc.valid {
			t.Errorf("block size %d: expected valid=%t, got %v", tc.blockSize, tc.valid, err)
		}
	}
}

type speedTestLayer struct {
	ObjectLayer
	cleared []string
}

func (*speedTestLayer) StorageInfo(context.Context, bool) (info StorageInfo) {
	info.Backend.StandardSCData = []int{1}
	info.Disks = []madmin.Disk{{AvailableSpace: 1024}}
	return info
}

func (s *speedTestLayer) DeleteObject(_ context.Context, bucket, object string, opts ObjectOptions) (ObjectInfo, error) {
	if !opts.DeletePrefix {
		return ObjectInfo{}, errInvalidArgument
	}
	s.cleared = append(s.cleared, "/"+bucket+"/"+object)
	return ObjectInfo{}, nil
}

func TestObjectSpeedTestCustomBucket(t *testing.T) {
	ctx, sys := iamAdminFixture(t)
	t.Cleanup(markBucketMetadataInitialized(t))
	layer := &speedTestLayer{ObjectLayer: &lockBoundaryReadFailure{
		ObjectLayer:   newObjectLayerFn(),
		bucket:        "unavailable",
		metadataError: errErasureReadQuorum,
	}}
	setObjectLayer(layer)
	globalBucketMetadataSys.Set("samples", newBucketMetadata("samples"))
	locked := newBucketMetadata("locked")
	locked.objectLockConfig = objectlock.NewObjectLockConfig()
	globalBucketMetadataSys.Set(locked.Name, locked)

	operator := func(actions ...string) auth.Credentials {
		t.Helper()
		data, err := json.Marshal(actions)
		mustIAM(t, err)
		return createTestPolicyUser(t, fmt.Sprintf(`{"Version":"2012-10-17","Statement":[
			{"Effect":"Allow","Action":"%s"},
			{"Effect":"Allow","Action":%s,"Resource":"arn:aws:s3:::samples/speedtest/*"}
		]}`, policy.HealthInfoAdminAction, data))
	}
	dataOnly := iamAdminUser(ctx, t, sys, "samples-user", "readwrite")
	reader := operator("s3:GetObject")
	writer := operator("s3:PutObject")
	rw := operator("s3:GetObject", "s3:PutObject")
	full := operator("s3:GetObject", "s3:PutObject", "s3:DeleteObject")

	// A single worker completes one PUT and one GET per run in virtual time.
	var put, get string
	client, err := minio.New("speedtest.invalid", &minio.Options{
		Region: "us-east-1", Creds: credentials.NewStaticV4("test-access", "test-secret", ""),
		Transport: batchLockTransport(func(r *http.Request) (*http.Response, error) {
			if r.Body != nil {
				defer r.Body.Close()
			}
			select {
			case <-r.Context().Done():
				return nil, r.Context().Err()
			case <-time.After(600 * time.Millisecond):
			}
			switch r.Method {
			case http.MethodPut:
				put = r.URL.Path
			case http.MethodGet:
				get = r.URL.Path
			}
			return &http.Response{
				StatusCode: http.StatusOK, Request: r, ContentLength: 1,
				Header: http.Header{"Last-Modified": {UTCNow().Format(http.TimeFormat)}, "Etag": {"\"sample\""}},
				Body:   io.NopCloser(strings.NewReader("x")),
			}, nil
		}),
	})
	mustIAM(t, err)
	oldClient := globalMinioClient
	globalMinioClient = client
	t.Cleanup(func() { globalMinioClient = oldClient })

	const target = adminPathPrefix + adminAPIVersionPrefix + "/speedtest/object?size=1&concurrent=1&duration=1s&bucket="
	const denied = "XMinioSpeedtestInsufficientPermissions"
	var previous string
	for _, tc := range []struct {
		name, bucket string
		user         auth.Credentials
		keep         bool
		status       int
		code         string
	}{
		{"needs admin permission", "samples", dataOnly, false, http.StatusForbidden, "AccessDenied"},
		{"trailing slash", "samples/", full, true, http.StatusBadRequest, "InvalidBucketName"},
		{"invalid name", "ab", full, false, http.StatusBadRequest, "InvalidBucketName"},
		{"reserved name", minioReservedBucket, globalActiveCred, true, http.StatusBadRequest, "InvalidBucketName"},
		{"other bucket", "other", full, true, http.StatusForbidden, denied},
		{"read only", "samples", reader, true, http.StatusForbidden, denied},
		{"write only", "samples", writer, true, http.StatusForbidden, denied},
		{"needs delete", "samples", rw, false, http.StatusForbidden, denied},
		{"keep without delete", "samples", rw, true, http.StatusOK, ""},
		{"lock metadata unavailable", "unavailable", globalActiveCred, false, http.StatusServiceUnavailable, "SlowDownRead"},
		{"locked", "locked", globalActiveCred, false, http.StatusBadRequest, "InvalidArgument"},
		{"keep locked", "locked", globalActiveCred, true, http.StatusOK, ""},
		{"clean up", "samples", full, false, http.StatusOK, ""},
		{"next run", "samples", full, false, http.StatusOK, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				put, get, layer.cleared = "", "", nil
				path := fmt.Sprintf("%s%s&noclear=%t", target, tc.bucket, tc.keep)
				rec := iamAdminCall(t, tc.user, http.MethodPost, path, nil, nil, adminAPIHandlers{}.ObjectSpeedTestHandler)
				if rec.Code != tc.status {
					t.Fatalf("status = %d, want %d, body = %s", rec.Code, tc.status, rec.Body.String())
				}
				if tc.code != "" {
					var response APIErrorResponse
					mustIAM(t, json.Unmarshal(rec.Body.Bytes(), &response))
					if response.Code != tc.code || put != "" || get != "" || len(layer.cleared) != 0 {
						t.Fatalf("code = %q, PUT = %q, GET = %q, cleanup = %v", response.Code, put, get, layer.cleared)
					}
					return
				}
				base := "/" + tc.bucket + "/speedtest/"
				runID, _, ok := strings.Cut(strings.TrimPrefix(put, base), "/")
				if !ok || uuid.Validate(runID) != nil || runID == previous || !strings.HasPrefix(put, base) || get != put {
					t.Fatalf("PUT = %q, GET = %q, previous run = %q", put, get, previous)
				}
				previous = runID
				if tc.keep {
					if len(layer.cleared) != 0 {
						t.Fatalf("unexpected cleanup %v", layer.cleared)
					}
				} else if len(layer.cleared) != 1 || layer.cleared[0] != base+runID+"/" {
					t.Fatalf("cleanup = %v for %q", layer.cleared, put)
				}
			})
		})
	}
}

func TestObjectSpeedTestRootDisabled(t *testing.T) {
	ctx, sys := iamAdminFixture(t)
	temp := createTestPolicyUser(t, fmt.Sprintf(`{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::%s/*"}
	]}`, globalObjectPerfBucket))
	reader := iamAdminUser(ctx, t, sys, "sample-reader", "readonly")

	globalAPIConfig.mu.Lock()
	previous := globalAPIConfig.rootAccess
	globalAPIConfig.rootAccess = false
	globalAPIConfig.mu.Unlock()
	t.Cleanup(func() {
		globalAPIConfig.mu.Lock()
		globalAPIConfig.rootAccess = previous
		globalAPIConfig.mu.Unlock()
	})

	r := httptest.NewRequest(http.MethodPost, "/", nil)
	prefix := speedTestPrefix("")
	if prefix != "speedtest/" {
		t.Fatalf("temporary bucket prefix = %q", prefix)
	}
	if got := checkSpeedTestBucket(ctx, r, temp, "", prefix, false); got != noError {
		t.Fatalf("temporary bucket access failed: %+v", got)
	}
	if got := checkSpeedTestBucket(ctx, r, reader, "", prefix, true); got.HTTPStatusCode != http.StatusForbidden {
		t.Fatalf("read-only temporary bucket access: %+v", got)
	}
	if got := checkSpeedTestBucket(ctx, r, temp, "samples", speedTestPrefix(mustGetUUID()), true); got.HTTPStatusCode != http.StatusForbidden {
		t.Fatalf("expected separate custom bucket permission check: %+v", got)
	}
}
