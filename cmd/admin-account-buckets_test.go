// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/cachevalue"
)

func TestAccountInfoReflectsBucketMutations(t *testing.T) {
	ctx := t.Context()
	bed, err := prepareAdminErasureTestBed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()
	previousCache := listBucketsCache
	defer func() { listBucketsCache = previousCache }()

	// Hold a real pre-mutation snapshot past the assertions so the regression
	// cannot disappear merely because a slow test outlasted the cache TTL.
	freezeListing := func() {
		t.Helper()
		buckets, err := bed.objLayer.ListBuckets(ctx, BucketOptions{})
		if err != nil {
			t.Fatal(err)
		}
		listBucketsCache = cachevalue.NewFromFunc(time.Hour, cachevalue.Opts{}, func(context.Context) ([]BucketInfo, error) {
			return buckets, nil
		})
		if _, err := listBucketsCache.GetWithCtx(ctx); err != nil {
			t.Fatal(err)
		}
	}
	const bucket = "account-info-freshness"
	assertPresent := func(want bool) {
		t.Helper()
		req, err := buildAdminRequest(nil, http.MethodGet, "/accountinfo", 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		bed.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("account info: %d %s", rec.Code, rec.Body.String())
		}
		var info madmin.AccountInfo
		if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, item := range info.Buckets {
			if item.Name == bucket {
				found = true
			}
		}
		if found != want {
			t.Errorf("account info bucket present = %v, want %v", found, want)
		}
	}

	freezeListing()
	if err := bed.objLayer.MakeBucket(ctx, bucket, MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	assertPresent(true)
	freezeListing()
	if err := bed.objLayer.DeleteBucket(ctx, bucket, DeleteBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	assertPresent(false)
}

func TestAccountInfoBucketDetails(t *testing.T) {
	ctx := t.Context()
	bed, err := prepareAdminErasureTestBed(ctx)
	mustIAM(t, err)
	defer bed.TearDown()

	const bucket = "account-info-details"
	mustIAM(t, bed.objLayer.MakeBucket(ctx, bucket, MakeBucketOptions{LockEnabled: true}))
	_, err = globalBucketMetadataSys.Update(ctx, bucket, bucketTaggingConfig, []byte(`<Tagging><TagSet><Tag><Key>team</Key><Value>blue</Value></Tag></TagSet></Tagging>`))
	mustIAM(t, err)
	_, err = globalBucketMetadataSys.Update(ctx, bucket, bucketQuotaConfigFile, []byte(`{"size":1048576,"quotatype":"hard"}`))
	mustIAM(t, err)
	meta, err := globalBucketMetadataSys.Get(bucket)
	mustIAM(t, err)
	cfg := configs[0]
	meta.replicationConfig = &cfg
	globalBucketMetadataSys.Set(bucket, meta)

	// Supply a known prefix without waiting for a background scan.
	usage := cachevalue.New[map[string]uint64]()
	usage.InitOnce(time.Hour, cachevalue.Opts{}, func(context.Context) (map[string]uint64, error) {
		return map[string]uint64{"daily": 42}, nil
	})
	if previous, loaded := prefixUsageCache.LoadAndStore(bucket, usage); loaded {
		defer prefixUsageCache.Store(bucket, previous)
	} else {
		defer prefixUsageCache.Delete(bucket)
	}

	lookup := func(cred auth.Credentials, query string) madmin.BucketAccessInfo {
		t.Helper()
		req := iamAdminRequest(t, cred, http.MethodGet, adminPathPrefix+adminAPIVersionPrefix+"/accountinfo"+query, nil)
		rec := httptest.NewRecorder()
		bed.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("account info: %d %s", rec.Code, rec.Body.String())
		}
		var info madmin.AccountInfo
		mustIAM(t, json.Unmarshal(rec.Body.Bytes(), &info))
		if len(info.Buckets) != 1 || info.Buckets[0].Name != bucket || info.Buckets[0].Details == nil {
			t.Fatalf("want one bucket with a details record, got %+v", info.Buckets)
		}
		return info.Buckets[0]
	}

	got := lookup(globalActiveCred, "")
	d := got.Details
	if !got.Access.Read || !got.Access.Write || got.PrefixUsage != nil || !d.Versioning || !d.Replication || !d.Locking ||
		d.Tagging == nil || d.Tagging.ToMap()["team"] != "blue" || d.Quota == nil || d.Quota.Size != 1048576 {
		t.Errorf("owner: access=%+v details=%+v prefixes=%v", got.Access, d, got.PrefixUsage)
	}

	const withUsage = "?prefix-usage=true"
	writer := createTestPolicyUser(t, `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::account-info-details/*"}
	]}`)
	got = lookup(writer, withUsage)
	if got.Access.Read || !got.Access.Write || *got.Details != (madmin.BucketDetails{}) || got.PrefixUsage != nil {
		t.Errorf("writer: access=%+v details=%+v prefixes=%v", got.Access, got.Details, got.PrefixUsage)
	}

	reader := createTestPolicyUser(t, `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":["s3:GetBucketLocation","s3:GetBucketTagging","s3:GetBucketVersioning","s3:GetBucketObjectLockConfiguration"],"Resource":"arn:aws:s3:::account-info-details"},
		{"Effect":"Deny","Action":"s3:GetBucketObjectLockConfiguration","Resource":"arn:aws:s3:::account-info-details"}
	]}`)
	got = lookup(reader, withUsage)
	d = got.Details
	if !got.Access.Read || got.Access.Write || got.PrefixUsage != nil || !d.Versioning || d.Locking || d.Replication ||
		d.Tagging == nil || d.Tagging.ToMap()["team"] != "blue" || d.Quota != nil {
		t.Errorf("reader: access=%+v details=%+v prefixes=%v", got.Access, d, got.PrefixUsage)
	}

	// A service account uses its own session limits even for an owner parent.
	service := iamAdminServiceAccount(ctx, t, globalIAMSys, globalActiveCred.AccessKey, "account-info-service", `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":["s3:ListBucket","s3:GetBucketObjectLockConfiguration"],"Resource":"arn:aws:s3:::account-info-details"}
	]}`)
	got = lookup(service, withUsage)
	if !got.Access.Read || got.Access.Write || *got.Details != (madmin.BucketDetails{Locking: true}) || got.PrefixUsage["daily"] != 42 {
		t.Errorf("service account: access=%+v details=%+v prefixes=%v", got.Access, got.Details, got.PrefixUsage)
	}

	quotaReader := createTestPolicyUser(t, `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":["s3:GetBucketLocation","s3:GetReplicationConfiguration"],"Resource":"arn:aws:s3:::account-info-details"},
		{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::account-info-details",
		 "Condition":{"StringEquals":{"s3:prefix":"","s3:delimiter":"/"}}},
		{"Effect":"Allow","Action":"admin:GetBucketQuota","Resource":"arn:aws:s3:::account-info-details"}
	]}`)
	got = lookup(quotaReader, withUsage)
	d = got.Details
	if !got.Access.Read || got.Access.Write || got.PrefixUsage["daily"] != 42 || !d.Replication || d.Versioning || d.Locking ||
		d.Tagging != nil || d.Quota == nil || d.Quota.Size != 1048576 {
		t.Errorf("quota reader: access=%+v details=%+v prefixes=%v", got.Access, d, got.PrefixUsage)
	}
}
