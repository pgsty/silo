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
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestAdminBucketMetadataSizeLimits(t *testing.T) {
	bed, err := prepareAdminErasureTestBed(t.Context())
	mustIAM(t, err)
	defer bed.TearDown()
	const bucket = "metadata-limits"
	mustIAM(t, bed.objLayer.MakeBucket(t.Context(), bucket, MakeBucketOptions{}))

	padded := func(doc string, size int) []byte {
		data := bytes.Repeat([]byte(" "), size)
		copy(data, doc)
		return data
	}
	metadata := func() BucketMetadata {
		t.Helper()
		meta, err := loadBucketMetadata(t.Context(), bed.objLayer, bucket)
		mustIAM(t, err)
		return meta
	}

	// The limit includes whitespace since the original document is stored.
	quota := padded(`{"size":1024,"quotatype":"hard"}`, maxBucketQuotaConfigSize)
	corsAdminRequest(t, globalActiveCred, http.MethodPut, "/set-bucket-quota?bucket="+bucket, quota)
	before := metadata()
	if !bytes.Equal(before.QuotaConfigJSON, quota) {
		t.Fatal("quota at the size limit was not stored verbatim")
	}

	for _, tc := range []struct {
		name           string
		length         int64
		size, wantRead int
	}{
		{"known length", maxBucketQuotaConfigSize + 1, maxBucketQuotaConfigSize + 1, 0},
		{"unknown length", -1, maxBucketQuotaConfigSize + 2, maxBucketQuotaConfigSize + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := bytes.NewReader(padded(`{}`, tc.size))
			req, err := buildAdminRequest(url.Values{"bucket": {bucket}}, http.MethodPut, "/set-bucket-quota", tc.length, src)
			mustIAM(t, err)
			rec := httptest.NewRecorder()
			bed.router.ServeHTTP(rec, req)
			var response APIErrorResponse
			mustIAM(t, json.Unmarshal(rec.Body.Bytes(), &response))
			want := errorCodes.ToAPIErr(ErrEntityTooLarge)
			if rec.Code != want.HTTPStatusCode || response.Code != want.Code {
				t.Fatalf("got %d %s, want %d %s", rec.Code, response.Code, want.HTTPStatusCode, want.Code)
			}
			if got := tc.size - src.Len(); got != tc.wantRead {
				t.Errorf("read %d bytes, want %d", got, tc.wantRead)
			}
		})
	}

	// An oversized quota must leave the previous document alone while a
	// neighboring configuration at the general entry limit still applies.
	const fresh = "metadata-limits-fresh"
	archive := corsZip(t, map[string][]byte{
		bucket + "/" + bucketQuotaConfigFile: padded(`{}`, maxBucketQuotaConfigSize+1),
		bucket + "/" + bucketTaggingConfig:   padded(`<Tagging><TagSet><Tag><Key>team</Key><Value>blue</Value></Tag></TagSet></Tagging>`, maxBucketMetadataImportEntrySize),
		fresh + "/" + bucketVersioningConfig: padded(`<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`, maxBucketMetadataImportEntrySize+1),
	})
	rec := corsAdminRequest(t, globalActiveCred, http.MethodPut, "/import-bucket-metadata", archive)
	report := corsImportReport(t, rec)
	if st := report.Buckets[bucket]; st.Err != "" || !st.Quota.IsSet || st.Quota.Err != ErrEntityTooLarge.String() || !st.Tagging.IsSet || st.Tagging.Err != "" {
		t.Fatalf("mixed import status = %+v", st)
	}
	after := metadata()
	if !bytes.Equal(after.QuotaConfigJSON, quota) || !after.QuotaConfigUpdatedAt.Equal(before.QuotaConfigUpdatedAt) {
		t.Error("rejected quota changed stored data or timestamp")
	}
	if !bytes.Contains(after.TaggingConfigXML, []byte("<Value>blue</Value>")) {
		t.Error("valid neighboring tags were not imported")
	}
	if st := report.Buckets[fresh]; !st.Versioning.IsSet || st.Versioning.Err != ErrEntityTooLarge.String() {
		t.Fatalf("versioning import status = %+v", st)
	}
	if _, err := bed.objLayer.GetBucketInfo(t.Context(), fresh, BucketOptions{}); !isErrBucketNotFound(err) {
		t.Fatalf("expected no bucket for a rejected entry, got %v", err)
	}

	legacy := padded(`{"quota":2048,"quotatype":"hard"}`, maxBucketQuotaConfigSize)
	archive = corsZip(t, map[string][]byte{bucket + "/" + bucketQuotaConfigFile: legacy})
	rec = corsAdminRequest(t, globalActiveCred, http.MethodPut, "/import-bucket-metadata", archive)
	if st := corsImportReport(t, rec).Buckets[bucket]; st.Err != "" || !st.Quota.IsSet || st.Quota.Err != "" {
		t.Fatalf("quota import status = %+v", st)
	}
	if !bytes.Equal(metadata().QuotaConfigJSON, legacy) {
		t.Error("quota at the size limit was not imported verbatim")
	}
}
