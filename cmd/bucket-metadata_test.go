// Copyright (c) 2015-2026 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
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
	"errors"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	bucketsse "github.com/minio/minio/internal/bucket/encryption"
	"github.com/tinylib/msgp/msgp"
)

func TestBucketMetadataCorsRoundTrip(t *testing.T) {
	meta := newBucketMetadata("test-cors")
	meta.CorsConfigXML = []byte(`<CORSConfiguration><CORSRule><AllowedOrigin>*</AllowedOrigin><AllowedMethod>GET</AllowedMethod></CORSRule></CORSConfiguration>`)
	meta.CorsConfigUpdatedAt = UTCNow()

	buf, err := meta.MarshalMsg(nil)
	if err != nil {
		t.Fatal(err)
	}
	var got BucketMetadata
	if _, err := got.UnmarshalMsg(buf); err != nil {
		t.Fatal(err)
	}
	if string(got.CorsConfigXML) != string(meta.CorsConfigXML) {
		t.Fatalf("CorsConfigXML not preserved: %q", string(got.CorsConfigXML))
	}
	if !got.CorsConfigUpdatedAt.Equal(meta.CorsConfigUpdatedAt) {
		t.Fatalf("CorsConfigUpdatedAt not preserved")
	}
}

// A persisted retired extension must not prevent the whole bucket's metadata
// from loading, including unrelated versioning and ordinary lifecycle rules.
func TestBucketMetadataRetiredAccessTiering(t *testing.T) {
	meta := newBucketMetadata("retired-access")
	meta.LifecycleConfigXML = []byte(`<LifecycleConfiguration><AccessTierQuota>500GiB</AccessTierQuota><Rule><ID>access</ID><Status>Enabled</Status><Filter><Prefix>logs/</Prefix></Filter><AccessTransition><Window>10m</Window><PromoteAfterAccesses>10</PromoteAfterAccesses></AccessTransition></Rule><Rule><ID>ordinary</ID><Status>Enabled</Status><Filter><Prefix>expired/</Prefix></Filter><Expiration><Days>30</Days></Expiration></Rule></LifecycleConfiguration>`)
	meta.VersioningConfigXML = []byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`)
	data, err := meta.MarshalMsg(nil)
	if err != nil {
		t.Fatal(err)
	}
	got := newBucketMetadata(meta.Name)
	if _, err := got.UnmarshalMsg(data); err != nil {
		t.Fatal(err)
	}
	if err := got.parseAllConfigs(t.Context(), nil); err != nil {
		t.Fatalf("bucket metadata failed to load: %v", err)
	}
	if got.lifecycleConfig == nil || got.lifecycleConfig.HasActiveRules("logs/") || !got.lifecycleConfig.HasActiveRules("expired/") {
		t.Fatal("unexpected lifecycle behavior")
	}
	if got.versioningConfig == nil || !got.versioningConfig.Enabled() {
		t.Fatal("unrelated versioning lost")
	}
}

// A legacy writer re-encodes just the fields it understands. Its tag
// edit must survive, and an absent CORS extension must stay absent.
func TestBucketMetadataLegacyTagRewrite(t *testing.T) {
	meta := newBucketMetadata("legacy-tags")
	meta.Created = UTCNow()
	meta.VersioningConfigXML = enabledBucketVersioningConfig
	meta.TaggingConfigXML = []byte(`<Tagging><TagSet><Tag><Key>k</Key><Value>after</Value></Tag></TagSet></Tagging>`)
	meta.TaggingConfigUpdatedAt = UTCNow()
	meta.CorsConfigXML = []byte(`<CORSConfiguration><CORSRule><AllowedOrigin>https://old.example</AllowedOrigin><AllowedMethod>GET</AllowedMethod></CORSRule></CORSConfiguration>`)
	meta.CorsConfigUpdatedAt = UTCNow()
	data, err := meta.MarshalMsg(nil)
	if err != nil {
		t.Fatal(err)
	}
	data = msgp.Remove("CorsConfigXML", data)
	data = msgp.Remove("CorsConfigUpdatedAt", data)
	got := newBucketMetadata(meta.Name)
	if _, err := got.UnmarshalMsg(data); err != nil {
		t.Fatal(err)
	}
	got.defaultTimestamps()
	if err := got.parseAllConfigs(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if got.taggingConfig == nil || got.taggingConfig.ToMap()["k"] != "after" ||
		!got.TaggingConfigUpdatedAt.Equal(meta.TaggingConfigUpdatedAt) || got.versioningConfig == nil || !got.versioningConfig.Enabled() {
		t.Fatal("lost shared metadata on legacy rewrite")
	}
	if got.corsConfig != nil || got.corsConfigErr != nil || len(got.CorsConfigXML) != 0 || !got.CorsConfigUpdatedAt.IsZero() {
		t.Fatal("unexpected CORS state after legacy rewrite")
	}
}

func TestBucketMetadataLegacySSE(t *testing.T) {
	const legacy = `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault/></Rule></ServerSideEncryptionConfiguration>`
	meta := newBucketMetadata("legacy-sse")
	meta.Created = time.Unix(100, 0).UTC()
	meta.VersioningConfigXML = enabledBucketVersioningConfig
	meta.EncryptionConfigXML = []byte(legacy)
	storedAt := meta.Created.Add(time.Minute)
	meta.EncryptionConfigUpdatedAt = storedAt
	if err := meta.parseAllConfigs(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if meta.sseConfig != nil || !meta.versioningConfig.Enabled() {
		t.Fatal("expected no bucket default and working versioning")
	}
	if string(meta.EncryptionConfigXML) != legacy || !meta.EncryptionConfigUpdatedAt.Equal(storedAt) {
		t.Fatal("parsing changed stored encryption metadata")
	}
	if _, send, err := initialBucketConfigReplicationEvent(meta, bucketSSEConfig); err != nil || send {
		t.Fatalf("initial sync of inactive rule: send=%v err=%v", send, err)
	}
	var info madmin.SRBucketInfo
	exportBucketConfigsToSRInfo(meta, &info)
	if info.SSEConfig != nil || !info.SSEConfigUpdatedAt.IsZero() {
		t.Fatal("inactive rule exported as a live config or deletion")
	}

	at := storedAt.Add(time.Minute)
	valid := bucketConfigTestData(meta.Name)[bucketSSEConfig]
	for _, data := range [][]byte{valid, nil} {
		updated := meta
		changed, err := applyBucketConfig(&updated, bucketSSEConfig, data, at)
		if err != nil || !changed || !updated.EncryptionConfigUpdatedAt.Equal(at) || !bytes.Equal(updated.EncryptionConfigXML, data) {
			t.Fatalf("repair with %q: changed=%v err=%v", data, changed, err)
		}
		if err := updated.parseAllConfigs(t.Context(), nil); err != nil {
			t.Fatal(err)
		}
		if (updated.sseConfig != nil) != (data != nil) {
			t.Fatal("unexpected encryption default after repair")
		}
		if data != nil {
			var repaired madmin.SRBucketInfo
			exportBucketConfigsToSRInfo(updated, &repaired)
			if repaired.SSEConfig == nil || !repaired.SSEConfigUpdatedAt.Equal(at) {
				t.Fatal("repaired default missing from site metadata")
			}
		}
	}
}

func TestBucketMetadataSSEValidation(t *testing.T) {
	meta := newBucketMetadata("sse-validation")
	meta.Created = time.Unix(100, 0).UTC()
	valid := bucketConfigTestData(meta.Name)[bucketSSEConfig]
	meta.EncryptionConfigXML = valid
	meta.EncryptionConfigUpdatedAt = meta.Created
	incomplete := []byte(`<ServerSideEncryptionConfiguration><Rule/></ServerSideEncryptionConfiguration>`)
	if _, err := validateBucketSSEConfig(bytes.NewReader(incomplete)); !errors.Is(err, bucketsse.ErrMissingAlgorithm) {
		t.Fatalf("expected missing algorithm on write, got %v", err)
	}
	changed, err := applyBucketConfig(&meta, bucketSSEConfig, incomplete, meta.Created.Add(time.Minute))
	if changed || !errors.Is(err, bucketsse.ErrMissingAlgorithm) || !bytes.Equal(meta.EncryptionConfigXML, valid) || !meta.EncryptionConfigUpdatedAt.Equal(meta.Created) {
		t.Fatalf("unexpected update with incomplete rule: changed=%v err=%v", changed, err)
	}

	// Other validation errors remain fatal even for stored metadata.
	meta.EncryptionConfigXML = []byte(`<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`)
	if err := meta.parseAllConfigs(t.Context(), nil); err == nil {
		t.Fatal("accepted KMS configuration without a key")
	}
}
