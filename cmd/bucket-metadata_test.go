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
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"path"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	bucketsse "github.com/minio/minio/internal/bucket/encryption"
	"github.com/tinylib/msgp/msgp"
)

type corsSidecarSnapshot struct {
	ObjectLayer
	metadata, sidecar []byte
	sidecarErr        error
}

func (s corsSidecarSnapshot) GetObjectNInfo(_ context.Context, _, key string, _ *HTTPRangeSpec, _ http.Header, _ ObjectOptions) (*GetObjectReader, error) {
	switch path.Base(key) {
	case bucketMetadataFile:
		return &GetObjectReader{Reader: bytes.NewReader(s.metadata)}, nil
	case bucketCorsSidecarFile:
		if s.sidecarErr != nil {
			return nil, s.sidecarErr
		}
		return &GetObjectReader{Reader: bytes.NewReader(s.sidecar)}, nil
	default:
		return nil, errFileNotFound
	}
}

func TestBucketMetadataCorsSidecarRead(t *testing.T) {
	const name = "sidecar-read"
	created := time.Unix(100, 0).UTC()
	at := created.Add(time.Second)
	live := []byte(testCORSDoc)
	newer := []byte(testSiteReplicationCORSDoc)
	base := bucketCorsSidecar{Version: bucketCorsSidecarVersion, Bucket: name, BucketCreated: created, UpdatedAt: at, XML: live}
	encode := func(s bucketCorsSidecar) []byte {
		t.Helper()
		data, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	stale := base
	stale.BucketCreated = created.Add(-time.Second)
	wrongBucket := base
	wrongBucket.Bucket = "other-bucket"
	invalid := base
	invalid.Version++
	newSidecar := base
	newSidecar.UpdatedAt = at.Add(time.Second)
	newSidecar.XML = newer
	tombstone := newSidecar
	tombstone.XML, tombstone.Deleted = nil, true
	brokenDelete := tombstone
	brokenDelete.XML = live
	transient := errors.New("sidecar read failed")
	for _, tc := range []struct {
		name                             string
		xml                              []byte
		at                               time.Time
		sidecar                          []byte
		readErr                          error
		wantXML                          []byte
		wantAt                           time.Time
		wantSync, wantStale, wantCorsErr bool
		wantBackfill                     bool
	}{
		{name: "absent", readErr: errFileNotFound},
		{name: "backfill-zero-timestamp", xml: live, readErr: errFileNotFound, wantXML: live, wantSync: true},
		{name: "restore", sidecar: encode(base), wantXML: live, wantAt: at, wantBackfill: true},
		{name: "restore-delete", sidecar: encode(tombstone), wantAt: tombstone.UpdatedAt, wantBackfill: true},
		{name: "newer-sidecar", xml: live, at: at, sidecar: encode(newSidecar), wantXML: newer, wantAt: newSidecar.UpdatedAt, wantBackfill: true},
		{name: "newer-sidecar-delete", xml: live, at: at, sidecar: encode(tombstone), wantAt: tombstone.UpdatedAt, wantBackfill: true},
		{name: "equal-timestamp-metadata-wins", xml: newer, at: at, sidecar: encode(base), wantXML: newer, wantAt: at, wantSync: true},
		{name: "matching", xml: live, at: at, sidecar: encode(base), wantXML: live, wantAt: at},
		{name: "stale-created", sidecar: encode(stale), wantStale: true},
		{name: "stale-name", sidecar: encode(wrongBucket), wantStale: true},
		{name: "stale-with-metadata", xml: live, at: at, sidecar: encode(stale), wantXML: live, wantAt: at, wantStale: true},
		{name: "invalid-json", sidecar: []byte("{"), wantCorsErr: true},
		{name: "invalid-version", sidecar: encode(invalid), wantCorsErr: true},
		{name: "invalid-tombstone", sidecar: encode(brokenDelete), wantCorsErr: true},
		{name: "invalid-with-metadata", xml: live, at: at, sidecar: encode(invalid), wantXML: live, wantAt: at, wantSync: true},
		{name: "invalid-with-delete", at: at, sidecar: encode(invalid), wantAt: at, wantSync: true},
		{name: "transient-read-error", xml: live, at: at, readErr: transient},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta := newBucketMetadata(name)
			meta.Created = created
			meta.CorsConfigXML, meta.CorsConfigUpdatedAt = tc.xml, tc.at
			header := binary.LittleEndian.AppendUint16(nil, bucketMetadataFormat)
			header = binary.LittleEndian.AppendUint16(header, bucketMetadataVersion)
			data, err := meta.MarshalMsg(header)
			if err != nil {
				t.Fatal(err)
			}
			layer := corsSidecarSnapshot{metadata: data, sidecar: tc.sidecar, sidecarErr: tc.readErr}
			got, err := readBucketMetadata(t.Context(), layer, name)
			if errors.Is(tc.readErr, transient) {
				if !errors.Is(err, transient) {
					t.Fatalf("read error = %v, want %v", err, transient)
				}
				if _, err := loadBucketMetadata(t.Context(), layer, name); !errors.Is(err, transient) {
					t.Fatalf("load error = %v, want %v", err, transient)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := got.parseAllConfigs(t.Context(), layer); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.CorsConfigXML, tc.wantXML) || !got.CorsConfigUpdatedAt.Equal(tc.wantAt) || got.corsSidecarNeedsSync != tc.wantSync || got.corsSidecarStale != tc.wantStale || (got.corsConfigErr != nil) != tc.wantCorsErr || (got.corsConfig != nil) != (len(tc.wantXML) > 0) {
				t.Fatalf("CORS = (%q, %v), sync=%v stale=%v err=%v parsed=%v", got.CorsConfigXML, got.CorsConfigUpdatedAt, got.corsSidecarNeedsSync, got.corsSidecarStale, got.corsConfigErr, got.corsConfig != nil)
			}
			if got.corsMetaNeedsBackfill != tc.wantBackfill {
				t.Fatalf("metadata backfill = %v, want %v", got.corsMetaNeedsBackfill, tc.wantBackfill)
			}
		})
	}
}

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

// A legacy writer re-encodes just the fields it understands. The raw
// msgpack decoder preserves its tag edit and leaves CORS restoration to
// the disk loader.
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
