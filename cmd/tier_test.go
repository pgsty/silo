// Copyright (c) 2015-2023 MinIO, Inc.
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
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"maps"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/crypto"
	"github.com/minio/minio/internal/kms"
	"github.com/pgsty/silo-pkg/v3/policy"
)

func TestTierMetrics(t *testing.T) {
	tier := "WARM-1"
	globalTierMetrics.Observe(tier, 200*time.Millisecond)
	expSuccess := 10
	expFailure := 5
	for range expSuccess {
		globalTierMetrics.logSuccess(tier)
	}
	for range expFailure {
		globalTierMetrics.logFailure(tier)
	}
	metrics := globalTierMetrics.Report()
	var succ, fail float64
	for _, metric := range metrics {
		switch metric.Description.Name {
		case tierRequestsSuccess:
			succ += metric.Value
		case tierRequestsFailure:
			fail += metric.Value
		}
	}
	if int(succ) != expSuccess {
		t.Fatalf("Expected %d successes but got %f", expSuccess, succ)
	}
	if int(fail) != expFailure {
		t.Fatalf("Expected %d failures but got %f", expFailure, fail)
	}
}

// Construct configs directly so the tests never initialize remote drivers.
func tierListFixture(secret string) map[string]madmin.TierConfig {
	return map[string]madmin.TierConfig{
		"S3": {
			Version: madmin.TierConfigVer, Name: "S3", Type: madmin.S3,
			S3: &madmin.TierS3{
				Endpoint: "https://s3.invalid", Bucket: "fixture-s3", Prefix: "s3/",
				AccessKey: "FIXTURE_S3_ID", SecretKey: "FIXTURE_S3_SECRET",
			},
		},
		"MINIO": {
			Version: madmin.TierConfigVer, Name: "MINIO", Type: madmin.MinIO,
			MinIO: &madmin.TierMinIO{
				Endpoint: "https://minio.invalid", Bucket: "fixture-minio", Prefix: "minio/",
				AccessKey: "FIXTURE_MINIO_ID", SecretKey: "FIXTURE_MINIO_SECRET",
			},
		},
		"GCS": {
			Version: madmin.TierConfigVer, Name: "GCS", Type: madmin.GCS,
			GCS: &madmin.TierGCS{
				Bucket: "fixture-gcs", Prefix: "gcs/", StorageClass: "COLDLINE",
				Creds: base64.URLEncoding.EncodeToString([]byte(`{"fixture":"FIXTURE_GCS_DOC"}`)),
			},
		},
		"AZ-KEY": {
			Version: madmin.TierConfigVer, Name: "AZ-KEY", Type: madmin.Azure,
			Azure: &madmin.TierAzure{AccountName: "FIXTURE_KEY_ACCOUNT", Bucket: "fixture-key", AccountKey: "FIXTURE_KEY_SECRET"},
		},
		"AZ-SP": {
			Version: madmin.TierConfigVer, Name: "AZ-SP", Type: madmin.Azure,
			Azure: &madmin.TierAzure{
				AccountName: "FIXTURE_SP_ACCOUNT", Bucket: "fixture-sp",
				SPAuth: madmin.ServicePrincipalAuth{TenantID: "FIXTURE_TENANT", ClientID: "FIXTURE_CLIENT", ClientSecret: secret},
			},
		},
	}
}

// Clone returns pointers to empty structs for unused backends. Accept nil as well.
func checkTierBackend[T comparable](t *testing.T, name string, got, want *T) {
	t.Helper()
	var zero T
	if want == nil && (got == nil || *got == zero) {
		return
	}
	if got == nil || want == nil || *got != *want {
		t.Errorf("%s: unexpected %T: got %+v, want %+v", name, got, got, want)
	}
}

func checkTierList(t *testing.T, tiers []madmin.TierConfig) {
	t.Helper()
	want := tierListFixture("REDACTED")
	want["S3"].S3.SecretKey = "REDACTED"
	want["MINIO"].MinIO.SecretKey = "REDACTED"
	want["GCS"].GCS.Creds = "REDACTED"
	want["AZ-KEY"].Azure.AccountKey = "REDACTED"
	want["AZ-SP"].Azure.AccountKey = "REDACTED"
	for _, tier := range tiers {
		expected, ok := want[tier.Name]
		if !ok || tier.Type != expected.Type || tier.Version != expected.Version {
			t.Fatalf("unexpected or duplicate tier %q (%v, %s)", tier.Name, tier.Type, tier.Version)
		}
		delete(want, tier.Name)
		checkTierBackend(t, tier.Name, tier.S3, expected.S3)
		checkTierBackend(t, tier.Name, tier.MinIO, expected.MinIO)
		checkTierBackend(t, tier.Name, tier.GCS, expected.GCS)
		checkTierBackend(t, tier.Name, tier.Azure, expected.Azure)
	}
	if len(want) != 0 {
		t.Fatalf("missing %d tiers", len(want))
	}
}

func TestListTiersAzureCopy(t *testing.T) {
	// Mix complete and partial principals to catch shared copies and skipped entries.
	original := map[string]madmin.ServicePrincipalAuth{
		"SECRET":    {ClientSecret: "FIXTURE_ONLY"},
		"CLIENT":    {ClientID: "FIXTURE_CLIENT", ClientSecret: "FIXTURE_C"},
		"TENANT":    {TenantID: "FIXTURE_TENANT", ClientSecret: "FIXTURE_T"},
		"FULL-A":    {TenantID: "FIXTURE_T1", ClientID: "FIXTURE_C1", ClientSecret: "FIXTURE_FIRST"},
		"FULL-B":    {TenantID: "FIXTURE_T2", ClientID: "FIXTURE_C2", ClientSecret: "FIXTURE_SECOND"},
		"NO-SECRET": {TenantID: "FIXTURE_T0", ClientID: "FIXTURE_C0"},
	}
	mgr := NewTierConfigMgr()
	for name, sp := range original {
		mgr.Tiers[name] = madmin.TierConfig{
			Version: madmin.TierConfigVer, Name: name, Type: madmin.Azure,
			Azure: &madmin.TierAzure{SPAuth: sp},
		}
	}
	for range 2 {
		remaining := maps.Clone(original)
		for _, tier := range mgr.ListTiers() {
			want, ok := remaining[tier.Name]
			if !ok || tier.Azure == nil {
				t.Fatalf("unexpected Azure tier %q", tier.Name)
			}
			delete(remaining, tier.Name)
			if want.ClientSecret != "" {
				want.ClientSecret = "REDACTED"
			}
			if tier.Azure.SPAuth != want {
				t.Fatalf("%s: got %+v, want %+v", tier.Name, tier.Azure.SPAuth, want)
			}
			tier.Azure.SPAuth = madmin.ServicePrincipalAuth{ClientID: "CHANGED", ClientSecret: "CHANGED"}
			if mgr.Tiers[tier.Name].Azure.SPAuth != original[tier.Name] {
				t.Fatal("modifying the list changed the source configuration")
			}
		}
		if len(remaining) != 0 {
			t.Fatal("missing Azure tiers")
		}
	}
}

type tierConfigStore struct {
	ObjectLayer
	writes int
}

func (s *tierConfigStore) PutObject(ctx context.Context, bucket, object string, data *PutObjReader, opts ObjectOptions) (ObjectInfo, error) {
	if bucket == minioMetaBucket && object == tierConfigPath {
		s.writes++
	}
	return s.ObjectLayer.PutObject(ctx, bucket, object, data, opts)
}

func (s *tierConfigStore) DeleteObject(ctx context.Context, bucket, object string, opts ObjectOptions) (ObjectInfo, error) {
	if bucket == minioMetaBucket && object == tierConfigPath {
		s.writes++
	}
	return s.ObjectLayer.DeleteObject(ctx, bucket, object, opts)
}

// Compare the complete response by name, including fields unknown to the SDK.
func checkTierListJSON(t *testing.T, body []byte, original map[string]madmin.TierConfig) []byte {
	t.Helper()
	var tiers []madmin.TierConfig
	mustIAM(t, json.Unmarshal(body, &tiers))
	checkTierList(t, tiers)
	var entries []map[string]any
	mustIAM(t, json.Unmarshal(body, &entries))
	byName := make(map[string]any, len(entries))
	for i, entry := range entries {
		name := tiers[i].Name
		byName[name] = entry
		az, _ := entry["Azure"].(map[string]any)
		sp, _ := az["SPAuth"].(map[string]any)
		src := original[name].Azure
		if _, present := sp["ClientSecret"]; present != (src != nil && src.SPAuth.ClientSecret != "") {
			t.Errorf("%s: unexpected ClientSecret presence", name)
		}
	}
	canonical, err := json.Marshal(byName)
	mustIAM(t, err)
	for _, secret := range []string{
		original["AZ-SP"].Azure.SPAuth.ClientSecret, original["AZ-KEY"].Azure.AccountKey,
		original["S3"].S3.SecretKey, original["MINIO"].MinIO.SecretKey,
		original["GCS"].GCS.Creds, "FIXTURE_GCS_DOC",
	} {
		if bytes.Contains(body, []byte(secret)) || bytes.Contains(canonical, []byte(secret)) {
			t.Error("tier response contained an original credential")
		}
	}
	return canonical
}

func TestListTierHandlerRedaction(t *testing.T) {
	prevMgr, prevObj, prevKMS := globalTierConfigMgr, newObjectLayerFn(), GlobalKMS
	t.Cleanup(func() {
		globalTierConfigMgr, GlobalKMS = prevMgr, prevKMS
		setObjectLayer(prevObj)
	})
	GlobalKMS = nil
	ctx, sys, obj := prepareIAMRevisionFixture(t)
	store := &tierConfigStore{ObjectLayer: obj}
	setObjectLayer(store)
	p, err := policy.ParseConfig(strings.NewReader(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:ListTier"]}]}`))
	mustIAM(t, err)
	_, err = sys.SetPolicy(ctx, "list-tier", *p)
	mustIAM(t, err)
	reader := iamAdminUser(ctx, t, sys, "tier-reader", "list-tier")
	admin := iamAdminUser(ctx, t, sys, "tier-admin", "infraAdmin")
	denied := iamAdminUser(ctx, t, sys, "tier-denied", "")
	const path = adminPathPrefix + adminAPIVersionPrefix + "/tier"
	handler := adminAPIHandlers{}.ListTierHandler

	mgr := NewTierConfigMgr()
	globalTierConfigMgr = mgr
	mgr.Tiers = tierListFixture("FIXTURE_A")
	mustIAM(t, mgr.Save(ctx, store))
	mustIAM(t, mgr.Reload(ctx, store))
	before, info, err := readConfigWithMetadata(ctx, store, tierConfigPath, ObjectOptions{})
	mustIAM(t, err)
	if store.writes != 1 {
		t.Fatalf("expected one initial write, got %d", store.writes)
	}

	rec := iamAdminCall(t, denied, http.MethodGet, path, nil, nil, handler)
	assertIAMAdminStatus(t, "list without permission", rec, http.StatusForbidden)
	if strings.Contains(rec.Body.String(), "FIXTURE_") || strings.Contains(rec.Body.String(), "AZ-SP") {
		t.Error("denied response contained tier configuration")
	}
	refreshed := mgr.refreshedAt().String()
	list := func(cred auth.Credentials, secret string) []byte {
		t.Helper()
		original := tierListFixture(secret)
		rec := iamAdminCall(t, cred, http.MethodGet, path, nil, nil, handler)
		assertIAMAdminStatus(t, "list tiers", rec, http.StatusOK)
		if rec.Header().Get(tierCfgRefreshAtHdr) != refreshed {
			t.Error("unexpected tier refresh header")
		}
		if !reflect.DeepEqual(mgr.Tiers, original) {
			t.Fatal("listing changed the in-memory configuration")
		}
		return checkTierListJSON(t, rec.Body.Bytes(), original)
	}
	first := list(reader, "FIXTURE_A")
	if !bytes.Equal(first, list(admin, "FIXTURE_A")) {
		t.Error("tier response varied by caller")
	}
	// Change only the in-memory secret. The stored object must still contain A.
	mgr.Tiers["AZ-SP"].Azure.SPAuth.ClientSecret = "FIXTURE_B_LONGER"
	if !bytes.Equal(first, list(reader, "FIXTURE_B_LONGER")) {
		t.Error("tier response varied by secret")
	}
	after, current, err := readConfigWithMetadata(ctx, store, tierConfigPath, ObjectOptions{})
	mustIAM(t, err)
	if store.writes != 1 || !bytes.Equal(before, after) || info.ETag != current.ETag || !info.ModTime.Equal(current.ModTime) {
		t.Error("listing rewrote the stored tier configuration")
	}
}

func TestListTiersPersistence(t *testing.T) {
	previousMgr, previousKMS := globalTierConfigMgr, GlobalKMS
	t.Cleanup(func() { globalTierConfigMgr, GlobalKMS = previousMgr, previousKMS })
	GlobalKMS = nil
	src, dst := configPools(t, 1), configPools(t, 1)
	for _, tc := range []struct {
		name, secret      string
		encrypted, legacy bool
	}{
		{name: "plain", secret: "FIXTURE_A"},
		{name: "encrypted", secret: "FIXTURE_B_LONGER", encrypted: true},
		{name: "legacy-v1", secret: "FIXTURE_V1", legacy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			if tc.encrypted {
				k, err := kms.NewBuiltin("fixture-key", bytes.Repeat([]byte{0x58}, 32))
				mustIAM(t, err)
				GlobalKMS = k
				t.Cleanup(func() { GlobalKMS = nil })
			}
			// Save reads from globalTierConfigMgr. Bind the manager being listed.
			mgr := NewTierConfigMgr()
			globalTierConfigMgr = mgr
			mgr.Tiers = tierListFixture(tc.secret)
			want := tierListFixture(tc.secret)
			if tc.legacy {
				data, err := mgr.Bytes()
				mustIAM(t, err)
				binary.LittleEndian.PutUint16(data[2:4], tierConfigV1)
				mustIAM(t, saveConfig(ctx, src, tierConfigPath, data))
			} else {
				mustIAM(t, mgr.Save(ctx, src))
			}
			mustIAM(t, mgr.Reload(ctx, src))
			checkTierList(t, mgr.ListTiers())
			mustIAM(t, mgr.Save(ctx, dst))
			for _, store := range []ObjectLayer{src, dst} {
				info, err := store.GetObjectInfo(ctx, minioMetaBucket, tierConfigPath, ObjectOptions{})
				mustIAM(t, err)
				if crypto.S3.IsEncrypted(info.UserDefined) != tc.encrypted {
					t.Fatal("unexpected tier configuration encryption")
				}
				restored, err := loadTierConfig(ctx, store)
				mustIAM(t, err)
				if !reflect.DeepEqual(restored.Tiers, want) {
					t.Fatal("reloaded configuration did not retain the original credentials")
				}
				checkTierList(t, restored.ListTiers())
			}
		})
	}
}

func TestListTiersConcurrentSnapshot(t *testing.T) {
	mgr := NewTierConfigMgr()
	mgr.Tiers = tierListFixture("FIXTURE_A")
	want := tierListFixture("FIXTURE_A")
	seed, err := mgr.Bytes()
	mustIAM(t, err)
	// Reload from an immutable snapshot without starting a server or changing globals.
	store := batchDiscoveryLayer{read: func(context.Context, string) ([]byte, error) { return seed, nil }}
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		<-start
		for range 100 {
			if err := mgr.Reload(t.Context(), store); err != nil {
				t.Error(err)
				return
			}
		}
	})
	wg.Go(func() {
		<-start
		for range 100 {
			data, err := mgr.Bytes()
			if err != nil {
				t.Error(err)
				return
			}
			snapshot := NewTierConfigMgr()
			if _, err = snapshot.UnmarshalMsg(data[4:]); err != nil || !reflect.DeepEqual(snapshot.Tiers, want) {
				t.Errorf("invalid or mutated snapshot (decode error: %v)", err)
				return
			}
		}
	})
	defer wg.Wait()
	close(start)
	for range 100 {
		checkTierList(t, mgr.ListTiers())
		if t.Failed() {
			return
		}
	}
}
