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
	"errors"
	"io"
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
	writes    int
	beforePut func() error
}

func (s *tierConfigStore) PutObject(ctx context.Context, bucket, object string, data *PutObjReader, opts ObjectOptions) (ObjectInfo, error) {
	if bucket == minioMetaBucket && object == tierConfigPath {
		s.writes++
		if s.beforePut != nil {
			if err := s.beforePut(); err != nil {
				return ObjectInfo{}, err
			}
		}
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
	previousKMS := GlobalKMS
	t.Cleanup(func() { GlobalKMS = previousKMS })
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
			mgr := NewTierConfigMgr()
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

func tierEditFixture() map[string]madmin.TierConfig {
	tiers := tierListFixture("FIXTURE_ORIGINAL")
	// The Azure SDK validates the shared key even when constructing a driver offline.
	az := tiers["AZ-KEY"].Azure
	az.Endpoint = "https://fixture.invalid"
	az.AccountName = "fixtureaccount"
	az.AccountKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x58}, 32))
	tiers["GCS"].GCS.Creds = base64.URLEncoding.EncodeToString([]byte(`{"type":"authorized_user","client_id":"FIXTURE_ID","client_secret":"FIXTURE_SECRET","refresh_token":"FIXTURE_TOKEN"}`))
	tiers["S3"].S3.Region = "us-east-1"
	tiers["S3"].S3.StorageClass = "STANDARD_IA"
	// Give a second editor an independent target, even when the first edit is for S3.
	other := tiers["S3"]
	other.Name = "OTHER"
	other.S3 = new(*other.S3)
	other.S3.Bucket = "fixture-other"
	tiers[other.Name] = other
	return tiers
}

// Use local credential validation and intercept all S3 and MinIO probes.
func mockTierProbe(t *testing.T, reject string) {
	t.Helper()
	// A configured GCS emulator would skip validation of the malformed JSON.
	t.Setenv("STORAGE_EMULATOR_HOST", "")
	prev := globalRemoteTargetTransport
	var mu sync.Mutex
	objects := make(map[string]bool)
	t.Cleanup(func() {
		globalRemoteTargetTransport = prev
		if reject != http.MethodDelete && len(objects) != 0 {
			t.Error("tier probe left objects on the remote backend")
		}
	})
	globalRemoteTargetTransport = batchLockTransport(func(r *http.Request) (*http.Response, error) {
		if r.Body != nil {
			_, _ = io.Copy(io.Discard, r.Body)
			r.Body.Close()
		}
		// An unversioned backend loses a key when any probe deletes it.
		mu.Lock()
		defer mu.Unlock()
		key := r.URL.Host + r.URL.Path
		code, body := http.StatusOK, ""
		switch {
		case r.URL.Query().Has("location"):
			body = `<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>`
		case r.Method == reject:
			code, body = http.StatusForbidden, `<Error><Code>AccessDenied</Code></Error>`
		case r.Method == http.MethodPut && r.Header.Get("If-None-Match") == "*" && objects[key]:
			code, body = http.StatusPreconditionFailed, `<Error><Code>PreconditionFailed</Code></Error>`
		case r.Method == http.MethodPut:
			objects[key] = true
		case r.Method == http.MethodGet && !objects[key]:
			code, body = http.StatusNotFound, `<Error><Code>NoSuchKey</Code></Error>`
		case r.Method == http.MethodGet:
			body = "Silo!"
		case r.Method == http.MethodDelete:
			delete(objects, key)
			code = http.StatusNoContent
		}
		header := make(http.Header)
		header.Set("Last-Modified", time.Unix(1234, 0).UTC().Format(http.TimeFormat))
		return &http.Response{
			Request: r, StatusCode: code, Header: header,
			ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body)),
		}, nil
	})
}

// A suspended bucket replaces its null delete marker on each PUT. A new
// name per probe would accumulate a new marker for every successful check.
func TestTierProbeReuse(t *testing.T) {
	for _, backend := range []string{"S3", "MINIO"} {
		for _, tc := range []struct {
			mode, version string
		}{
			{"unversioned", ""},
			{"enabled", "cfddb9b8-98c3-42af-8ab7-bfc50e6fc910"},
			{"suspended", ""},
			{"explicit-null", "null"},
		} {
			t.Run(backend+"/"+tc.mode, func(t *testing.T) {
				mockTierProbe(t, "")
				transport := globalRemoteTargetTransport
				markers := make(map[string]bool)
				const tag = `"probe-etag"`
				globalRemoteTargetTransport = batchLockTransport(func(r *http.Request) (*http.Response, error) {
					resp, err := transport.RoundTrip(r)
					switch r.Method {
					case http.MethodPut:
						if r.Header.Get("If-None-Match") != "*" {
							t.Error("probe could overwrite an existing object")
						}
						delete(markers, r.URL.Path)
						resp.Header.Set("ETag", tag)
						if tc.version != "" {
							resp.Header.Set("X-Amz-Version-Id", tc.version)
						}
					case http.MethodDelete:
						if r.URL.Query().Get("versionId") != tc.version || (tc.version == "" && r.URL.Query().Has("versionId")) {
							t.Error("probe cleanup did not use the version returned by PUT")
						}
						if (tc.version == "" || tc.version == "null") && r.Header.Get("If-Match") != tag {
							t.Error("probe could delete a replacement object")
						}
						if tc.mode == "suspended" {
							markers[r.URL.Path] = true
						}
					}
					return resp, err
				})
				for range 3 {
					_, err := newWarmBackend(t.Context(), tierEditFixture()[backend], true)
					mustIAM(t, err)
				}
				if tc.mode == "suspended" && len(markers) != 1 {
					t.Errorf("got %d delete markers after three probes, want one", len(markers))
				}
			})
		}
	}
}

func TestTierProbeConflicts(t *testing.T) {
	for _, tc := range []struct {
		name             string
		status, attempts int
		code             string
	}{
		{"occupied", http.StatusPreconditionFailed, 16, "PreconditionFailed"},
		{"cancel", http.StatusPreconditionFailed, 1, "PreconditionFailed"},
		{"denied", http.StatusForbidden, 1, "AccessDenied"},
		{"unsupported", http.StatusBadRequest, 1, "InvalidRequest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			mockTierProbe(t, "")
			seen := make(map[string]bool)
			globalRemoteTargetTransport = batchLockTransport(func(r *http.Request) (*http.Response, error) {
				if r.Body != nil {
					r.Body.Close()
				}
				if r.Method != http.MethodPut || r.Header.Get("If-None-Match") != "*" || seen[r.URL.Path] {
					t.Fatalf("unsafe probe request %s %s", r.Method, r.URL.Path)
				}
				seen[r.URL.Path] = true
				if tc.name == "cancel" {
					cancel()
				}
				body := "<Error><Code>" + tc.code + "</Code></Error>"
				return &http.Response{Request: r, StatusCode: tc.status, Header: make(http.Header), ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			_, err := newWarmBackend(ctx, tierEditFixture()["S3"], true)
			var perm tierPermErr
			if !errors.As(err, &perm) || perm.Op != tierPut || len(seen) != tc.attempts {
				t.Fatalf("got error %v after %d PUTs, want PUT failure after %d", err, len(seen), tc.attempts)
			}
		})
	}
}

type rejectedTierEdit struct {
	name, tier string
	creds      madmin.TierCreds
	deny       string
	want       error
}

func (tc rejectedTierEdit) checkFailure(t *testing.T, err error) {
	t.Helper()
	if tc.deny != "" {
		var probe tierPermErr
		if !errors.As(err, &probe) || probe.Op.String() != tc.deny {
			t.Fatalf("expected %s probe rejection, got %v", tc.deny, err)
		}
	} else if !errors.Is(err, tc.want) {
		t.Fatalf("got %v, want %v", err, tc.want)
	}
}

func rejectedTierEdits() []rejectedTierEdit {
	keys := madmin.TierCreds{AccessKey: "FIXTURE_NEW_ID", SecretKey: "FIXTURE_NEW_SECRET"}
	return []rejectedTierEdit{
		{"AzureMixedAuth", "AZ-KEY", madmin.TierCreds{AzSP: madmin.ServicePrincipalAuth{TenantID: "FIXTURE_NEW_TENANT"}}, "", errTierInvalidConfig},
		{"S3MixedAuth", "S3", madmin.TierCreds{AWSRole: true}, "", errTierInvalidConfig},
		{"GCSInvalidJSON", "GCS", madmin.TierCreds{CredsJSON: []byte("invalid-json")}, "", errTierInvalidConfig},
		{"MinIOPut", "MINIO", keys, http.MethodPut, nil},
		{"S3Get", "S3", keys, http.MethodGet, nil},
		{"S3Delete", "S3", keys, http.MethodDelete, nil},
	}
}

func TestTierEditFailurePreservesConfig(t *testing.T) {
	cases := append(rejectedTierEdits(),
		rejectedTierEdit{"GCSEmpty", "GCS", madmin.TierCreds{CredsJSON: []byte{}}, "", errTierInvalidConfig},
		rejectedTierEdit{"GCSMissing", "GCS", madmin.TierCreds{}, "", errTierMissingCredentials},
		rejectedTierEdit{"MinIOMissing", "MINIO", madmin.TierCreds{AccessKey: "FIXTURE_ID"}, "", errTierMissingCredentials},
		rejectedTierEdit{"MissingTier", "MISSING", madmin.TierCreds{}, "", errTierNotFound},
	)
	for _, tc := range cases {
		for _, cache := range []string{"empty", "cached"} {
			t.Run(tc.name+"/"+cache, func(t *testing.T) {
				mockTierProbe(t, tc.deny)
				mgr := NewTierConfigMgr()
				mgr.Tiers = tierEditFixture()
				want := tierEditFixture()
				original, exists := mgr.Tiers[tc.tier]
				if cache == "cached" && exists {
					mgr.drivercache[tc.tier] = &tierExpiryTestBackend{}
				}
				drivers := maps.Clone(mgr.drivercache)
				refreshed := time.Unix(1234, 0)
				mgr.lastRefreshedAt = refreshed

				tc.checkFailure(t, mgr.Edit(t.Context(), tc.tier, tc.creds))
				if !reflect.DeepEqual(mgr.Tiers, want) || !reflect.DeepEqual(original, want[tc.tier]) {
					t.Error("rejected edit changed the configuration or its original backend")
				}
				if !maps.Equal(mgr.drivercache, drivers) || mgr.refreshedAt() != refreshed {
					t.Error("rejected edit changed the driver cache or refresh time")
				}
				data, err := mgr.Bytes()
				mustIAM(t, err)
				snapshot := NewTierConfigMgr()
				_, err = snapshot.UnmarshalMsg(data[4:])
				mustIAM(t, err)
				if !reflect.DeepEqual(snapshot.Tiers, want) {
					t.Error("snapshot contains a rejected edit")
				}
			})
		}
	}
}

func TestTierEditPreservesOmittedCredentials(t *testing.T) {
	mockTierProbe(t, "")
	mgr := NewTierConfigMgr()
	mgr.Tiers = tierEditFixture()
	// S3 only rotates a complete key pair. Keep both original values on a partial update.
	mustIAM(t, mgr.Edit(t.Context(), "S3", madmin.TierCreds{AccessKey: "FIXTURE_UNPAIRED"}))
	if !reflect.DeepEqual(mgr.Tiers, tierEditFixture()) {
		t.Fatal("partial S3 edit changed stored credentials or unrelated fields")
	}
}

func TestTierHandlerPublishAfterSave(t *testing.T) {
	prevMgr, prevObj, prevKMS := globalTierConfigMgr, newObjectLayerFn(), GlobalKMS
	t.Cleanup(func() {
		globalTierConfigMgr, GlobalKMS = prevMgr, prevKMS
		setObjectLayer(prevObj)
	})
	ctx, sys, obj := prepareIAMRevisionFixture(t)
	GlobalKMS = nil
	mockTierProbe(t, "")
	writer := iamAdminUser(ctx, t, sys, "tier-writer", "infraAdmin")
	const path = adminPathPrefix + adminAPIVersionPrefix + "/tier"
	api := adminAPIHandlers{}
	keys := madmin.TierCreds{AccessKey: "FIXTURE_NEW_ID", SecretKey: "FIXTURE_NEW_SECRET"}
	added := tierEditFixture()["S3"]
	added.Name, added.S3.Bucket = "NEW", "fixture-new"

	for _, tc := range []struct {
		name, method, target string
		payload              any
		handler              http.HandlerFunc
	}{
		{"edit", http.MethodPost, path + "/S3", keys, api.EditTierHandler},
		{"add", http.MethodPut, path + "?force=true", added, api.AddTierHandler},
		{"remove", http.MethodDelete, path + "/S3?force=true", nil, api.RemoveTierHandler},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr := NewTierConfigMgr()
			globalTierConfigMgr = mgr
			mgr.Tiers = tierEditFixture()
			mustIAM(t, mgr.Save(ctx, obj))
			old, err := mgr.getDriver(ctx, "S3")
			mustIAM(t, err)
			before := tierEditFixture()
			refreshed := mgr.refreshedAt()
			checkOld := func() {
				t.Helper()
				if !mgr.TryRLock() {
					t.Fatal("saving the tier configuration blocked readers")
				}
				defer mgr.RUnlock()
				if !reflect.DeepEqual(mgr.Tiers, before) || mgr.lastRefreshedAt != refreshed {
					t.Error("uncommitted change reached the live configuration")
				}
				if len(mgr.drivercache) != 1 || mgr.drivercache["S3"] != old {
					t.Error("uncommitted change replaced or evicted the cached driver")
				}
			}
			checkRestart := func(want map[string]madmin.TierConfig) {
				t.Helper()
				restarted := NewTierConfigMgr()
				mustIAM(t, restarted.Reload(ctx, obj))
				if !reflect.DeepEqual(restarted.Tiers, want) {
					t.Error("unexpected persisted tiers after restart")
				}
				for _, name := range []string{"S3", added.Name} {
					tier, ok := want[name]
					if !ok {
						continue
					}
					for _, current := range []*TierConfigMgr{mgr, restarted} {
						d, err := current.getDriver(ctx, name)
						mustIAM(t, err)
						creds, err := d.(*warmBackendS3).client.GetCreds()
						mustIAM(t, err)
						if creds.AccessKeyID != tier.S3.AccessKey || creds.SecretAccessKey != tier.S3.SecretKey {
							t.Errorf("driver credentials for %s differ from the saved configuration", name)
						}
					}
				}
			}
			var putErr error = errDiskFull
			store := &tierConfigStore{ObjectLayer: obj, beforePut: func() error {
				checkOld()
				return putErr
			}}
			setObjectLayer(store)
			call := func(status int) {
				t.Helper()
				rec := iamAdminCall(t, writer, tc.method, tc.target, tc.payload, map[string]string{"tier": "S3"}, tc.handler)
				assertIAMAdminStatus(t, tc.name, rec, status)
				if status == http.StatusInternalServerError {
					var reply APIErrorResponse
					mustIAM(t, json.Unmarshal(rec.Body.Bytes(), &reply))
					if reply.Code != errorCodes.ToAPIErr(ErrInternalError).Code {
						t.Errorf("unexpected save failure code %s", reply.Code)
					}
				}
			}
			call(http.StatusInternalServerError)
			checkOld()
			checkRestart(before)
			if store.writes != 1 {
				t.Fatalf("expected one failed save, got %d writes", store.writes)
			}

			putErr = nil
			call(http.StatusNoContent)
			want := tierEditFixture()
			switch tc.method {
			case http.MethodPost:
				want["S3"].S3.AccessKey, want["S3"].S3.SecretKey = keys.AccessKey, keys.SecretKey
				if d := mgr.drivercache["S3"]; d == nil || d == old {
					t.Error("successful edit did not install the new driver")
				}
			case http.MethodPut:
				want[added.Name] = added
				if mgr.drivercache[added.Name] == nil {
					t.Error("successful add did not install the new driver")
				}
			case http.MethodDelete:
				delete(want, "S3")
				if mgr.drivercache["S3"] != nil {
					t.Error("successful removal retained the old driver")
				}
			}
			if store.writes != 2 || !reflect.DeepEqual(mgr.Tiers, want) || mgr.refreshedAt().Equal(refreshed) {
				t.Error("successful retry did not publish the saved configuration")
			}
			checkRestart(want)
		})
	}
}

// Pause the first probe or snapshot read and let a second edit finish before
// resuming it. Retries use the new state and must not pause again.
func pauseTierOperation(t *testing.T, run func(pause func()) error) func() error {
	t.Helper()
	ready, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	pause := sync.OnceFunc(func() { close(ready); <-release })
	resume := sync.OnceFunc(func() { close(release); <-done })
	t.Cleanup(resume)
	var err error
	go func() {
		defer close(done)
		err = run(pause)
	}()
	select {
	case <-ready:
	case <-done:
		t.Fatalf("operation returned before reaching the barrier: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("operation did not reach the barrier")
	}
	return func() error {
		resume()
		return err
	}
}

func TestTierConcurrentUpdates(t *testing.T) {
	type pauseProbeKey struct{}
	obj := configPools(t, 1)
	first := madmin.TierCreds{AccessKey: "FIXTURE_FIRST_ID", SecretKey: "FIXTURE_FIRST_SECRET"}
	second := madmin.TierCreds{AccessKey: "FIXTURE_SECOND_ID", SecretKey: "FIXTURE_SECOND_SECRET"}
	for _, tc := range []struct {
		name, target string
		putErr       error
	}{
		{"failed-save", "S3", errDiskFull},
		{"partial-edit", "S3", nil},
		{"other-tier", "OTHER", nil},
		{"stale-reload", "S3", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockTierProbe(t, "")
			transport := globalRemoteTargetTransport
			globalRemoteTargetTransport = batchLockTransport(func(r *http.Request) (*http.Response, error) {
				// Pause A after its PUT. B must be able to PUT, GET and DELETE
				// without removing the object that A is about to read.
				if pause, ok := r.Context().Value(pauseProbeKey{}).(func()); ok && r.Method == http.MethodGet {
					pause()
				}
				return transport.RoundTrip(r)
			})
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			mgr := NewTierConfigMgr()
			mgr.Tiers = tierEditFixture()
			mustIAM(t, mgr.Save(ctx, obj))
			finish := pauseTierOperation(t, func(pause func()) error {
				if tc.name == "stale-reload" {
					store := batchDiscoveryLayer{read: func(ctx context.Context, path string) ([]byte, error) {
						data, err := readConfig(ctx, obj, path)
						pause()
						return data, err
					}}
					return mgr.Reload(ctx, store)
				}
				creds := first
				if tc.name == "partial-edit" {
					creds.SecretKey = "" // Must retain the pair committed by the second edit.
				}
				store := &tierConfigStore{ObjectLayer: obj, beforePut: func() error { return tc.putErr }}
				probeCtx := context.WithValue(ctx, pauseProbeKey{}, pause)
				return mgr.update(probeCtx, store, "S3", func(next *TierConfigMgr) error {
					return next.Edit(probeCtx, "S3", creds)
				})
			})
			if !mgr.TryRLock() {
				t.Fatal("pending probe or reload blocked live readers")
			}
			mgr.RUnlock()
			mustIAM(t, mgr.update(ctx, obj, tc.target, func(next *TierConfigMgr) error {
				return next.Edit(ctx, tc.target, second)
			}))
			driver := mgr.drivercache[tc.target]
			if err := finish(); !errors.Is(err, tc.putErr) {
				t.Fatalf("first operation returned %v, want %v", err, tc.putErr)
			}
			if tc.putErr != nil && (driver == nil || mgr.drivercache[tc.target] != driver) {
				t.Error("a failed save displaced the concurrently committed driver")
			}
			want := tierEditFixture()
			want[tc.target].S3.AccessKey, want[tc.target].S3.SecretKey = second.AccessKey, second.SecretKey
			if tc.name == "other-tier" {
				want["S3"].S3.AccessKey, want["S3"].S3.SecretKey = first.AccessKey, first.SecretKey
			}
			stored, err := loadTierConfig(ctx, obj)
			mustIAM(t, err)
			if !reflect.DeepEqual(mgr.Tiers, want) || !reflect.DeepEqual(stored.Tiers, want) {
				t.Error("a concurrent update was lost in memory or on disk")
			}
		})
	}
}

func TestTierUpdateAfterMissedNotification(t *testing.T) {
	mockTierProbe(t, "")
	ctx := t.Context()
	obj := configPools(t, 1)
	mgr, peer := NewTierConfigMgr(), NewTierConfigMgr()
	mgr.Tiers = tierEditFixture()
	mustIAM(t, mgr.Save(ctx, obj))
	old, err := mgr.getDriver(ctx, "S3")
	mustIAM(t, err)
	other, err := mgr.getDriver(ctx, "OTHER")
	mustIAM(t, err)

	// The peer commits an addition without notifying this manager.
	added := tierEditFixture()["S3"]
	added.Name, added.S3.Bucket = "NEW", "fixture-new"
	add := func(next *TierConfigMgr) error { return next.Add(ctx, added, true) }
	mustIAM(t, peer.update(ctx, obj, added.Name, add))
	if err := mgr.update(ctx, obj, added.Name, add); !errors.Is(err, errTierAlreadyExists) {
		t.Fatalf("duplicate add returned %v", err)
	}
	if !reflect.DeepEqual(mgr.Tiers, peer.Tiers) || mgr.drivercache["S3"] != old || mgr.drivercache["OTHER"] != other {
		t.Error("rejected add missed the committed tier or evicted unchanged drivers")
	}

	// A second missed notification changes only OTHER. A failed local save
	// must retain that change without installing the candidate for S3.
	mustIAM(t, peer.update(ctx, obj, "OTHER", func(next *TierConfigMgr) error {
		return next.Edit(ctx, "OTHER", madmin.TierCreds{AccessKey: "FIXTURE_PEER_ID", SecretKey: "FIXTURE_PEER_SECRET"})
	}))
	store := &tierConfigStore{ObjectLayer: obj, beforePut: func() error { return errDiskFull }}
	err = mgr.update(ctx, store, "S3", func(next *TierConfigMgr) error {
		return next.Edit(ctx, "S3", madmin.TierCreds{AccessKey: "FIXTURE_LOCAL_ID", SecretKey: "FIXTURE_LOCAL_SECRET"})
	})
	if !errors.Is(err, errDiskFull) {
		t.Fatalf("local save returned %v", err)
	}
	stored, err := loadTierConfig(ctx, obj)
	mustIAM(t, err)
	if !reflect.DeepEqual(mgr.Tiers, peer.Tiers) || !reflect.DeepEqual(stored.Tiers, peer.Tiers) ||
		mgr.drivercache["S3"] != old || mgr.drivercache["OTHER"] == other {
		t.Error("failed local edit diverged from the peer configuration or retained a stale driver")
	}
}

func TestTierConcurrentInitialAdds(t *testing.T) {
	mockTierProbe(t, "")
	obj := configPools(t, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	fixture := tierEditFixture()
	want := map[string]madmin.TierConfig{"S3": fixture["S3"], "OTHER": fixture["OTHER"], "MINIO": fixture["MINIO"]}
	// Independent managers share a single config object. Start their commits
	// together after all three have observed the missing object and probed.
	var writers, staged sync.WaitGroup
	staged.Add(len(want))
	for name, tier := range want {
		writers.Go(func() {
			ready := sync.OnceFunc(staged.Done)
			defer ready()
			err := NewTierConfigMgr().update(ctx, obj, name, func(next *TierConfigMgr) error {
				if err := next.Add(ctx, tier, true); err != nil {
					return err
				}
				ready()
				staged.Wait()
				return nil
			})
			if err != nil {
				t.Errorf("add %s: %v", name, err)
			}
		})
	}
	writers.Wait()
	stored, err := loadTierConfig(ctx, obj)
	mustIAM(t, err)
	if !reflect.DeepEqual(stored.Tiers, want) {
		t.Error("concurrent initial adds lost a tier")
	}
}

func TestTierEditSaveAfterRejectedEdit(t *testing.T) {
	prevMgr, prevObj, prevKMS := globalTierConfigMgr, newObjectLayerFn(), GlobalKMS
	t.Cleanup(func() {
		globalTierConfigMgr, GlobalKMS = prevMgr, prevKMS
		setObjectLayer(prevObj)
	})
	ctx, sys, obj := prepareIAMRevisionFixture(t)
	GlobalKMS = nil
	store := &tierConfigStore{ObjectLayer: obj}
	setObjectLayer(store)
	writer := iamAdminUser(ctx, t, sys, "tier-writer", "infraAdmin")
	const path = adminPathPrefix + adminAPIVersionPrefix + "/tier/"
	handler := adminAPIHandlers{}.EditTierHandler

	for _, tc := range rejectedTierEdits() {
		for _, order := range []string{"overlapping", "sequential"} {
			t.Run(tc.name+"/"+order, func(t *testing.T) {
				mockTierProbe(t, tc.deny)
				mgr := NewTierConfigMgr()
				globalTierConfigMgr = mgr
				mgr.Tiers = tierEditFixture()
				mustIAM(t, mgr.Save(ctx, store))
				before, err := readConfig(ctx, store, tierConfigPath)
				mustIAM(t, err)
				writes := store.writes

				// Pause B after its reload. A's handler then reloads and rejects A.
				// In the sequential control, B starts only after A has returned.
				if order == "overlapping" {
					mustIAM(t, mgr.Reload(ctx, store))
				}
				vars := map[string]string{"tier": tc.tier}
				rec := iamAdminCall(t, writer, http.MethodPost, path+tc.tier, tc.creds, vars, handler)
				var reply APIErrorResponse
				mustIAM(t, json.Unmarshal(rec.Body.Bytes(), &reply))
				code := errTierInvalidConfig.Code
				if tc.deny != "" {
					code = "XMinioAdminTierInsufficientPermissions"
				}
				if rec.Code != http.StatusBadRequest || reply.Code != code {
					t.Fatalf("unexpected rejection: %d %s", rec.Code, reply.Code)
				}
				want := tierEditFixture()
				if !reflect.DeepEqual(mgr.Tiers, want) || len(mgr.drivercache) != 0 {
					t.Error("failed request changed the reloaded configuration or populated the cache")
				}
				after, err := readConfig(ctx, store, tierConfigPath)
				mustIAM(t, err)
				if store.writes != writes || !bytes.Equal(before, after) {
					t.Error("failed request rewrote the stored configuration")
				}

				if order == "sequential" {
					mustIAM(t, mgr.Reload(ctx, store))
				}
				mockTierProbe(t, "")
				old := mgr.Tiers["OTHER"].S3
				driver, err := mgr.getDriver(ctx, "OTHER")
				mustIAM(t, err)
				keys := madmin.TierCreds{AccessKey: "FIXTURE_ACCEPTED_ID", SecretKey: "FIXTURE_ACCEPTED_SECRET"}
				mustIAM(t, mgr.Edit(ctx, "OTHER", keys))
				if *old != *want["OTHER"].S3 {
					t.Error("successful edit mutated the original backend")
				}
				if d := mgr.drivercache["OTHER"]; d == nil || d == driver {
					t.Error("successful edit did not replace the driver")
				}
				mustIAM(t, mgr.Save(ctx, store))
				want["OTHER"].S3.AccessKey, want["OTHER"].S3.SecretKey = keys.AccessKey, keys.SecretKey
				if !reflect.DeepEqual(mgr.Tiers, want) {
					t.Error("expected only B's credentials to change in memory")
				}
				mustIAM(t, mgr.Reload(ctx, store))
				if store.writes != writes+1 || !reflect.DeepEqual(mgr.Tiers, want) {
					t.Error("expected only B's credentials to change on disk")
				}
			})
		}
	}
}
