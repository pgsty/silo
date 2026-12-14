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
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/crypto"
	"github.com/minio/minio/internal/handlers"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/pgsty/silo-pkg/v3/policy"
	"github.com/pgsty/silo-pkg/v3/policy/condition"
)

const (
	testCondSourceIP  = "203.0.113.5"
	testCondRemoteILP = testCondSourceIP + ":12345"
)

func condValuesForRequest(t *testing.T, rawURL string, header map[string]string) map[string][]string {
	return condValuesForRequestWithTags(t, rawURL, header, "", nil)
}

func condValuesForRequestWithExistingTags(t *testing.T, rawURL string, header map[string]string, existingTags string) map[string][]string {
	return condValuesForRequestWithTags(t, rawURL, header, existingTags, nil)
}

func condValuesForRequestWithTags(t *testing.T, rawURL string, header map[string]string, existingTags string, requestTags *string) map[string][]string {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.RemoteAddr = testCondRemoteILP
	for k, v := range header {
		r.Header.Set(k, v)
	}
	if err := r.ParseForm(); err != nil {
		t.Fatal(err)
	}
	return getConditionValuesWithTags(r, "us-east-1", auth.Credentials{AccessKey: "lowpriv"}, existingTags, requestTags)
}

func resolvedConditionValues(values map[string][]string, name string) []string {
	if v := values[name]; len(v) > 0 {
		return v
	}
	return values[http.CanonicalHeaderKey(name)]
}

// A client must not be able to reach a condition key that the server computes
// for itself. Both routes are covered: a header whose canonical spelling
// collides with the key name, and a query parameter that collides with it
// exactly. The query route is the sharper one, because the merge appended to
// the server's value rather than replacing it and a condition function matches
// when any single value matches.
func TestGetConditionValuesRejectsClientSuppliedServerKeys(t *testing.T) {
	honest := condValuesForRequest(t, "http://minio.local/bkt/obj", nil)

	for _, kn := range condition.AllSupportedKeys {
		name := kn.ToKey().Name()
		if _, clientSupplied := clientSuppliedConditionKeys[name]; clientSupplied {
			continue // the request is where this one is supposed to come from
		}
		// Deliberately not skipped when the server left the key empty. An empty
		// name is exactly as forgeable as a populated one, and the keys the
		// server has no value for - most of jwt: and ldap: - are the ones a
		// resource variable expands.
		want := honest[name]
		canonical := http.CanonicalHeaderKey(name)

		t.Run("query/"+name, func(t *testing.T) {
			got := condValuesForRequest(t,
				"http://minio.local/bkt/obj?"+url.Values{name: {"ATTACKER"}}.Encode(), nil)
			if slices.Contains(got[name], "ATTACKER") {
				t.Errorf("?%s= reached %v, server computed %v", name, got[name], want)
			}
			if !slices.Equal(got[name], want) {
				t.Errorf("%v changed to %v", want, got[name])
			}
		})

		// aws:Referer is read out of the Referer header, so the header is its
		// source of truth rather than a way to forge it. aws:UserAgent is not
		// in the same position: it comes from User-Agent, which does not
		// canonicalise to "Useragent".
		if kn == condition.AWSReferer {
			continue
		}

		t.Run("header/"+canonical, func(t *testing.T) {
			got := condValuesForRequest(t, "http://minio.local/bkt/obj",
				map[string]string{canonical: "ATTACKER"})
			// The lookup the policy engine itself performs, exact name first
			// with the canonical form as fallback.
			seen := got[name]
			if len(seen) == 0 {
				seen = got[canonical]
			}
			if slices.Contains(seen, "ATTACKER") {
				t.Errorf("%s: header reached the lookup as %v, server computed %v",
					canonical, seen, want)
			}
		})
	}
}

func TestGetConditionValuesUsesActualRequestSource(t *testing.T) {
	for name, source := range clientSuppliedConditionKeys {
		t.Run(name, func(t *testing.T) {
			var queryHdr map[string]string
			switch name {
			case strings.ToLower(xhttp.AmzContentSha256):
				queryHdr = map[string]string{xhttp.Authorization: signV4Algorithm + " Credential=test"}
			case condition.S3XAmzServerSideEncryptionAwsKmsKeyID.Name():
				queryHdr = map[string]string{xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionKMS}
			}
			hdr := map[string]string{name: "HEADER"}
			maps.Copy(hdr, queryHdr)
			fromHeader := condValuesForRequest(t, "http://minio.local/bkt/obj", hdr)
			fromQuery := condValuesForRequest(t,
				"http://minio.local/bkt/obj?"+url.Values{name: {"QUERY"}}.Encode(), queryHdr)
			fromCanonicalQuery := condValuesForRequest(t,
				"http://minio.local/bkt/obj?"+url.Values{http.CanonicalHeaderKey(name): {"QUERY"}}.Encode(), queryHdr)
			if got, want := slices.Contains(resolvedConditionValues(fromHeader, name), "HEADER"), source&conditionValueFromHeader != 0; got != want {
				t.Errorf("header accepted=%v, want %v: %v", got, want, fromHeader)
			}
			if got, want := slices.Contains(resolvedConditionValues(fromQuery, name), "QUERY"), source&conditionValueFromQuery != 0; got != want {
				t.Errorf("query accepted=%v, want %v: %v", got, want, fromQuery)
			}
			canonicalQueryAllowed := name == strings.ToLower(xhttp.AmzStorageClass)
			if got := slices.Contains(resolvedConditionValues(fromCanonicalQuery, name), "QUERY"); got != canonicalQueryAllowed {
				t.Errorf("case-variant query accepted=%v, want %v: %v", got, canonicalQueryAllowed, fromCanonicalQuery)
			}
		})
	}

	storageURL := "http://minio.local/bkt/obj?" + url.Values{
		strings.ToLower(xhttp.AmzStorageClass): {"QUERY"},
	}.Encode()
	storageValues := condValuesForRequest(t, storageURL, map[string]string{xhttp.AmzStorageClass: "HEADER"})
	if got := resolvedConditionValues(storageValues, strings.ToLower(xhttp.AmzStorageClass)); !slices.Equal(got, []string{"HEADER"}) {
		t.Errorf("storage class did not use header precedence: %v", got)
	}

	fromQuery := condValuesForRequest(t,
		"http://minio.local/bkt/obj?"+url.Values{xhttp.AmzObjectLockMode: {"COMPLIANCE"}}.Encode(), nil)
	if got := resolvedConditionValues(fromQuery, "object-lock-mode"); len(got) != 0 {
		t.Errorf("object-lock query value reached header condition as %v", got)
	}
}

func TestGetConditionValuesOmitsUnusedPayloadHash(t *testing.T) {
	for _, tc := range []struct {
		kind          authType
		authorization string
		query         string
	}{
		{kind: authTypeAnonymous},
		{kind: authTypeUnknown, authorization: "Other test"},
		{kind: authTypeSignedV2, authorization: signV2Algorithm + " test:signature"},
		{kind: authTypePresignedV2, query: "?" + xhttp.AmzAccessKeyID + "=test"},
		{kind: authTypePostPolicy},
		{kind: authTypeJWT, authorization: jwtAlgorithm + " test"},
		{kind: authTypeSTS, query: "?" + xhttp.Action + "=AssumeRole"},
	} {
		t.Run(tc.kind.String(), func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPut, "/bucket/object"+tc.query, nil)
			if tc.kind == authTypePostPolicy {
				r.Method = http.MethodPost
				r.Header.Set(xhttp.ContentType, "multipart/form-data; boundary=test")
			}
			if tc.authorization != "" {
				r.Header.Set(xhttp.Authorization, tc.authorization)
			}
			if got := getRequestAuthType(r); got != tc.kind {
				t.Fatalf("request type = %v, want %v", got, tc.kind)
			}

			for _, payload := range []string{emptySHA256, unsignedPayload} {
				r.Header.Set(xhttp.AmzContentSha256, payload)
				values := getConditionValues(r, "", auth.Credentials{})
				for _, key := range []string{xhttp.AmzContentSha256, strings.ToLower(xhttp.AmzContentSha256)} {
					if got, ok := values[key]; ok {
						t.Errorf("condition %s = %q, want absent", key, got)
					}
				}
				if got := r.Header.Get(xhttp.AmzContentSha256); got != payload {
					t.Errorf("request payload hash changed from %q to %q", payload, got)
				}
			}
		})
	}
}

func TestGetConditionValuesListFields(t *testing.T) {
	query := url.Values{
		"prefix":    {"daily/", "weekly/"},
		"delimiter": {"", "/"},
		"max-keys":  {"25", "50"},
		"view":      {"compact", "summary"},
	}
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://silo.local/reports?"+query.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}

	got := getConditionValues(r, "", auth.Credentials{})
	for _, key := range []string{"prefix", "delimiter", "max-keys"} {
		if want := []string{query.Get(key)}; !slices.Equal(got[key], want) {
			t.Errorf("%s condition = %q, want %q", key, got[key], want)
		}
		if !slices.Equal(r.Form[key], query[key]) {
			t.Errorf("request %s changed to %q", key, r.Form[key])
		}
	}
	if !slices.Equal(got["view"], query["view"]) {
		t.Errorf("unrelated query values = %q", got["view"])
	}
}

func TestGetConditionValuesScalarHeaders(t *testing.T) {
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPut, "http://silo.local/reports/daily.csv", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header = http.Header{
		xhttp.AmzCopySource:                {"/archive/a.csv", "/archive/b.csv"},
		xhttp.AmzMetadataDirective:         {"COPY", "REPLACE"},
		xhttp.AmzObjectLockMode:            {"governance", "COMPLIANCE"},
		xhttp.AmzObjectLockLegalHold:       {"On", "OFF"},
		xhttp.AmzObjectLockRetainUntilDate: {"2035-01-01T00:00:00Z", "2036-01-01T00:00:00Z"},
		"X-Amz-Meta-Team":                  {"storage", "reports"},
	}
	original := r.Header.Clone()

	got := getConditionValues(r, "", auth.Credentials{})
	for key, want := range map[string][]string{
		xhttp.AmzCopySource:             {"/archive/a.csv"},
		xhttp.AmzMetadataDirective:      {"COPY"},
		"Object-Lock-Mode":              {"GOVERNANCE"},
		"Object-Lock-Legal-Hold":        {"ON"},
		"Object-Lock-Retain-Until-Date": {"2035-01-01T00:00:00Z"},
		"X-Amz-Meta-Team":               {"storage", "reports"},
	} {
		if !slices.Equal(got[key], want) {
			t.Errorf("%s condition = %q, want %q", key, got[key], want)
		}
	}
	for key, want := range original {
		if !slices.Equal(r.Header[key], want) {
			t.Errorf("request header %s changed from %q to %q", key, want, r.Header[key])
		}
	}
}

func TestGetConditionValuesObjectLockCase(t *testing.T) {
	mode, err := condition.NewStringEqualsFunc("", condition.S3ObjectLockMode.ToKey(), "COMPLIANCE")
	if err != nil {
		t.Fatal(err)
	}
	hold, err := condition.NewStringEqualsFunc("", condition.S3ObjectLockLegalHold.ToKey(), "OFF")
	if err != nil {
		t.Fatal(err)
	}

	got := condValuesForRequest(t, "http://silo.local/reports/daily.csv", map[string]string{
		xhttp.AmzObjectLockMode:            "Compliance",
		xhttp.AmzObjectLockRetainUntilDate: "2035-01-01T00:00:00Z",
		xhttp.AmzObjectLockLegalHold:       "off",
	})
	if !condition.NewFunctions(mode, hold).Evaluate(got) {
		t.Errorf("expected COMPLIANCE and OFF, got mode %q and legal hold %q", got["Object-Lock-Mode"], got["Object-Lock-Legal-Hold"])
	}
}

func TestGetConditionValuesObjectLockFormFields(t *testing.T) {
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://silo.local/reports", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "multipart/form-data")
	r.Header.Set(xhttp.AmzObjectLockMode, "COMPLIANCE")
	r.Header.Set(xhttp.AmzObjectLockLegalHold, "OFF")
	form := http.Header{
		xhttp.AmzObjectLockMode:            {"Governance"},
		xhttp.AmzObjectLockLegalHold:       {"on"},
		xhttp.AmzObjectLockRetainUntilDate: {"2035-02-01T12:00:00.123Z"},
	}
	got := getRequestConditionValues(r, "", auth.Credentials{}, "", nil, form)
	absent := getRequestConditionValues(r, "", auth.Credentials{}, "", nil, http.Header{})
	for key, want := range map[string]string{
		"Object-Lock-Mode":              "GOVERNANCE",
		"Object-Lock-Legal-Hold":        "ON",
		"Object-Lock-Retain-Until-Date": form.Get(xhttp.AmzObjectLockRetainUntilDate),
	} {
		if !slices.Equal(got[key], []string{want}) {
			t.Errorf("%s = %q, want %q", key, got[key], want)
		}
		if _, ok := absent[key]; ok {
			t.Errorf("unexpected %s for a form without lock fields", key)
		}
	}
	if form.Get(xhttp.AmzObjectLockMode) != "Governance" || form.Get(xhttp.AmzObjectLockLegalHold) != "on" {
		t.Error("condition evaluation changed the signed form")
	}
}

func TestGetConditionValuesSSEFields(t *testing.T) {
	for _, tc := range []struct {
		name     string
		fromForm bool
		keyIDs   []string
		wantKey  string
	}{
		{"header key name", false, []string{"reports-key"}, "reports-key"},
		{"header key ARN", false, []string{"arn:aws:kms:reports-key"}, "reports-key"},
		{"first header field", false, []string{"reports-key", "archive-key"}, "reports-key"},
		{"literal prefix", false, []string{"ARN:AWS:KMS:reports-key"}, "ARN:AWS:KMS:reports-key"},
		{"signed form key", true, []string{"arn:aws:kms:archive-key"}, "archive-key"},
		{"signed form default", true, nil, ""},
		{"explicit empty field", true, []string{""}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := http.NewRequestWithContext(t.Context(), http.MethodPut, "http://silo.local/reports/daily.csv", nil)
			if err != nil {
				t.Fatal(err)
			}
			fields := r.Header
			if tc.fromForm {
				r.Method = http.MethodPost
				r.Header.Set("Content-Type", "multipart/form-data")
				fields = make(http.Header)
			}
			fields.Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionKMS)
			for _, value := range tc.keyIDs {
				fields.Add(xhttp.AmzServerSideEncryptionKmsID, value)
			}
			cred := auth.Credentials{AccessKey: "writer"}
			var values map[string][]string
			if tc.fromForm {
				values = getRequestConditionValues(r, "", cred, "", nil, fields)
			} else {
				values = getConditionValues(r, "", cred)
			}
			if got := resolvedConditionValues(values, condition.S3XAmzServerSideEncryption.Name()); !slices.Equal(got, []string{xhttp.AmzEncryptionKMS}) {
				t.Errorf("SSE algorithm condition = %q", got)
			}
			var want []string
			if len(tc.keyIDs) > 0 {
				want = tc.keyIDs[:1]
			}
			if got := resolvedConditionValues(values, condition.S3XAmzServerSideEncryptionAwsKmsKeyID.Name()); !slices.Equal(got, want) {
				t.Errorf("SSE key ID condition = %q, want %q", got, want)
			}
			if got, _, err := crypto.S3KMS.ParseHTTP(fields); err != nil || got != tc.wantKey {
				t.Errorf("SSE key = %q, %v; want %q", got, err, tc.wantKey)
			}
		})
	}

	// Non-KMS algorithms (including AES256 or absent SSE header) and raw HTTP
	// headers accompanying signed POST forms must never populate the KMS key ID
	// condition.
	for _, tc := range []struct {
		name     string
		fromForm bool
		algo     string
	}{
		{"put aes256 with kms key header", false, xhttp.AmzEncryptionAES},
		{"put no sse algo with kms key header", false, ""},
		{"put unsupported algo with kms key header", false, "aws:kms:dsse"},
		{"post aes256 form with kms key field and raw header", true, xhttp.AmzEncryptionAES},
		{"post no sse algo form with kms key field", true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := http.NewRequestWithContext(t.Context(), http.MethodPut, "http://silo.local/reports/daily.csv", nil)
			if err != nil {
				t.Fatal(err)
			}
			fields := r.Header
			if tc.fromForm {
				r.Method = http.MethodPost
				r.Header.Set("Content-Type", "multipart/form-data")
				r.Header.Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionKMS)
				r.Header.Set(xhttp.AmzServerSideEncryptionKmsID, "forged-header-key")
				fields = make(http.Header)
			}
			if tc.algo != "" {
				fields.Set(xhttp.AmzServerSideEncryption, tc.algo)
			}
			fields.Set(xhttp.AmzServerSideEncryptionKmsID, "spoofed-key")
			cred := auth.Credentials{AccessKey: "writer"}
			var values map[string][]string
			if tc.fromForm {
				values = getRequestConditionValues(r, "", cred, "", nil, fields)
			} else {
				values = getConditionValues(r, "", cred)
			}
			if got := resolvedConditionValues(values, condition.S3XAmzServerSideEncryptionAwsKmsKeyID.Name()); len(got) != 0 {
				t.Fatalf("unexpected KMS key ID condition values %q for algo %q", got, tc.algo)
			}
		})
	}

	t.Run("post form binds sse-c customer algorithm and ignores raw header", func(t *testing.T) {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://silo.local/reports", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "multipart/form-data")
		r.Header.Set(xhttp.AmzServerSideEncryptionCustomerAlgorithm, xhttp.AmzEncryptionAES)
		cred := auth.Credentials{AccessKey: "writer"}

		// Plaintext form must not inherit forged raw HTTP SSE-C algorithm header.
		plainVals := getRequestConditionValues(r, "", cred, "", nil, make(http.Header))
		if got := resolvedConditionValues(plainVals, condition.S3XAmzServerSideEncryptionCustomerAlgorithm.Name()); len(got) != 0 {
			t.Fatalf("forged raw header leaked SSE-C algorithm condition %q", got)
		}

		// Signed form with SSE-C algorithm field must populate the condition key.
		ssecForm := make(http.Header)
		ssecForm.Set(xhttp.AmzServerSideEncryptionCustomerAlgorithm, xhttp.AmzEncryptionAES)
		ssecVals := getRequestConditionValues(r, "", cred, "", nil, ssecForm)
		if got := resolvedConditionValues(ssecVals, condition.S3XAmzServerSideEncryptionCustomerAlgorithm.Name()); !slices.Equal(got, []string{xhttp.AmzEncryptionAES}) {
			t.Fatalf("form SSE-C algorithm condition = %q, want [%q]", got, xhttp.AmzEncryptionAES)
		}
	})
}

func TestParseBucketPolicyStrictRejectsAmbiguousWildcardResources(t *testing.T) {
	for _, field := range []string{"Resource", "NotResource"} {
		doc := `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":["*"]},"Action":["s3:GetObject"],"` + field + `":["?*"]}]}`
		if _, err := parseBucketPolicyStrictBytes([]byte(doc), "reports"); err == nil {
			t.Fatalf("expected strict bucket policy validation to reject ?* in %s", field)
		}
	}
}

func TestGetConditionValuesBuiltinGroups(t *testing.T) {
	f := newBatchAuthzFixture(t)
	const statements = `{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::batch-authz/*"],
		"Condition":{"ForAnyValue:StringEquals":{"aws:groups":"readers"}}},
		{"Effect":"Deny","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::batch-authz/*"],
		"Condition":{"StringEquals":{"aws:groups":"on-leave"}}}`
	user, sub := batchContextUser(t, f, "group-condition", statements)
	req := batchContextRead(f)
	r, err := http.NewRequest(http.MethodGet, "/"+req.bucket+"/"+req.object, nil)
	mustIAM(t, err)

	checkGroups := func(cred auth.Credentials, want ...string) {
		t.Helper()
		p := batchJobPrincipal{
			accessKey: cred.AccessKey, parentUser: cred.ParentUser,
			temp: cred.IsTemp(), service: cred.IsServiceAccount(),
			claims: cred.Claims, groups: cred.Groups,
		}
		for source, values := range map[string]map[string][]string{
			"request": getConditionValues(r, "", cred),
			"batch":   p.conditionValues(req),
		} {
			if got, ok := values["groups"]; ok != (len(want) > 0) || !slices.Equal(got, want) {
				t.Errorf("%s groups for %s = %v (present %v), want %v", source, cred.AccessKey, got, ok, want)
			}
		}
	}
	checkRead := func(want bool) {
		t.Helper()
		allowed := f.sys.isAllowedLocally(policy.Args{
			AccountName: user.AccessKey, Action: req.action, BucketName: req.bucket, ObjectName: req.object,
			ConditionValues: getConditionValues(r, "", user),
		})
		if allowed != want {
			t.Errorf("request allowed = %v, want %v", allowed, want)
		}
		if err := sub.authorize(f.ctx, req); (want && err != nil) || (!want && !isBatchJobAuthzError(err)) {
			t.Errorf("batch authorization returned %v, want allowed = %v", err, want)
		}
	}

	members := []string{user.AccessKey}
	checkGroups(user)
	checkRead(false)
	_, err = f.sys.AddUsersToGroup(f.ctx, "readers", members)
	mustIAM(t, err)
	checkRead(true)
	_, err = f.sys.SetGroupStatus(f.ctx, "readers", false)
	mustIAM(t, err)
	checkGroups(user)
	checkRead(false)
	_, err = f.sys.SetGroupStatus(f.ctx, "readers", true)
	mustIAM(t, err)
	checkGroups(user, "readers")
	checkRead(true)

	_, err = f.sys.AddUsersToGroup(f.ctx, "on-leave", members)
	mustIAM(t, err)
	checkGroups(user, "on-leave", "readers")
	checkRead(false)

	service := auth.Credentials{
		AccessKey: "service", ParentUser: user.AccessKey,
		Claims: map[string]any{iamPolicyClaimNameSA(): inheritedPolicyType},
	}
	temp := auth.Credentials{
		AccessKey: "session", ParentUser: user.AccessKey,
		SessionToken: "session", Expiration: UTCNow().Add(time.Hour),
	}
	checkGroups(service, "on-leave", "readers")
	checkGroups(temp, "on-leave", "readers")

	// The disabled group must not be the first value for policy variables.
	// Policy mapping separately denies access while a group is disabled.
	_, err = f.sys.SetGroupStatus(f.ctx, "on-leave", false)
	mustIAM(t, err)
	checkGroups(user, "readers")
	checkGroups(service, "readers")
	checkRead(false)
	_, err = f.sys.SetGroupStatus(f.ctx, "on-leave", true)
	mustIAM(t, err)
	checkGroups(user, "on-leave", "readers")
	checkRead(false)

	temp.Groups = []string{"team-z", "team-a"}
	checkGroups(temp, "team-z", "team-a")
	temp.Claims = map[string]any{"groups": "single"}
	checkGroups(temp, "single")
	temp.Claims["groups"] = []any{"second", "first"}
	checkGroups(temp, "second", "first")
	temp.Claims = map[string]any{"ldapgroups": "directory"}
	checkGroups(temp, "directory")

	_, err = f.sys.RemoveUsersFromGroup(f.ctx, "on-leave", members)
	mustIAM(t, err)
	checkGroups(service, "readers")
	checkRead(true)
	_, err = f.sys.RemoveUsersFromGroup(f.ctx, "readers", members)
	mustIAM(t, err)
	checkGroups(user)
	checkRead(false)
}

func TestPolicyConditionGroupsLocalUsers(t *testing.T) {
	backend := newIAMObjectStore(nil, MinIOUsersSysType)
	sys := &IAMSys{store: &IAMStoreSys{IAMStorageAPI: backend}}
	// The membership index alone does not establish a local identity.
	root := globalActiveCred.AccessKey
	for _, cred := range []auth.Credentials{
		{AccessKey: root, SecretKey: "root-secret"},
		{AccessKey: "local", SecretKey: "local-secret"},
		{AccessKey: "disabled", SecretKey: "disabled-secret", Status: auth.AccountOff},
		{
			AccessKey: "service", SecretKey: "service-secret", ParentUser: "local",
			Claims: map[string]any{iamPolicyClaimNameSA(): inheritedPolicyType},
		},
	} {
		backend.iamUsersMap[cred.AccessKey] = newUserIdentity(cred)
	}
	backend.iamGroupsMap["staff"] = newGroupInfo([]string{root, "local", "disabled", "service", "virtual"})
	backend.buildUserGroupMemberships()

	if got := sys.policyConditionGroups("local"); !slices.Equal(got, []string{"staff"}) {
		t.Fatalf("local groups = %v, want [staff]", got)
	}
	for _, name := range []string{"", root, "disabled", "service", "virtual"} {
		if got := sys.policyConditionGroups(name); len(got) != 0 {
			t.Errorf("unexpected local groups for %q: %v", name, got)
		}
	}
	backend.usersSysType = LDAPUsersSysType
	if got := sys.policyConditionGroups("local"); len(got) != 0 {
		t.Errorf("unexpected local groups in LDAP mode: %v", got)
	}
	for _, unready := range []*IAMSys{nil, NewIAMSys()} {
		if got := unready.policyConditionGroups("local"); len(got) != 0 {
			t.Errorf("unexpected groups before initialization: %v", got)
		}
	}
}

func TestGetConditionValuesVersionIDPresence(t *testing.T) {
	nullVersionID, err := condition.NewNullFunc(condition.S3VersionID.ToKey(), true)
	if err != nil {
		t.Fatal(err)
	}

	withoutVersionID := condValuesForRequest(t, "http://minio.local/bkt/obj", nil)
	if _, ok := withoutVersionID["versionid"]; ok {
		t.Fatalf("an absent versionId was exposed to policy evaluation as %v", withoutVersionID["versionid"])
	}
	if !condition.NewFunctions(nullVersionID).Evaluate(withoutVersionID) {
		t.Fatal("Null s3:versionid=true did not match a request without versionId")
	}

	const versionID = "7f4b6b5f-bf25-4e98-95df-90cba8070dd8"
	withVersionID := condValuesForRequest(t,
		"http://minio.local/bkt/obj?"+url.Values{xhttp.VersionID: {versionID}}.Encode(), nil)
	if got := withVersionID["versionid"]; !slices.Equal(got, []string{versionID}) {
		t.Fatalf("expected versionId %q, got %v", versionID, got)
	}
	if condition.NewFunctions(nullVersionID).Evaluate(withVersionID) {
		t.Fatal("Null s3:versionid=true matched a request with versionId")
	}

	// The object layer trims the version before acting on it; the condition value
	// must be the same effective string, or a padded ?versionId=V%20 would let a
	// StringEquals/Deny on s3:versionid see a different value than the one deleted.
	paddedVersion := condValuesForRequest(t,
		"http://minio.local/bkt/obj?"+url.Values{xhttp.VersionID: {versionID + " "}}.Encode(), nil)
	if got := paddedVersion["versionid"]; !slices.Equal(got, []string{versionID}) {
		t.Fatalf("a padded versionId was not trimmed to the effective value: got %v", got)
	}

	// A whitespace-only versionId names no version once trimmed, exactly as the
	// object layer treats it, so the key must be absent and Null:true must match.
	blankVersion := condValuesForRequest(t,
		"http://minio.local/bkt/obj?"+url.Values{xhttp.VersionID: {"   "}}.Encode(), nil)
	if _, ok := blankVersion["versionid"]; ok {
		t.Fatalf("a whitespace-only versionId was exposed to policy evaluation as %v", blankVersion["versionid"])
	}
	if !condition.NewFunctions(nullVersionID).Evaluate(blankVersion) {
		t.Fatal("Null s3:versionid=true did not match a request whose versionId was only whitespace")
	}
}

func TestCopySourceVersionConditions(t *testing.T) {
	const version = "7f4b6b5f-bf25-4e98-95df-90cba8070dd8"
	source := "/bkt/source?" + url.Values{xhttp.VersionID: {version + " "}}.Encode()
	r := httptest.NewRequest(http.MethodPut, "/bkt/copied", nil)
	r.Header.Set(xhttp.AmzCopySource, source)

	// The header is a policy field in its own right. A request without a
	// copy handler has no corresponding source version.
	values := getConditionValues(r, "", auth.AnonymousCredentials)
	if got := values[xhttp.AmzCopySource]; !slices.Equal(got, []string{source}) {
		t.Errorf("copy source header = %q, want %q", got, source)
	}
	if got, ok := values["versionid"]; ok {
		t.Errorf("unexpected versionid outside a copy: %q", got)
	}

	path, vid := parseCopySource(r)
	if path != "/bkt/source" || vid != version {
		t.Fatalf("copy source = %q version %q, want /bkt/source version %q", path, vid, version)
	}
	ctx, copyReq := withCopySourceVersion(t.Context(), r, vid)
	for _, req := range []*http.Request{copyReq, copyReq.Clone(ctx)} {
		got := buildAuthConditionValues(ctx, req, policy.PutObjectAction, "", "", auth.AnonymousCredentials, "", nil)["versionid"]
		if !slices.Equal(got, []string{version}) {
			t.Errorf("copy versionid = %q, want %q", got, version)
		}
	}

	copyReq.URL.RawQuery = url.Values{xhttp.VersionID: {nullVersionID}}.Encode()
	copyReq.Form = copyReq.URL.Query()
	if got := getConditionValues(copyReq, "", auth.AnonymousCredentials)["versionid"]; !slices.Equal(got, []string{nullVersionID}) {
		t.Errorf("explicit destination versionid = %q, want %q", got, nullVersionID)
	}
}

func TestGetConditionValuesVersionIDCanonical(t *testing.T) {
	const version = "7f4b6b5f-bf25-4e98-95df-90cba8070dd8"
	const target = "http://minio.local/bkt/obj"
	// An explicit object target takes precedence over a request-level version.
	r, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Form = url.Values{xhttp.VersionID: {"8cde5204-d3f4-4db5-80d8-ebe0f9be39e8"}}
	ctx := withObjectConditions(t.Context(), r)
	p := batchJobPrincipal{accessKey: "user"}

	for _, tc := range []struct {
		name, input, want string
	}{
		{"canonical", version, version},
		{"uppercase", strings.ToUpper(version), version},
		{"compact", strings.ReplaceAll(version, "-", ""), version},
		{"braces", "{" + version + "}", version},
		{"urn", "urn:uuid:" + version, version},
		{"zero UUID", "00000000-0000-0000-0000-000000000000", nullVersionID},
		{"null", nullVersionID, nullVersionID},
		{"unparsed", "not-a-uuid", "not-a-uuid"},
		{"absent", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := func(source string, values map[string][]string) {
				t.Helper()
				got, ok := values["versionid"]
				if tc.want == "" {
					if ok {
						t.Errorf("%s: expected absent versionid, got %q", source, got)
					}
					return
				}
				if !slices.Equal(got, []string{tc.want}) {
					t.Errorf("%s: versionid = %q, want [%q]", source, got, tc.want)
				}
			}
			query := url.Values{xhttp.VersionID: {tc.input}}.Encode()
			check("query", condValuesForRequest(t, target+"?"+query, nil))
			req := httptest.NewRequest(http.MethodPut, target, nil)
			req.Header.Set(xhttp.AmzCopySource, "/bkt/source?"+query)
			_, vid := parseCopySource(req)
			_, req = withCopySourceVersion(t.Context(), req, vid)
			check("copy source", getConditionValues(req, "", auth.Credentials{}))
			check("object", buildAuthConditionValues(t.Context(), r, deleteObjectAction(tc.input), tc.input, "", auth.Credentials{}, "", nil))
			check("shared", buildAuthConditionValues(ctx, r, deleteObjectAction(tc.input), tc.input, "", auth.Credentials{}, "", nil))
			check("retention", buildAuthConditionValues(ctx, r, policy.GetObjectRetentionAction, tc.input, "", auth.Credentials{}, "", nil))
			check("legal hold", buildAuthConditionValues(ctx, r, policy.GetObjectLegalHoldAction, tc.input, "", auth.Credentials{}, "", nil))
			check("write retention", buildAuthConditionValues(ctx, r, policy.PutObjectRetentionAction, tc.input, "", auth.Credentials{}, "", nil))
			check("write legal hold", buildAuthConditionValues(ctx, r, policy.PutObjectLegalHoldAction, tc.input, "", auth.Credentials{}, "", nil))
			check("batch", p.conditionValues(batchAuthzRequest{versionID: tc.input}))
		})
	}
}

func TestMultipartPostAuthConditions(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/bucket", nil)
	r.Header.Set(xhttp.ContentType, "multipart/form-data; boundary=test")
	r.Header.Set(xhttp.AmzSignatureV2, "signature")
	form := http.Header{xhttp.AmzSignatureV2: {"signature"}}
	unsigned := newPostUploadConditions(r, auth.Credentials{}, form)
	for name, values := range map[string]map[string][]string{
		"anonymous": getConditionValues(r, "", auth.Credentials{}),
		"no form":   getConditionValues(r, "", auth.Credentials{AccessKey: "user"}),
		"no signer": unsigned.forPostUpload(nil),
	} {
		for _, key := range []string{"authType", "signatureversion"} {
			if got := values[key]; !slices.Equal(got, []string{""}) {
				t.Errorf("%s: %s = %q, want a single empty value", name, key, got)
			}
		}
	}
}

func TestPostUploadAuthConditions(t *testing.T) {
	signer := auth.Credentials{AccessKey: "uploader"}
	query := url.Values{xhttp.AmzCredential: {"test"}, xhttp.AmzDate: {UTCNow().Format(iso8601Format)}}
	for _, tc := range []struct {
		name    string
		form    http.Header
		version string
	}{
		{"V2", http.Header{xhttp.AmzSignatureV2: {"signature"}}, signV2Algorithm},
		{"V4", http.Header{xhttp.AmzSignature: {"signature"}}, signV4Algorithm},
		{"V2 precedence", http.Header{xhttp.AmzSignatureV2: {"signature"}, xhttp.AmzSignature: {"signature"}}, signV2Algorithm},
	} {
		for _, transport := range []struct {
			name, authorization, query, payload string
		}{
			{"plain", "", "", ""},
			{"header", signV4Algorithm + " test", "", unsignedPayload},
			{"query", "", query.Encode(), unsignedPayload},
			{"streaming header", "", "", streamingContentSHA256},
		} {
			t.Run(tc.name+"/"+transport.name, func(t *testing.T) {
				r := httptest.NewRequest(http.MethodPost, "/bucket", nil)
				r.Header.Set(xhttp.ContentType, "multipart/form-data; boundary=test")
				if transport.authorization != "" {
					r.Header.Set(xhttp.Authorization, transport.authorization)
				}
				if transport.payload != "" {
					r.Header.Set(xhttp.AmzContentSha256, transport.payload)
				}
				r.URL.RawQuery = transport.query

				conditions := newPostUploadConditions(r, signer, tc.form)
				values := conditions.forPostUpload(nil)
				for key, want := range map[string][]string{
					"authType":                              {"POST"},
					"signatureversion":                      {tc.version},
					"signatureAge":                          nil,
					strings.ToLower(xhttp.AmzContentSha256): nil,
				} {
					if got := resolvedConditionValues(values, key); !slices.Equal(got, want) {
						t.Errorf("%s = %q, want %q", key, got, want)
					}
				}
			})
		}
	}
}

func TestPostUploadConditionValues(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.Header.Set(xhttp.AmzObjectTagging, "source=header")
	r.Header.Set(xhttp.AmzStorageClass, "STANDARD")
	r.Form = url.Values{xhttp.AmzStorageClass: {"REDUCED_REDUNDANCY"}}
	form := make(http.Header)
	form.Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
	conditions := newPostUploadConditions(r, auth.Credentials{}, form)

	// Reuse one request across destinations, as the handler does.
	for _, tc := range []struct {
		name     string
		metadata map[string]string
		keys     []string
		team     []string
		class    []string
	}{
		{"no fields", nil, nil, nil, nil},
		{
			"tag and class",
			map[string]string{xhttp.AmzObjectTagging: "team=blue", xhttp.AmzStorageClass: "STANDARD"},
			[]string{"team"},
			[]string{"blue"},
			[]string{"STANDARD"},
		},
		{"other tag", map[string]string{xhttp.AmzObjectTagging: "project=reports"}, []string{"project"}, nil, nil},
		{"empty class", map[string]string{xhttp.AmzStorageClass: ""}, nil, nil, []string{""}},
	} {
		values := conditions.forPostUpload(tc.metadata)
		for key, want := range map[string][]string{
			condition.RequestObjectTagKeys.Name():       tc.keys,
			"RequestObjectTag/team":                     tc.team,
			"RequestObjectTag/source":                   nil,
			condition.S3XAmzStorageClass.Name():         tc.class,
			condition.S3XAmzServerSideEncryption.Name(): {xhttp.AmzEncryptionAES},
		} {
			if got := resolvedConditionValues(values, key); !slices.Equal(got, want) {
				t.Errorf("%s: %s = %q, want %q", tc.name, key, got, want)
			}
		}
	}
}

func TestGetConditionValuesUsesEffectiveRequestTags(t *testing.T) {
	rawURL := "http://minio.local/bkt/obj?" + url.Values{
		strings.ToLower(xhttp.AmzObjectTagging): {"security=public&virus=true"},
	}.Encode()

	// Generic operations such as CopyObject must not gain RequestObjectTag
	// values from a query parameter they do not consume.
	withoutEffectiveTags := condValuesForRequest(t, rawURL, nil)
	if len(withoutEffectiveTags["RequestObjectTag/security"]) != 0 || len(withoutEffectiveTags["RequestObjectTagKeys"]) != 0 {
		t.Fatalf("query tags leaked into a generic operation: %v", withoutEffectiveTags)
	}

	effectiveTags := "security=public&virus=true"
	withEffectiveTags := condValuesForRequestWithTags(t, rawURL, nil, "", &effectiveTags)
	if !slices.Equal(withEffectiveTags["RequestObjectTag/security"], []string{"public"}) {
		t.Fatalf("effective request tag missing: %v", withEffectiveTags)
	}
	if !slices.Contains(withEffectiveTags["RequestObjectTagKeys"], "security") ||
		!slices.Contains(withEffectiveTags["RequestObjectTagKeys"], "virus") {
		t.Fatalf("effective request tag keys missing: %v", withEffectiveTags["RequestObjectTagKeys"])
	}

	security, err := condition.NewStringEqualsFunc("", condition.NewKey(condition.RequestObjectTag, "security"), "public")
	if err != nil {
		t.Fatal(err)
	}
	allowedKeys, err := condition.NewStringLikeFunc("ForAllValues", condition.RequestObjectTagKeys.ToKey(), "security", "virus")
	if err != nil {
		t.Fatal(err)
	}
	conditions := condition.NewFunctions(security, allowedKeys)
	if conditions.Evaluate(withoutEffectiveTags) {
		t.Fatal("query upload satisfied request-tag policy without effective tags")
	}
	if !conditions.Evaluate(withEffectiveTags) {
		t.Fatal("effective query tags did not satisfy request-tag policy")
	}
}

func TestBucketPolicySSEConditionUsesHeader(t *testing.T) {
	fn, err := condition.NewStringEqualsFunc("", condition.S3XAmzServerSideEncryption.ToKey(), "aws:kms")
	if err != nil {
		t.Fatal(err)
	}
	conditions := condition.NewFunctions(fn)
	if conditions.Evaluate(condValuesForRequest(t,
		"http://minio.local/bkt/obj?x-amz-server-side-encryption=aws%3Akms", nil)) {
		t.Error("query parameter satisfied a condition on the SSE request header")
	}
	if !conditions.Evaluate(condValuesForRequest(t, "http://minio.local/bkt/obj",
		map[string]string{xhttp.AmzServerSideEncryption: "aws:kms"})) {
		t.Error("SSE request header did not satisfy its condition")
	}
}

// The end to end shape of the bypass: an IpAddress condition restricting a
// bucket to an internal range, against a request from outside it.
func TestBucketPolicySourceIPCannotBeForged(t *testing.T) {
	_, cidr, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	fn, err := condition.NewIPAddressFunc(condition.AWSSourceIP.ToKey(), cidr)
	if err != nil {
		t.Fatal(err)
	}
	bp := policy.BucketPolicy{
		Version: policy.DefaultVersion,
		Statements: []policy.BPStatement{{
			Effect:     policy.Allow,
			Principal:  policy.NewPrincipal("*"),
			Actions:    policy.NewActionSet(policy.GetObjectAction),
			Resources:  policy.NewResourceSet(policy.NewResource("bkt/*")),
			Conditions: condition.NewFunctions(fn),
		}},
	}
	allowed := func(rawURL string, header map[string]string) bool {
		return bp.IsAllowed(policy.BucketPolicyArgs{
			Action:          policy.GetObjectAction,
			BucketName:      "bkt",
			ObjectName:      "obj",
			ConditionValues: condValuesForRequest(t, rawURL, header),
		})
	}

	if allowed("http://minio.local/bkt/obj", nil) {
		t.Fatal("baseline: an address outside 10.0.0.0/8 must not satisfy the condition")
	}
	if allowed("http://minio.local/bkt/obj?SourceIp=10.1.2.3", nil) {
		t.Error("a query parameter forged aws:SourceIp")
	}
	if allowed("http://minio.local/bkt/obj", map[string]string{"Sourceip": "10.1.2.3"}) {
		t.Error("a header forged aws:SourceIp")
	}
}

// The trust policy has to reach the decision, not merely the resolver. This
// drives a forged X-Forwarded-For all the way through getConditionValues into a
// real IpAddress evaluation under each mode. Everything else about the trust
// modes is tested where the logic lives; this is the only test that would notice
// if the resolver were correct but the policy engine were reading something else.
func TestBucketPolicySourceIPForgeryAcrossTrustModes(t *testing.T) {
	_, cidr, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	fn, err := condition.NewIPAddressFunc(condition.AWSSourceIP.ToKey(), cidr)
	if err != nil {
		t.Fatal(err)
	}
	bp := policy.BucketPolicy{
		Version: policy.DefaultVersion,
		Statements: []policy.BPStatement{{
			Effect:     policy.Allow,
			Principal:  policy.NewPrincipal("*"),
			Actions:    policy.NewActionSet(policy.GetObjectAction),
			Resources:  policy.NewResourceSet(policy.NewResource("bkt/*")),
			Conditions: condition.NewFunctions(fn),
		}},
	}

	// An address inside the permitted range, asserted by a client that is not.
	const forgedClaim = "10.1.2.3"
	const outsider = "203.0.113.5:12345"
	const proxy = "192.0.2.7:9000"

	tests := []struct {
		name    string
		proxies string
		peer    string
		allowed bool
	}{{
		// Documented, and the reason the allow-list exists.
		name:    "default mode believes the claim",
		peer:    outsider,
		allowed: true,
	}, {
		name:    "trusting nobody ignores the claim",
		proxies: handlers.TrustNoProxies,
		peer:    outsider,
		allowed: false,
	}, {
		name:    "allow-list ignores an unlisted peer's claim",
		proxies: "192.0.2.7",
		peer:    outsider,
		allowed: false,
	}, {
		// The allow-list must not break the deployment it exists to serve.
		name:    "allow-list still honors its own proxy",
		proxies: "192.0.2.7",
		peer:    proxy,
		allowed: true,
	}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Cleanup(func() {
				os.Unsetenv(handlers.EnvTrustedProxies)
				if err := handlers.ConfigureSourceIPTrust(); err != nil {
					t.Fatalf("restoring the default policy: %v", err)
				}
			})
			if tt.proxies == "" {
				os.Unsetenv(handlers.EnvTrustedProxies)
			} else {
				t.Setenv(handlers.EnvTrustedProxies, tt.proxies)
			}
			if err := handlers.ConfigureSourceIPTrust(); err != nil {
				t.Fatalf("configuring %q: %v", tt.proxies, err)
			}

			r, err := http.NewRequest(http.MethodGet, "http://minio.local/bkt/obj", nil)
			if err != nil {
				t.Fatal(err)
			}
			r.RemoteAddr = tt.peer
			r.Header.Set("X-Forwarded-For", forgedClaim)
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}

			got := bp.IsAllowed(policy.BucketPolicyArgs{
				Action:          policy.GetObjectAction,
				BucketName:      "bkt",
				ObjectName:      "obj",
				ConditionValues: getConditionValues(r, "us-east-1", auth.Credentials{AccessKey: "lowpriv"}),
			})
			if got != tt.allowed {
				t.Errorf("IsAllowed = %v, want %v (peer %s claiming %s)", got, tt.allowed, tt.peer, forgedClaim)
			}
		})
	}
}

// aws:SourceIp must be whatever the hardened resolver decided and nothing else.
// The resolver is where the forwarded-header trust policy is enforced and where
// its three modes are tested (internal/handlers/proxy_test.go); this pins the
// join, so the condition value cannot drift onto some other derivation that the
// policy would not cover.
//
// It also records the default-mode contract: with no trust policy configured,
// each of the three forwarded headers still sets aws:SourceIp, and so an
// IpAddress condition is only as good as the network path to the API port.
// Enforcing such a condition against a client with direct access requires
// MINIO_API_TRUSTED_PROXIES. Note that _MINIO_API_XFF_HEADER=off does not
// achieve it: the loop below covers all three headers precisely because
// suppressing one of them only moves the answer to the next.
func TestGetConditionValuesSourceIPMatchesResolver(t *testing.T) {
	for _, header := range []map[string]string{
		nil,
		{"X-Forwarded-For": "10.1.2.3"},
		{"X-Real-IP": "10.1.2.3"},
		{"Forwarded": "for=10.1.2.3"},
		{"X-Forwarded-For": "10.1.2.3, 198.51.100.9"},
	} {
		r, err := http.NewRequest(http.MethodGet, "http://minio.local/bkt/obj", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.RemoteAddr = testCondRemoteILP
		for k, v := range header {
			r.Header.Set(k, v)
		}

		got := resolvedConditionValues(condValuesForRequest(t, "http://minio.local/bkt/obj", header), condition.AWSSourceIP.ToKey().Name())
		want := handlers.GetSourceIPRaw(r)
		if len(got) != 1 || got[0] != want {
			t.Errorf("headers %v: aws:SourceIp = %v, resolver returned %q", header, got, want)
		}
	}
}

// "Deny unless the connection is TLS" is the usual hardening statement, and
// aws:SecureTransport is computed from r.TLS.
func TestBucketPolicySecureTransportCannotBeForged(t *testing.T) {
	fn, err := condition.NewBoolFunc(condition.AWSSecureTransport.ToKey(), false)
	if err != nil {
		t.Fatal(err)
	}
	bp := policy.BucketPolicy{
		Version: policy.DefaultVersion,
		Statements: []policy.BPStatement{
			{
				Effect: policy.Allow, Principal: policy.NewPrincipal("*"),
				Actions:   policy.NewActionSet(policy.GetObjectAction),
				Resources: policy.NewResourceSet(policy.NewResource("bkt/*")),
			},
			{
				Effect: policy.Deny, Principal: policy.NewPrincipal("*"),
				Actions:    policy.NewActionSet(policy.GetObjectAction),
				Resources:  policy.NewResourceSet(policy.NewResource("bkt/*")),
				Conditions: condition.NewFunctions(fn),
			},
		},
	}
	allowed := func(rawURL string, header map[string]string) bool {
		return bp.IsAllowed(policy.BucketPolicyArgs{
			Action:          policy.GetObjectAction,
			BucketName:      "bkt",
			ObjectName:      "obj",
			ConditionValues: condValuesForRequest(t, rawURL, header),
		})
	}

	// r.TLS is nil throughout, so every one of these is a plaintext request.
	if allowed("http://minio.local/bkt/obj", nil) {
		t.Fatal("baseline: a plaintext request must be denied")
	}
	if allowed("http://minio.local/bkt/obj?SecureTransport=true", nil) {
		t.Error("a query parameter forged aws:SecureTransport")
	}
	if allowed("http://minio.local/bkt/obj", map[string]string{"Securetransport": "true"}) {
		t.Error("a header forged aws:SecureTransport")
	}
}

// Reserving the server's own keys must not stop the request from supplying the
// values that are client-derived by design.
func TestGetConditionValuesKeepsClientDerivedKeys(t *testing.T) {
	got := condValuesForRequest(t, "http://minio.local/bkt/obj?prefix=team%2F",
		map[string]string{
			xhttp.AmzObjectLockMode:       "GOVERNANCE",
			xhttp.AmzServerSideEncryption: "aws:kms",
			"X-Amz-Meta-Team":             "storage",
			xhttp.AmzObjectTagging:        "project=silo",
		})

	for _, tc := range []struct {
		key  string
		want string
	}{
		{"Object-Lock-Mode", "GOVERNANCE"},
		{xhttp.AmzServerSideEncryption, "aws:kms"},
		{"X-Amz-Meta-Team", "storage"},
		{"RequestObjectTag/project", "silo"},
		{"prefix", "team/"},
	} {
		if !slices.Contains(got[tc.key], tc.want) {
			t.Errorf("%s: expected %q, got %v", tc.key, tc.want, got[tc.key])
		}
	}
	if !slices.Contains(got["RequestObjectTagKeys"], "project") {
		t.Errorf("RequestObjectTagKeys: expected project, got %v", got["RequestObjectTagKeys"])
	}

	if len(got["ExistingObjectTag/project"]) != 0 {
		t.Errorf("request tags leaked into ExistingObjectTag: %v", got["ExistingObjectTag/project"])
	}
}

func TestGetConditionValuesSeparatesRequestAndExistingTags(t *testing.T) {
	got := condValuesForRequestWithExistingTags(t, "http://minio.local/bkt/obj",
		map[string]string{xhttp.AmzObjectTagging: "project=request&new=yes"},
		"project=stored&old=yes")

	for _, tc := range []struct {
		key  string
		want string
	}{
		{"RequestObjectTag/project", "request"},
		{"RequestObjectTag/new", "yes"},
		{"ExistingObjectTag/project", "stored"},
		{"ExistingObjectTag/old", "yes"},
	} {
		if !slices.Equal(got[tc.key], []string{tc.want}) {
			t.Errorf("%s: expected %q, got %v", tc.key, tc.want, got[tc.key])
		}
	}
	if len(got["ExistingObjectTag/new"]) != 0 || len(got["RequestObjectTag/old"]) != 0 {
		t.Errorf("tag sources crossed: request new=%v, existing old=%v",
			got["ExistingObjectTag/new"], got["RequestObjectTag/old"])
	}
}

func TestObjectTagConditionKeysAreLiteral(t *testing.T) {
	p := batchJobPrincipal{accessKey: "lowpriv"}
	for _, key := range []string{"team//stage", "team/./stage", "team/../stage", "team/stage/"} {
		header := map[string]string{xhttp.AmzObjectTagging: url.QueryEscape(key) + "=new"}
		stored := url.QueryEscape(key) + "=old"
		check := func(source string, values map[string][]string, prefix, want string) {
			t.Helper()
			name := prefix + "/" + key
			if got := values[name]; !slices.Equal(got, []string{want}) {
				t.Errorf("%s: %q = %v, want %q", source, name, got, want)
			}
			for k := range values {
				if strings.HasPrefix(k, prefix+"/") && k != name {
					t.Errorf("%s: unexpected condition %q for tag %q", source, k, key)
				}
			}
			if prefix == "RequestObjectTag" && !slices.Equal(values["RequestObjectTagKeys"], []string{key}) {
				t.Errorf("%s: RequestObjectTagKeys = %v, want %q", source, values["RequestObjectTagKeys"], key)
			}
		}

		values := condValuesForRequestWithExistingTags(t, "http://minio.local/bkt/obj", header, stored)
		check("HTTP", values, "RequestObjectTag", "new")
		check("HTTP", values, "ExistingObjectTag", "old")

		check("batch", p.conditionValues(batchAuthzRequest{tags: stored}), "ExistingObjectTag", "old")
		reqs := pullAuthzRequests("bkt", "obj", "", false, ObjectOptions{UserDefined: header}, false, false)
		if len(reqs) == 0 {
			t.Fatal("missing pull authorization requests")
		}
		for _, req := range reqs {
			check("pull", p.conditionValues(req), "RequestObjectTag", "new")
		}
	}
}

// Keys the server did not populate for this request are as forgeable as ones it
// did, so the reservation cannot depend on presence.
func TestGetConditionValuesRejectsAbsentInternalKeys(t *testing.T) {
	for _, key := range []string{
		"signatureAge",
		"groups",
		"DurationSeconds",
		"ExistingObjectTag/security",
		"RequestObjectTag/security",
		"RequestObjectTagKeys",
		"object-lock-mode",
		"object-lock-remaining-retention-days",
	} {
		t.Run(key, func(t *testing.T) {
			got := condValuesForRequest(t,
				"http://minio.local/bkt/obj?"+url.Values{key: {"ATTACKER"}}.Encode(), nil)
			if slices.Contains(got[key], "ATTACKER") {
				t.Errorf("?%s= was accepted into the condition values as %v", key, got[key])
			}
		})
	}
}

// s3:signatureAge is derived from the presigned X-Amz-Date, which the signature
// binds. A client header under the former scratch name must never supply it on
// any auth type, and a presign whose date is missing or malformed leaves the
// key absent (the verifier then rejects the request).
func TestGetConditionValuesOnlyAcceptsPresignedSignatureAge(t *testing.T) {
	const signatureAgeHeader = "x-amz-signature-age"
	signedDate := UTCNow().Add(-90 * time.Second)
	presignQuery := func(date string) string {
		q := url.Values{xhttp.AmzCredential: {"access/20260803/us-east-1/s3/aws4_request"}}
		if date != "" {
			q.Set(xhttp.AmzDate, date)
		}
		return "http://minio.local/bkt/obj?" + q.Encode()
	}

	for _, tc := range []struct {
		name    string
		target  string
		headers map[string]string
		want    bool
	}{
		{
			name:    "anonymous client header",
			target:  "http://minio.local/bkt/obj",
			headers: map[string]string{signatureAgeHeader: "1"},
		},
		{
			name:   "header-signed client header",
			target: "http://minio.local/bkt/obj",
			headers: map[string]string{
				xhttp.Authorization: signV4Algorithm + " attacker",
				signatureAgeHeader:  "1",
			},
		},
		{
			name:    "presigned client header without date",
			target:  presignQuery(""),
			headers: map[string]string{signatureAgeHeader: "250"},
		},
		{
			name:   "presigned malformed date",
			target: presignQuery("yesterday"),
		},
		{
			name:    "presigned signed date",
			target:  presignQuery(signedDate.Format(iso8601Format)),
			headers: map[string]string{signatureAgeHeader: "250"},
			want:    true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := condValuesForRequest(t, tc.target, tc.headers)
			v, ok := got["signatureAge"]
			if ok != tc.want {
				t.Fatalf("signatureAge presence: expected %v, got %v", tc.want, v)
			}
			if !tc.want {
				return
			}
			age, err := strconv.ParseInt(strings.Join(v, ""), 10, 64)
			if err != nil || age < (90*time.Second).Milliseconds() || age > (2*time.Minute).Milliseconds() {
				t.Fatalf("signatureAge = %v, want about 90s derived from X-Amz-Date rather than the client header", v)
			}
		})
	}
}

// The object-lock value is stored under the header spelling while the policy key
// that reads it is lower case. Reserving only one spelling lets the other be
// supplied and resolved in its place - which the policy package's exact-name
// lookup then prefers over the real one.
func TestGetConditionValuesObjectLockSpelling(t *testing.T) {
	got := condValuesForRequest(t,
		"http://minio.local/bkt/obj?object-lock-mode=COMPLIANCE",
		map[string]string{xhttp.AmzObjectLockMode: "GOVERNANCE"})

	if v, ok := got["object-lock-mode"]; ok {
		t.Errorf("the lower-case spelling was accepted: %v", v)
	}
	if !slices.Equal(got["Object-Lock-Mode"], []string{"GOVERNANCE"}) {
		t.Errorf("expected the header value to stand, got %v", got["Object-Lock-Mode"])
	}

	fn, err := condition.NewStringEqualsFunc("",
		condition.S3ObjectLockMode.ToKey(), "COMPLIANCE")
	if err != nil {
		t.Fatal(err)
	}
	if condition.NewFunctions(fn).Evaluate(got) {
		t.Error("a policy requiring COMPLIANCE was satisfied by a GOVERNANCE request")
	}
}

// Resource variables read the condition map directly, so a forgeable key is a
// forgeable resource path. ${ldap:user} and ${jwt:preferred_username} are the
// home-directory idiom for LDAP and OIDC deployments; the server derives them
// from the credential, and a request must not be able to answer them.
func TestBucketPolicyResourceVariableCannotBeForged(t *testing.T) {
	for _, tc := range []struct{ variable, param, value string }{
		{"${ldap:user}", "user", "alice"},
		{"${ldap:username}", "username", "alice"},
		{"${jwt:preferred_username}", "preferred_username", "alice"},
		{"${jwt:sub}", "sub", "alice"},
		{"${aws:username}", "username", "alice"},
	} {
		t.Run(tc.variable, func(t *testing.T) {
			bp := policy.BucketPolicy{Version: policy.DefaultVersion, Statements: []policy.BPStatement{{
				Effect:    policy.Allow,
				Principal: policy.NewPrincipal("*"),
				Actions:   policy.NewActionSet(policy.GetObjectAction),
				Resources: policy.NewResourceSet(policy.NewResource("bkt/" + tc.variable + "/*")),
			}}}
			args := policy.BucketPolicyArgs{
				Action: policy.GetObjectAction, BucketName: "bkt", ObjectName: tc.value + "/secret",
			}
			args.ConditionValues = condValuesForRequest(t,
				"http://minio.local/bkt/"+tc.value+"/secret?"+
					url.Values{tc.param: {tc.value}}.Encode(), nil)
			if bp.IsAllowed(args) {
				t.Errorf("?%s=%s expanded %s and granted the prefix", tc.param, tc.value, tc.variable)
			}
		})
	}
}
