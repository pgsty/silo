// Copyright (c) 2015-2021 MinIO, Inc.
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
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	minio "github.com/minio/minio-go/v7"
	xhttp "github.com/minio/minio/internal/http"
)

func TestParsePostPolicyForm(t *testing.T) {
	testCases := []struct {
		policy  string
		success bool
	}{
		// missing expiration, will fail.
		{
			policy:  `{"conditions":[["eq","$bucket","asdf"],["eq","$key","hello.txt"]],"conditions":[["eq","$success_action_status","201"],["eq","$Content-Type","plain/text"],["eq","$success_action_status","201"],["eq","$x-amz-algorithm","AWS4-HMAC-SHA256"],["eq","$x-amz-credential","Q3AM3UQ867SPQQA43P2F/20210315/us-east-1/s3/aws4_request"],["eq","$x-amz-date","20210315T091621Z"]]}`,
			success: false,
		},
		// invalid json.
		{
			policy:  `{"conditions":[["eq","$bucket","asdf"],["eq","$key","hello.txt"]],"conditions":[["eq","$success_action_status","201"],["eq","$Content-Type","plain/text"],["eq","$success_action_status","201"],["eq","$x-amz-algorithm","AWS4-HMAC-SHA256"],["eq","$x-amz-credential","Q3AM3UQ867SPQQA43P2F/20210315/us-east-1/s3/aws4_request"],["eq","$x-amz-date","20210315T091621Z"]]`,
			success: false,
		},
		// duplicate 'expiration' reject
		{
			policy: `{"expiration":"2021-03-22T09:16:21.310Z","expiration":"2021-03-22T09:16:21.310Z","conditions":[["eq","$bucket","evil"],["eq","$key","hello.txt"],["eq","$success_action_status","201"],["eq","$Content-Type","plain/text"],["eq","$success_action_status","201"],["eq","$x-amz-algorithm","AWS4-HMAC-SHA256"],["eq","$x-amz-credential","Q3AM3UQ867SPQQA43P2F/20210315/us-east-1/s3/aws4_request"],["eq","$x-amz-date","20210315T091621Z"]]}`,
		},
		// duplicate '$bucket' reject
		{
			policy:  `{"expiration":"2021-03-22T09:16:21.310Z","conditions":[["eq","$bucket","good"],["eq","$key","hello.txt"]],"conditions":[["eq","$bucket","evil"],["eq","$key","hello.txt"],["eq","$success_action_status","201"],["eq","$Content-Type","plain/text"],["eq","$success_action_status","201"],["eq","$x-amz-algorithm","AWS4-HMAC-SHA256"],["eq","$x-amz-credential","Q3AM3UQ867SPQQA43P2F/20210315/us-east-1/s3/aws4_request"],["eq","$x-amz-date","20210315T091621Z"]]}`,
			success: false,
		},
		// duplicate conditions, reject
		{
			policy:  `{"expiration":"2021-03-22T09:16:21.310Z","conditions":[["eq","$bucket","asdf"],["eq","$key","hello.txt"]],"conditions":[["eq","$success_action_status","201"],["eq","$Content-Type","plain/text"],["eq","$success_action_status","201"],["eq","$x-amz-algorithm","AWS4-HMAC-SHA256"],["eq","$x-amz-credential","Q3AM3UQ867SPQQA43P2F/20210315/us-east-1/s3/aws4_request"],["eq","$x-amz-date","20210315T091621Z"]]}`,
			success: false,
		},
		// no duplicates, shall be parsed properly.
		{
			policy:  `{"expiration":"2021-03-27T20:35:28.458Z","conditions":[["eq","$bucket","testbucket"],["eq","$key","wtf.txt"],["eq","$x-amz-date","20210320T203528Z"],["eq","$x-amz-algorithm","AWS4-HMAC-SHA256"],["eq","$x-amz-credential","Q3AM3UQ867SPQQA43P2F/20210320/us-east-1/s3/aws4_request"]]}`,
			success: true,
		},
	}

	for _, testCase := range testCases {
		t.Run("", func(t *testing.T) {
			_, err := parsePostPolicyForm(strings.NewReader(testCase.policy))
			if testCase.success && err != nil {
				t.Errorf("Expected success but failed with %s", err)
			}
			if !testCase.success && err == nil {
				t.Errorf("Expected failed but succeeded")
			}
		})
	}
}

func TestParsePostPolicyFormMixedCaseFields(t *testing.T) {
	const doc = `{"Expiration":"2030-01-01T00:00:00Z","CONDITIONS":[{"key":"Report.txt"}]}`
	policy, err := parsePostPolicyForm(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	conds := policy.Conditions.Policies
	if policy.Expiration.Year() != 2030 || len(conds) != 1 || conds[0].Key != "$key" || conds[0].Value != "Report.txt" {
		t.Fatalf("unexpected policy: %+v", policy)
	}
}

func TestSanitizePolicyFieldNames(t *testing.T) {
	const expiry = `"expiration":"2030-01-01T00:00:00Z"`
	for _, tc := range []struct {
		name, doc, wantErr string
	}{
		{"conditions", `{` + expiry + `,"Conditions":[],"conditions":[]}`, "multiple conditions"},
		{"unicode fold", `{` + expiry + `,"conditions":[],"condition\u017f":[]}`, "multiple conditions"},
		{"expiration", `{` + expiry + `,"EXPIRATION":"2030-01-01T00:00:00Z","conditions":[]}`, "multiple expiration"},
		{"unknown field", `{` + expiry + `,"conditions":[],"label":"daily"}`, `unknown field "label"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := sanitizePolicy(strings.NewReader(tc.doc))
			if r != nil || err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected no reader and error containing %q, got %v, %v", tc.wantErr, r, err)
			}
		})
	}
}

func TestParsePostPolicyFormEscapedConditionName(t *testing.T) {
	const doc = `{"expiration":"2030-01-01T00:00:00Z","conditions":[{"Label\"A\\B":"Report"}]}`
	policy, err := parsePostPolicyForm(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	conds := policy.Conditions.Policies
	if len(conds) != 1 || conds[0].Operator != policyCondEqual || conds[0].Key != `$label"a\b` || conds[0].Value != "Report" {
		t.Fatalf("unexpected conditions: %+v", conds)
	}
}

func TestSanitizePolicyEncodingError(t *testing.T) {
	// The decoded upper bound exceeds the finite range of float64.
	limit := strings.Repeat("9", 310)
	doc := `{"expiration":"2030-01-01T00:00:00Z","conditions":[["content-length-range",0,` + limit + `]]}`
	if reader, err := sanitizePolicy(strings.NewReader(doc)); err == nil || reader != nil {
		t.Fatalf("expected an error and no policy reader, got %v, %v", reader, err)
	}
}

type formValues struct {
	http.Header
}

func newFormValues() formValues {
	return formValues{make(http.Header)}
}

func (f formValues) Set(key, value string) formValues {
	f.Header.Set(key, value)
	return f
}

func (f formValues) Add(key, value string) formValues {
	f.Header.Add(key, value)
	return f
}

func (f formValues) Clone() formValues {
	return formValues{f.Header.Clone()}
}

// Test Post Policy parsing and checking conditions
func TestPostPolicyForm(t *testing.T) {
	pp := minio.NewPostPolicy()
	pp.SetBucket("testbucket")
	pp.SetContentType("image/jpeg")
	pp.SetUserMetadata("uuid", "14365123651274")
	pp.SetKeyStartsWith("user/user1/filename")
	pp.SetContentLengthRange(100, 999999) // not testable from this layer, condition is checked in the API handler.
	pp.SetSuccessStatusAction("201")
	pp.SetCondition("eq", "X-Amz-Credential", "KVGKMDUQ23TCZXTLTHLP/20160727/us-east-1/s3/aws4_request")
	pp.SetCondition("eq", "X-Amz-Algorithm", "AWS4-HMAC-SHA256")
	pp.SetCondition("eq", xhttp.AmzDate, "20160727T000000Z")

	defaultFormVals := newFormValues()
	defaultFormVals.Set("Bucket", "testbucket")
	defaultFormVals.Set("Content-Type", "image/jpeg")
	defaultFormVals.Set(xhttp.AmzMetaUUID, "14365123651274")
	defaultFormVals.Set("Key", "user/user1/filename/${filename}/myfile.txt")
	defaultFormVals.Set("X-Amz-Credential", "KVGKMDUQ23TCZXTLTHLP/20160727/us-east-1/s3/aws4_request")
	defaultFormVals.Set("X-Amz-Algorithm", "AWS4-HMAC-SHA256")
	defaultFormVals.Set(xhttp.AmzDate, "20160727T000000Z")
	defaultFormVals.Set("Success_action_status", "201")

	policyCondFailedErr := "Invalid according to Policy: Policy Condition failed"

	type testCase struct {
		name    string
		fv      formValues
		expired bool
		wantErr string
	}

	// Test case just contains fields we override from defaultFormVals.
	testCases := []testCase{
		{
			name:    "happy path no errors",
			fv:      defaultFormVals.Clone(),
			wantErr: "",
		},
		{
			name:    "expired policy document",
			fv:      defaultFormVals.Clone(),
			expired: true,
			wantErr: "Invalid according to Policy: Policy expired",
		},
		{
			name:    "different AMZ date",
			fv:      defaultFormVals.Clone().Set(xhttp.AmzDate, "2017T000000Z"),
			wantErr: policyCondFailedErr,
		},
		{
			name:    "incorrect date",
			fv:      defaultFormVals.Clone().Set(xhttp.AmzDate, "incorrect"),
			wantErr: policyCondFailedErr,
		},
		{
			name:    "key which doesn't start with user/user1/filename",
			fv:      defaultFormVals.Clone().Set("Key", "myfile.txt"),
			wantErr: policyCondFailedErr,
		},
		{
			name:    "incorrect key name",
			fv:      defaultFormVals.Clone().Set("Key", "incorrect"),
			wantErr: policyCondFailedErr,
		},
		{
			name:    "incorrect bucket name",
			fv:      defaultFormVals.Clone().Set("Bucket", "incorrect"),
			wantErr: policyCondFailedErr,
		},
		{
			name:    "incorrect ContentType",
			fv:      defaultFormVals.Clone().Set(xhttp.ContentType, "incorrect"),
			wantErr: policyCondFailedErr,
		},
		{
			name:    "incorrect X-Amz-Algorithm",
			fv:      defaultFormVals.Clone().Set(xhttp.AmzAlgorithm, "incorrect"),
			wantErr: policyCondFailedErr,
		},
		{
			name:    "incorrect X-Amz-Credential",
			fv:      defaultFormVals.Clone().Set(xhttp.AmzCredential, "incorrect"),
			wantErr: policyCondFailedErr,
		},
		{
			name:    "incorrect metadata uuid",
			fv:      defaultFormVals.Clone().Set(xhttp.AmzMetaUUID, "151274"),
			wantErr: "Invalid according to Policy: Policy Condition failed: [eq, $x-amz-meta-uuid, 14365123651274]",
		},
		{
			name:    "unknown key XAmzMetaName is error as it does not appear in policy",
			fv:      defaultFormVals.Clone().Set(xhttp.AmzMetaName, "my-name"),
			wantErr: `Each form field that you specify in a form must appear in the list of policy conditions. "X-Amz-Meta-Name" not specified in the policy.`,
		},
		{
			name:    "unknown key XAmzChecksumAlgo is error as it does not appear in policy",
			fv:      defaultFormVals.Clone().Set(http.CanonicalHeaderKey(xhttp.AmzChecksumAlgo), "algo-val"),
			wantErr: `Each form field that you specify in a form must appear in the list of policy conditions. "X-Amz-Checksum-Algorithm" not specified in the policy.`,
		},
		{
			name:    "unknown key XAmzChecksumCRC32 is error as it does not appear in policy",
			fv:      defaultFormVals.Clone().Set(http.CanonicalHeaderKey(xhttp.AmzChecksumCRC32), "crc32-val"),
			wantErr: `Each form field that you specify in a form must appear in the list of policy conditions. "X-Amz-Checksum-Crc32" not specified in the policy.`,
		},
		{
			name:    "unknown key XAmzChecksumCRC32C is error as it does not appear in policy",
			fv:      defaultFormVals.Clone().Set(http.CanonicalHeaderKey(xhttp.AmzChecksumCRC32C), "crc32c-val"),
			wantErr: `Each form field that you specify in a form must appear in the list of policy conditions. "X-Amz-Checksum-Crc32c" not specified in the policy.`,
		},
		{
			name:    "unknown key XAmzChecksumSHA1 is error as it does not appear in policy",
			fv:      defaultFormVals.Clone().Set(http.CanonicalHeaderKey(xhttp.AmzChecksumSHA1), "sha1-val"),
			wantErr: `Each form field that you specify in a form must appear in the list of policy conditions. "X-Amz-Checksum-Sha1" not specified in the policy.`,
		},
		{
			name:    "unknown key XAmzChecksumSHA256 is error as it does not appear in policy",
			fv:      defaultFormVals.Clone().Set(http.CanonicalHeaderKey(xhttp.AmzChecksumSHA256), "sha256-val"),
			wantErr: `Each form field that you specify in a form must appear in the list of policy conditions. "X-Amz-Checksum-Sha256" not specified in the policy.`,
		},
		{
			name:    "unknown key XAmzChecksumMode is error as it does not appear in policy",
			fv:      defaultFormVals.Clone().Set(http.CanonicalHeaderKey(xhttp.AmzChecksumMode), "mode-val"),
			wantErr: `Each form field that you specify in a form must appear in the list of policy conditions. "X-Amz-Checksum-Mode" not specified in the policy.`,
		},
		{
			name:    "unknown key Content-Encoding is error as it does not appear in policy",
			fv:      defaultFormVals.Clone().Set(http.CanonicalHeaderKey(xhttp.ContentEncoding), "encoding-val"),
			wantErr: `Each form field that you specify in a form must appear in the list of policy conditions. "Content-Encoding" not specified in the policy.`,
		},
		{
			name:    "many bucket values",
			fv:      defaultFormVals.Clone().Add("Bucket", "anotherbucket"),
			wantErr: "Invalid according to Policy: Policy Condition failed: [eq, $bucket, testbucket]. FormValues have multiple values: [testbucket, anotherbucket]",
		},
		{
			name: "XAmzSignature does not have to appear in policy",
			fv:   defaultFormVals.Clone().Set(xhttp.AmzSignature, "my-signature"),
		},
		{
			name: "XIgnoreFoo does not have to appear in policy",
			fv:   defaultFormVals.Clone().Set("X-Ignore-Foo", "my-foo-value"),
		},
		{
			name: "File does not have to appear in policy",
			fv:   defaultFormVals.Clone().Set("File", "file-value"),
		},
		{
			name: "Signature does not have to appear in policy",
			fv:   defaultFormVals.Clone().Set(xhttp.AmzSignatureV2, "signature-value"),
		},
		{
			name: "AWSAccessKeyID does not have to appear in policy",
			fv:   defaultFormVals.Clone().Set(xhttp.AmzAccessKeyID, "access").Set(xhttp.AmzSignatureV2, "signature-value"),
		},
		{
			name: "any form value starting with X-Amz-Server-Side-Encryption- does not have to appear in policy",
			fv: defaultFormVals.Clone().
				Set(xhttp.AmzServerSideEncryptionKmsContext, "context-val").
				Set(xhttp.AmzServerSideEncryptionCustomerAlgorithm, "algo-val"),
		},
	}

	// Run tests
	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			if tt.expired {
				// Expired already.
				pp.SetExpires(UTCNow().AddDate(0, 0, -10))
			} else {
				// Expires in 10 days.
				pp.SetExpires(UTCNow().AddDate(0, 0, 10))
			}

			tt.fv.Set("Policy", base64.StdEncoding.EncodeToString([]byte(pp.String())))

			policyBytes, err := base64.StdEncoding.DecodeString(base64.StdEncoding.EncodeToString([]byte(pp.String())))
			if err != nil {
				t.Fatal(err)
			}

			postPolicyForm, err := parsePostPolicyForm(bytes.NewReader(policyBytes))
			if err != nil {
				t.Fatal(err)
			}

			errStr := ""
			err = checkPostPolicy(tt.fv.Header, postPolicyForm, nil)
			if err != nil {
				errStr = err.Error()
			}
			if errStr != tt.wantErr {
				t.Errorf("test: '%s', want error: '%s', got error: '%s'", tt.name, tt.wantErr, errStr)
			}
		})
	}
}

func TestPostPolicyFanOutConditions(t *testing.T) {
	const (
		optIn  = `["starts-with","$` + postPolicyFanOutList + `",""]`
		prefix = `["starts-with","$key","reports/"]`
		exact  = `{"key":"reports/day.txt"}`
	)
	form := newFormValues().Set("Key", "reports/day.txt")
	for _, tc := range []struct {
		name, conditions, destination string
		wantErr                       bool
	}{
		{"exact match", exact + "," + optIn, "reports/day.txt", false},
		{"prefix match", prefix + "," + optIn, "reports/week.txt", false},
		{"all key conditions apply", prefix + "," + exact + "," + optIn, "reports/week.txt", true},
		{"different prefix", prefix + "," + optIn, "summary.txt", true},
		{"missing list condition", prefix, "reports/day.txt", true},
		{"missing key condition", optIn, "reports/day.txt", true},
		{"restricted list value", prefix + `,["eq","$` + postPolicyFanOutList + `",""]`, "reports/day.txt", true},
		{"restricted list prefix", prefix + `,["starts-with","$` + postPolicyFanOutList + `","{"]`, "reports/day.txt", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := `{"expiration":"` + UTCNow().AddDate(0, 0, 1).Format(iso8601TimeFormat) + `","conditions":[` + tc.conditions + `]}`
			policy, err := parsePostPolicyForm(strings.NewReader(doc))
			if err != nil {
				t.Fatal(err)
			}
			entries := []minio.PutObjectFanOutEntry{{Key: tc.destination}}
			if err := checkPostPolicy(form.Header, policy, entries); (err != nil) != tc.wantErr {
				t.Fatalf("checkPostPolicy() error = %v, want error %v", err, tc.wantErr)
			}
		})
	}
}

func TestPostPolicyFormFieldConditions(t *testing.T) {
	const (
		digest   = `{"Content-MD5":"1B2M2Y8AsgTpgAmY7PhCfg=="}`
		metadata = `["eq","$X-Minio-Meta-Appid","reports"]`
		language = `["starts-with","$Content-Language","en-"]`
	)
	for _, tc := range []struct {
		name, conditions string
		form             formValues
		wantErr          bool
	}{
		{"matching digest", digest, newFormValues().Set(xhttp.ContentMD5, "1B2M2Y8AsgTpgAmY7PhCfg=="), false},
		{"missing digest", digest, newFormValues(), true},
		{"different digest", digest, newFormValues().Set(xhttp.ContentMD5, "XUFAKrxLKna5cZ2REBfFkg=="), true},
		{"matching metadata", metadata, newFormValues().Set("X-Minio-Meta-Appid", "reports"), false},
		{"different metadata", metadata, newFormValues().Set("X-Minio-Meta-Appid", "photos"), true},
		{"matching prefix", language, newFormValues().Set(xhttp.ContentLanguage, "en-GB"), false},
		{"different prefix", language, newFormValues().Set(xhttp.ContentLanguage, "fr-FR"), true},
		{"both conditions apply", language + `,{"Content-Language":"en-US"}`, newFormValues().Set(xhttp.ContentLanguage, "en-GB"), true},
		{"empty prefix", `["starts-with","$Content-Language",""]`, newFormValues(), false},
		{"explicit condition on optional field", `{"X-Ignore-Note":"draft"}`, newFormValues().Set("X-Ignore-Note", "final"), true},
		{"prefix unsupported", `["starts-with","$bucket","test"]`, newFormValues().Set("Bucket", "testbucket"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := `{"expiration":"` + UTCNow().AddDate(0, 0, 1).Format(iso8601TimeFormat) + `","conditions":[` + tc.conditions + `]}`
			policy, err := parsePostPolicyForm(strings.NewReader(doc))
			if err != nil {
				t.Fatal(err)
			}
			if err := checkPostPolicy(tc.form.Header, policy, nil); (err != nil) != tc.wantErr {
				t.Fatalf("checkPostPolicy() error = %v, want error %v", err, tc.wantErr)
			}
		})
	}
}
