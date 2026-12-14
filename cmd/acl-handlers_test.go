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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/minio/minio/internal/auth"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/mux"
)

func TestObjectACLAuthorization(t *testing.T) {
	ctx, _, obj := prepareIAMRevisionFixture(t)
	const bucket = "catalog"
	mustIAM(t, obj.MakeBucket(ctx, bucket, MakeBucketOptions{}))
	for key, tags := range map[string]string{
		"docs/guide":    "state=ready",
		"docs/notes":    "state=draft",
		"archive/guide": "state=ready",
	} {
		_, err := obj.PutObject(ctx, bucket, key, mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), ObjectOptions{
			UserDefined: map[string]string{xhttp.AmzObjectTagging: tags},
		})
		mustIAM(t, err)
	}

	const grants = `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":%q,"Resource":"arn:aws:s3:::catalog"},
		{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::catalog/docs/*",
		 "Condition":{"StringEquals":{"s3:ExistingObjectTag/state":"ready"}}},
		{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::catalog/public/*"}
	]}`
	reader := createTestPolicyUser(t, `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::catalog/*"}
	]}`)

	api := objectAPIHandlers{ObjectAPI: func() ObjectLayer { return obj }}
	for _, op := range []struct {
		method, action string
		handler        http.HandlerFunc
		headers        map[string]string
	}{
		{http.MethodGet, "s3:GetBucketPolicy", api.GetObjectACLHandler, nil},
		{http.MethodPut, "s3:PutBucketPolicy", api.PutObjectACLHandler, map[string]string{xhttp.AmzACL: "private"}},
	} {
		user := createTestPolicyUser(t, fmt.Sprintf(grants, op.action))
		for _, tc := range []struct {
			name, key string
			user      auth.Credentials
			status    int
			code      string
		}{
			{"matching tag", "docs/guide", user, http.StatusOK, ""},
			{"other tag", "docs/notes", user, http.StatusForbidden, "AccessDenied"},
			{"other prefix", "archive/guide", user, http.StatusForbidden, "AccessDenied"},
			{"missing outside grant", "archive/missing", user, http.StatusForbidden, "AccessDenied"},
			{"missing within grant", "public/missing", user, http.StatusNotFound, "NoSuchKey"},
			{"read only", "docs/guide", reader, http.StatusForbidden, "AccessDenied"},
		} {
			t.Run(op.method+"/"+tc.name, func(t *testing.T) {
				req, err := newTestSignedRequestV4(op.method, "/"+bucket+"/"+tc.key+"?acl", 0, nil, tc.user.AccessKey, tc.user.SecretKey, op.headers)
				mustIAM(t, err)
				mustIAM(t, req.ParseForm())
				req = mux.SetURLVars(req, map[string]string{"bucket": bucket, "object": tc.key})
				rec := httptest.NewRecorder()
				op.handler(rec, req)
				if rec.Code != tc.status {
					t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
				}
				if tc.code != "" {
					if got := apiErrorCode(t, rec); got != tc.code {
						t.Errorf("code = %q, want %q", got, tc.code)
					}
				} else if op.method == http.MethodGet && !strings.Contains(rec.Body.String(), "<Permission>FULL_CONTROL</Permission>") {
					t.Errorf("unexpected ACL: %s", rec.Body.String())
				}
			})
		}
	}
}
