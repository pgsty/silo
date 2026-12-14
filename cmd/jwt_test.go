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
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	jwtgo "github.com/golang-jwt/jwt/v4"
	"github.com/minio/minio/internal/auth"
	xjwt "github.com/minio/minio/internal/jwt"
	"github.com/pgsty/silo-pkg/v3/policy"
)

func getTokenString(accessKey, secretKey string) (string, error) {
	claims := xjwt.NewMapClaims()
	claims.SetExpiry(UTCNow().Add(defaultJWTExpiry))
	claims.SetAccessKey(accessKey)
	token := jwtgo.NewWithClaims(jwtgo.SigningMethodHS512, claims)
	return token.SignedString([]byte(secretKey))
}

// Tests web request authenticator.
func TestWebRequestAuthenticate(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	obj, fsDir, err := prepareFS(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(fsDir)
	if err = newTestConfig(globalMinioDefaultRegion, obj); err != nil {
		t.Fatal(err)
	}

	creds := globalActiveCred
	token, err := getTokenString(creds.AccessKey, creds.SecretKey)
	if err != nil {
		t.Fatalf("unable get token %s", err)
	}
	testCases := []struct {
		req         *http.Request
		expectedErr error
	}{
		// Set valid authorization header.
		{
			req: &http.Request{
				Header: http.Header{
					"Authorization": []string{token},
				},
			},
			expectedErr: nil,
		},
		// No authorization header.
		{
			req: &http.Request{
				Header: http.Header{},
			},
			expectedErr: errNoAuthToken,
		},
		// Invalid authorization token.
		{
			req: &http.Request{
				Header: http.Header{
					"Authorization": []string{"invalid-token"},
				},
			},
			expectedErr: errAuthentication,
		},
	}

	for i, testCase := range testCases {
		_, _, _, gotErr := metricsRequestAuthenticate(testCase.req)
		if testCase.expectedErr != gotErr {
			t.Errorf("Test %d, expected err %s, got %s", i+1, testCase.expectedErr, gotErr)
		}
	}
}

func TestAuthenticationDuringIAMStartup(t *testing.T) {
	ctx, source, obj := prepareIAMRevisionFixture(t)
	user := iamAdminUser(ctx, t, source, "startup-user", "")

	// Use the same backend with a fresh IAM store, before its first load.
	sys := NewIAMSys()
	sys.initStore(obj, nil)
	globalIAMSys = sys
	defer func() { globalIAMSys = source }()

	check := func(cred auth.Credentials, wantOwner bool, wantCode APIErrorCode, wantErr error) {
		t.Helper()
		wantKey := cred.AccessKey
		if wantCode != ErrNone {
			wantKey = ""
		}
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
		got, owner, code := checkKeyValid(req, cred.AccessKey)
		if code != wantCode || owner != wantOwner || got.AccessKey != wantKey {
			t.Errorf("checkKeyValid: key=%q owner=%t code=%v, want %q %t %v", got.AccessKey, owner, code, wantKey, wantOwner, wantCode)
		}

		token, err := getTokenString(cred.AccessKey, cred.SecretKey)
		mustIAM(t, err)
		req.Header.Set("Authorization", "Bearer "+token)
		_, got, owner, err = metricsRequestAuthenticate(req)
		if err != wantErr || owner != wantOwner || got.AccessKey != wantKey {
			t.Errorf("metricsRequestAuthenticate: key=%q owner=%t err=%v, want %q %t %v", got.AccessKey, owner, err, wantKey, wantOwner, wantErr)
		}
	}

	check(user, false, ErrIAMNotInitialized, errAuthentication)
	check(globalActiveCred, true, ErrNone, nil)
	mustIAM(t, sys.Load(ctx, true))
	check(user, false, ErrNone, nil)
}

func TestMetricsAuthorization(t *testing.T) {
	ctx, sys, _ := prepareIAMRevisionFixture(t)
	// The user and its derived credentials share the same policy identity.
	p, err := policy.ParseConfig(strings.NewReader(`{"Version":"2012-10-17","Statement":[{
		"Effect":"Allow","Action":["admin:Prometheus"],
		"Condition":{"StringEquals":{"aws:username":"metrics-reader","aws:userid":"metrics-reader"}}
	}]}`))
	mustIAM(t, err)
	_, err = sys.SetPolicy(ctx, "read-metrics", *p)
	mustIAM(t, err)
	user := iamAdminUser(ctx, t, sys, "metrics-reader", "read-metrics")
	service, _, err := sys.NewServiceAccount(ctx, user.AccessKey, []string{"monitoring"}, newServiceAccountOpts{})
	mustIAM(t, err)
	temp, err := auth.GetNewCredentialsWithMetadata(map[string]any{
		parentClaim: user.AccessKey, expClaim: UTCNow().Add(defaultJWTExpiry).Unix(),
	}, globalActiveCred.SecretKey)
	mustIAM(t, err)
	temp.ParentUser = user.AccessKey
	_, err = sys.SetTempUser(ctx, temp.AccessKey, temp, "")
	mustIAM(t, err)
	limited := iamAdminServiceAccount(ctx, t, sys, globalActiveCred.AccessKey, "metrics-limited",
		`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:ServerInfo"]}]}`)

	handler := AuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, tc := range []struct {
		name   string
		cred   auth.Credentials
		issuer string
		want   int
	}{
		{"root", globalActiveCred, "prometheus", http.StatusNoContent},
		{"user", user, "prometheus", http.StatusNoContent},
		{"service account", service, "prometheus", http.StatusNoContent},
		{"temporary credentials", temp, "prometheus", http.StatusNoContent},
		{"restricted root service account", limited, "prometheus", http.StatusForbidden},
		{"missing issuer", user, "", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bearer := jwtgo.NewWithClaims(jwtgo.SigningMethodHS512, jwtgo.RegisteredClaims{
				Subject:   tc.cred.AccessKey,
				Issuer:    tc.issuer,
				ExpiresAt: jwtgo.NewNumericDate(UTCNow().Add(defaultJWTExpiry)),
			})
			token, err := bearer.SignedString([]byte(tc.cred.SecretKey))
			mustIAM(t, err)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			if tc.cred.IsTemp() && !tc.cred.IsServiceAccount() {
				req.Header.Set("X-Amz-Security-Token", tc.cred.SessionToken)
			}

			_, cred, _, err := metricsRequestAuthenticate(req)
			mustIAM(t, err)
			if cred.AccessKey != tc.cred.AccessKey || !slices.Equal(cred.Groups, tc.cred.Groups) {
				t.Error("metrics authentication changed the account or its groups")
			}
			if _, ok := cred.Claims[issClaim]; ok {
				t.Error("bearer issuer included in IAM claims")
			}

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Errorf("metrics status = %d, want %d", rec.Code, tc.want)
			}
		})
	}
}

func TestValidateStorageRequestToken(t *testing.T) {
	creds := globalActiveCred
	token, err := authenticateNode(creds.AccessKey, creds.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateStorageRequestToken(token); err != nil {
		t.Fatalf("valid node token: %v", err)
	}

	for _, tc := range []struct {
		name      string
		accessKey string
		subject   string
		wantErr   error
	}{
		{name: "access key only", accessKey: creds.AccessKey},
		{name: "missing access key", subject: creds.AccessKey, wantErr: errAuthentication},
		{name: "different access key", accessKey: "other", subject: creds.AccessKey, wantErr: errAuthentication},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := xjwt.NewStandardClaims()
			claims.SetExpiry(UTCNow().Add(defaultInterNodeJWTExpiry))
			claims.AccessKey = tc.accessKey
			claims.Subject = tc.subject
			token, err := jwtgo.NewWithClaims(jwtgo.SigningMethodHS512, claims).SignedString([]byte(creds.SecretKey))
			if err != nil {
				t.Fatal(err)
			}
			if got := validateStorageRequestToken(token); got != tc.wantErr {
				t.Errorf("validateStorageRequestToken() = %v, want %v", got, tc.wantErr)
			}
		})
	}
}

func BenchmarkParseJWTStandardClaims(b *testing.B) {
	ctx, cancel := context.WithCancel(b.Context())
	defer cancel()

	obj, fsDir, err := prepareFS(ctx)
	if err != nil {
		b.Fatal(err)
	}
	defer os.RemoveAll(fsDir)
	if err = newTestConfig(globalMinioDefaultRegion, obj); err != nil {
		b.Fatal(err)
	}

	creds := globalActiveCred
	token, err := authenticateNode(creds.AccessKey, creds.SecretKey)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			err = xjwt.ParseWithStandardClaims(token, xjwt.NewStandardClaims(), []byte(creds.SecretKey))
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkParseJWTMapClaims(b *testing.B) {
	ctx, cancel := context.WithCancel(b.Context())
	defer cancel()

	obj, fsDir, err := prepareFS(ctx)
	if err != nil {
		b.Fatal(err)
	}
	defer os.RemoveAll(fsDir)
	if err = newTestConfig(globalMinioDefaultRegion, obj); err != nil {
		b.Fatal(err)
	}

	creds := globalActiveCred
	token, err := authenticateNode(creds.AccessKey, creds.SecretKey)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			err = xjwt.ParseWithClaims(token, xjwt.NewMapClaims(), func(*xjwt.MapClaims) ([]byte, error) {
				return []byte(creds.SecretKey), nil
			})
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkAuthenticateNode(b *testing.B) {
	ctx, cancel := context.WithCancel(b.Context())
	defer cancel()

	obj, fsDir, err := prepareFS(ctx)
	if err != nil {
		b.Fatal(err)
	}
	defer os.RemoveAll(fsDir)
	if err = newTestConfig(globalMinioDefaultRegion, obj); err != nil {
		b.Fatal(err)
	}

	creds := globalActiveCred
	b.Run("uncached", func(b *testing.B) {
		fn := authenticateNode
		b.ResetTimer()
		b.ReportAllocs()
		for b.Loop() {
			fn(creds.AccessKey, creds.SecretKey)
		}
	})
	b.Run("cached", func(b *testing.B) {
		fn := newCachedAuthToken()
		b.ResetTimer()
		b.ReportAllocs()
		for b.Loop() {
			fn()
		}
	})
}
