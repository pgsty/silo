// Copyright (c) 2015-2022 MinIO, Inc.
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

package openid

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jwtgo "github.com/golang-jwt/jwt/v4"
	"github.com/minio/minio/internal/arn"
	"github.com/minio/minio/internal/config"
	jwtm "github.com/minio/minio/internal/jwt"
	xnet "github.com/pgsty/silo-pkg/v3/net"
)

func TestUpdateClaimsExpiry(t *testing.T) {
	testCases := []struct {
		exp             any
		dsecs           string
		expectedFailure bool
	}{
		{"", "", true},
		{nil, "", true},
		{nil, "900", true},
		{"0", "", true},
		{json.Number("0"), "900", true},
		{"-1", "", true},
		{"-1", "0", true},
		{"-1", "900", true},
		{"1574812326", "900", false},
		{1574812326, "900", false},
		{int64(1574812326), "900", false},
		{int(1574812326), "900", false},
		{uint(1574812326), "900", false},
		{uint64(1574812326), "900", false},
		{json.Number("1574812326"), "900", false},
		{1574812326.000, "900", false},
		{time.Duration(3) * time.Minute, "900", false},
	}

	for _, testCase := range testCases {
		t.Run("", func(t *testing.T) {
			claims := map[string]any{}
			claims["exp"] = testCase.exp
			err := updateClaimsExpiry(testCase.dsecs, claims)
			if err != nil && !testCase.expectedFailure {
				t.Errorf("Expected success, got failure %s", err)
			}
			if err == nil && testCase.expectedFailure {
				t.Error("Expected failure, got success")
			}
		})
	}
}

// Providers can publish keys for other clients that we do not support.
func TestJWTIgnoresUnsupportedKeys(t *testing.T) {
	const (
		clientID = "client-id"
		keyID    = "rsa-kid"
	)

	for _, tc := range []struct {
		name string
		key  *JWKS
	}{
		{"key type", &JWKS{Kty: "AKP", Kid: "unsupported", Alg: "ML-DSA-65"}},
		{"EC curve", &JWKS{Kty: "EC", Kid: "unsupported", Crv: "secp256k1", X: "AA", Y: "AA"}},
		{"OKP curve", &JWKS{Kty: "OKP", Kid: "unsupported", Crv: "X25519", X: "AA"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			privateKey := mustGenerateRSAKey(t)
			var set JWKS
			if err := json.Unmarshal(mustMarshalRSAJWKS(t, keyID, &privateKey.PublicKey), &set); err != nil {
				t.Fatal(err)
			}
			set.Keys = append([]*JWKS{tc.key}, set.Keys...)
			body, err := json.Marshal(set)
			if err != nil {
				t.Fatal(err)
			}
			server, _ := initCountingJWKSServer(body)
			defer server.Close()

			cfg := newTestOpenIDConfig(t, server.URL, clientID, "unused-secret")
			if err := cfg.PopulatePublicKey(DummyRoleARN); err != nil {
				t.Fatal(err)
			}
			if cfg.pubKeys.get(DummyRoleARN, "unsupported") != nil {
				t.Fatal("unsupported key was cached")
			}

			token := mustSignRS256Token(t, privateKey, keyID, clientID, "user", testIssuer)
			if err := cfg.Validate(t.Context(), DummyRoleARN, token, "", "", map[string]any{}); err != nil {
				t.Fatalf("expected the supported key to verify the token, got: %v", err)
			}
		})
	}
}

func initJWKSServer() *httptest.Server {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const jsonkey = `{"keys":
       [
         {"kty":"RSA",
          "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
          "e":"AQAB",
          "alg":"RS256",
          "kid":"2011-04-29"}
       ]
     }`
		w.Write([]byte(jsonkey))
	}))
	return server
}

func mustGenerateRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	return privateKey
}

func mustMarshalRSAJWKS(t *testing.T, kid string, publicKey *rsa.PublicKey) []byte {
	t.Helper()

	jwks := map[string]any{
		"keys": []map[string]string{
			{
				"kty": "RSA",
				"kid": kid,
				"alg": "RS256",
				"n":   base64.RawURLEncoding.EncodeToString(publicKey.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(publicKey.E)).Bytes()),
			},
		},
	}

	body, err := json.Marshal(jwks)
	if err != nil {
		t.Fatal(err)
	}

	return body
}

func initCountingJWKSServer(body []byte) (*httptest.Server, *atomic.Int32) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	return server, &hits
}

const testIssuer = "https://idp.example/staff"

func newTestOpenIDConfig(t *testing.T, serverURL, clientID, clientSecret string) Config {
	t.Helper()

	u, err := xnet.ParseHTTPURL(serverURL)
	if err != nil {
		t.Fatal(err)
	}

	provider := providerCfg{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		DiscoveryDoc: DiscoveryDoc{Issuer: testIssuer},
	}
	provider.JWKS.URL = u

	return Config{
		Enabled: true,
		pubKeys: newPublicKeys(),
		arnProviderCfgsMap: map[arn.ARN]*providerCfg{
			DummyRoleARN: &provider,
		},
		ProviderCfgs: map[string]*providerCfg{
			"1": &provider,
		},
		closeRespFn: func(rc io.ReadCloser) {
			rc.Close()
		},
	}
}

func mustSignRS256Token(t *testing.T, privateKey *rsa.PrivateKey, kid, audience, subject string, issuer any) string {
	t.Helper()

	claims := jwtgo.MapClaims{
		"aud": audience,
		"exp": time.Now().Add(time.Hour).Unix(),
		"sub": subject,
	}
	if issuer != nil {
		claims["iss"] = issuer
	}
	token := jwtgo.NewWithClaims(jwtgo.SigningMethodRS256, claims)
	token.Header["kid"] = kid

	tokenString, err := token.SignedString(privateKey)
	if err != nil {
		t.Fatal(err)
	}

	return tokenString
}

func TestJWTRejectsHMACType(t *testing.T) {
	server := initJWKSServer()
	defer server.Close()

	jwt := &jwtgo.Token{
		Method: jwtgo.SigningMethodHS256,
		Claims: jwtgo.StandardClaims{
			Issuer:    testIssuer,
			ExpiresAt: 253428928061,
			Audience:  "76b95ae5-33ef-4283-97b7-d2a85dc2d8f4",
		},
		Header: map[string]any{
			"typ": "JWT",
			"alg": jwtgo.SigningMethodHS256.Alg(),
			"kid": "76b95ae5-33ef-4283-97b7-d2a85dc2d8f4",
		},
	}

	token, err := jwt.SignedString([]byte("WNGvKVyyNmXq0TraSvjaDN9CtpFgx35IXtGEffMCPR0"))
	if err != nil {
		t.Fatal(err)
	}

	u1, err := xnet.ParseHTTPURL(server.URL)
	if err != nil {
		t.Fatal(err)
	}

	provider := providerCfg{
		DiscoveryDoc: DiscoveryDoc{Issuer: testIssuer},
		ClientID:     "76b95ae5-33ef-4283-97b7-d2a85dc2d8f4",
		ClientSecret: "WNGvKVyyNmXq0TraSvjaDN9CtpFgx35IXtGEffMCPR0",
	}
	provider.JWKS.URL = u1
	cfg := Config{
		Enabled: true,
		pubKeys: newPublicKeys(),
		arnProviderCfgsMap: map[arn.ARN]*providerCfg{
			DummyRoleARN: &provider,
		},
		ProviderCfgs: map[string]*providerCfg{
			"1": &provider,
		},
		closeRespFn: func(rc io.ReadCloser) {
			rc.Close()
		},
	}

	if err = cfg.PopulatePublicKey(DummyRoleARN); err != nil {
		t.Fatal(err)
	}
	if cfg.pubKeys.get(DummyRoleARN, provider.ClientID) != nil {
		t.Fatal("client secret must not be used as a JWT verification key")
	}

	var claims jwtgo.MapClaims
	if err = cfg.Validate(t.Context(), DummyRoleARN, token, "", "", claims); err == nil {
		t.Fatal("expected HS256 ID token to be rejected")
	}
}

func TestJWTAcceptsRS256(t *testing.T) {
	const (
		clientID = "client-id"
		keyID    = "rsa-kid"
		subject  = "direct-rs256-user"
	)

	privateKey := mustGenerateRSAKey(t)
	server, hits := initCountingJWKSServer(mustMarshalRSAJWKS(t, keyID, &privateKey.PublicKey))
	defer server.Close()

	cfg := newTestOpenIDConfig(t, server.URL, clientID, "unused-secret")
	if err := cfg.PopulatePublicKey(DummyRoleARN); err != nil {
		t.Fatal(err)
	}

	token := mustSignRS256Token(t, privateKey, keyID, clientID, subject, testIssuer)
	claims := map[string]any{}
	if err := cfg.Validate(t.Context(), DummyRoleARN, token, "", "", claims); err != nil {
		t.Fatalf("expected RS256 ID token to be accepted, got: %v", err)
	}
	if got := claims["sub"]; got != subject {
		t.Fatalf("expected sub claim %q, got %v", subject, got)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected only the initial JWKS fetch, got %d requests", hits.Load())
	}
}

func TestJWTExpiry(t *testing.T) {
	t.Setenv(config.EnvMinioStsDuration, "")
	const kid = "current"
	key := mustGenerateRSAKey(t)
	cfg := newTestOpenIDConfig(t, "https://idp.example/keys", "app", "")
	cfg.pubKeys.replace(DummyRoleARN, map[string]crypto.PublicKey{kid: &key.PublicKey})

	validExp := time.Now().Add(time.Hour).Unix()
	for _, tc := range []struct {
		name    string
		exp     any
		wantErr error
	}{
		{"missing", nil, ErrTokenExpired},
		{"zero", 0, ErrTokenExpired},
		{"valid", validExp, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := jwtgo.MapClaims{"iss": testIssuer, "aud": "app", "sub": "user"}
			if tc.exp != nil {
				claims["exp"] = tc.exp
			}
			token := jwtgo.NewWithClaims(jwtgo.SigningMethodRS256, claims)
			token.Header["kid"] = kid
			signed, err := token.SignedString(key)
			if err != nil {
				t.Fatal(err)
			}

			for _, dsecs := range []string{"", "900"} {
				// An expiry from a previous validation cannot supply a missing claim.
				out := map[string]any{"exp": validExp}
				earliest := time.Now().Add(15 * time.Minute).Unix()
				err := cfg.Validate(t.Context(), DummyRoleARN, signed, "", dsecs, out)
				if err != tc.wantErr {
					t.Fatalf("duration %q: got %v, want %v", dsecs, err, tc.wantErr)
				}
				if err != nil {
					continue
				}
				if dsecs == "" {
					if out["exp"] != float64(validExp) {
						t.Errorf("expected original expiry, got %v", out["exp"])
					}
				} else if got, ok := out["exp"].(int64); !ok || got < earliest || got > time.Now().Add(15*time.Minute).Unix() {
					t.Errorf("expected 15 minute session, got expiry %v", out["exp"])
				}
			}
		})
	}
}

func TestJWTClientID(t *testing.T) {
	const kid = "current"
	key := mustGenerateRSAKey(t)
	for _, tc := range []struct {
		name     string
		clientID string
		aud      any
		azp      any
		wantErr  string
	}{
		{"single audience", "app", "app", nil, ""},
		{"multiple audiences", "app", []string{"service", "app"}, nil, ""},
		{"ignore non-string entries", "app", []any{nil, 1, "app"}, nil, ""},
		{"literal comma", "app,east", "app,east", nil, ""},
		{"audience case", "app", "App", nil, azpClaim},
		{"audience comma", "app", "app,east", nil, azpClaim},
		{"audience space", "app", "app ", nil, azpClaim},
		{"array element", "app", []string{"service", "app,east"}, nil, azpClaim},
		{"authorized party", "app", "service", "app", ""},
		{"authorized party array", "app", "service", []string{"other", "app"}, ""},
		{"authorized party comma", "app", "service", "app,east", azpClaim},
		{"authorized party space", "app", "service", []string{" app"}, azpClaim},
		{"missing audience", "app", nil, "app", audClaim},
		{"invalid audience type", "app", true, "app", audClaim},
		{"empty ID", "", "", nil, azpClaim},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newTestOpenIDConfig(t, "https://idp.example/keys", tc.clientID, "")
			cfg.pubKeys.replace(DummyRoleARN, map[string]crypto.PublicKey{kid: &key.PublicKey})
			claims := jwtgo.MapClaims{
				"iss": testIssuer,
				"sub": "user",
				"exp": time.Now().Add(time.Hour).Unix(),
			}
			if tc.aud != nil {
				claims[audClaim] = tc.aud
			}
			if tc.azp != nil {
				claims[azpClaim] = tc.azp
			}
			token := jwtgo.NewWithClaims(jwtgo.SigningMethodRS256, claims)
			token.Header["kid"] = kid
			signed, err := token.SignedString(key)
			if err != nil {
				t.Fatal(err)
			}

			err = cfg.Validate(t.Context(), DummyRoleARN, signed, "", "", map[string]any{})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), "`"+tc.wantErr+"`") {
					t.Fatalf("expected %s claim error, got %v", tc.wantErr, err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestJWTSizeLimit(t *testing.T) {
	const (
		limit = 64 * 1024
		kid   = "rsa-kid"
	)
	key := mustGenerateRSAKey(t)
	server, hits := initCountingJWKSServer(mustMarshalRSAJWKS(t, kid, &key.PublicKey))
	defer server.Close()
	cfg := newTestOpenIDConfig(t, server.URL, "client", "")
	if err := cfg.PopulatePublicKey(DummyRoleARN); err != nil {
		t.Fatal(err)
	}

	sign := func(n int) string {
		t.Helper()
		token := jwtgo.NewWithClaims(jwtgo.SigningMethodRS256, jwtgo.MapClaims{
			"iss":    testIssuer,
			"aud":    "client",
			"sub":    "user",
			"exp":    time.Now().Add(time.Hour).Unix(),
			"groups": []string{strings.Repeat("g", n)},
		})
		token.Header["kid"] = kid
		signed, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}

	// Fill the remaining encoded space with complete base64 groups.
	n := base64.RawURLEncoding.DecodedLen(limit - len(sign(0)))
	atLimit, overLimit := sign(n), sign(n+1)
	if len(atLimit) != limit || len(overLimit) != limit+1 {
		t.Fatalf("unexpected signed token sizes: %d and %d", len(atLimit), len(overLimit))
	}
	claims := map[string]any{}
	if err := cfg.Validate(t.Context(), DummyRoleARN, atLimit, "", "", claims); err != nil {
		t.Fatalf("valid token at the size limit: %v", err)
	}
	if claims["sub"] != "user" {
		t.Error("missing subject at the size limit")
	}

	claims = map[string]any{"iss": "original"}
	err := cfg.Validate(t.Context(), DummyRoleARN, overLimit, "", "", claims)
	if err == nil || !strings.Contains(err.Error(), "65536 bytes") {
		t.Fatalf("expected a token size error, got %v", err)
	}
	if len(claims) != 1 || claims["iss"] != "original" {
		t.Error("oversized token changed the caller's claims")
	}
	if got := hits.Load(); got != 1 {
		t.Errorf("expected only the initial JWKS fetch, got %d requests", got)
	}
}

func TestJWTRetryRefreshesPublicKey(t *testing.T) {
	const (
		clientID = "client-id"
		keyID    = "rotated-rsa-kid"
		subject  = "retry-rs256-user"
	)

	privateKey := mustGenerateRSAKey(t)
	server, hits := initCountingJWKSServer(mustMarshalRSAJWKS(t, keyID, &privateKey.PublicKey))
	defer server.Close()

	cfg := newTestOpenIDConfig(t, server.URL, clientID, "unused-secret")
	previous := mustGenerateRSAKey(t)
	initial := mustMarshalRSAJWKS(t, "previous", &previous.PublicKey)
	if err := cfg.pubKeys.parseAndReplace(DummyRoleARN, bytes.NewReader(initial)); err != nil {
		t.Fatal(err)
	}

	token := mustSignRS256Token(t, privateKey, keyID, clientID, subject, testIssuer)
	claims := map[string]any{}
	clone := cfg.Clone()
	if err := clone.Validate(t.Context(), DummyRoleARN, token, "", "", claims); err != nil {
		t.Fatalf("expected retry path to refresh JWKS and accept the token, got: %v", err)
	}
	if got := claims["sub"]; got != subject {
		t.Fatalf("expected sub claim %q, got %v", subject, got)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected one JWKS refresh during retry, got %d requests", hits.Load())
	}
	if cfg.pubKeys.get(DummyRoleARN, "previous") != nil {
		t.Fatal("refresh through clone retained a key absent from the new set")
	}
	if !privateKey.PublicKey.Equal(cfg.pubKeys.get(DummyRoleARN, keyID)) {
		t.Fatal("expected the refreshed key in the shared cache")
	}
}

func TestJWTRefreshSkipsParseAndClaimErrors(t *testing.T) {
	const kid = "current"
	key := mustGenerateRSAKey(t)
	server, hits := initCountingJWKSServer(mustMarshalRSAJWKS(t, kid, &key.PublicKey))
	defer server.Close()
	cfg := newTestOpenIDConfig(t, server.URL, "client", "")
	if err := cfg.PopulatePublicKey(DummyRoleARN); err != nil {
		t.Fatal(err)
	}

	token := jwtgo.NewWithClaims(jwtgo.SigningMethodRS256, jwtgo.MapClaims{
		"iss": testIssuer,
		"aud": "client",
		"sub": "user",
		"exp": time.Now().Add(-time.Hour).Unix(),
	})
	token.Header["kid"] = kid
	expired, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}

	if err := cfg.Validate(t.Context(), DummyRoleARN, "invalid", "", "", map[string]any{}); !errors.Is(err, jwtgo.ErrTokenMalformed) {
		t.Fatalf("expected a parsing error, got %v", err)
	}
	if err := cfg.Validate(t.Context(), DummyRoleARN, expired, "", "", map[string]any{}); !errors.Is(err, jwtgo.ErrTokenExpired) {
		t.Fatalf("expected an expiry error, got %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected only the initial JWKS fetch, got %d requests", got)
	}
}

func TestJWTRefreshInterval(t *testing.T) {
	const kid = "current"
	oldKey, newKey := mustGenerateRSAKey(t), mustGenerateRSAKey(t)
	body := mustMarshalRSAJWKS(t, kid, &newKey.PublicKey)
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(body)
	}))
	defer server.Close()

	cfg := newTestOpenIDConfig(t, server.URL, "client", "")
	cfg.pubKeys.replace(DummyRoleARN, map[string]crypto.PublicKey{kid: &oldKey.PublicKey})
	clone := cfg.Clone()
	oldToken := mustSignRS256Token(t, oldKey, kid, "client", "user", testIssuer)
	newToken := mustSignRS256Token(t, newKey, kid, "client", "user", testIssuer)

	// The provider rotates the key under the same ID. A failed fetch is
	// shared across clones and leaves the cached key usable.
	var wg sync.WaitGroup
	for _, c := range []*Config{&cfg, &clone} {
		wg.Go(func() {
			if err := c.Validate(t.Context(), DummyRoleARN, newToken, "", "", map[string]any{}); err == nil {
				t.Error("accepted the new key before a successful refresh")
			}
		})
	}
	wg.Wait()
	if err := cfg.Validate(t.Context(), DummyRoleARN, oldToken, "", "", map[string]any{}); err != nil {
		t.Fatalf("validating with the cached key: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected one refresh attempt, got %d", got)
	}

	// Advance past the interval without sleeping. All validators have returned.
	cfg.arnProviderCfgsMap[DummyRoleARN].JWKS.lastRefresh = time.Now().Add(-jwksRefreshInterval)
	if err := clone.Validate(t.Context(), DummyRoleARN, newToken, "", "", map[string]any{}); err != nil {
		t.Fatalf("refreshing after the interval: %v", err)
	}
	if err := cfg.Validate(t.Context(), DummyRoleARN, oldToken, "", "", map[string]any{}); !errors.Is(err, jwtgo.ErrTokenSignatureInvalid) {
		t.Fatalf("expected the previous key to be rejected, got %v", err)
	}
	nextToken := mustSignRS256Token(t, newKey, "next", "client", "user", testIssuer)
	if err := cfg.Validate(t.Context(), DummyRoleARN, nextToken, "", "", map[string]any{}); !errors.Is(err, jwtgo.ErrTokenUnverifiable) {
		t.Fatalf("expected an unknown key ID error, got %v", err)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("expected one refresh per interval, got %d requests", got)
	}
}

func TestPublicKeySetRefresh(t *testing.T) {
	key := mustGenerateRSAKey(t)
	pk := newPublicKeys()
	pk.replace(DummyRoleARN, map[string]crypto.PublicKey{"current": &key.PublicKey})

	// A valid first key must not become visible if a later key fails to decode.
	var next JWKS
	if err := json.Unmarshal(mustMarshalRSAJWKS(t, "next", &key.PublicKey), &next); err != nil {
		t.Fatal(err)
	}
	next.Keys = append(next.Keys, &JWKS{Kty: "RSA"})
	partial, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		body string
	}{
		{"missing keys", `{}`},
		{"null keys", `{"keys":null}`},
		{"null entry", `{"keys":[null]}`},
		{"incomplete key", string(partial)},
		{"no supported keys", `{"keys":[{"kty":"AKP","kid":"next","alg":"ML-DSA-65","pub":"AAAA"}]}`},
		{"extra document", `{"keys":[]} {}`},
		{"invalid JSON", `{"keys":[`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := pk.parseAndReplace(DummyRoleARN, strings.NewReader(tc.body)); err == nil {
				t.Fatal("expected refresh error")
			}
			if pk.get(DummyRoleARN, "current") != &key.PublicKey || pk.get(DummyRoleARN, "next") != nil {
				t.Fatal("failed refresh changed the cached set")
			}
		})
	}

	if err := pk.parseAndReplace(DummyRoleARN, strings.NewReader(`{"keys":[]}`)); err != nil {
		t.Fatal(err)
	}
	if pk.get(DummyRoleARN, "current") != nil {
		t.Fatal("an empty key set should clear the provider's keys")
	}
}

func TestJWTIssuer(t *testing.T) {
	const (
		kid    = "current"
		google = "https://accounts.google.com"
	)
	key := mustGenerateRSAKey(t)
	for _, tc := range []struct {
		name       string
		discovered string
		issuer     any
		wantErr    bool
	}{
		{"exact match", testIssuer, testIssuer, false},
		{"different issuer", testIssuer, "https://idp.example/partner", true},
		{"different case", testIssuer, "https://idp.example/Staff", true},
		{"trailing slash", testIssuer, testIssuer + "/", true},
		{"missing claim", testIssuer, nil, true},
		{"empty claim", testIssuer, "", true},
		{"non-string claim", testIssuer, []string{testIssuer}, true},
		{"missing discovery issuer", "", testIssuer, true},
		{"both empty", "", "", true},
		{"Google exact match", google, google, false},
		{"Google legacy issuer", google, "accounts.google.com", false},
		{"other provider without scheme", testIssuer, "idp.example/staff", true},
		{"Google alias for another provider", testIssuer, "accounts.google.com", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				if err := json.NewEncoder(w).Encode(map[string]string{"sub": "user", "iss": tc.discovered, "name": "profile"}); err != nil {
					t.Error(err)
				}
			}))
			defer server.Close()

			cfg := newTestOpenIDConfig(t, server.URL, "client", "")
			cfg.pubKeys.replace(DummyRoleARN, map[string]crypto.PublicKey{kid: &key.PublicKey})
			provider := cfg.arnProviderCfgsMap[DummyRoleARN]
			provider.ClaimUserinfo = true
			provider.DiscoveryDoc = DiscoveryDoc{Issuer: tc.discovered, UserInfoEndpoint: server.URL}

			token := mustSignRS256Token(t, key, kid, provider.ClientID, "user", tc.issuer)
			// Neither a reused output map nor UserInfo can supply a missing issuer.
			claims := map[string]any{"iss": tc.discovered}
			err := cfg.Validate(t.Context(), DummyRoleARN, token, "access-token", "", claims)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "`iss`") {
					t.Fatalf("expected an issuer error, got %v", err)
				}
				if calls.Load() != 0 {
					t.Error("unexpected UserInfo request before issuer validation")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if claims["iss"] != tc.issuer || claims["name"] != "profile" {
				t.Errorf("expected original issuer and UserInfo name, got %v", claims)
			}
		})
	}
}

func TestJWTProviderKeyIsolation(t *testing.T) {
	const kid = "current"
	claimKey := mustGenerateRSAKey(t)
	claimServer, claimHits := initCountingJWKSServer(mustMarshalRSAJWKS(t, kid, &claimKey.PublicKey))
	defer claimServer.Close()
	roleKey := mustGenerateRSAKey(t)
	roleServer, roleHits := initCountingJWKSServer(mustMarshalRSAJWKS(t, kid, &roleKey.PublicKey))
	defer roleServer.Close()

	cfg := newTestOpenIDConfig(t, claimServer.URL, "claim-client", "")
	roleARN, err := arn.NewIAMRoleARN("test-role", "")
	if err != nil {
		t.Fatal(err)
	}
	provider := &providerCfg{ClientID: "role-client", RolePolicy: "readonly", roleArn: roleARN}
	provider.DiscoveryDoc.Issuer = "https://idp.example/role"
	provider.JWKS.URL, err = xnet.ParseHTTPURL(roleServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.arnProviderCfgsMap[roleARN] = provider
	cfg.ProviderCfgs["2"] = provider

	claimToken := mustSignRS256Token(t, claimKey, kid, "claim-client", "claim-user", testIssuer)
	if err := cfg.Validate(t.Context(), DummyRoleARN, claimToken, "", "", map[string]any{}); err != nil {
		t.Fatalf("refreshing claim provider: %v", err)
	}
	if cfg.pubKeys.get(roleARN, kid) != nil {
		t.Fatal("expected a cache miss before loading the role provider's keys")
	}

	// The claim provider's refresh interval must not delay the role provider.
	roleToken := mustSignRS256Token(t, roleKey, kid, provider.ClientID, "role-user", provider.DiscoveryDoc.Issuer)
	clone := cfg.Clone()
	if err := clone.Validate(t.Context(), roleARN, roleToken, "", "", map[string]any{}); err != nil {
		t.Fatalf("refreshing role provider: %v", err)
	}
	if err := cfg.Validate(t.Context(), DummyRoleARN, claimToken, "", "", map[string]any{}); err != nil {
		t.Fatalf("validating with cached claim provider key: %v", err)
	}
	if err := cfg.Validate(t.Context(), roleARN, roleToken, "", "", map[string]any{}); err != nil {
		t.Fatalf("validating with cached role provider key: %v", err)
	}
	if a, b := claimHits.Load(), roleHits.Load(); a != 1 || b != 1 {
		t.Fatalf("expected one JWKS fetch per provider, got claim=%d role=%d", a, b)
	}
}

func TestJWTRetryStillRejectsHMACType(t *testing.T) {
	const (
		clientID = "76b95ae5-33ef-4283-97b7-d2a85dc2d8f4"
		secret   = "WNGvKVyyNmXq0TraSvjaDN9CtpFgx35IXtGEffMCPR0"
		rsaKeyID = "jwks-rsa-kid"
	)

	privateKey := mustGenerateRSAKey(t)
	server, hits := initCountingJWKSServer(mustMarshalRSAJWKS(t, rsaKeyID, &privateKey.PublicKey))
	defer server.Close()

	cfg := newTestOpenIDConfig(t, server.URL, clientID, secret)

	// Seed the old HMAC material explicitly to prove the retry parser still
	// rejects HS256 before consulting the keyring.
	cfg.pubKeys.replace(DummyRoleARN, map[string]crypto.PublicKey{clientID: []byte(secret)})

	jwt := &jwtgo.Token{
		Method: jwtgo.SigningMethodHS256,
		Claims: jwtgo.StandardClaims{
			Issuer:    testIssuer,
			ExpiresAt: time.Now().Add(time.Hour).Unix(),
			Audience:  clientID,
		},
		Header: map[string]any{
			"typ": "JWT",
			"alg": jwtgo.SigningMethodHS256.Alg(),
			"kid": clientID,
		},
	}

	token, err := jwt.SignedString([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}

	claims := map[string]any{}
	err = cfg.Validate(t.Context(), DummyRoleARN, token, "", "", claims)
	if err == nil {
		t.Fatal("expected HS256 token to be rejected on retry")
	}
	if !strings.Contains(err.Error(), "signing method HS256 is invalid") {
		t.Fatalf("expected retry failure to come from ValidMethods, got: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected one JWKS refresh before retry rejection, got %d requests", hits.Load())
	}
}

func TestUpdateUserinfoClaims(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		tokenSub, userInfoSub any
		wantErr               bool
	}{
		{"matching subjects", "user", "user", false},
		{"case differs", "user", "User", true},
		{"missing ID token subject", nil, "user", true},
		{"missing UserInfo subject", "user", nil, true},
		{"empty subjects", "", "", true},
		{"numeric ID token subject", 42, "42", true},
		{"numeric UserInfo subject", "42", 42, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				info := map[string]any{"name": "profile name", "locale": "en"}
				if tc.userInfoSub != nil {
					info["sub"] = tc.userInfoSub
				}
				if err := json.NewEncoder(w).Encode(info); err != nil {
					t.Error(err)
				}
			}))
			defer server.Close()

			cfg := newTestOpenIDConfig(t, server.URL, "client-id", "")
			provider := cfg.arnProviderCfgsMap[DummyRoleARN]
			provider.ClaimUserinfo = true
			provider.DiscoveryDoc.UserInfoEndpoint = server.URL

			claims := map[string]any{"name": "token name"}
			if tc.tokenSub != nil {
				claims["sub"] = tc.tokenSub
			}
			want := maps.Clone(claims)
			if !tc.wantErr {
				want["locale"] = "en"
			}

			err := cfg.updateUserinfoClaims(t.Context(), DummyRoleARN, "access-token", claims)
			if (err != nil) != tc.wantErr {
				t.Fatalf("updateUserinfoClaims returned %v, wantErr %v", err, tc.wantErr)
			}
			if !maps.Equal(claims, want) {
				t.Errorf("got claims %v, want %v", claims, want)
			}
		})
	}
}

func TestJWT(t *testing.T) {
	const jsonkey = `{"keys":
       [
         {"kty":"RSA",
          "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
          "e":"AQAB",
          "alg":"RS256",
          "kid":"2011-04-29"}
       ]
     }`

	pubKeys := newPublicKeys()
	err := pubKeys.parseAndReplace(DummyRoleARN, strings.NewReader(jsonkey))
	if err != nil {
		t.Fatal("Error loading pubkeys:", err)
	}
	if n := len(pubKeys.byProvider[DummyRoleARN]); n != 1 {
		t.Fatalf("Expected 1 key, got %d", n)
	}

	u1, err := xnet.ParseHTTPURL("http://127.0.0.1:8443")
	if err != nil {
		t.Fatal(err)
	}

	provider := providerCfg{}
	provider.JWKS.URL = u1
	cfg := Config{
		Enabled: true,
		pubKeys: pubKeys,
		arnProviderCfgsMap: map[arn.ARN]*providerCfg{
			DummyRoleARN: &provider,
		},
		ProviderCfgs: map[string]*providerCfg{
			"1": &provider,
		},
	}

	u, err := url.Parse("http://127.0.0.1:8443/?Token=invalid")
	if err != nil {
		t.Fatal(err)
	}

	var claims jwtgo.MapClaims
	if err = cfg.Validate(t.Context(), DummyRoleARN, u.Query().Get("Token"), "", "", claims); err == nil {
		t.Fatal(err)
	}
}

func TestDefaultExpiryDuration(t *testing.T) {
	testCases := []struct {
		reqURL    string
		duration  time.Duration
		expectErr bool
	}{
		{
			reqURL:   "http://127.0.0.1:8443/?Token=xxxxx",
			duration: time.Duration(60) * time.Minute,
		},
		{
			reqURL:    "http://127.0.0.1:8443/?DurationSeconds=9s",
			expectErr: true,
		},
		{
			reqURL:    "http://127.0.0.1:8443/?DurationSeconds=31536001",
			expectErr: true,
		},
		{
			reqURL:    "http://127.0.0.1:8443/?DurationSeconds=800",
			expectErr: true,
		},
		{
			reqURL:   "http://127.0.0.1:8443/?DurationSeconds=901",
			duration: time.Duration(901) * time.Second,
		},
	}

	for i, testCase := range testCases {
		u, err := url.Parse(testCase.reqURL)
		if err != nil {
			t.Fatal(err)
		}
		d, err := GetDefaultExpiration(u.Query().Get("DurationSeconds"))
		gotErr := (err != nil)
		if testCase.expectErr != gotErr {
			t.Errorf("Test %d: Expected %v, got %v with error %s", i+1, testCase.expectErr, gotErr, err)
		}
		if d != testCase.duration {
			t.Errorf("Test %d: Expected duration %d, got %d", i+1, testCase.duration, d)
		}
	}
}

func TestExpCorrect(t *testing.T) {
	signKey, _ := base64.StdEncoding.DecodeString("NTNv7j0TuYARvmNMmWXo6fKvM4o6nv/aUi9ryX38ZH+L1bkrnD1ObOQ8JAUmHCBq7Iy7otZcyAagBLHVKvvYaIpmMuxmARQ97jUVG16Jkpkp1wXOPsrF9zwew6TpczyHkHgX5EuLg2MeBuiT/qJACs1J0apruOOJCg/gOtkjB4c=")

	claimsMap := jwtm.NewMapClaims()
	claimsMap.SetExpiry(time.Now().Add(time.Minute))
	claimsMap.SetAccessKey("test-access")
	if err := updateClaimsExpiry("3600", claimsMap.MapClaims); err != nil {
		t.Error(err)
	}
	// Build simple token with updated expiration claim
	token := jwtgo.NewWithClaims(jwtgo.SigningMethodHS256, claimsMap)
	tokenString, err := token.SignedString(signKey)
	if err != nil {
		t.Error(err)
	}

	// Parse token to be sure it is valid
	err = jwtm.ParseWithClaims(tokenString, claimsMap, func(*jwtm.MapClaims) ([]byte, error) {
		return signKey, nil
	})
	if err != nil {
		t.Error(err)
	}
}

func TestKeycloakProviderInitialization(t *testing.T) {
	testConfig := providerCfg{
		DiscoveryDoc: DiscoveryDoc{
			TokenEndpoint: "http://keycloak.test/token/endpoint",
		},
	}
	testKvs := config.KVS{}
	testKvs.Set(Vendor, "keycloak")
	testKvs.Set(KeyCloakRealm, "TestRealm")
	testKvs.Set(KeyCloakAdminURL, "http://keycloak.test/auth/admin")
	cfgGet := func(param string) string {
		return testKvs.Get(param)
	}

	if testConfig.provider != nil {
		t.Errorf("Empty config cannot have any provider!")
	}

	if err := testConfig.initializeProvider(cfgGet, http.DefaultTransport); err != nil {
		t.Error(err)
	}

	if testConfig.provider == nil {
		t.Errorf("keycloak provider must be initialized!")
	}
}

func TestLookupUserWithoutVendor(t *testing.T) {
	cfg := newTestOpenIDConfig(t, "https://idp.example/keys", "client", "")
	for _, role := range []string{DummyRoleARN.String(), ""} {
		user, err := cfg.LookupUser(role, "member")
		if err != nil || user.ID != "member" || !user.Enabled {
			t.Errorf("role %q: got user %+v, err %v, want enabled member", role, user, err)
		}
	}
}
