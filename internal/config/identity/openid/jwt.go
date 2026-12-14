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
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	jwtgo "github.com/golang-jwt/jwt/v4"
	"github.com/minio/minio/internal/arn"
	"github.com/minio/minio/internal/auth"
	xnet "github.com/pgsty/silo-pkg/v3/net"
	"github.com/pgsty/silo-pkg/v3/policy"
)

type publicKeys struct {
	*sync.RWMutex
	// Each provider has its own set of keys indexed by key ID.
	byProvider map[arn.ARN]map[string]crypto.PublicKey
}

func newPublicKeys() publicKeys {
	return publicKeys{
		RWMutex:    &sync.RWMutex{},
		byProvider: make(map[arn.ARN]map[string]crypto.PublicKey),
	}
}

// parseAndReplace publishes a complete key set only after every key decodes.
// An explicit empty array clears the provider's keys, unlike a missing array.
func (pk *publicKeys) parseAndReplace(roleARN arn.ARN, b io.Reader) error {
	var jwk JWKS
	dec := json.NewDecoder(b)
	if err := dec.Decode(&jwk); err != nil {
		return err
	}
	if jwk.Keys == nil {
		return errors.New("JWKS must contain a keys array")
	}
	if _, err := dec.Token(); err != io.EOF {
		if err != nil {
			return err
		}
		return errors.New("unexpected data after JWKS")
	}

	keys := make(map[string]crypto.PublicKey, len(jwk.Keys))
	for _, key := range jwk.Keys {
		if key == nil {
			return errors.New("JWKS contains a null key")
		}
		pkey, err := key.DecodePublicKey()
		if err != nil {
			return err
		}
		keys[key.Kid] = pkey
	}

	pk.replace(roleARN, keys)
	return nil
}

func (pk *publicKeys) replace(roleARN arn.ARN, keys map[string]crypto.PublicKey) {
	pk.Lock()
	defer pk.Unlock()

	pk.byProvider[roleARN] = keys
}

func (pk *publicKeys) get(roleARN arn.ARN, kid string) crypto.PublicKey {
	pk.RLock()
	defer pk.RUnlock()
	return pk.byProvider[roleARN][kid]
}

// PopulatePublicKey refreshes the selected provider's keys from its JWKS URL.
func (r *Config) PopulatePublicKey(arn arn.ARN) error {
	pCfg := r.arnProviderCfgsMap[arn]
	if pCfg.JWKS.URL == nil || pCfg.JWKS.URL.String() == "" {
		return nil
	}

	client := &http.Client{
		Transport: r.transport,
	}

	resp, err := client.Get(pCfg.JWKS.URL.String())
	if err != nil {
		return err
	}
	defer r.closeRespFn(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}

	return r.pubKeys.parseAndReplace(arn, resp.Body)
}

const jwksRefreshInterval = 5 * time.Second

// refreshPublicKey limits on-demand JWKS requests per provider.
// Waiters retry verification with the shared keys once the fetch completes.
func (r *Config) refreshPublicKey(roleARN arn.ARN) error {
	jwks := &r.arnProviderCfgsMap[roleARN].JWKS
	jwks.refreshMu.Lock()
	defer jwks.refreshMu.Unlock()

	if time.Since(jwks.lastRefresh) < jwksRefreshInterval {
		return nil
	}

	err := r.PopulatePublicKey(roleARN)
	// Space retries from completion, including failed requests.
	jwks.lastRefresh = time.Now()
	return err
}

// ErrTokenExpired - error token expired
var (
	ErrTokenExpired = errors.New("token expired")
)

func updateClaimsExpiry(dsecs string, claims map[string]any) error {
	expStr := claims["exp"]
	if expStr == "" {
		return ErrTokenExpired
	}

	// No custom duration requested, the claims can be used as is.
	if dsecs == "" {
		return nil
	}

	if _, err := auth.ExpToInt64(expStr); err != nil {
		return err
	}

	defaultExpiryDuration, err := GetDefaultExpiration(dsecs)
	if err != nil {
		return err
	}

	claims["exp"] = time.Now().UTC().Add(defaultExpiryDuration).Unix() // update with new expiry.
	return nil
}

const (
	audClaim = "aud"
	azpClaim = "azp"
	issClaim = "iss"
	subClaim = "sub"

	// Match the encoded session token buffer size in internal/jwt.
	maxIDTokenSize = 64 * 1024
)

func (p *providerCfg) matchesIssuer(issuer string) bool {
	expected := p.DiscoveryDoc.Issuer
	if expected == "" {
		return false
	}
	// Google also issues ID tokens with the scheme omitted. Keep the signed
	// spelling intact because it is part of the user's identity.
	return issuer == expected || (expected == "https://accounts.google.com" && issuer == "accounts.google.com")
}

// Validate - validates the id_token.
func (r *Config) Validate(ctx context.Context, arn arn.ARN, token, accessToken, dsecs string, claims map[string]any) error {
	jp := new(jwtgo.Parser)
	jp.ValidMethods = []string{
		"RS256", "RS384", "RS512",
		"ES256", "ES384", "ES512",
		"RS3256", "RS3384", "RS3512",
		"ES3256", "ES3384", "ES3512",
	}

	keyFuncCallback := func(jwtToken *jwtgo.Token) (any, error) {
		kid, ok := jwtToken.Header["kid"].(string)
		if !ok {
			return nil, fmt.Errorf("Invalid kid value %v", jwtToken.Header["kid"])
		}
		pubkey := r.pubKeys.get(arn, kid)
		if pubkey == nil {
			return nil, fmt.Errorf("No public key found for kid %s", kid)
		}
		return pubkey, nil
	}

	pCfg, ok := r.arnProviderCfgsMap[arn]
	if !ok {
		return fmt.Errorf("Role %s does not exist", arn)
	}

	// Bound the input before decoding claims or retrying with refreshed keys.
	if len(token) > maxIDTokenSize {
		return fmt.Errorf("STS JWT token exceeds %d bytes", maxIDTokenSize)
	}

	mclaims := jwtgo.MapClaims(claims)
	// Parsing into a reused map must not supply an issuer absent from the token.
	delete(mclaims, issClaim)
	jwtToken, err := jp.ParseWithClaims(token, &mclaims, keyFuncCallback)
	if err != nil {
		// Key rotation can change verification results, but cannot fix
		// malformed tokens or failed claim checks.
		if !errors.Is(err, jwtgo.ErrTokenUnverifiable) && !errors.Is(err, jwtgo.ErrTokenSignatureInvalid) {
			return err
		}
		if err = r.refreshPublicKey(arn); err != nil {
			return err
		}
		jwtToken, err = jp.ParseWithClaims(token, &mclaims, keyFuncCallback)
		if err != nil {
			return err
		}
	}

	if !jwtToken.Valid {
		return ErrTokenExpired
	}

	// Check the signed issuer before merging any claims from UserInfo.
	if issuer, ok := mclaims[issClaim].(string); !ok || !pCfg.matchesIssuer(issuer) {
		return errors.New("STS JWT token `iss` claim must match the configured OpenID issuer")
	}

	if err = updateClaimsExpiry(dsecs, mclaims); err != nil {
		return err
	}

	if err = r.updateUserinfoClaims(ctx, arn, accessToken, mclaims); err != nil {
		return err
	}

	// Validate that matching clientID appears in the aud or azp claims.

	// REQUIRED. Audience(s) that this ID Token is intended for.
	// It MUST contain the OAuth 2.0 client_id of the Relying Party
	// as an audience value. It MAY also contain identifiers for
	// other audiences. In the general case, the aud value is an
	// array of case sensitive strings. In the common special case
	// when there is one audience, the aud value MAY be a single
	// case sensitive
	audValues, ok := policy.GetValuesFromClaims(mclaims, audClaim)
	if !ok {
		return errors.New("STS JWT Token has `aud` claim invalid, `aud` must match configured OpenID Client ID")
	}
	if !audValues.Contains(pCfg.ClientID) {
		// if audience claims is missing, look for "azp" claims.
		// OPTIONAL. Authorized party - the party to which the ID
		// Token was issued. If present, it MUST contain the OAuth
		// 2.0 Client ID of this party. This Claim is only needed
		// when the ID Token has a single audience value and that
		// audience is different than the authorized party. It MAY
		// be included even when the authorized party is the same
		// as the sole audience. The azp value is a case sensitive
		// string containing a StringOrURI value
		azpValues, ok := policy.GetValuesFromClaims(mclaims, azpClaim)
		if !ok {
			return errors.New("STS JWT Token has `azp` claim invalid, `azp` must match configured OpenID Client ID")
		}
		if !azpValues.Contains(pCfg.ClientID) {
			return errors.New("STS JWT Token has `azp` claim invalid, `azp` must match configured OpenID Client ID")
		}
	}

	return nil
}

func (r *Config) updateUserinfoClaims(ctx context.Context, arn arn.ARN, accessToken string, claims map[string]any) error {
	pCfg, ok := r.arnProviderCfgsMap[arn]
	if ok && pCfg.ClaimUserinfo {
		if accessToken == "" {
			return errors.New("access_token is mandatory if user_info claim is enabled")
		}
		uclaims, err := pCfg.UserInfo(ctx, accessToken, r.transport)
		if err != nil {
			return err
		}
		// OpenID Connect Core 5.3.2 requires an exact subject match before using any UserInfo claims.
		tokenSub, _ := claims[subClaim].(string)
		userInfoSub, _ := uclaims[subClaim].(string)
		if tokenSub == "" || userInfoSub != tokenSub {
			return errors.New("UserInfo and ID token must have the same non-empty `sub` claim")
		}

		// UserInfo only supplies claims missing from the ID token.
		for k, v := range uclaims {
			if _, ok := claims[k]; !ok {
				claims[k] = v
			}
		}
	}
	return nil
}

// DiscoveryDoc - parses the output from openid-configuration
// for example https://accounts.google.com/.well-known/openid-configuration
type DiscoveryDoc struct {
	Issuer                           string   `json:"issuer,omitempty"`
	AuthEndpoint                     string   `json:"authorization_endpoint,omitempty"`
	TokenEndpoint                    string   `json:"token_endpoint,omitempty"`
	EndSessionEndpoint               string   `json:"end_session_endpoint,omitempty"`
	UserInfoEndpoint                 string   `json:"userinfo_endpoint,omitempty"`
	RevocationEndpoint               string   `json:"revocation_endpoint,omitempty"`
	JwksURI                          string   `json:"jwks_uri,omitempty"`
	ResponseTypesSupported           []string `json:"response_types_supported,omitempty"`
	SubjectTypesSupported            []string `json:"subject_types_supported,omitempty"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported,omitempty"`
	ScopesSupported                  []string `json:"scopes_supported,omitempty"`
	TokenEndpointAuthMethods         []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	ClaimsSupported                  []string `json:"claims_supported,omitempty"`
	CodeChallengeMethodsSupported    []string `json:"code_challenge_methods_supported,omitempty"`
}

func parseDiscoveryDoc(u *xnet.URL, transport http.RoundTripper, closeRespFn func(io.ReadCloser)) (DiscoveryDoc, error) {
	d := DiscoveryDoc{}
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return d, err
	}
	clnt := http.Client{
		Transport: transport,
	}
	resp, err := clnt.Do(req)
	if err != nil {
		return d, err
	}
	defer closeRespFn(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return d, fmt.Errorf("unexpected error returned by %s : status(%s)", u, resp.Status)
	}
	dec := json.NewDecoder(resp.Body)
	if err = dec.Decode(&d); err != nil {
		return d, err
	}
	return d, nil
}
