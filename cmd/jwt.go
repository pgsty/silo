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
	"errors"
	"maps"
	"net/http"
	"time"

	jwtgo "github.com/golang-jwt/jwt/v4"
	jwtreq "github.com/golang-jwt/jwt/v4/request"
	"github.com/minio/minio/internal/auth"
	xjwt "github.com/minio/minio/internal/jwt"
	"github.com/pgsty/silo-pkg/v3/policy"
)

const (
	jwtAlgorithm = "Bearer"

	// Default JWT token for web handlers is one day.
	defaultJWTExpiry = 24 * time.Hour

	// Inter-node JWT token expiry is 100 years approx.
	defaultInterNodeJWTExpiry = 100 * 365 * 24 * time.Hour
)

var (
	errInvalidAccessKeyID = errors.New("The access key ID you provided does not exist in our records")
	errAccessKeyDisabled  = errors.New("The access key you provided is disabled")
	errAuthentication     = errors.New("Authentication failed, check your access credentials")
	errNoAuthToken        = errors.New("JWT token missing")
	errSkewedAuthTime     = errors.New("Skewed authentication date/time")
	errMalformedAuth      = errors.New("Malformed authentication input")
)

func authenticateNode(accessKey, secretKey string) (string, error) {
	claims := xjwt.NewStandardClaims()
	claims.SetExpiry(UTCNow().Add(defaultInterNodeJWTExpiry))
	claims.SetAccessKey(accessKey)

	jwt := jwtgo.NewWithClaims(jwtgo.SigningMethodHS512, claims)
	return jwt.SignedString([]byte(secretKey))
}

// metricsRequestAuthenticate returns token claims for the issuer check and
// the authenticated credential for IAM policy evaluation.
func metricsRequestAuthenticate(req *http.Request) (*xjwt.MapClaims, auth.Credentials, bool, error) {
	token, err := jwtreq.AuthorizationHeaderExtractor.ExtractToken(req)
	if err != nil {
		if err == jwtreq.ErrNoTokenInRequest {
			return nil, auth.Credentials{}, false, errNoAuthToken
		}
		return nil, auth.Credentials{}, false, err
	}
	claims := xjwt.NewMapClaims()
	if err := xjwt.ParseWithClaims(token, claims, func(claims *xjwt.MapClaims) ([]byte, error) {
		if claims.AccessKey != globalActiveCred.AccessKey {
			// Require the same initial IAM load as checkKeyValid.
			if !globalIAMSys.Ready() {
				return nil, errIAMNotInitialized
			}
			u, ok := globalIAMSys.GetUser(req.Context(), claims.AccessKey)
			if !ok {
				// Credentials will be invalid but for disabled
				// return a different error in such a scenario.
				if u.Credentials.Status == auth.AccountOff {
					return nil, errAccessKeyDisabled
				}
				return nil, errInvalidAccessKeyID
			}
			cred := u.Credentials
			// Expired credentials return error.
			if cred.IsTemp() && cred.IsExpired() {
				return nil, errInvalidAccessKeyID
			}
			return []byte(cred.SecretKey), nil
		} // this means claims.AccessKey == rootAccessKey
		if !globalAPIConfig.permitRootAccess() {
			// if root access is disabled, fail this request.
			return nil, errAccessKeyDisabled
		}
		return []byte(globalActiveCred.SecretKey), nil
	}); err != nil {
		return claims, auth.Credentials{}, false, errAuthentication
	}
	if claims.AccessKey == globalActiveCred.AccessKey {
		return claims, globalActiveCred, true, nil
	}

	u, ok := globalIAMSys.GetUser(req.Context(), claims.AccessKey)
	if !ok {
		return nil, auth.Credentials{}, false, errInvalidAccessKeyID
	}
	cred := u.Credentials
	sessionClaims, s3Err := checkClaimsFromToken(req, cred)
	if s3Err != ErrNone {
		return nil, auth.Credentials{}, false, errAuthentication
	}

	// Preserve the issuer check on the merged claims. As in checkKeyValid,
	// IAM uses the stored identity and only its validated session claims.
	maps.Copy(claims.MapClaims, sessionClaims)
	cred.Claims = sessionClaims

	owner := cred.ParentUser == globalActiveCred.AccessKey
	if owner && !globalAPIConfig.permitRootAccess() {
		return nil, auth.Credentials{}, false, errAccessKeyDisabled
	}
	if _, ok := sessionClaims[policy.SessionPolicyName]; ok {
		owner = false
	}
	return claims, cred, owner, nil
}

// newCachedAuthToken returns the cached token.
func newCachedAuthToken() func() string {
	return func() string {
		return globalNodeAuthToken
	}
}
