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
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/minio/minio/internal/auth"
	objectlock "github.com/minio/minio/internal/bucket/object/lock"
	"github.com/minio/minio/internal/etag"
	"github.com/minio/minio/internal/hash"
	xhttp "github.com/minio/minio/internal/http"
	xjwt "github.com/minio/minio/internal/jwt"
	"github.com/minio/minio/internal/logger"
	"github.com/minio/minio/internal/mcontext"
	"github.com/pgsty/silo-pkg/v3/policy"
)

// Verify if request has JWT.
func isRequestJWT(r *http.Request) bool {
	return strings.HasPrefix(r.Header.Get(xhttp.Authorization), jwtAlgorithm)
}

// Verify if request has AWS Signature Version '4'.
func isRequestSignatureV4(r *http.Request) bool {
	return strings.HasPrefix(r.Header.Get(xhttp.Authorization), signV4Algorithm)
}

// Verify if request has AWS Signature Version '2'.
func isRequestSignatureV2(r *http.Request) bool {
	return (!strings.HasPrefix(r.Header.Get(xhttp.Authorization), signV4Algorithm) &&
		strings.HasPrefix(r.Header.Get(xhttp.Authorization), signV2Algorithm))
}

// Verify if request has AWS PreSign Version '4'.
func isRequestPresignedSignatureV4(r *http.Request) bool {
	_, ok := r.Form[xhttp.AmzCredential]
	return ok
}

// Verify request has AWS PreSign Version '2'.
func isRequestPresignedSignatureV2(r *http.Request) bool {
	_, ok := r.Form[xhttp.AmzAccessKeyID]
	return ok
}

// Verify if request has AWS Post policy Signature Version '4'.
func isRequestPostPolicySignatureV4(r *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get(xhttp.ContentType))
	if err != nil {
		return false
	}
	return mediaType == "multipart/form-data" && r.Method == http.MethodPost
}

// Verify if the request has AWS Streaming Signature Version '4'. This is only valid for 'PUT' operation.
func isRequestSignStreamingV4(r *http.Request) bool {
	return r.Header.Get(xhttp.AmzContentSha256) == streamingContentSHA256 &&
		r.Method == http.MethodPut
}

// Verify if the request has AWS Streaming Signature Version '4'. This is only valid for 'PUT' operation.
func isRequestSignStreamingTrailerV4(r *http.Request) bool {
	return r.Header.Get(xhttp.AmzContentSha256) == streamingContentSHA256Trailer &&
		r.Method == http.MethodPut
}

// Verify if the request has AWS Streaming Signature Version '4', with unsigned content and trailer.
func isRequestUnsignedTrailerV4(r *http.Request) bool {
	return r.Header.Get(xhttp.AmzContentSha256) == unsignedPayloadTrailer &&
		r.Method == http.MethodPut
}

// Authorization type.
//
//go:generate stringer -type=authType -trimprefix=authType $GOFILE
type authType int

// List of all supported auth types.
const (
	authTypeUnknown authType = iota
	authTypeAnonymous
	authTypePresigned
	authTypePresignedV2
	authTypePostPolicy
	authTypeStreamingSigned
	authTypeSigned
	authTypeSignedV2
	authTypeJWT
	authTypeSTS
	authTypeStreamingSignedTrailer
	authTypeStreamingUnsignedTrailer
)

// Get request authentication type.
func getRequestAuthType(r *http.Request) (at authType) {
	if r.URL != nil {
		var err error
		r.Form, err = url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			authNLogIf(r.Context(), err)
			return authTypeUnknown
		}
	}
	if isRequestSignatureV2(r) {
		return authTypeSignedV2
	} else if isRequestPresignedSignatureV2(r) {
		return authTypePresignedV2
	} else if isRequestSignStreamingV4(r) {
		return authTypeStreamingSigned
	} else if isRequestSignStreamingTrailerV4(r) {
		return authTypeStreamingSignedTrailer
	} else if isRequestUnsignedTrailerV4(r) {
		return authTypeStreamingUnsignedTrailer
	} else if isRequestSignatureV4(r) {
		return authTypeSigned
	} else if isRequestPresignedSignatureV4(r) {
		return authTypePresigned
	} else if isRequestJWT(r) {
		return authTypeJWT
	} else if isRequestPostPolicySignatureV4(r) {
		return authTypePostPolicy
	} else if _, ok := r.Form[xhttp.Action]; ok {
		return authTypeSTS
	} else if _, ok := r.Header[xhttp.Authorization]; !ok {
		return authTypeAnonymous
	}
	return authTypeUnknown
}

func validateAdminSignature(ctx context.Context, r *http.Request, region string) (auth.Credentials, bool, APIErrorCode) {
	var cred auth.Credentials
	var owner bool
	s3Err := ErrAccessDenied
	if _, ok := r.Header[xhttp.AmzContentSha256]; ok &&
		getRequestAuthType(r) == authTypeSigned {
		// Get credential information from the request.
		cred, owner, s3Err = getReqAccessKeyV4(r, region, serviceS3)
		if s3Err != ErrNone {
			return cred, owner, s3Err
		}

		// we only support V4 (no presign) with auth body
		s3Err = isReqAuthenticated(ctx, r, region, serviceS3)
	}
	if s3Err != ErrNone {
		return cred, owner, s3Err
	}

	logger.GetReqInfo(ctx).Cred = cred
	logger.GetReqInfo(ctx).Owner = owner
	logger.GetReqInfo(ctx).Region = globalSite.Region()

	return cred, owner, ErrNone
}

// checkAdminRequestAuth checks for authentication and authorization for the incoming
// request. It only accepts V2 and V4 requests. Presigned, JWT and anonymous requests
// are automatically rejected.
func checkAdminRequestAuth(ctx context.Context, r *http.Request, action policy.AdminAction, region string) (auth.Credentials, APIErrorCode) {
	cred, owner, s3Err := validateAdminSignature(ctx, r, region)
	if s3Err != ErrNone {
		return cred, s3Err
	}
	if !adminActionAllowed(r, cred, owner, action, "") {
		return cred, ErrAccessDenied
	}
	return cred, ErrNone
}

// adminActionAllowed passes the effective bucket to IAM for resource-scoped actions.
func adminActionAllowed(r *http.Request, cred auth.Credentials, owner bool, action policy.AdminAction, bucket string) bool {
	return globalIAMSys.IsAllowed(policy.Args{
		AccountName:     cred.AccessKey,
		Groups:          cred.Groups,
		Action:          policy.Action(action),
		BucketName:      bucket,
		ConditionValues: getConditionValues(r, "", cred),
		IsOwner:         owner,
		Claims:          cred.Claims,
	})
}

// streamCredential refreshes the identity of an already authenticated stream.
// Its signing key must still match, but the original request timestamp and
// body are only verified when the stream opens.
func streamCredential(r *http.Request, signed auth.Credentials) (auth.Credentials, bool, APIErrorCode) {
	cred, owner, code := checkKeyValid(r, signed.AccessKey)
	if code != ErrNone {
		return auth.Credentials{}, false, code
	}
	if subtle.ConstantTimeCompare([]byte(cred.SecretKey), []byte(signed.SecretKey)) != 1 {
		return auth.Credentials{}, false, ErrSignatureDoesNotMatch
	}
	return cred, owner, ErrNone
}

func adminStreamAllowed(r *http.Request, signed auth.Credentials, action policy.AdminAction) bool {
	cred, owner, code := streamCredential(r, signed)
	return code == ErrNone && adminActionAllowed(r, cred, owner, action, "")
}

// Fetch the security token set by the client.
func getSessionToken(r *http.Request) (token string) {
	token = r.Header.Get(xhttp.AmzSecurityToken)
	if token != "" {
		return token
	}
	return r.Form.Get(xhttp.AmzSecurityToken)
}

// Fetch claims in the security token returned by the client, doesn't return
// errors - upon errors the returned claims map will be empty.
func mustGetClaimsFromToken(r *http.Request) map[string]any {
	claims, _ := getClaimsFromToken(getSessionToken(r))
	return claims
}

func getClaimsFromTokenWithSecret(token, secret string) (*xjwt.MapClaims, error) {
	// JWT token for x-amz-security-token is signed with admin
	// secret key, temporary credentials become invalid if
	// server admin credentials change. This is done to ensure
	// that clients cannot decode the token using the temp
	// secret keys and generate an entirely new claim by essentially
	// hijacking the policies. We need to make sure that this is
	// based on admin credential such that token cannot be decoded
	// on the client side and is treated like an opaque value.
	claims, err := auth.ExtractClaims(token, secret)
	if err != nil {
		if subtle.ConstantTimeCompare([]byte(secret), []byte(globalActiveCred.SecretKey)) == 1 {
			return nil, errAuthentication
		}
		claims, err = auth.ExtractClaims(token, globalActiveCred.SecretKey)
		if err != nil {
			return nil, errAuthentication
		}
	}

	// If AuthZPlugin is set, return without any further checks.
	if newGlobalAuthZPluginFn() != nil {
		return claims, nil
	}

	// Check if a session policy is set. If so, decode it here.
	sp, spok := claims.Lookup(policy.SessionPolicyName)
	if spok {
		// Looks like subpolicy is set and is a string, if set then its
		// base64 encoded, decode it. Decoding fails reject such
		// requests.
		spBytes, err := base64.StdEncoding.DecodeString(sp)
		if err != nil {
			// Base64 decoding fails, we should log to indicate
			// something is malforming the request sent by client.
			authNLogIf(GlobalContext, err, logger.ErrorKind)
			return nil, errAuthentication
		}
		claims.MapClaims[sessionPolicyNameExtracted] = string(spBytes)
	}

	return claims, nil
}

// Fetch claims in the security token returned by the client.
func getClaimsFromToken(token string) (map[string]any, error) {
	jwtClaims, err := getClaimsFromTokenWithSecret(token, globalActiveCred.SecretKey)
	if err != nil {
		return nil, err
	}
	return jwtClaims.Map(), nil
}

// Fetch claims in the security token returned by the client and validate the token.
func checkClaimsFromToken(r *http.Request, cred auth.Credentials) (map[string]any, APIErrorCode) {
	token := getSessionToken(r)
	if token != "" && cred.AccessKey == "" {
		// x-amz-security-token is not allowed for anonymous access.
		return nil, ErrNoAccessKey
	}

	if token == "" && cred.IsTemp() && !cred.IsServiceAccount() {
		// Temporary credentials should always have x-amz-security-token
		return nil, ErrInvalidToken
	}

	if token != "" && !cred.IsTemp() {
		// x-amz-security-token should not present for static credentials.
		return nil, ErrInvalidToken
	}

	if !cred.IsServiceAccount() && cred.IsTemp() && subtle.ConstantTimeCompare([]byte(token), []byte(cred.SessionToken)) != 1 {
		// validate token for temporary credentials only.
		return nil, ErrInvalidToken
	}

	// Expired credentials must return error right away.
	if cred.IsTemp() && cred.IsExpired() {
		return nil, toAPIErrorCode(r.Context(), errInvalidAccessKeyID)
	}
	secret := globalActiveCred.SecretKey
	if globalSiteReplicationSys.isEnabled() && cred.AccessKey != siteReplicatorSvcAcc {
		nsecret, err := getTokenSigningKey()
		if err != nil {
			return nil, toAPIErrorCode(r.Context(), err)
		}
		// sign root's temporary accounts also with site replicator creds
		if cred.ParentUser != globalActiveCred.AccessKey || cred.IsTemp() {
			secret = nsecret
		}
	}
	if cred.IsServiceAccount() {
		token = cred.SessionToken
		secret = cred.SecretKey
	}

	if token != "" {
		claims, err := getClaimsFromTokenWithSecret(token, secret)
		if err != nil {
			return nil, toAPIErrorCode(r.Context(), err)
		}
		return claims.Map(), ErrNone
	}

	claims := xjwt.NewMapClaims()
	return claims.Map(), ErrNone
}

// Check request auth type verifies the incoming http request
//   - validates the request signature
//   - validates the policy action if anonymous tests bucket policies if any,
//     for authenticated requests validates IAM policies.
//
// returns APIErrorCode if any to be replied to the client.
func checkRequestAuthType(ctx context.Context, r *http.Request, action policy.Action, bucketName, objectName string) (s3Err APIErrorCode) {
	logger.GetReqInfo(ctx).BucketName = bucketName
	logger.GetReqInfo(ctx).ObjectName = objectName

	_, _, s3Err = checkRequestAuthTypeCredential(ctx, r, action)
	return s3Err
}

func checkRequestAuthTypeWithRequestTags(ctx context.Context, r *http.Request, action policy.Action, bucketName, objectName string, requestTags *string) (s3Err APIErrorCode) {
	logger.GetReqInfo(ctx).BucketName = bucketName
	logger.GetReqInfo(ctx).ObjectName = objectName

	if s3Err = authenticateRequest(ctx, r, action); s3Err != ErrNone {
		return s3Err
	}
	return authorizeRequestWithTags(ctx, r, action, "", requestTags)
}

func authenticateRequest(ctx context.Context, r *http.Request, action policy.Action) (s3Err APIErrorCode) {
	if logger.GetReqInfo(ctx) == nil {
		bugLogIf(ctx, errors.New("unexpected context.Context does not have a logger.ReqInfo"), logger.ErrorKind)
		return ErrAccessDenied
	}

	var cred auth.Credentials
	var owner bool
	switch getRequestAuthType(r) {
	case authTypeUnknown, authTypeStreamingSigned, authTypeStreamingSignedTrailer, authTypeStreamingUnsignedTrailer:
		return ErrSignatureVersionNotSupported
	case authTypePresignedV2, authTypeSignedV2:
		if s3Err = isReqAuthenticatedV2(r); s3Err != ErrNone {
			return s3Err
		}
		// Signature V2 covers Content-MD5 only.
		if s3Err = prepareRequestBody(ctx, r, false); s3Err != ErrNone {
			return s3Err
		}
		cred, owner, s3Err = getReqAccessKeyV2(r)
	case authTypeSigned, authTypePresigned:
		region := globalSite.Region()
		switch action {
		case policy.GetBucketLocationAction, policy.ListAllMyBucketsAction:
			region = ""
		}
		if s3Err = isReqAuthenticated(ctx, r, region, serviceS3); s3Err != ErrNone {
			return s3Err
		}
		cred, owner, s3Err = getReqAccessKeyV4(r, region, serviceS3)
	}
	if s3Err != ErrNone {
		return s3Err
	}

	logger.GetReqInfo(ctx).Cred = cred
	logger.GetReqInfo(ctx).Owner = owner
	logger.GetReqInfo(ctx).Region = globalSite.Region()

	// region is valid only for CreateBucketAction.
	var region string
	if action == policy.CreateBucketAction {
		// Bound verification as well as parsing before bucket authorization.
		setVerifiedBodyLimit(r, maxLocationConstraintSize)
		payload, err := io.ReadAll(io.LimitReader(r.Body, maxLocationConstraintSize))
		if err != nil {
			if _, ok := err.(hash.SizeTooLarge); ok {
				return ErrEntityTooLarge
			}
			authZLogIf(ctx, err, logger.ErrorKind)
			return ErrMalformedXML
		}

		// Populate payload to extract location constraint.
		r.Body = io.NopCloser(bytes.NewReader(payload))
		region, s3Err = parseLocationConstraint(r)
		if s3Err != ErrNone {
			return s3Err
		}

		// Populate payload again to handle it in HTTP handler.
		r.Body = io.NopCloser(bytes.NewReader(payload))
	}

	logger.GetReqInfo(ctx).Region = region

	return s3Err
}

func authorizeRequest(ctx context.Context, r *http.Request, action policy.Action) (s3Err APIErrorCode) {
	return authorizeRequestWithExistingTags(ctx, r, action, "")
}

// authorizeBucketRequest authorizes a bucket action, such as s3:ListBucket,
// on the bucket of a request made for one of its objects.
func authorizeBucketRequest(ctx context.Context, r *http.Request, action policy.Action) APIErrorCode {
	reqInfo := logger.GetReqInfo(ctx)
	if reqInfo == nil {
		return ErrAccessDenied
	}
	return authorizeTargetWithTags(ctx, r, action, reqInfo.BucketName, "", reqInfo.VersionID, "", nil)
}

func deleteObjectAction(versionID string) policy.Action {
	if versionID != "" {
		return policy.DeleteObjectVersionAction
	}
	return policy.DeleteObjectAction
}

func actionUsesObjectVersion(action policy.Action) bool {
	switch action {
	case policy.DeleteObjectAction, policy.DeleteObjectVersionAction,
		policy.ReplicateDeleteAction, policy.BypassGovernanceRetentionAction,
		policy.GetObjectRetentionAction, policy.GetObjectLegalHoldAction,
		policy.PutObjectRetentionAction, policy.PutObjectLegalHoldAction,
		policy.GetObjectAction, policy.GetObjectVersionAction,
		policy.GetObjectAttributesAction, policy.GetObjectVersionAttributesAction,
		policy.GetObjectTaggingAction, policy.GetObjectVersionTaggingAction,
		policy.PutObjectTaggingAction, policy.PutObjectVersionTaggingAction,
		policy.DeleteObjectTaggingAction, policy.DeleteObjectVersionTaggingAction:
		return true
	default:
		return false
	}
}

type objectConditionsKey struct{}

type objectConditions struct {
	request             *http.Request
	accessKey, location string
	conditions          requestConditions
}

// withObjectConditions scopes reuse to a serial loop over one authenticated
// request. Only pass this context to the policy checks in that loop.
func withObjectConditions(ctx context.Context, r *http.Request) context.Context {
	return context.WithValue(ctx, objectConditionsKey{}, &objectConditions{request: r})
}

func buildAuthConditionValues(ctx context.Context, r *http.Request, action policy.Action, versionID, locationConstraint string, credentials auth.Credentials, existingTags string, requestTags *string) map[string][]string {
	if !actionUsesObjectVersion(action) {
		return getConditionValuesWithTags(r, locationConstraint, credentials, existingTags, requestTags)
	}

	var values map[string][]string
	batch, _ := ctx.Value(objectConditionsKey{}).(*objectConditions)
	if batch != nil && batch.request == r && requestTags == nil {
		if batch.conditions.values == nil || batch.accessKey != credentials.AccessKey || batch.location != locationConstraint {
			batch.conditions = newRequestConditions(r, locationConstraint, credentials, nil, r.Header)
			batch.accessKey, batch.location = credentials.AccessKey, locationConstraint
		}
		values = batch.conditions.forEvaluation(existingTags)
	} else {
		values = getConditionValuesWithTags(r, locationConstraint, credentials, existingTags, requestTags)
	}

	// Each object supplies its own version, including its absence.
	if versionID == "" {
		delete(values, "versionid")
	} else {
		values["versionid"] = []string{versionIDForPolicy(versionID)}
	}
	return values
}

func authorizeRequestWithExistingTags(ctx context.Context, r *http.Request, action policy.Action, existingTags string) (s3Err APIErrorCode) {
	return authorizeRequestWithTags(ctx, r, action, existingTags, nil)
}

func authorizeRequestWithTags(ctx context.Context, r *http.Request, action policy.Action, existingTags string, requestTags *string) (s3Err APIErrorCode) {
	reqInfo := logger.GetReqInfo(ctx)
	if reqInfo == nil {
		return ErrAccessDenied
	}
	return authorizeTargetWithTags(ctx, r, action, reqInfo.BucketName, reqInfo.ObjectName, reqInfo.VersionID, existingTags, requestTags)
}

func authorizeTargetWithTags(ctx context.Context, r *http.Request, action policy.Action, bucket, object, versionID, existingTags string, requestTags *string) (s3Err APIErrorCode) {
	reqInfo := logger.GetReqInfo(ctx)
	if reqInfo == nil {
		return ErrAccessDenied
	}

	cred := reqInfo.Cred
	owner := reqInfo.Owner
	region := reqInfo.Region
	conditionValuesForAuth := func(locationConstraint string, credentials auth.Credentials) map[string][]string {
		return buildAuthConditionValues(ctx, r, action, versionID, locationConstraint, credentials, existingTags, requestTags)
	}

	// Keep the legacy ListBucket grant for version listings unless a local
	// policy explicitly denies ListBucketVersions on this target.
	canFallbackToListBucket := func() bool {
		if action != policy.ListBucketVersionsAction {
			return false
		}
		// Plugins return only a boolean, so keep their two ordinary checks.
		if cred.AccessKey != "" && newGlobalAuthZPluginFn() != nil {
			return true
		}
		return !isTargetActionExplicitlyDenied(ctx, r, action, bucket, object, versionID, existingTags, requestTags)
	}

	if action != policy.ListAllMyBucketsAction && cred.AccessKey == "" {
		// Anonymous checks are not meant for ListAllBuckets action
		if globalPolicySys.IsAllowed(policy.BucketPolicyArgs{
			AccountName:     cred.AccessKey,
			Groups:          cred.Groups,
			Action:          action,
			BucketName:      bucket,
			ConditionValues: conditionValuesForAuth(region, auth.AnonymousCredentials),
			IsOwner:         false,
			ObjectName:      object,
		}) {
			// Request is allowed return the appropriate access key.
			return ErrNone
		}

		if canFallbackToListBucket() {
			if globalPolicySys.IsAllowed(policy.BucketPolicyArgs{
				AccountName:     cred.AccessKey,
				Groups:          cred.Groups,
				Action:          policy.ListBucketAction,
				BucketName:      bucket,
				ConditionValues: conditionValuesForAuth(region, auth.AnonymousCredentials),
				IsOwner:         false,
				ObjectName:      object,
			}) {
				// Request is allowed return the appropriate access key.
				return ErrNone
			}
		}

		return ErrAccessDenied
	}
	if globalIAMSys.IsAllowed(policy.Args{
		AccountName:     cred.AccessKey,
		Groups:          cred.Groups,
		Action:          action,
		BucketName:      bucket,
		ConditionValues: conditionValuesForAuth("", cred),
		ObjectName:      object,
		IsOwner:         owner,
		Claims:          cred.Claims,
	}) {
		// Request is allowed return the appropriate access key.
		return ErrNone
	}

	if canFallbackToListBucket() {
		if globalIAMSys.IsAllowed(policy.Args{
			AccountName:     cred.AccessKey,
			Groups:          cred.Groups,
			Action:          policy.ListBucketAction,
			BucketName:      bucket,
			ConditionValues: conditionValuesForAuth("", cred),
			ObjectName:      object,
			IsOwner:         owner,
			Claims:          cred.Claims,
		}) {
			// Request is allowed return the appropriate access key.
			return ErrNone
		}
	}

	return ErrAccessDenied
}

// authorizeReplicationDelete preserves the established target-credential
// contract for trusted replication: DeleteObject and ReplicateDelete must be
// allowed, while an explicit DeleteObjectVersion deny still blocks a named
// version. Ordinary S3 requests never use this compatibility path.
func authorizeReplicationDelete(ctx context.Context, r *http.Request) APIErrorCode {
	if s3Err := authorizeRequest(ctx, r, policy.DeleteObjectAction); s3Err != ErrNone {
		return s3Err
	}
	reqInfo := logger.GetReqInfo(ctx)
	if reqInfo == nil {
		return ErrAccessDenied
	}
	if reqInfo.VersionID == "" {
		return ErrNone
	}
	cred := reqInfo.Cred
	values := buildAuthConditionValues(ctx, r, policy.DeleteObjectVersionAction, reqInfo.VersionID, "", cred, "", nil)
	if !globalIAMSys.IsAllowed(policy.Args{
		AccountName:     cred.AccessKey,
		Groups:          cred.Groups,
		Action:          policy.DeleteObjectVersionAction,
		BucketName:      reqInfo.BucketName,
		ConditionValues: values,
		ObjectName:      reqInfo.ObjectName,
		IsOwner:         reqInfo.Owner,
		Claims:          cred.Claims,
		DenyOnly:        true,
	}) {
		return ErrAccessDenied
	}
	return ErrNone
}

// Check request auth type verifies the incoming http request
//   - validates the request signature
//   - validates the policy action if anonymous tests bucket policies if any,
//     for authenticated requests validates IAM policies.
//
// returns APIErrorCode if any to be replied to the client.
// Additionally returns the accessKey used in the request, and if this request is by an admin.
func checkRequestAuthTypeCredential(ctx context.Context, r *http.Request, action policy.Action) (cred auth.Credentials, owner bool, s3Err APIErrorCode) {
	s3Err = authenticateRequest(ctx, r, action)
	reqInfo := logger.GetReqInfo(ctx)
	if reqInfo == nil {
		return cred, owner, ErrAccessDenied
	}

	cred = reqInfo.Cred
	owner = reqInfo.Owner
	if s3Err != ErrNone {
		return cred, owner, s3Err
	}

	return cred, owner, authorizeRequest(ctx, r, action)
}

// Verify if request has valid AWS Signature Version '2'.
func isReqAuthenticatedV2(r *http.Request) (s3Error APIErrorCode) {
	if isRequestSignatureV2(r) {
		return doesSignV2Match(r)
	}
	return doesPresignV2SignatureMatch(r)
}

func reqSignatureV4Verify(r *http.Request, region string, stype serviceType) (s3Error APIErrorCode) {
	sha256sum := getContentSha256Cksum(r, stype)
	switch {
	case isRequestSignatureV4(r):
		return doesSignatureMatch(sha256sum, r, region, stype)
	case isRequestPresignedSignatureV4(r):
		return doesPresignedSignatureMatch(sha256sum, r, region, stype)
	default:
		return ErrAccessDenied
	}
}

// Verify if request has valid AWS Signature Version '4'.
func isReqAuthenticated(ctx context.Context, r *http.Request, region string, stype serviceType) (s3Error APIErrorCode) {
	if errCode := reqSignatureV4Verify(r, region, stype); errCode != ErrNone {
		return errCode
	}

	return prepareRequestBody(ctx, r, !skipContentSha256Cksum(r))
}

// prepareRequestBody defers reading until the handler needs the body. Requests
// checked for several actions share one verifier and one read position.
func prepareRequestBody(ctx context.Context, r *http.Request, checkSHA256 bool) APIErrorCode {
	if _, ok := r.Body.(*verifiedRequestBody); ok {
		return ErrNone
	}

	clientETag, err := etag.FromContentMD5(r.Header)
	if err != nil {
		return ErrInvalidDigest
	}

	// Use the same header/query selection as signature verification.
	// STS separately hashes its body for its signature.
	var contentSHA256 string
	if checkSHA256 {
		contentSHA256 = getContentSha256Cksum(r, serviceS3)
		if contentSHA256 == "" {
			return ErrContentSHA256Mismatch
		}
	}
	if len(clientETag) == 0 && contentSHA256 == "" {
		return ErrNone
	}

	// Keep the signed digests independent of any checksum reader already
	// on the body. Expose only Read so hash.NewReader builds fresh hashers.
	src := struct{ io.Reader }{r.Body}
	reader, err := hash.NewReader(ctx, src, -1, clientETag.String(), contentSHA256, -1)
	if err != nil {
		return toAPIErrorCode(ctx, err)
	}
	r.Body = &verifiedRequestBody{Closer: r.Body, src: reader, size: r.ContentLength, limit: maxVerifiedBodySize}
	return ErrNone
}

// Document decoders can stop after one value or at a byte limit. Read the
// hashing stream through EOF before returning any bytes to such callers.
type verifiedRequestBody struct {
	io.Closer
	src   io.Reader
	size  int64
	limit int64
	data  bytes.Reader
	err   error
}

// setVerifiedBodyLimit applies an operation's own document limit before
// the first read. A limit on the decoder alone cannot bound verification.
func setVerifiedBodyLimit(r *http.Request, limit int64) {
	if body, ok := r.Body.(*verifiedRequestBody); ok && body.src != nil {
		body.limit = min(body.limit, limit)
	}
}

func (b *verifiedRequestBody) readAll() ([]byte, error) {
	if b.size > b.limit {
		return nil, hash.SizeTooLarge{Want: b.limit, Got: b.size}
	}
	data, err := io.ReadAll(io.LimitReader(b.src, b.limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > b.limit {
		return nil, hash.SizeTooLarge{Want: b.limit, Got: int64(len(data))}
	}
	return data, nil
}

func (b *verifiedRequestBody) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, b.err
	}
	if b.src != nil {
		data, err := b.readAll()
		b.src = nil
		b.err = err
		b.data.Reset(data)
	}
	if b.err != nil {
		return 0, b.err
	}
	n, err := b.data.Read(p)
	if b.data.Len() == 0 {
		b.data.Reset(nil)
	}
	return n, err
}

// requestBodyStream is only for callers that discard the stream or read it
// through EOF and check the error before using any data. Keep the hash reader
// in the stream without buffering large archives a second time.
func requestBodyStream(r *http.Request) io.Reader {
	if body, ok := r.Body.(*verifiedRequestBody); ok && body.src != nil {
		return body.src
	}
	return r.Body
}

// List of all support S3 auth types.
var supportedS3AuthTypes = map[authType]struct{}{
	authTypeAnonymous:                {},
	authTypePresigned:                {},
	authTypePresignedV2:              {},
	authTypeSigned:                   {},
	authTypeSignedV2:                 {},
	authTypePostPolicy:               {},
	authTypeStreamingSigned:          {},
	authTypeStreamingSignedTrailer:   {},
	authTypeStreamingUnsignedTrailer: {},
}

// Validate if the authType is valid and supported.
func isSupportedS3AuthType(aType authType) bool {
	_, ok := supportedS3AuthTypes[aType]
	return ok
}

// setAuthMiddleware to validate authorization header for the incoming request.
func setAuthMiddleware(h http.Handler) http.Handler {
	// handler for validating incoming authorization headers.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tc, ok := r.Context().Value(mcontext.ContextTraceKey).(*mcontext.TraceCtxt)

		aType := getRequestAuthType(r)
		switch aType {
		case authTypeSigned, authTypeSignedV2, authTypeStreamingSigned, authTypeStreamingSignedTrailer, authTypeStreamingUnsignedTrailer:
			// STREAMING-UNSIGNED-PAYLOAD-TRAILER is valid for a genuinely
			// anonymous request. Once Authorization is present, it is a
			// signed REST-HEADER request and must obey the same date/skew
			// bound as the other SigV4 streaming forms.
			if aType == authTypeStreamingUnsignedTrailer && r.Header.Get(xhttp.Authorization) == "" {
				h.ServeHTTP(w, r)
				return
			}
			// Verify if date headers are set, if not reject the request
			amzDate, errCode := parseAmzDateHeader(r)
			if errCode != ErrNone {
				if ok {
					tc.FuncName = "handler.Auth"
					tc.ResponseRecorder.LogErrBody = true
				}

				// All our internal APIs are sensitive towards Date
				// header, for all requests where Date header is not
				// present we will reject such clients.
				defer logger.AuditLog(r.Context(), w, r, mustGetClaimsFromToken(r))
				writeErrorResponse(r.Context(), w, errorCodes.ToAPIErr(errCode), r.URL)
				globalHTTPStats.rejectedRequestsTime.Add(1)
				return
			}
			// Verify if the request date header is shifted by less than globalMaxSkewTime parameter in the past
			// or in the future, reject request otherwise.
			curTime := UTCNow()
			if curTime.Sub(amzDate) > globalMaxSkewTime || amzDate.Sub(curTime) > globalMaxSkewTime {
				if ok {
					tc.FuncName = "handler.Auth"
					tc.ResponseRecorder.LogErrBody = true
				}

				defer logger.AuditLog(r.Context(), w, r, mustGetClaimsFromToken(r))
				writeErrorResponse(r.Context(), w, errorCodes.ToAPIErr(ErrRequestTimeTooSkewed), r.URL)
				globalHTTPStats.rejectedRequestsTime.Add(1)
				return
			}
			h.ServeHTTP(w, r)
			return
		case authTypeJWT, authTypeSTS:
			h.ServeHTTP(w, r)
			return
		default:
			if isSupportedS3AuthType(aType) {
				h.ServeHTTP(w, r)
				return
			}
		}

		if ok {
			tc.FuncName = "handler.Auth"
			tc.ResponseRecorder.LogErrBody = true
		}

		defer logger.AuditLog(r.Context(), w, r, mustGetClaimsFromToken(r))
		writeErrorResponse(r.Context(), w, errorCodes.ToAPIErr(ErrSignatureVersionNotSupported), r.URL)
		globalHTTPStats.rejectedRequestsAuth.Add(1)
	})
}

// isPutActionAllowed - check if PUT operation is allowed on the resource, this
// call verifies bucket policies and IAM policies, supports multi user
// checks etc.
func isPutActionAllowed(ctx context.Context, atype authType, bucketName, objectName string, r *http.Request, action policy.Action) (s3Err APIErrorCode) {
	return isPutActionAllowedWithRequestTags(ctx, atype, bucketName, objectName, r, action, nil)
}

func isPutActionAllowedWithRequestTags(ctx context.Context, atype authType, bucketName, objectName string, r *http.Request, action policy.Action, requestTags *string) (s3Err APIErrorCode) {
	var cred auth.Credentials
	var owner bool
	region := globalSite.Region()
	switch atype {
	case authTypeUnknown:
		return ErrSignatureVersionNotSupported
	case authTypeSignedV2, authTypePresignedV2:
		cred, owner, s3Err = getReqAccessKeyV2(r)
	case authTypeStreamingSigned, authTypePresigned, authTypeSigned, authTypeStreamingSignedTrailer:
		cred, owner, s3Err = getReqAccessKeyV4(r, region, serviceS3)
	case authTypeStreamingUnsignedTrailer:
		cred, owner, s3Err = getReqAccessKeyV4(r, region, serviceS3)
		if s3Err == ErrMissingFields {
			// Could be anonymous. cred + owner is zero value.
			s3Err = ErrNone
		}
	}
	if s3Err != ErrNone {
		return s3Err
	}

	reqInfo := logger.GetReqInfo(ctx)
	if reqInfo == nil {
		return ErrAccessDenied
	}
	reqInfo.Lock()
	reqInfo.Cred = cred
	reqInfo.Owner = owner
	reqInfo.Region = region
	reqInfo.Unlock()

	return isPutActionAllowedWithCred(bucketName, objectName, r, action, requestTags, cred, owner)
}

func isPutActionAllowedWithCred(bucketName, objectName string, r *http.Request, action policy.Action, requestTags *string, cred auth.Credentials, owner bool) APIErrorCode {
	// Do not check for PutObjectRetentionAction permission,
	// if neither retention values nor a replica retention revision are set.
	// Can happen when bucket has default lock config set
	if action == policy.PutObjectRetentionAction &&
		r.Header.Get(xhttp.AmzObjectLockMode) == "" &&
		r.Header.Get(xhttp.AmzObjectLockRetainUntilDate) == "" &&
		r.Header.Get(xhttp.MinIOSourceObjectRetentionTimestamp) == "" {
		return ErrNone
	}

	conditionCred := cred
	if cred.AccessKey == "" {
		conditionCred = auth.AnonymousCredentials
	}
	// Object Lock headers apply to the destination, even when the copy
	// source names a version. A replica write may name its own version.
	versionID := strings.TrimSpace(r.Form.Get(xhttp.VersionID))
	conditions := buildAuthConditionValues(r.Context(), r, action, versionID, "", conditionCred, "", requestTags)
	if action == policy.PutObjectRetentionAction {
		// An invalid or missing pair yields a zero date. checkPutObjectLockAllowed
		// rejects invalid headers or treats an empty replica update as a removal.
		_, until, _ := objectlock.ParseObjectLockRetentionFields(r.Header)
		if err := setRemainingRetentionDays(conditions, until.Time); err != nil {
			return ErrAccessDenied
		}
	}
	return isPutActionAllowedWithConditions(bucketName, objectName, action, conditions, cred, owner)
}

func isPutActionAllowedWithConditions(bucketName, objectName string, action policy.Action, conditions map[string][]string, cred auth.Credentials, owner bool) APIErrorCode {
	if cred.AccessKey == "" {
		if globalPolicySys.IsAllowed(policy.BucketPolicyArgs{
			AccountName:     cred.AccessKey,
			Groups:          cred.Groups,
			Action:          action,
			BucketName:      bucketName,
			ConditionValues: conditions,
			IsOwner:         false,
			ObjectName:      objectName,
		}) {
			return ErrNone
		}
		return ErrAccessDenied
	}

	if globalIAMSys.IsAllowed(policy.Args{
		AccountName:     cred.AccessKey,
		Groups:          cred.Groups,
		Action:          action,
		BucketName:      bucketName,
		ConditionValues: conditions,
		ObjectName:      objectName,
		IsOwner:         owner,
		Claims:          cred.Claims,
	}) {
		return ErrNone
	}
	return ErrAccessDenied
}
