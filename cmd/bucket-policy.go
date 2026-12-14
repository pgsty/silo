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
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	jsoniter "github.com/json-iterator/go"
	miniogopolicy "github.com/minio/minio-go/v7/pkg/policy"
	"github.com/minio/minio-go/v7/pkg/tags"
	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/handlers"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/minio/internal/logger"
	"github.com/pgsty/silo-pkg/v3/policy"
	"github.com/pgsty/silo-pkg/v3/policy/condition"
)

// PolicySys - policy subsystem.
type PolicySys struct{}

// Get returns stored bucket policy
func (sys *PolicySys) Get(bucket string) (*policy.BucketPolicy, error) {
	policy, _, err := globalBucketMetadataSys.GetPolicyConfig(bucket)
	return policy, err
}

// IsAllowed - checks given policy args is allowed to continue the Rest API.
func (sys *PolicySys) IsAllowed(args policy.BucketPolicyArgs) bool {
	p, err := sys.Get(args.BucketName)
	if err == nil {
		return p.IsAllowed(args)
	}

	// Log unhandled errors.
	if _, ok := err.(BucketPolicyNotFound); !ok {
		internalLogIf(GlobalContext, err, logger.WarningKind)
	}

	// As policy is not available for given bucket name, returns IsOwner i.e.
	// operation is allowed only for owner.
	return args.IsOwner
}

// NewPolicySys - creates new policy system.
func NewPolicySys() *PolicySys {
	return &PolicySys{}
}

type conditionValueSource uint8

const (
	conditionValueFromHeader conditionValueSource = 1 << iota
	conditionValueFromQuery
)

// clientSuppliedConditionKeys records where each request-derived condition
// value actually comes from. Most x-amz-* values are headers, list parameters
// are query-only, and storage class retains the compatible query form consumed
// by object operations.
var clientSuppliedConditionKeys = map[string]conditionValueSource{
	"prefix":    conditionValueFromQuery,
	"delimiter": conditionValueFromQuery,
	"max-keys":  conditionValueFromQuery,
	// AWS explicitly excludes the query-string form from this policy key,
	// even though MinIO may consume it separately while verifying a presign.
	"x-amz-content-sha256":                            conditionValueFromHeader,
	"x-amz-copy-source":                               conditionValueFromHeader,
	"x-amz-metadata-directive":                        conditionValueFromHeader,
	"x-amz-server-side-encryption":                    conditionValueFromHeader,
	"x-amz-server-side-encryption-aws-kms-key-id":     conditionValueFromHeader,
	"x-amz-server-side-encryption-customer-algorithm": conditionValueFromHeader,
	"x-amz-storage-class":                             conditionValueFromHeader | conditionValueFromQuery,
}

// internalConditionKeys holds every other name a condition key can resolve to.
// Those name values MinIO derives for itself - identity from the credential,
// time from the clock, transport from the connection - and a request must never
// write one, whether or not the server populated it this time round: a name the
// server left empty is as forgeable as one it filled in, and the condition
// reading it cannot tell the difference.
//
// Deriving the set from the condition keys rather than from what
// getConditionValues writes is what makes it complete. The engine reads by key
// name, so the key list is the attack surface; enumerating the writes misses
// every key the server has no value for, which is most of jwt: and ldap:. It
// also defaults new upstream keys to reserved, which is the safe direction.
//
// Reserving a name only removes it from the condition map. Request handling is
// untouched - a handler still reads its own query parameters and headers.
//
// aws:SourceIp is still only as trustworthy as the forwarding headers it is
// computed from, see the note on GetSourceIPFromHeaders.
var internalConditionKeys = func() map[string]struct{} {
	keys := make(map[string]struct{}, 2*len(condition.AllSupportedKeys))
	for _, keyName := range condition.AllSupportedKeys {
		name := keyName.ToKey().Name()
		if _, clientSupplied := clientSuppliedConditionKeys[name]; clientSupplied {
			continue
		}
		// A condition key resolves against its exact name and falls back to the
		// canonical MIME form, so both spellings have to be held. This is also
		// what covers object lock, stored as Object-Lock-Mode and read as
		// s3:object-lock-mode.
		keys[name] = struct{}{}
		keys[http.CanonicalHeaderKey(name)] = struct{}{}
	}
	return keys
}()

// Tag conditions name one tag key each, so the variable forms are reserved by
// prefix; the bare names come from the loop above.
var internalConditionKeyPrefixes = []string{"ExistingObjectTag/", "RequestObjectTag/"}

func isInternalConditionKey(key string) bool {
	if _, ok := internalConditionKeys[key]; ok {
		return true
	}
	for _, prefix := range internalConditionKeyPrefixes {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

// firstConditionValue matches Header.Get and Form.Get for scalar fields.
// Keep an explicit empty first value and leave the request slices intact.
func firstConditionValue(values []string) []string {
	n := min(1, len(values))
	return values[:n:n]
}

func addRequestConditionValues(args map[string][]string, key string, values []string, source conditionValueSource) {
	if isInternalConditionKey(key) {
		return
	}
	name := strings.ToLower(key)
	if allowed, ok := clientSuppliedConditionKeys[name]; ok {
		if allowed&source == 0 || (source == conditionValueFromQuery && key != name) {
			return
		}
		args[key] = firstConditionValue(values)
		return
	}

	// Keep all values for unrelated fields such as user metadata.
	if existing, ok := args[key]; ok {
		args[key] = append(existing, values...)
	} else {
		args[key] = values
	}
}

// versionIDForPolicy expresses a named version as the object layer reports it.
// Keep non-UUID values intact for the handler's normal validation.
func versionIDForPolicy(versionID string) string {
	if versionID == nullVersionID {
		return nullVersionID
	}
	id, err := uuid.Parse(versionID)
	if err != nil {
		return versionID
	}
	if id == uuid.Nil {
		return nullVersionID
	}
	return id.String()
}

type copySourceVersionKey struct{}

// Only CopyObject and UploadPartCopy use a source version as a fallback
// for request conditions. Keep it on both the request and its later clones.
func withCopySourceVersion(ctx context.Context, r *http.Request, versionID string) (context.Context, *http.Request) {
	if versionID == "" {
		return ctx, r
	}
	ctx = context.WithValue(ctx, copySourceVersionKey{}, versionID)
	return ctx, r.WithContext(ctx)
}

func getConditionValues(r *http.Request, lc string, cred auth.Credentials) map[string][]string {
	return getConditionValuesWithExistingTags(r, lc, cred, "")
}

func getConditionValuesWithExistingTags(r *http.Request, lc string, cred auth.Credentials, existingTags string) map[string][]string {
	return getConditionValuesWithTags(r, lc, cred, existingTags, nil)
}

func getConditionValuesWithTags(r *http.Request, lc string, cred auth.Credentials, existingTags string, requestTags *string) map[string][]string {
	return getRequestConditionValues(r, lc, cred, existingTags, requestTags, nil)
}

func getRequestConditionValues(r *http.Request, lc string, cred auth.Credentials, existingTags string, requestTags *string, postForm http.Header) map[string][]string {
	conditions := newRequestConditions(r, lc, cred, requestTags, postForm)
	return conditions.forEvaluation(existingTags)
}

// requestConditions holds the request fields common to successive policy checks.
// The returned map is borrowed until the next check. Only use it serially.
type requestConditions struct {
	values       map[string][]string
	signedAt     *time.Time
	existingTags string
	tagKeys      []string
}

func (c *requestConditions) forEvaluation(existingTags string) map[string][]string {
	// Time conditions must still reflect the individual policy evaluation.
	now := UTCNow()
	c.values["CurrentTime"] = []string{now.Format(time.RFC3339)}
	c.values["EpochTime"] = []string{strconv.FormatInt(now.Unix(), 10)}
	if c.signedAt != nil {
		c.values["signatureAge"] = []string{strconv.FormatInt(now.Sub(*c.signedAt).Milliseconds(), 10)}
	}

	if existingTags == c.existingTags {
		return c.values
	}
	// Only visit keys from the previous object, even on a long listing.
	for _, key := range c.tagKeys {
		delete(c.values, key)
	}
	c.tagKeys = c.tagKeys[:0]
	c.existingTags = existingTags
	if existingTags != "" {
		tag, _ := tags.ParseObjectTags(existingTags)
		if tag != nil {
			for k, v := range tag.ToMap() {
				key := condition.NewKey(condition.ExistingObjectTag, k).Name()
				c.values[key] = []string{v}
				c.tagKeys = append(c.tagKeys, key)
			}
		}
	}
	return c.values
}

// forPostUpload reuses the signed form's common conditions across destinations.
// Replace the previous object's tags and storage class with the metadata that
// will be passed to PutObject, including when either field is absent.
func (c *requestConditions) forPostUpload(metadata map[string]string) map[string][]string {
	values := c.forEvaluation("")
	for _, key := range values["RequestObjectTagKeys"] {
		delete(values, condition.NewKey(condition.RequestObjectTag, key).Name())
	}
	delete(values, "RequestObjectTagKeys")
	addRequestTagConditions(values, metadata[xhttp.AmzObjectTagging])
	if class, ok := metadata[xhttp.AmzStorageClass]; ok {
		values[xhttp.AmzStorageClass] = []string{class}
	} else {
		delete(values, xhttp.AmzStorageClass)
	}
	return values
}

func addRequestTagConditions(args map[string][]string, userTags string) {
	if userTags == "" {
		return
	}
	tag, _ := tags.ParseObjectTags(userTags)
	if tag == nil {
		return
	}
	tagMap := tag.ToMap()
	keys := make([]string, 0, len(tagMap))
	for k, v := range tagMap {
		args[condition.NewKey(condition.RequestObjectTag, k).Name()] = []string{v}
		keys = append(keys, k)
	}
	args["RequestObjectTagKeys"] = keys
}

// setGroupConditionValues gives claims precedence over credential groups.
// String claims are already in values. Built-in users and their derived
// credentials can instead have memberships recorded only in IAM.
func setGroupConditionValues(values map[string][]string, username string, claims map[string]any, groups []string) {
	if list, ok := claims["groups"].([]any); ok {
		var claimed []string
		for _, item := range list {
			if group, ok := item.(string); ok {
				claimed = append(claimed, group)
			}
		}
		if len(claimed) > 0 {
			values["groups"] = claimed
			return
		}
	}
	if _, ok := values["groups"]; ok {
		return
	}
	if len(groups) == 0 {
		groups = globalIAMSys.policyConditionGroups(username)
	}
	if len(groups) > 0 {
		values["groups"] = groups
	}
}

// newPostUploadConditions uses the verified form for authentication and upload
// fields. Start without tags since each destination supplies its own.
func newPostUploadConditions(r *http.Request, cred auth.Credentials, form http.Header) requestConditions {
	return newRequestConditions(r, "", cred, new(string), form)
}

// Pass a non-nil postForm only for an upload authenticated by its form.
func newRequestConditions(r *http.Request, lc string, cred auth.Credentials, requestTags *string, postForm http.Header) requestConditions {
	var (
		username = cred.AccessKey
		claims   = cred.Claims
	)

	if cred.IsTemp() || cred.IsServiceAccount() {
		// For derived credentials, check the parent user's permissions.
		username = cred.ParentUser
	}

	principalType := "Anonymous"
	if username != "" {
		principalType = "User"
		if len(claims) > 0 {
			principalType = "AssumedRole"
		}
		if username == globalActiveCred.AccessKey {
			principalType = "Account"
		}
	}

	// Match newContext and getOpts. Only a copy handler supplies a fallback.
	vid := strings.TrimSpace(r.Form.Get(xhttp.VersionID))
	if vid == "" {
		vid, _ = r.Context().Value(copySourceVersionKey{}).(string)
	}

	// getRequestAuthType also parses the query for other conditions. A verified
	// POST form determines the authentication method regardless of HTTP fields.
	authType := getRequestAuthType(r)
	uploadFields := r.Header
	if postForm != nil {
		authType = authTypePostPolicy
		uploadFields = postForm
	}

	var signatureVersion string
	switch authType {
	case authTypeSignedV2, authTypePresignedV2:
		signatureVersion = signV2Algorithm
	case authTypeSigned, authTypePresigned, authTypeStreamingSigned,
		authTypeStreamingSignedTrailer:
		signatureVersion = signV4Algorithm
	case authTypeStreamingUnsignedTrailer:
		// This form is also valid for a genuinely anonymous request. Only
		// expose SigV4 condition values when header authentication is present.
		if r.Header.Get(xhttp.Authorization) != "" {
			signatureVersion = signV4Algorithm
		}
	}

	var authtype string
	switch authType {
	case authTypePresignedV2, authTypePresigned:
		authtype = "REST-QUERY-STRING"
	case authTypeSignedV2, authTypeSigned, authTypeStreamingSigned, authTypeStreamingSignedTrailer:
		authtype = "REST-HEADER"
	case authTypeStreamingUnsignedTrailer:
		if r.Header.Get(xhttp.Authorization) != "" {
			authtype = "REST-HEADER"
		}
	case authTypePostPolicy:
		// The multipart content type alone does not identify a signed form.
		if postForm != nil && cred.AccessKey != "" {
			authtype = "POST"
			signatureVersion = postPolicySignatureVersion(postForm)
		}
	}

	args := map[string][]string{
		"SecureTransport":  {strconv.FormatBool(r.TLS != nil)},
		"SourceIp":         {handlers.GetSourceIPRaw(r)},
		"UserAgent":        {r.UserAgent()},
		"Referer":          {r.Referer()},
		"principaltype":    {principalType},
		"userid":           {username},
		"username":         {username},
		"signatureversion": {signatureVersion},
		"authType":         {authtype},
	}

	// Null conditions distinguish an absent key from a present key with an
	// empty value. Only expose s3:versionid when the request names a version.
	if vid != "" {
		args["versionid"] = []string{versionIDForPolicy(vid)}
	}

	if lc != "" {
		args["LocationConstraint"] = []string{lc}
	}
	if storageClass, ok := getRequestHeaderOrQueryValue(r, xhttp.AmzStorageClass); ok {
		args[strings.ToLower(xhttp.AmzStorageClass)] = []string{storageClass}
	}

	cloneHeader := r.Header.Clone()

	// s3:signatureAge is derived from the presigned X-Amz-Date rather than from
	// anything the verifier writes back: PutObject and UploadPart authorize
	// before they verify the signature, so a post-verification value is not yet
	// available on the first evaluation. The date is bound by the signature
	// (doesPresignedSignatureMatch rebuilds and compares it), so a forged date
	// only changes the authorization outcome of a request that then fails
	// verification. A date that does not parse leaves the key absent; the
	// verifier rejects the request as ErrMalformedPresignedDate.
	var signedAt *time.Time
	if authType == authTypePresigned {
		if signedDate, err := time.Parse(iso8601Format, r.Form.Get(xhttp.AmzDate)); err == nil {
			signedAt = &signedDate
		}
	}

	// Expose the payload hash for signed and presigned SigV4 requests
	// and the framing marker for aws-chunked uploads, including unsigned
	// trailers. A query parameter alone never creates the condition.
	switch authType {
	case authTypeSigned, authTypePresigned, authTypeStreamingSigned,
		authTypeStreamingSignedTrailer, authTypeStreamingUnsignedTrailer:
		if _, ok := r.Header[xhttp.AmzContentSha256]; ok {
			// Match the verifier's presigned query precedence and first header value.
			args[xhttp.AmzContentSha256] = []string{getContentSha256Cksum(r, serviceS3)}
		}
	}

	// Tag keys are literal policy variables. Preserve dots and slashes in both tag sets.
	userTags := cloneHeader.Get(xhttp.AmzObjectTagging)
	if requestTags != nil {
		userTags = *requestTags
	}
	addRequestTagConditions(args, userTags)

	// POST uses signed form fields for Object Lock. Preserve their spelling
	// for the subsequent POST policy check when normalizing IAM values.
	for _, objLock := range []string{
		xhttp.AmzObjectLockMode,
		xhttp.AmzObjectLockLegalHold,
		xhttp.AmzObjectLockRetainUntilDate,
	} {
		if values, ok := uploadFields[objLock]; ok {
			if len(values) > 0 && objLock != xhttp.AmzObjectLockRetainUntilDate {
				values = []string{strings.ToUpper(values[0])}
			}
			args[strings.TrimPrefix(objLock, "X-Amz-")] = firstConditionValue(values)
		}
		cloneHeader.Del(objLock)
	}

	for key, values := range cloneHeader {
		if strings.EqualFold(key, xhttp.AmzContentSha256) ||
			strings.EqualFold(key, xhttp.AmzObjectTagging) ||
			strings.EqualFold(key, xhttp.AmzStorageClass) ||
			strings.EqualFold(key, xhttp.AmzServerSideEncryption) ||
			strings.EqualFold(key, xhttp.AmzServerSideEncryptionKmsID) ||
			strings.EqualFold(key, xhttp.AmzServerSideEncryptionCustomerAlgorithm) {
			continue
		}
		addRequestConditionValues(args, key, values, conditionValueFromHeader)
	}

	cloneURLValues := make(url.Values, len(r.Form))
	maps.Copy(cloneURLValues, r.Form)

	for key, values := range cloneURLValues {
		if strings.EqualFold(key, xhttp.AmzObjectTagging) || strings.EqualFold(key, xhttp.AmzStorageClass) {
			continue
		}
		addRequestConditionValues(args, key, values, conditionValueFromQuery)
	}

	// JWT specific values
	//
	// Add all string claims
	for k, v := range claims {
		vStr, ok := v.(string)
		if ok {
			// Trim any LDAP specific prefix
			args[strings.ToLower(strings.TrimPrefix(k, "ldap"))] = []string{vStr}
		}
	}

	setGroupConditionValues(args, username, claims, cred.Groups)

	// SSE reads one value from the request headers, or from the signed form
	// fields for POST uploads. Expose that same input, preserving presence
	// and the original key ID spelling for the policy engine.
	setEncryptionField := func(header string, key condition.KeyName) {
		delete(args, key.Name())
		if fields := uploadFields[header]; len(fields) > 0 {
			args[header] = []string{fields[0]}
		} else {
			delete(args, header)
		}
	}
	setEncryptionField(xhttp.AmzServerSideEncryption, condition.S3XAmzServerSideEncryption)
	setEncryptionField(xhttp.AmzServerSideEncryptionCustomerAlgorithm, condition.S3XAmzServerSideEncryptionCustomerAlgorithm)
	if uploadFields.Get(xhttp.AmzServerSideEncryption) == xhttp.AmzEncryptionKMS {
		setEncryptionField(xhttp.AmzServerSideEncryptionKmsID, condition.S3XAmzServerSideEncryptionAwsKmsKeyID)
	} else {
		delete(args, condition.S3XAmzServerSideEncryptionAwsKmsKeyID.Name())
		delete(args, xhttp.AmzServerSideEncryptionKmsID)
	}
	return requestConditions{values: args, signedAt: signedAt}
}

// PolicyToBucketAccessPolicy converts a MinIO policy into a minio-go policy data structure.
func PolicyToBucketAccessPolicy(bucketPolicy *policy.BucketPolicy) (*miniogopolicy.BucketAccessPolicy, error) {
	// Return empty BucketAccessPolicy for empty bucket policy.
	if bucketPolicy == nil {
		return &miniogopolicy.BucketAccessPolicy{Version: policy.DefaultVersion}, nil
	}

	data, err := json.Marshal(bucketPolicy)
	if err != nil {
		// This should not happen because bucketPolicy is valid to convert to JSON data.
		return nil, err
	}

	var policyInfo miniogopolicy.BucketAccessPolicy
	json := jsoniter.ConfigCompatibleWithStandardLibrary
	if err = json.Unmarshal(data, &policyInfo); err != nil {
		// This should not happen because data is valid to JSON data.
		return nil, err
	}

	return &policyInfo, nil
}

// BucketAccessPolicyToPolicy - converts minio-go/policy.BucketAccessPolicy to policy.BucketPolicy.
func BucketAccessPolicyToPolicy(policyInfo *miniogopolicy.BucketAccessPolicy) (*policy.BucketPolicy, error) {
	data, err := json.Marshal(policyInfo)
	if err != nil {
		// This should not happen because policyInfo is valid to convert to JSON data.
		return nil, err
	}

	var bucketPolicy policy.BucketPolicy
	json := jsoniter.ConfigCompatibleWithStandardLibrary
	if err = json.Unmarshal(data, &bucketPolicy); err != nil {
		// This should not happen because data is valid to JSON data.
		return nil, err
	}

	return &bucketPolicy, nil
}
