// Copyright (c) 2015-2026 MinIO, Inc.
// Copyright (c) 2026 PGSTY
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package cmd

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/minio/minio/internal/auth"
	objectreplication "github.com/minio/minio/internal/bucket/replication"
	"github.com/minio/minio/internal/crypto"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/minio/internal/logger"
	"github.com/pgsty/silo-pkg/v3/policy"
)

type (
	replicationTrustKey struct{}
	replicaTrustKey     struct{}
)

// hasReplicationMarker reports whether the internal replication marker has
// its one accepted wire value. Header presence alone is never a trust signal.
func hasReplicationMarker(h http.Header) bool {
	values, ok := h[http.CanonicalHeaderKey(xhttp.MinIOSourceReplicationRequest)]
	return ok && len(values) == 1 && values[0] == "true"
}

func hasReplicationMarkerHeader(h http.Header) bool {
	_, ok := h[http.CanonicalHeaderKey(xhttp.MinIOSourceReplicationRequest)]
	return ok
}

func hasReplicaStatus(h http.Header) bool {
	return h.Get(xhttp.AmzBucketReplicationStatus) == objectreplication.Replica.String()
}

func withReplicationTrust(ctx context.Context, trusted, replicaTrusted bool) context.Context {
	ctx = context.WithValue(ctx, replicationTrustKey{}, trusted)
	return context.WithValue(ctx, replicaTrustKey{}, trusted && replicaTrusted)
}

func isTrustedReplication(ctx context.Context) bool {
	trusted, _ := ctx.Value(replicationTrustKey{}).(bool)
	return trusted
}

func isReplicaTrusted(ctx context.Context) bool {
	trusted, _ := ctx.Value(replicaTrustKey{}).(bool)
	return trusted
}

// Missing versions and delete markers have no tags. Preserve other errors so
// an unreadable tag set cannot grant trust and peers can retry storage failures.
func replicationTargetTags(oi ObjectInfo, err error) (string, error) {
	switch {
	case err == nil && !oi.DeleteMarker:
		return oi.UserTags, nil
	case oi.DeleteMarker && (err == nil || isErrMethodNotAllowed(err)),
		isErrObjectNotFound(err), isErrVersionNotFound(err), isErrBucketNotFound(err):
		return "", nil
	default:
		return "", err
	}
}

func replicationTargetInfo(ctx context.Context, getObjectInfo GetObjectInfoFn, bucket, object, versionID string) (ObjectInfo, error) {
	return getObjectInfo(ctx, bucket, object, ObjectOptions{VersionID: versionID, NoAuditLog: true})
}

// Only call after authentication. An anonymous bucket-policy grant cannot
// turn client-controlled internal headers into trusted state.
func signedReplicationPeer(ctx context.Context, r *http.Request) bool {
	reqInfo := logger.GetReqInfo(ctx)
	return reqInfo != nil && reqInfo.Cred.AccessKey != "" && replicationHeadersSigned(r)
}

// Match getOpts and putOptsFromReq even when CopyObject clears ReqInfo.VersionID.
func replicationRequestVersion(r *http.Request) string {
	return strings.TrimSpace(r.Form.Get(xhttp.VersionID))
}

// Reads and continuations of an existing upload select just one version.
func authorizeReplicationObject(ctx context.Context, r *http.Request, bucket, object, versionID string, getObjectInfo GetObjectInfoFn) APIErrorCode {
	if !signedReplicationPeer(ctx, r) {
		return ErrAccessDenied
	}
	existingTags, err := replicationTargetTags(replicationTargetInfo(ctx, getObjectInfo, bucket, object, versionID))
	if err != nil {
		return toAPIErrorCode(ctx, err)
	}
	return authorizeTargetWithTags(ctx, r, policy.ReplicateObjectAction, bucket, object, versionID, existingTags, nil)
}

// A write without a version selector must pass the checks for both the
// current object and the version it will write. Only the stored tags change
// between checks. The request's version condition stays the same.
func authorizeReplicationWriteTargets(ctx context.Context, getObjectInfo GetObjectInfoFn, bucket, object, versionID string, allow func(existingTags string) APIErrorCode) APIErrorCode {
	oi, readErr := replicationTargetInfo(ctx, getObjectInfo, bucket, object, versionID)
	existingTags, err := replicationTargetTags(oi, readErr)
	if err != nil {
		return toAPIErrorCode(ctx, err)
	}
	if code := allow(existingTags); code != ErrNone || versionID != "" {
		return code
	}
	// A federated copy can have no local destination bucket.
	if isErrBucketNotFound(readErr) {
		return ErrNone
	}
	vc, err := globalBucketVersioningSys.Get(bucket)
	if err != nil {
		return toAPIErrorCode(ctx, err)
	}
	switch {
	case isDirObject(object) || vc.PrefixSuspended(object):
		// putOpts and delOpts explicitly select null for directories.
		// A suspended key's null version can differ from the current one.
		if readErr == nil && normalizeVersionID(oi.VersionID) == nullVersionID {
			return ErrNone
		}
		nullTags, err := replicationTargetTags(replicationTargetInfo(ctx, getObjectInfo, bucket, object, nullVersionID))
		if err != nil {
			return toAPIErrorCode(ctx, err)
		}
		return allow(nullTags)
	case vc.PrefixEnabled(object) && existingTags != "":
		// A newly allocated version or delete marker has no stored tags.
		return allow("")
	default:
		return ErrNone
	}
}

// replicationHeadersSigned binds every internal control to the authenticated
// header signature. Query grants and SigV2 requests cannot confer peer trust.
// Call only after the request's signature has been verified.
func replicationHeadersSigned(r *http.Request) bool {
	return requestHeadersSigned(r, replicationRequestHeaders...)
}

// requestHeadersSigned checks coverage of the listed controls present on an
// already authenticated request. Callers validate required values separately.
func requestHeadersSigned(r *http.Request, headers ...string) bool {
	if !isRequestSignatureV4(r) || isRequestPresignedSignatureV4(r) {
		return false
	}
	sig, errCode := parseSignV4(r.Header.Get(xhttp.Authorization), globalSite.Region(), serviceS3)
	if errCode != ErrNone {
		return false
	}
	for _, name := range headers {
		if _, present := r.Header[http.CanonicalHeaderKey(name)]; present && !slices.Contains(sig.SignedHeaders, strings.ToLower(name)) {
			return false
		}
	}
	return true
}

const (
	mirrorReplayHeader = "x-silo-mirror-replay"
	mirrorReplayActive = "aa-v1"
)

// An active-active mirror is an ordinary S3 mutation with an extra grant
// to identify its own live notification. It never gains peer semantics.
// Validate only after authenticating the original operation.
func authorizeMirrorReplay(ctx context.Context, r *http.Request, bucket, object string, action policy.Action) APIErrorCode {
	if values := r.Header.Values(mirrorReplayHeader); len(values) != 1 || values[0] != mirrorReplayActive {
		return ErrInvalidArgument
	}
	if r.URL.Query().Has(xhttp.VersionID) || hasReplicationRequestHeaders(r.Header) ||
		len(r.Header.Values(xhttp.MinIOSourceReplicationCheck)) != 0 ||
		len(r.Header.Values(xhttp.MinIOForceDelete)) != 0 || len(r.Header.Values(xhttp.AmzObjectLockBypassGovernance)) != 0 {
		return ErrInvalidArgument
	}
	switch action {
	case policy.CreateBucketAction, policy.DeleteBucketAction:
		// Bucket operations have already passed their own authorization.
		// Require a replication grant at the bucket root, not just a
		// prefix. Never admit force flags or object preconditions here.
		if object != "" || len(r.Header.Values(xhttp.MinIOForceCreate)) != 0 ||
			len(r.Header.Values(xhttp.IfMatch)) != 0 || len(r.Header.Values(xhttp.AmzCopySource)) != 0 {
			return ErrInvalidArgument
		}
		if action == policy.CreateBucketAction {
			action = policy.ReplicateObjectAction
		} else {
			action = policy.ReplicateDeleteAction
		}
	case policy.ReplicateDeleteAction:
		if values := r.Header.Values(xhttp.IfMatch); len(values) != 1 || values[0] != "*" {
			return ErrInvalidArgument
		}
	case policy.ReplicateObjectAction:
		if values := r.Header.Values(xhttp.AmzCopySource); len(values) > 1 || len(values) == 1 && values[0] == "" {
			return ErrInvalidArgument
		}
	default:
		return ErrInvalidArgument
	}
	info := logger.GetReqInfo(ctx)
	if info == nil || info.Cred.AccessKey == "" || !requestHeadersSigned(r, mirrorReplayHeader, xhttp.IfMatch, xhttp.AmzCopySource) {
		return ErrAccessDenied
	}
	return authorizeTargetWithTags(ctx, r, action, bucket, object, "", "", nil)
}

// evaluateReplicationTrustWithCred evaluates replication trust using a
// pre-captured credential snapshot (e.g., per-entry Snowball extraction) while
// enforcing the same SigV4 signed-header guard.
func evaluateReplicationTrustWithCred(r *http.Request, bucket, object, versionID string, cred auth.Credentials, owner bool, getObjectInfo GetObjectInfoFn) (trusted, replica bool, s3Err APIErrorCode) {
	return evaluateReplicationTrustFn(r, func() APIErrorCode {
		if cred.AccessKey == "" || !replicationHeadersSigned(r) {
			return ErrAccessDenied
		}
		return authorizeReplicationWriteTargets(r.Context(), getObjectInfo, bucket, object, versionID, func(existingTags string) APIErrorCode {
			conditions := getConditionValuesWithExistingTags(r, "", cred, existingTags)
			return isPutActionAllowedWithConditions(bucket, object, policy.ReplicateObjectAction, conditions, cred, owner)
		})
	})
}

func evaluateReplicationTrustFn(r *http.Request, authorize func() APIErrorCode) (trusted, replica bool, s3Err APIErrorCode) {
	rawReplica := hasReplicaStatus(r.Header)
	markerExact := hasReplicationMarker(r.Header)
	if !rawReplica && !markerExact {
		return false, false, ErrNone
	}
	if code := authorize(); code != ErrNone {
		// An unprivileged marker alone still means an ordinary request.
		if !rawReplica && code == ErrAccessDenied {
			return false, false, ErrNone
		}
		return false, false, code
	}
	return markerExact, markerExact && rawReplica, ErrNone
}

// resolveWriteReplicationTrust evaluates replication trust for a write handler
// and applies or strips internal headers when any are present.
func resolveWriteReplicationTrust(ctx context.Context, r *http.Request, bucket, object, versionID string, action policy.Action, getObjectInfo GetObjectInfoFn) (context.Context, *http.Request, bool, bool, APIErrorCode) {
	if len(r.Header.Values(mirrorReplayHeader)) != 0 {
		// Multipart completion independently checks its own signed grant.
		return ctx, r, false, false, authorizeMirrorReplay(ctx, r, bucket, object, action)
	}
	trusted, replica, trustErr := evaluateReplicationTrustFn(r, func() APIErrorCode {
		if !signedReplicationPeer(ctx, r) {
			return ErrAccessDenied
		}
		return authorizeReplicationWriteTargets(ctx, getObjectInfo, bucket, object, versionID, func(existingTags string) APIErrorCode {
			return authorizeTargetWithTags(ctx, r, action, bucket, object, versionID, existingTags, nil)
		})
	})
	if trustErr != ErrNone {
		return ctx, r, false, false, trustErr
	}
	if hasReplicationRequestHeaders(r.Header) {
		ctx, r = applyReplicationTrust(ctx, r, trusted, replica)
	}
	return ctx, r, trusted, replica, ErrNone
}

func isReplicaUpload(metadata map[string]string) bool {
	return metadata[xhttp.AmzBucketReplicationStatus] == objectreplication.Replica.String()
}

// UploadPart, UploadPartCopy and CompleteMultipartUpload address the version
// persisted at initiation. That version selects the tags. ReplicateObject
// keeps the request's policy conditions. A stored replica requires an
// authorized peer even when the sender only repeats the signed marker.
func authorizeMultipartReplication(ctx context.Context, r *http.Request, bucket, object string, mi MultipartInfo, getObjectInfo GetObjectInfoFn) (bool, APIErrorCode) {
	replica := isReplicaUpload(mi.UserDefined)
	if mi.replicationVersionID == "" || !hasReplicationMarker(r.Header) {
		if replica || hasReplicaStatus(r.Header) {
			return false, ErrAccessDenied
		}
		return false, ErrNone
	}
	code := authorizeReplicationObject(ctx, r, bucket, object, mi.replicationVersionID, getObjectInfo)
	return code == ErrNone, code
}

// Reuse the object already selected under the write lock. A failed lookup
// must not become permission to complete a replica or perform a blind delete.
func recheckReplicationPermission(ctx context.Context, r *http.Request, action policy.Action, bucket, object, versionID string, oi ObjectInfo, readErr error) error {
	existingTags, err := replicationTargetTags(oi, readErr)
	if err != nil {
		return err
	}
	if authorizeTargetWithTags(ctx, r, action, bucket, object, versionID, existingTags, nil) != ErrNone {
		return errAuthentication
	}
	return nil
}

// enableReplicaLockReconcile is for trusted replica writes. Peers send no
// bypass header. Check the separate permission on the destination version
// under the write lock, since multipart completion gets its version from the upload.
func (opts *ObjectOptions) enableReplicaLockReconcile(ctx context.Context, r *http.Request, bucket, object string) {
	opts.ReplicaLockReconcile = true
	opts.replicaGovernanceBypass = func(versionID, existingTags string) bool {
		return authorizeTargetWithTags(ctx, r, policy.BypassGovernanceRetentionAction, bucket, object, normalizeVersionID(versionID), existingTags, nil) == ErrNone
	}
}

// resolveReadReplicationTrust evaluates the replication marker on read handlers
// (GET, HEAD, GetObjectAttributes) and applies/strips trust when the marker header is present.
func resolveReadReplicationTrust(ctx context.Context, r *http.Request, bucket, object string, getObjectInfo GetObjectInfoFn) (context.Context, *http.Request, bool) {
	if !hasReplicationMarkerHeader(r.Header) {
		return ctx, r, false
	}
	trusted := hasReplicationMarker(r.Header) &&
		authorizeReplicationObject(ctx, r, bucket, object, replicationRequestVersion(r), getObjectInfo) == ErrNone
	ctx, r = applyReplicationTrust(ctx, r, trusted, trusted)
	return ctx, r, trusted
}

// ssecReplicationHeaderSpecs is the single canonical registry mapping internal
// SSE-C/multipart replication metadata keys to their wire replication headers.
type ssecReplicationHeaderSpec struct {
	internal string
	wire     string
	isSeal   bool
	include  bool // include in validSSEReplicationHeaders (internal->wire)
}

var ssecReplicationHeaderSpecs = []ssecReplicationHeaderSpec{
	{
		internal: "X-Minio-Internal-Server-Side-Encryption-Sealed-Key",
		wire:     "X-Minio-Replication-Server-Side-Encryption-Sealed-Key",
		isSeal:   true,
		include:  true,
	},
	{
		internal: "X-Minio-Internal-Server-Side-Encryption-Seal-Algorithm",
		wire:     "X-Minio-Replication-Server-Side-Encryption-Seal-Algorithm",
		isSeal:   true,
		include:  true,
	},
	{
		internal: "X-Minio-Internal-Server-Side-Encryption-Iv",
		wire:     "X-Minio-Replication-Server-Side-Encryption-Iv",
		isSeal:   true,
		include:  true,
	},
	{
		internal: "X-Minio-Internal-Encrypted-Multipart",
		wire:     "X-Minio-Replication-Encrypted-Multipart",
		include:  true,
	},
	{
		internal: "X-Minio-Internal-Actual-Object-Size",
		wire:     "X-Minio-Replication-Actual-Object-Size",
		include:  true,
	},
	{
		internal: ReplicationSsecChecksumHeader,
		wire:     ReplicationSsecChecksumHeader,
	},
}

// validSSEReplicationHeaders maps internal metadata keys to wire replication headers.
var validSSEReplicationHeaders = func() map[string]string {
	m := make(map[string]string, len(ssecReplicationHeaderSpecs))
	for _, s := range ssecReplicationHeaderSpecs {
		if s.include {
			m[s.internal] = s.wire
		}
	}
	return m
}()

// replicationToInternalHeaders maps wire replication headers back to internal metadata keys.
var replicationToInternalHeaders = func() map[string]string {
	m := make(map[string]string, len(ssecReplicationHeaderSpecs))
	for _, s := range ssecReplicationHeaderSpecs {
		m[s.wire] = s.internal
	}
	return m
}()

// replicationRequestHeaders are internal request controls removed after
// signature verification when a request has not earned replication trust.
var replicationRequestHeaders = func() []string {
	headers := []string{
		xhttp.MinIOSourceReplicationRequest,
		xhttp.MinIOSourceETag,
		xhttp.MinIOSourceMTime,
		xhttp.MinIOSourceDeleteMarker,
		xhttp.MinIOSourceDeleteMarkerDelete,
		xhttp.MinIOSourceTaggingTimestamp,
		xhttp.MinIOSourceObjectRetentionTimestamp,
		xhttp.MinIOSourceObjectLegalHoldTimestamp,
		xhttp.AmzBucketReplicationStatus,
	}
	for _, s := range ssecReplicationHeaderSpecs {
		headers = append(headers, s.wire)
	}
	return headers
}()

// isRawSSECReplica recognizes trusted ciphertext writes before bucket defaults
// are applied. A source seal must be complete and unambiguous. Storing the
// ciphertext verbatim cannot also honor a request for destination encryption.
func isRawSSECReplica(h http.Header, replicaTrusted bool) (bool, error) {
	if !replicaTrusted {
		return false, nil
	}
	seal := make(map[string]string)
	for _, spec := range ssecReplicationHeaderSpecs {
		if !spec.isSeal {
			continue
		}
		values, ok := h[http.CanonicalHeaderKey(spec.wire)]
		if !ok {
			continue
		}
		if len(values) != 1 {
			return false, errInvalidEncryptionParameters
		}
		seal[spec.internal] = values[0]
	}
	if len(seal) == 0 {
		return false, nil
	}
	if _, err := crypto.SSEC.ParseMetadata(seal); err != nil {
		return false, errInvalidEncryptionParameters
	}
	if crypto.Requested(h) {
		return false, crypto.ErrIncompatibleEncryptionMethod
	}
	return true, nil
}

func stripReplicationRequestHeaders(h http.Header) {
	for _, name := range replicationRequestHeaders {
		h.Del(name)
	}
}

func hasReplicationRequestHeaders(h http.Header) bool {
	for _, name := range replicationRequestHeaders {
		if _, ok := h[http.CanonicalHeaderKey(name)]; ok {
			return true
		}
	}
	return false
}

func cloneRequestWithoutReplicationHeaders(ctx context.Context, r *http.Request) *http.Request {
	clone := r.Clone(ctx)
	stripReplicationRequestHeaders(clone.Header)
	// Preserve shared trailer map for streaming checksum readers.
	clone.Trailer = r.Trailer
	return clone
}

// applyReplicationTrust binds the handler context to the effective request.
func applyReplicationTrust(ctx context.Context, r *http.Request, trusted, replicaTrusted bool) (context.Context, *http.Request) {
	ctx = withReplicationTrust(ctx, trusted, replicaTrusted)
	if trusted {
		return ctx, r.WithContext(ctx)
	}
	return ctx, cloneRequestWithoutReplicationHeaders(ctx, r)
}
