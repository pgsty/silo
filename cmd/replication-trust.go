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

// replicationPermissionAllowed must be called only after the request's
// existing authentication/signature path has succeeded and populated ReqInfo.
// Replication peers are authenticated principals; an anonymous bucket-policy
// grant must not turn client-controlled internal headers into trusted state.
func replicationPermissionAllowed(ctx context.Context, r *http.Request, bucket, object string, action policy.Action) bool {
	reqInfo := logger.GetReqInfo(ctx)
	if reqInfo == nil || reqInfo.Cred.AccessKey == "" || !replicationHeadersSigned(r) {
		return false
	}
	reqInfo.BucketName = bucket
	reqInfo.ObjectName = object
	return authorizeRequest(ctx, r, action) == ErrNone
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

// evaluateReplicationTrust decides whether a request may carry replication
// semantics for the given action. A request declaring REPLICA without holding
// the replication permission is rejected with ErrAccessDenied.
func evaluateReplicationTrust(ctx context.Context, r *http.Request, bucket, object string, action policy.Action) (trusted, replica bool, s3Err APIErrorCode) {
	return evaluateReplicationTrustFn(r, func() bool {
		return replicationPermissionAllowed(ctx, r, bucket, object, action)
	})
}

// evaluateReplicationTrustWithCred evaluates replication trust using a
// pre-captured credential snapshot (e.g., per-entry Snowball extraction) while
// enforcing the same SigV4 signed-header guard.
func evaluateReplicationTrustWithCred(r *http.Request, bucket, object string, cred auth.Credentials, owner bool, action policy.Action) (trusted, replica bool, s3Err APIErrorCode) {
	return evaluateReplicationTrustFn(r, func() bool {
		return cred.AccessKey != "" &&
			replicationHeadersSigned(r) &&
			isPutActionAllowedWithCred(bucket, object, r, action, nil, cred, owner) == ErrNone
	})
}

func evaluateReplicationTrustFn(r *http.Request, allowed func() bool) (trusted, replica bool, s3Err APIErrorCode) {
	rawReplica := hasReplicaStatus(r.Header)
	markerExact := hasReplicationMarker(r.Header)
	permitted := false
	if rawReplica || markerExact {
		permitted = allowed()
	}
	if rawReplica && !permitted {
		return false, false, ErrAccessDenied
	}
	trusted = markerExact && permitted
	return trusted, trusted && rawReplica, ErrNone
}

// resolveWriteReplicationTrust evaluates replication trust for a write handler
// and applies or strips internal headers when any are present.
func resolveWriteReplicationTrust(ctx context.Context, r *http.Request, bucket, object string, action policy.Action) (context.Context, *http.Request, bool, bool, APIErrorCode) {
	if len(r.Header.Values(mirrorReplayHeader)) != 0 {
		// Check both initiation (before allocating parts) and completion.
		// The signed completion request alone determines notification origin.
		return ctx, r, false, false, authorizeMirrorReplay(ctx, r, bucket, object, action)
	}
	trusted, replica, trustErr := evaluateReplicationTrust(ctx, r, bucket, object, action)
	if trustErr != ErrNone {
		return ctx, r, false, false, trustErr
	}
	if hasReplicationRequestHeaders(r.Header) {
		ctx, r = applyReplicationTrust(ctx, r, trusted, replica)
	}
	return ctx, r, trusted, replica, ErrNone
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
func resolveReadReplicationTrust(ctx context.Context, r *http.Request, bucket, object string) (context.Context, *http.Request, bool) {
	if !hasReplicationMarkerHeader(r.Header) {
		return ctx, r, false
	}
	trusted := hasReplicationMarker(r.Header) &&
		replicationPermissionAllowed(ctx, r, bucket, object, policy.ReplicateObjectAction)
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

// ssecReplicaSealHeaders identify a raw SSE-C ciphertext replica write.
var ssecReplicaSealHeaders = func() []string {
	var out []string
	for _, s := range ssecReplicationHeaderSpecs {
		if s.isSeal {
			out = append(out, s.wire)
		}
	}
	return out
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

// isRawSSECReplica reports whether a request is a trusted replica write
// carrying a source SSE-C seal.
func isRawSSECReplica(h http.Header, replicaTrusted bool) bool {
	if !replicaTrusted {
		return false
	}
	for _, name := range ssecReplicaSealHeaders {
		if h.Get(name) != "" {
			return true
		}
	}
	return false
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
