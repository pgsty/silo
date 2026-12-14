// Copyright (c) 2015-2023 MinIO, Inc.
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
	"archive/tar"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/klauspost/compress/gzhttp"
	miniogo "github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/minio-go/v7/pkg/encrypt"
	"github.com/minio/minio-go/v7/pkg/tags"
	"github.com/minio/minio/internal/amztime"
	"github.com/minio/minio/internal/auth"
	sse "github.com/minio/minio/internal/bucket/encryption"
	"github.com/minio/minio/internal/bucket/lifecycle"
	objectlock "github.com/minio/minio/internal/bucket/object/lock"
	"github.com/minio/minio/internal/bucket/replication"
	"github.com/minio/minio/internal/config/dns"
	"github.com/minio/minio/internal/config/storageclass"
	"github.com/minio/minio/internal/crypto"
	"github.com/minio/minio/internal/etag"
	"github.com/minio/minio/internal/event"
	"github.com/minio/minio/internal/handlers"
	"github.com/minio/minio/internal/hash"
	xhttp "github.com/minio/minio/internal/http"
	xioutil "github.com/minio/minio/internal/ioutil"
	"github.com/minio/minio/internal/kms"
	"github.com/minio/minio/internal/logger"
	"github.com/minio/minio/internal/s3select"
	"github.com/minio/mux"
	"github.com/minio/sio"
	"github.com/pgsty/silo-pkg/v3/policy"
)

// supportedHeadGetReqParams - supported request parameters for GET and HEAD presigned request.
var supportedHeadGetReqParams = map[string]string{
	"response-expires":             xhttp.Expires,
	"response-content-type":        xhttp.ContentType,
	"response-cache-control":       xhttp.CacheControl,
	"response-content-encoding":    xhttp.ContentEncoding,
	"response-content-language":    xhttp.ContentLanguage,
	"response-content-disposition": xhttp.ContentDisposition,
}

const (
	compressionAlgorithmV1 = "golang/snappy/LZ77"
	compressionAlgorithmV2 = "klauspost/compress/s2"

	// When an upload exceeds encryptBufferThreshold ...
	encryptBufferThreshold = 1 << 20
	// add an input buffer of this size.
	encryptBufferSize = 1 << 20

	// minCompressibleSize is the minimum size at which we enable compression.
	minCompressibleSize = 4096

	// Allow room for XML escaping of a 256 KiB expression and serialization options.
	maxSelectRequestSize = 2 << 20
)

// setHeadGetRespHeaders - set any requested parameters as response headers.
func setHeadGetRespHeaders(w http.ResponseWriter, reqParams url.Values) {
	for k, v := range reqParams {
		if header, ok := supportedHeadGetReqParams[strings.ToLower(k)]; ok {
			w.Header()[header] = []string{strings.Join(v, ",")}
		}
	}
}

// SelectObjectContentHandler - GET Object?select
// ----------
// This implementation of the GET operation retrieves object content based
// on an SQL expression. In the request, along with the sql expression, you must
// also specify a data serialization format (JSON, CSV) of the object.
func (api objectAPIHandlers) SelectObjectContentHandler(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "SelectObject")

	defer logger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))

	// Fetch object stat info.
	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	if crypto.S3.IsRequested(r.Header) || crypto.S3KMS.IsRequested(r.Header) { // If SSE-S3 or SSE-KMS present -> AWS fails with undefined error
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrBadRequest), r.URL)
		return
	}

	vars := mux.Vars(r)
	bucket := vars["bucket"]
	object, err := unescapePath(vars["object"])
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	opts, err := getOpts(ctx, r, bucket, object)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	getObjectInfo := objectAPI.GetObjectInfo

	// Check for auth type to return S3 compatible error.
	// type to return the correct error (NoSuchKey vs AccessDenied)
	logger.GetReqInfo(ctx).BucketName = bucket
	logger.GetReqInfo(ctx).ObjectName = object
	s3Error := authenticateRequest(ctx, r, policy.GetObjectAction)
	if s3Error == ErrNone {
		s3Error = authorizeVersionedRequestWithPotentialTags(ctx, r, policy.GetObjectAction, opts.VersionID)
	}
	if s3Error != ErrNone {
		if getRequestAuthType(r) == authTypeAnonymous {
			// As per "Permission" section in
			// https://docs.aws.amazon.com/AmazonS3/latest/API/RESTObjectGET.html
			// If the object you request does not exist,
			// the error Amazon S3 returns depends on
			// whether you also have the s3:ListBucket
			// permission.
			// * If you have the s3:ListBucket permission
			//   on the bucket, Amazon S3 will return an
			//   HTTP status code 404 ("no such key")
			//   error.
			// * if you don’t have the s3:ListBucket
			//   permission, Amazon S3 will return an HTTP
			//   status code 403 ("access denied") error.`
			if globalPolicySys.IsAllowed(policy.BucketPolicyArgs{
				Action:          policy.ListBucketAction,
				BucketName:      bucket,
				ConditionValues: getConditionValues(r, "", auth.AnonymousCredentials),
				IsOwner:         false,
			}) {
				_, err = getObjectInfo(ctx, bucket, object, opts)
				if toAPIError(ctx, err).Code == "NoSuchKey" {
					s3Error = ErrNoSuchKey
				}
			}
		}
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
		return
	}

	// Get request range.
	rangeHeader := r.Header.Get(xhttp.Range)
	if rangeHeader != "" {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrUnsupportedRangeHeader), r.URL)
		return
	}

	if r.ContentLength <= 0 {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrEmptyRequestBody), r.URL)
		return
	}
	if r.ContentLength > maxSelectRequestSize {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrEntityTooLarge), r.URL)
		return
	}

	// Finish reading and verifying the document before locking the object.
	// Read one extra byte so even a document at the limit must reach EOF.
	document, err := io.ReadAll(io.LimitReader(requestBodyStream(r), maxSelectRequestSize+1))
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	if len(document) > maxSelectRequestSize {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrEntityTooLarge), r.URL)
		return
	}

	// Take read lock on object, here so subsequent lower-level
	// calls do not need to.
	lock := objectAPI.NewObjectNSLock(bucket, object)
	lkctx, err := lock.GetRLock(ctx, globalOperationTimeout)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	ctx = lkctx.Context()
	defer lock.RUnlock(lkctx)

	getObjectNInfo := objectAPI.GetObjectNInfo

	gopts := opts
	gopts.NoLock = true // We already have a lock, we can live with it.
	objInfo, err := getObjectInfo(ctx, bucket, object, gopts)
	if err != nil {
		if s3Error := authorizeVersionedRequestWithUnreadTags(ctx, r, policy.GetObjectAction, opts.VersionID, err); s3Error != ErrNone {
			if getRequestAuthType(r) == authTypeAnonymous && toAPIError(ctx, err).Code == "NoSuchKey" &&
				globalPolicySys.IsAllowed(policy.BucketPolicyArgs{
					Action:          policy.ListBucketAction,
					BucketName:      bucket,
					ConditionValues: getConditionValues(r, "", auth.AnonymousCredentials),
					IsOwner:         false,
				}) {
				s3Error = ErrNoSuchKey
			}
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
			return
		}
		// Versioning enabled quite possibly object is deleted might be delete-marker
		// if present set the headers, no idea why AWS S3 sets these headers.
		if objInfo.VersionID != "" && objInfo.DeleteMarker {
			w.Header()[xhttp.AmzVersionID] = []string{objInfo.VersionID}
			w.Header()[xhttp.AmzDeleteMarker] = []string{strconv.FormatBool(objInfo.DeleteMarker)}
		}
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	if s3Error := authorizeVersionedRequestWithExistingTags(ctx, r, policy.GetObjectAction, opts.VersionID, objInfo.UserTags); s3Error != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
		return
	}

	// filter object lock metadata if permission does not permit
	getRetPerms := authorizeRequest(ctx, r, policy.GetObjectRetentionAction)
	legalHoldPerms := authorizeRequest(ctx, r, policy.GetObjectLegalHoldAction)

	// filter object lock metadata if permission does not permit
	objInfo.UserDefined = objectlock.FilterObjectLockMetadata(objInfo.UserDefined, getRetPerms != ErrNone, legalHoldPerms != ErrNone)

	if _, err = DecryptObjectInfo(&objInfo, r); err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	actualSize, err := objInfo.GetActualSize()
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	objectRSC := s3select.NewObjectReadSeekCloser(
		func(offset int64) (io.ReadCloser, error) {
			rs := &HTTPRangeSpec{
				IsSuffixLength: false,
				Start:          offset,
				End:            -1,
			}
			opts.NoLock = true
			return getObjectNInfo(ctx, bucket, object, rs, r.Header, opts)
		},
		actualSize,
	)
	defer objectRSC.Close()
	s3Select, err := s3select.NewS3Select(bytes.NewReader(document))
	if err != nil {
		if serr, ok := err.(s3select.SelectError); ok {
			encodedErrorResponse := encodeResponse(APIErrorResponse{
				Code:       serr.ErrorCode(),
				Message:    serr.ErrorMessage(),
				BucketName: bucket,
				Key:        object,
				Resource:   r.URL.Path,
				RequestID:  w.Header().Get(xhttp.AmzRequestID),
				HostID:     globalDeploymentID(),
			})
			writeResponse(w, serr.HTTPStatusCode(), encodedErrorResponse, mimeXML)
		} else {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		}
		return
	}
	defer s3Select.Close()

	if err = s3Select.Open(objectRSC); err != nil {
		if serr, ok := err.(s3select.SelectError); ok {
			encodedErrorResponse := encodeResponse(APIErrorResponse{
				Code:       serr.ErrorCode(),
				Message:    serr.ErrorMessage(),
				BucketName: bucket,
				Key:        object,
				Resource:   r.URL.Path,
				RequestID:  w.Header().Get(xhttp.AmzRequestID),
				HostID:     globalDeploymentID(),
			})
			writeResponse(w, serr.HTTPStatusCode(), encodedErrorResponse, mimeXML)
		} else {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		}
		return
	}

	// Set encryption response headers
	switch kind, _ := crypto.IsEncrypted(objInfo.UserDefined); kind {
	case crypto.S3:
		w.Header().Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
	case crypto.S3KMS:
		w.Header().Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionKMS)
		w.Header().Set(xhttp.AmzServerSideEncryptionKmsID, objInfo.KMSKeyID())
		if kmsCtx, ok := objInfo.UserDefined[crypto.MetaContext]; ok {
			w.Header().Set(xhttp.AmzServerSideEncryptionKmsContext, kmsCtx)
		}
	case crypto.SSEC:
		// Validate the SSE-C Key set in the header.
		if _, err = crypto.SSEC.UnsealObjectKey(r.Header, objInfo.UserDefined, bucket, object); err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
		w.Header().Set(xhttp.AmzServerSideEncryptionCustomerAlgorithm, r.Header.Get(xhttp.AmzServerSideEncryptionCustomerAlgorithm))
		w.Header().Set(xhttp.AmzServerSideEncryptionCustomerKeyMD5, r.Header.Get(xhttp.AmzServerSideEncryptionCustomerKeyMD5))
	}

	s3Select.Evaluate(w)

	// Notify object accessed via a GET request.
	sendEvent(eventArgs{
		EventName:    event.ObjectAccessedGet,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    extractReqParams(r),
		RespElements: extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

func (api objectAPIHandlers) getObjectHandler(ctx context.Context, objectAPI ObjectLayer, bucket, object string, w http.ResponseWriter, r *http.Request) {
	if crypto.S3.IsRequested(r.Header) || crypto.S3KMS.IsRequested(r.Header) { // If SSE-S3 or SSE-KMS present -> AWS fails with undefined error
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrBadRequest), r.URL)
		return
	}

	opts, err := getOpts(ctx, r, bucket, object)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	// Check for auth type to return S3 compatible error.
	// type to return the correct error (NoSuchKey vs AccessDenied)
	logger.GetReqInfo(ctx).BucketName = bucket
	logger.GetReqInfo(ctx).ObjectName = object
	if s3Error := authenticateRequest(ctx, r, policy.GetObjectAction); s3Error != ErrNone {
		if getRequestAuthType(r) == authTypeAnonymous {
			// As per "Permission" section in
			// https://docs.aws.amazon.com/AmazonS3/latest/API/RESTObjectGET.html
			// If the object you request does not exist,
			// the error Amazon S3 returns depends on
			// whether you also have the s3:ListBucket
			// permission.
			// * If you have the s3:ListBucket permission
			//   on the bucket, Amazon S3 will return an
			//   HTTP status code 404 ("no such key")
			//   error.
			// * if you don’t have the s3:ListBucket
			//   permission, Amazon S3 will return an HTTP
			//   status code 403 ("access denied") error.`
			if globalPolicySys.IsAllowed(policy.BucketPolicyArgs{
				Action:          policy.ListBucketAction,
				BucketName:      bucket,
				ConditionValues: getConditionValues(r, "", auth.AnonymousCredentials),
				IsOwner:         false,
			}) {
				getObjectInfo := objectAPI.GetObjectInfo

				_, err = getObjectInfo(ctx, bucket, object, opts)
				if toAPIError(ctx, err).Code == "NoSuchKey" {
					s3Error = ErrNoSuchKey
				}
			}
		}
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
		return
	}
	var trustedRead bool
	if ctx, r, trustedRead = resolveReadReplicationTrust(ctx, r, bucket, object, objectAPI.GetObjectInfo); trustedRead {
		opts, err = getOpts(ctx, r, bucket, object)
		if err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
	}

	getObjectNInfo := objectAPI.GetObjectNInfo

	// Get request range.
	var rs *HTTPRangeSpec
	var rangeErr error
	rangeHeader := r.Header.Get(xhttp.Range)
	if rangeHeader != "" {
		// Both 'Range' and 'partNumber' cannot be specified at the same time
		if opts.PartNumber > 0 {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidRangePartNumber), r.URL)
			return
		}

		rs, rangeErr = parseRequestRangeSpec(rangeHeader)
		// Handle only errInvalidRange. Ignore other
		// parse error and treat it as regular Get
		// request like Amazon S3.
		if errors.Is(rangeErr, errInvalidRange) {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidRange), r.URL)
			return
		}
	}

	// Validate pre-conditions if any.
	var storedTags *string // set once the object has been read far enough
	precondOpts := opts
	opts.CheckPrecondFn = func(oi ObjectInfo) bool {
		storedTags = &oi.UserTags
		if s3Error := authorizeVersionedRequestWithExistingTags(ctx, r, policy.GetObjectAction, opts.VersionID, oi.UserTags); s3Error != ErrNone {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
			return true
		}

		if _, err := DecryptObjectInfo(&oi, r); err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return true
		}

		return checkPreconditions(ctx, w, r, oi, precondOpts)
	}

	opts.FastGetObjInfo = true

	var proxy proxyResult
	gr, err := getObjectNInfo(ctx, bucket, object, rs, r.Header, opts)
	if err != nil {
		var (
			reader *GetObjectReader
			perr   error
		)

		if (isErrObjectNotFound(err) || isErrVersionNotFound(err) || isErrReadQuorum(err)) && (gr == nil || !gr.ObjInfo.DeleteMarker) {
			proxytgts := getProxyTargets(ctx, bucket, object, opts)
			if !proxytgts.Empty() && authorizeVersionedRequestWithPotentialTags(ctx, r, policy.GetObjectAction, opts.VersionID) == ErrNone {
				globalReplicationStats.Load().incProxy(bucket, getObjectAPI, false)
				var tgt *TargetClient
				var oi ObjectInfo
				tgt, oi, proxy = proxyHeadToRepTarget(ctx, bucket, object, opts, proxytgts)
				if proxy.Proxy && proxy.Err != nil {
					// No reader will run CheckPrecondFn for a rejected part.
					storedTags = &oi.UserTags
				} else if proxy.Proxy {
					// The peer validated the part and returned no local part list.
					precondOpts.PartNumber = 0
					reader, perr = proxyGetToReplicationTarget(ctx, tgt, oi, rs, r.Header, opts)
				}
				if perr != nil {
					globalReplicationStats.Load().incProxy(bucket, getObjectAPI, true)
					proxyGetErr := ErrorRespToObjectError(perr, bucket, object)
					if isErrInvalidRange(proxyGetErr) {
						proxy.Err = perr
					} else if !isErrBucketNotFound(proxyGetErr) && !isErrObjectNotFound(proxyGetErr) && !isErrVersionNotFound(proxyGetErr) &&
						!isErrPreconditionFailed(proxyGetErr) {
						replLogIf(ctx, fmt.Errorf("Proxying request (replication) failed for %s/%s(%s) - %w", bucket, object, opts.VersionID, perr))
					}
				}
				if reader != nil && proxy.Proxy && perr == nil {
					gr = reader
				}
			}
		}
		if reader == nil || !proxy.Proxy {
			// The conditional callback has already written 304/412 (or 403). Do not
			// authorize again without the stored tags or write a second response.
			if isErrPreconditionFailed(err) || isErrPreconditionFailed(perr) {
				return
			}
			// validate if the request indeed was authorized, if it wasn't we need to return "ErrAccessDenied"
			// instead of any namespace related error. Use the stored tags when available.
			var s3Error APIErrorCode
			if storedTags != nil {
				s3Error = authorizeVersionedRequestWithExistingTags(ctx, r, policy.GetObjectAction, opts.VersionID, *storedTags)
			} else {
				readErr := err
				if proxy.Err != nil {
					readErr = proxy.Err
				}
				s3Error = authorizeReadError(ctx, r, policy.GetObjectAction, opts.VersionID, readErr)
			}
			if s3Error != ErrNone {
				writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
				return
			}
			if proxy.Err != nil {
				writeErrorResponse(ctx, w, toAPIError(ctx, proxy.Err), r.URL)
				return
			}
			if gr != nil {
				if !gr.ObjInfo.VersionPurgeStatus.Empty() {
					// Shows the replication status of a permanent delete of a version
					w.Header()[xhttp.MinIODeleteReplicationStatus] = []string{string(gr.ObjInfo.VersionPurgeStatus)}
				}
				if !gr.ObjInfo.ReplicationStatus.Empty() && gr.ObjInfo.DeleteMarker {
					w.Header()[xhttp.MinIODeleteMarkerReplicationStatus] = []string{string(gr.ObjInfo.ReplicationStatus)}
				}

				// Versioning enabled quite possibly object is deleted might be delete-marker
				// if present set the headers, no idea why AWS S3 sets these headers.
				if gr.ObjInfo.VersionID != "" && gr.ObjInfo.DeleteMarker {
					w.Header()[xhttp.AmzVersionID] = []string{gr.ObjInfo.VersionID}
					w.Header()[xhttp.AmzDeleteMarker] = []string{strconv.FormatBool(gr.ObjInfo.DeleteMarker)}
				}
				QueueReplicationHeal(ctx, bucket, gr.ObjInfo, 0)
			}
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
	}
	defer gr.Close()

	objInfo := gr.ObjInfo
	if storedTags == nil {
		if s3Error := authorizeVersionedRequestWithExistingTags(ctx, r, policy.GetObjectAction, opts.VersionID, objInfo.UserTags); s3Error != ErrNone {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
			return
		}
	}

	if !proxy.Proxy { // apply lifecycle rules only for local requests
		// Automatically remove the object/version if an expiry lifecycle rule can be applied
		if lc, err := globalLifecycleSys.Get(bucket); err == nil {
			rcfg, err := globalBucketObjectLockSys.Get(bucket)
			if err != nil {
				writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
				return
			}
			replcfg, err := getReplicationConfig(ctx, bucket)
			if err != nil {
				writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
				return
			}
			event := evalActionFromLifecycle(ctx, *lc, rcfg, replcfg, objInfo)
			expiryInfo, event := recheckReadExpiry(ctx, objectAPI, objInfo, event)
			if event.Action.Delete() {
				// apply whatever the expiry rule is.
				applyExpiryRule(event, lcEventSrc_s3GetObject, expiryInfo)
				if !event.Action.DeleteRestored() {
					// If the ILM action is not on restored object return error.
					writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrNoSuchKey), r.URL)
					return
				}
			}
		}

		QueueReplicationHeal(ctx, bucket, gr.ObjInfo, 0)
	}

	// filter object lock metadata if permission does not permit
	getRetPerms := authorizeRequest(ctx, r, policy.GetObjectRetentionAction)
	legalHoldPerms := authorizeRequest(ctx, r, policy.GetObjectLegalHoldAction)

	// filter object lock metadata if permission does not permit
	objInfo.UserDefined = objectlock.FilterObjectLockMetadata(objInfo.UserDefined, getRetPerms != ErrNone, legalHoldPerms != ErrNone)

	// Set encryption response headers
	if kind, isEncrypted := crypto.IsEncrypted(objInfo.UserDefined); isEncrypted {
		switch kind {
		case crypto.S3:
			w.Header().Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
		case crypto.S3KMS:
			w.Header().Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionKMS)
			w.Header().Set(xhttp.AmzServerSideEncryptionKmsID, objInfo.KMSKeyID())
			if kmsCtx, ok := objInfo.UserDefined[crypto.MetaContext]; ok {
				w.Header().Set(xhttp.AmzServerSideEncryptionKmsContext, kmsCtx)
			}
		case crypto.SSEC:
			w.Header().Set(xhttp.AmzServerSideEncryptionCustomerAlgorithm, r.Header.Get(xhttp.AmzServerSideEncryptionCustomerAlgorithm))
			w.Header().Set(xhttp.AmzServerSideEncryptionCustomerKeyMD5, r.Header.Get(xhttp.AmzServerSideEncryptionCustomerKeyMD5))
		}
		objInfo.ETag = getDecryptedETag(r.Header, objInfo, false)
	}

	if r.Header.Get(xhttp.AmzChecksumMode) == "ENABLED" && rs == nil {
		// AWS S3 silently drops checksums on range requests.
		cs, _ := objInfo.decryptChecksums(opts.PartNumber, r.Header)
		hash.AddChecksumHeader(w, cs)
	}

	opts.TaggingCount = len(objInfo.UserTags) > 0 && canReturnObjectTagsHeader(ctx, r, opts.VersionID, objInfo.UserTags)

	if err = setObjectHeaders(ctx, w, objInfo, rs, opts); err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	// Set Parts Count Header
	if opts.PartNumber > 0 && len(objInfo.Parts) > 0 {
		setPartsCountHeaders(w, objInfo)
	}

	setHeadGetRespHeaders(w, r.Form)

	var iw io.Writer = w

	statusCodeWritten := false
	httpWriter := xioutil.WriteOnClose(iw)
	if rs != nil || opts.PartNumber > 0 {
		statusCodeWritten = true
		w.WriteHeader(http.StatusPartialContent)
	}

	// Write object content to response body
	if _, err = xioutil.Copy(httpWriter, gr); err != nil {
		if !httpWriter.HasWritten() && !statusCodeWritten {
			// write error response only if no data or headers has been written to client yet
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
		return
	}

	if err = httpWriter.Close(); err != nil {
		if !httpWriter.HasWritten() && !statusCodeWritten { // write error response only if no data or headers has been written to client yet
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
		return
	}

	// Notify object accessed via a GET request.
	sendEvent(eventArgs{
		EventName:    event.ObjectAccessedGet,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    extractReqParams(r),
		RespElements: extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

// GetObjectAttributes ...
func (api objectAPIHandlers) getObjectAttributesHandler(ctx context.Context, objectAPI ObjectLayer, bucket, object string, w http.ResponseWriter, r *http.Request) {
	opts, valid := getAndValidateAttributesOpts(ctx, w, r, bucket, object)
	if !valid {
		return
	}

	actions := [2]policy.Action{policy.GetObjectAttributesAction, policy.GetObjectAction}
	if opts.VersionID != "" {
		actions = [2]policy.Action{policy.GetObjectVersionAttributesAction, policy.GetObjectVersionAction}
	}
	logger.GetReqInfo(ctx).BucketName = bucket
	logger.GetReqInfo(ctx).ObjectName = object
	logger.GetReqInfo(ctx).VersionID = opts.VersionID
	if s3Error := authenticateRequest(ctx, r, actions[0]); s3Error != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
		return
	}
	ctx, r, opts.ReplicationRequest = resolveReadReplicationTrust(ctx, r, bucket, object, objectAPI.GetObjectInfo)

	objInfo, err := objectAPI.GetObjectInfo(ctx, bucket, object, opts)
	// Both actions must be authorized with the stored tags. Authorizing first
	// with empty tags would reject conditional Allows and miss conditional Denies.
	for _, action := range actions {
		var s3Error APIErrorCode
		if err != nil {
			s3Error = authorizeVersionedRequestWithUnreadTags(ctx, r, action, opts.VersionID, err)
		} else {
			s3Error = authorizeRequestWithExistingTags(ctx, r, action, objInfo.UserTags)
		}
		if s3Error != ErrNone {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
			return
		}
	}
	if err != nil {
		// As with S3, a caller without s3:ListBucket on the bucket gets
		// AccessDenied in place of NoSuchKey. A server error, such as lost
		// read quorum, tells nothing about the object and reaches the caller,
		// who may read the object, as it is.
		apiErr := toAPIError(ctx, err)
		if apiErr.HTTPStatusCode < http.StatusInternalServerError && authorizeBucketRequest(ctx, r, policy.ListBucketAction) != ErrNone {
			apiErr = errorCodes.ToAPIErr(ErrAccessDenied)
		}
		writeErrorResponse(ctx, w, apiErr, r.URL)
		return
	}

	if _, err = DecryptObjectInfo(&objInfo, r); err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	if checkPreconditions(ctx, w, r, objInfo, opts) {
		return
	}
	// Only a caller authorized to replicate this object may read SSE-C
	// attributes without presenting the customer key. The header alone is
	// client controlled, so it cannot stand in for that authorization.
	if crypto.SSEC.IsEncrypted(objInfo.UserDefined) && !isReplicaTrusted(ctx) {
		if _, err = crypto.SSEC.UnsealObjectKey(r.Header, objInfo.UserDefined, bucket, object); err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
	}

	OA := new(getObjectAttributesResponse)

	if opts.Versioned {
		w.Header().Set(xhttp.AmzVersionID, objInfo.VersionID)
	}

	lastModified := objInfo.ModTime.UTC().Format(http.TimeFormat)
	w.Header().Set(xhttp.LastModified, lastModified)
	w.Header().Del(xhttp.ContentType)

	if _, ok := opts.ObjectAttributes[xhttp.Checksum]; ok {
		chkSums, _ := objInfo.decryptChecksums(0, r.Header)
		// AWS does not appear to append part number on this API call.
		if len(chkSums) > 0 {
			OA.Checksum = &objectAttributesChecksum{
				ChecksumCRC32:     strings.Split(chkSums["CRC32"], "-")[0],
				ChecksumCRC32C:    strings.Split(chkSums["CRC32C"], "-")[0],
				ChecksumSHA1:      strings.Split(chkSums["SHA1"], "-")[0],
				ChecksumSHA256:    strings.Split(chkSums["SHA256"], "-")[0],
				ChecksumCRC64NVME: strings.Split(chkSums["CRC64NVME"], "-")[0],
				ChecksumType:      chkSums[xhttp.AmzChecksumType],
			}
		}
	}

	if _, ok := opts.ObjectAttributes[xhttp.ETag]; ok {
		OA.ETag = objInfo.ETag
	}

	if _, ok := opts.ObjectAttributes[xhttp.ObjectSize]; ok {
		OA.ObjectSize, _ = objInfo.GetActualSize()
	}

	if _, ok := opts.ObjectAttributes[xhttp.StorageClass]; ok {
		OA.StorageClass = filterStorageClass(ctx, objInfo.StorageClass)
	}

	objInfo.decryptPartsChecksums(r.Header)

	if _, ok := opts.ObjectAttributes[xhttp.ObjectParts]; ok {
		// Report each part's uploaded plaintext byte length. Parts are stored
		// transformed, compressed and/or encrypted, so the stored size is not
		// what AWS defines ObjectPart.Size to be.
		_, isEncrypted := crypto.IsEncrypted(objInfo.UserDefined)
		isCompressed := objInfo.IsCompressed()
		// Only a part of an encrypted multipart object is a stream of its
		// own. A legacy encrypted object without that marker is one
		// continuous stream that the erasure writer split into storage
		// fragments, so no fragment has a plaintext length to report and
		// each keeps its stored size, as ObjectInfo.DecryptedSize and
		// DecryptBlocksRequestR also treat it.
		hasEncryptedParts := isEncrypted &&
			(crypto.IsMultiPart(objInfo.UserDefined) || len(objInfo.Parts) == 1)

		OA.ObjectParts = new(objectAttributesParts)
		OA.ObjectParts.PartNumberMarker = opts.PartNumberMarker

		OA.ObjectParts.MaxParts = opts.MaxParts
		partsLength := len(objInfo.Parts)
		OA.ObjectParts.PartsCount = partsLength

		if opts.MaxParts > -1 {
			for i, v := range objInfo.Parts {
				if v.Number <= opts.PartNumberMarker {
					continue
				}

				if len(OA.ObjectParts.Parts) == opts.MaxParts {
					// This page is full and at least one more part
					// is still pending, so the listing is truncated.
					OA.ObjectParts.IsTruncated = true
					break
				}

				partSize := objInfo.Parts[i].Size
				switch {
				case isCompressed:
					// ActualSize is recorded by the same code that compresses,
					// so it is always present for a compressed part.
					if objInfo.Parts[i].ActualSize >= 0 {
						partSize = objInfo.Parts[i].ActualSize
					}
				case hasEncryptedParts:
					// ActualSize cannot be trusted for encrypted parts: a
					// replicated SSE-C part records the ciphertext length, and
					// parts written before actualSize existed record 0. Derive
					// the plaintext length from the ciphertext instead, exactly
					// as ObjectInfo.DecryptedSize does. A part whose stored
					// length is not a valid encrypted stream has no logical
					// length to report, and DecryptObjectInfo above only
					// validates the object as a whole in that case, because
					// ObjectInfo.isMultipart gives up on the first bad part.
					decrypted, err := sio.DecryptedSize(uint64(partSize))
					if err != nil {
						writeErrorResponse(ctx, w, toAPIError(ctx, errObjectTampered), r.URL)
						return
					}
					partSize = int64(decrypted)
				}

				OA.ObjectParts.NextPartNumberMarker = v.Number
				OA.ObjectParts.Parts = append(OA.ObjectParts.Parts, &objectAttributesPart{
					ChecksumSHA1:      objInfo.Parts[i].Checksums["SHA1"],
					ChecksumSHA256:    objInfo.Parts[i].Checksums["SHA256"],
					ChecksumCRC32:     objInfo.Parts[i].Checksums["CRC32"],
					ChecksumCRC32C:    objInfo.Parts[i].Checksums["CRC32C"],
					ChecksumCRC64NVME: objInfo.Parts[i].Checksums["CRC64NVME"],
					PartNumber:        objInfo.Parts[i].Number,
					Size:              partSize,
				})
			}
		}

		// Part numbers may be sparse, so they cannot be compared against
		// the part count. NextPartNumberMarker only carries a continuation
		// token for a truncated listing, as in ListObjectParts.
		if !OA.ObjectParts.IsTruncated {
			OA.ObjectParts.NextPartNumberMarker = 0
		}
	}

	writeSuccessResponseXML(w, encodeResponse(OA))

	sendEvent(eventArgs{
		EventName:    event.ObjectAccessedAttributes,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    extractReqParams(r),
		RespElements: extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

// GetObjectHandler - GET Object
// ----------
// This implementation of the GET operation retrieves object. To use GET,
// you must have READ access to the object.
func (api objectAPIHandlers) GetObjectHandler(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "GetObject")

	defer logger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	vars := mux.Vars(r)
	bucket := vars["bucket"]
	object, err := unescapePath(vars["object"])
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	if !globalAPIConfig.shouldGzipObjects() {
		w.Header().Set(gzhttp.HeaderNoCompression, "true")
	}

	if r.Header.Get(xMinIOExtract) == "true" && strings.Contains(object, archivePattern) {
		api.getObjectInArchiveFileHandler(ctx, objectAPI, bucket, object, w, r)
	} else {
		api.getObjectHandler(ctx, objectAPI, bucket, object, w, r)
	}
}

func (api objectAPIHandlers) headObjectHandler(ctx context.Context, objectAPI ObjectLayer, bucket, object string, w http.ResponseWriter, r *http.Request) {
	if crypto.S3.IsRequested(r.Header) || crypto.S3KMS.IsRequested(r.Header) { // If SSE-S3 or SSE-KMS present -> AWS fails with undefined error
		writeErrorResponseHeadersOnly(w, errorCodes.ToAPIErr(ErrBadRequest))
		return
	}

	getObjectInfo := objectAPI.GetObjectInfo

	opts, err := getOpts(ctx, r, bucket, object)
	if err != nil {
		writeErrorResponseHeadersOnly(w, toAPIError(ctx, err))
		return
	}

	// Check for auth type to return S3 compatible error.
	// type to return the correct error (NoSuchKey vs AccessDenied)
	logger.GetReqInfo(ctx).BucketName = bucket
	logger.GetReqInfo(ctx).ObjectName = object
	if s3Error := authenticateRequest(ctx, r, policy.GetObjectAction); s3Error != ErrNone {
		if getRequestAuthType(r) == authTypeAnonymous {
			// As per "Permission" section in
			// https://docs.aws.amazon.com/AmazonS3/latest/API/RESTObjectHEAD.html
			// If the object you request does not exist,
			// the error Amazon S3 returns depends on
			// whether you also have the s3:ListBucket
			// permission.
			// * If you have the s3:ListBucket permission
			//   on the bucket, Amazon S3 will return an
			//   HTTP status code 404 ("no such key")
			//   error.
			// * if you don’t have the s3:ListBucket
			//   permission, Amazon S3 will return an HTTP
			//   status code 403 ("access denied") error.`
			if globalPolicySys.IsAllowed(policy.BucketPolicyArgs{
				Action:          policy.ListBucketAction,
				BucketName:      bucket,
				ConditionValues: getConditionValues(r, "", auth.AnonymousCredentials),
				IsOwner:         false,
			}) {
				getObjectInfo := objectAPI.GetObjectInfo

				_, err = getObjectInfo(ctx, bucket, object, opts)
				if toAPIError(ctx, err).Code == "NoSuchKey" {
					s3Error = ErrNoSuchKey
				}
			}
		}
		writeErrorResponseHeadersOnly(w, errorCodes.ToAPIErr(s3Error))
		return
	}
	var trustedRead bool
	if ctx, r, trustedRead = resolveReadReplicationTrust(ctx, r, bucket, object, objectAPI.GetObjectInfo); trustedRead {
		opts, err = getOpts(ctx, r, bucket, object)
		if err != nil {
			writeErrorResponseHeadersOnly(w, toAPIError(ctx, err))
			return
		}
	}

	// Get request range.
	var rs *HTTPRangeSpec
	rangeHeader := r.Header.Get(xhttp.Range)
	if rangeHeader != "" {
		rs, _ = parseRequestRangeSpec(rangeHeader)
	}

	if rangeHeader != "" {
		// Both 'Range' and 'partNumber' cannot be specified at the same time
		if opts.PartNumber > 0 {
			writeErrorResponseHeadersOnly(w, errorCodes.ToAPIErr(ErrInvalidRangePartNumber))
			return
		}

		if rs, err = parseRequestRangeSpec(rangeHeader); err != nil {
			// Handle only errInvalidRange. Ignore other
			// parse error and treat it as regular Get
			// request like Amazon S3.
			if errors.Is(err, errInvalidRange) {
				writeErrorResponseHeadersOnly(w, errorCodes.ToAPIErr(ErrInvalidRange))
				return
			}
		}
	}

	opts.FastGetObjInfo = true

	objInfo, err := getObjectInfo(ctx, bucket, object, opts)
	precondOpts := opts
	var proxy proxyResult
	if err != nil && !objInfo.DeleteMarker && (isErrObjectNotFound(err) || isErrVersionNotFound(err) || isErrReadQuorum(err)) {
		// proxy HEAD to replication target if active-active replication configured on bucket
		proxytgts := getProxyTargets(ctx, bucket, object, opts)
		if !proxytgts.Empty() && authorizeVersionedRequestWithPotentialTags(ctx, r, policy.GetObjectAction, opts.VersionID) == ErrNone {
			globalReplicationStats.Load().incProxy(bucket, headObjectAPI, false)
			var oi ObjectInfo
			_, oi, proxy = proxyHeadToRepTarget(ctx, bucket, object, opts, proxytgts)
			if proxy.Proxy {
				objInfo = oi
				// The peer checks the part number and returns no local part list.
				precondOpts.PartNumber = 0
			}
			if proxy.Err != nil {
				globalReplicationStats.Load().incProxy(bucket, headObjectAPI, true)
			}
		}
	}

	// A successful proxy stat supplies tags even for a deferred part error.
	var s3Error APIErrorCode
	if err != nil && !proxy.Proxy {
		readErr := err
		if proxy.Err != nil {
			readErr = proxy.Err
		}
		s3Error = authorizeReadError(ctx, r, policy.GetObjectAction, opts.VersionID, readErr)
	} else {
		s3Error = authorizeVersionedRequestWithExistingTags(ctx, r, policy.GetObjectAction, opts.VersionID, objInfo.UserTags)
	}
	if s3Error != ErrNone {
		writeErrorResponseHeadersOnly(w, errorCodes.ToAPIErr(s3Error))
		return
	}
	if proxy.Err != nil {
		writeErrorResponseHeadersOnly(w, toAPIError(ctx, proxy.Err))
		return
	}

	if err != nil && !proxy.Proxy {
		switch {
		case !objInfo.VersionPurgeStatus.Empty():
			w.Header()[xhttp.MinIODeleteReplicationStatus] = []string{string(objInfo.VersionPurgeStatus)}
		case !objInfo.ReplicationStatus.Empty() && objInfo.DeleteMarker:
			w.Header()[xhttp.MinIODeleteMarkerReplicationStatus] = []string{string(objInfo.ReplicationStatus)}
		}
		// Versioning enabled quite possibly object is deleted might be delete-marker
		// if present set the headers, no idea why AWS S3 sets these headers.
		if objInfo.VersionID != "" && objInfo.DeleteMarker {
			w.Header()[xhttp.AmzVersionID] = []string{objInfo.VersionID}
			w.Header()[xhttp.AmzDeleteMarker] = []string{strconv.FormatBool(objInfo.DeleteMarker)}
		}

		QueueReplicationHeal(ctx, bucket, objInfo, 0)
		// do an additional verification whether object exists when object is deletemarker and request
		// is from replication
		if opts.CheckDMReplicationReady {
			topts := opts
			topts.VersionID = ""
			goi, gerr := getObjectInfo(ctx, bucket, object, topts)
			if gerr == nil || goi.VersionID != "" { // object layer returned more info because object is deleted
				w.Header().Set(xhttp.MinIOTargetReplicationReady, "true")
			}
		}

		apiErr := toAPIError(ctx, err)
		// Bucket federation routes HEAD to the destination but COPY to the
		// source. An older source may drop the condition, so the destination
		// cannot advertise safe COPY on its behalf. Clients can use a
		// conditional PUT instead.
		federated := globalDNSConfig != nil && globalBucketFederation
		if apiErr.Code == "NoSuchKey" && opts.VersionID == "" && !federated {
			w.Header().Set("X-Silo-Copy-If-None-Match", "*")
		}
		writeErrorResponseHeadersOnly(w, apiErr)
		return
	}

	if !proxy.Proxy { // apply lifecycle rules only locally not for proxied requests
		// Automatically remove the object/version if an expiry lifecycle rule can be applied
		if lc, err := globalLifecycleSys.Get(bucket); err == nil {
			rcfg, err := globalBucketObjectLockSys.Get(bucket)
			if err != nil {
				writeErrorResponseHeadersOnly(w, toAPIError(ctx, err))
				return
			}
			replcfg, err := getReplicationConfig(ctx, bucket)
			if err != nil {
				writeErrorResponseHeadersOnly(w, toAPIError(ctx, err))
				return
			}
			event := evalActionFromLifecycle(ctx, *lc, rcfg, replcfg, objInfo)
			expiryInfo, event := recheckReadExpiry(ctx, objectAPI, objInfo, event)
			if event.Action.Delete() {
				// apply whatever the expiry rule is.
				applyExpiryRule(event, lcEventSrc_s3HeadObject, expiryInfo)
				if !event.Action.DeleteRestored() {
					// If the ILM action is not on restored object return error.
					writeErrorResponseHeadersOnly(w, errorCodes.ToAPIErr(ErrNoSuchKey))
					return
				}
			}
		}
		QueueReplicationHeal(ctx, bucket, objInfo, 0)
	}

	// filter object lock metadata if permission does not permit
	getRetPerms := authorizeRequest(ctx, r, policy.GetObjectRetentionAction)
	legalHoldPerms := authorizeRequest(ctx, r, policy.GetObjectLegalHoldAction)

	// filter object lock metadata if permission does not permit
	objInfo.UserDefined = objectlock.FilterObjectLockMetadata(objInfo.UserDefined, getRetPerms != ErrNone, legalHoldPerms != ErrNone)

	if _, err = DecryptObjectInfo(&objInfo, r); err != nil {
		writeErrorResponseHeadersOnly(w, toAPIError(ctx, err))
		return
	}

	// Validate pre-conditions if any.
	if checkPreconditions(ctx, w, r, objInfo, precondOpts) {
		return
	}

	// Set encryption response headers
	switch kind, _ := crypto.IsEncrypted(objInfo.UserDefined); kind {
	case crypto.S3:
		w.Header().Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
	case crypto.S3KMS:
		w.Header().Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionKMS)
		w.Header().Set(xhttp.AmzServerSideEncryptionKmsID, objInfo.KMSKeyID())
		if kmsCtx, ok := objInfo.UserDefined[crypto.MetaContext]; ok {
			w.Header().Set(xhttp.AmzServerSideEncryptionKmsContext, kmsCtx)
		}
	case crypto.SSEC:
		if !isReplicaTrusted(ctx) {
			// Validate the SSE-C Key set in the header for ordinary reads.
			if _, err = crypto.SSEC.UnsealObjectKey(r.Header, objInfo.UserDefined, bucket, object); err != nil {
				writeErrorResponseHeadersOnly(w, toAPIError(ctx, err))
				return
			}
		}
		w.Header().Set(xhttp.AmzServerSideEncryptionCustomerAlgorithm, r.Header.Get(xhttp.AmzServerSideEncryptionCustomerAlgorithm))
		w.Header().Set(xhttp.AmzServerSideEncryptionCustomerKeyMD5, r.Header.Get(xhttp.AmzServerSideEncryptionCustomerKeyMD5))
	}

	if r.Header.Get(xhttp.AmzChecksumMode) == "ENABLED" && rs == nil {
		// AWS S3 silently drops checksums on range requests.
		cs, _ := objInfo.decryptChecksums(opts.PartNumber, r.Header)
		hash.AddChecksumHeader(w, cs)
	}

	opts.TaggingCount = len(objInfo.UserTags) > 0 && canReturnObjectTagsHeader(ctx, r, opts.VersionID, objInfo.UserTags)

	// Set standard object headers.
	if err = setObjectHeaders(ctx, w, objInfo, rs, opts); err != nil {
		writeErrorResponseHeadersOnly(w, toAPIError(ctx, err))
		return
	}

	// Set Parts Count Header
	if opts.PartNumber > 0 && len(objInfo.Parts) > 0 {
		setPartsCountHeaders(w, objInfo)
	}

	// Set any additional requested response headers.
	setHeadGetRespHeaders(w, r.Form)

	// Successful response.
	if rs != nil || opts.PartNumber > 0 {
		w.WriteHeader(http.StatusPartialContent)
	} else {
		w.WriteHeader(http.StatusOK)
	}

	// Notify object accessed via a HEAD request.
	sendEvent(eventArgs{
		EventName:    event.ObjectAccessedHead,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    extractReqParams(r),
		RespElements: extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

// GetObjectAttributesHandles - GET Object
// -----------
// This operation retrieves metadata and part metadata from an object without returning the object itself.
func (api objectAPIHandlers) GetObjectAttributesHandler(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "GetObjectAttributes")
	defer logger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		writeErrorResponseHeadersOnly(w, errorCodes.ToAPIErr(ErrServerNotInitialized))
		return
	}

	vars := mux.Vars(r)
	bucket := vars["bucket"]
	object, err := unescapePath(vars["object"])
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	api.getObjectAttributesHandler(ctx, objectAPI, bucket, object, w, r)
}

// HeadObjectHandler - HEAD Object
// -----------
// The HEAD operation retrieves metadata from an object without returning the object itself.
func (api objectAPIHandlers) HeadObjectHandler(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "HeadObject")
	defer logger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		writeErrorResponseHeadersOnly(w, errorCodes.ToAPIErr(ErrServerNotInitialized))
		return
	}

	vars := mux.Vars(r)
	bucket := vars["bucket"]
	object, err := unescapePath(vars["object"])
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	if r.Header.Get(xMinIOExtract) == "true" && strings.Contains(object, archivePattern) {
		api.headObjectInArchiveFileHandler(ctx, objectAPI, bucket, object, w, r)
	} else {
		api.headObjectHandler(ctx, objectAPI, bucket, object, w, r)
	}
}

// Copy and archive uploads also use the storage class independently of the
// ordinary metadata fields. Keep the historical query fallback, but apply
// the header size limit to the effective value from either source.
func getRequestStorageClass(r *http.Request) (string, error) {
	if header := r.Header.Get(xhttp.AmzStorageClass); header != "" && !storageclass.IsValid(header) {
		return "", errInvalidStorageClass
	}
	sc, _ := getRequestHeaderOrQueryValue(r, xhttp.AmzStorageClass)
	var size metadataSize
	if err := size.add(xhttp.AmzStorageClass, sc); err != nil {
		return "", err
	}
	return sc, nil
}

// Extract metadata relevant for an CopyObject operation based on conditional
// header values specified in X-Amz-Metadata-Directive.
func getCpObjMetadataFromHeader(ctx context.Context, r *http.Request, userMeta map[string]string, allowReplication bool) (map[string]string, error) {
	// Make a copy of the supplied metadata to avoid
	// to change the original one.
	defaultMeta := make(map[string]string, len(userMeta))
	for k, v := range userMeta {
		// skip tier metadata when copying metadata from source object
		switch k {
		case metaTierName, metaTierStatus, metaTierObjName, metaTierVersionID:
			continue
		}
		defaultMeta[k] = v
	}

	// remove SSE Headers from source info
	crypto.RemoveSSEHeaders(defaultMeta)
	dropOversizedArchiveIndex(defaultMeta)

	// Storage class is special, it can be replaced regardless of the
	// metadata directive, if set should be preserved and replaced
	// to the destination metadata.
	sc, _ := getRequestHeaderOrQueryValue(r, xhttp.AmzStorageClass)

	// if x-amz-metadata-directive says REPLACE then
	// we extract metadata from the input headers.
	if isDirectiveReplace(r.Header.Get(xhttp.AmzMetadataDirective)) {
		emetadata, err := extractMetadataFromReq(ctx, r)
		if err != nil {
			return nil, err
		}
		if allowReplication {
			if err = extractReplicationMetadataFromMime(ctx, textproto.MIMEHeader(r.Header), emetadata); err != nil {
				return nil, err
			}
		}
		if sc != "" {
			emetadata[xhttp.AmzStorageClass] = sc
		}
		return emetadata, nil
	}

	if sc != "" {
		defaultMeta[xhttp.AmzStorageClass] = sc
	}

	// if x-amz-metadata-directive says COPY then we
	// return the default metadata.
	if isDirectiveCopy(r.Header.Get(xhttp.AmzMetadataDirective)) {
		return defaultMeta, nil
	}

	// Copy is default behavior if not x-amz-metadata-directive is set.
	return defaultMeta, nil
}

func copyDestinationSSEHeaders(h http.Header) http.Header {
	dst := h.Clone()
	dst.Del(xhttp.AmzServerSideEncryptionCopyCustomerAlgorithm)
	dst.Del(xhttp.AmzServerSideEncryptionCopyCustomerKey)
	dst.Del(xhttp.AmzServerSideEncryptionCopyCustomerKeyMD5)
	return dst
}

// getRemoteInstanceTransport contains a roundtripper for external (not peers) servers
var remoteInstanceTransport atomic.Value

func setRemoteInstanceTransport(tr http.RoundTripper) {
	remoteInstanceTransport.Store(tr)
}

func getRemoteInstanceTransport() http.RoundTripper {
	rt, ok := remoteInstanceTransport.Load().(http.RoundTripper)
	if ok {
		return rt
	}
	return nil
}

// federatedInternalAppName is the minio-go application token that
// getRemoteInstanceClient attaches to every legacy federation proxy request. It
// is declared next to its only producer so that the literal keeps its historical
// file attribution in the rebrand compatibility baseline.
const federatedInternalAppName = "minio-federated"

// Returns a minio-go Client configured to access remote host described by destDNSRecord
// Applicable only in a federated deployment
var getRemoteInstanceClient = func(r *http.Request, host string) (*miniogo.Core, error) {
	cred := getReqAccessCred(r, globalSite.Region())
	transport := getRemoteInstanceTransport()
	if transport == nil {
		var err error
		transport, err = miniogo.DefaultTransport(globalIsTLS)
		if err != nil {
			return nil, err
		}
	}
	// In a federated deployment, all the instances share config files
	// and hence expected to have same credentials.
	core, err := miniogo.NewCore(host, &miniogo.Options{
		Creds:     credentials.NewStaticV4(cred.AccessKey, cred.SecretKey, ""),
		Secure:    globalIsTLS,
		Transport: federatedWriteTransport{transport},
	})
	if err != nil {
		return nil, err
	}
	core.SetAppInfo(federatedInternalAppName, ReleaseTag)
	return core, nil
}

// federatedChecksumType maps a requested server-side checksum type to the
// minio-go checksum the federation proxy asks the remote deployment to compute
// on the forwarded PutObject. Returns ChecksumNone for an unset/unknown type.
func federatedChecksumType(t hash.ChecksumType) miniogo.ChecksumType {
	switch t.Base() {
	case hash.ChecksumCRC32:
		return miniogo.ChecksumCRC32
	case hash.ChecksumCRC32C:
		return miniogo.ChecksumCRC32C
	case hash.ChecksumSHA1:
		return miniogo.ChecksumSHA1
	case hash.ChecksumSHA256:
		return miniogo.ChecksumSHA256
	case hash.ChecksumCRC64NVME:
		return miniogo.ChecksumCRC64NVME
	}
	return miniogo.ChecksumNone
}

// federatedChecksumValue returns the base64 checksum the remote deployment
// reported for the requested type on the forwarded PutObject.
func federatedChecksumValue(t hash.ChecksumType, info miniogo.UploadInfo) string {
	switch t.Base() {
	case hash.ChecksumCRC32:
		return info.ChecksumCRC32
	case hash.ChecksumCRC32C:
		return info.ChecksumCRC32C
	case hash.ChecksumSHA1:
		return info.ChecksumSHA1
	case hash.ChecksumSHA256:
		return info.ChecksumSHA256
	case hash.ChecksumCRC64NVME:
		return info.ChecksumCRC64NVME
	}
	return ""
}

// Check if the destination bucket is on a remote site, this code only gets executed
// when federation is enabled, ie when globalDNSConfig is non 'nil'.
//
// This function is similar to isRemoteCallRequired but specifically for COPY object API
// if destination and source are same we do not need to check for destination bucket
// to exist locally.
func isRemoteCopyRequired(ctx context.Context, srcBucket, dstBucket string, objAPI ObjectLayer) bool {
	if srcBucket == dstBucket {
		return false
	}
	return isRemoteCallRequired(ctx, dstBucket, objAPI)
}

// Check if the bucket is on a remote site, this code only gets executed when federation is enabled.
func isRemoteCallRequired(ctx context.Context, bucket string, objAPI ObjectLayer) bool {
	if globalDNSConfig == nil {
		return false
	}
	if globalBucketFederation {
		_, err := objAPI.GetBucketInfo(ctx, bucket, BucketOptions{})
		return err == toObjectErr(errVolumeNotFound, bucket)
	}
	return false
}

// copyRewritesObjectData reports whether the object layer stores new object data
// for this copy instead of updating metadata in place or adding a
// self-referential version. The selected pool must contain the source data to
// add a reference. metadataOnly already excludes legacy sources, which the
// object layer always rewrites.
func copyRewritesObjectData(metadataOnly bool, srcOpts, dstOpts ObjectOptions) bool {
	if !metadataOnly || dstOpts.copyPlan != nil && dstOpts.copyPlan.rewrite {
		return true
	}
	switch {
	case dstOpts.VersionID != "" && srcOpts.VersionID == dstOpts.VersionID:
		// In-place update of the addressed version.
		return false
	case !dstOpts.Versioned && srcOpts.VersionID == "":
		// In-place update of the current null version.
		return false
	case dstOpts.Versioned && srcOpts.VersionID != dstOpts.VersionID:
		// A new version referencing the existing data.
		return false
	}
	return true
}

// selfCopyNeedsQuota reports whether the result occupies a different version
// of the same key. The usage scanner counts each version at its logical size,
// even when versions share the underlying data.
func selfCopyNeedsQuota(srcVersionID string, dstOpts ObjectOptions, rewritesData bool) bool {
	if !dstOpts.Versioned && !rewritesData {
		// An in-place metadata update doesn't add a version.
		return false
	}
	return !selfCopyTargetsSameVersion(srcVersionID, dstOpts)
}

func selfCopyTargetsSameVersion(srcVersionID string, dstOpts ObjectOptions) bool {
	if dstOpts.Versioned && dstOpts.VersionID == "" {
		return false // The object layer assigns a new version ID.
	}
	return normalizeVersionID(srcVersionID) == normalizeVersionID(dstOpts.VersionID)
}

// preserveCopyTransformMetadata keeps the metadata needed to read reused
// source bytes. REPLACE may omit these fields or supply replica metadata for
// other bytes. Even an empty multipart marker is significant.
func preserveCopyTransformMetadata(dst, src map[string]string) {
	for _, key := range []string{
		ReservedMetadataPrefix + "compression", ReservedMetadataPrefix + "actual-size",
		crypto.MetaMultipart, crypto.MetaIV, crypto.MetaAlgorithm, crypto.MetaSealedKeySSEC,
	} {
		if value, ok := src[key]; ok {
			dst[key] = value
		} else {
			delete(dst, key)
		}
	}
}

// authorizeUploadTags checks tags supplied with a new object or explicitly
// replaced in place. Trusted replication carries tags under ReplicateObject.
func authorizeUploadTags(ctx context.Context, r *http.Request, bucket, object, existingTags, requestTags string) APIErrorCode {
	if (requestTags == "" && existingTags == "") || isTrustedReplication(ctx) {
		return ErrNone
	}
	return authorizeTargetWithTags(ctx, r, policy.PutObjectTaggingAction, bucket, object, "", existingTags, &requestTags)
}

// CopyObjectHandler - Copy Object
// ----------
// This implementation of the PUT operation adds an object to a bucket
// while reading the object from another source.
// Notice: The S3 client can send secret keys in headers for encryption related jobs,
// the handler should ensure to remove these keys before sending them to the object layer.
// Currently these keys are:
//   - X-Amz-Server-Side-Encryption-Customer-Key
//   - X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key
func (api objectAPIHandlers) CopyObjectHandler(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "CopyObject")

	defer logger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	vars := mux.Vars(r)
	dstBucket := vars["bucket"]
	dstObject, err := unescapePath(vars["object"])
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	cpSrcPath, vid := parseCopySource(r)
	ctx, r = withCopySourceVersion(ctx, r, vid)

	replaceTags := isDirectiveReplace(r.Header.Get(xhttp.AmzTagDirective))
	if replaceTags {
		if s3Error := checkRequestAuthType(ctx, r, policy.PutObjectAction, dstBucket, dstObject); s3Error != ErrNone {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
			return
		}
	} else {
		logger.GetReqInfo(ctx).BucketName = dstBucket
		logger.GetReqInfo(ctx).ObjectName = dstObject
		logger.GetReqInfo(ctx).VersionID = ""
		if s3Error := authenticateRequest(ctx, r, policy.PutObjectAction); s3Error != ErrNone {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
			return
		}
		if !canPotentiallyAllowAction(ctx, r, policy.PutObjectAction, dstBucket, dstObject) {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrAccessDenied), r.URL)
			return
		}
	}

	srcBucket, srcObject := path2BucketObject(cpSrcPath)
	if s3Error := checkCopySource(srcBucket, srcObject); s3Error != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
		return
	}

	// Sanitize the source object name similar to NewMultipart and PutObject API
	srcObject = trimLeadingSlash(srcObject)

	if vid != "" && vid != nullVersionID {
		_, err := uuid.Parse(vid)
		if err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, VersionNotFound{
				Bucket:    srcBucket,
				Object:    srcObject,
				VersionID: vid,
			}), r.URL)
			return
		}
	}

	if s3Error := withScopedReqObject(ctx, srcBucket, srcObject, vid, func() APIErrorCode {
		return authorizeVersionedRequestWithPotentialTags(ctx, r, policy.GetObjectAction, vid)
	}); s3Error != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
		return
	}

	// Check if metadata directive is valid.
	if !isDirectiveValid(r.Header.Get(xhttp.AmzMetadataDirective)) {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidMetadataDirective), r.URL)
		return
	}

	// check if tag directive is valid
	if !isDirectiveValid(r.Header.Get(xhttp.AmzTagDirective)) {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidTagDirective), r.URL)
		return
	}

	dstSc, err := getRequestStorageClass(r)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	ctx, r, _, replicaTrusted, trustErr := resolveWriteReplicationTrust(ctx, r, dstBucket, dstObject, replicationRequestVersion(r), policy.ReplicateObjectAction, objectAPI.GetObjectInfo)
	if trustErr != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(trustErr), r.URL)
		return
	}
	allowReplicationMetadata := replicaTrusted

	// Federation only: the destination bucket lives on another deployment and
	// the copy is forwarded to it as a PutObject. That remote write owns the
	// destination's storage transformations, so this handler hands it the
	// logical (decompressed, decrypted) bytes at their logical size and lets
	// the remote compress and encrypt once. Encrypting here as well would
	// forward ciphertext under the destination's own SSE option, which either
	// fails the length check or, for SSE to SSE, has the remote encrypt the
	// ciphertext a second time and store an unreadable object (#158).
	remoteCallRequired := isRemoteCopyRequired(ctx, srcBucket, dstBucket, objectAPI)
	if remoteCallRequired && r.Header.Get(mirrorReplayHeader) != "" {
		// The federated copy path cannot preserve the signed destination grant.
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrNotImplemented), r.URL)
		return
	}

	// Evaluate deferred source/destination authorization against the client's
	// request headers before destination bucket encryption defaults mutate r.Header.
	authReq := r.Clone(ctx)

	// Apply the destination bucket's default encryption only when this
	// deployment writes the destination. For a remote destination the proxy
	// has no authority over that bucket's defaults: applying its own here
	// would forward an explicit SSE header that the remote then honors in
	// place of the destination's configuration (#167).
	if !remoteCallRequired {
		sseConfig, _ := globalBucketSSEConfigSys.Get(dstBucket)
		sseConfig.Apply(r.Header, sse.ApplyOptions{
			AutoEncrypt: globalAutoEncryption,
		})
	}
	var srcOpts, dstOpts ObjectOptions
	srcOpts, err = copySrcOpts(ctx, r, srcBucket, srcObject)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	srcOpts.VersionID = vid

	// convert copy src encryption options for GET calls
	getOpts := ObjectOptions{
		VersionID:          srcOpts.VersionID,
		Versioned:          srcOpts.Versioned,
		VersionSuspended:   srcOpts.VersionSuspended,
		ReplicationRequest: replicaTrusted,
	}
	getSSE := encrypt.SSE(srcOpts.ServerSideEncryption)
	if getSSE != srcOpts.ServerSideEncryption {
		getOpts.ServerSideEncryption = getSSE
	}

	dstOpts, err = copyDstOpts(ctx, r, dstBucket, dstObject, nil)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	// If-Match and If-None-Match apply to the destination, as for PutObject.
	if r.Header.Get(xhttp.IfMatch) != "" {
		dstOpts.HasIfMatch = true
	}
	if r.Header.Get(xhttp.IfMatch) != "" || r.Header.Get(xhttp.IfNoneMatch) != "" {
		dstOpts.CheckPrecondFn = func(oi ObjectInfo) bool {
			if _, err := DecryptObjectInfo(&oi, r); err != nil {
				writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
				return true
			}
			return checkPreconditionsPUT(ctx, w, r, oi, ObjectOptions{})
		}
	}
	cpSrcDstSame := isStringEqual(pathJoin(srcBucket, srcObject), pathJoin(dstBucket, dstObject))

	getObjectNInfo := objectAPI.GetObjectNInfo

	var storedSrcTags *string
	checkCopyPrecondFn := func(o ObjectInfo) bool {
		storedSrcTags = &o.UserTags
		if s3Error := withScopedReqObject(ctx, srcBucket, srcObject, vid, func() APIErrorCode {
			return authorizeVersionedRequestWithExistingTags(ctx, authReq, policy.GetObjectAction, vid, o.UserTags)
		}); s3Error != ErrNone {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
			return true
		}
		if _, err := DecryptObjectInfo(&o, r); err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return true
		}
		return checkCopyObjectPreconditions(ctx, w, r, o)
	}
	getOpts.CheckPrecondFn = checkCopyPrecondFn

	// Lock the source for reading and a local destination for writing before
	// the source is opened, both in the lock domain of their writers. Taking
	// them together in one order keeps copies in opposite directions from
	// holding each other; a copy onto itself takes one write lock. The source
	// is then read, preconditions and inline data included, and the
	// destination looked up and written, all under these locks and without
	// taking them again. That work runs in lockCtx, which ends when either
	// lock is lost and so aborts the copy; errors are still reported in the
	// request's context. Both locks are released once the copy has been
	// written: a synchronous replication below reads the destination with its
	// own lock.
	//
	// Names are checked before they are locked: a lock is taken on the
	// cleaned name, so an invalid alias such as a//x would lock the resource
	// of a/x a second time. The source is checked first, as reading it did
	// before. An invalid destination is not locked; the copy fails at its
	// own destination check before it writes, after the source errors that
	// take precedence over it.
	if err := checkGetObjArgs(ctx, srcBucket, srcObject); err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	locks := []objectLockRequest{{bucket: srcBucket, object: srcObject}}
	if !remoteCallRequired && checkCopyObjArgs(ctx, dstBucket, dstObject) == nil {
		locks = append(locks, objectLockRequest{bucket: dstBucket, object: dstObject, write: true})
	}
	lkctx, unlock, err := objectAPI.lockObjects(ctx, locks...)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	unlockCopy := sync.OnceFunc(unlock)
	defer unlockCopy()
	lockCtx := lkctx.Context()
	getOpts.NoLock = true
	dstOpts.NoLock = true

	var rs *HTTPRangeSpec
	gr, err := getObjectNInfo(lockCtx, srcBucket, srcObject, rs, r.Header, getOpts)
	if err != nil {
		if isErrPreconditionFailed(err) {
			return
		}
		var s3Error APIErrorCode
		if storedSrcTags != nil {
			s3Error = withScopedReqObject(ctx, srcBucket, srcObject, vid, func() APIErrorCode {
				return authorizeVersionedRequestWithExistingTags(ctx, authReq, policy.GetObjectAction, vid, *storedSrcTags)
			})
		} else {
			s3Error = withScopedReqObject(ctx, srcBucket, srcObject, vid, func() APIErrorCode {
				return authorizeVersionedRequestWithUnreadTags(ctx, authReq, policy.GetObjectAction, vid, err)
			})
		}
		if s3Error != ErrNone {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
			return
		}

		// Versioning enabled quite possibly object is deleted might be delete-marker
		// if present set the headers, no idea why AWS S3 sets these headers.
		if gr != nil && gr.ObjInfo.VersionID != "" && gr.ObjInfo.DeleteMarker {
			w.Header()[xhttp.AmzVersionID] = []string{gr.ObjInfo.VersionID}
			w.Header()[xhttp.AmzDeleteMarker] = []string{strconv.FormatBool(gr.ObjInfo.DeleteMarker)}
		}

		// Update context bucket & object names for correct S3 XML error response
		reqInfo := logger.GetReqInfo(ctx)
		reqInfo.BucketName = srcBucket
		reqInfo.ObjectName = srcObject
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	defer gr.Close()
	srcInfo := gr.ObjInfo
	if storedSrcTags == nil {
		if s3Error := withScopedReqObject(ctx, srcBucket, srcObject, vid, func() APIErrorCode {
			return authorizeVersionedRequestWithExistingTags(ctx, authReq, policy.GetObjectAction, vid, srcInfo.UserTags)
		}); s3Error != ErrNone {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
			return
		}
	}
	if !replaceTags {
		copiedTags := srcInfo.UserTags
		// Carrying tags to the destination requires the same source access
		// as returning them on GET or HEAD.
		if copiedTags != "" {
			if s3Error := withScopedReqObject(ctx, srcBucket, srcObject, vid, func() APIErrorCode {
				if canReturnObjectTagsHeader(ctx, authReq, vid, copiedTags) {
					return ErrNone
				}
				return ErrAccessDenied
			}); s3Error != ErrNone {
				writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
				return
			}
		}
		if s3Error := withScopedReqObject(ctx, dstBucket, dstObject, "", func() APIErrorCode {
			return authorizeRequestWithTags(ctx, authReq, policy.PutObjectAction, "", &copiedTags)
		}); s3Error != ErrNone {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
			return
		}
	}
	// A trusted SSE-C replica reads raw ciphertext. Federation's ordinary PUT
	// expects plaintext and does not forward the replica's sealed-key metadata.
	if remoteCallRequired && replicaTrusted && crypto.SSEC.IsEncrypted(srcInfo.UserDefined) {
		writeErrorResponse(ctx, w, toAPIError(ctx, NotImplemented{Message: "federated raw SSE-C replica CopyObject is not supported"}), r.URL)
		return
	}

	// maximum Upload size for object in a single CopyObject operation.
	if isMaxObjectSize(srcInfo.Size) {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrEntityTooLarge), r.URL)
		return
	}

	// Replication updates metadata by copying a version onto itself. A
	// rewrite must retain that replica's encryption ahead of bucket defaults
	// unless the sender explicitly chose another mode. Compression below
	// also depends on the effective destination headers.
	if replicaTrusted && cpSrcDstSame && selfCopyTargetsSameVersion(srcInfo.VersionID, dstOpts) && !crypto.Requested(authReq.Header) {
		switch kind, _ := crypto.IsEncrypted(srcInfo.UserDefined); kind {
		case crypto.S3:
			r.Header.Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
			r.Header.Del(xhttp.AmzServerSideEncryptionKmsID)
		case crypto.S3KMS:
			r.Header.Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionKMS)
			r.Header.Set(xhttp.AmzServerSideEncryptionKmsID, srcInfo.KMSKeyID())
			if value, ok := srcInfo.UserDefined[crypto.MetaContext]; ok {
				r.Header.Set(xhttp.AmzServerSideEncryptionKmsContext, value)
			}
		}
	}

	// We have to copy metadata only if source and destination are same.
	// this changes for encryption which can be observed below.
	if cpSrcDstSame {
		srcInfo.metadataOnly = true
	}

	var chStorageClass bool
	if dstSc != "" && dstSc != srcInfo.StorageClass {
		chStorageClass = true
		srcInfo.metadataOnly = false
	} // no changes in storage-class expected so its a metadataonly operation.

	var reader io.Reader = gr

	// Set the actual size to the compressed/decrypted size if encrypted.
	actualSize, err := srcInfo.GetActualSize()
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	length := actualSize

	if !cpSrcDstSame {
		if err := enforceBucketQuotaHard(lockCtx, dstBucket, actualSize); err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
	}

	var compressMetadata map[string]string
	// No need to compress for remote etcd calls
	// Pass the decompressed stream to such calls.
	isDstCompressed := isCompressible(r.Header, dstObject) &&
		length > minCompressibleSize &&
		!remoteCallRequired
	if isDstCompressed {
		compressMetadata = make(map[string]string, 2)
		// Preserving the compression metadata.
		compressMetadata[ReservedMetadataPrefix+"compression"] = compressionAlgorithmV2
		compressMetadata[ReservedMetadataPrefix+"actual-size"] = strconv.FormatInt(actualSize, 10)

		reader = etag.NewReader(lockCtx, reader, nil, nil)
	} else {
		reader = gr
	}

	srcInfo.Reader, err = hash.NewReader(lockCtx, reader, length, "", "", actualSize)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	pReader := NewPutObjReader(srcInfo.Reader)

	// Handle encryption
	encMetadata := make(map[string]string)
	// Encryption parameters not applicable for this object.
	if _, ok := crypto.IsEncrypted(srcInfo.UserDefined); !ok && crypto.SSECopy.IsRequested(r.Header) {
		writeErrorResponse(ctx, w, toAPIError(ctx, errInvalidEncryptionParameters), r.URL)
		return
	}
	// Encryption parameters not present for this object.
	if crypto.SSEC.IsEncrypted(srcInfo.UserDefined) && !crypto.SSECopy.IsRequested(r.Header) && !replicaTrusted {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidSSECustomerAlgorithm), r.URL)
		return
	}

	var oldKey, newKey []byte
	var newKeyID string
	var kmsCtx kms.Context
	var objEncKey crypto.ObjectKey
	sseCopyKMS := crypto.S3KMS.IsEncrypted(srcInfo.UserDefined)
	sseCopyS3 := crypto.S3.IsEncrypted(srcInfo.UserDefined)
	sseCopyC := crypto.SSEC.IsEncrypted(srcInfo.UserDefined) && crypto.SSECopy.IsRequested(r.Header)
	sseC := crypto.SSEC.IsRequested(r.Header)
	sseS3 := crypto.S3.IsRequested(r.Header)
	sseKMS := crypto.S3KMS.IsRequested(r.Header)

	isSourceEncrypted := sseCopyC || sseCopyS3 || sseCopyKMS
	isTargetEncrypted := sseC || sseS3 || sseKMS

	if sseC && (sseS3 || sseKMS) {
		writeErrorResponse(ctx, w, toAPIError(ctx, crypto.ErrIncompatibleEncryptionMethod), r.URL)
		return
	}
	if sseC {
		newKey, err = ParseSSECustomerRequest(r)
		if err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
	}
	if crypto.S3KMS.IsRequested(r.Header) {
		newKeyID, kmsCtx, err = crypto.S3KMS.ParseHTTP(r.Header)
		if err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
	} else if sseS3 {
		if err = crypto.S3.ParseHTTP(r.Header); err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
	}

	// Pin the version we read for copy planning. Versioned self-copies can
	// reference its data. After suspension or a prefix exclusion, a named
	// version can still be current, but a self-copy writes the null version.
	// Keep an implicit null source implicit for an in-place update.
	copySrcOpts := srcOpts
	if copySrcOpts.VersionID == "" && (dstOpts.Versioned || cpSrcDstSame && srcInfo.VersionID != nullVersionID) {
		copySrcOpts.VersionID = srcInfo.VersionID
	}

	// A key rotation rewraps the object key held in metadata; it never
	// re-encrypts the stored bytes. When the object layer stores new object
	// data instead, the rotation has to go through the regular re-encrypting
	// copy, or the destination ends up holding plaintext under metadata that
	// claims the object is encrypted.
	//
	// A checksum algorithm the client asks for has to be computed over the object
	// data, which an in-place rotation never reads, so leave the fast path and
	// let the re-encrypting copy compute, store and report it. A replica-trusted
	// request is not such a client: getOpts.ReplicationRequest leaves its source
	// reader encrypted, so a rewrite would hash ciphertext, and a replica has to
	// keep the checksum its source assigned.
	// Without a requested destination checksum algorithm, an in-place SSE-C
	// rotation preserves the stored checksum state, including absence; it does
	// not add the default CRC64NVME.
	canRotateKeyInPlace := cpSrcDstSame && sseCopyC && sseC && !chStorageClass && !srcInfo.Legacy &&
		!copyRewritesObjectData(srcInfo.metadataOnly, copySrcOpts, dstOpts) &&
		(replicaTrusted || !hash.NewChecksumHeader(r.Header).IsSet())

	if canRotateKeyInPlace {
		// A new version may need another pool. Resolve that before rewrapping
		// the key, since a cross-pool copy must re-encrypt the source stream.
		plan, err := objectAPI.prepareCopyObject(lockCtx, srcBucket, srcObject, dstBucket, dstObject, srcInfo, copySrcOpts, dstOpts)
		if err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
		dstOpts.copyPlan = &plan
		canRotateKeyInPlace = !plan.rewrite
	}

	if canRotateKeyInPlace {
		oldKey, err = ParseSSECopyCustomerRequest(r.Header, srcInfo.UserDefined)
		if err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}

		for k, v := range srcInfo.UserDefined {
			if stringsHasPrefixFold(k, ReservedMetadataPrefixLower) {
				encMetadata[k] = v
			}
		}

		// This snapshot is merged back after the copy metadata is filtered.
		dropOversizedArchiveIndex(encMetadata)

		if err = rotateKey(lockCtx, oldKey, newKeyID, newKey, srcBucket, srcObject, encMetadata, kmsCtx); err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}

		// Since we are rotating the keys, make sure to update the metadata.
		srcInfo.metadataOnly = true
		srcInfo.keyRotation = true
	} else {
		if isSourceEncrypted || isTargetEncrypted {
			// We are not only copying just metadata instead
			// we are creating a new object at this point, even
			// if source and destination are same objects.
			if !srcInfo.keyRotation {
				srcInfo.metadataOnly = false
			}
		}

		// Calculate the size of the target object
		var targetSize int64

		switch {
		case remoteCallRequired:
			// The remote receives the logical bytes, see above.
			targetSize = actualSize
		case isDstCompressed:
			targetSize = -1
		case !isSourceEncrypted && !isTargetEncrypted:
			targetSize, _ = srcInfo.GetActualSize()
		case isSourceEncrypted && isTargetEncrypted:
			objInfo := ObjectInfo{Size: actualSize}
			targetSize = objInfo.EncryptedSize()
		case !isSourceEncrypted && isTargetEncrypted:
			targetSize = srcInfo.EncryptedSize()
		case isSourceEncrypted && !isTargetEncrypted:
			targetSize, _ = srcInfo.DecryptedSize()
		}

		// Client can request that a different type of checksum is computed server-side for the
		// destination object using the x-amz-checksum-algorithm header.
		headerChecksumType := hash.NewChecksumHeader(r.Header)
		if headerChecksumType.IsSet() {
			dstOpts.WantServerSideChecksumType = headerChecksumType.Base()
			srcInfo.Reader.AddServerSideChecksumHasher(headerChecksumType)
			dstOpts.WantChecksum = nil
		} else {
			// Check the source object for checksum.
			// If Checksum is not encrypted, decryptChecksum will be a no-op and return
			// the already unencrypted value.
			srcChecksumDecrypted, err := srcInfo.decryptChecksum(r.Header)
			if err != nil {
				encLogOnceIf(GlobalContext,
					fmt.Errorf("Unable to decryptChecksum for object: %s/%s, error: %w", srcBucket, srcObject, err),
					"copy-object-decrypt-checksums-"+srcBucket+srcObject)
			}

			// The source object has a checksum set, we need the destination to have one too.
			if srcChecksumDecrypted != nil {
				dstOpts.WantChecksum = hash.ChecksumFromBytes(srcChecksumDecrypted)

				// When an object is being copied from a source that is multipart, the destination will
				// no longer be multipart, and thus the checksum becomes full-object instead. Since
				// the CopyObject API does not require that the caller send us this final checksum, we need
				// to compute it server-side, with the same type as the source object.
				if dstOpts.WantChecksum != nil && dstOpts.WantChecksum.Type.IsMultipartComposite() {
					dstOpts.WantServerSideChecksumType = dstOpts.WantChecksum.Type.Base()
					srcInfo.Reader.AddServerSideChecksumHasher(dstOpts.WantServerSideChecksumType)
					dstOpts.WantChecksum = nil
				}
			} else {
				// S3: All copied objects without checksums and specified destination checksum algorithms
				// automatically gain a CRC-64NVME checksum algorithm.
				dstOpts.WantServerSideChecksumType = hash.ChecksumCRC64NVME
				srcInfo.Reader.AddServerSideChecksumHasher(dstOpts.WantServerSideChecksumType)
				dstOpts.WantChecksum = nil
			}
		}

		if !remoteCallRequired && dstOpts.copyPlan == nil {
			// Encryption and checksum recomputation require new data. Plan
			// with that final decision before starting either transform, but
			// retain metadataOnly for the invalid self-copy check below.
			planInfo := srcInfo
			planInfo.metadataOnly = srcInfo.metadataOnly && !dstOpts.WantServerSideChecksumType.IsSet()
			plan, err := objectAPI.prepareCopyObject(lockCtx, srcBucket, srcObject, dstBucket, dstObject, planInfo, copySrcOpts, dstOpts)
			if err != nil {
				writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
				return
			}
			dstOpts.copyPlan = &plan
		}

		if isDstCompressed {
			checksumReader := srcInfo.Reader
			wantEncryption := crypto.Requested(r.Header)
			s2c, cb := newS2CompressReader(checksumReader, actualSize, wantEncryption)
			dstOpts.IndexCB = cb
			defer s2c.Close()
			reader = etag.Wrap(s2c, checksumReader)
			srcInfo.Reader, err = hash.NewReader(lockCtx, reader, -1, "", "", actualSize)
			if err != nil {
				writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
				return
			}
			// The storage reader consumes compressed data; checksums remain bound to plaintext.
			pReader = NewPutObjReader(srcInfo.Reader)
			pReader.setChecksumReader(checksumReader)
		}

		if isTargetEncrypted && !remoteCallRequired {
			var encReader io.Reader
			kind, _ := crypto.IsRequested(r.Header)
			encReader, objEncKey, err = newEncryptReader(lockCtx, srcInfo.Reader, kind, newKeyID, newKey, dstBucket, dstObject, encMetadata, kmsCtx)
			if err != nil {
				writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
				return
			}
			reader = etag.Wrap(encReader, srcInfo.Reader)
		}

		if isSourceEncrypted {
			// Remove all source encrypted related metadata to
			// avoid copying them in target object.
			crypto.RemoveInternalEntries(srcInfo.UserDefined)
		}

		// do not try to verify encrypted content
		srcInfo.Reader, err = hash.NewReader(lockCtx, reader, targetSize, "", "", actualSize)
		if err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}

		if isTargetEncrypted && !remoteCallRequired {
			pReader, err = pReader.WithEncryption(srcInfo.Reader, &objEncKey)
			if err != nil {
				writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
				return
			}
			if dstOpts.IndexCB != nil {
				dstOpts.IndexCB = compressionIndexEncrypter(objEncKey, dstOpts.IndexCB)
			}
			dstOpts.EncryptFn = metadataEncrypter(objEncKey)
		}
	}

	srcInfo.PutObjReader = pReader

	// Reconcile against the addressed destination version under its write
	// lock. The source can be a different object or version, including when
	// the destination version has never been written.
	getObjectInfo := func(_ context.Context, bucket, object string, opts ObjectOptions) (ObjectInfo, error) {
		opts.NoLock = true
		return objectAPI.GetObjectInfo(lockCtx, bucket, object, opts)
	}
	var storedInfo ObjectInfo
	if replicaTrusted && !remoteCallRequired {
		storedInfo, err = replicaStoredObjectInfo(lockCtx, getObjectInfo, dstBucket, dstObject, dstOpts.VersionID)
		if err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
	}
	storedLock := storedObjectLockState(storedInfo.UserDefined)
	storedTagTimestamp := storedInfo.UserDefined[ReservedMetadataPrefixLower+TaggingTimestamp]
	localTagTimestamp := ""
	if cpSrcDstSame {
		localTagTimestamp = srcInfo.UserDefined[ReservedMetadataPrefixLower+TaggingTimestamp]
	}

	sourceMetadata := srcInfo.UserDefined
	srcInfo.UserDefined, err = getCpObjMetadataFromHeader(ctx, r, sourceMetadata, allowReplicationMetadata)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	objTags := srcInfo.UserTags
	// If x-amz-tagging-directive header is REPLACE, get passed tags.
	if replaceTags {
		objTags = r.Header.Get(xhttp.AmzObjectTagging)
		if _, err := tags.ParseObjectTags(objTags); err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
	}

	if dstOpts.ReplicationRequest {
		srcTimestamp := dstOpts.ReplicationSourceTaggingTimestamp
		if !srcTimestamp.IsZero() {
			// An empty value with a timestamp is an ordered deletion. Recheck
			// the captured state even if metadata REPLACE rebuilt the map.
			srcInfo.UserDefined[ReservedMetadataPrefixLower+TaggingTimestamp] = srcTimestamp.UTC().Format(time.RFC3339Nano)
			srcInfo.UserDefined[xhttp.AmzObjectTagging] = objTags
			reconcileStoredObjectTags(srcInfo.UserDefined, storedInfo.UserTags, storedTagTimestamp)
		} else {
			srcInfo.UserDefined[xhttp.AmzObjectTagging] = storedInfo.UserTags
			if storedTagTimestamp != "" {
				srcInfo.UserDefined[ReservedMetadataPrefixLower+TaggingTimestamp] = storedTagTimestamp
			} else {
				delete(srcInfo.UserDefined, ReservedMetadataPrefixLower+TaggingTimestamp)
			}
		}
	} else {
		// Only an in-place COPY implicitly preserves tags. REPLACE writes
		// the requested set even when its contents happen to match.
		sameVersion := cpSrcDstSame && selfCopyTargetsSameVersion(srcInfo.VersionID, dstOpts)
		if !sameVersion || replaceTags {
			var existingTags string
			if sameVersion {
				existingTags = srcInfo.UserTags
			}
			if s3Error := authorizeUploadTags(ctx, authReq, dstBucket, dstObject, existingTags, objTags); s3Error != ErrNone {
				writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
				return
			}
		}
		srcInfo.UserDefined[xhttp.AmzObjectTagging] = objTags
		srcInfo.UserDefined[ReservedMetadataPrefixLower+TaggingTimestamp] = monotonicMetadataTimestamp(UTCNow().Format(time.RFC3339Nano), localTagTimestamp)
	}
	// PutObject already authorized objTags from the source (COPY) or request
	// (REPLACE). Replication can retain different destination tags in either case.
	if finalDstTags := srcInfo.UserDefined[xhttp.AmzObjectTagging]; finalDstTags != objTags {
		if s3Error := withScopedReqObject(ctx, dstBucket, dstObject, "", func() APIErrorCode {
			return authorizeRequestWithTags(ctx, authReq, policy.PutObjectAction, "", &finalDstTags)
		}); s3Error != ErrNone {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
			return
		}
	}
	// SSE-C rotation snapshots reserved metadata before the tag decision. Its
	// later merge must not put the old timestamp back over the accepted state.
	delete(encMetadata, ReservedMetadataPrefixLower+TaggingTimestamp)

	srcInfo.UserDefined = filterReplicationStatusMetadata(srcInfo.UserDefined)
	srcInfo.UserDefined = objectlock.FilterObjectLockMetadata(srcInfo.UserDefined, true, true)
	// COPY may have preserved the source's reserved timestamps. Only the
	// addressed destination and the incoming update may order a replica.
	delete(srcInfo.UserDefined, ReservedMetadataPrefixLower+ObjectLockRetentionTimestamp)
	delete(srcInfo.UserDefined, ReservedMetadataPrefixLower+ObjectLockLegalHoldTimestamp)
	retPerms := isPutActionAllowed(ctx, getRequestAuthType(r), dstBucket, dstObject, r, policy.PutObjectRetentionAction)
	holdPerms := isPutActionAllowed(ctx, getRequestAuthType(r), dstBucket, dstObject, r, policy.PutObjectLegalHoldAction)

	// apply default bucket configuration/governance headers for dest side.
	retentionMode, retentionDate, legalHold, s3Err := checkPutObjectLockAllowed(ctx, r, dstBucket, dstObject, getObjectInfo, retPerms, holdPerms, replicaTrusted)
	if s3Err == ErrNone {
		applyReplicatedObjectLock(srcInfo.UserDefined, storedLock, replicaTrusted,
			retentionMode, retentionDate, legalHold,
			dstOpts.ReplicationSourceRetentionTimestamp, dstOpts.ReplicationSourceLegalholdTimestamp)
		if replicaTrusted && dstOpts.VersionID != "" {
			dstOpts.enableReplicaLockReconcile(ctx, r, dstBucket, dstObject)
		}

		if replicaTrusted {
			// An SSE-C key rotation snapshots every stored reserved key into
			// encMetadata above, before this decision exists, and the merge that
			// preserves the encryption headers would put the stored ordering
			// timestamps back over it. For a trusted replica the decision just
			// made is authoritative, so let the snapshot agree with it.
			for _, key := range []string{
				ReservedMetadataPrefixLower + ObjectLockRetentionTimestamp,
				ReservedMetadataPrefixLower + ObjectLockLegalHoldTimestamp,
			} {
				if value, ok := srcInfo.UserDefined[key]; ok {
					encMetadata[key] = value
				} else {
					delete(encMetadata, key)
				}
			}
		}
	}
	if s3Err != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Err), r.URL)
		return
	}
	if allowReplicationMetadata {
		srcInfo.UserDefined[ReservedMetadataPrefixLower+ReplicaStatus] = replication.Replica.String()
		srcInfo.UserDefined[ReservedMetadataPrefixLower+ReplicaTimestamp] = UTCNow().Format(time.RFC3339Nano)
		srcInfo.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Replica.String()
	}

	op := replication.ObjectReplicationType
	if srcInfo.metadataOnly {
		op = replication.MetadataReplicationType
	}
	if dsc := mustReplicate(ctx, dstBucket, dstObject, srcInfo.getMustReplicateOptions(op, dstOpts)); dsc.ReplicateAny() {
		srcInfo.UserDefined[ReservedMetadataPrefixLower+ReplicationStatus] = dsc.PendingStatus()
		srcInfo.UserDefined[ReservedMetadataPrefixLower+ReplicationTimestamp] = UTCNow().Format(time.RFC3339Nano)
	}
	// Legacy sources and server-side checksum recomputation always need new data.
	metadataOnly := srcInfo.metadataOnly && !srcInfo.Legacy && !dstOpts.WantServerSideChecksumType.IsSet()
	rewritesData := copyRewritesObjectData(metadataOnly, copySrcOpts, dstOpts)
	if rewritesData {
		// A full copy has its own data. Restore state belongs to the
		// temporary local copy of the tiered source.
		for _, key := range restoreFieldKeys {
			delete(srcInfo.UserDefined, key)
		}

		// Compression metadata must describe the bytes that are actually stored.
		if isDstCompressed {
			maps.Copy(srcInfo.UserDefined, compressMetadata)
		} else {
			delete(srcInfo.UserDefined, ReservedMetadataPrefix+"compression")
			delete(srcInfo.UserDefined, ReservedMetadataPrefix+"actual-size")
		}
	} else {
		preserveCopyTransformMetadata(srcInfo.UserDefined, sourceMetadata)
	}

	// Apply newly generated encryption metadata last so an in-place SSE-C
	// key rotation can replace the source seal.
	maps.Copy(srcInfo.UserDefined, encMetadata)

	// Ensure that metadata does not contain sensitive information
	crypto.RemoveSensitiveEntries(srcInfo.UserDefined)

	// If we see legacy source, metadataOnly we have to overwrite the content.
	if srcInfo.Legacy {
		srcInfo.metadataOnly = false
	}

	// Check if x-amz-metadata-directive or x-amz-tagging-directive was not set to REPLACE and source,
	// destination are same objects. Apply this restriction also when
	// metadataOnly is true indicating that we are not overwriting the object.
	// if encryption is enabled we do not need explicit "REPLACE" metadata to
	// be enabled as well - this is to allow for key-rotation.
	if !isDirectiveReplace(r.Header.Get(xhttp.AmzMetadataDirective)) && !replaceTags &&
		srcInfo.metadataOnly && srcOpts.VersionID == "" &&
		!crypto.Requested(r.Header) &&
		!crypto.IsSourceEncrypted(srcInfo.UserDefined) {
		// If x-amz-metadata-directive is not set to REPLACE then we need
		// to error out if source and destination are same.
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidCopyDest), r.URL)
		return
	}

	// After validating the request, use the final write plan for both the
	// lookup of overwritten tiered data and the copy itself.
	srcInfo.metadataOnly = !rewritesData

	// Other keys were checked above. For a self-copy, wait until the write
	// plan is final and the request has passed the invalid-copy check.
	if cpSrcDstSame && selfCopyNeedsQuota(srcInfo.VersionID, dstOpts, rewritesData) {
		if err := enforceBucketQuotaHard(lockCtx, dstBucket, actualSize); err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
	}

	var objInfo ObjectInfo
	var os *objSweeper
	if remoteCallRequired {
		var apiErr *APIError
		objInfo, apiErr = executeFederatedCopy(ctx, lockCtx, r, dstBucket, dstObject, srcInfo, dstOpts, objTags, actualSize, func() {
			gr.Close()
			unlockCopy()
		})
		if apiErr != nil {
			writeErrorResponse(ctx, w, *apiErr, r.URL)
			return
		}
	} else {
		os = newObjSweeper(dstBucket, dstObject).WithVersioning(dstOpts.Versioned, dstOpts.VersionSuspended)
		// Get appropriate object info to identify the remote object to delete
		if !srcInfo.metadataOnly {
			goiOpts := os.GetOpts()
			if !globalTierConfigMgr.Empty() {
				if goi, gerr := getObjectInfo(ctx, dstBucket, dstObject, goiOpts); gerr == nil {
					os.SetTransitionState(goi.TransitionedObject)
				}
			}
		}

		copyObjectFn := objectAPI.CopyObject

		// Copy source object to destination, if source and destination
		// object is same then only metadata is updated.
		objInfo, err = copyObjectFn(lockCtx, srcBucket, srcObject, dstBucket, dstObject, srcInfo, copySrcOpts, dstOpts)
		gr.Close()
		unlockCopy()
		if err != nil {
			// A failed destination condition has already written its 412.
			if isErrPreconditionFailed(err) {
				return
			}
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
	}

	origETag := objInfo.ETag
	objInfo.ETag = getDecryptedETag(r.Header, objInfo, false)
	dstHeaders := copyDestinationSSEHeaders(r.Header)
	checksums, _ := objInfo.decryptChecksums(0, dstHeaders)
	response := generateCopyObjectResponse(objInfo, checksums)
	encodedSuccessResponse := encodeResponse(response)

	if dsc := mustReplicate(ctx, dstBucket, dstObject, objInfo.getMustReplicateOptions(replication.ObjectReplicationType, dstOpts)); dsc.ReplicateAny() {
		scheduleReplication(ctx, objInfo, objectAPI, dsc, replication.ObjectReplicationType)
	}

	setPutObjHeadersWithChecksum(w, objInfo, false, checksums)
	// We must not use the http.Header().Set method here because some (broken)
	// clients expect the x-amz-copy-source-version-id header key to be literally
	// "x-amz-copy-source-version-id"- not in canonicalized form, preserve it.
	if srcOpts.VersionID != "" {
		w.Header()[strings.ToLower(xhttp.AmzCopySourceVersionID)] = []string{srcOpts.VersionID}
	}

	// Write success response.
	writeSuccessResponseXML(w, encodedSuccessResponse)

	// Notify object created event.
	sendEvent(eventArgs{
		mirrorReplay: r.Header.Get(mirrorReplayHeader) == mirrorReplayActive,
		EventName:    event.ObjectCreatedCopy,
		BucketName:   dstBucket,
		Object:       objInfo,
		ReqParams:    extractReqParams(r),
		RespElements: extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})

	if !remoteCallRequired && !globalTierConfigMgr.Empty() {
		// Schedule object for immediate transition if eligible.
		objInfo.ETag = origETag
		enqueueTransitionImmediate(objInfo, lcEventSrc_s3CopyObject)
		// Remove the transitioned object whose object version is being overwritten.
		os.Sweep()
	}
}

// A destination PUT compares one strong ETag or wildcard per condition.
// Reject repeated fields, lists and weak or malformed tags before Header.Get
// can drop a value or the SDK can repair a missing quote. As on local writes,
// a single bare ETag is also accepted.
func validFederatedCopyCondition(values []string) bool {
	if len(values) == 0 {
		return true
	}
	if len(values) != 1 {
		return false
	}
	v := values[0]
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		return !strings.ContainsAny(v[1:len(v)-1], "\" \t")
	}
	return v != "" && !strings.ContainsAny(v, "\",/ \t")
}

// executeFederatedCopy forwards a CopyObject write to a remote federated
// deployment, stripping reserved internal headers and binding the checksum and
// metadata returned by the remote instance.
func executeFederatedCopy(ctx, lockCtx context.Context, r *http.Request, dstBucket, dstObject string, srcInfo ObjectInfo, dstOpts ObjectOptions, objTags string, actualSize int64, afterPut func()) (ObjectInfo, *APIError) {
	if !validFederatedCopyCondition(r.Header.Values(xhttp.IfMatch)) ||
		!validFederatedCopyCondition(r.Header.Values(xhttp.IfNoneMatch)) {
		apiErr := errorCodes.ToAPIErr(ErrInvalidArgument)
		apiErr.Description = "Federated CopyObject accepts only one strong ETag or * per destination condition"
		return ObjectInfo{}, &apiErr
	}
	dstRecords, err := globalDNSConfig.Get(dstBucket)
	if err != nil {
		apiErr := toAPIError(ctx, err)
		return ObjectInfo{}, &apiErr
	}
	core, rerr := getRemoteInstanceClient(r, getHostFromSrv(dstRecords))
	if rerr != nil {
		apiErr := toAPIError(ctx, rerr)
		return ObjectInfo{}, &apiErr
	}
	tag, err := tags.ParseObjectTags(objTags)
	if err != nil {
		apiErr := toAPIError(ctx, err)
		return ObjectInfo{}, &apiErr
	}
	for k := range srcInfo.UserDefined {
		if stringsHasPrefixFold(k, ReservedMetadataPrefix) {
			delete(srcInfo.UserDefined, k)
		}
	}
	forwardedMeta := cloneMSS(srcInfo.UserDefined)
	legalHoldKey := strings.ToLower(xhttp.AmzObjectLockLegalHold)
	forwardedLegalHold := forwardedMeta[legalHoldKey]
	delete(forwardedMeta, legalHoldKey)
	opts := miniogo.PutObjectOptions{
		UserMetadata:         forwardedMeta,
		ServerSideEncryption: dstOpts.ServerSideEncryption,
		UserTags:             tag.ToMap(),
		LegalHold:            miniogo.LegalHoldStatus(forwardedLegalHold),
	}
	// Only the destination can check these conditions under its write lock.
	// The x-amz-copy-source-if-* conditions have already been checked here.
	if match := r.Header.Get(xhttp.IfMatch); match != "" {
		opts.SetMatchETag(match)
	}
	if noneMatch := r.Header.Get(xhttp.IfNoneMatch); noneMatch != "" {
		opts.SetMatchETagExcept(noneMatch)
	}
	wantChecksumType := dstOpts.WantServerSideChecksumType
	var checksumHeaderValue string
	switch {
	case wantChecksumType.IsSet():
		if actualSize == 0 {
			if empty := hash.NewChecksumFromData(wantChecksumType, nil); empty != nil {
				checksumHeaderValue = empty.Encoded
			}
		} else {
			opts.Checksum = federatedChecksumType(wantChecksumType)
		}
	case dstOpts.WantChecksum != nil && dstOpts.WantChecksum.Type.IsSet():
		wantChecksumType = dstOpts.WantChecksum.Type.Base()
		checksumHeaderValue = dstOpts.WantChecksum.Encoded
	}
	if checksumHeaderValue != "" {
		opts.UserMetadata[wantChecksumType.Key()] = checksumHeaderValue
	}
	writeCtx, modified := withFederatedWriteTime(lockCtx)
	remoteObjInfo, rerr := core.PutObject(writeCtx, dstBucket, dstObject, srcInfo.Reader, actualSize, "", "", opts)
	afterPut()
	if rerr != nil {
		apiErr := toAPIError(ctx, rerr)
		return ObjectInfo{}, &apiErr
	}
	objInfo := ObjectInfo{
		Bucket:      dstBucket,
		Name:        dstObject,
		Size:        actualSize,
		VersionID:   remoteObjInfo.VersionID,
		ETag:        remoteObjInfo.ETag,
		ModTime:     *modified,
		UserDefined: cloneMSS(srcInfo.UserDefined),
	}
	if wantChecksumType.IsSet() {
		cs := hash.NewChecksumWithType(wantChecksumType, federatedChecksumValue(wantChecksumType, remoteObjInfo))
		if cs == nil || cs.Type.Is(hash.ChecksumMultipart) {
			apiErr := errorCodes.ToAPIErr(ErrInternalError)
			return ObjectInfo{}, &apiErr
		}
		objInfo.Checksum = cs.AppendTo(nil, nil)
	}
	return objInfo, nil
}

// authorizeReadError authorizes a failed object read, honoring the anonymous
// NoSuchKey + s3:ListBucket rule before falling back to unread-tag authz.
func authorizeReadError(ctx context.Context, r *http.Request, action policy.Action, versionID string, readErr error) APIErrorCode {
	if getRequestAuthType(r) == authTypeAnonymous && toAPIError(ctx, readErr).Code == "NoSuchKey" &&
		authorizeBucketRequest(ctx, r, policy.ListBucketAction) == ErrNone {
		return ErrNone
	}
	return authorizeVersionedRequestWithUnreadTags(ctx, r, action, versionID, readErr)
}

func newTagProxyAuthorizer(ctx context.Context, r *http.Request, action policy.Action, versionID string) func(string, error) APIErrorCode {
	return func(existingTags string, readErr error) APIErrorCode {
		if readErr != nil && !isRemoteTaggingNotFound(readErr) {
			return authorizeVersionedRequestWithUnreadTags(ctx, r, action, versionID, readErr)
		}
		return authorizeVersionedRequestWithExistingTags(ctx, r, action, versionID, existingTags)
	}
}

// newTagWriteAuthorizer checks the tags selected under the write lock. Keep
// the requested version ID for policy evaluation, even when storage resolves
// an unqualified request to a specific version.
func newTagWriteAuthorizer(ctx context.Context, r *http.Request, action policy.Action, versionID string) EvalMetadataFn {
	return func(current *ObjectInfo, _ error) (ReplicateDecision, error) {
		if authorizeVersionedRequestWithExistingTags(ctx, r, action, versionID, current.UserTags) != ErrNone {
			return ReplicateDecision{}, errAuthentication
		}
		return ReplicateDecision{}, nil
	}
}

func parseUploadContentLength(r *http.Request, rAuthType authType) (int64, APIErrorCode, error) {
	size := r.ContentLength
	switch rAuthType {
	case authTypeStreamingSigned, authTypeStreamingSignedTrailer, authTypeStreamingUnsignedTrailer:
		if sizeStr, ok := r.Header[xhttp.AmzDecodedContentLength]; ok {
			if sizeStr[0] == "" {
				return 0, ErrMissingContentLength, nil
			}
			var err error
			size, err = strconv.ParseInt(sizeStr[0], 10, 64)
			if err != nil {
				return 0, ErrNone, err
			}
			if size < 0 {
				return 0, ErrInvalidArgument, nil
			}
		}
	}
	if size < 0 {
		return 0, ErrMissingContentLength, nil
	}
	if isMaxObjectSize(size) {
		return 0, ErrEntityTooLarge, nil
	}
	return size, ErrNone, nil
}

func authenticateUploadBody(r *http.Request, rAuthType authType) (reader io.Reader, sha256hex string, s3Err APIErrorCode) {
	reader = r.Body
	switch rAuthType {
	case authTypeStreamingSigned, authTypeStreamingSignedTrailer:
		reader, s3Err = newSignV4ChunkedReader(r, rAuthType == authTypeStreamingSignedTrailer)
	case authTypeStreamingUnsignedTrailer:
		reader, s3Err = newUnsignedV4ChunkedReader(r, true)
	case authTypeSignedV2, authTypePresignedV2:
		s3Err = isReqAuthenticatedV2(r)
	case authTypePresigned, authTypeSigned:
		if s3Err = reqSignatureV4Verify(r, globalSite.Region(), serviceS3); s3Err == ErrNone && !skipContentSha256Cksum(r) {
			sha256hex = getContentSha256Cksum(r, serviceS3)
		}
	}
	return reader, sha256hex, s3Err
}

// PutObjectHandler - PUT Object
// ----------
// This implementation of the PUT operation adds an object to a bucket.
// Notice: The S3 client can send secret keys in headers for encryption related jobs,
// the handler should ensure to remove these keys before sending them to the object layer.
// Currently these keys are:
//   - X-Amz-Server-Side-Encryption-Customer-Key
//   - X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key
func (api objectAPIHandlers) PutObjectHandler(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "PutObject")
	defer logger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	vars := mux.Vars(r)
	bucket := vars["bucket"]
	object, err := unescapePath(vars["object"])
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	// X-Amz-Copy-Source shouldn't be set for this call.
	if _, ok := r.Header[xhttp.AmzCopySource]; ok {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidCopySource), r.URL)
		return
	}

	// Validate the storage class header if present. Query values retain the
	// existing compatibility path, including its historical validation behavior.
	if sc := r.Header.Get(xhttp.AmzStorageClass); sc != "" {
		if !storageclass.IsValid(sc) {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidStorageClass), r.URL)
			return
		}
	}

	clientETag, err := etag.FromContentMD5(r.Header)
	if err != nil {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidDigest), r.URL)
		return
	}

	// if Content-Length is unknown/missing, deny the request
	rAuthType := getRequestAuthType(r)
	size, sizeS3Err, sizeErr := parseUploadContentLength(r, rAuthType)
	if sizeErr != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, sizeErr), r.URL)
		return
	}
	if sizeS3Err != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(sizeS3Err), r.URL)
		return
	}

	metadata, err := extractMetadataFromReq(ctx, r)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	if objTags := metadata[xhttp.AmzObjectTagging]; objTags != "" {
		if _, err := tags.ParseObjectTags(objTags); err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
	}

	var (
		md5hex    = clientETag.String()
		putObject = objectAPI.PutObject
	)

	// Check if put is allowed
	requestTags, hasRequestTags := metadata[xhttp.AmzObjectTagging]
	var requestTagsPtr *string
	if hasRequestTags {
		requestTagsPtr = &requestTags
	}
	if s3Err := isPutActionAllowedWithRequestTags(ctx, rAuthType, bucket, object, r, policy.PutObjectAction, requestTagsPtr); s3Err != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Err), r.URL)
		return
	}

	rd, sha256hex, s3Err := authenticateUploadBody(r, rAuthType)
	if s3Err != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Err), r.URL)
		return
	}

	ctx, r, _, replicaTrusted, trustErr := resolveWriteReplicationTrust(ctx, r, bucket, object, replicationRequestVersion(r), policy.ReplicateObjectAction, objectAPI.GetObjectInfo)
	if trustErr != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(trustErr), r.URL)
		return
	}
	if _, ok := r.Header[xhttp.MinIOSourceReplicationCheck]; ok {
		// requests to just validate replication settings and permissions are not allowed to write data
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrReplicationPermissionCheckError), r.URL)
		return
	}

	if s3Err := authorizeUploadTags(ctx, r, bucket, object, "", requestTags); s3Err != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Err), r.URL)
		return
	}

	if err := enforceBucketQuotaHard(ctx, bucket, size); err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	if replicaTrusted {
		if err = extractReplicationMetadataFromMime(ctx, textproto.MIMEHeader(r.Header), metadata); err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
		metadata[xhttp.AmzBucketReplicationStatus] = replication.Replica.String()
		metadata[ReservedMetadataPrefixLower+ReplicaStatus] = replication.Replica.String()
		metadata[ReservedMetadataPrefixLower+ReplicaTimestamp] = UTCNow().Format(time.RFC3339Nano)
		defer globalReplicationStats.Load().UpdateReplicaStat(bucket, size)
	} else {
		delete(metadata, xhttp.AmzBucketReplicationStatus)
	}

	// A validated raw SSE-C replica carries the source ciphertext and the
	// source seal. Its bytes must be stored verbatim: default encryption would
	// overwrite the SSE-C IV and compression would invalidate the ciphertext.
	rawSSECReplica := isRawSSECReplica(r.Header, replicaTrusted)
	if crypto.SSECopy.IsRequested(r.Header) {
		writeErrorResponse(ctx, w, toAPIError(ctx, errInvalidEncryptionParameters), r.URL)
		return
	}

	if !rawSSECReplica {
		// Check if bucket encryption is enabled
		sseConfig, _ := globalBucketSSEConfigSys.Get(bucket)
		sseConfig.Apply(r.Header, sse.ApplyOptions{
			AutoEncrypt: globalAutoEncryption,
		})
	}

	var reader io.Reader
	reader = rd

	var opts ObjectOptions
	opts, err = putOptsFromReq(ctx, r, bucket, object, metadata)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	if opts.ReplicationRequest && !opts.ReplicationSourceTaggingTimestamp.IsZero() {
		metadata[ReservedMetadataPrefixLower+TaggingTimestamp] = opts.ReplicationSourceTaggingTimestamp.UTC().Format(time.RFC3339Nano)
	}

	actualSize := size
	var idxCb func() []byte
	if !rawSSECReplica && isCompressible(r.Header, object) && size > minCompressibleSize {
		// Storing the compression metadata.
		metadata[ReservedMetadataPrefix+"compression"] = compressionAlgorithmV2
		metadata[ReservedMetadataPrefix+"actual-size"] = strconv.FormatInt(size, 10)

		actualReader, err := hash.NewReader(ctx, reader, size, md5hex, sha256hex, actualSize)
		if err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
		if err = actualReader.AddChecksum(r, false); err != nil {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidChecksum), r.URL)
			return
		}
		opts.WantChecksum = actualReader.Checksum()

		// Set compression metrics.
		var s2c io.ReadCloser
		wantEncryption := crypto.Requested(r.Header)
		s2c, idxCb = newS2CompressReader(actualReader, actualSize, wantEncryption)
		defer s2c.Close()

		reader = etag.Wrap(s2c, actualReader)
		size = -1   // Since compressed size is un-predictable.
		md5hex = "" // Do not try to verify the content.
		sha256hex = ""
	}

	var forceMD5 []byte
	// Optimization: If SSE-KMS and SSE-C did not request Content-Md5. Use uuid as etag. Optionally enable this also
	// for server that is started with `--no-compat`.
	if !etag.ContentMD5Requested(r.Header) && (crypto.S3KMS.IsRequested(r.Header) || crypto.SSEC.IsRequested(r.Header) || !globalServerCtxt.StrictS3Compat) {
		forceMD5 = mustGetUUIDBytes()
	}
	hashReader, err := hash.NewReaderWithOpts(ctx, reader, hash.Options{
		Size:       size,
		MD5Hex:     md5hex,
		SHA256Hex:  sha256hex,
		ActualSize: actualSize,
		DisableMD5: false,
		ForceMD5:   forceMD5,
	})
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	if size >= 0 {
		if err := hashReader.AddChecksum(r, false); err != nil {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidChecksum), r.URL)
			return
		}
		opts.WantChecksum = hashReader.Checksum()
	}

	rawReader := hashReader
	pReader := NewPutObjReader(rawReader)
	opts.IndexCB = idxCb

	if r.Header.Get(xhttp.IfMatch) != "" {
		opts.HasIfMatch = true
	}
	if opts.PreserveETag != "" ||
		r.Header.Get(xhttp.IfMatch) != "" ||
		r.Header.Get(xhttp.IfNoneMatch) != "" {
		opts.CheckPrecondFn = func(oi ObjectInfo) bool {
			// A pure raw SSE-C replica overwrite (no public precondition) fully
			// replaces the stored object, so the destination must not first
			// require the stored object to decrypt: a replica an older destination
			// bug left as compress(ciphertext) or double-encrypted has an invalid
			// decrypted length, and requiring it here blocks the retransmission
			// that repairs it. The predicate is the incoming request's restored
			// SSE-C metadata, the same one checkPreconditionsPUT uses to exempt the
			// version/ETag duplicate. A conditional request (If-Match/If-None-Match)
			// still needs the decrypted, client-visible ETag, so it keeps the check.
			ssecReplica := isReplicaTrusted(ctx) && crypto.SSEC.IsEncrypted(opts.UserDefined)
			if !ssecReplica || r.Header.Get(xhttp.IfMatch) != "" || r.Header.Get(xhttp.IfNoneMatch) != "" {
				if _, err := DecryptObjectInfo(&oi, r); err != nil {
					writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
					return true
				}
			}
			return checkPreconditionsPUT(ctx, w, r, oi, opts)
		}
	}

	retPerms := isPutActionAllowed(ctx, getRequestAuthType(r), bucket, object, r, policy.PutObjectRetentionAction)
	holdPerms := isPutActionAllowed(ctx, getRequestAuthType(r), bucket, object, r, policy.PutObjectLegalHoldAction)

	getObjectInfo := objectAPI.GetObjectInfo

	retentionMode, retentionDate, legalHold, s3Err := checkPutObjectLockAllowed(ctx, r, bucket, object, getObjectInfo, retPerms, holdPerms, isReplicaTrusted(ctx))
	if s3Err == ErrNone {
		// A trusted replica write addressing a specific version can be a full
		// retransmit over an existing version whose lock state is newer than the
		// source snapshot (issue #120). Order the incoming update against what is
		// stored so a stale value cannot overwrite it; a non-replica write (and a
		// marker-only peer write) has no stored state to order against and takes
		// the helper's ordinary-write branch.
		var storedLock objectLockState
		if isReplicaTrusted(ctx) && opts.VersionID != "" {
			var lerr error
			if storedLock, lerr = replicaStoredLock(ctx, getObjectInfo, bucket, object, opts.VersionID); lerr != nil {
				writeErrorResponse(ctx, w, toAPIError(ctx, lerr), r.URL)
				return
			}
		}
		applyReplicatedObjectLock(metadata, storedLock, isReplicaTrusted(ctx),
			retentionMode, retentionDate, legalHold,
			opts.ReplicationSourceRetentionTimestamp, opts.ReplicationSourceLegalholdTimestamp)
		// The decision above orders against the version as read here; let the
		// object layer re-run it against the version read under the write lock
		// that guards the replacement, so a newer hold or retention committed in
		// between is not rolled back, across all pools and encryption modes.
		if isReplicaTrusted(ctx) && opts.VersionID != "" {
			opts.enableReplicaLockReconcile(ctx, r, bucket, object)
		}
	}
	if s3Err != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Err), r.URL)
		return
	}
	if dsc := mustReplicate(ctx, bucket, object, getMustReplicateOptions(metadata, "", "", replication.ObjectReplicationType, opts)); dsc.ReplicateAny() {
		metadata[ReservedMetadataPrefixLower+ReplicationTimestamp] = UTCNow().Format(time.RFC3339Nano)
		metadata[ReservedMetadataPrefixLower+ReplicationStatus] = dsc.PendingStatus()
	}
	var objectEncryptionKey crypto.ObjectKey
	// rawSSECReplica also gates the branch itself, not just the default-SSE
	// header that would normally reach it: a trusted peer that sends an
	// explicit public SSE header alongside a source seal must not re-encrypt.
	if !rawSSECReplica && crypto.Requested(r.Header) {
		if crypto.SSEC.IsRequested(r.Header) && crypto.S3.IsRequested(r.Header) {
			writeErrorResponse(ctx, w, toAPIError(ctx, crypto.ErrIncompatibleEncryptionMethod), r.URL)
			return
		}

		if crypto.SSEC.IsRequested(r.Header) && crypto.S3KMS.IsRequested(r.Header) {
			writeErrorResponse(ctx, w, toAPIError(ctx, crypto.ErrIncompatibleEncryptionMethod), r.URL)
			return
		}

		reader, objectEncryptionKey, err = EncryptRequest(hashReader, r, bucket, object, metadata)
		if err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}

		wantSize := int64(-1)
		if size >= 0 {
			info := ObjectInfo{Size: size}
			wantSize = info.EncryptedSize()
		}

		// do not try to verify encrypted content
		hashReader, err = hash.NewReader(ctx, etag.Wrap(reader, hashReader), wantSize, "", "", actualSize)
		if err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
		pReader, err = pReader.WithEncryption(hashReader, &objectEncryptionKey)
		if err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
		if opts.IndexCB != nil {
			opts.IndexCB = compressionIndexEncrypter(objectEncryptionKey, opts.IndexCB)
		}
		opts.EncryptFn = metadataEncrypter(objectEncryptionKey)
	}

	// Ensure that metadata does not contain sensitive information
	crypto.RemoveSensitiveEntries(metadata)

	os := newObjSweeper(bucket, object).WithVersioning(opts.Versioned, opts.VersionSuspended)
	if !globalTierConfigMgr.Empty() {
		// Get appropriate object info to identify the remote object to delete
		goiOpts := os.GetOpts()
		if goi, gerr := getObjectInfo(ctx, bucket, object, goiOpts); gerr == nil {
			os.SetTransitionState(goi.TransitionedObject)
		}
	}

	// Create the object..
	objInfo, err := putObject(ctx, bucket, object, pReader, opts)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	cacheUploadedZIPIndex(ctx, objectAPI, r.Header, &objInfo)

	origETag := objInfo.ETag
	if kind, encrypted := crypto.IsEncrypted(objInfo.UserDefined); encrypted {
		switch kind {
		case crypto.S3:
			w.Header().Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
			objInfo.ETag, _ = DecryptETag(objectEncryptionKey, ObjectInfo{ETag: objInfo.ETag})
		case crypto.S3KMS:
			w.Header().Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionKMS)
			w.Header().Set(xhttp.AmzServerSideEncryptionKmsID, objInfo.KMSKeyID())
			if kmsCtx, ok := objInfo.UserDefined[crypto.MetaContext]; ok {
				w.Header().Set(xhttp.AmzServerSideEncryptionKmsContext, kmsCtx)
			}
			if len(objInfo.ETag) >= 32 && strings.Count(objInfo.ETag, "-") != 1 {
				objInfo.ETag = objInfo.ETag[len(objInfo.ETag)-32:]
			}
		case crypto.SSEC:
			w.Header().Set(xhttp.AmzServerSideEncryptionCustomerAlgorithm, r.Header.Get(xhttp.AmzServerSideEncryptionCustomerAlgorithm))
			w.Header().Set(xhttp.AmzServerSideEncryptionCustomerKeyMD5, r.Header.Get(xhttp.AmzServerSideEncryptionCustomerKeyMD5))

			if len(objInfo.ETag) >= 32 && strings.Count(objInfo.ETag, "-") != 1 {
				objInfo.ETag = objInfo.ETag[len(objInfo.ETag)-32:]
			}
		}
	}
	if dsc := mustReplicate(ctx, bucket, object, getMustReplicateOptions(metadata, "", "", replication.ObjectReplicationType, opts)); dsc.ReplicateAny() {
		scheduleReplication(ctx, objInfo, objectAPI, dsc, replication.ObjectReplicationType)
	}

	setPutObjHeaders(w, objInfo, false, r.Header)
	setFederatedWriteTime(w, r, objInfo.ModTime)

	// Notify object created event.
	evt := eventArgs{
		mirrorReplay: r.Header.Get(mirrorReplayHeader) == mirrorReplayActive,
		EventName:    event.ObjectCreatedPut,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    extractReqParams(r),
		RespElements: extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	}
	sendEvent(evt)
	if objInfo.NumVersions > int(scannerExcessObjectVersions.Load()) {
		evt.EventName = event.ObjectManyVersions
		sendEvent(evt)

		auditLogInternal(context.Background(), AuditLogOptions{
			Event:     "scanner:manyversions",
			APIName:   "PutObject",
			Bucket:    objInfo.Bucket,
			Object:    objInfo.Name,
			VersionID: objInfo.VersionID,
			Status:    http.StatusText(http.StatusOK),
		})
	}

	// Do not send checksums in events to avoid leaks.
	hash.TransferChecksumHeader(w, r)
	writeSuccessResponseHeadersOnly(w)

	// Remove the transitioned object whose object version is being overwritten.
	if !globalTierConfigMgr.Empty() {
		// Schedule object for immediate transition if eligible.
		objInfo.ETag = origETag
		enqueueTransitionImmediate(objInfo, lcEventSrc_s3PutObject)
		os.Sweep()
	}
}

// setSnowballEntryConditions mirrors the tag and storage class merge on the
// entry's authorization request. Tags belong to the entry, while storage
// class defaults to the archive value.
func setSnowballEntryConditions(authHeader, hdrs http.Header) error {
	authHeader.Del(xhttp.AmzObjectTagging)
	if raw := hdrs.Get(xhttp.AmzObjectTagging); raw != "" {
		if _, err := tags.ParseObjectTags(raw); err != nil {
			// Report tag encoding errors as InvalidTag too. Returning an
			// entry error lets untar honor the archive's ignore-errors option.
			return miniogo.ErrorResponse{
				Code:       "InvalidTag",
				Message:    err.Error(),
				StatusCode: http.StatusBadRequest,
			}
		}
		authHeader.Set(xhttp.AmzObjectTagging, raw)
	}
	if values := hdrs.Values(xhttp.AmzStorageClass); len(values) > 0 {
		if values[0] != "" && !storageclass.IsValid(values[0]) {
			return errInvalidStorageClass
		}
		authHeader.Set(xhttp.AmzStorageClass, values[0])
	}
	return nil
}

func extractSnowballMetadata(ctx context.Context, hdrs textproto.MIMEHeader, storageClass string, replicaTrusted bool) (map[string]string, error) {
	// Check the entry with its inherited class before adding any internal
	// fields. An explicit entry class, even an empty one, replaces the default.
	defaults := textproto.MIMEHeader{xhttp.AmzStorageClass: {storageClass}}
	meta, err := extractMetadata(ctx, defaults, hdrs)
	if err != nil {
		return nil, err
	}
	if replicaTrusted {
		if err := extractReplicationMetadataFromMime(ctx, hdrs, meta); err != nil {
			return nil, err
		}
	}
	return meta, nil
}

// PutObjectExtractHandler - PUT Object extract is an extended API
// based off from AWS Snowball feature to auto extract compressed
// stream will be extracted in the same directory it is stored in
// and the folder structures will be built out accordingly.
func (api objectAPIHandlers) PutObjectExtractHandler(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "PutObjectExtract")
	defer logger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	if crypto.S3KMS.IsRequested(r.Header) { // SSE-KMS is not supported
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrNotImplemented), r.URL)
		return
	}

	vars := mux.Vars(r)
	bucket := vars["bucket"]
	if _, err := unescapePath(vars["object"]); err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	// X-Amz-Copy-Source shouldn't be set for this call.
	if _, ok := r.Header[xhttp.AmzCopySource]; ok {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidCopySource), r.URL)
		return
	}

	sc, err := getRequestStorageClass(r)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	clientETag, err := etag.FromContentMD5(r.Header)
	if err != nil {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidDigest), r.URL)
		return
	}

	rAuthType := getRequestAuthType(r)
	size, sizeS3Err, sizeErr := parseUploadContentLength(r, rAuthType)
	if sizeErr != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, sizeErr), r.URL)
		return
	}
	if sizeS3Err != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(sizeS3Err), r.URL)
		return
	}

	var (
		md5hex    = clientETag.String()
		putObject = objectAPI.PutObject
	)

	var opts untarOptions
	opts.ignoreDirs = strings.EqualFold(r.Header.Get(xhttp.MinIOSnowballIgnoreDirs), "true")
	opts.ignoreErrs = strings.EqualFold(r.Header.Get(xhttp.MinIOSnowballIgnoreErrors), "true")
	opts.prefixAll = r.Header.Get(xhttp.MinIOSnowballPrefix)
	if opts.prefixAll != "" {
		opts.prefixAll = trimLeadingSlash(pathJoin(opts.prefixAll, slashSeparator))
	}
	// Check if put is allow for specified prefix.
	if s3Err := isPutActionAllowed(ctx, rAuthType, bucket, opts.prefixAll, r, policy.PutObjectAction); s3Err != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Err), r.URL)
		return
	}

	reader, sha256hex, s3Err := authenticateUploadBody(r, rAuthType)
	if s3Err != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Err), r.URL)
		return
	}
	hreader, err := hash.NewReader(ctx, reader, size, md5hex, sha256hex, size)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	if err = hreader.AddChecksum(r, false); err != nil {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidChecksum), r.URL)
		return
	}

	// Keep the archive size check, then budget the extracted objects against
	// the same available space. Only entries count towards bucket usage.
	limit, err := checkBucketQuotaHard(ctx, bucket, size)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	quota := bucketQuotaBudget{bucket: bucket, limit: limit}

	// Snapshot the client's original request headers for per-entry authorization
	// before applying bucket default encryption to the storage template.
	authRequestBase := r.Clone(ctx)
	authRequestBase.Trailer = nil

	// These headers apply to the whole archive, including an empty archive.
	// An invalid request must fail before any individually skippable writes.
	switch {
	case crypto.SSECopy.IsRequested(r.Header):
		err = errInvalidEncryptionParameters
	case crypto.SSEC.IsRequested(r.Header):
		_, err = ParseSSECustomerRequest(r)
	case crypto.S3.IsRequested(r.Header):
		err = crypto.S3.ParseHTTP(r.Header)
	}
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	// Check if bucket encryption is enabled
	sseConfig, _ := globalBucketSSEConfigSys.Get(bucket)
	sseConfig.Apply(r.Header, sse.ApplyOptions{
		AutoEncrypt: globalAutoEncryption,
	})
	entryRequestBase := r.Clone(ctx)
	// The streaming reader fills r.Trailer while untar writes small entries in
	// parallel. Entry authorization never consumes trailers, so keep them out
	// of the immutable request template cloned by those goroutines. Snapshot
	// after applying bucket defaults so extracted objects retain encryption.
	entryRequestBase.Trailer = nil
	rawReplica := hasReplicaStatus(r.Header)
	trustedRequestCtx := withReplicationTrust(ctx, true, rawReplica)
	trustedRequest := entryRequestBase.WithContext(trustedRequestCtx)
	cleanRequestCtx := withReplicationTrust(ctx, false, false)
	cleanRequest := cloneRequestWithoutReplicationHeaders(cleanRequestCtx, entryRequestBase)
	trustedReqParams := extractReqParams(trustedRequest)
	cleanReqParams := extractReqParams(cleanRequest)

	getObjectInfo := objectAPI.GetObjectInfo

	respElements := map[string]string{
		"requestId": w.Header().Get(xhttp.AmzRequestID),
		"nodeId":    w.Header().Get(xhttp.AmzRequestHostID),
	}
	if sc == "" {
		sc = storageclass.STANDARD
	}
	reqInfo := logger.GetReqInfo(ctx)
	if reqInfo == nil {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrAccessDenied), r.URL)
		return
	}
	reqInfo.RLock()
	tarCred := reqInfo.Cred
	tarOwner := reqInfo.Owner
	reqInfo.RUnlock()
	var tarS3Err atomic.Int32
	setTarS3Err := func(code APIErrorCode) {
		tarS3Err.CompareAndSwap(int32(ErrNone), int32(code))
	}
	ignoreEntryErrors := opts.ignoreErrs

	putObjectTar := func(reader io.Reader, info os.FileInfo, object string) error {
		size := info.Size()

		// Read PAX records once so policy and storage use the same values.
		versionID := replicationRequestVersion(authRequestBase)
		var hdrs http.Header
		if tarHdrs, ok := info.Sys().(*tar.Header); ok && len(tarHdrs.PAXRecords) > 0 {
			versionID = strings.TrimSpace(tarHdrs.PAXRecords["minio.versionId"])
			hdrs = make(http.Header)
			for key, value := range tarHdrs.PAXRecords {
				if name, ok := strings.CutPrefix(key, "minio.metadata."); ok {
					hdrs.Set(name, value)
				}
			}
		}

		entryAuthReq := authRequestBase.Clone(ctx)
		if err := setSnowballEntryConditions(entryAuthReq.Header, hdrs); err != nil {
			return err
		}

		// Use the same Object Lock values for policy and storage. Each PAX
		// field overrides its archive header only for this entry.
		entryStorageReq := entryRequestBase.Clone(ctx)
		for _, name := range []string{xhttp.AmzObjectLockMode, xhttp.AmzObjectLockRetainUntilDate, xhttp.AmzObjectLockLegalHold} {
			if values, ok := hdrs[name]; ok {
				entryAuthReq.Header[name] = values
				entryStorageReq.Header[name] = values
			}
		}
		entryS3Err := isPutActionAllowedWithCred(bucket, object, entryAuthReq, policy.PutObjectAction, nil, tarCred, tarOwner)
		if entryS3Err != ErrNone {
			setTarS3Err(entryS3Err)
			return errors.New(errorCodes.ToAPIErr(entryS3Err).Code)
		}
		entryTrusted, replicaTrusted, trustErr := evaluateReplicationTrustWithCred(entryAuthReq, bucket, object, versionID, tarCred, tarOwner, getObjectInfo)
		if trustErr != ErrNone {
			setTarS3Err(trustErr)
			return errors.New(errorCodes.ToAPIErr(trustErr).Code)
		}
		entryCtx := cleanRequestCtx
		entryReq := cloneRequestWithoutReplicationHeaders(cleanRequestCtx, entryStorageReq)
		reqParams := cleanReqParams
		if entryTrusted {
			entryCtx = trustedRequestCtx
			entryReq = entryStorageReq.WithContext(trustedRequestCtx)
			reqParams = trustedReqParams
		} else {
			stripReplicationRequestHeaders(entryAuthReq.Header)
			// setSnowballEntryConditions installed only this entry's validated tags.
			if entryAuthReq.Header.Get(xhttp.AmzObjectTagging) != "" {
				if code := isPutActionAllowedWithCred(bucket, object, entryAuthReq, policy.PutObjectTaggingAction, nil, tarCred, tarOwner); code != ErrNone {
					setTarS3Err(code)
					return errors.New(errorCodes.ToAPIErr(code).Code)
				}
			}
		}

		var entryMetadata map[string]string
		if hdrs != nil {
			if !entryTrusted {
				stripReplicationRequestHeaders(hdrs)
			}
			var err error
			entryMetadata, err = extractSnowballMetadata(entryCtx, textproto.MIMEHeader(hdrs), sc, replicaTrusted)
			if err != nil {
				return err
			}
		} else {
			hdrs = entryReq.Header
		}
		metadata := map[string]string{
			xhttp.AmzStorageClass: sc, // save same storage-class as incoming stream.
		}

		actualSize := size
		var idxCb func() []byte
		if isCompressible(entryReq.Header, object) && size > minCompressibleSize {
			// Storing the compression metadata.
			metadata[ReservedMetadataPrefix+"compression"] = compressionAlgorithmV2
			metadata[ReservedMetadataPrefix+"actual-size"] = strconv.FormatInt(size, 10)

			actualReader, err := hash.NewReader(ctx, reader, size, "", "", actualSize)
			if err != nil {
				return err
			}

			// Set compression metrics.
			wantEncryption := crypto.Requested(entryReq.Header)
			s2c, cb := newS2CompressReader(actualReader, actualSize, wantEncryption)
			defer s2c.Close()
			idxCb = cb
			reader = etag.Wrap(s2c, actualReader)
			size = -1 // Since compressed size is un-predictable.
		}

		hashReader, err := hash.NewReader(ctx, reader, size, "", "", actualSize)
		if err != nil {
			return err
		}

		rawReader := hashReader
		pReader := NewPutObjReader(rawReader)

		if replicaTrusted {
			if err := extractReplicationMetadataFromMime(entryCtx, textproto.MIMEHeader(entryReq.Header), metadata); err != nil {
				return err
			}
			metadata[xhttp.AmzBucketReplicationStatus] = replication.Replica.String()
			metadata[ReservedMetadataPrefixLower+ReplicaStatus] = replication.Replica.String()
			metadata[ReservedMetadataPrefixLower+ReplicaTimestamp] = UTCNow().Format(time.RFC3339Nano)
		}

		// Entry fields override archive defaults and replication fields.
		maps.Copy(metadata, entryMetadata)

		opts, err := putOpts(entryCtx, bucket, object, versionID, hdrs, metadata, entryTrusted)
		if err != nil {
			return err
		}

		// Modification time orders versions even when versioning is suspended.
		// Ordinary imports may keep past entry times only on unversioned keys.
		now := UTCNow()
		opts.MTime = info.ModTime()
		keepsVersions := opts.Versioned || opts.VersionSuspended
		if opts.MTime.Unix() <= 0 || (!entryTrusted && (keepsVersions || opts.MTime.After(now))) {
			opts.MTime = now
		}
		opts.IndexCB = idxCb

		// Check lock permissions on the extracted key using the same client
		// headers as the entry's PutObject check, without bucket SSE defaults.
		retPerms := isPutActionAllowedWithCred(bucket, object, entryAuthReq, policy.PutObjectRetentionAction, nil, tarCred, tarOwner)
		holdPerms := ErrNone
		if objectlock.IsObjectLockLegalHoldRequested(entryReq.Header) {
			holdPerms = isPutActionAllowedWithCred(bucket, object, entryAuthReq, policy.PutObjectLegalHoldAction, nil, tarCred, tarOwner)
		}
		retentionMode, retentionDate, legalHold, s3err := checkPutObjectLockAllowed(entryCtx, entryReq, bucket, object, getObjectInfo, retPerms, holdPerms, replicaTrusted)
		if s3err == ErrNone && retentionMode.Valid() {
			metadata[strings.ToLower(xhttp.AmzObjectLockMode)] = string(retentionMode)
			metadata[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] = amztime.ISO8601Format(retentionDate.UTC())
		}

		if s3err == ErrNone && legalHold.Status.Valid() {
			metadata[strings.ToLower(xhttp.AmzObjectLockLegalHold)] = string(legalHold.Status)
		}

		if s3err != ErrNone {
			if !ignoreEntryErrors {
				setTarS3Err(s3err)
			}
			return ObjectLocked{}
		}

		if dsc := mustReplicate(ctx, bucket, object, getMustReplicateOptions(metadata, "", "", replication.ObjectReplicationType, opts)); dsc.ReplicateAny() {
			metadata[ReservedMetadataPrefixLower+ReplicationTimestamp] = UTCNow().Format(time.RFC3339Nano)
			metadata[ReservedMetadataPrefixLower+ReplicationStatus] = dsc.PendingStatus()
		}

		var objectEncryptionKey crypto.ObjectKey
		if crypto.Requested(entryReq.Header) {
			reader, objectEncryptionKey, err = EncryptRequest(hashReader, entryReq, bucket, object, metadata)
			if err != nil {
				return err
			}

			wantSize := int64(-1)
			if size >= 0 {
				info := ObjectInfo{Size: size}
				wantSize = info.EncryptedSize()
			}

			// do not try to verify encrypted content
			hashReader, err = hash.NewReader(ctx, etag.Wrap(reader, hashReader), wantSize, "", "", actualSize)
			if err != nil {
				return err
			}

			pReader, err = pReader.WithEncryption(hashReader, &objectEncryptionKey)
			if err != nil {
				return err
			}
		}
		if opts.IndexCB != nil {
			opts.IndexCB = compressionIndexEncrypter(objectEncryptionKey, opts.IndexCB)
		}

		// Ensure that metadata does not contain sensitive information
		crypto.RemoveSensitiveEntries(metadata)

		os := newObjSweeper(bucket, object).WithVersioning(opts.Versioned, opts.VersionSuspended)
		if !globalTierConfigMgr.Empty() {
			// Get appropriate object info to identify the remote object to delete
			goiOpts := os.GetOpts()
			if goi, gerr := getObjectInfo(ctx, bucket, object, goiOpts); gerr == nil {
				os.SetTransitionState(goi.TransitionedObject)
			}
		}

		if err := quota.reserve(actualSize); err != nil {
			return err
		}
		objInfo, err := putObject(ctx, bucket, object, pReader, opts)
		if err != nil {
			quota.release(actualSize)
			return err
		}

		origETag := objInfo.ETag
		objInfo.ETag = getDecryptedETag(entryReq.Header, objInfo, false)

		if dsc := mustReplicate(ctx, bucket, object, getMustReplicateOptions(metadata, "", "", replication.ObjectReplicationType, opts)); dsc.ReplicateAny() {
			scheduleReplication(ctx, objInfo, objectAPI, dsc, replication.ObjectReplicationType)
		}

		// Notify object created event.
		evt := eventArgs{
			EventName:    event.ObjectCreatedPut,
			BucketName:   bucket,
			Object:       objInfo,
			ReqParams:    reqParams,
			RespElements: respElements,
			UserAgent:    entryReq.UserAgent(),
			Host:         handlers.GetSourceIP(entryReq),
		}
		sendEvent(evt)

		// Remove the transitioned object whose object version is being overwritten.
		if !globalTierConfigMgr.Empty() {
			objInfo.ETag = origETag
			// Schedule object for immediate transition if eligible.
			enqueueTransitionImmediate(objInfo, lcEventSrc_s3PutObject)
			os.Sweep()
		}

		return nil
	}

	// A digest in the request headers covers the entire upload. Verify it
	// before untar can publish the first entry. Chunked uploads with only
	// a trailing checksum can still stream directly into untar.
	body := &snowballBody{src: hreader}
	var archive io.Reader = body
	checksum := hreader.ContentCRCType()
	if size > 0 && (md5hex != "" || sha256hex != "" || (checksum.IsSet() && !checksum.Trailing())) {
		staged, err := body.stage(ctx, objectAPI)
		if err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
		defer staged.Close()
		archive = staged
	}

	err = untar(ctx, archive, putObjectTar, opts)
	// The tar end marker can precede padding, the last chunk and trailers.
	// Finish the upload before returning its ETag and checksum. Preserve
	// the original body error even if a decoder buffered or wrapped it.
	if body.err != nil && body.err != io.EOF {
		err = body.err
	} else if err == nil && body.err == nil {
		_, err = io.Copy(io.Discard, body)
	}
	if code := APIErrorCode(tarS3Err.Load()); code != ErrNone {
		s3Err = code
		if err == nil {
			err = errors.New(errorCodes.ToAPIErr(code).Code)
		}
	}
	if err != nil {
		apiErr := errorCodes.ToAPIErr(s3Err)
		// If not set, convert or use BadRequest
		if s3Err == ErrNone {
			apiErr = toAPIError(ctx, err)
			if apiErr.Code == "InternalError" {
				// Convert generic internal errors to bad requests.
				apiErr = APIError{
					Code:           "BadRequest",
					Description:    err.Error(),
					HTTPStatusCode: http.StatusBadRequest,
				}
			}
		}
		writeErrorResponse(ctx, w, apiErr, r.URL)
		return
	}

	w.Header()[xhttp.ETag] = []string{`"` + hex.EncodeToString(hreader.MD5Current()) + `"`}
	hash.TransferChecksumHeader(w, r)
	writeSuccessResponseHeadersOnly(w)
}

// Delete objectAPIHandlers

// DeleteObjectHandler - delete an object
func (api objectAPIHandlers) DeleteObjectHandler(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "DeleteObject")

	defer logger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))

	vars := mux.Vars(r)
	bucket := vars["bucket"]
	object, err := unescapePath(vars["object"])
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	reqInfo := logger.GetReqInfo(ctx)
	if reqInfo == nil {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrAccessDenied), r.URL)
		return
	}
	reqInfo.BucketName = bucket
	reqInfo.ObjectName = object
	if s3Error := authenticateRequest(ctx, r, policy.DeleteObjectAction); s3Error != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
		return
	}
	requestVersionID := reqInfo.VersionID
	ctx, r, trustedReplication, replica, trustErr := resolveWriteReplicationTrust(ctx, r, bucket, object, requestVersionID, policy.ReplicateDeleteAction, objectAPI.GetObjectInfo)
	if trustErr != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(trustErr), r.URL)
		return
	}
	var s3Error APIErrorCode
	if trustedReplication {
		s3Error = authorizeReplicationDelete(ctx, r)
	} else {
		s3Error = authorizeRequest(ctx, r, deleteObjectAction(requestVersionID))
	}
	if s3Error != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
		return
	}
	forceDelete, _ := strconv.ParseBool(r.Header.Get(xhttp.MinIOForceDelete))
	if forceDelete {
		// A prefix delete covers multiple keys and versions. Require the same
		// bucket permissions as a forced DeleteBucket in addition to the object grant.
		for _, action := range []policy.Action{policy.DeleteBucketAction, policy.ForceDeleteBucketAction} {
			if code := authorizeBucketRequest(ctx, r, action); code != ErrNone {
				writeErrorResponse(ctx, w, errorCodes.ToAPIErr(code), r.URL)
				return
			}
		}
	}
	if _, ok := r.Header[xhttp.MinIOSourceReplicationCheck]; ok {
		// requests to just validate replication settings and permissions are not allowed to delete data
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrReplicationPermissionCheckError), r.URL)
		return
	}

	if globalDNSConfig != nil {
		_, err := globalDNSConfig.Get(bucket)
		if err != nil && err != dns.ErrNotImplemented {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
	}

	// Check before delOpts reads bucket versioning: unavailable bucket metadata
	// must fail the request before a force-delete can reach the object layer.
	if forceDelete {
		rcfg, err := globalBucketObjectLockSys.Get(bucket)
		if err != nil {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
		if rcfg.LockEnabled {
			apiErr := toAPIError(ctx, errInvalidArgument)
			apiErr.Description = "force-delete is forbidden on Object Locking enabled buckets"
			writeErrorResponse(ctx, w, apiErr, r.URL)
			return
		}
	}

	opts, err := delOpts(ctx, r, bucket, object)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	// If-Match conditional delete (see AWS S3 conditional deletes). Delete the
	// object only if its current ETag matches the client-supplied value,
	// otherwise the request is refused with 412 Precondition Failed and the
	// object is left intact. The precondition is evaluated in
	// erasureServerPools.DeleteObject, against the version that will actually be
	// removed, while the delete lock is held, so the object cannot change
	// between the ETag check and the delete.
	if ifMatch := r.Header.Get(xhttp.IfMatch); ifMatch != "" {
		opts.HasIfMatch = true
		opts.CheckPrecondFn = func(oi ObjectInfo) bool {
			return deleteIfMatchPreconditionFailed(r.Header, ifMatch, oi)
		}
	}

	os := newObjSweeper(bucket, object).WithVersion(opts.VersionID).WithVersioning(opts.Versioned, opts.VersionSuspended)

	opts.SetEvalMetadataFn(func(oi *ObjectInfo, gerr error) (dsc ReplicateDecision, err error) {
		// Recheck the tags under the delete lock before accepting the replica.
		if trustedReplication {
			if err := recheckReplicationPermission(ctx, r, policy.ReplicateDeleteAction, bucket, object, requestVersionID, *oi, gerr); err != nil {
				return dsc, err
			}
		}
		if replica { // no need to check replication on receiver
			return dsc, nil
		}
		dsc = checkReplicateDelete(ctx, bucket, ObjectToDelete{
			ObjectV: ObjectV{
				ObjectName: object,
				VersionID:  opts.VersionID,
			},
		}, *oi, opts, gerr)
		// Mutations of objects on versioning suspended buckets
		// affect its null version. Through opts below we select
		// the null version's remote object to delete if
		// transitioned.
		if gerr == nil {
			os.SetTransitionState(oi.TransitionedObject)
		}
		return dsc, nil
	})

	_, rcfg, err := checkBucketDeleteMetadata(bucket)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	vID := opts.VersionID
	if replica {
		opts.SetReplicaStatus(replication.Replica)
		if opts.DeleteMarker && opts.VersionPurgeStatus().Empty() {
			// opts.VersionID names the delete marker to replicate, not yet
			// present here. It must not replace a stored version this site
			// protects; a replicated purge keeps the retention check below.
			vID = ""
			opts.RefuseLockedOverwrite = true
		}
	}
	checkUnaddressedLock := vID == "" && !opts.Versioned && !opts.DeleteMarker && rcfg.LockEnabled
	if checkUnaddressedLock {
		opts.RefuseLockedOverwrite = true
	}
	opts.SetEvalRetentionBypassFn(func(goi ObjectInfo, gerr error) (err error) {
		if vID != "" || checkUnaddressedLock || (vID == "" && !opts.Versioned && !opts.DeleteMarker && gerr == nil) {
			checkVID := vID
			if checkVID == "" {
				checkVID = nullVersionID
			}
			err := enforceRetentionBypassForDelete(ctx, r, bucket, ObjectToDelete{
				ObjectV: ObjectV{
					ObjectName: object,
					VersionID:  checkVID,
				},
			}, goi, gerr)
			if err != nil && !isErrObjectNotFound(err) {
				return err
			}
		}
		return nil
	})

	deleteObject := objectAPI.DeleteObject

	// http://docs.aws.amazon.com/AmazonS3/latest/API/RESTObjectDELETE.html
	objInfo, err := deleteObject(ctx, bucket, object, opts)
	if err != nil {
		if _, ok := err.(BucketNotFound); ok {
			// When bucket doesn't exist specially handle it.
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
		if isErrObjectNotFound(err) || isErrVersionNotFound(err) {
			if opts.HasIfMatch {
				// delOpts selects the null version internally for directories.
				// Only an explicit version selector should surface NoSuchVersion.
				if isErrVersionNotFound(err) && isDirObject(object) && !r.URL.Query().Has(xhttp.VersionID) {
					err = ObjectNotFound{Bucket: bucket, Object: object}
				}
				writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
				return
			}
			// Send an event when the object is not found
			objInfo.Name = object
			objInfo.VersionID = opts.VersionID
			sendEvent(eventArgs{
				EventName:    event.ObjectRemovedNoOP,
				BucketName:   bucket,
				Object:       objInfo,
				ReqParams:    extractReqParams(r),
				RespElements: extractRespElements(w),
				UserAgent:    r.UserAgent(),
				Host:         handlers.GetSourceIP(r),
			})
			writeSuccessNoContent(w)
			return
		}
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	if objInfo.Name == "" {
		writeSuccessNoContent(w)
		return
	}

	setPutObjHeaders(w, objInfo, true, r.Header)
	writeSuccessNoContent(w)

	eventName := event.ObjectRemovedDelete
	if objInfo.DeleteMarker {
		eventName = event.ObjectRemovedDeleteMarkerCreated
	}

	// Notify object deleted event.
	sendEvent(eventArgs{
		mirrorReplay: r.Header.Get(mirrorReplayHeader) == mirrorReplayActive,
		EventName:    eventName,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    extractReqParams(r),
		RespElements: extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})

	// A reused marker can still be pending from an earlier DELETE.
	// Only schedule work selected by this request.
	if objInfo.replicationDecision != "" && (objInfo.ReplicationStatus == replication.Pending ||
		objInfo.VersionPurgeStatus.Pending()) {
		dmVersionID := ""
		versionID := ""
		if objInfo.DeleteMarker && objInfo.VersionPurgeStatus.Empty() {
			dmVersionID = objInfo.VersionID
		} else {
			versionID = objInfo.VersionID
		}
		dobj := DeletedObjectReplicationInfo{
			DeletedObject: DeletedObject{
				ObjectName:            object,
				VersionID:             versionID,
				DeleteMarkerVersionID: dmVersionID,
				DeleteMarkerMTime:     DeleteMarkerMTime{objInfo.ModTime},
				DeleteMarker:          objInfo.DeleteMarker,
				ReplicationState:      objInfo.ReplicationState(),
			},
			Bucket:    bucket,
			EventType: ReplicateIncomingDelete,
		}
		scheduleReplicationDelete(ctx, dobj, objectAPI)
	}

	// Remove the transitioned object whose object version is being overwritten.
	if !globalTierConfigMgr.Empty() {
		os.Sweep()
	}
}

// setLegalHoldCondition replaces both policy key spellings with one value
// under the canonical key used by getConditionValues for Object Lock.
func setLegalHoldCondition(conditions map[string][]string, status string) {
	key := strings.TrimPrefix(xhttp.AmzObjectLockLegalHold, "X-Amz-")
	delete(conditions, strings.ToLower(key))
	conditions[key] = []string{status}
}

// PutObjectLegalHoldHandler - set legal hold configuration to object,
func (api objectAPIHandlers) PutObjectLegalHoldHandler(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "PutObjectLegalHold")

	defer logger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))

	vars := mux.Vars(r)
	bucket := vars["bucket"]
	object, err := unescapePath(vars["object"])
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	if s3Err := authenticateRequest(ctx, r, policy.PutObjectLegalHoldAction); s3Err != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Err), r.URL)
		return
	}

	// Limit buffering for signed digests before the checksum wrapper is
	// installed. The XML parser applies its read limit to all requests.
	setVerifiedBodyLimit(r, objectlock.MaxObjectLockConfigSize)
	if !validateLengthAndChecksum(r) {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrMissingContentMD5), r.URL)
		return
	}

	legalHold, err := objectlock.ParseObjectLegalHold(r.Body)
	if err != nil {
		apiErr := errorCodes.ToAPIErr(ErrMalformedXML)
		apiErr.Description = err.Error()
		writeErrorResponse(ctx, w, apiErr, r.URL)
		return
	}

	// Evaluate IAM and bucket policies with the same status we store.
	status := string(legalHold.Status)
	reqInfo := logger.GetReqInfo(ctx)
	conditions := getConditionValues(r, "", reqInfo.Cred)
	setLegalHoldCondition(conditions, status)
	if s3Err := isPutActionAllowedWithConditions(bucket, object, policy.PutObjectLegalHoldAction, conditions, reqInfo.Cred, reqInfo.Owner); s3Err != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Err), r.URL)
		return
	}

	if _, err := objectAPI.GetBucketInfo(ctx, bucket, BucketOptions{}); err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	if rcfg, _ := globalBucketObjectLockSys.Get(bucket); !rcfg.LockEnabled {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidBucketObjectLockConfiguration), r.URL)
		return
	}

	opts, err := getOpts(ctx, r, bucket, object)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	popts := ObjectOptions{
		MTime:     opts.MTime,
		VersionID: opts.VersionID,
		EvalMetadataFn: func(oi *ObjectInfo, gerr error) (ReplicateDecision, error) {
			oi.UserDefined[strings.ToLower(xhttp.AmzObjectLockLegalHold)] = status
			oi.UserDefined[ReservedMetadataPrefixLower+ObjectLockLegalHoldTimestamp] = monotonicMetadataTimestamp(UTCNow().Format(time.RFC3339Nano), oi.UserDefined[ReservedMetadataPrefixLower+ObjectLockLegalHoldTimestamp])

			dsc := mustReplicate(ctx, bucket, object, oi.getMustReplicateOptions(replication.MetadataReplicationType, opts))
			if dsc.ReplicateAny() {
				oi.UserDefined[ReservedMetadataPrefixLower+ReplicationTimestamp] = UTCNow().Format(time.RFC3339Nano)
				oi.UserDefined[ReservedMetadataPrefixLower+ReplicationStatus] = dsc.PendingStatus()
			}
			return dsc, nil
		},
	}

	objInfo, err := objectAPI.PutObjectMetadata(ctx, bucket, object, popts)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	dsc := mustReplicate(ctx, bucket, object, objInfo.getMustReplicateOptions(replication.MetadataReplicationType, opts))
	if dsc.ReplicateAny() {
		scheduleReplication(ctx, objInfo, objectAPI, dsc, replication.MetadataReplicationType)
	}

	writeSuccessResponseHeadersOnly(w)

	// Notify object event.
	sendEvent(eventArgs{
		EventName:    event.ObjectCreatedPutLegalHold,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    extractReqParams(r),
		RespElements: extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

// GetObjectLegalHoldHandler - get legal hold configuration to object,
func (api objectAPIHandlers) GetObjectLegalHoldHandler(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "GetObjectLegalHold")

	defer logger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))

	vars := mux.Vars(r)
	bucket := vars["bucket"]
	object, err := unescapePath(vars["object"])
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}
	if s3Error := checkRequestAuthType(ctx, r, policy.GetObjectLegalHoldAction, bucket, object); s3Error != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
		return
	}

	getObjectInfo := objectAPI.GetObjectInfo

	if rcfg, _ := globalBucketObjectLockSys.Get(bucket); !rcfg.LockEnabled {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidBucketObjectLockConfiguration), r.URL)
		return
	}

	opts, err := getOpts(ctx, r, bucket, object)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	objInfo, err := getObjectInfo(ctx, bucket, object, opts)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	legalHold := objectlock.GetObjectLegalHoldMeta(objInfo.UserDefined)
	if legalHold.IsEmpty() {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrNoSuchObjectLockConfiguration), r.URL)
		return
	}

	writeSuccessResponseXML(w, encodeResponse(legalHold))
	// Notify object legal hold accessed via a GET request.
	sendEvent(eventArgs{
		EventName:    event.ObjectAccessedGetLegalHold,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    extractReqParams(r),
		RespElements: extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

// PutObjectRetentionHandler - set object hold configuration to object,
func (api objectAPIHandlers) PutObjectRetentionHandler(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "PutObjectRetention")

	defer logger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))

	vars := mux.Vars(r)
	bucket := vars["bucket"]
	object, err := unescapePath(vars["object"])
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	if s3Error := authenticateRequest(ctx, r, policy.PutObjectRetentionAction); s3Error != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
		return
	}

	if !validateLengthAndChecksum(r) {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrMissingContentMD5), r.URL)
		return
	}

	objRetention, err := objectlock.ParseObjectRetention(r.Body)
	if err != nil {
		apiErr := errorCodes.ToAPIErr(ErrMalformedXML)
		apiErr.Description = err.Error()
		writeErrorResponse(ctx, w, apiErr, r.URL)
		return
	}

	reqInfo := logger.GetReqInfo(ctx)
	reqInfo.SetTags("retention", objRetention.String())

	// Check permissions to perform this object retention operation. The
	// object-lock condition keys come from the request body, so this is
	// decided before any bucket or object state is read.
	if !isRetentionActionAllowed(policy.PutObjectRetentionAction, bucket, object, objRetention, r, reqInfo.Cred, reqInfo.Owner) {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrAccessDenied), r.URL)
		return
	}

	if _, err := objectAPI.GetBucketInfo(ctx, bucket, BucketOptions{}); err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	if rcfg, _ := globalBucketObjectLockSys.Get(bucket); !rcfg.LockEnabled {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidBucketObjectLockConfiguration), r.URL)
		return
	}

	opts, err := getOpts(ctx, r, bucket, object)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	popts := ObjectOptions{
		MTime:     opts.MTime,
		VersionID: opts.VersionID,
		EvalMetadataFn: func(oi *ObjectInfo, gerr error) (dsc ReplicateDecision, err error) {
			if err := enforceRetentionBypassForPut(ctx, r, *oi, objRetention, reqInfo.Cred, reqInfo.Owner); err != nil {
				return dsc, err
			}
			if objRetention.Mode.Valid() {
				oi.UserDefined[strings.ToLower(xhttp.AmzObjectLockMode)] = string(objRetention.Mode)
				oi.UserDefined[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] = amztime.ISO8601Format(objRetention.RetainUntilDate.UTC())
			} else {
				oi.UserDefined[strings.ToLower(xhttp.AmzObjectLockMode)] = ""
				oi.UserDefined[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] = ""
			}
			oi.UserDefined[ReservedMetadataPrefixLower+ObjectLockRetentionTimestamp] = monotonicMetadataTimestamp(UTCNow().Format(time.RFC3339Nano), oi.UserDefined[ReservedMetadataPrefixLower+ObjectLockRetentionTimestamp])
			dsc = mustReplicate(ctx, bucket, object, oi.getMustReplicateOptions(replication.MetadataReplicationType, opts))
			if dsc.ReplicateAny() {
				oi.UserDefined[ReservedMetadataPrefixLower+ReplicationTimestamp] = UTCNow().Format(time.RFC3339Nano)
				oi.UserDefined[ReservedMetadataPrefixLower+ReplicationStatus] = dsc.PendingStatus()
			}
			return dsc, nil
		},
	}

	objInfo, err := objectAPI.PutObjectMetadata(ctx, bucket, object, popts)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	dsc := mustReplicate(ctx, bucket, object, objInfo.getMustReplicateOptions(replication.MetadataReplicationType, opts))
	if dsc.ReplicateAny() {
		scheduleReplication(ctx, objInfo, objectAPI, dsc, replication.MetadataReplicationType)
	}

	writeSuccessResponseHeadersOnly(w)

	// Notify object  event.
	sendEvent(eventArgs{
		EventName:    event.ObjectCreatedPutRetention,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    extractReqParams(r),
		RespElements: extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

// GetObjectRetentionHandler - get object retention configuration of object,
func (api objectAPIHandlers) GetObjectRetentionHandler(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "GetObjectRetention")
	defer logger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))

	vars := mux.Vars(r)
	bucket := vars["bucket"]
	object, err := unescapePath(vars["object"])
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}
	if s3Error := checkRequestAuthType(ctx, r, policy.GetObjectRetentionAction, bucket, object); s3Error != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
		return
	}

	getObjectInfo := objectAPI.GetObjectInfo

	if rcfg, _ := globalBucketObjectLockSys.Get(bucket); !rcfg.LockEnabled {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidBucketObjectLockConfiguration), r.URL)
		return
	}

	opts, err := getOpts(ctx, r, bucket, object)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	objInfo, err := getObjectInfo(ctx, bucket, object, opts)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	retention := objectlock.GetObjectRetentionMeta(objInfo.UserDefined)
	if !retention.Mode.Valid() {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrNoSuchObjectLockConfiguration), r.URL)
		return
	}

	writeSuccessResponseXML(w, encodeResponse(retention))
	// Notify object retention accessed via a GET request.
	sendEvent(eventArgs{
		EventName:    event.ObjectAccessedGetRetention,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    extractReqParams(r),
		RespElements: extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

// ObjectTagSet key value tags
type ObjectTagSet struct {
	Tags []tags.Tag `xml:"Tag"`
}

type objectTagging struct {
	XMLName xml.Name      `xml:"Tagging"`
	TagSet  *ObjectTagSet `xml:"TagSet"`
}

// GetObjectTaggingHandler - GET object tagging
func (api objectAPIHandlers) GetObjectTaggingHandler(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "GetObjectTagging")
	defer logger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))

	vars := mux.Vars(r)
	bucket := vars["bucket"]
	object, err := unescapePath(vars["object"])
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	objAPI := api.ObjectAPI()
	if objAPI == nil {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	logger.GetReqInfo(ctx).BucketName = bucket
	logger.GetReqInfo(ctx).ObjectName = object
	if s3Error := authenticateRequest(ctx, r, policy.GetObjectTaggingAction); s3Error != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
		return
	}

	opts, err := getOpts(ctx, r, bucket, object)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	ot, err := objAPI.GetObjectTags(ctx, bucket, object, opts)
	if err != nil {
		// if object/version is not found locally, but exists on peer site - proxy
		// the tagging request to peer site. The response to client will
		// return tags from peer site.
		if isErrObjectNotFound(err) || isErrVersionNotFound(err) {
			proxytgts := getProxyTargets(ctx, bucket, object, opts)
			if !proxytgts.Empty() {
				if s3Error := authorizeVersionedRequestWithPotentialTags(ctx, r, policy.GetObjectTaggingAction, opts.VersionID); s3Error != ErrNone {
					writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
					return
				}
				globalReplicationStats.Load().incProxy(bucket, getObjectTaggingAPI, false)
				// proxy to replication target if site replication is in place.
				tags, gerr, s3Error := proxyGetTaggingToRepTarget(ctx, bucket, object, opts, proxytgts,
					newTagProxyAuthorizer(ctx, r, policy.GetObjectTaggingAction, opts.VersionID))
				if s3Error != ErrNone {
					writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
					return
				}
				if gerr.Err != nil || tags == nil {
					globalReplicationStats.Load().incProxy(bucket, getObjectTaggingAPI, true)
					writeErrorResponse(ctx, w, toAPIError(ctx, gerr.Err), r.URL)
					return
				} // overlay tags from peer site.
				ot = tags
				w.Header()[xhttp.MinIOTaggingProxied] = []string{"true"} // indicate that the request was proxied.
			} else {
				if s3Error := authorizeVersionedRequestWithExistingTags(ctx, r, policy.GetObjectTaggingAction, opts.VersionID, ""); s3Error != ErrNone {
					writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
					return
				}
				writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
				return
			}
		} else {
			if s3Error := authorizeVersionedRequestWithUnreadTags(ctx, r, policy.GetObjectTaggingAction, opts.VersionID, err); s3Error != ErrNone {
				writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
				return
			}
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
	}

	if s3Error := authorizeVersionedRequestWithExistingTags(ctx, r, policy.GetObjectTaggingAction, opts.VersionID, ot.String()); s3Error != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
		return
	}

	if opts.VersionID != "" && opts.VersionID != nullVersionID {
		w.Header()[xhttp.AmzVersionID] = []string{opts.VersionID}
	}

	otags := &objectTagging{
		TagSet: &ObjectTagSet{},
	}

	var list []tags.Tag
	for k, v := range ot.ToMap() {
		list = append(list, tags.Tag{
			Key:   k,
			Value: v,
		})
	}
	// Always return in sorted order for tags.
	sort.Slice(list, func(i, j int) bool {
		return list[i].Key < list[j].Key
	})
	otags.TagSet.Tags = list

	writeSuccessResponseXML(w, encodeResponse(otags))
}

func isRemoteTaggingNotFound(err error) bool {
	if err == nil {
		return false
	}
	switch miniogo.ToErrorResponse(err).Code {
	case "NoSuchKey", "NoSuchVersion":
		return true
	default:
		return false
	}
}

// PutObjectTaggingHandler - PUT object tagging
func (api objectAPIHandlers) PutObjectTaggingHandler(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "PutObjectTagging")
	defer logger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))

	vars := mux.Vars(r)
	bucket := vars["bucket"]
	object, err := unescapePath(vars["object"])
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	objAPI := api.ObjectAPI()
	if objAPI == nil {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	logger.GetReqInfo(ctx).BucketName = bucket
	logger.GetReqInfo(ctx).ObjectName = object
	if s3Error := authenticateRequest(ctx, r, policy.PutObjectTaggingAction); s3Error != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
		return
	}

	// Tags XML will not be bigger than 1MiB in size, fail if its bigger.
	tags, err := tags.ParseObjectXML(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	tagsStr := tags.String()

	// Set this such that authorization policies can be applied on the object
	// tags. This is derived from the request body, so it must be injected only
	// after signature verification: the SigV4 verifier now rejects unsigned
	// x-amz-* request headers, and this synthesized header is never signed.
	r.Header.Set(xhttp.AmzObjectTagging, tagsStr)

	opts, err := getOpts(ctx, r, bucket, object)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	objInfo, err := objAPI.GetObjectInfo(ctx, bucket, object, opts)
	if err != nil {
		// if object is not found locally, but exists on peer site - proxy
		// the tagging request to peer site. The response to client will
		// be 200 with extra header indicating that the request was proxied.
		if isErrObjectNotFound(err) || isErrVersionNotFound(err) {
			proxytgts := getProxyTargets(ctx, bucket, object, opts)
			if !proxytgts.Empty() {
				if s3Error := authorizeVersionedRequestWithPotentialTags(ctx, r, policy.PutObjectTaggingAction, opts.VersionID); s3Error != ErrNone {
					writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
					return
				}
				perr, s3Error := proxyTaggingToRepTarget(ctx, bucket, object, tags, opts, proxytgts, func(existingTags string, readErr error) APIErrorCode {
					if readErr != nil && !isRemoteTaggingNotFound(readErr) {
						return authorizeVersionedRequestWithUnreadTags(ctx, r, policy.PutObjectTaggingAction, opts.VersionID, readErr)
					}
					return authorizeVersionedRequestWithExistingTags(ctx, r, policy.PutObjectTaggingAction, opts.VersionID, existingTags)
				})
				if s3Error != ErrNone {
					writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
					return
				}
				globalReplicationStats.Load().incProxy(bucket, putObjectTaggingAPI, false)
				if perr.Err != nil {
					globalReplicationStats.Load().incProxy(bucket, putObjectTaggingAPI, true)
					writeErrorResponse(ctx, w, toAPIError(ctx, perr.Err), r.URL)
					return
				}
				w.Header()[xhttp.MinIOTaggingProxied] = []string{"true"}
				writeSuccessResponseHeadersOnly(w)
				// when tagging is proxied, the object version is not available to return
				// as header in the response, or ObjectInfo in the notification event.
				sendEvent(eventArgs{
					EventName:    event.ObjectCreatedPutTagging,
					BucketName:   bucket,
					ReqParams:    extractReqParams(r),
					RespElements: extractRespElements(w),
					UserAgent:    r.UserAgent(),
					Host:         handlers.GetSourceIP(r),
				})
				return
			}
		}
		// A local read failure must never be turned into a write grant. A
		// server error may still be disclosed to an otherwise authorized
		// caller for retry, while a missing object is evaluated as untagged.
		var s3Error APIErrorCode
		if isErrObjectNotFound(err) || isErrVersionNotFound(err) {
			s3Error = authorizeVersionedRequestWithExistingTags(ctx, r, policy.PutObjectTaggingAction, opts.VersionID, "")
		} else {
			s3Error = authorizeVersionedRequestWithUnreadTags(ctx, r, policy.PutObjectTaggingAction, opts.VersionID, err)
		}
		if s3Error != ErrNone {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
			return
		}
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	if s3Error := authorizeVersionedRequestWithExistingTags(ctx, r, policy.PutObjectTaggingAction, opts.VersionID, objInfo.UserTags); s3Error != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
		return
	}

	dsc := mustReplicate(ctx, bucket, object, getMustReplicateOptions(objInfo.UserDefined, tagsStr, objInfo.ReplicationStatus, replication.MetadataReplicationType, opts))
	stamp := UTCNow().Format(time.RFC3339Nano)
	opts.UserDefined = map[string]string{ReservedMetadataPrefixLower + TaggingTimestamp: stamp}
	if dsc.ReplicateAny() {
		opts.UserDefined[ReservedMetadataPrefixLower+ReplicationTimestamp] = stamp
		opts.UserDefined[ReservedMetadataPrefixLower+ReplicationStatus] = dsc.PendingStatus()
	}

	opts.EvalMetadataFn = newTagWriteAuthorizer(ctx, r, policy.PutObjectTaggingAction, opts.VersionID)
	objInfo, err = objAPI.PutObjectTags(ctx, bucket, object, tagsStr, opts)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	if dsc.ReplicateAny() {
		scheduleReplication(ctx, objInfo, objAPI, dsc, replication.MetadataReplicationType)
	}

	if objInfo.VersionID != "" && objInfo.VersionID != nullVersionID {
		w.Header()[xhttp.AmzVersionID] = []string{objInfo.VersionID}
	}

	writeSuccessResponseHeadersOnly(w)

	sendEvent(eventArgs{
		EventName:    event.ObjectCreatedPutTagging,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    extractReqParams(r),
		RespElements: extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

// DeleteObjectTaggingHandler - DELETE object tagging
func (api objectAPIHandlers) DeleteObjectTaggingHandler(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "DeleteObjectTagging")
	defer logger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))

	objAPI := api.ObjectAPI()
	if objAPI == nil {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	vars := mux.Vars(r)
	bucket := vars["bucket"]
	object, err := unescapePath(vars["object"])
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	logger.GetReqInfo(ctx).BucketName = bucket
	logger.GetReqInfo(ctx).ObjectName = object
	if s3Error := authenticateRequest(ctx, r, policy.DeleteObjectTaggingAction); s3Error != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
		return
	}

	opts, err := getOpts(ctx, r, bucket, object)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	oi, err := objAPI.GetObjectInfo(ctx, bucket, object, opts)
	if err != nil {
		// if object is not found locally, but exists on peer site - proxy
		// the tagging request to peer site. The response to client will
		// be 200 OK with extra header indicating that the request was proxied.
		if isErrObjectNotFound(err) || isErrVersionNotFound(err) {
			proxytgts := getProxyTargets(ctx, bucket, object, opts)
			if !proxytgts.Empty() {
				if s3Error := authorizeVersionedRequestWithPotentialTags(ctx, r, policy.DeleteObjectTaggingAction, opts.VersionID); s3Error != ErrNone {
					writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
					return
				}
				perr, s3Error := proxyTaggingToRepTarget(ctx, bucket, object, nil, opts, proxytgts,
					newTagProxyAuthorizer(ctx, r, policy.DeleteObjectTaggingAction, opts.VersionID))
				if s3Error != ErrNone {
					writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
					return
				}
				globalReplicationStats.Load().incProxy(bucket, removeObjectTaggingAPI, false)
				if perr.Err != nil {
					globalReplicationStats.Load().incProxy(bucket, removeObjectTaggingAPI, true)
					writeErrorResponse(ctx, w, toAPIError(ctx, perr.Err), r.URL)
					return
				}
				// when delete tagging is proxied, the object version/tags are not available to return
				// as header in the response, nor ObjectInfo in the notification event.
				w.Header()[xhttp.MinIOTaggingProxied] = []string{"true"}
				writeSuccessNoContent(w)
				sendEvent(eventArgs{
					EventName:    event.ObjectCreatedDeleteTagging,
					BucketName:   bucket,
					Object:       oi,
					ReqParams:    extractReqParams(r),
					RespElements: extractRespElements(w),
					UserAgent:    r.UserAgent(),
					Host:         handlers.GetSourceIP(r),
				})
				return
			}
		}
		var s3Error APIErrorCode
		if isErrObjectNotFound(err) || isErrVersionNotFound(err) {
			s3Error = authorizeVersionedRequestWithExistingTags(ctx, r, policy.DeleteObjectTaggingAction, opts.VersionID, "")
		} else {
			s3Error = authorizeVersionedRequestWithUnreadTags(ctx, r, policy.DeleteObjectTaggingAction, opts.VersionID, err)
		}
		if s3Error != ErrNone {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
			return
		}
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	// Allow deleteObjectTagging if policy action is set
	if s3Error := authorizeVersionedRequestWithExistingTags(ctx, r, policy.DeleteObjectTaggingAction, opts.VersionID, oi.UserTags); s3Error != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
		return
	}

	dsc := mustReplicate(ctx, bucket, object, oi.getMustReplicateOptions(replication.MetadataReplicationType, opts))
	stamp := UTCNow().Format(time.RFC3339Nano)
	opts.UserDefined = map[string]string{ReservedMetadataPrefixLower + TaggingTimestamp: stamp}
	if dsc.ReplicateAny() {
		opts.UserDefined[ReservedMetadataPrefixLower+ReplicationTimestamp] = stamp
		opts.UserDefined[ReservedMetadataPrefixLower+ReplicationStatus] = dsc.PendingStatus()
	}

	opts.EvalMetadataFn = newTagWriteAuthorizer(ctx, r, policy.DeleteObjectTaggingAction, opts.VersionID)
	oi, err = objAPI.DeleteObjectTags(ctx, bucket, object, opts)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	if dsc.ReplicateAny() {
		scheduleReplication(ctx, oi, objAPI, dsc, replication.MetadataReplicationType)
	}

	if oi.VersionID != "" && oi.VersionID != nullVersionID {
		w.Header()[xhttp.AmzVersionID] = []string{oi.VersionID}
	}
	writeSuccessNoContent(w)

	sendEvent(eventArgs{
		EventName:    event.ObjectCreatedDeleteTagging,
		BucketName:   bucket,
		Object:       oi,
		ReqParams:    extractReqParams(r),
		RespElements: extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

// RestoreObjectHandler - POST restore object handler.
// ----------
func (api objectAPIHandlers) PostRestoreObjectHandler(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "PostRestoreObject")
	defer logger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))
	vars := mux.Vars(r)
	bucket := vars["bucket"]
	object, err := unescapePath(vars["object"])
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	// Fetch object stat info.
	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	getObjectInfo := objectAPI.GetObjectInfo

	// Check for auth type to return S3 compatible error.
	if s3Error := checkRequestAuthType(ctx, r, policy.RestoreObjectAction, bucket, object); s3Error != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(s3Error), r.URL)
		return
	}

	if r.ContentLength <= 0 {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrEmptyRequestBody), r.URL)
		return
	}
	opts, err := postRestoreOpts(ctx, r, bucket, object)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	// Preserve a failed restore read even before the request body is parsed.
	opts.Transition.RestoreRequest = &RestoreObjectRequest{}
	// Resolve the target without the object lock; the status step below
	// takes the restore lock and then the object lock.
	preOpts := opts
	preOpts.NoLock = true
	objInfo, err := getObjectInfo(ctx, bucket, object, preOpts)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	if objInfo.TransitionedObject.Status != lifecycle.TransitionComplete {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidObjectState), r.URL)
		return
	}

	rreq, err := parseRestoreRequest(io.LimitReader(r.Body, r.ContentLength))
	if err != nil {
		apiErr := errorCodes.ToAPIErr(ErrMalformedXML)
		apiErr.Description = err.Error()
		writeErrorResponse(ctx, w, apiErr, r.URL)
		return
	}
	// validate the request
	if err := rreq.validate(ctx, objectAPI); err != nil {
		apiErr := errorCodes.ToAPIErr(ErrMalformedXML)
		apiErr.Description = err.Error()
		writeErrorResponse(ctx, w, apiErr, r.URL)
		return
	}
	opts.Transition.RestoreRequest = rreq
	statusCode := http.StatusOK
	// set or upgrade restore expiry
	restoreExpiry := lifecycle.ExpectedExpiryTime(time.Now().UTC(), rreq.Days)

	// update self with restore metadata
	var (
		attempt     *restoreAttempt
		owner       *restoreOwner
		restoreDate string
	)
	if rreq.Type != SelectRestoreRequest {
		// Native restore needs every server to follow the restore lock and
		// the staged commit; refuse it, writing nothing, while that is not
		// established.
		if err := nativeRestoreAvailable(ctx); err != nil {
			apiErr := errorCodes.ToAPIErr(ErrBusy)
			apiErr.Code, apiErr.Description = "ServiceUnavailable", err.Error()
			writeErrorResponse(ctx, w, apiErr, r.URL)
			return
		}
		// Decide on a fresh read under the object lock: renew a restored copy
		// that is still there, or mark the version ongoing for a new attempt.
		// Only the version resolved above, with its identity, is restored.
		statusOpts := opts
		statusOpts.Transition.RestoreExpiry = restoreExpiry
		status, err := objectAPI.restoreRequest(GlobalContext, bucket, object, statusOpts, objInfo)
		if errors.Is(err, errRestoreInProgress) {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrObjectRestoreAlreadyInProgress), r.URL)
			return
		}
		if errors.As(err, &InvalidObjectState{}) || errors.As(err, &MethodNotAllowed{}) {
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrInvalidObjectState), r.URL)
			return
		}
		if err != nil {
			// Such as a read quorum error while telling whether it restores.
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
			return
		}
		// Events keep the version ID as this request resolved it.
		status.objInfo.VersionID = objInfo.VersionID
		objInfo = status.objInfo
		// for previously restored object, just update the restore expiry
		if status.attempt == nil {
			return
		}
		attempt = status.attempt
		// The restore lock goes to the worker below, which releases it.
		owner, restoreDate = status.owner, status.date
	}

	restoreObject := mustGetUUID()
	if rreq.OutputLocation.S3.BucketName != "" {
		w.Header()[xhttp.AmzRestoreOutputPath] = []string{pathJoin(rreq.OutputLocation.S3.BucketName, rreq.OutputLocation.S3.Prefix, restoreObject)}
	}
	w.WriteHeader(statusCode)
	// Notify object restore started via a POST request.
	sendEvent(eventArgs{
		EventName:  event.ObjectRestorePost,
		BucketName: bucket,
		Object:     objInfo,
		ReqParams:  extractReqParams(r),
		UserAgent:  r.UserAgent(),
		Host:       handlers.GetSourceIP(r),
	})
	if rreq.Type == SelectRestoreRequest {
		// SELECT restores acknowledge the output path but never store results.
		// Skip the query and its tier reads since the result would be discarded.
		return
	}

	go func() {
		rctx := GlobalContext
		// The restore releases the lock it was handed; this covers a path
		// that does not reach it. Releasing twice is a no-op.
		defer owner.release()
		// The versioning context and the explicit version POST resolved.
		restoreOpts := ObjectOptions{
			Transition: TransitionOptions{
				RestoreRequest: rreq,
				RestoreExpiry:  restoreExpiry,
				attempt:        attempt,
				owner:          owner,
				restoreDate:    restoreDate,
			},
			VersionID:        attempt.VersionID,
			Versioned:        opts.Versioned,
			VersionSuspended: opts.VersionSuspended,
		}
		if err := objectAPI.RestoreTransitionedObject(rctx, bucket, object, restoreOpts); err != nil {
			s3LogIf(ctx, fmt.Errorf("Unable to restore transitioned bucket/object %s/%s: %w", bucket, object, err))
			return
		}

		// Notify object restore completed via a POST request.
		sendEvent(eventArgs{
			EventName:  event.ObjectRestoreCompleted,
			BucketName: bucket,
			Object:     objInfo,
			ReqParams:  extractReqParams(r),
			UserAgent:  r.UserAgent(),
			Host:       handlers.GetSourceIP(r),
		})
	}()
}
