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
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"math/rand"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	jsoniter "github.com/json-iterator/go"
	"github.com/minio/minio-go/v7/pkg/tags"
	"github.com/minio/minio/internal/crypto"
	"github.com/minio/minio/internal/etag"
	"github.com/minio/minio/internal/hash"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/minio/internal/kms"
	"github.com/pgsty/silo-pkg/v3/env"
	"github.com/pgsty/silo-pkg/v3/policy"
	"github.com/pgsty/silo-pkg/v3/workers"
	"github.com/pgsty/silo-pkg/v3/xtime"
	"go.yaml.in/yaml/v3"
)

// keyrotate:
//   apiVersion: v1
//   bucket: BUCKET
//   prefix: PREFIX
//   encryption:
//     type: sse-s3 # valid values are sse-s3 and sse-kms
//     key: <new-kms-key> # valid only for sse-kms
//     context: <new-kms-key-context> # valid only for sse-kms
// # optional flags based filtering criteria
// # for all objects
// flags:
//   filter:
//     newerThan: "7d" # match objects newer than this value (e.g. 7d10h31s)
//     olderThan: "7d" # match objects older than this value (e.g. 7d10h31s)
//     createdAfter: "date" # match objects created after "date"
//     createdBefore: "date" # match objects created before "date"
//     tags:
//       - key: "name"
//         value: "pick*" # match objects with tag 'name', with all values starting with 'pick'
//     metadata:
//       - key: "content-type"
//         value: "image/*" # match objects with 'content-type', with all values starting with 'image/'
//     kmskey: "key-id" # match objects with KMS key-id (applicable only for sse-kms)
//   notify:
//     endpoint: "https://notify.endpoint" # notification endpoint to receive job status events
//     token: "Bearer xxxxx" # optional authentication token for the notification endpoint

//   retry:
//     attempts: 10 # number of retries for the job before giving up
//     delay: "500ms" # least amount of delay between each retry

//go:generate msgp -file $GOFILE -unexported

// BatchKeyRotationType defines key rotation type
type BatchKeyRotationType string

const (
	sses3  BatchKeyRotationType = "sse-s3"
	ssekms BatchKeyRotationType = "sse-kms"
)

// BatchJobKeyRotateEncryption defines key rotation encryption options passed
type BatchJobKeyRotateEncryption struct {
	Type    BatchKeyRotationType `yaml:"type" json:"type"`
	Key     string               `yaml:"key" json:"key"`
	Context string               `yaml:"context" json:"context"`
}

// batchKeyRotateContext decodes the persisted configuration on every run. It
// must not depend on unpersisted derived state or mutate shared job options.
func batchKeyRotateContext(encoded string) (kms.Context, error) {
	ctx := kms.Context{}
	if encoded == "" {
		return ctx, nil
	}
	if len(encoded) > crypto.MaxKMSContextSize {
		return nil, fmt.Errorf("KMS context is too large: %w", errInvalidArgument)
	}
	b, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	// Saving the context replaces invalid UTF-8 and can collapse distinct
	// keys, changing the associated data required to decrypt the object.
	if !utf8.Valid(b) {
		return nil, fmt.Errorf("KMS context must be valid UTF-8: %w", errInvalidArgument)
	}
	if err = jsoniter.ConfigCompatibleWithStandardLibrary.Unmarshal(b, &ctx); err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = kms.Context{}
	}
	return ctx, nil
}

// Validate validates input key rotation encryption options.
func (e BatchJobKeyRotateEncryption) Validate() error {
	ctx, err := e.parseContext()
	if err != nil {
		return err
	}
	if e.Type == ssekms && GlobalKMS != nil {
		probe := maps.Clone(ctx)
		probe["MinIO batch API"] = "batchrotate" // Context for a test key operation
		if _, err := GlobalKMS.GenerateKey(GlobalContext, &kms.GenerateKeyRequest{Name: e.Key, AssociatedData: probe}); err != nil {
			return err
		}
	}
	return nil
}

// parseContext validates the encryption specification and returns a fresh KMS
// context without issuing a live KMS probe RPC.
func (e BatchJobKeyRotateEncryption) parseContext() (kms.Context, error) {
	if e.Type != sses3 && e.Type != ssekms {
		return nil, errInvalidArgument
	}
	spaces := strings.HasPrefix(e.Key, " ") || strings.HasSuffix(e.Key, " ")
	if e.Type == ssekms && spaces {
		return nil, crypto.ErrInvalidEncryptionKeyID
	}
	if e.Type != ssekms {
		return nil, nil
	}
	return batchKeyRotateContext(e.Context)
}

// BatchKeyRotateFilter holds filters for batch key rotation.
type BatchKeyRotateFilter struct {
	NewerThan     xtime.Duration `yaml:"newerThan,omitempty" json:"newerThan"`
	OlderThan     xtime.Duration `yaml:"olderThan,omitempty" json:"olderThan"`
	CreatedAfter  time.Time      `yaml:"createdAfter,omitempty" json:"createdAfter"`
	CreatedBefore time.Time      `yaml:"createdBefore,omitempty" json:"createdBefore"`
	Tags          []BatchJobKV   `yaml:"tags,omitempty" json:"tags"`
	Metadata      []BatchJobKV   `yaml:"metadata,omitempty" json:"metadata"`
	KMSKeyID      string         `yaml:"kmskey,omitempty" json:"kmskey"`
}

// UnmarshalYAML accepts the original kmskeyid spelling as well as the
// documented kmskey. Both map to the same field in existing job manifests.
func (f *BatchKeyRotateFilter) UnmarshalYAML(node *yaml.Node) error {
	if err := checkBatchFilterValues(node, "kmskey", "kmskeyid"); err != nil {
		return err
	}
	type filter BatchKeyRotateFilter
	var raw struct {
		Filter filter `yaml:",inline"`
		Legacy string `yaml:"kmskeyid"`
	}
	if err := node.Decode(&raw); err != nil {
		return err
	}
	key := raw.Filter.KMSKeyID
	if key == "" {
		key = raw.Legacy
	} else if raw.Legacy != "" && strings.TrimPrefix(key, crypto.ARNPrefix) != strings.TrimPrefix(raw.Legacy, crypto.ARNPrefix) {
		return BatchJobYamlErr{line: node.Line, col: node.Column, msg: "conflicting kmskey and kmskeyid filters"}
	}
	*f = BatchKeyRotateFilter(raw.Filter)
	f.KMSKeyID = key
	return nil
}

func (f *BatchKeyRotateFilter) matchesKey(metadata map[string]string) bool {
	if f.KMSKeyID == "" {
		return true
	}
	id := strings.TrimPrefix(kmsKeyIDFromMetadata(metadata), crypto.ARNPrefix)
	return id != "" && crypto.S3KMS.IsEncrypted(metadata) && id == strings.TrimPrefix(f.KMSKeyID, crypto.ARNPrefix)
}

func (f *BatchKeyRotateFilter) matchesDate(modTime time.Time) bool {
	return (f.CreatedAfter.IsZero() || modTime.After(f.CreatedAfter)) &&
		(f.CreatedBefore.IsZero() || modTime.Before(f.CreatedBefore))
}

// BatchKeyRotateNotification success or failure notification endpoint for each job attempts
type BatchKeyRotateNotification struct {
	Endpoint string `yaml:"endpoint" json:"endpoint"`
	Token    string `yaml:"token" json:"token"`
}

// BatchJobKeyRotateFlags various configurations for replication job definition currently includes
// - filter
// - notify
// - retry
type BatchJobKeyRotateFlags struct {
	Filter BatchKeyRotateFilter `yaml:"filter" json:"filter"`
	Notify BatchJobNotification `yaml:"notify" json:"notify"`
	Retry  BatchJobRetry        `yaml:"retry" json:"retry"`
}

// BatchJobKeyRotateV1 v1 of batch key rotation job
type BatchJobKeyRotateV1 struct {
	APIVersion string                      `yaml:"apiVersion" json:"apiVersion"`
	Flags      BatchJobKeyRotateFlags      `yaml:"flags" json:"flags"`
	Bucket     string                      `yaml:"bucket" json:"bucket"`
	Prefix     string                      `yaml:"prefix" json:"prefix"`
	Encryption BatchJobKeyRotateEncryption `yaml:"encryption" json:"encryption"`
}

// Notify notifies notification endpoint if configured regarding job failure or success.
func (r BatchJobKeyRotateV1) Notify(ctx context.Context, ri *batchJobInfo) error {
	return notifyEndpoint(ctx, ri, r.Flags.Notify.Endpoint, r.Flags.Notify.Token)
}

// batchAuthoritativeVersion returns the version obj as all its copies
// describe it. With several pools a version can have copies in more than one
// pool, and a read returns one of them; the merged copy carries the newest
// Object Lock and tag state. The caller holds the object's write lock.
func batchAuthoritativeVersion(ctx context.Context, api ObjectLayer, bucket, object string, obj ObjectInfo) (ObjectInfo, error) {
	z, ok := api.(*erasureServerPools)
	if !ok || z.SinglePool() {
		return obj, nil
	}
	versionID := obj.VersionID
	if versionID == "" {
		versionID = nullVersionID
	}
	return z.replicaObjectInfo(ctx, bucket, encodeDirObject(object), ObjectOptions{VersionID: versionID, NoLock: true, NoAuditLog: true})
}

// batchAuthoritativeRead is batchAuthoritativeVersion for a version that has
// been opened for reading. It takes the object's read lock itself, since an
// opened reader may hold none.
func batchAuthoritativeRead(ctx context.Context, api ObjectLayer, bucket, object string, obj ObjectInfo) (ObjectInfo, error) {
	z, ok := api.(*erasureServerPools)
	if !ok || z.SinglePool() {
		return obj, nil
	}
	lk := z.NewNSLock(bucket, encodeDirObject(object))
	lkctx, err := lk.GetRLock(ctx, globalOperationTimeout)
	if err != nil {
		return ObjectInfo{}, err
	}
	defer lk.RUnlock(lkctx)
	return batchAuthoritativeVersion(lkctx.Context(), api, bucket, object, obj)
}

// rotateAuthzRequests are the actions of rotating one version: it is read and
// written again in place with the new key.
func (r *BatchJobKeyRotateV1) rotateAuthzRequests(oi ObjectInfo) []batchAuthzRequest {
	versionID := oi.VersionID
	if versionID == "" {
		versionID = nullVersionID
	}
	// The encryption the rewrite leaves: SSE-KMS takes the requested key,
	// including when migrating an SSE-S3 version to SSE-KMS.
	values := map[string][]string{}
	switch {
	case crypto.S3KMS.IsEncrypted(oi.UserDefined) || r.Encryption.Type == ssekms:
		values[strings.ToLower(xhttp.AmzServerSideEncryption)] = []string{xhttp.AmzEncryptionKMS}
		if r.Encryption.Type == ssekms && r.Encryption.Key != "" {
			values[strings.ToLower(xhttp.AmzServerSideEncryptionKmsID)] = []string{r.Encryption.Key}
		}
	case crypto.S3.IsEncrypted(oi.UserDefined):
		values[strings.ToLower(xhttp.AmzServerSideEncryption)] = []string{xhttp.AmzEncryptionAES}
	}
	return []batchAuthzRequest{
		{action: policy.GetObjectAction, bucket: r.Bucket, object: oi.Name, versionID: versionID, tags: oi.UserTags},
		{action: policy.GetObjectVersionAction, bucket: r.Bucket, object: oi.Name, versionID: versionID, tags: oi.UserTags},
		{action: policy.PutObjectAction, bucket: r.Bucket, object: oi.Name, versionID: versionID, tags: oi.UserTags, values: values},
	}
}

// rotationSource identifies the source encryption and whether this job can
// rotate it. SSE-S3 can migrate to SSE-KMS, but the reverse is disallowed.
func (e BatchJobKeyRotateEncryption) rotationSource(metadata map[string]string) (crypto.Type, bool) {
	kind, _ := crypto.IsEncrypted(metadata)
	return kind, kind == crypto.S3 || (kind == crypto.S3KMS && e.Type != sses3)
}

// KeyRotate rotates the encryption key of an object. An authorized rotation
// returns ObjectLocked without rewriting a protected version.
func (r *BatchJobKeyRotateV1) KeyRotate(ctx context.Context, api ObjectLayer, objInfo ObjectInfo, sub *batchJobSubmitter) error {
	srcBucket := r.Bucket
	srcObject := objInfo.Name

	if objInfo.DeleteMarker || !objInfo.VersionPurgeStatus.Empty() {
		return nil
	}
	if _, ok := r.Encryption.rotationSource(objInfo.UserDefined); !ok {
		return errInvalidEncryptionParameters
	}
	versioned := globalBucketVersioningSys.PrefixEnabled(srcBucket, srcObject)
	versionSuspended := globalBucketVersioningSys.PrefixSuspended(srcBucket, srcObject)

	// Lock the name writers lock: the stored name of a directory object.
	lock := api.NewObjectNSLock(r.Bucket, encodeDirObject(objInfo.Name))
	lkctx, err := lock.GetLock(ctx, globalOperationTimeout)
	if err != nil {
		return err
	}
	ctx = lkctx.Context()
	defer lock.Unlock(lkctx)

	opts := ObjectOptions{
		VersionID:        objInfo.VersionID,
		Versioned:        versioned,
		VersionSuspended: versionSuspended,
		NoLock:           true,
	}
	obj, pool, err := batchRotateRead(ctx, api, r.Bucket, objInfo.Name, opts)
	if err != nil {
		return err
	}
	// Another rotation can change the encryption without changing the version
	// ID. Use the copy read under the write lock for all rewrite decisions.
	sourceKind, ok := r.Encryption.rotationSource(obj.UserDefined)
	if !ok {
		return errInvalidEncryptionParameters
	}
	// Decide on the version as it is under the lock that the rewrite holds,
	// before any key is requested, with the metadata of all its copies.
	logical, err := batchAuthoritativeVersion(ctx, api, r.Bucket, objInfo.Name, obj)
	if err != nil {
		return err
	}
	p, err := sub.principal(ctx)
	if err != nil {
		return err
	}
	// Authorize both the copy being rewritten and the logical version
	// before reporting an Object Lock skip.
	for _, v := range batchUniqueVersions(obj, logical) {
		for _, req := range r.rotateAuthzRequests(v) {
			if err := p.authorize(req); err != nil {
				return err
			}
		}
	}
	// Another rotation can change the source key between the walk and this
	// lock without changing the version ID. Skip that version on retry too.
	if !r.Flags.Filter.matchesKey(obj.UserDefined) || !r.Flags.Filter.matchesDate(obj.ModTime) {
		return errBatchRotationFilterChanged
	}
	if enforceRetentionForDeletion(ctx, logical) {
		return ObjectLocked{Bucket: r.Bucket, Object: obj.Name, VersionID: obj.VersionID}
	}
	oi := obj.Clone()
	var (
		newKeyID       string
		newKeyContext  kms.Context
		replaceContext bool
		targetKind     = sourceKind
	)
	if r.Encryption.Type == ssekms {
		targetKind = crypto.S3KMS
		newKeyContext, err = r.Encryption.parseContext()
		if err != nil {
			return err
		}
		newKeyID = strings.TrimPrefix(r.Encryption.Key, crypto.ARNPrefix)
		replaceContext = r.Encryption.Context != ""
	}

	srcOpts := ObjectOptions{VersionID: oi.VersionID}
	dstOpts := ObjectOptions{
		VersionID:        oi.VersionID,
		Versioned:        versioned,
		VersionSuspended: versionSuspended,
		NoLock:           true,
	}

	if oi.Legacy {
		if sourceKind == crypto.S3KMS && !replaceContext {
			_, _, _, newKeyContext, err = crypto.S3KMS.ParseMetadata(oi.UserDefined)
			if err != nil {
				return err
			}
		}
		readOpts := ObjectOptions{
			VersionID:        oi.VersionID,
			Versioned:        versioned,
			VersionSuspended: versionSuspended,
			NoLock:           true,
			NoAuditLog:       true,
		}
		var gr *GetObjectReader
		if z, ok := api.(*erasureServerPools); ok && pool >= 0 {
			gr, err = z.serverPools[pool].GetObjectNInfo(ctx, r.Bucket, encodeDirObject(oi.Name), nil, http.Header{}, readOpts)
		} else {
			gr, err = api.GetObjectNInfo(ctx, r.Bucket, oi.Name, nil, http.Header{}, readOpts)
		}
		if err != nil {
			return err
		}
		defer gr.Close()

		actualSize, err := gr.ObjInfo.GetActualSize()
		if err != nil {
			return err
		}
		rawReader, err := hash.NewReader(ctx, gr, actualSize, "", "", actualSize)
		if err != nil {
			return err
		}
		pReader := NewPutObjReader(rawReader)
		encMetadata := make(map[string]string)
		encReader, objEncKey, err := newEncryptReader(ctx, rawReader, targetKind, newKeyID, nil, r.Bucket, oi.Name, encMetadata, newKeyContext)
		if err != nil {
			return err
		}
		crypto.RemoveInternalEntries(oi.UserDefined)
		delete(oi.UserDefined, ReservedMetadataPrefix+"compression")
		delete(oi.UserDefined, ReservedMetadataPrefix+"actual-size")
		maps.Copy(oi.UserDefined, encMetadata)

		targetSize := (&ObjectInfo{Size: actualSize}).EncryptedSize()
		wrapped := etag.Wrap(encReader, rawReader)
		hReader, err := hash.NewReader(ctx, wrapped, targetSize, "", "", actualSize)
		if err != nil {
			return err
		}
		pReader, err = pReader.WithEncryption(hReader, &objEncKey)
		if err != nil {
			return err
		}
		oi.PutObjReader = pReader
		oi.metadataOnly = false
		oi.keyRotation = true
		dstOpts.EncryptFn = metadataEncrypter(objEncKey)
		if dstOpts.VersionID == "" && (versioned || versionSuspended) {
			dstOpts.VersionID = nullVersionID
		}
	} else {
		encMetadata := make(map[string]string)
		for k, v := range oi.UserDefined {
			if stringsHasPrefixFold(k, ReservedMetadataPrefixLower) {
				encMetadata[k] = v
			}
		}
		if err = rotateKeyWithTarget(ctx, []byte{}, targetKind, newKeyID, []byte{}, r.Bucket, oi.Name, encMetadata, newKeyContext, replaceContext); err != nil {
			return err
		}
		// Since we are rotating the keys, make sure to update the metadata.
		oi.metadataOnly = true
		oi.keyRotation = true
		delete(oi.UserDefined, crypto.MetaSealedKeyS3)
		delete(oi.UserDefined, crypto.MetaSealedKeyKMS)
		delete(oi.UserDefined, crypto.MetaKeyID)
		delete(oi.UserDefined, crypto.MetaDataEncryptionKey)
		delete(oi.UserDefined, crypto.MetaContext)
		maps.Copy(oi.UserDefined, encMetadata)
	}
	// The rewrite replaces the stored metadata with UserDefined, which a
	// read returns without the tags and the expiry: keep them.
	if oi.UserTags != "" {
		oi.UserDefined[xhttp.AmzObjectTagging] = oi.UserTags
	}
	if !oi.Expires.IsZero() {
		oi.UserDefined["expires"] = oi.ExpiresStr()
	}
	if z, ok := api.(*erasureServerPools); ok && pool >= 0 {
		// Rewrite the copy that was read and authorized. The pools layer
		// would route the rewrite by the latest version of the key, which
		// can be in a pool that holds another write of this version ID.
		//
		// Check the pool's state again where the pools layer checks it,
		// right before the write: a move can have started since the read.
		if z.IsSuspended(pool) || z.IsPoolRebalancing(pool) {
			return errBatchRotateMoving
		}
		dstOpts.replicaObjectInfo = z.replicaObjectInfo
		name := encodeDirObject(oi.Name)
		_, err = z.serverPools[pool].CopyObject(ctx, r.Bucket, name, r.Bucket, name, oi, srcOpts, dstOpts)
	} else {
		_, err = api.CopyObject(ctx, r.Bucket, oi.Name, r.Bucket, oi.Name, oi, srcOpts, dstOpts)
	}
	return err
}

var errBatchRotationFilterChanged = errors.New("version no longer matches the rotation filter")

// errBatchRotateMoving: the version is read from a pool that a decommission
// or a rebalance is moving.
var errBatchRotateMoving = errors.New("the version is being moved to another pool; rotate it once the move is done")

// batchRotateRead reads the version that a rotation rewrites, as
// GetObjectInfo does. With several pools it also returns the pool of the
// copy it read, otherwise -1. The caller holds the object lock.
//
// A copy in a pool that a decommission or a rebalance is moving is the
// source of that move, which must not change under it, and rewriting a copy
// in another pool would change which copy the version's metadata comes
// from. Such a version is left to a later run (errBatchRotateMoving).
func batchRotateRead(ctx context.Context, api ObjectLayer, bucket, object string, opts ObjectOptions) (ObjectInfo, int, error) {
	z, ok := api.(*erasureServerPools)
	if !ok || z.SinglePool() {
		oi, err := api.GetObjectInfo(ctx, bucket, object, opts)
		return oi, -1, err
	}
	if err := checkGetObjArgs(ctx, bucket, object); err != nil {
		return ObjectInfo{}, -1, err
	}
	oi, idx, err := z.getLatestObjectInfoWithIdx(ctx, bucket, object, opts)
	if err == nil && (z.IsSuspended(idx) || z.IsPoolRebalancing(idx)) {
		return ObjectInfo{}, -1, errBatchRotateMoving
	}
	return oi, idx, err
}

const (
	batchKeyRotationName               = "batch-rotate.bin"
	batchKeyRotationFormat             = 1
	batchKeyRotateVersionV1            = 1
	batchKeyRotateVersion              = batchKeyRotateVersionV1
	batchKeyRotateAPIVersion           = "v1"
	batchKeyRotateJobDefaultRetries    = 3
	batchKeyRotateJobDefaultRetryDelay = 25 * time.Millisecond
)

// Start the batch key rottion job, resumes if there was a pending job via "job.ID"
func (r *BatchJobKeyRotateV1) Start(ctx context.Context, api ObjectLayer, job BatchJobRequest) error {
	ri := &batchJobInfo{
		JobID:     job.ID,
		JobType:   string(job.Type()),
		StartTime: job.Started,
	}
	if err := ri.loadOrInit(ctx, api, job); err != nil {
		return batchUnavailable("loading job progress", err)
	}
	if ri.Complete {
		return nil
	}
	if done, err := ri.startAuthorized(ctx, api, job); done || err != nil {
		return err
	}

	globalBatchJobsMetrics.save(job.ID, ri)
	lastObject := ri.Object

	retryAttempts := job.KeyRotate.Flags.Retry.Attempts
	if retryAttempts <= 0 {
		retryAttempts = batchKeyRotateJobDefaultRetries
	}
	delay := job.KeyRotate.Flags.Retry.Delay
	if delay <= 0 {
		delay = batchKeyRotateJobDefaultRetryDelay
	}

	ctx, cancelCause := context.WithCancelCause(ctx)
	defer cancelCause(nil)
	// refuse ends the job for its submitter: record why before stopping.
	refuse := func(err error) {
		if isBatchJobUnavailable(err) {
			ri.pause(err)
		} else {
			ri.refuse(err)
		}
		cancelCause(err)
	}

	reads := batchWalkFilterReads(r.Flags.Filter.Tags, r.Flags.Filter.Metadata)
	if r.Flags.Filter.KMSKeyID != "" {
		reads.object = true
	}
	selectObj := func(info FileInfo) (ok bool) {
		if ctx.Err() != nil || !batchResumeAfter(lastObject, decodeDirObject(info.Name)) {
			return false
		}
		if r.Flags.Filter.OlderThan > 0 && time.Since(info.ModTime) < r.Flags.Filter.OlderThan.D() {
			// skip all objects that are newer than specified older duration
			return false
		}

		if r.Flags.Filter.NewerThan > 0 && time.Since(info.ModTime) >= r.Flags.Filter.NewerThan.D() {
			// skip all objects that are older than specified newer duration
			return false
		}

		if !r.Flags.Filter.matchesDate(info.ModTime) {
			return false
		}

		if err := reads.authorizeFile(ctx, job.Submitter, r.Bucket, &info); err != nil {
			refuse(err)
			return false
		}

		if !r.Flags.Filter.matchesKey(info.Metadata) {
			return false
		}

		if len(r.Flags.Filter.Tags) > 0 {
			// Only parse object tags if tags filter is specified.
			tagMap := map[string]string{}
			tagStr := info.Metadata[xhttp.AmzObjectTagging]
			if len(tagStr) != 0 {
				t, err := tags.ParseObjectTags(tagStr)
				if err != nil {
					return false
				}
				tagMap = t.ToMap()
			}

			for _, kv := range r.Flags.Filter.Tags {
				for t, v := range tagMap {
					if kv.Match(BatchJobKV{Key: t, Value: v}) {
						return true
					}
				}
			}

			// None of the provided tags filter match skip the object
			return false
		}

		if len(r.Flags.Filter.Metadata) > 0 {
			for _, kv := range r.Flags.Filter.Metadata {
				for k, v := range info.Metadata {
					if !stringsHasPrefixFold(k, "x-amz-meta-") && !isStandardHeader(k) {
						continue
					}
					// We only need to match x-amz-meta or standardHeaders
					if kv.Match(BatchJobKV{Key: k, Value: v}) {
						return true
					}
				}
			}

			// None of the provided metadata filters match skip the object.
			return false
		}
		return true
	}

	workerSize, err := strconv.Atoi(env.Get("_MINIO_BATCH_KEYROTATION_WORKERS", strconv.Itoa(runtime.GOMAXPROCS(0)/2)))
	if err != nil {
		return err
	}

	wk, err := workers.New(workerSize)
	if err != nil {
		// invalid worker size.
		return err
	}

	progress := newBatchProgress(ri, r.Bucket)

	results := make(chan itemOrErr[ObjectInfo], 100)
	if err := api.Walk(ctx, r.Bucket, r.Prefix, results, WalkOptions{
		Marker: lastObject,
		Filter: selectObj,
	}); err != nil {
		cause := batchListingError(err)
		if isBatchJobUnavailable(cause) {
			return ri.savePaused(ctx, api, job, cause)
		}
		return cause
	}
	failed := false
	for res := range results {
		if context.Cause(ctx) != nil {
			// Refused or canceled: schedule nothing more.
			continue
		}
		if res.Err != nil {
			failed = true
			cancelCause(batchListingError(res.Err))
			batchLogIf(ctx, res.Err)
			continue
		}
		result := res.Item
		if !batchResumeAfter(lastObject, result.Name) {
			// Completed by the run that set the cursor.
			continue
		}
		sseKMS := crypto.S3KMS.IsEncrypted(result.UserDefined)
		sseS3 := crypto.S3.IsEncrypted(result.UserDefined)
		if !sseKMS && !sseS3 { // neither sse-s3 nor sse-kms disallowed
			continue
		}
		seq := progress.begin()
		wk.Take()
		go func() {
			defer wk.Give()
			var counts batchCounts
			for attempts := 1; attempts <= retryAttempts; attempts++ {
				stopFn := globalBatchJobsMetrics.trace(batchJobMetricKeyRotation, job.ID, attempts)
				err := r.KeyRotate(ctx, api, result, job.Submitter)
				if errors.Is(err, errBatchRotateMoving) {
					err = batchUnavailable("object is being moved", err)
				}
				stopFn(result, err)
				if err == nil {
					counts.objects = 1
					break
				}
				if isBatchJobStopped(err) {
					refuse(err)
					return
				}
				if errors.Is(err, errBatchRotationFilterChanged) {
					break
				}
				if isErrObjectLocked(err) {
					// Left as it is, not retried and not a failure.
					counts.versionsSkipped = 1
					break
				}
				if ctx.Err() != nil {
					// Not done; a later run rotates it.
					return
				}
				batchLogIf(ctx, err)
				if attempts >= retryAttempts {
					auditOptions := AuditLogOptions{
						Event:     "KeyRotate",
						APIName:   "StartBatchJob",
						Bucket:    result.Bucket,
						Object:    result.Name,
						VersionID: result.VersionID,
						Error:     err.Error(),
					}
					auditLogInternal(ctx, auditOptions)
					counts.objectsFailed = 1
					break
				}
				if delay > 0 {
					if err := sleepContext(ctx, delay+time.Duration(rand.Float64()*float64(delay))); err != nil {
						return // Leave the unfinished version pending.
					}
				}
			}
			progress.done(seq, result.Name, counts)
			globalBatchJobsMetrics.save(job.ID, ri)
			// persist in-memory state to disk after every 10secs.
			batchLogIf(ctx, ri.updateAfter(ctx, api, 10*time.Second, job))

			if wait := globalBatchConfig.KeyRotationWait(); wait > 0 {
				time.Sleep(wait)
			}
		}()
	}
	wk.Wait()
	cause := context.Cause(ctx)
	if !failed && cause == nil {
		// The walk ended: its last key is done.
		progress.finish()
	}
	if cause != nil && !ri.refused() {
		if isBatchJobUnavailable(cause) {
			return ri.savePaused(ctx, api, job, cause)
		}
		// Stopped before the end: keep the work after the cursor pending.
		globalBatchJobsMetrics.save(job.ID, ri)
		batchLogIf(ctx, ri.updateAfter(GlobalContext, api, 0, job))
		return cause
	}

	if !ri.refused() {
		ri.mu.Lock()
		ri.Complete = !failed && ri.ObjectsFailed == 0
		ri.Failed = failed || ri.ObjectsFailed > 0
		ri.mu.Unlock()
	}
	globalBatchJobsMetrics.save(job.ID, ri)
	// persist in-memory state to disk.
	batchLogIf(ctx, ri.updateAfter(GlobalContext, api, 0, job))

	if err := r.Notify(GlobalContext, ri); err != nil {
		batchLogIf(ctx, fmt.Errorf("unable to notify %v", err))
	}
	return nil
}

//msgp:ignore batchKeyRotationJobError
type batchKeyRotationJobError struct {
	Code           string
	Description    string
	HTTPStatusCode int
}

func (e batchKeyRotationJobError) Error() string {
	return e.Description
}

// Validate validates the job definition input
func (r *BatchJobKeyRotateV1) Validate(ctx context.Context, job BatchJobRequest, o ObjectLayer) error {
	if r == nil {
		return nil
	}

	if r.APIVersion != batchKeyRotateAPIVersion {
		return errInvalidArgument
	}

	if r.Bucket == "" {
		return errInvalidArgument
	}

	if _, err := o.GetBucketInfo(ctx, r.Bucket, BucketOptions{}); err != nil {
		if isErrBucketNotFound(err) {
			return batchKeyRotationJobError{
				Code:           "NoSuchSourceBucket",
				Description:    "The specified source bucket does not exist",
				HTTPStatusCode: http.StatusNotFound,
			}
		}
		return err
	}
	if GlobalKMS == nil {
		return errKMSNotConfigured
	}
	if err := r.Encryption.Validate(); err != nil {
		return err
	}

	for _, tag := range r.Flags.Filter.Tags {
		if err := tag.Validate(); err != nil {
			return err
		}
	}

	for _, meta := range r.Flags.Filter.Metadata {
		if err := meta.Validate(); err != nil {
			return err
		}
	}

	return r.Flags.Retry.Validate()
}
