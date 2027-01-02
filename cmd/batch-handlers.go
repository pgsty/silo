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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dustin/go-humanize"
	"github.com/lithammer/shortuuid/v4"
	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/minio-go/v7/pkg/tags"
	"github.com/minio/minio/internal/amztime"
	sse "github.com/minio/minio/internal/bucket/encryption"
	objectlock "github.com/minio/minio/internal/bucket/object/lock"
	"github.com/minio/minio/internal/config/batch"
	"github.com/minio/minio/internal/crypto"
	"github.com/minio/minio/internal/etag"
	"github.com/minio/minio/internal/hash"
	xhttp "github.com/minio/minio/internal/http"
	xioutil "github.com/minio/minio/internal/ioutil"
	"github.com/minio/sio"
	"github.com/pgsty/silo-pkg/v3/console"
	"github.com/pgsty/silo-pkg/v3/env"
	"github.com/pgsty/silo-pkg/v3/policy"
	"github.com/pgsty/silo-pkg/v3/policy/condition"
	"github.com/pgsty/silo-pkg/v3/workers"
	"go.yaml.in/yaml/v3"
)

var globalBatchConfig batch.Config

const (
	// Keep the completed/failed job stats 3 days before removing it
	oldJobsExpiration = 3 * 24 * time.Hour

	maxBatchJobBodySize = 4 * humanize.MiByte
	// Allow extra space for MessagePack field names and encoding overhead.
	maxBatchJobEncodedSize = 4 * maxBatchJobBodySize
	// Count only nodes visited through YAML aliases, across the whole job.
	maxBatchJobAliasedNodes = 100_000

	// In-memory Snowball uploads buffer the entire archive. Limit object data
	// to the default batch of 100 objects smaller than 5 MiB each.
	maxSnowballInMemoryBytes = 500 * humanize.MiByte

	redactedText = "**REDACTED**"
)

// BatchJobRequest this is an internal data structure not for external consumption.
type BatchJobRequest struct {
	ID        string               `yaml:"-" json:"name"`
	User      string               `yaml:"-" json:"user"`
	Started   time.Time            `yaml:"-" json:"started"`
	Replicate *BatchJobReplicateV1 `yaml:"replicate" json:"replicate"`
	KeyRotate *BatchJobKeyRotateV1 `yaml:"keyrotate" json:"keyrotate"`
	Expire    *BatchJobExpire      `yaml:"expire" json:"expire"`
	// Submitter is the credential the job acts as. The server assigns it
	// at submission; a job definition cannot name it.
	Submitter *batchJobSubmitter `yaml:"-" json:"-"`
	ctx       context.Context    `msg:"-"`
}

// batchJobSubmitter is the server-assigned identity of the credential that
// submitted a batch job. Kept alongside BatchJobRequest so both share one
// msgp-generated file.
type batchJobSubmitter struct {
	Version       int       `msg:"v"`
	Type          string    `msg:"t"`
	AccessKey     string    `msg:"ak"`
	ParentUser    string    `msg:"pu"`
	UpdatedAt     time.Time `msg:"ua"`
	RevokedBefore time.Time `msg:"rb"`
	Binding       []byte    `msg:"bd"`
}

// redacted returns a copy of the job for output outside the server: the
// describe response, logs and errors. The copy has no secret keys, session
// tokens or notification tokens, and no submitter binding; the job itself,
// which a run needs as it is, is not changed.
func (j BatchJobRequest) redacted() (BatchJobRequest, error) {
	buf, err := j.MarshalMsg(nil)
	if err != nil {
		return BatchJobRequest{}, err
	}
	var c BatchJobRequest
	if _, err = c.UnmarshalMsg(buf); err != nil {
		return BatchJobRequest{}, err
	}
	redact := func(s *string) {
		if *s != "" {
			*s = redactedText
		}
	}
	c.Submitter = nil
	if r := c.Replicate; r != nil {
		redact(&r.Source.Creds.SecretKey)
		redact(&r.Source.Creds.SessionToken)
		redact(&r.Target.Creds.SecretKey)
		redact(&r.Target.Creds.SessionToken)
		redact(&r.Flags.Notify.Token)
	}
	if r := c.KeyRotate; r != nil {
		redact(&r.Flags.Notify.Token)
	}
	if r := c.Expire; r != nil {
		redact(&r.NotificationCfg.Token)
	}
	return c, nil
}

func notifyEndpoint(ctx context.Context, ri *batchJobInfo, endpoint, token string) error {
	if endpoint == "" {
		return nil
	}

	buf, err := json.Marshal(ri)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(buf))
	if err != nil {
		return err
	}

	if token != "" {
		req.Header.Set("Authorization", token)
	}
	req.Header.Set("Content-Type", "application/json")

	clnt := http.Client{Transport: getRemoteInstanceTransport()}
	resp, err := clnt.Do(req)
	if err != nil {
		return err
	}

	xhttp.DrainBody(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}

	return nil
}

// Notify notifies notification endpoint if configured regarding job failure or success.
func (r BatchJobReplicateV1) Notify(ctx context.Context, ri *batchJobInfo) error {
	return notifyEndpoint(ctx, ri, r.Flags.Notify.Endpoint, r.Flags.Notify.Token)
}

// batchPullObjectLock prepares the Object Lock metadata that a pull writes
// with a version, as a PUT would on the destination: Object Lock metadata
// copied from the source must be valid, a version without retention takes the
// destination bucket's default retention, and both are dated with the
// destination's clock. Outside a lock-enabled bucket the metadata has no
// meaning and is not written. It reports the retention and legal hold that
// the pull copies from the source.
func batchPullObjectLock(bucket string, meta map[string]string) (retention, legalHold bool, err error) {
	cfg, err := globalBucketObjectLockSys.Get(bucket)
	if err != nil {
		return false, false, err
	}
	h := make(http.Header)
	for k, v := range meta {
		for _, name := range []string{xhttp.AmzObjectLockMode, xhttp.AmzObjectLockRetainUntilDate, xhttp.AmzObjectLockLegalHold} {
			if strings.EqualFold(k, name) {
				h.Set(name, v)
				delete(meta, k)
			}
		}
	}
	if !cfg.LockEnabled {
		return false, false, nil
	}
	if h.Get(xhttp.AmzObjectLockMode) != "" || h.Get(xhttp.AmzObjectLockRetainUntilDate) != "" {
		// A copied retention may have expired already.
		mode, until, err := objectlock.ParseObjectLockRetentionHeaders(h, true)
		if err != nil {
			return false, false, err
		}
		meta[strings.ToLower(xhttp.AmzObjectLockMode)] = string(mode)
		meta[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] = amztime.ISO8601Format(until.UTC())
		retention = true
	} else if cfg.Validity > 0 {
		now, err := objectlock.UTCNowNTP()
		if err != nil {
			return false, false, err
		}
		meta[strings.ToLower(xhttp.AmzObjectLockMode)] = string(cfg.Mode)
		meta[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] = amztime.ISO8601Format(now.Add(cfg.Validity).UTC())
	}
	if _, ok := h[xhttp.AmzObjectLockLegalHold]; ok {
		hold, err := objectlock.ParseObjectLockLegalHoldHeaders(h)
		if err != nil {
			return false, false, err
		}
		meta[strings.ToLower(xhttp.AmzObjectLockLegalHold)] = string(hold.Status)
		legalHold = true
	}
	return retention, legalHold, nil
}

// prepareBatchPullEncryption applies the destination defaults for a PUT
// without encryption headers. The remote GET returns plaintext, so discard
// the source encryption metadata even when the destination has no default.
func prepareBatchPullEncryption(ctx context.Context, bucket, object string, opts *ObjectOptions) (*crypto.ObjectKey, error) {
	maps.DeleteFunc(opts.UserDefined, func(k, _ string) bool {
		return stringsHasPrefixFold(k, xhttp.AmzServerSideEncryption)
	})
	crypto.RemoveInternalEntries(opts.UserDefined)

	cfg, err := globalBucketSSEConfigSys.Get(bucket)
	if err != nil && !errors.Is(err, BucketSSEConfigNotFound{Bucket: bucket}) {
		return nil, err
	}
	h := make(http.Header)
	cfg.Apply(h, sse.ApplyOptions{AutoEncrypt: globalAutoEncryption})
	kind, requested := crypto.IsRequested(h)
	if !requested {
		return nil, nil
	}
	var keyID string
	if kind == crypto.S3KMS {
		keyID, _, err = crypto.S3KMS.ParseHTTP(h)
		if err != nil {
			return nil, err
		}
	}
	key, err := newEncryptMetadata(ctx, kind, keyID, nil, bucket, object, opts.UserDefined, nil)
	if err != nil {
		return nil, err
	}
	// Use the ETag computed by the encrypted write, including at multipart
	// completion. The source ETag still selects the version to read.
	opts.PreserveETag = ""
	delete(opts.UserDefined, "etag")
	opts.EncryptFn = metadataEncrypter(key)
	return &key, nil
}

// batchPullReader keeps the plaintext hash for the ETag while passing the
// encrypted length and stream to the object layer. Part zero is a single PUT.
func batchPullReader(ctx context.Context, body io.Reader, size int64, key *crypto.ObjectKey, uploadID string, partNumber int) (*PutObjReader, error) {
	raw, err := hash.NewReader(ctx, body, size, "", "", size)
	if err != nil {
		return nil, err
	}
	reader := NewPutObjReader(raw)
	if key == nil {
		return reader, nil
	}

	// A remote length can be unknown or exceed the encryption format limit.
	storedSize := int64(-1)
	if size >= 0 {
		n, err := sio.EncryptedSize(uint64(size))
		if err != nil {
			return nil, err
		}
		storedSize = int64(n)
	}
	cfg := sio.Config{Key: key[:], MinVersion: sio.Version20}
	if partNumber != 0 {
		// Match PutObjectPartHandler's per-part key and nonce.
		partKey := key.DerivePartKey(uint32(partNumber))
		sum := sha256.Sum256(fmt.Append(nil, uploadID, partNumber))
		var nonce [12]byte
		copy(nonce[:], sum[:])
		cfg.Key, cfg.Nonce = partKey[:], &nonce
	}
	encrypted, err := sio.EncryptReader(raw, cfg)
	if err != nil {
		return nil, err
	}
	stored, err := hash.NewReader(ctx, etag.Wrap(encrypted, raw), storedSize, "", "", size)
	if err != nil {
		return nil, err
	}
	return reader.WithEncryption(stored, key)
}

// pullAuthzRequests are the writes of one version that a pull makes to the
// destination key: the version, with the tags, retention and legal hold it
// copies, plus replication permission to preserve a source version ID
// or a source modification time when required.
//
// A pull supplies no encryption headers. As for a PUT, bucket defaults
// apply after authorization. The pull does not read the destination version
// it may replace, so the tags of that version are unknown.
func pullAuthzRequests(bucket, object, versionID string, checkReplication bool, opts ObjectOptions, retention, legalHold bool) []batchAuthzRequest {
	values := map[string][]string{}
	meta := caseInsensitiveMap(opts.UserDefined)
	if retention {
		mode, _ := meta.Lookup(xhttp.AmzObjectLockMode)
		until, _ := meta.Lookup(xhttp.AmzObjectLockRetainUntilDate)
		values[strings.TrimPrefix(strings.ToLower(xhttp.AmzObjectLockMode), "x-amz-")] = []string{mode}
		values[strings.TrimPrefix(strings.ToLower(xhttp.AmzObjectLockRetainUntilDate), "x-amz-")] = []string{until}
	}
	if legalHold {
		hold, _ := meta.Lookup(xhttp.AmzObjectLockLegalHold)
		values[strings.TrimPrefix(strings.ToLower(xhttp.AmzObjectLockLegalHold), "x-amz-")] = []string{hold}
	}
	tagStr, hasTags := meta.Lookup(xhttp.AmzObjectTagging)
	if hasTags && tagStr != "" {
		if t, err := tags.ParseObjectTags(tagStr); err == nil {
			m := t.ToMap()
			keys := make([]string, 0, len(m))
			for k, v := range m {
				values[condition.NewKey(condition.RequestObjectTag, k).Name()] = []string{v}
				keys = append(keys, k)
			}
			values["RequestObjectTagKeys"] = keys
		}
	}
	actions := []policy.Action{policy.PutObjectAction}
	if checkReplication {
		actions = append(actions, policy.ReplicateObjectAction)
	}
	if hasTags && tagStr != "" {
		actions = append(actions, policy.PutObjectTaggingAction)
	}
	if retention {
		actions = append(actions, policy.PutObjectRetentionAction)
	}
	if legalHold {
		actions = append(actions, policy.PutObjectLegalHoldAction)
	}
	reqs := make([]batchAuthzRequest, 0, len(actions))
	for _, action := range actions {
		reqs = append(reqs, batchAuthzRequest{action: action, bucket: bucket, object: object, versionID: versionID, tagsUnknown: true, values: values})
	}
	return reqs
}

// batchTargetKey joins a configured directory prefix to an S3 key. Both
// strings are logical names. Preserve every byte supplied by the source.
func batchTargetKey(prefix, key string) string {
	if prefix == "" || strings.HasSuffix(prefix, slashSeparator) {
		return prefix + key
	}
	return prefix + slashSeparator + key
}

func checkBatchSiloTarget(ctx context.Context, bucket, key string) error {
	if hasReservedDirSuffix(key) {
		return ObjectNameInvalid{Bucket: bucket, Object: key}
	}
	return checkPutObjectArgs(ctx, bucket, key)
}

// batchSnowballPreservesKey reports whether Snowball archive packing and
// server-side extraction keep key byte-for-byte unchanged without dropping or
// altering it. PutObjectsSnowball trims a leading slash and writes every entry
// as a regular tar file (which rejects trailing slashes), and untar skips "."
// and cleans regular-file paths.
func batchSnowballPreservesKey(key string) bool {
	if checkObjectNameForLengthAndSlash("", key) != nil || !IsValidObjectName(key) || hasReservedDirSuffix(key) {
		return false
	}
	return key == trimLeadingSlash(path.Clean(key))
}

// ReplicateFromSource copies one version from the remote source to the local
// target. A write that would replace a version protected by Object Lock
// returns ObjectLocked and leaves it.
func (r *BatchJobReplicateV1) ReplicateFromSource(ctx context.Context, api ObjectLayer, core *minio.Core, srcObjInfo ObjectInfo, retry bool, sub *batchJobSubmitter) error {
	srcBucket := r.Source.Bucket
	tgtBucket := r.Target.Bucket
	srcObject := srcObjInfo.Name
	tgtObject := batchTargetKey(r.Target.Prefix, srcObject)
	if srcObject == "" {
		return ObjectNameInvalid{Bucket: tgtBucket, Object: tgtObject}
	}
	if err := checkBatchSiloTarget(ctx, tgtBucket, tgtObject); err != nil {
		return err
	}

	p, err := sub.principal(ctx)
	if err != nil {
		return err
	}
	versionID := srcObjInfo.VersionID
	if r.Target.Type == BatchJobReplicateResourceS3 || r.Source.Type == BatchJobReplicateResourceS3 {
		versionID = ""
	}
	if srcObjInfo.DeleteMarker {
		markerVersion := versionID
		if markerVersion == "" {
			markerVersion = nullVersionID
		}
		for _, req := range []batchAuthzRequest{
			{action: policy.DeleteObjectAction, bucket: tgtBucket, object: tgtObject, versionID: markerVersion, tagsUnknown: true},
			{action: policy.DeleteObjectVersionAction, bucket: tgtBucket, object: tgtObject, versionID: markerVersion, tagsUnknown: true},
			{action: policy.ReplicateDeleteAction, bucket: tgtBucket, object: tgtObject, versionID: markerVersion, tagsUnknown: true},
		} {
			if err := p.authorize(req); err != nil {
				return err
			}
		}
		_, err := api.DeleteObject(ctx, tgtBucket, tgtObject, ObjectOptions{
			VersionID: versionID,
			// Since we are preserving a delete marker, we have to make sure this is always true.
			// regardless of the current configuration of the bucket we must preserve all versions
			// on the pool being batch replicated from source.
			Versioned:          true,
			MTime:              srcObjInfo.ModTime,
			DeleteMarker:       srcObjInfo.DeleteMarker,
			ReplicationRequest: true,
			// A new marker may hide a locked version; one that would replace
			// it is refused.
			RefuseLockedOverwrite: true,
		})
		return err
	}

	userDefined := cloneMSS(srcObjInfo.UserDefined)
	if !srcObjInfo.Expires.IsZero() {
		userDefined["expires"] = srcObjInfo.ExpiresStr()
	}
	// The remote listing carries tags separately from user metadata.
	// Use the same tags for the destination checks and both write paths.
	if srcObjInfo.UserTags != "" {
		maps.DeleteFunc(userDefined, func(k, _ string) bool { return equals(k, xhttp.AmzObjectTagging, xhttp.AmzTagCount) })
		userDefined[xhttp.AmzObjectTagging] = srcObjInfo.UserTags
	}
	retention, legalHold, err := batchPullObjectLock(tgtBucket, userDefined)
	if err != nil {
		return err
	}
	opts := ObjectOptions{
		VersionID:        versionID,
		Versioned:        globalBucketVersioningSys.PrefixEnabled(tgtBucket, tgtObject),
		VersionSuspended: globalBucketVersioningSys.PrefixSuspended(tgtBucket, tgtObject),
		MTime:            srcObjInfo.ModTime,
		PreserveETag:     srcObjInfo.ETag,
		UserDefined:      userDefined,
		// Checked with the commit, under the destination's write lock.
		RefuseLockedOverwrite: true,
	}
	// The version the write replaces or creates: the source's version ID it
	// keeps, or the null version of a destination that does not version
	// the key. A versioned destination gives a write without an ID a new one.
	writeVersion := versionID
	if writeVersion == "" && !opts.Versioned {
		writeVersion = nullVersionID
	}
	// As with Snowball imports, ordinary writers can keep past times on
	// unversioned keys. Even suspended keys use time to order versions.
	checkTime := !opts.MTime.IsZero() && (opts.Versioned || opts.VersionSuspended || opts.MTime.After(UTCNow()))
	for _, req := range pullAuthzRequests(tgtBucket, tgtObject, writeVersion, versionID != "" || checkTime, opts, retention, legalHold) {
		if err := p.authorize(req); err != nil {
			// Only the source time is optional. Without a version ID to
			// preserve, let the object layer date the write on denial.
			if req.action == policy.ReplicateObjectAction && versionID == "" && isBatchJobAuthzError(err) {
				opts.MTime = time.Time{}
				continue
			}
			return err
		}
	}
	key, err := prepareBatchPullEncryption(ctx, tgtBucket, tgtObject, &opts)
	if err != nil {
		return err
	}
	slc := strings.Split(srcObjInfo.ETag, "-")
	if len(slc) == 2 {
		partsCount, err := strconv.Atoi(slc[1])
		if err != nil {
			return err
		}
		return r.copyWithMultipartfromSource(ctx, api, core, srcObjInfo, tgtObject, opts, partsCount, key)
	}
	gopts := minio.GetObjectOptions{
		VersionID: srcObjInfo.VersionID,
	}
	if err := gopts.SetMatchETag(srcObjInfo.ETag); err != nil {
		return err
	}
	rd, objInfo, _, err := core.GetObject(ctx, srcBucket, srcObject, gopts)
	if err != nil {
		return ErrorRespToObjectError(err, srcBucket, srcObject, srcObjInfo.VersionID)
	}
	defer rd.Close()

	pReader, err := batchPullReader(ctx, rd, objInfo.Size, key, "", 0)
	if err != nil {
		return err
	}
	_, err = api.PutObject(ctx, tgtBucket, tgtObject, pReader, opts)
	return err
}

func (r *BatchJobReplicateV1) copyWithMultipartfromSource(ctx context.Context, api ObjectLayer, c *minio.Core, srcObjInfo ObjectInfo, tgtObject string, opts ObjectOptions, partsCount int, key *crypto.ObjectKey) (err error) {
	srcBucket := r.Source.Bucket
	tgtBucket := r.Target.Bucket
	srcObject := srcObjInfo.Name
	if r.Target.Type == BatchJobReplicateResourceS3 || r.Source.Type == BatchJobReplicateResourceS3 {
		opts.VersionID = ""
	}
	if key != nil {
		opts.UserDefined = crypto.CreateMultipartMetadata(opts.UserDefined)
	}
	var uploadedParts []CompletePart
	res, err := api.NewMultipartUpload(context.Background(), tgtBucket, tgtObject, opts)
	if err != nil {
		return err
	}

	defer func() {
		if err != nil {
			// block and abort remote upload upon failure.
			attempts := 1
			for attempts <= 3 {
				aerr := api.AbortMultipartUpload(ctx, tgtBucket, tgtObject, res.UploadID, ObjectOptions{})
				if aerr == nil {
					return
				}
				batchLogIf(ctx,
					fmt.Errorf("trying %s: Unable to cleanup failed multipart replication %s on remote %s/%s: %w - this may consume space on remote cluster",
						humanize.Ordinal(attempts), res.UploadID, tgtBucket, tgtObject, aerr))
				attempts++
				time.Sleep(time.Second)
			}
		}
	}()

	opts.PreserveETag = ""
	for i := range partsCount {
		gopts := minio.GetObjectOptions{
			VersionID:  srcObjInfo.VersionID,
			PartNumber: i + 1,
		}
		if err := gopts.SetMatchETag(srcObjInfo.ETag); err != nil {
			return err
		}
		rd, objInfo, _, err := c.GetObject(ctx, srcBucket, srcObject, gopts)
		if err != nil {
			return ErrorRespToObjectError(err, srcBucket, srcObject, srcObjInfo.VersionID)
		}
		defer rd.Close()

		pReader, err := batchPullReader(ctx, io.LimitReader(rd, objInfo.Size), objInfo.Size, key, res.UploadID, i+1)
		if err != nil {
			return err
		}
		pInfo, err := api.PutObjectPart(ctx, tgtBucket, tgtObject, res.UploadID, i+1, pReader, opts)
		if err != nil {
			return err
		}
		if pInfo.Size != pReader.Size() {
			return fmt.Errorf("Part size mismatch: got %d, want %d", pInfo.Size, pReader.Size())
		}
		if key != nil {
			// Completion compares the client-visible ETag of each stored part.
			pInfo.ETag = tryDecryptETag(key[:], pInfo.ETag, crypto.S3.IsEncrypted(opts.UserDefined))
		}
		uploadedParts = append(uploadedParts, CompletePart{
			PartNumber: pInfo.PartNumber,
			ETag:       pInfo.ETag,
		})
	}
	_, err = api.CompleteMultipartUpload(ctx, tgtBucket, tgtObject, res.UploadID, uploadedParts, opts)
	return err
}

// Walk filters raw metadata before FileInfo.ToObjectInfo resolves the
// storage class. A transition tier or a remote LIST class takes precedence
// over the stored header. STANDARD is normally omitted on disk and by HEAD.
func batchStorageClass(oi *ObjectInfo) string {
	if oi.StorageClass != "" {
		return oi.StorageClass
	}
	for k, v := range oi.UserDefined {
		if strings.EqualFold(k, xhttp.AmzStorageClass) && v != "" {
			return v
		}
	}
	return globalMinioDefaultStorageClass
}

// selectVersion applies the same inclusion filters on a remote source
// as the local walk, using the fields read with the source credentials.
func (r *BatchJobReplicateV1) selectVersion(oi *ObjectInfo) bool {
	return r.matchesListing(oi.IsLatest, oi.ModTime) && r.Flags.Filter.matchesMetadata(oi)
}

// Generic S3 jobs only copy the current object. A matching older version
// must never replace a nonmatching current version or a delete marker.
func (r *BatchJobReplicateV1) matchesListing(latest bool, modTime time.Time) bool {
	if !latest && (r.Source.Type == BatchJobReplicateResourceS3 || r.Target.Type == BatchJobReplicateResourceS3) {
		return false
	}
	f := &r.Flags.Filter
	if f.OlderThan > 0 && time.Since(modTime) < f.OlderThan.D() ||
		f.NewerThan > 0 && time.Since(modTime) >= f.NewerThan.D() ||
		!f.CreatedAfter.IsZero() && modTime.Before(f.CreatedAfter) ||
		!f.CreatedBefore.IsZero() && modTime.After(f.CreatedBefore) {
		return false
	}
	return true
}

func (f *BatchReplicateFilter) matchesFileMetadata(info *FileInfo) bool {
	return f.matchesMetadata(&ObjectInfo{
		DeleteMarker: info.Deleted,
		StorageClass: info.TransitionTier,
		UserTags:     info.Metadata[xhttp.AmzObjectTagging],
		UserDefined:  info.Metadata,
	})
}

func (f *BatchReplicateFilter) matchesMetadata(oi *ObjectInfo) bool {
	// Preserve the push path's precedence and any-match semantics.
	if len(f.Tags) != 0 {
		if oi.UserTags == "" {
			return false
		}
		t, err := tags.ParseObjectTags(oi.UserTags)
		if err != nil {
			return false
		}
		tagMap := t.ToMap()
		for _, kv := range f.Tags {
			for k, v := range tagMap {
				if kv.Match(BatchJobKV{Key: k, Value: v}) {
					return true
				}
			}
		}
		return false
	}
	for _, kv := range f.Metadata {
		if strings.EqualFold(kv.Key, xhttp.AmzStorageClass) {
			// A delete marker has no storage class, even if LIST supplies one.
			if !oi.DeleteMarker && kv.Match(BatchJobKV{Key: xhttp.AmzStorageClass, Value: batchStorageClass(oi)}) {
				return true
			}
			continue
		}
		for k, v := range oi.UserDefined {
			if (stringsHasPrefixFold(k, "x-amz-meta-") || isStandardHeader(k)) && kv.Match(BatchJobKV{Key: k, Value: v}) {
				return true
			}
		}
	}
	return len(f.Metadata) == 0
}

// StartFromSource starts the batch replication job from remote source, resumes if there was a pending job via "job.ID"
func (r *BatchJobReplicateV1) StartFromSource(jobCtx context.Context, api ObjectLayer, job BatchJobRequest) error {
	ri := &batchJobInfo{
		JobID:     job.ID,
		JobType:   string(job.Type()),
		StartTime: job.Started,
	}
	if err := ri.loadOrInit(jobCtx, api, job); err != nil {
		return batchUnavailable("loading job progress", err)
	}
	if ri.Complete {
		return nil
	}
	if done, err := ri.startAuthorized(jobCtx, api, job); done || err != nil {
		return err
	}
	ri.resetReplicationAttempt()
	globalBatchJobsMetrics.save(job.ID, ri)

	retryAttempts := job.Replicate.Flags.Retry.Attempts
	if retryAttempts <= 0 {
		retryAttempts = batchReplJobDefaultRetries
	}
	delay := job.Replicate.Flags.Retry.Delay
	if delay <= 0 {
		delay = batchReplJobDefaultRetryDelay
	}
	rnd := rand.New(rand.NewSource(time.Now().UnixNano()))

	hasTags := len(r.Flags.Filter.Tags) != 0
	isMetadata := len(r.Flags.Filter.Metadata) != 0
	isStorageClassOnly := len(r.Flags.Filter.Metadata) == 1 && strings.EqualFold(r.Flags.Filter.Metadata[0].Key, xhttp.AmzStorageClass)

	u, err := url.Parse(r.Source.Endpoint)
	if err != nil {
		return err
	}

	cred := r.Source.Creds

	c, err := minio.New(u.Host, &minio.Options{
		Creds:        credentials.NewStaticV4(cred.AccessKey, cred.SecretKey, cred.SessionToken),
		Secure:       u.Scheme == "https",
		Transport:    getRemoteInstanceTransport(),
		BucketLookup: lookupStyle(r.Source.Path),
	})
	if err != nil {
		return err
	}

	c.SetAppInfo("silo-"+batchJobPrefix, r.APIVersion+" "+job.ID)
	core := &minio.Core{Client: c}

	workerSize, err := strconv.Atoi(env.Get("_MINIO_BATCH_REPLICATION_WORKERS", strconv.Itoa(runtime.GOMAXPROCS(0)/2)))
	if err != nil {
		return err
	}

	wk, err := workers.New(workerSize)
	if err != nil {
		// invalid worker size.
		return err
	}

	retry := false
	for attempts := 1; attempts <= retryAttempts; attempts++ {
		attempts := attempts
		// one of source/target is s3, skip delete marker and all versions under the same object name.
		s3Type := r.Target.Type == BatchJobReplicateResourceS3 || r.Source.Type == BatchJobReplicateResourceS3
		minioSrc := r.Source.Type == BatchJobReplicateResourceMinIO
		ctx, cancelCause := context.WithCancelCause(jobCtx)
		stop := func(err error) {
			if isBatchJobAuthzError(err) {
				ri.refuse(err)
			}
			cancelCause(err)
		}
		// Only a disappeared source object may be skipped. If a lookup
		// needed for selection fails, we cannot report a complete pass.
		lookupFailed := func(err error, key string) {
			if ctx.Err() != nil || isErrObjectNotFound(ErrorRespToObjectError(err, r.Source.Bucket, key)) {
				return
			}
			switch minio.ToErrorResponse(err).StatusCode {
			case http.StatusUnauthorized, http.StatusForbidden:
				stop(batchJobAuthzError{reason: "source object lookup denied: " + err.Error()})
			default:
				stop(batchUnavailable("source object lookup unavailable", err))
			}
		}
		// Each run lists the source from the start and counts every locked
		// collision again.
		ri.mu.Lock()
		ri.VersionsSkippedLocked = 0
		ri.mu.Unlock()

		type listedObject struct {
			minio.ObjectInfo
			prefix string
		}
		objInfoCh := make(chan listedObject, 1)
		go func() {
			prefixes := r.Source.Prefix.F()
			if len(prefixes) == 0 {
				prefixes = []string{""}
			}
			for _, prefix := range prefixes {
				if ctx.Err() != nil {
					break
				}
				prefixObjInfoCh := c.ListObjects(ctx, r.Source.Bucket, minio.ListObjectsOptions{
					Prefix:       prefix,
					WithVersions: minioSrc,
					Recursive:    true,
					WithMetadata: true,
				})
				for obj := range prefixObjInfoCh {
					objInfoCh <- listedObject{ObjectInfo: obj, prefix: prefix}
				}
			}
			xioutil.SafeClose(objInfoCh)
		}()

		prevObj := ""
		skipReplicate := false

		for obj := range objInfoCh {
			if context.Cause(ctx) != nil {
				// Refused or canceled: schedule nothing more.
				continue
			}
			if obj.Err != nil {
				switch minio.ToErrorResponse(obj.Err).StatusCode {
				case http.StatusUnauthorized, http.StatusForbidden:
					stop(batchJobAuthzError{reason: "source listing denied: " + obj.Err.Error()})
				default:
					stop(batchListingError(obj.Err))
				}
				continue
			}
			// Check the literal prefix of this LIST before any per-key lookup or copy.
			if !strings.HasPrefix(obj.Key, obj.prefix) {
				stop(batchJobAuthzError{reason: "source listing returned a key outside the requested prefix"})
				continue
			}
			oi := toObjectInfo(r.Source.Bucket, obj.Key, obj.ObjectInfo)
			hasMetadata := minioSrc || obj.UserMetadata != nil
			if !minioSrc {
				needTags := hasTags
				// Check if metadata filter was requested and it is expected to have
				// all user metadata or just storageClass. If its only storageClass
				// List() already returns relevant information for filter to be applied.
				if isMetadata && !isStorageClassOnly {
					oi2, err := c.StatObject(ctx, r.Source.Bucket, obj.Key, minio.StatObjectOptions{})
					if err == nil {
						// HEAD returns a count, not the tag set. Reload tags for
						// this version when replacing a tagged listing with HEAD.
						needTags = needTags || oi.UserTags != "" || oi2.UserTagCount > 0
						oi = toObjectInfo(r.Source.Bucket, obj.Key, oi2)
						hasMetadata = true
					} else {
						lookupFailed(err, obj.Key)
						continue
					}
				}
				if needTags {
					tags, err := c.GetObjectTagging(ctx, r.Source.Bucket, obj.Key, minio.GetObjectTaggingOptions{VersionID: oi.VersionID})
					if err == nil {
						oi.UserTags = tags.String()
					} else {
						lookupFailed(err, obj.Key)
						continue
					}
				}
				// S3 ListObjects only returns current objects and omits IsLatest.
				oi.IsLatest = true
			}
			if !r.selectVersion(&oi) {
				continue
			}
			if obj.Key != prevObj {
				prevObj = obj.Key
				// skip replication of delete marker and all versions under the same object name if one of source or target is s3.
				skipReplicate = obj.IsDeleteMarker && s3Type
			}
			if skipReplicate {
				continue
			}

			wk.Take()
			go func() {
				defer wk.Give()
				stopFn := globalBatchJobsMetrics.trace(batchJobMetricReplication, job.ID, attempts)
				success := true
				var err error
				if !hasMetadata {
					err = r.readSourceMetadata(ctx, c, &oi)
				}
				if err == nil {
					err = r.ReplicateFromSource(ctx, api, core, oi, retry, job.Submitter)
				}
				if err != nil {
					if isBatchJobStopped(err) {
						stop(err)
						return
					}
					if ctx.Err() != nil {
						return
					}
					// A locked destination version is left as it is: the
					// job completes with it skipped, not replicated.
					if isErrObjectLocked(err) {
						stopFn(oi, err)
						ri.countSkipped()
						globalBatchJobsMetrics.save(job.ID, ri)
						return
					}
					// object must be deleted concurrently, allow these failures but do not count them
					if isErrVersionNotFound(err) || isErrObjectNotFound(err) {
						return
					}
					stopFn(oi, err)
					batchLogIf(ctx, err)
					success = false
				} else {
					stopFn(oi, nil)
				}
				ri.trackCurrentBucketObject(r.Target.Bucket, oi, success)
				globalBatchJobsMetrics.save(job.ID, ri)
				// persist in-memory state to disk after every 10secs.
				batchLogIf(ctx, ri.updateAfter(ctx, api, 10*time.Second, job))

				if wait := globalBatchConfig.ReplicationWait(); wait > 0 {
					time.Sleep(wait)
				}
			}()
		}
		wk.Wait()

		done, err := r.finishReplicationAttempt(ctx, cancelCause, api, job, ri, attempts, "")
		if err != nil {
			return err
		}
		if done {
			break
		}
		wait := delay + time.Duration(rnd.Float64()*float64(delay))
		if err := ri.waitReplicationRetry(jobCtx, api, job, wait, attempts == retryAttempts); err != nil {
			return err
		}
		retry = true
	}

	return nil
}

func (r *BatchJobReplicateV1) readSourceMetadata(ctx context.Context, c *minio.Client, oi *ObjectInfo) error {
	stat, err := c.StatObject(ctx, r.Source.Bucket, oi.Name, minio.StatObjectOptions{})
	if err != nil {
		return ErrorRespToObjectError(err, r.Source.Bucket, oi.Name)
	}
	info := toObjectInfo(r.Source.Bucket, oi.Name, stat)
	maps.Copy(oi.UserDefined, info.UserDefined)
	oi.Expires = info.Expires
	if stat.UserTagCount > 0 {
		tags, err := c.GetObjectTagging(ctx, r.Source.Bucket, oi.Name, minio.GetObjectTaggingOptions{})
		if err != nil {
			return ErrorRespToObjectError(err, r.Source.Bucket, oi.Name)
		}
		after, err := c.StatObject(ctx, r.Source.Bucket, oi.Name, minio.StatObjectOptions{})
		if err != nil {
			return ErrorRespToObjectError(err, r.Source.Bucket, oi.Name)
		}
		if after.VersionID != stat.VersionID || !after.LastModified.Equal(stat.LastModified) {
			return PreConditionFailed{}
		}
		oi.UserTags = tags.String()
	}
	return nil
}

// waitReplicationRetry uses the job context because finishReplicationAttempt
// has canceled the pass context. Keep the delay after the last failed pass,
// but interrupting it cannot change the outcome already reported.
func (ri *batchJobInfo) waitReplicationRetry(jobCtx context.Context, api ObjectLayer, job BatchJobRequest, delay time.Duration, lastAttempt bool) error {
	if sleepContext(jobCtx, delay) == nil || lastAttempt {
		return nil
	}
	cause := context.Cause(jobCtx)
	if isBatchJobUnavailable(cause) {
		// The failed pass has already reset its counters for the next run.
		return ri.savePaused(jobCtx, api, job, cause)
	}
	return cause
}

// finishReplicationAttempt finalizes one replication pass (pull or push),
// returning done=true when the job reached a terminal state (completed or
// refused), done=false to schedule another retry pass, or a non-nil error if
// paused or canceled.
func (r *BatchJobReplicateV1) finishReplicationAttempt(ctx context.Context, cancelCause context.CancelCauseFunc, api ObjectLayer, job BatchJobRequest, ri *batchJobInfo, attempts int, logOnceKey string) (done bool, err error) {
	persist := func() {
		saveCtx, cancel := context.WithTimeout(GlobalContext, 30*time.Second)
		defer cancel()
		if err := ri.updateAfter(saveCtx, api, 0, job); err != nil {
			if logOnceKey != "" {
				batchLogOnceIf(saveCtx, err, logOnceKey+"updateAfter3")
			} else {
				batchLogIf(saveCtx, err)
			}
		}
	}
	notify := func() {
		if err := r.Notify(GlobalContext, ri); err != nil {
			msg := fmt.Errorf("unable to notify %v", err)
			if logOnceKey != "" {
				batchLogOnceIf(GlobalContext, msg, logOnceKey+"notify")
			} else {
				batchLogIf(GlobalContext, msg)
			}
		}
	}

	if ri.refused() {
		cancelCause(nil)
		globalBatchJobsMetrics.save(job.ID, ri)
		persist()
		notify()
		return true, nil
	}
	if cause := context.Cause(ctx); cause != nil {
		cancelCause(nil)
		if isBatchJobUnavailable(cause) {
			ri.resetReplicationAttempt()
			return true, ri.savePaused(ctx, api, job, cause)
		}
		return true, cause
	}

	ri.RetryAttempts = attempts
	ri.Complete = ri.ObjectsFailed == 0 && ri.DeleteMarkersFailed == 0
	ri.Failed = !ri.Complete
	globalBatchJobsMetrics.save(job.ID, ri)
	persist()
	notify()
	cancelCause(nil)

	if ri.Failed {
		ri.resetReplicationAttempt()
		return false, nil
	}
	return true, nil
}

// toObjectInfo converts minio.ObjectInfo to ObjectInfo
func toObjectInfo(bucket, object string, objInfo minio.ObjectInfo) ObjectInfo {
	oi := ObjectInfo{
		Bucket:                    bucket,
		Name:                      object,
		ModTime:                   objInfo.LastModified,
		Size:                      objInfo.Size,
		ETag:                      objInfo.ETag,
		VersionID:                 objInfo.VersionID,
		IsLatest:                  objInfo.IsLatest,
		DeleteMarker:              objInfo.IsDeleteMarker,
		ContentType:               objInfo.ContentType,
		Expires:                   objInfo.Expires,
		StorageClass:              objInfo.StorageClass,
		ReplicationStatusInternal: objInfo.ReplicationStatus,
	}

	oi.UserDefined = make(map[string]string, len(objInfo.Metadata))
	for k, v := range objInfo.Metadata {
		// HEAD carries the class in a canonicalized header instead of
		// StorageClass. Keep just the spelling used by the object layer.
		if strings.EqualFold(k, xhttp.AmzStorageClass) {
			if oi.StorageClass == "" {
				oi.StorageClass = v[0]
			}
			continue
		}
		if isStandardHeader(k) {
			k = strings.ToLower(k)
		}
		oi.UserDefined[k] = v[0]
	}

	ce, ok := oi.UserDefined[xhttp.ContentEncoding]
	if !ok {
		ce, ok = oi.UserDefined[strings.ToLower(xhttp.ContentEncoding)]
	}
	if ok {
		oi.ContentEncoding = ce
	}

	if oi.StorageClass != "" {
		oi.UserDefined[xhttp.AmzStorageClass] = oi.StorageClass
	}

	// LIST carries the original keys in UserMetadata. HEAD already supplied
	// them in Metadata and strips x-amz-meta- from the UserMetadata copy.
	// Merging that copy would turn user fields into system headers.
	if objInfo.Metadata == nil {
		maps.Copy(oi.UserDefined, objInfo.UserMetadata)
	}

	// A listed tag set takes precedence over any raw tagging header,
	// even when the set is invalid. Keep valid header-only tags as sent.
	hasTags := len(objInfo.UserTags) > 0
	if hasTags {
		if t, err := tags.MapToObjectTags(objInfo.UserTags); err == nil {
			oi.UserTags = t.String()
		}
	}
	maps.DeleteFunc(oi.UserDefined, func(k, v string) bool {
		if !strings.EqualFold(k, xhttp.AmzObjectTagging) {
			return false
		}
		if hasTags {
			return true
		}
		_, err := tags.ParseObjectTags(v)
		return err != nil
	})

	return oi
}

// groupSnowballObjects sends ineligible entries to slowCh and reuses the
// batch slice after each synchronous write. Keep draining the walk on cancel.
func (r *BatchJobReplicateV1) groupSnowballObjects(ctx context.Context, walkCh <-chan itemOrErr[ObjectInfo], slowCh chan<- itemOrErr[ObjectInfo], write func([]ObjectInfo)) {
	opts := r.Source.Snowball
	smallerThan, _ := humanize.ParseBytes(*opts.SmallerThan) // Already validated.
	batchSize := opts.boundedBatchSize()
	batch := make([]ObjectInfo, 0, batchSize)
	var batchBytes int64
	flush := func() {
		if len(batch) > 0 && ctx.Err() == nil {
			write(batch)
		}
		batch = batch[:0]
		batchBytes = 0
	}

	for obj := range walkCh {
		if ctx.Err() != nil {
			continue
		}
		size := obj.Item.Size
		if obj.Err != nil || obj.Item.DeleteMarker || !obj.Item.VersionPurgeStatus.Empty() ||
			size >= int64(smallerThan) || obj.Item.Name == "" ||
			!batchSnowballPreservesKey(batchTargetKey(r.Target.Prefix, obj.Item.Name)) {
			slowCh <- obj
			continue
		}

		if *opts.InMemory {
			if size < 0 || size > maxSnowballInMemoryBytes {
				slowCh <- obj
				continue
			}
			if size > maxSnowballInMemoryBytes-batchBytes {
				flush()
			}
			batchBytes += size
		}

		batch = append(batch, obj.Item)
		if len(batch) == batchSize {
			flush()
		}
	}
	flush()
}

func (r BatchJobReplicateV1) writeAsArchive(ctx context.Context, objAPI ObjectLayer, remoteClnt *minio.Client, entries []ObjectInfo, prefix string, sub *batchJobSubmitter) error {
	// Snowball packs entries as regular tar files after trimming a leading
	// slash, and extraction skips "." and cleans regular-file paths. Send the
	// batch through the per-object fallback if any entry could be dropped,
	// rejected or renamed.
	for _, entry := range entries {
		key := batchTargetKey(prefix, entry.Name)
		if entry.Name == "" || !batchSnowballPreservesKey(key) {
			return ObjectNameInvalid{Bucket: r.Target.Bucket, Object: key}
		}
	}
	// An entry the submitter may not read ends the archive and the job; an
	// entry whose metadata cannot be read ends the archive.
	var refused, readErr error
	input := make(chan minio.SnowballObject, 1)
	opts := minio.SnowballOptions{
		Opts: minio.PutObjectOptions{
			Internal: minio.AdvancedPutOptions{
				ReplicationRequest: true,
			},
		},
		InMemory: *r.Source.Snowball.InMemory,
		Compress: *r.Source.Snowball.Compress,
		SkipErrs: *r.Source.Snowball.SkipErrs,
	}

	uploadCtx, cancelUpload := context.WithCancel(ctx)
	defer cancelUpload()
	producerDone := make(chan struct{})
	go func() {
		defer close(producerDone)
		defer xioutil.SafeClose(input)

		for _, entry := range entries {
			gr, err := objAPI.GetObjectNInfo(uploadCtx, r.Source.Bucket,
				entry.Name, nil, nil, ObjectOptions{
					VersionID: entry.VersionID,
				})
			if err != nil {
				batchLogIf(ctx, err)
				if isErrObjectNotFound(err) || isErrVersionNotFound(err) || *r.Source.Snowball.SkipErrs {
					continue
				}
				// Not sent and not skippable: the batch goes to the
				// per-object path.
				readErr = err
				return
			}
			// Each entry is a decision of its own, for the submitter as it is,
			// on the metadata of all copies of the version.
			logical, lerr := batchAuthoritativeRead(uploadCtx, objAPI, r.Source.Bucket, entry.Name, gr.ObjInfo)
			if lerr != nil {
				// Not sent: the batch goes to the per-object path.
				gr.Close()
				readErr = lerr
				return
			}
			var authReqs []batchAuthzRequest
			for _, v := range batchUniqueVersions(gr.ObjInfo, logical) {
				authReqs = append(authReqs, r.pushAuthzRequests(entry.Name, v)...)
			}
			refused = sub.authorize(uploadCtx, authReqs...)
			if refused != nil {
				gr.Close()
				return
			}

			snowballObj := minio.SnowballObject{
				Key:       batchTargetKey(prefix, entry.Name),
				Size:      entry.Size,
				ModTime:   entry.ModTime,
				VersionID: entry.VersionID,
				Content:   gr,
				Headers:   make(http.Header),
				Close: func() {
					gr.Close()
				},
			}

			opts, _, err := batchReplicationOpts(ctx, "", gr.ObjInfo)
			if err != nil {
				gr.Close()
				batchLogIf(ctx, err)
				continue
			}
			// TODO: I am not sure we read it back, but we aren't sending whether checksums are single/multipart.
			for k, vals := range opts.Header() {
				for _, v := range vals {
					snowballObj.Headers.Add(k, v)
				}
			}

			select {
			case input <- snowballObj:
			case <-uploadCtx.Done():
				gr.Close()
				return
			}
		}
	}()

	// Collect and upload all entries.
	err := remoteClnt.PutObjectsSnowball(uploadCtx, r.Target.Bucket, opts, input)
	cancelUpload()
	<-producerDone
	// PutObjectsSnowball closes only the entries it consumes. The producer
	// has closed input, so release any readers still in the buffer.
	for entry := range input {
		entry.Close()
	}
	if refused != nil {
		return refused
	}
	if readErr != nil {
		return readErr
	}
	return err
}

// pushAuthzRequests are the reads of one source version that a push copies to
// the target: the version itself, and its tags, retention and legal hold.
func (r *BatchJobReplicateV1) pushAuthzRequests(object string, oi ObjectInfo) []batchAuthzRequest {
	bucket, versionID := r.Source.Bucket, oi.VersionID
	if versionID == "" {
		versionID = nullVersionID
	}
	reqs := []batchAuthzRequest{
		{action: policy.GetObjectAction, bucket: bucket, object: object, versionID: versionID, tags: oi.UserTags},
		{action: policy.GetObjectVersionAction, bucket: bucket, object: object, versionID: versionID, tags: oi.UserTags},
	}
	if oi.UserTags != "" {
		reqs = append(reqs,
			batchAuthzRequest{action: policy.GetObjectTaggingAction, bucket: bucket, object: object, versionID: versionID, tags: oi.UserTags},
			batchAuthzRequest{action: policy.GetObjectVersionTaggingAction, bucket: bucket, object: object, versionID: versionID, tags: oi.UserTags},
		)
	}
	meta := caseInsensitiveMap(oi.UserDefined)
	_, mode := meta.Lookup(xhttp.AmzObjectLockMode)
	_, until := meta.Lookup(xhttp.AmzObjectLockRetainUntilDate)
	if mode || until {
		reqs = append(reqs, batchAuthzRequest{action: policy.GetObjectRetentionAction, bucket: bucket, object: object, versionID: versionID, tags: oi.UserTags})
	}
	if _, hold := meta.Lookup(xhttp.AmzObjectLockLegalHold); hold {
		reqs = append(reqs, batchAuthzRequest{action: policy.GetObjectLegalHoldAction, bucket: bucket, object: object, versionID: versionID, tags: oi.UserTags})
	}
	return reqs
}

// ReplicateToTarget read from source and replicate to configured target
func (r *BatchJobReplicateV1) ReplicateToTarget(ctx context.Context, api ObjectLayer, c *minio.Core, srcObjInfo ObjectInfo, retry bool, sub *batchJobSubmitter) error {
	srcBucket := r.Source.Bucket
	tgtBucket := r.Target.Bucket
	srcObject := srcObjInfo.Name
	tgtObject := batchTargetKey(r.Target.Prefix, srcObject)
	if srcObject == "" {
		return ObjectNameInvalid{Bucket: tgtBucket, Object: tgtObject}
	}
	if r.Target.Type.isMinio() {
		if err := checkBatchSiloTarget(ctx, tgtBucket, tgtObject); err != nil {
			return err
		}
	}
	s3Type := r.Target.Type == BatchJobReplicateResourceS3 || r.Source.Type == BatchJobReplicateResourceS3

	p, err := sub.principal(ctx)
	if err != nil {
		return err
	}
	// Check this version at the destination itself. A matching ETag on a
	// different version or a proxied replica does not confirm delivery.
	retryOpts := minio.StatObjectOptions{
		VersionID: srcObjInfo.VersionID,
		Internal:  minio.AdvancedGetOptions{ReplicationProxyRequest: "false"},
	}
	if srcObjInfo.DeleteMarker || !srcObjInfo.VersionPurgeStatus.Empty() {
		for _, req := range r.pushAuthzRequests(srcObject, srcObjInfo) {
			if err := p.authorize(req); err != nil {
				return err
			}
		}
		if retry && !s3Type {
			if _, err := c.StatObject(ctx, tgtBucket, tgtObject, retryOpts); isErrMethodNotAllowed(ErrorRespToObjectError(err, tgtBucket, tgtObject)) {
				return nil
			}
		}

		versionID := srcObjInfo.VersionID
		dmVersionID := ""
		if srcObjInfo.VersionPurgeStatus.Empty() {
			dmVersionID = srcObjInfo.VersionID
		}
		if r.Target.Type == BatchJobReplicateResourceS3 || r.Source.Type == BatchJobReplicateResourceS3 {
			dmVersionID = ""
			versionID = ""
		}
		return c.RemoveObject(ctx, tgtBucket, tgtObject, minio.RemoveObjectOptions{
			VersionID: versionID,
			Internal: minio.AdvancedRemoveOptions{
				ReplicationDeleteMarker: dmVersionID != "",
				ReplicationMTime:        srcObjInfo.ModTime,
				ReplicationStatus:       minio.ReplicationStatusReplica,
				ReplicationRequest:      true, // always set this to distinguish between `mc mirror` replication and serverside
			},
		})
	}

	if retry && !s3Type {
		if err := retryOpts.SetMatchETag(srcObjInfo.ETag); err != nil {
			return err
		}
		if _, err := c.StatObject(ctx, tgtBucket, tgtObject, retryOpts); err == nil {
			return nil
		}
	}

	versioned := globalBucketVersioningSys.PrefixEnabled(srcBucket, srcObject)
	versionSuspended := globalBucketVersioningSys.PrefixSuspended(srcBucket, srcObject)

	opts := ObjectOptions{
		VersionID:        srcObjInfo.VersionID,
		Versioned:        versioned,
		VersionSuspended: versionSuspended,
	}
	rd, err := api.GetObjectNInfo(ctx, srcBucket, srcObject, nil, http.Header{}, opts)
	if err != nil {
		return err
	}
	defer rd.Close()
	objInfo := rd.ObjInfo
	// Authorize the version as it is read, with the metadata of all its
	// copies.
	logical, err := batchAuthoritativeRead(ctx, api, srcBucket, srcObject, objInfo)
	if err != nil {
		return err
	}
	// What is sent comes from the opened copy; both it and the version as
	// all copies describe it must be authorized.
	for _, v := range batchUniqueVersions(objInfo, logical) {
		for _, req := range r.pushAuthzRequests(srcObject, v) {
			if err := p.authorize(req); err != nil {
				return err
			}
		}
	}

	size, err := objInfo.GetActualSize()
	if err != nil {
		return err
	}

	putOpts, isMP, err := batchReplicationOpts(ctx, "", objInfo)
	if err != nil {
		return err
	}
	if r.Target.Type == BatchJobReplicateResourceS3 || r.Source.Type == BatchJobReplicateResourceS3 {
		putOpts.Internal = minio.AdvancedPutOptions{}
	}
	if isMP {
		return replicateObjectWithMultipart(ctx, c, tgtBucket, tgtObject, rd, objInfo, putOpts)
	}

	_, err = c.PutObject(ctx, tgtBucket, tgtObject, rd, size, "", "", putOpts)
	// An archive may have been applied before the upload failed.
	// For an unconditional replica PUT, checkPreconditionsPUT signals
	// a matching version and ETag with 412. Count it like a retry hit.
	if err != nil && putOpts.Internal.SourceVersionID != "" && putOpts.Internal.SourceETag != "" &&
		minio.ToErrorResponse(err).Code == "PreconditionFailed" {
		return nil
	}
	return err
}

//go:generate msgp -file $GOFILE -unexported

// batchJobInfo current batch replication information
type batchJobInfo struct {
	mu sync.RWMutex `json:"-" msg:"-"`

	Version       int       `json:"-" msg:"v"`
	JobID         string    `json:"jobID" msg:"jid"`
	JobType       string    `json:"jobType" msg:"jt"`
	StartTime     time.Time `json:"startTime" msg:"st"`
	LastUpdate    time.Time `json:"lastUpdate" msg:"lu"`
	RetryAttempts int       `json:"retryAttempts" msg:"ra"`
	Attempts      int       `json:"attempts" msg:"at"`

	Complete bool `json:"complete" msg:"cmp"`
	Failed   bool `json:"failed" msg:"fld"`

	// Last bucket/object batch replicated
	Bucket string `json:"-" msg:"lbkt"`
	Object string `json:"-" msg:"lobj"`

	// Verbose information
	Objects             int64 `json:"objects" msg:"ob"`
	DeleteMarkers       int64 `json:"deleteMarkers" msg:"dm"`
	ObjectsFailed       int64 `json:"objectsFailed" msg:"obf"`
	DeleteMarkersFailed int64 `json:"deleteMarkersFailed" msg:"dmf"`
	BytesTransferred    int64 `json:"bytesTransferred" msg:"bt"`
	BytesFailed         int64 `json:"bytesFailed" msg:"bf"`

	// Versions the job left in place because Object Lock protects them,
	// and keys it refused as a whole for the same reason. A job that
	// completes with them has not acted on those versions.
	VersionsSkippedLocked int64 `json:"versionsSkippedLocked" msg:"vsl"`
	KeysRefused           int64 `json:"keysRefused" msg:"kr"`

	// FailureReason is set when the job was refused for its submitter. It
	// ends the job: a job that has one does not run again.
	FailureReason string `json:"failureReason,omitempty" msg:"fr"`
	PausedReason  string `json:"pausedReason,omitempty" msg:"pr"`
}

const (
	batchReplName      = "batch-replicate.bin"
	batchReplFormat    = 1
	batchReplVersionV1 = 1
	batchReplVersion   = batchReplVersionV1
	batchJobName       = "job.bin"
	// The envelope rejects old decoders before they can ignore Submitter.
	batchJobEnvelope             = "SILO-BATCH\x02"
	batchAuthorizedReportVersion = 2
	batchJobPrefix               = "batch-jobs"
	batchJobReportsPrefix        = batchJobPrefix + "/reports"

	batchReplJobAPIVersion        = "v1"
	batchReplJobDefaultRetries    = 3
	batchReplJobDefaultRetryDelay = time.Second
)

func getJobPath(job BatchJobRequest) string {
	return pathJoin(batchJobPrefix, job.ID)
}

func (ri *batchJobInfo) getJobReportPath() (string, error) {
	var fileName string
	switch madmin.BatchJobType(ri.JobType) {
	case madmin.BatchJobReplicate:
		fileName = batchReplName
	case madmin.BatchJobKeyRotate:
		fileName = batchKeyRotationName
	case madmin.BatchJobExpire:
		fileName = batchExpireName
	default:
		return "", fmt.Errorf("unknown job type: %v", ri.JobType)
	}
	return pathJoin(batchJobReportsPrefix, ri.JobID, fileName), nil
}

func (ri *batchJobInfo) loadOrInit(ctx context.Context, api ObjectLayer, job BatchJobRequest) error {
	err := ri.load(ctx, api, job)
	if errors.Is(err, errNoSuchJob) {
		switch {
		case job.Replicate != nil:
			ri.Version = batchReplVersionV1
		case job.KeyRotate != nil:
			ri.Version = batchKeyRotateVersionV1
		case job.Expire != nil:
			ri.Version = batchExpireVersionV1
		}
		return nil
	}
	return err
}

func (ri *batchJobInfo) load(ctx context.Context, api ObjectLayer, job BatchJobRequest) error {
	path, err := job.getJobReportPath()
	if err != nil {
		batchLogIf(ctx, err)
		return err
	}
	return ri.loadByPath(ctx, api, path)
}

func (ri *batchJobInfo) loadByPath(ctx context.Context, api ObjectLayer, path string) error {
	var format, version uint16
	switch filepath.Base(path) {
	case batchReplName:
		version = batchReplVersionV1
		format = batchReplFormat
	case batchKeyRotationName:
		version = batchKeyRotateVersionV1
		format = batchKeyRotationFormat
	case batchExpireName:
		version = batchExpireVersionV1
		format = batchExpireFormat
	default:
		return errors.New("no supported batch job request specified")
	}

	data, err := readConfig(ctx, api, path)
	if err != nil {
		if errors.Is(err, errConfigNotFound) || isErrObjectNotFound(err) {
			return errNoSuchJob
		}
		return err
	}
	if len(data) == 0 {
		// Seems to be empty create a new batchRepl object.
		return nil
	}
	if len(data) <= 4 {
		return fmt.Errorf("%s: no data", ri.JobType)
	}
	// Read header
	switch binary.LittleEndian.Uint16(data[0:2]) {
	case format:
	default:
		return fmt.Errorf("%s: unknown format: %d", ri.JobType, binary.LittleEndian.Uint16(data[0:2]))
	}
	switch binary.LittleEndian.Uint16(data[2:4]) {
	case version, batchAuthorizedReportVersion:
	default:
		return fmt.Errorf("%s: unknown version: %d", ri.JobType, binary.LittleEndian.Uint16(data[2:4]))
	}

	ri.mu.Lock()
	defer ri.mu.Unlock()

	// OK, parse data.
	if _, err = ri.UnmarshalMsg(data[4:]); err != nil {
		return err
	}

	switch ri.Version {
	case batchReplVersionV1:
	default:
		return fmt.Errorf("unexpected batch %s meta version: %d", ri.JobType, ri.Version)
	}

	return nil
}

func (ri *batchJobInfo) clone() *batchJobInfo {
	ri.mu.RLock()
	defer ri.mu.RUnlock()

	return &batchJobInfo{
		Version:             ri.Version,
		JobID:               ri.JobID,
		JobType:             ri.JobType,
		RetryAttempts:       ri.RetryAttempts,
		Complete:            ri.Complete,
		Failed:              ri.Failed,
		StartTime:           ri.StartTime,
		LastUpdate:          ri.LastUpdate,
		Bucket:              ri.Bucket,
		Object:              ri.Object,
		Objects:             ri.Objects,
		ObjectsFailed:       ri.ObjectsFailed,
		DeleteMarkers:       ri.DeleteMarkers,
		DeleteMarkersFailed: ri.DeleteMarkersFailed,
		BytesTransferred:    ri.BytesTransferred,
		BytesFailed:         ri.BytesFailed,
		Attempts:            ri.Attempts,

		VersionsSkippedLocked: ri.VersionsSkippedLocked,
		KeysRefused:           ri.KeysRefused,
		FailureReason:         ri.FailureReason,
		PausedReason:          ri.PausedReason,
	}
}

// countItem counts the outcome of one item in the current attempt of a
// replicate job, which resets its counters before it retries.
func (ri *batchJobInfo) countItem(size int64, dmarker, success bool) {
	if ri == nil {
		return
	}
	ri.Attempts++
	switch {
	case success && dmarker:
		ri.DeleteMarkers++
	case success:
		ri.Objects++
		ri.BytesTransferred += size
	case dmarker:
		ri.DeleteMarkersFailed++
	default:
		ri.ObjectsFailed++
		ri.BytesFailed += size
	}
}

func (ri *batchJobInfo) updateAfter(ctx context.Context, api ObjectLayer, duration time.Duration, job BatchJobRequest) error {
	if ri == nil {
		return errInvalidArgument
	}
	now := UTCNow()
	ri.mu.Lock()
	var (
		format, version uint16
		jobTyp          string
	)

	if now.Sub(ri.LastUpdate) >= duration {
		switch job.Type() {
		case madmin.BatchJobReplicate:
			format = batchReplFormat
			version = batchReplVersion
			jobTyp = string(job.Type())
			ri.Version = batchReplVersionV1
		case madmin.BatchJobKeyRotate:
			format = batchKeyRotationFormat
			version = batchKeyRotateVersion
			jobTyp = string(job.Type())
			ri.Version = batchKeyRotateVersionV1
		case madmin.BatchJobExpire:
			format = batchExpireFormat
			version = batchExpireVersion
			jobTyp = string(job.Type())
			ri.Version = batchExpireVersionV1
		default:
			ri.mu.Unlock()
			return errInvalidArgument
		}
		if serverDebugLog {
			console.Debugf("%s: persisting info on drive: threshold:%s, %s:%#v\n", jobTyp, now.Sub(ri.LastUpdate), jobTyp, ri)
		}
		ri.LastUpdate = now

		if job.Submitter != nil {
			version = batchAuthorizedReportVersion
		}
		data := make([]byte, 4, ri.Msgsize()+4)

		// Initialize the header.
		binary.LittleEndian.PutUint16(data[0:2], format)
		binary.LittleEndian.PutUint16(data[2:4], version)

		buf, err := ri.MarshalMsg(data)
		ri.mu.Unlock()
		if err != nil {
			return err
		}
		path, err := ri.getJobReportPath()
		if err != nil {
			batchLogIf(ctx, err)
			return err
		}
		return saveConfig(ctx, api, path, buf)
	}
	ri.mu.Unlock()
	return nil
}

// expireFailures reports whether an expiration job failed to remove an
// object or a delete marker it matched.
func (ri *batchJobInfo) expireFailures() bool {
	return ri.ObjectsFailed > 0 || ri.DeleteMarkersFailed > 0
}

func (ri *batchJobInfo) trackCurrentBucketObject(bucket string, info ObjectInfo, success bool) {
	if ri == nil {
		return
	}

	ri.mu.Lock()
	defer ri.mu.Unlock()

	if success {
		ri.Bucket = bucket
		ri.Object = info.Name
	}
	ri.countItem(info.Size, info.DeleteMarker, success)
}

func (ri *batchJobInfo) trackCurrentBucketBatch(bucket string, batch []ObjectInfo) {
	if ri == nil {
		return
	}

	ri.mu.Lock()
	defer ri.mu.Unlock()

	ri.Bucket = bucket
	for i := range batch {
		ri.Object = batch[i].Name
		ri.countItem(batch[i].Size, batch[i].DeleteMarker, true)
	}
}

func (ri *batchJobInfo) resetReplicationAttempt() {
	ri.mu.Lock()
	defer ri.mu.Unlock()
	ri.Complete, ri.Failed = false, false
	ri.ObjectsFailed = 0
	ri.DeleteMarkersFailed = 0
	ri.Bucket = ""
	ri.Object = ""
	ri.Objects = 0
	ri.DeleteMarkers = 0
	ri.BytesFailed = 0
	ri.BytesTransferred = 0
	ri.VersionsSkippedLocked = 0
}

// Start start the batch replication job, resumes if there was a pending job via "job.ID"
func (r *BatchJobReplicateV1) Start(jobCtx context.Context, api ObjectLayer, job BatchJobRequest) error {
	ri := &batchJobInfo{
		JobID:     job.ID,
		JobType:   string(job.Type()),
		StartTime: job.Started,
	}
	if err := ri.loadOrInit(jobCtx, api, job); err != nil {
		return batchUnavailable("loading job progress", err)
	}
	if ri.Complete {
		return nil
	}
	if done, err := ri.startAuthorized(jobCtx, api, job); done || err != nil {
		return err
	}
	ri.resetReplicationAttempt()
	globalBatchJobsMetrics.save(job.ID, ri)

	retryAttempts := job.Replicate.Flags.Retry.Attempts
	if retryAttempts <= 0 {
		retryAttempts = batchReplJobDefaultRetries
	}
	delay := job.Replicate.Flags.Retry.Delay
	if delay <= 0 {
		delay = batchReplJobDefaultRetryDelay
	}

	rnd := rand.New(rand.NewSource(time.Now().UnixNano()))

	u, err := url.Parse(r.Target.Endpoint)
	if err != nil {
		return err
	}

	cred := r.Target.Creds

	c, err := minio.NewCore(u.Host, &minio.Options{
		Creds:        credentials.NewStaticV4(cred.AccessKey, cred.SecretKey, cred.SessionToken),
		Secure:       u.Scheme == "https",
		Transport:    getRemoteInstanceTransport(),
		BucketLookup: lookupStyle(r.Target.Path),
	})
	if err != nil {
		return err
	}

	c.SetAppInfo("silo-"+batchJobPrefix, r.APIVersion+" "+job.ID)

	reads := batchWalkFilterReads(r.Flags.Filter.Tags, r.Flags.Filter.Metadata)
	retry := false
	for attempts := 1; attempts <= retryAttempts; attempts++ {
		attempts := attempts
		var (
			walkCh = make(chan itemOrErr[ObjectInfo], 100)
			slowCh = make(chan itemOrErr[ObjectInfo], 100)
		)
		ctx, cancelCause := context.WithCancelCause(jobCtx)
		stop := func(err error) {
			if isBatchJobAuthzError(err) {
				ri.refuse(err)
			}
			cancelCause(err)
		}

		if r.Source.Snowball.Disable != nil && !*r.Source.Snowball.Disable && r.Source.Type.isMinio() && r.Target.Type.isMinio() {
			go func() {
				r.groupSnowballObjects(ctx, walkCh, slowCh, func(batch []ObjectInfo) {
					if err := r.writeAsArchive(ctx, api, c.Client, batch, r.Target.Prefix, job.Submitter); err != nil {
						if isBatchJobStopped(err) {
							stop(err)
							return
						}
						if ctx.Err() != nil {
							return
						}
						batchLogOnceIf(ctx, err, job.ID+"writeAsArchive")
						for _, b := range batch {
							slowCh <- itemOrErr[ObjectInfo]{Item: b}
						}
					} else {
						ri.trackCurrentBucketBatch(r.Source.Bucket, batch)
						globalBatchJobsMetrics.save(job.ID, ri)
						// persist in-memory state to disk after every 10secs.
						batchLogOnceIf(ctx, ri.updateAfter(ctx, api, 10*time.Second, job), job.ID+"updateAfter")
					}
				})
				xioutil.SafeClose(slowCh)
			}()
		} else {
			slowCh = walkCh
		}

		workerSize, err := strconv.Atoi(env.Get("_MINIO_BATCH_REPLICATION_WORKERS", strconv.Itoa(runtime.GOMAXPROCS(0)/2)))
		if err != nil {
			return err
		}

		wk, err := workers.New(workerSize)
		if err != nil {
			// invalid worker size.
			return err
		}

		walkQuorum := env.Get("_MINIO_BATCH_REPLICATION_WALK_QUORUM", "strict")
		if walkQuorum == "" {
			walkQuorum = "strict"
		}
		// one of source/target is s3, skip delete marker and all versions under the same object name.
		s3Type := r.Target.Type == BatchJobReplicateResourceS3 || r.Source.Type == BatchJobReplicateResourceS3

		selectFile := func(info FileInfo) bool {
			if ctx.Err() != nil || !r.matchesListing(info.IsLatest, info.ModTime) {
				return false
			}
			if err := reads.authorizeFile(ctx, job.Submitter, r.Source.Bucket, &info); err != nil {
				stop(err)
				return false
			}
			return r.Flags.Filter.matchesFileMetadata(&info)
		}
		go func() {
			prefixes := r.Source.Prefix.F()
			if len(prefixes) == 0 {
				prefixes = []string{""}
			}
			for _, prefix := range prefixes {
				prefixWalkCh := make(chan itemOrErr[ObjectInfo], 100)
				if err := api.Walk(ctx, r.Source.Bucket, prefix, prefixWalkCh, WalkOptions{
					Filter:   selectFile,
					AskDisks: walkQuorum,
				}); err != nil {
					cancelCause(batchListingError(err))
					xioutil.SafeClose(walkCh)
					return
				}
				for obj := range prefixWalkCh {
					walkCh <- obj
				}
			}
			xioutil.SafeClose(walkCh)
		}()

		prevObj := ""

		skipReplicate := false
		for res := range slowCh {
			if context.Cause(ctx) != nil {
				// Refused or canceled: schedule nothing more.
				continue
			}
			if res.Err != nil {
				cancelCause(batchListingError(res.Err))
				batchLogOnceIf(ctx, res.Err, job.ID+"res.Err")
				continue
			}
			result := res.Item
			if result.Name != prevObj {
				prevObj = result.Name
				skipReplicate = result.DeleteMarker && s3Type
			}
			if skipReplicate {
				continue
			}
			wk.Take()
			go func() {
				defer wk.Give()

				stopFn := globalBatchJobsMetrics.trace(batchJobMetricReplication, job.ID, attempts)
				success := true
				if err := r.ReplicateToTarget(ctx, api, c, result, retry, job.Submitter); err != nil {
					if isBatchJobStopped(err) {
						stop(err)
						return
					}
					if ctx.Err() != nil {
						return
					}
					// object must be deleted concurrently, allow these failures but do not count them
					if isErrVersionNotFound(err) || isErrObjectNotFound(err) {
						return
					}
					stopFn(result, err)
					batchLogOnceIf(ctx, err, job.ID+"ReplicateToTarget")
					success = false
				} else {
					stopFn(result, nil)
				}
				ri.trackCurrentBucketObject(r.Source.Bucket, result, success)
				globalBatchJobsMetrics.save(job.ID, ri)
				// persist in-memory state to disk after every 10secs.
				batchLogOnceIf(ctx, ri.updateAfter(ctx, api, 10*time.Second, job), job.ID+"updateAfter2")

				if wait := globalBatchConfig.ReplicationWait(); wait > 0 {
					time.Sleep(wait)
				}
			}()
		}
		wk.Wait()
		done, err := r.finishReplicationAttempt(ctx, cancelCause, api, job, ri, attempts, job.ID)
		if err != nil {
			return err
		}
		if done {
			break
		}
		wait := delay + time.Duration(rnd.Float64()*float64(delay))
		if err := ri.waitReplicationRetry(jobCtx, api, job, wait, attempts == retryAttempts); err != nil {
			return err
		}
		retry = true
	}

	return nil
}

//msgp:ignore batchReplicationJobError
type batchReplicationJobError struct {
	Code           string
	Description    string
	HTTPStatusCode int
	ObjectSize     int64
}

func (e batchReplicationJobError) Error() string {
	return e.Description
}

// Validate validates the job definition input
func (r *BatchJobReplicateV1) Validate(ctx context.Context, job BatchJobRequest, o ObjectLayer) error {
	if r == nil {
		return nil
	}

	if r.APIVersion != batchReplJobAPIVersion {
		return errInvalidArgument
	}

	if r.Source.Endpoint != "" && r.Target.Endpoint != "" {
		return errInvalidArgument
	}

	if r.Source.Creds.Empty() && r.Target.Creds.Empty() {
		return errInvalidArgument
	}

	if r.Source.Bucket == "" || r.Target.Bucket == "" {
		return errInvalidArgument
	}

	var isRemoteToLocal bool
	localBkt := r.Source.Bucket
	if r.Source.Endpoint != "" {
		localBkt = r.Target.Bucket
		isRemoteToLocal = true
	}
	info, err := o.GetBucketInfo(ctx, localBkt, BucketOptions{})
	if err != nil {
		if isErrBucketNotFound(err) {
			return batchReplicationJobError{
				Code:           "NoSuchSourceBucket",
				Description:    fmt.Sprintf("The specified bucket %s does not exist", localBkt),
				HTTPStatusCode: http.StatusNotFound,
			}
		}
		return err
	}

	if err := r.Source.Type.Validate(); err != nil {
		return err
	}
	if err := r.Source.Snowball.Validate(); err != nil {
		return err
	}

	if !r.Source.Creds.Empty() {
		if err := r.Source.Creds.Validate(); err != nil {
			return err
		}
	}
	if r.Target.Endpoint == "" && !r.Target.Creds.Empty() {
		return errInvalidArgument
	}

	if r.Source.Endpoint == "" && !r.Source.Creds.Empty() {
		return errInvalidArgument
	}

	if r.Source.Endpoint != "" && !r.Source.Type.isMinio() && !r.Source.ValidPath() {
		return errInvalidArgument
	}

	if r.Target.Endpoint != "" && !r.Target.Type.isMinio() && !r.Target.ValidPath() {
		return errInvalidArgument
	}

	if !r.Target.Creds.Empty() {
		if err := r.Target.Creds.Validate(); err != nil {
			return err
		}
	}

	if err := r.Target.Type.Validate(); err != nil {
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

	if err := r.Flags.Retry.Validate(); err != nil {
		return err
	}

	remoteEp := r.Target.Endpoint
	remoteBkt := r.Target.Bucket
	cred := r.Target.Creds
	pathStyle := r.Target.Path

	if r.Source.Endpoint != "" {
		remoteEp = r.Source.Endpoint
		cred = r.Source.Creds
		remoteBkt = r.Source.Bucket
		pathStyle = r.Source.Path
	}

	u, err := url.Parse(remoteEp)
	if err != nil {
		return err
	}

	c, err := minio.NewCore(u.Host, &minio.Options{
		Creds:        credentials.NewStaticV4(cred.AccessKey, cred.SecretKey, cred.SessionToken),
		Secure:       u.Scheme == "https",
		Transport:    getRemoteInstanceTransport(),
		BucketLookup: lookupStyle(pathStyle),
	})
	if err != nil {
		return err
	}
	c.SetAppInfo("silo-"+batchJobPrefix, r.APIVersion+" "+job.ID)

	vcfg, err := c.GetBucketVersioning(ctx, remoteBkt)
	if err != nil {
		if minio.ToErrorResponse(err).Code == "NoSuchBucket" {
			return batchReplicationJobError{
				Code:           "NoSuchTargetBucket",
				Description:    "The specified target bucket does not exist",
				HTTPStatusCode: http.StatusNotFound,
			}
		}
		return err
	}
	// if both source and target are minio instances
	minioType := r.Target.Type == BatchJobReplicateResourceMinIO && r.Source.Type == BatchJobReplicateResourceMinIO
	// If source has versioning enabled, target must have versioning enabled
	if minioType && ((info.Versioning && !vcfg.Enabled() && !isRemoteToLocal) || (!info.Versioning && vcfg.Enabled() && isRemoteToLocal)) {
		return batchReplicationJobError{
			Code: "InvalidBucketState",
			Description: fmt.Sprintf("The source '%s' has versioning enabled, target '%s' must have versioning enabled",
				r.Source.Bucket, r.Target.Bucket),
			HTTPStatusCode: http.StatusBadRequest,
		}
	}

	r.clnt = c
	return nil
}

// Type returns type of batch job, currently only supports 'replicate'
func (j BatchJobRequest) Type() madmin.BatchJobType {
	switch {
	case j.Replicate != nil:
		return madmin.BatchJobReplicate
	case j.KeyRotate != nil:
		return madmin.BatchJobKeyRotate
	case j.Expire != nil:
		return madmin.BatchJobExpire
	}
	return madmin.BatchJobType("unknown")
}

// Validate validates the current job, used by 'save()' before
// persisting the job request
func (j BatchJobRequest) Validate(ctx context.Context, o ObjectLayer) error {
	switch {
	case j.Replicate != nil:
		return j.Replicate.Validate(ctx, j, o)
	case j.KeyRotate != nil:
		return j.KeyRotate.Validate(ctx, j, o)
	case j.Expire != nil:
		return j.Expire.Validate(ctx, j, o)
	}
	return errInvalidArgument
}

func (j BatchJobRequest) delete(ctx context.Context, api ObjectLayer) error {
	err := deleteConfig(ctx, api, getJobPath(j))
	if errors.Is(err, errConfigNotFound) {
		return nil
	}
	return err
}

func (j BatchJobRequest) getJobReportPath() (string, error) {
	var fileName string
	switch {
	case j.Replicate != nil:
		fileName = batchReplName
	case j.KeyRotate != nil:
		fileName = batchKeyRotationName
	case j.Expire != nil:
		fileName = batchExpireName
	default:
		return "", errors.New("unknown job type")
	}
	return pathJoin(batchJobReportsPrefix, j.ID, fileName), nil
}

func (j *BatchJobRequest) save(ctx context.Context, api ObjectLayer) error {
	if j.Replicate == nil && j.KeyRotate == nil && j.Expire == nil {
		return errInvalidArgument
	}

	if err := j.Validate(ctx, api); err != nil {
		return err
	}

	var prefix []byte
	if j.Submitter != nil {
		prefix = []byte(batchJobEnvelope)
	}
	job, err := j.MarshalMsg(prefix)
	if err != nil {
		return err
	}

	return saveConfig(ctx, api, getJobPath(*j), job)
}

func (j *BatchJobRequest) load(ctx context.Context, api ObjectLayer, name string) error {
	if j == nil {
		return nil
	}

	job, err := readConfig(ctx, api, name)
	if err != nil {
		if errors.Is(err, errConfigNotFound) || isErrObjectNotFound(err) {
			err = errNoSuchJob
		}
		return err
	}

	if bytes.HasPrefix(job, []byte("SILO-BATCH")) {
		if !bytes.HasPrefix(job, []byte(batchJobEnvelope)) {
			return fmt.Errorf("%w: unsupported batch job envelope version", errInvalidBatchJobManifest)
		}
		job = job[len(batchJobEnvelope):]
	}
	_, err = j.UnmarshalMsg(job)
	if err != nil {
		return fmt.Errorf("%w: %v", errInvalidBatchJobManifest, err)
	}
	if j.ID == "" {
		return fmt.Errorf("%w: missing job ID", errInvalidBatchJobManifest)
	}
	return nil
}

func batchReplicationOpts(ctx context.Context, sc string, objInfo ObjectInfo) (putOpts minio.PutObjectOptions, isMP bool, err error) {
	// TODO: support custom storage class for remote replication
	putOpts, isMP, err = putReplicationOpts(ctx, "", objInfo)
	if err != nil {
		return putOpts, isMP, err
	}
	putOpts.Internal = minio.AdvancedPutOptions{
		SourceVersionID:    objInfo.VersionID,
		SourceMTime:        objInfo.ModTime,
		SourceETag:         objInfo.ETag,
		ReplicationRequest: true,
	}
	// Batch uploads use ordinary PUT retention rules, which require a
	// future date. Omit expired retention independently of any legal hold.
	// Leave incomplete or unknown settings for the target to validate.
	if !putOpts.RetainUntilDate.IsZero() && objectlock.RetMode(putOpts.Mode).Valid() {
		if now, clockErr := objectlock.UTCNowNTP(); clockErr == nil && putOpts.RetainUntilDate.Before(now) {
			putOpts.Mode = ""
			putOpts.RetainUntilDate = time.Time{}
		}
	}
	return putOpts, isMP, nil
}

// ListBatchJobs - lists all currently active batch jobs, optionally takes {jobType}
// input to list only active batch jobs of 'jobType'
func (a adminAPIHandlers) ListBatchJobs(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	objectAPI, _ := validateAdminReq(ctx, w, r, policy.ListBatchJobsAction)
	if objectAPI == nil {
		return
	}

	jobType := r.Form.Get("jobType")

	resultCh := make(chan itemOrErr[ObjectInfo])

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	if err := objectAPI.Walk(ctx, minioMetaBucket, batchJobPrefix, resultCh, WalkOptions{}); err != nil {
		writeErrorResponseJSON(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	listResult := madmin.ListBatchJobsResult{}
	for result := range resultCh {
		if result.Err != nil {
			writeErrorResponseJSON(ctx, w, toAPIError(ctx, result.Err), r.URL)
			return
		}
		if strings.HasPrefix(result.Item.Name, batchJobReportsPrefix+slashSeparator) {
			continue
		}
		req := &BatchJobRequest{}
		if err := req.load(ctx, objectAPI, result.Item.Name); err != nil {
			if !errors.Is(err, errNoSuchJob) {
				batchLogIf(ctx, err)
			}
			continue
		}

		if jobType == string(req.Type()) || jobType == "" {
			listResult.Jobs = append(listResult.Jobs, madmin.BatchJobResult{
				ID:      req.ID,
				Type:    req.Type(),
				Started: req.Started,
				User:    req.User,
				Elapsed: time.Since(req.Started),
			})
		}
	}

	batchLogIf(ctx, json.NewEncoder(w).Encode(&listResult))
}

// BatchJobStatus - returns the status of a batch job saved in the disk
func (a adminAPIHandlers) BatchJobStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	objectAPI, _ := validateAdminReq(ctx, w, r, policy.ListBatchJobsAction)
	if objectAPI == nil {
		return
	}

	jobID := r.Form.Get("jobId")
	if jobID == "" {
		writeErrorResponseJSON(ctx, w, toAPIError(ctx, errInvalidArgument), r.URL)
		return
	}

	req := BatchJobRequest{ID: jobID}
	if i := strings.Index(jobID, "-"); i > 0 {
		switch madmin.BatchJobType(jobID[:i]) {
		case madmin.BatchJobReplicate:
			req.Replicate = &BatchJobReplicateV1{}
		case madmin.BatchJobKeyRotate:
			req.KeyRotate = &BatchJobKeyRotateV1{}
		case madmin.BatchJobExpire:
			req.Expire = &BatchJobExpire{}
		default:
			writeErrorResponseJSON(ctx, w, toAPIError(ctx, errors.New("job ID format unrecognized")), r.URL)
			return
		}
	}

	ri := &batchJobInfo{}
	if err := ri.load(ctx, objectAPI, req); err != nil {
		if !errors.Is(err, errNoSuchJob) {
			batchLogIf(ctx, err)
		}
		writeErrorResponseJSON(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	buf, err := json.Marshal(batchJobStatus{LastMetric: ri.statusMetric()})
	if err != nil {
		batchLogIf(ctx, err)
		writeErrorResponseJSON(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	w.Write(buf)
}

var errNoSuchJob = errors.New("no such job")

var errInvalidBatchJobManifest = errors.New("invalid batch job manifest")

// DescribeBatchJob returns the currently active batch job definition
func (a adminAPIHandlers) DescribeBatchJob(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	objectAPI, _ := validateAdminReq(ctx, w, r, policy.DescribeBatchJobAction)
	if objectAPI == nil {
		return
	}

	jobID := r.Form.Get("jobId")
	if jobID == "" {
		writeErrorResponseJSON(ctx, w, toAPIError(ctx, errInvalidArgument), r.URL)
		return
	}

	req := &BatchJobRequest{}
	if err := req.load(ctx, objectAPI, pathJoin(batchJobPrefix, jobID)); err != nil {
		if !errors.Is(err, errNoSuchJob) {
			batchLogIf(ctx, err)
		}

		writeErrorResponseJSON(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	// Remove sensitive fields.
	out, err := req.redacted()
	if err != nil {
		batchLogIf(ctx, err)
		writeErrorResponseJSON(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	buf, err := yaml.Marshal(out)
	if err != nil {
		batchLogIf(ctx, err)
		writeErrorResponseJSON(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	w.Write(buf)
}

var _ yaml.Unmarshaler = &BatchJobRequest{}

// UnmarshalYAML checks alias expansion before decoding any job fields.
// Nested UnmarshalYAML methods use Node.Decode, each with its own counters.
func (j *BatchJobRequest) UnmarshalYAML(node *yaml.Node) error {
	return j.decodeYAML(node, maxBatchJobAliasedNodes)
}

func (j *BatchJobRequest) decodeYAML(root *yaml.Node, remainingAliasedNodes int) error {
	active := make(map[*yaml.Node]bool)
	var walk func(node, alias *yaml.Node) error
	walk = func(node, alias *yaml.Node) error {
		if alias != nil {
			if remainingAliasedNodes == 0 {
				return BatchJobYamlErr{
					line: alias.Line, col: alias.Column,
					msg: "batch job definition contains too many aliased nodes",
				}
			}
			remainingAliasedNodes--
		}
		if node.Kind == yaml.AliasNode {
			// Leave recursive references to the YAML decoder. Only skip
			// active aliases so each independent use counts again.
			if node.Alias == nil || active[node] {
				return nil
			}
			active[node] = true
			err := walk(node.Alias, node)
			delete(active, node)
			return err
		}
		for _, child := range node.Content {
			if err := walk(child, alias); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(root, nil); err != nil {
		return err
	}

	type request BatchJobRequest
	return root.Decode((*request)(j))
}

var errBatchJobTooLarge = errors.New("batch job definition is too large")

// validateDefinition checks the submitted job before adding defaults and server metadata.
func (j *BatchJobRequest) validateDefinition(maxSize int) error {
	if j.jobSections() != 1 {
		return errBatchJobSections
	}
	// MessagePack writes shared YAML values once per occurrence. Check the
	// same size estimate MarshalMsg uses to reserve space for the job.
	if j.Msgsize() > maxSize {
		return errBatchJobTooLarge
	}
	return nil
}

// StartBatchJob queue a new job for execution
func (a adminAPIHandlers) StartBatchJob(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	objectAPI, creds, submitter := validateBatchJobAdminReq(ctx, w, r)
	if objectAPI == nil {
		return
	}

	buf, err := io.ReadAll(xioutil.HardLimitReader(r.Body, maxBatchJobBodySize))
	if err != nil {
		writeErrorResponseJSON(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	user := creds.AccessKey
	if creds.ParentUser != "" {
		user = creds.ParentUser
	}

	job := &BatchJobRequest{}
	if err = yaml.Unmarshal(buf, job); err != nil {
		var yamlErr BatchJobYamlErr
		if errors.As(err, &yamlErr) {
			writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErrWithErr(ErrInvalidRequest, yamlErr), r.URL)
		} else {
			writeErrorResponseJSON(ctx, w, toAPIError(ctx, err), r.URL)
		}
		return
	}
	if err := job.validateDefinition(maxBatchJobEncodedSize); err != nil {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErrWithErr(ErrInvalidRequest, err), r.URL)
		return
	}

	// Fill with default values
	if job.Replicate != nil {
		if job.Replicate.Source.Snowball.Disable == nil {
			job.Replicate.Source.Snowball.Disable = ptr(false)
		}
		if job.Replicate.Source.Snowball.Batch == nil {
			job.Replicate.Source.Snowball.Batch = ptr(100)
		}
		if job.Replicate.Source.Snowball.InMemory == nil {
			job.Replicate.Source.Snowball.InMemory = ptr(true)
		}
		if job.Replicate.Source.Snowball.Compress == nil {
			job.Replicate.Source.Snowball.Compress = ptr(false)
		}
		if job.Replicate.Source.Snowball.SmallerThan == nil {
			job.Replicate.Source.Snowball.SmallerThan = ptr("5MiB")
		}
		if job.Replicate.Source.Snowball.SkipErrs == nil {
			job.Replicate.Source.Snowball.SkipErrs = ptr(true)
		}
	}

	// The job acts as the credential that submits it, and only as far as
	// that credential may act on the job's buckets.
	job.Submitter = submitter
	if err := submitter.authorize(ctx, job.startAuthzRequests()...); err != nil {
		apiErr := toAPIError(ctx, err)
		if isBatchJobAuthzError(err) {
			apiErr = errorCodes.ToAPIErrWithErr(ErrAccessDenied, err)
		} else if isBatchJobUnavailable(err) {
			apiErr = batchServiceUnavailable(err)
		}
		writeErrorResponseJSON(ctx, w, apiErr, r.URL)
		return
	}

	//  Validate the incoming job request
	if err := job.Validate(ctx, objectAPI); err != nil {
		writeErrorResponseJSON(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	job.ID = fmt.Sprintf("%s-%s%s%d", job.Type(), shortuuid.New(), getKeySeparator(), GetProxyEndpointLocalIndex(globalProxyEndpoints))
	job.User = user
	job.Started = time.Now()

	if err := job.save(ctx, objectAPI); err != nil {
		writeErrorResponseJSON(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	if err = globalBatchJobPool.queueJob(job); err != nil {
		// Admission failed (normally shutdown). Do not leave an unacknowledged
		// manifest that could start after restart.
		if deleteErr := job.delete(ctx, objectAPI); deleteErr != nil {
			batchLogIf(ctx, deleteErr)
		}
		writeErrorResponseJSON(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	buf, err = json.Marshal(&madmin.BatchJobResult{
		ID:      job.ID,
		Type:    job.Type(),
		Started: job.Started,
		User:    job.User,
	})
	if err != nil {
		writeErrorResponseJSON(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}

	writeSuccessResponseJSON(w, buf)
}

// CancelBatchJob cancels a job in progress
func (a adminAPIHandlers) CancelBatchJob(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	objectAPI, _ := validateAdminReq(ctx, w, r, policy.CancelBatchJobAction)
	if objectAPI == nil {
		return
	}

	jobID := r.Form.Get("id")
	if jobID == "" {
		writeErrorResponseJSON(ctx, w, toAPIError(ctx, errInvalidArgument), r.URL)
		return
	}

	if _, proxied, _ := proxyRequestByToken(ctx, w, r, jobID, true); proxied {
		return
	}

	if err := globalBatchJobPool.cancelJob(jobID); err != nil {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErrWithErr(ErrInvalidRequest, err), r.URL)
		return
	}

	j := BatchJobRequest{
		ID: jobID,
	}

	if err := j.delete(ctx, objectAPI); err != nil {
		writeErrorResponseJSON(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	writeSuccessNoContent(w)
}

//msgp:ignore BatchJobPool

// BatchJobPool batch job pool
type BatchJobPool struct {
	ctx           context.Context
	objLayer      ObjectLayer
	mu            sync.Mutex
	jobCh         chan *BatchJobRequest
	jmu           sync.Mutex // protects jobOwners and discoveryDone
	jobOwners     map[string]*batchJobOwner
	discoveryDone bool
	workerKillCh  chan struct{}
	workerSize    int
}

var globalBatchJobPool *BatchJobPool

// newBatchJobPool creates a pool of job manifest workers of specified size
func newBatchJobPool(ctx context.Context, o ObjectLayer, workers int) *BatchJobPool {
	jpool := &BatchJobPool{
		ctx:          ctx,
		objLayer:     o,
		jobCh:        make(chan *BatchJobRequest, 10000),
		workerKillCh: make(chan struct{}, workers),
		jobOwners:    make(map[string]*batchJobOwner),
	}
	jpool.ResizeWorkers(workers)
	go jpool.retryLoop()

	cleanupWindow := time.Duration(globalEndpoints.NEndpoints()) * time.Hour
	go func() {
		// Stagger startup scans like the first retry. The report cleanup
		// interval can be hours per endpoint, too long for pending jobs.
		jpool.resume(func() time.Duration { return batchJobRetryDelay(0) })
		jpool.cleanupReports(func() time.Duration {
			return time.Duration(rand.Float64() * float64(cleanupWindow))
		})
	}()

	return jpool
}

func (j *BatchJobPool) cleanupReports(randomWait func() time.Duration) {
	t := time.NewTimer(randomWait())
	defer t.Stop()

	for {
		select {
		case <-j.ctx.Done():
			return
		case <-t.C:
			results := make(chan itemOrErr[ObjectInfo], 100)
			ctx, cancel := context.WithCancel(j.ctx)
			if err := j.objLayer.Walk(ctx, minioMetaBucket, batchJobReportsPrefix, results, WalkOptions{}); err != nil {
				batchLogIf(j.ctx, err)
				cancel()
				t.Reset(randomWait())
				continue
			}
			for result := range results {
				if result.Err != nil {
					batchLogIf(j.ctx, result.Err)
					continue
				}
				ri := &batchJobInfo{}
				if err := ri.loadByPath(ctx, j.objLayer, result.Item.Name); err != nil {
					batchLogIf(ctx, err)
					continue
				}
				if (ri.Complete || ri.Failed) && time.Since(ri.LastUpdate) > oldJobsExpiration {
					// Remove the job before its report, so that a finished
					// job is never resumed without its outcome.
					if ri.JobID != "" {
						if err := (BatchJobRequest{ID: ri.JobID}).delete(ctx, j.objLayer); err != nil {
							batchLogIf(ctx, err)
							continue
						}
					}
					deleteConfig(ctx, j.objLayer, result.Item.Name)
				}
			}

			cancel()
			t.Reset(randomWait())
		}
	}
}

func (j *BatchJobPool) resume(randomWait func() time.Duration) {
	defer j.finishDiscovery()
	timer := time.NewTimer(randomWait())
	defer timer.Stop()
	// A retry scans the manifest prefix again, but only unadmitted paths may
	// create owners. A worker can finish (and release ownership) before a
	// later scan; re-admitting that manifest could rerun a failed partial job.
	admitted := make(map[string]struct{})
	for retries := uint(0); ; retries++ {
		select {
		case <-j.ctx.Done():
			return
		case <-timer.C:
		}
		if !j.resumeOnce(admitted) {
			return
		}
		timer.Reset(batchJobRetryDelay(retries))
	}
}

// resumeOnce returns whether discovery was incomplete. Already removed or
// canceled manifests are settled; uncertain reads remain eligible for retry.
func (j *BatchJobPool) resumeOnce(admitted map[string]struct{}) bool {
	results := make(chan itemOrErr[ObjectInfo], 100)
	ctx, cancel := context.WithCancel(j.ctx)
	defer cancel()
	if err := j.objLayer.Walk(ctx, minioMetaBucket, batchJobPrefix, results, WalkOptions{}); err != nil {
		batchLogIf(j.ctx, err)
		return true
	}
	incomplete := false
	for {
		var result itemOrErr[ObjectInfo]
		select {
		case <-ctx.Done():
			return false
		case next, ok := <-results:
			if !ok {
				return incomplete
			}
			result = next
		}
		if result.Err != nil {
			batchLogIf(j.ctx, result.Err)
			incomplete = true
			continue
		}
		if strings.HasPrefix(result.Item.Name, batchJobReportsPrefix+slashSeparator) {
			continue
		}
		// ignore batch-replicate.bin and batch-rotate.bin entries
		if strings.HasSuffix(result.Item.Name, slashSeparator) {
			continue
		}
		if _, ok := admitted[result.Item.Name]; ok {
			continue
		}
		req := &BatchJobRequest{}
		if err := req.load(ctx, j.objLayer, result.Item.Name); err != nil {
			if !errors.Is(err, errNoSuchJob) {
				batchLogIf(ctx, err)
				// Unsupported or malformed definitions cannot recover through
				// another storage read. Keep them on disk for inspection, but
				// do not let one prevent discovery and report cleanup finishing.
				if !errors.Is(err, errInvalidBatchJobManifest) {
					incomplete = true
				}
			}
			continue
		}
		_, nodeIdx := parseRequestToken(req.ID)
		if nodeIdx > -1 && GetProxyEndpointLocalIndex(globalProxyEndpoints) != nodeIdx {
			// This job doesn't belong on this node.
			continue
		}
		if err := j.queueJob(req); err != nil {
			if errors.Is(err, context.Canceled) {
				// A tombstone is authoritative even if Walk saw the manifest
				// before cancellation removed it from storage.
				continue
			}
			batchLogIf(ctx, err)
			incomplete = true
			continue
		}
		admitted[result.Item.Name] = struct{}{}
	}
}

// AddWorker adds a replication worker to the pool
func (j *BatchJobPool) AddWorker() {
	if j == nil {
		return
	}
	for {
		select {
		case <-j.ctx.Done():
			return
		case job, ok := <-j.jobCh:
			if !ok {
				return
			}
			if !j.beginJob(job) {
				continue
			}
			var err error
			switch {
			case job.Replicate != nil:
				if job.Replicate.RemoteToLocal() {
					err = job.Replicate.StartFromSource(job.ctx, j.objLayer, *job)
				} else {
					err = job.Replicate.Start(job.ctx, j.objLayer, *job)
				}
			case job.KeyRotate != nil:
				err = job.KeyRotate.Start(job.ctx, j.objLayer, *job)
			case job.Expire != nil:
				err = job.Expire.Start(job.ctx, j.objLayer, *job)
			}
			if err != nil {
				batchLogIf(j.ctx, err)
			}
			j.finishJob(job, err)
		case <-j.workerKillCh:
			return
		}
	}
}

// ResizeWorkers sets replication workers pool to new size
func (j *BatchJobPool) ResizeWorkers(n int) {
	if j == nil {
		return
	}

	j.mu.Lock()
	defer j.mu.Unlock()

	for j.workerSize < n {
		j.workerSize++
		go j.AddWorker()
	}
	for j.workerSize > n {
		j.workerSize--
		go func() {
			select {
			case j.workerKillCh <- struct{}{}:
			case <-j.ctx.Done():
			}
		}()
	}
}

func (j *BatchJobPool) queueJob(req *BatchJobRequest) error {
	if j == nil || req == nil || req.ID == "" {
		return errInvalidArgument
	}
	j.jmu.Lock()
	defer j.jmu.Unlock()
	if err := j.ctx.Err(); err != nil {
		return err
	}
	if owner := j.jobOwners[req.ID]; owner != nil {
		if owner.state == "canceled" {
			return context.Canceled
		}
		return nil
	}
	if j.jobOwners == nil {
		j.jobOwners = make(map[string]*batchJobOwner)
	}
	jctx, jcancel := context.WithCancel(j.ctx)
	req.ctx = jctx
	owner := &batchJobOwner{req: req, cancel: jcancel, state: "queued"}
	j.jobOwners[req.ID] = owner
	// A full channel retains explicit pending work owned by the scheduler.
	// The durable submission still succeeds and cannot become ownerless.
	select {
	case j.jobCh <- req:
	default:
		owner.state = "paused"
	}
	return nil
}

func (j *BatchJobPool) cancelJob(jobID string) error {
	if j == nil {
		return errInvalidArgument
	}
	j.jmu.Lock()
	defer j.jmu.Unlock()
	if owner := j.jobOwners[jobID]; owner != nil {
		if owner.cancel != nil {
			owner.cancel()
		}
		j.jobOwners[jobID] = &batchJobOwner{state: "canceled"}
		return nil
	}
	// Only startup discovery admits a manifest this node does not own yet.
	// A cancellation before that admission leaves a record that fences it;
	// once discovery has finished, nothing admits the ID again (submissions
	// use new IDs), so an unknown ID leaves no record to accumulate.
	if !j.discoveryDone {
		if j.jobOwners == nil {
			j.jobOwners = make(map[string]*batchJobOwner)
		}
		j.jobOwners[jobID] = &batchJobOwner{state: "canceled"}
	}
	return nil
}

// One owner record spans queued, running and paused attempts. The request
// pointer is the generation token. Canceled records fence stale requests until
// shutdown. Terminal records fence discovery until the startup scan finishes.
//
//msgp:ignore batchJobOwner
type batchJobOwner struct {
	req     *BatchJobRequest
	cancel  context.CancelFunc
	state   string
	retries uint
	due     time.Time
}

func (j *BatchJobPool) beginJob(job *BatchJobRequest) bool {
	j.jmu.Lock()
	defer j.jmu.Unlock()
	o := j.jobOwners[job.ID]
	if o == nil || o.req != job || o.state != "queued" || job.ctx.Err() != nil || j.ctx.Err() != nil {
		return false
	}
	o.state = "running"
	return true
}

func (j *BatchJobPool) finishJob(job *BatchJobRequest, err error) {
	j.jmu.Lock()
	defer j.jmu.Unlock()
	o := j.jobOwners[job.ID]
	if o == nil || o.req != job || o.state != "running" {
		return
	}
	if isBatchJobUnavailable(err) && job.ctx.Err() == nil && j.ctx.Err() == nil {
		o.due = time.Now().Add(batchJobRetryDelay(o.retries))
		o.retries++
		o.state = "paused"
		return
	}
	o.cancel()
	if j.discoveryDone {
		delete(j.jobOwners, job.ID)
	} else {
		j.jobOwners[job.ID] = &batchJobOwner{state: "terminal"}
	}
}

func (j *BatchJobPool) finishDiscovery() {
	j.jmu.Lock()
	defer j.jmu.Unlock()
	j.discoveryDone = true
	for id, owner := range j.jobOwners {
		if owner.state == "terminal" {
			delete(j.jobOwners, id)
		}
	}
}

func batchJobRetryDelay(retries uint) time.Duration {
	delay := 30 * time.Second * time.Duration(1<<min(retries, 4))
	return delay/2 + time.Duration(rand.Float64()*float64(delay))
}

func (j *BatchJobPool) retryDue(now time.Time) {
	j.jmu.Lock()
	defer j.jmu.Unlock()
	if j.ctx.Err() != nil {
		return
	}
	for _, o := range j.jobOwners {
		if o.state != "paused" || now.Before(o.due) || o.req.ctx.Err() != nil {
			continue
		}
		select {
		case j.jobCh <- o.req:
			o.state = "queued"
		default:
		}
	}
}

func (j *BatchJobPool) retryLoop() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-j.ctx.Done():
			return
		case now := <-ticker.C:
			j.retryDue(now)
		}
	}
}

//msgp:ignore batchJobMetrics
type batchJobMetrics struct {
	sync.RWMutex
	metrics map[string]*batchJobInfo
}

//msgp:ignore batchJobMetric
//go:generate stringer -type=batchJobMetric -trimprefix=batchJobMetric $GOFILE
type batchJobMetric uint8

const (
	batchJobMetricReplication batchJobMetric = iota
	batchJobMetricKeyRotation
	batchJobMetricExpire
)

func batchJobTrace(d batchJobMetric, job string, startTime time.Time, duration time.Duration, info objTraceInfoer, attempts int, err error) madmin.TraceInfo {
	var errStr string
	if err != nil {
		errStr = err.Error()
	}
	traceType := madmin.TraceBatchReplication
	switch d {
	case batchJobMetricKeyRotation:
		traceType = madmin.TraceBatchKeyRotation
	case batchJobMetricExpire:
		traceType = madmin.TraceBatchExpire
	}
	funcName := fmt.Sprintf("%s() (job-name=%s)", d.String(), job)
	if attempts > 0 {
		funcName = fmt.Sprintf("%s() (job-name=%s,attempts=%s)", d.String(), job, humanize.Ordinal(attempts))
	}
	return madmin.TraceInfo{
		TraceType: traceType,
		Time:      startTime,
		NodeName:  globalLocalNodeName,
		FuncName:  funcName,
		Duration:  duration,
		Path:      fmt.Sprintf("%s (versionID=%s)", info.TraceObjName(), info.TraceVersionID()),
		Error:     errStr,
	}
}

func (ri *batchJobInfo) metric() madmin.JobMetric {
	m := madmin.JobMetric{
		JobID:         ri.JobID,
		JobType:       ri.JobType,
		StartTime:     ri.StartTime,
		LastUpdate:    ri.LastUpdate,
		RetryAttempts: ri.RetryAttempts,
		Complete:      ri.Complete,
		Failed:        ri.Failed,
	}

	switch ri.JobType {
	case string(madmin.BatchJobReplicate):
		m.Replicate = &madmin.ReplicateInfo{
			Bucket:              ri.Bucket,
			Object:              ri.Object,
			Objects:             ri.Objects,
			DeleteMarkers:       ri.DeleteMarkers,
			ObjectsFailed:       ri.ObjectsFailed,
			DeleteMarkersFailed: ri.DeleteMarkersFailed,
			BytesTransferred:    ri.BytesTransferred,
			BytesFailed:         ri.BytesFailed,
		}
	case string(madmin.BatchJobKeyRotate):
		m.KeyRotate = &madmin.KeyRotationInfo{
			Bucket:        ri.Bucket,
			Object:        ri.Object,
			Objects:       ri.Objects,
			ObjectsFailed: ri.ObjectsFailed,
		}
	case string(madmin.BatchJobExpire):
		m.Expired = &madmin.ExpirationInfo{
			Bucket:              ri.Bucket,
			Object:              ri.Object,
			Objects:             ri.Objects,
			DeleteMarkers:       ri.DeleteMarkers,
			ObjectsFailed:       ri.ObjectsFailed,
			DeleteMarkersFailed: ri.DeleteMarkersFailed,
		}
	}

	return m
}

func (m *batchJobMetrics) report(jobID string) (metrics *batchJobMetricsReport) {
	metrics = &batchJobMetricsReport{CollectedAt: time.Now(), Jobs: make(map[string]batchJobStatusMetric)}
	m.RLock()
	defer m.RUnlock()

	if jobID != "" {
		if job, ok := m.metrics[jobID]; ok {
			metrics.Jobs[jobID] = job.statusMetric()
		}
		return metrics
	}

	for id, job := range m.metrics {
		metrics.Jobs[id] = job.statusMetric()
	}
	return metrics
}

// keep job metrics for some time after the job is completed
// in-case some one wants to look at the older results.
func (m *batchJobMetrics) purgeJobMetrics() {
	t := time.NewTicker(6 * time.Hour)
	defer t.Stop()

	for {
		select {
		case <-GlobalContext.Done():
			return
		case <-t.C:
			var toDeleteJobMetrics []string
			m.RLock()
			for id, metrics := range m.metrics {
				if time.Since(metrics.LastUpdate) > oldJobsExpiration && (metrics.Complete || metrics.Failed) {
					toDeleteJobMetrics = append(toDeleteJobMetrics, id)
				}
			}
			m.RUnlock()
			for _, jobID := range toDeleteJobMetrics {
				m.delete(jobID)
				j := BatchJobRequest{
					ID: jobID,
				}
				j.delete(GlobalContext, newObjectLayerFn())
			}
		}
	}
}

// load metrics from disk on startup
func (m *batchJobMetrics) init(ctx context.Context, objectAPI ObjectLayer) error {
	resultCh := make(chan itemOrErr[ObjectInfo])

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	if err := objectAPI.Walk(ctx, minioMetaBucket, batchJobReportsPrefix, resultCh, WalkOptions{}); err != nil {
		return err
	}

	for result := range resultCh {
		if result.Err != nil {
			return result.Err
		}
		ri := &batchJobInfo{}
		if err := ri.loadByPath(ctx, objectAPI, result.Item.Name); err != nil {
			if !errors.Is(err, errNoSuchJob) {
				batchLogIf(ctx, err)
			}
			continue
		}
		m.metrics[ri.JobID] = ri
	}
	return nil
}

func (m *batchJobMetrics) delete(jobID string) {
	m.Lock()
	defer m.Unlock()

	delete(m.metrics, jobID)
}

func (m *batchJobMetrics) save(jobID string, ri *batchJobInfo) {
	m.Lock()
	defer m.Unlock()

	m.metrics[jobID] = ri.clone()
}

type objTraceInfoer interface {
	TraceObjName() string
	TraceVersionID() string
}

// TraceObjName returns name of object being traced
func (td ObjectToDelete) TraceObjName() string {
	return td.ObjectName
}

// TraceVersionID returns version-id of object being traced
func (td ObjectToDelete) TraceVersionID() string {
	return td.VersionID
}

// TraceObjName returns name of object being traced
func (oi ObjectInfo) TraceObjName() string {
	return oi.Name
}

// TraceVersionID returns version-id of object being traced
func (oi ObjectInfo) TraceVersionID() string {
	return oi.VersionID
}

func (m *batchJobMetrics) trace(d batchJobMetric, job string, attempts int) func(info objTraceInfoer, err error) {
	startTime := time.Now()
	return func(info objTraceInfoer, err error) {
		duration := time.Since(startTime)
		if globalTrace.NumSubscribers(madmin.TraceBatch) > 0 {
			globalTrace.Publish(batchJobTrace(d, job, startTime, duration, info, attempts, err))
			return
		}
		switch d {
		case batchJobMetricReplication:
			if globalTrace.NumSubscribers(madmin.TraceBatchReplication) > 0 {
				globalTrace.Publish(batchJobTrace(d, job, startTime, duration, info, attempts, err))
			}
		case batchJobMetricKeyRotation:
			if globalTrace.NumSubscribers(madmin.TraceBatchKeyRotation) > 0 {
				globalTrace.Publish(batchJobTrace(d, job, startTime, duration, info, attempts, err))
			}
		case batchJobMetricExpire:
			if globalTrace.NumSubscribers(madmin.TraceBatchExpire) > 0 {
				globalTrace.Publish(batchJobTrace(d, job, startTime, duration, info, attempts, err))
			}
		}
	}
}

func lookupStyle(s string) minio.BucketLookupType {
	var lookup minio.BucketLookupType
	switch s {
	case "on":
		lookup = minio.BucketLookupPath
	case "off":
		lookup = minio.BucketLookupDNS
	default:
		lookup = minio.BucketLookupAuto
	}
	return lookup
}

// BatchJobPrefix - to support prefix field yaml unmarshalling with string or slice of strings
type BatchJobPrefix []string

var _ yaml.Unmarshaler = &BatchJobPrefix{}

// UnmarshalYAML - to support prefix field yaml unmarshalling with string or slice of strings
func (b *BatchJobPrefix) UnmarshalYAML(value *yaml.Node) error {
	// try slice first
	tmpSlice := []string{}
	if err := value.Decode(&tmpSlice); err == nil {
		*b = tmpSlice
		return nil
	}
	// try string
	tmpStr := ""
	if err := value.Decode(&tmpStr); err == nil {
		*b = []string{tmpStr}
		return nil
	}
	return fmt.Errorf("unable to decode %s", value.Value)
}

// F - return prefix(es) as slice
func (b *BatchJobPrefix) F() []string {
	return *b
}
