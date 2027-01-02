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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/textproto"
	"strings"
	"sync"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/tags"
	"github.com/minio/minio/internal/crypto"
	"github.com/minio/minio/internal/hash"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/minio/internal/kms"
)

const maxFanOutEntries = 10000

var errFanOutRetentionUnsupported = NotImplemented{Message: "Per-entry retention is not supported for fan-out uploads"}

// Each list field is a separate stream of JSON objects in the same upload.
func decodeFanOutEntries(lists []string) ([]minio.PutObjectFanOutEntry, error) {
	var entries []minio.PutObjectFanOutEntry
	for _, list := range lists {
		dec := json.NewDecoder(strings.NewReader(list))
		for dec.More() {
			if len(entries) >= maxFanOutEntries {
				return nil, fmt.Errorf("fan-out list exceeds %d entries", maxFanOutEntries)
			}
			var entry minio.PutObjectFanOutEntry
			if err := dec.Decode(&entry); err != nil {
				return nil, err
			}
			entries = append(entries, entry)
		}
	}
	return entries, nil
}

type fanOutOptions struct {
	Kind     crypto.Type
	KeyID    string
	Key      []byte
	KmsCtx   kms.Context
	Checksum *hash.Checksum
	MD5Hex   string
}

// fanOutMetadata applies the POST form metadata rules to a single entry.
// Object Lock settings come from the signed form and bucket configuration.
// Reject per-entry overrides and internal keys.
func fanOutMetadata(ctx context.Context, entry minio.PutObjectFanOutEntry) (map[string]string, error) {
	headers := make(textproto.MIMEHeader, len(entry.UserMetadata))
	for key, value := range entry.UserMetadata {
		if stringsHasPrefixFold(key, ReservedMetadataPrefix) ||
			equals(key, xhttp.AmzObjectLockMode, xhttp.AmzObjectLockRetainUntilDate, xhttp.AmzObjectLockLegalHold) {
			return nil, errInvalidArgument
		}
		headers[key] = []string{value}
	}

	metadata := make(map[string]string, len(headers)+1)
	if err := extractMetadataFromMime(ctx, headers, metadata); err != nil {
		return nil, err
	}
	tgs, err := tags.NewTags(entry.UserTags, true)
	if err != nil {
		return nil, err
	}
	metadata[xhttp.AmzObjectTagging] = tgs.String()
	// Keep the resolved tags and class for policy evaluation even when
	// the size error will prevent this entry from being written.
	return metadata, checkMetadataSize(metadata)
}

// Prepare each entry once so authorization and storage use the same metadata.
// Metadata errors remain per-object results in the fan-out response.
type fanOutObject struct {
	Key      string
	Metadata map[string]string
	Err      error
}

func prepareFanOutObjects(ctx context.Context, entries []minio.PutObjectFanOutEntry) []fanOutObject {
	objects := make([]fanOutObject, len(entries))
	for i, entry := range entries {
		objects[i].Key = entry.Key
		objects[i].Metadata, objects[i].Err = fanOutMetadata(ctx, entry)
		// Retention comes from the signed form or bucket defaults. Keep the
		// resolved metadata for policy checks even when rejecting an override.
		if objects[i].Err == nil && (entry.Retention != "" || entry.RetainUntilDate != nil) {
			objects[i].Err = errFanOutRetentionUnsupported
		}
	}
	return objects
}

// fanOutPutObject takes an input source reader and fans out multiple PUT operations
// based on the incoming fan-out request, a context cancellation by the caller
// would ensure all fan-out operations are canceled.
func fanOutPutObject(lockReq *http.Request, bucket string, objectAPI ObjectLayer, objects []fanOutObject, fanOutBuf []byte, opts fanOutOptions) ([]ObjectInfo, []error) {
	ctx := lockReq.Context()
	errs := make([]error, len(objects))
	objInfos := make([]ObjectInfo, len(objects))

	var wg sync.WaitGroup
	for i, req := range objects {
		wg.Add(1)
		go func(idx int, req fanOutObject) {
			defer wg.Done()

			objInfos[idx] = ObjectInfo{Name: req.Key}
			if hasReservedDirSuffix(req.Key) {
				errs[idx] = ObjectNameInvalid{Bucket: bucket, Object: req.Key}
				return
			}

			hopts := hash.Options{
				Size:       int64(len(fanOutBuf)),
				MD5Hex:     opts.MD5Hex,
				SHA256Hex:  "",
				ActualSize: -1,
				DisableMD5: true,
			}
			hr, err := hash.NewReaderWithOpts(ctx, bytes.NewReader(fanOutBuf), hopts)
			if err != nil {
				errs[idx] = err
				return
			}

			reader := NewPutObjReader(hr)
			defer func() {
				if err := reader.Close(); err != nil {
					errs[idx] = err
				}
				if err := hr.Close(); err != nil {
					errs[idx] = err
				}
			}()

			if req.Err != nil {
				errs[idx] = req.Err
				return
			}
			userDefined := req.Metadata
			if code := applyPostObjectLock(lockReq, bucket, req.Key, objectAPI.GetObjectInfo, userDefined); code != ErrNone {
				errs[idx] = errors.New(errorCodes.ToAPIErr(code).Description)
				return
			}

			if opts.Kind != nil {
				encrd, objectEncryptionKey, err := newEncryptReader(ctx, hr, opts.Kind, opts.KeyID, opts.Key, bucket, req.Key, userDefined, opts.KmsCtx)
				if err != nil {
					errs[idx] = err
					return
				}

				// do not try to verify encrypted content/
				hr, err = hash.NewReader(ctx, encrd, -1, "", "", -1)
				if err != nil {
					errs[idx] = err
					return
				}

				reader, err = reader.WithEncryption(hr, &objectEncryptionKey)
				if err != nil {
					errs[idx] = err
					return
				}
			}

			objInfo, err := putObjectAndReplicate(ctx, objectAPI, bucket, req.Key, reader, ObjectOptions{
				Versioned:        globalBucketVersioningSys.PrefixEnabled(bucket, req.Key),
				VersionSuspended: globalBucketVersioningSys.PrefixSuspended(bucket, req.Key),
				UserDefined:      userDefined,
			})
			if err != nil {
				errs[idx] = err
				return
			}
			objInfos[idx] = objInfo
		}(i, req)
	}
	wg.Wait()

	return objInfos, errs
}
