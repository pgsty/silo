// Copyright (c) 2015-2026 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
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
	"time"

	"github.com/minio/madmin-go/v3"
	bucketsse "github.com/minio/minio/internal/bucket/encryption"
)

// Read once at startup. Enable only after every participating node is fixed.
var globalSiteReplicationMetadataTombstones bool

func decodeStrictBase64(encoded *string) ([]byte, error) {
	if encoded == nil {
		return nil, nil
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(*encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid CORS replication payload: %w", err)
	}
	if len(payload) == 0 || base64.StdEncoding.EncodeToString(payload) != *encoded {
		return nil, fmt.Errorf("invalid CORS replication payload: %w", errInvalidArgument)
	}
	return payload, nil
}

func initialBucketConfigReplicationEvent(meta BucketMetadata, file string) (madmin.SRBucketMeta, bool, error) {
	data, at := replicatedBucketConfig(&meta, file)
	state, err := newBucketConfigState(meta.Name, file, *data, *at, meta.Created, len(meta.ObjectLockConfigXML) != 0)
	if errors.Is(err, bucketsse.ErrMissingAlgorithm) {
		// The stored rule is inactive. Skip it without sending a deletion.
		return madmin.SRBucketMeta{}, false, nil
	}
	if err != nil {
		return madmin.SRBucketMeta{}, false, err
	}
	if !state.candidate() || (len(state.data) == 0 && file != bucketCorsConfig && !globalSiteReplicationMetadataTombstones) {
		return madmin.SRBucketMeta{}, false, nil
	}
	return newBucketConfigReplicationEvent(meta.Name, file, state), true, nil
}

func bucketConfigStateFromInfo(bucket, file string, meta madmin.SRBucketInfo) (bucketConfigState, error) {
	var payload *string
	var at time.Time
	switch file {
	case bucketPolicyConfig:
		return newBucketConfigState(bucket, file, meta.Policy, meta.PolicyUpdatedAt, meta.CreatedAt, false)
	case bucketTaggingConfig:
		payload, at = meta.Tags, meta.TagConfigUpdatedAt
	case bucketSSEConfig:
		payload, at = meta.SSEConfig, meta.SSEConfigUpdatedAt
	case bucketQuotaConfigFile:
		payload, at = meta.QuotaConfig, meta.QuotaConfigUpdatedAt
	case bucketVersioningConfig:
		payload, at = meta.Versioning, meta.VersioningConfigUpdatedAt
	case objectLockConfig:
		payload, at = meta.ObjectLockConfig, meta.ObjectLockConfigUpdatedAt
	case bucketCorsConfig:
		data, err := decodeStrictBase64(meta.CorsConfig)
		if err != nil {
			return bucketConfigState{}, err
		}
		if err := validateCORSReplicationPayload(data); err != nil {
			return bucketConfigState{}, err
		}
		if meta.CorsConfig != nil && meta.CorsConfigUpdatedAt.IsZero() {
			return bucketConfigState{}, fmt.Errorf("live CORS replication payload has no source timestamp: %w", errInvalidArgument)
		}
		return newBucketConfigState(bucket, file, data, meta.CorsConfigUpdatedAt, meta.CreatedAt, false)
	}
	var data []byte
	if payload != nil {
		var err error
		data, err = base64.StdEncoding.DecodeString(*payload)
		if err != nil {
			return bucketConfigState{}, err
		}
	}
	lockEnabled := meta.ObjectLockConfig != nil && len(*meta.ObjectLockConfig) != 0
	return newBucketConfigState(bucket, file, data, at, meta.CreatedAt, lockEnabled)
}

func newBucketConfigReplicationEvent(bucket, file string, state bucketConfigState) madmin.SRBucketMeta {
	event := madmin.SRBucketMeta{Bucket: bucket, UpdatedAt: state.at}
	var payload *string
	if len(state.data) != 0 {
		encoded := base64.StdEncoding.EncodeToString(state.data)
		payload = &encoded
	}
	switch file {
	case bucketPolicyConfig:
		event.Type, event.Policy = madmin.SRBucketMetaTypePolicy, state.data
	case bucketTaggingConfig:
		event.Type, event.Tags = madmin.SRBucketMetaTypeTags, payload
	case bucketSSEConfig:
		event.Type, event.SSEConfig = madmin.SRBucketMetaTypeSSEConfig, payload
	case bucketQuotaConfigFile:
		event.Type, event.Quota = madmin.SRBucketMetaTypeQuotaConfig, state.data
	case bucketVersioningConfig:
		event.Type, event.Versioning = madmin.SRBucketMetaTypeVersionConfig, payload
	case objectLockConfig:
		event.Type, event.ObjectLockConfig = madmin.SRBucketMetaTypeObjectLockConfig, payload
	case bucketCorsConfig:
		event.Type, event.Cors = madmin.SRBucketMetaTypeCorsConfig, payload
	}
	return event
}

// exportBucketConfigsToSRInfo populates all site-replicated config fields of
// SRBucketInfo from disk metadata, honoring the rolling-upgrade tombstone gate.
func exportBucketConfigsToSRInfo(meta BucketMetadata, bms *madmin.SRBucketInfo) {
	bms.Policy = meta.PolicyConfigJSON
	bms.PolicyUpdatedAt = meta.PolicyConfigUpdatedAt

	exportB64 := func(data []byte, at time.Time, dst **string, dstAt *time.Time, gateTombstone bool) {
		if len(data) > 0 {
			encoded := base64.StdEncoding.EncodeToString(data)
			*dst = &encoded
			*dstAt = at
		} else if gateTombstone && globalSiteReplicationMetadataTombstones && !meta.Created.IsZero() && at.After(meta.Created) {
			*dstAt = at
		}
	}

	exportB64(meta.TaggingConfigXML, meta.TaggingConfigUpdatedAt, &bms.Tags, &bms.TagConfigUpdatedAt, true)
	exportB64(meta.VersioningConfigXML, meta.VersioningConfigUpdatedAt, &bms.Versioning, &bms.VersioningConfigUpdatedAt, false)
	exportB64(meta.ObjectLockConfigXML, meta.ObjectLockConfigUpdatedAt, &bms.ObjectLockConfig, &bms.ObjectLockConfigUpdatedAt, false)
	exportB64(meta.QuotaConfigJSON, meta.QuotaConfigUpdatedAt, &bms.QuotaConfig, &bms.QuotaConfigUpdatedAt, true)
	// Parsed metadata retains inactive legacy XML for local repair only.
	if len(meta.EncryptionConfigXML) == 0 || meta.sseConfig != nil {
		exportB64(meta.EncryptionConfigXML, meta.EncryptionConfigUpdatedAt, &bms.SSEConfig, &bms.SSEConfigUpdatedAt, true)
	}

	bms.CorsConfigUpdatedAt = meta.CorsConfigUpdatedAt
	if len(meta.CorsConfigXML) > 0 {
		encoded := base64.StdEncoding.EncodeToString(meta.CorsConfigXML)
		bms.CorsConfig = &encoded
	}
}

func areCORSReplicationStatesEqual(sites []srBucketMetaInfo) bool {
	if len(sites) == 0 {
		return true
	}
	reference, err := bucketConfigStateFromInfo(sites[0].Bucket, bucketCorsConfig, sites[0].SRBucketInfo)
	if err != nil {
		return false
	}
	for _, site := range sites[1:] {
		state, err := bucketConfigStateFromInfo(site.Bucket, bucketCorsConfig, site.SRBucketInfo)
		if err != nil || compareBucketConfigStates(reference, state) != 0 {
			return false
		}
	}
	return true
}

func latestBucketConfig(bucket, file string, info srStatusInfo) (bucketConfigState, bool) {
	var latest bucketConfigState
	found := false
	for id, status := range info.BucketStats[bucket] {
		if _, known := info.Sites[id]; !known || id == "" {
			continue
		}
		state, err := bucketConfigStateFromInfo(bucket, file, status.meta.SRBucketInfo)
		if err != nil || !state.candidate() {
			continue
		}
		if !found || compareBucketConfigStates(state, latest) > 0 {
			latest, found = state, true
		}
	}
	return latest, found
}

func (c *SiteReplicationSys) healBucketConfig(ctx context.Context, bucket, file string, info srStatusInfo) error {
	state, ok := c.stateSnapshot()
	if !ok {
		return nil
	}
	latest, found := latestBucketConfig(bucket, file, info)
	if found {
		for id := range info.Sites {
			if _, present := info.BucketStats[bucket][id]; !present {
				logBucketConfigReplication(ctx, bucket, file, "unreachable", latest.at, time.Time{}, "peer "+id+" did not report")
			}
		}
	}
	for id, status := range info.BucketStats[bucket] {
		if _, known := info.Sites[id]; !known || id == "" {
			continue
		}
		target := status.meta.SRBucketInfo
		current, currentErr := bucketConfigStateFromInfo(bucket, file, target)
		if currentErr != nil || (!current.valid && (len(current.data) != 0 || !current.at.IsZero())) {
			logBucketConfigReplication(ctx, bucket, file, "indeterminate", current.at, target.CreatedAt, "unusable peer "+id)
		}
		if !found || target.CreatedAt.IsZero() {
			continue
		}
		if latest.at.Before(target.CreatedAt) {
			logBucketConfigReplication(ctx, bucket, file, "before-created", latest.at, target.CreatedAt, "peer "+id)
			continue
		}
		incoming, err := newBucketConfigState(bucket, file, latest.data, latest.at, target.CreatedAt,
			target.ObjectLockConfig != nil && len(*target.ObjectLockConfig) != 0)
		if err != nil || !incoming.candidate() {
			continue
		}
		if currentErr == nil && compareBucketConfigStates(incoming, current) <= 0 {
			continue
		}
		if id == globalDeploymentID() {
			_, err = globalBucketMetadataSys.updateAndParseMetadata(ctx, bucket, file, latest.data, false, false, &latest.at)
		} else {
			var client *madmin.AdminClient
			client, err = state.getAdminClient(id)
			if err == nil {
				err = sendSRBucketMeta(ctx, client, newBucketConfigReplicationEvent(bucket, file, incoming))
			}
		}
		if err != nil {
			logBucketConfigReplication(ctx, bucket, file, "peer-error", latest.at, target.CreatedAt, "peer "+id+": "+err.Error())
		}
	}
	return nil
}
