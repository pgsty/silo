// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"bytes"
	"maps"

	"github.com/minio/minio/internal/crypto"
	xhttp "github.com/minio/minio/internal/http"
)

// Compare logical version state, excluding per-shard checksums/index, physical
// DataDir placement and properties of other versions in the same xl.meta.
// Different DataDir values remain readable for the existing rebalance recovery
// contract; rollback separately requires an exact DataDir match.
func sameVersionData(a, b FileInfo) bool {
	if normalizeVersionID(a.VersionID) != normalizeVersionID(b.VersionID) || a.Deleted != b.Deleted || a.XLV1 != b.XLV1 || a.Size != b.Size ||
		a.IsRemote() != b.IsRemote() || a.TransitionStatus != b.TransitionStatus || a.TransitionTier != b.TransitionTier ||
		a.TransitionedObjName != b.TransitionedObjName || a.TransitionVersionID != b.TransitionVersionID ||
		a.Metadata["etag"] != b.Metadata["etag"] || !bytes.Equal(a.Checksum, b.Checksum) || len(a.Parts) != len(b.Parts) {
		return false
	}
	if !a.Deleted && a.Size != 0 && !a.Erasure.Equal(b.Erasure) {
		return false
	}
	ae, _ := crypto.IsEncrypted(a.Metadata)
	be, _ := crypto.IsEncrypted(b.Metadata)
	if ae != be || a.Metadata[ReservedMetadataPrefix+"compression"] != b.Metadata[ReservedMetadataPrefix+"compression"] {
		return false
	}
	for i, p := range a.Parts {
		q := b.Parts[i]
		if p.Number != q.Number || p.Size != q.Size || p.ActualSize != q.ActualSize || p.ETag != q.ETag || !bytes.Equal(p.Index, q.Index) {
			return false
		}
	}
	return true
}

// The undo capability controls rollback ownership, not the logical contents.
// A partial no-op update can revoke it without changing a single public field.
func sameVersionMetadata(a, b map[string]string) bool {
	if a[rollbackIDKey] == b[rollbackIDKey] {
		return maps.Equal(a, b)
	}
	for k, v := range a {
		if k != rollbackIDKey {
			if other, ok := b[k]; !ok || other != v {
				return false
			}
		}
	}
	for k := range b {
		if k != rollbackIDKey {
			if _, ok := a[k]; !ok {
				return false
			}
		}
	}
	return true
}

// Tags can change without a new version ID or modification time. Vote on the
// complete tag state independently of the data and retention quorums.
type tagRevision struct {
	value, timestamp string
}

func fileTags(fi FileInfo) tagRevision {
	return tagRevision{fi.Metadata[xhttp.AmzObjectTagging], fi.Metadata[ReservedMetadataPrefixLower+TaggingTimestamp]}
}

// A complete older set is not sufficient evidence that a newer replacement
// of the same version failed. Do not heal away the only surviving evidence.
func checkObjectGenerationQuorum(fi FileInfo, metadata []FileInfo, errs []error) error {
	for i, meta := range metadata {
		if errs[i] == nil && meta.IsValid() && normalizeVersionID(meta.VersionID) == normalizeVersionID(fi.VersionID) && meta.ModTime.After(fi.ModTime) {
			// The same physical generation can have a timestamp outlier.
			// Do not deny healing it when the bytes and attributes agree.
			if fi.DataDir != "" && meta.DataDir == fi.DataDir && sameVersionData(fi, meta) && sameVersionMetadata(fi.Metadata, meta.Metadata) {
				continue
			}
			return InsufficientReadQuorum{Err: errErasureReadQuorum, Type: RQInconsistentMeta}
		}
	}
	return nil
}

// Healthy version histories need no second pass over all older versions.
func uniformLatestVersion(meta []FileInfo, errs []error) bool {
	if len(meta) == 0 {
		return false
	}
	first := meta[0]
	for i, fi := range meta {
		if errs[i] != nil || !fi.IsValid() || fi.XLV1 || fi.Deleted || !fi.IsLatest || fi.NumVersions < 1 ||
			!fi.ModTime.Equal(first.ModTime) || !sameVersionData(first, fi) || !sameVersionMetadata(first.Metadata, fi.Metadata) ||
			fi.NumVersions != first.NumVersions || !fi.SuccessorModTime.Equal(first.SuccessorModTime) {
			return false
		}
	}
	return true
}
