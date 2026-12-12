// Copyright (c) 2026 Feng Ruohang
//
// This file is part of Silo Object Storage stack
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
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/minio/minio/internal/amztime"
	"github.com/minio/minio/internal/bucket/replication"
)

// deleteProgress uses COMPLETED for both operations in memory. Only purge
// metadata uses COMPLETE on disk.
type deleteProgress map[string]replication.StatusType

var errInvalidDeleteProgress = errors.New("cannot establish delete replication progress")

// The general-purpose status readers accept partial strings. A truncated
// entry or an ambiguous legacy status must never authorize a physical purge.
func readDeleteProgress(raw, role string, purge bool) (deleteProgress, error) {
	p := make(deleteProgress)
	if raw == "" || !purge && raw == string(replication.Replica) {
		return p, nil
	}
	if !strings.Contains(raw, "=") {
		if role == "" {
			return nil, errInvalidDeleteProgress
		}
		raw = role + "=" + raw + ";"
	}
	for raw != "" {
		entry, tail, ok := strings.Cut(raw, ";")
		arn, value, found := strings.Cut(entry, "=")
		if !ok || !found || arn == "" || p[arn] != "" {
			return nil, errInvalidDeleteProgress
		}
		status := replication.StatusType(value)
		switch {
		case status == replication.Pending, status == replication.Failed:
		case purge && status == replication.CompletedLegacy, !purge && status == replication.Completed:
			status = replication.Completed
		default:
			return nil, errInvalidDeleteProgress
		}
		p[arn] = status
		raw = tail
	}
	return p, nil
}

func (p deleteProgress) state(purge bool) ReplicationState {
	var s strings.Builder
	var rs ReplicationState
	if purge {
		rs.PurgeTargets = make(map[string]VersionPurgeStatusType, len(p))
		for arn, st := range p {
			if st == replication.Completed {
				st = replication.CompletedLegacy
			}
			rs.PurgeTargets[arn] = VersionPurgeStatusType(st)
			fmt.Fprintf(&s, "%s=%s;", arn, st)
		}
		rs.VersionPurgeStatusInternal = s.String()
	} else {
		rs.Targets = p
		for arn, st := range p {
			fmt.Fprintf(&s, "%s=%s;", arn, st)
		}
		rs.ReplicationStatusInternal = s.String()
	}
	return rs
}

// deleteReplicationUpdate travels only as far as the source's object write
// lock. A worker's results are a delta, never the list of all obligations.
type deleteReplicationUpdate struct {
	purge    bool
	role     string
	queued   ReplicationState
	selected map[string]bool
	results  replicatedInfos

	before, after deleteProgress
	retry         bool
}

func (u *deleteReplicationUpdate) merge(oi ObjectInfo, others ...PoolObjInfo) (ReplicationState, error) {
	disk, queued := oi.ReplicationStatusInternal, u.queued.ReplicationStatusInternal
	if u.purge {
		disk, queued = oi.VersionPurgeStatusInternal, u.queued.VersionPurgeStatusInternal
	}
	before, err := readDeleteProgress(disk, u.role, u.purge)
	if err != nil {
		return ReplicationState{}, err
	}
	for _, other := range others {
		secondary := other.ObjInfo
		if secondary.VersionID != oi.VersionID || (secondary.DataBlocks == 0) != (oi.DataBlocks == 0) {
			return ReplicationState{}, errInvalidDeleteProgress
		}
		raw := secondary.VersionPurgeStatusInternal
		if !u.purge {
			if !secondary.DeleteMarker || raw != "" {
				return ReplicationState{}, errInvalidDeleteProgress
			}
			raw = secondary.ReplicationStatusInternal
		} else if len(u.results.Targets) != 0 && (raw == "") != (disk == "") {
			// A foreground DELETE can retry a split registration after
			// checking retention. A worker cannot enroll a live secondary.
			return ReplicationState{}, errInvalidDeleteProgress
		}
		progress, err := readDeleteProgress(raw, u.role, u.purge)
		if err != nil {
			return ReplicationState{}, err
		}
		before.reconcile(progress)
	}
	pending, err := readDeleteProgress(queued, u.role, u.purge)
	if err != nil {
		return ReplicationState{}, err
	}
	// The queue can add obligations, never evidence of success.
	if u.purge {
		for arn := range u.queued.PurgeTargets {
			pending[arn] = replication.Pending
		}
	} else {
		for arn := range u.queued.Targets {
			pending[arn] = replication.Pending
		}
	}
	after := maps.Clone(before)
	for arn := range u.selected {
		pending[arn] = replication.Pending
	}
	for arn := range pending {
		if arn == "" || strings.ContainsAny(arn, "=;") {
			return ReplicationState{}, errInvalidDeleteProgress
		}
		if after[arn] == "" {
			after[arn] = replication.Pending
		}
	}

	u.retry = false
	seen := make(map[string]bool, len(u.results.Targets))
	resets := make(map[string]string)
	for _, result := range u.results.Targets {
		arn := result.Arn
		status := result.ReplicationStatus
		if u.purge {
			if !status.Empty() {
				return ReplicationState{}, errInvalidDeleteProgress
			}
			status = purgeReplicationStatus(result.VersionPurgeStatus)
		} else if !result.VersionPurgeStatus.Empty() {
			return ReplicationState{}, errInvalidDeleteProgress
		}
		if !u.selected[arn] || seen[arn] || (status != replication.Completed && status != replication.Failed) ||
			status == replication.Completed && result.Err != nil {
			return ReplicationState{}, errInvalidDeleteProgress
		}
		seen[arn] = true
		if before[arn] != replication.Completed {
			after[arn] = status
		}
		if status == replication.Completed && result.ResyncTimestamp != "" {
			resets[targetResetHeader(arn)] = result.ResyncTimestamp
		}
	}
	for arn, active := range u.selected {
		if active && after[arn] != replication.Completed {
			u.retry = true
		}
	}
	u.before, u.after = before, after
	rs := after.state(u.purge)
	rs.ResetStatusesMap = resets
	if !u.purge {
		rs.ReplicationTimeStamp, _ = amztime.ParseReplicationTS(oi.UserDefined[ReservedMetadataPrefixLower+ReplicationTimestamp])
		if !maps.Equal(before, after) {
			rs.ReplicationTimeStamp = UTCNow()
		}
	}
	return rs, nil
}

// A failed multi-pool write may have updated only the non-primary
// copies. Keep every obligation, but count an old success only if every
// copy recorded it. A new receipt can then advance all copies together.
func (p deleteProgress) reconcile(other deleteProgress) {
	for arn, status := range p {
		switch {
		case status == replication.Failed || other[arn] == replication.Failed:
			p[arn] = replication.Failed
		case status != replication.Completed || other[arn] != replication.Completed:
			p[arn] = replication.Pending
		}
	}
	for arn, status := range other {
		if p[arn].Empty() {
			if status == replication.Completed {
				status = replication.Pending
			}
			p[arn] = status
		}
	}
}

// A repeated version-specific DELETE can select new targets, but must
// neither discard old obligations nor reset already committed receipts.
func (o *ObjectOptions) registerDeleteReplication(dsc ReplicateDecision, oi ObjectInfo, others ...PoolObjInfo) error {
	if !dsc.ReplicateAny() {
		return nil // An independent local DELETE has no replication decision.
	}
	o.SetDeleteReplicationState(dsc, o.VersionID)
	if o.VersionID == "" {
		return nil
	}
	// Return the identity of the version being retired to the worker.
	o.MTime = oi.ModTime
	if oi.VersionPurgeStatusInternal == "" && len(others) == 0 {
		return nil
	}
	if !o.Versioned && !o.VersionSuspended {
		return errInvalidDeleteProgress
	}
	u := deleteReplicationUpdate{purge: true, role: dsc.roleArn, queued: o.DeleteReplication}
	rs, err := u.merge(oi, others...)
	if err != nil {
		return err
	}
	rs.ReplicateDecisionStr = o.DeleteReplication.ReplicateDecisionStr
	o.DeleteReplication = rs
	return nil
}

// resolveDeleteReplication runs once, with the addressed version locked.
// A multi-pool delete passes the same resolved state to every set.
func (o *ObjectOptions) resolveDeleteReplication(oi ObjectInfo, others ...PoolObjInfo) error {
	u := o.deleteUpdate
	if o.VersionID == "" || oi.VersionID != o.VersionID || !o.Versioned && !o.VersionSuspended {
		return errInvalidDeleteProgress
	}
	// An old task must not authorize deletion of a replacement that
	// reused the UUID. Legacy marker purges can lack a purge record, but
	// must identify the original marker by its creation time.
	stale := !o.MTime.IsZero() && !oi.ModTime.Equal(o.MTime)
	if u.purge && oi.VersionPurgeStatusInternal == "" {
		for _, other := range others {
			if other.ObjInfo.VersionPurgeStatusInternal != "" {
				return errInvalidDeleteProgress
			}
		}
		stale = stale || !oi.DeleteMarker || o.MTime.IsZero() || u.queued.VersionPurgeStatusInternal == ""
	}
	if stale || !u.purge && (!oi.DeleteMarker || !oi.VersionPurgeStatus.Empty() || oi.VersionPurgeStatusInternal != "") {
		return VersionNotFound{Bucket: oi.Bucket, Object: oi.Name, VersionID: o.VersionID}
	}
	rs, err := u.merge(oi, others...)
	if err != nil {
		return err
	}
	o.deleteUpdate = nil
	o.DeleteReplication = rs
	o.MTime = oi.ModTime
	return nil
}
