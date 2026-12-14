// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/auth"
	etcd "go.etcd.io/etcd/client/v3"
	"go.etcd.io/etcd/client/v3/concurrency"
)

var (
	errIAMStaleUpdate        = errors.New("IAM update predates a stored revision or revocation")
	errIAMRevocationRetained = errors.New("IAM revocation recorded without deleting the record")
	errIAMIdentityGone       = errors.New("IAM identity is absent or deleted in storage")
	errIAMIdentityUnchanged  = errors.New("IAM identity edit changes nothing")
	errIAMLocalCredential    = errors.New("site-local credentials cannot be replicated")
)

type iamUserRevocation struct {
	UserIdentity
	retained bool
}

type iamGroupRevocation struct {
	GroupInfo
	retained     bool
	requireEmpty bool
}

// iamImportParentKey carries the authorized parent for a service account
// deletion during import. Check it under the same lock as the deletion.
type iamImportParentKey struct{}

type iamExpireIdentity struct{}

type iamIdentityEdit struct {
	UserIdentity
	accessKey string
	edit      func(u *UserIdentity) error
	unchanged bool
}

type iamIdentityCreate struct {
	UserIdentity
}

type iamCommittedCleanupError struct {
	err      error
	retained bool
}

func (e *iamCommittedCleanupError) Error() string {
	return "IAM revocation committed; cleanup failed: " + e.err.Error()
}
func (e *iamCommittedCleanupError) Unwrap() error { return e.err }

// iamReplicationMeta consolidates the per-request IAM replication metadata
// carried in context across site-replication handlers and revision storage.
type iamReplicationMeta struct {
	at             time.Time
	hasTime        bool
	boundary       time.Time
	groupGrants    map[string]time.Time
	hasGrants      bool
	groupSnapshot  bool
	peerCredential bool
}

type iamReplicationMetaKey struct{}

func iamReplicationMetaOf(ctx context.Context) iamReplicationMeta {
	m, _ := ctx.Value(iamReplicationMetaKey{}).(iamReplicationMeta)
	return m
}

func withIAMReplicationMeta(ctx context.Context, fn func(*iamReplicationMeta)) context.Context {
	m := iamReplicationMetaOf(ctx)
	fn(&m)
	return context.WithValue(ctx, iamReplicationMetaKey{}, m)
}

func withIAMReplicationTime(ctx context.Context, at time.Time) context.Context {
	return withIAMReplicationMeta(ctx, func(m *iamReplicationMeta) {
		m.at, m.hasTime = at, true
	})
}

// Local cleanup also uses replication timestamps. Only mark credential
// mutations received from a peer for the stored owner check.
func withPeerIAMCredential(ctx context.Context, at time.Time) context.Context {
	return withIAMReplicationMeta(ctx, func(m *iamReplicationMeta) {
		m.at, m.hasTime, m.peerCredential = at, true, true
	})
}

func iamReplicationTime(ctx context.Context) (time.Time, bool) {
	m := iamReplicationMetaOf(ctx)
	return m.at, m.hasTime
}

func iamGroupGrants(ctx context.Context) (map[string]time.Time, bool) {
	m := iamReplicationMetaOf(ctx)
	// A replicated group item always carries versioned grants; a nil map
	// means legacy grants of unknown age, which never outrank a revocation.
	return m.groupGrants, m.hasGrants
}

func iamRecordBoundary(ctx context.Context) (time.Time, bool) {
	m := iamReplicationMetaOf(ctx)
	return m.boundary, !m.boundary.IsZero()
}

func iamGroupSnapshot(ctx context.Context) bool {
	return iamReplicationMetaOf(ctx).groupSnapshot
}

func iamReplicationError(err error) error {
	if errors.Is(err, errIAMLocalCredential) {
		return errSRInvalidRequest(err)
	}
	if errors.Is(err, errIAMStaleUpdate) {
		return nil
	}
	return wrapSRErr(err)
}

// iamRevision stores the revision and revocation boundary at an IAM config
// path. Tombstones occupy the original path and are never aged out.
type iamRevision struct {
	UpdatedAt     time.Time        `json:"updatedAt"`
	UpdateDate    time.Time        `json:"UpdateDate"`
	Deleted       bool             `json:"deleted"`
	RevokedBefore time.Time        `json:"revokedBefore"`
	ExpiresAt     time.Time        `json:"expiresAt,omitempty"`
	Credentials   auth.Credentials `json:"credentials"`
}

func (r iamRevision) timestamp() time.Time {
	if r.UpdateDate.After(r.UpdatedAt) {
		return r.UpdateDate
	}
	return r.UpdatedAt
}

// rejects reports whether an incoming replicated operation at origin is stale
// against r (tombstones win ties over non-delete writes).
func (r iamRevision) rejects(origin time.Time, deleting bool) bool {
	return r.timestamp().After(origin) || (r.Deleted && !deleting && !origin.After(r.timestamp()))
}

func loadIAMRevision(ctx context.Context, store IAMStorageAPI, path string) (iamRevision, error) {
	r, _, err := loadIAMRevisionWithPresence(ctx, store, path)
	return r, err
}

// Older records can lack a timestamp or an embedded access key. Preserve
// the result of the storage lookup when distinguishing a create from an edit.
func loadIAMRevisionWithPresence(ctx context.Context, store IAMStorageAPI, path string) (iamRevision, bool, error) {
	var r iamRevision
	err := store.loadIAMConfig(ctx, &r, path)
	if errors.Is(err, errConfigNotFound) {
		return r, false, nil
	}
	return r, err == nil, err
}

// The three identity kinds share access keys in the IAM cache but have
// separate records in storage. Check the other derived credentials too,
// even when this node has not loaded them. Reuse the current path's read.
func (r iamRevision) checkPeerCredential(ctx context.Context, store IAMStorageAPI, path string) error {
	if !iamReplicationMetaOf(ctx).peerCredential {
		return nil
	}
	var key string
	for _, prefix := range []string{iamConfigUsersPrefix, iamConfigServiceAccountsPrefix, iamConfigSTSPrefix} {
		if name, ok := strings.CutPrefix(path, prefix); ok {
			key = strings.TrimSuffix(name, "/"+iamIdentityFile)
			break
		}
	}
	if key == "" {
		return nil // A policy mapping, not an identity.
	}
	if isSiteLocalIAMKey(key) {
		return errIAMLocalCredential
	}
	for _, kind := range []IAMUserType{svcUser, stsUser} {
		other := getUserIdentityPath(key, kind)
		stored := r
		if other != path {
			var err error
			stored, err = loadIAMRevision(ctx, store, other)
			if err != nil {
				return err
			}
		}
		if !stored.Deleted && isSiteLocalIAMKey(stored.Credentials.ParentUser) {
			return errIAMLocalCredential
		}
	}
	return nil
}

func (store *IAMStoreSys) checkIAMRevision(ctx context.Context, path string, deleting bool) error {
	at, replicated := iamReplicationTime(ctx)
	if !replicated {
		return nil
	}
	return store.withIAMStorage(ctx, func(ctx context.Context) error {
		r, err := loadIAMRevision(ctx, store.IAMStorageAPI, path)
		if err != nil {
			return err
		}
		// SetTempUser checks the token before saving its parent mapping.
		if err := r.checkPeerCredential(ctx, store.IAMStorageAPI, path); err != nil {
			return err
		}
		if r.rejects(at, deleting) {
			return errIAMStaleUpdate
		}
		return nil
	})
}

const iamParentRevocationClaim = "siloParentRevocation"

func setIAMParentRevocationClaim(ctx context.Context, store IAMStorageAPI, parent string, claims map[string]any) error {
	delete(claims, iamParentRevocationClaim)
	if parent == "" || parent == globalActiveCred.AccessKey {
		return nil
	}
	r, err := loadIAMRevision(ctx, store, getUserIdentityPath(parent, regUser))
	if err != nil {
		return err
	}
	if r.Deleted {
		return errIAMStaleUpdate
	}
	if !r.RevokedBefore.IsZero() {
		claims[iamParentRevocationClaim] = r.RevokedBefore.Format(time.RFC3339Nano)
	}
	return nil
}

func iamCredentialSurvivesRevocation(cred auth.Credentials, at time.Time) bool {
	if at.IsZero() {
		return true
	}
	s, _ := cred.Claims[iamParentRevocationClaim].(string)
	issuedAfter, err := time.Parse(time.RFC3339Nano, s)
	return err == nil && !issuedAfter.Before(at)
}

func iamChildDeletionContext(ctx context.Context, child UserIdentity) (context.Context, bool) {
	if at, replicated := iamReplicationTime(ctx); replicated {
		if !at.IsZero() && iamCredentialSurvivesRevocation(child.Credentials, at) {
			return ctx, false
		}
		if child.UpdatedAt.After(at) {
			ctx = withIAMReplicationTime(ctx, child.UpdatedAt)
		}
	}
	return ctx, true
}

func checkIAMParentRevision(ctx context.Context, store IAMStorageAPI, cred auth.Credentials) error {
	parent := cred.ParentUser
	if parent == "" || parent == globalActiveCred.AccessKey {
		return nil
	}
	r, err := loadIAMRevision(ctx, store, getUserIdentityPath(parent, regUser))
	if err != nil {
		return err
	}
	if r.Deleted || !iamCredentialSurvivesRevocation(cred, r.RevokedBefore) {
		return errIAMStaleUpdate
	}
	return nil
}

func (store *IAMStoreSys) withIAMStorage(ctx context.Context, fn func(context.Context) error) error {
	return store.withoutCacheLock(func() error {
		ctx, cancel := context.WithTimeout(ctx, defaultContextTimeout)
		defer cancel()
		return fn(ctx)
	})
}

func (store *IAMStoreSys) saveIAMRevision(ctx context.Context, path string, item any, opts ...options) error {
	return store.withIAMStorage(ctx, func(ctx context.Context) error {
		return saveIAMRevision(ctx, store.IAMStorageAPI, path, item, opts...)
	})
}

func (store *IAMStoreSys) checkIAMParentRevision(ctx context.Context, cred auth.Credentials) error {
	return store.withIAMStorage(ctx, func(ctx context.Context) error {
		return checkIAMParentRevision(ctx, store.IAMStorageAPI, cred)
	})
}

// withIAMRevisionLock acquires the cross-node revision lock for path on either
// ObjectStore (NSLock) or Etcd (bounded-context session + Mutex + lease revoke)
// and invokes fn with the locked context.
func withIAMRevisionLock(ctx context.Context, store IAMStorageAPI, path string, fn func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, defaultContextTimeout)
	defer cancel()

	switch s := store.(type) {
	case *IAMObjectStore:
		lock := s.objAPI.NewNSLock(minioMetaBucket, path+".revision-lock")
		lc, err := lock.GetLock(ctx, globalOperationTimeout)
		if err != nil {
			return err
		}
		defer lock.Unlock(lc)
		ctx = lc.Context()
	case *IAMEtcdStore:
		// Borrow existing etcd services with a bounded context; never close
		// this facade because it does not own those services.
		client := etcd.NewCtxClient(ctx, etcd.WithZapLogger(s.client.GetLogger()))
		client.KV, client.Lease, client.Watcher = s.client.KV, s.client.Lease, s.client.Watcher
		session, err := concurrency.NewSession(client, concurrency.WithContext(ctx))
		if err != nil {
			return err
		}
		defer func() {
			session.Orphan()
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultContextTimeout)
			defer cancel()
			_, _ = s.client.Revoke(cleanupCtx, session.Lease())
		}()
		lock := concurrency.NewMutex(session, fmt.Sprintf("%s/iam-revision-locks/%x", minioConfigPrefix, sha256.Sum256([]byte(path))))
		if err = lock.Lock(ctx); err != nil {
			return err
		}
	}
	return fn(ctx)
}

func normalizeUserIdentity(u *UserIdentity, accessKey string) error {
	if !u.bindAccessKey(accessKey) {
		return errIAMIdentityGone
	}
	if u.Credentials.SessionToken != "" {
		claims, err := extractJWTClaims(*u)
		if err != nil {
			return err
		}
		u.Credentials.Claims = claims.Map()
	}
	if u.Credentials.Description == "" {
		u.Credentials.Description = u.Credentials.Comment
	}
	return nil
}

func iamRecordMeta(item any) (at *time.Time, deleted bool, boundary *time.Time, ok bool) {
	switch v := item.(type) {
	case *UserIdentity:
		return &v.UpdatedAt, v.Deleted, &v.RevokedBefore, true
	case *GroupInfo:
		return &v.UpdatedAt, v.Deleted, &v.RevokedBefore, true
	case *MappedPolicy:
		return &v.UpdatedAt, v.Deleted, nil, true
	case *PolicyDoc:
		return &v.UpdateDate, v.Deleted, nil, true
	default:
		return nil, false, nil, false
	}
}

func prepareIAMIdentityCreate(ctx context.Context, store IAMStorageAPI, path string, op *iamIdentityCreate) (any, error) {
	if _, replicated := iamReplicationTime(ctx); !replicated {
		var current UserIdentity
		err := store.loadIAMConfig(ctx, &current, path)
		switch {
		case err == nil && !current.Deleted:
			return nil, fmt.Errorf("%w: access key already exists in storage", errIAMServiceAccountNotAllowed)
		case err == nil, errors.Is(err, errConfigNotFound):
		default:
			return nil, err
		}
	}
	return &op.UserIdentity, nil
}

func prepareIAMIdentityEdit(ctx context.Context, store IAMStorageAPI, path string, previous iamRevision, op *iamIdentityEdit, opts []options) (any, []options, bool, error) {
	var current UserIdentity
	err := store.loadIAMConfig(ctx, &current, path)
	if errors.Is(err, errConfigNotFound) {
		return nil, opts, true, errIAMIdentityGone
	}
	if err != nil {
		return nil, opts, true, err
	}
	if current.Deleted {
		if origin, replicated := iamReplicationTime(ctx); replicated && !origin.After(previous.timestamp()) {
			return nil, opts, true, errIAMStaleUpdate
		}
		return nil, opts, true, errIAMIdentityGone
	}
	if err := normalizeUserIdentity(&current, op.accessKey); err != nil {
		return nil, opts, true, err
	}
	if err := op.edit(&current); err != nil {
		if errors.Is(err, errIAMIdentityUnchanged) {
			op.UserIdentity, op.unchanged = current, true
			return nil, opts, true, nil
		}
		return nil, opts, true, err
	}
	current.UpdatedAt = time.Time{}
	op.UserIdentity = current
	if strings.HasPrefix(path, iamConfigSTSPrefix) {
		opts = []options{{ttl: max(1, int64(time.Until(current.Credentials.Expiration).Seconds()))}}
	}
	return &op.UserIdentity, opts, false, nil
}

func prepareIAMExpireIdentity(ctx context.Context, store IAMStorageAPI, path string, previous iamRevision) (context.Context, any, bool, error) {
	sts := strings.HasPrefix(path, iamConfigSTSPrefix)
	if previous.Deleted {
		if sts && !previous.ExpiresAt.IsZero() && UTCNow().After(previous.ExpiresAt) {
			return ctx, nil, true, expireIAMSTSConfig(ctx, store, path)
		}
		return ctx, nil, true, nil
	}
	if previous.timestamp().IsZero() || !previous.Credentials.IsExpired() {
		return ctx, nil, true, nil
	}
	if sts {
		return ctx, nil, true, expireIAMSTSConfig(ctx, store, path)
	}
	return withIAMReplicationTime(ctx, previous.timestamp()), &UserIdentity{Version: 1, Deleted: true}, false, nil
}

func prepareIAMUserRevocation(ctx context.Context, previous iamRevision, op *iamUserRevocation) (context.Context, any, error) {
	op.UserIdentity = UserIdentity{Version: 1, Deleted: true}
	if origin, replicated := iamReplicationTime(ctx); replicated && previous.timestamp().After(origin) {
		if previous.Deleted || !origin.After(previous.RevokedBefore) {
			return ctx, nil, errIAMStaleUpdate
		}
		op.retained = true
		op.UserIdentity = UserIdentity{Version: 1, Credentials: previous.Credentials, UpdatedAt: previous.timestamp(), RevokedBefore: origin}
		ctx = withIAMReplicationTime(ctx, previous.timestamp())
	}
	return ctx, &op.UserIdentity, nil
}

func prepareIAMGroupRevocation(ctx context.Context, store IAMStorageAPI, path string, previous iamRevision, op *iamGroupRevocation) (context.Context, any, error) {
	var group GroupInfo
	if err := store.loadIAMConfig(ctx, &group, path); err != nil && !errors.Is(err, errConfigNotFound) {
		return ctx, nil, err
	}
	if op.requireEmpty && !group.Deleted {
		for _, member := range group.Members {
			r := store.revisionIndex().get(getUserIdentityPath(member, regUser))
			at := group.MemberGrants[member]
			if !r.Deleted && (r.RevokedBefore.IsZero() || at.After(r.RevokedBefore)) && (group.RevokedBefore.IsZero() || at.After(group.RevokedBefore)) {
				return ctx, nil, errGroupNotEmpty
			}
		}
	}
	op.GroupInfo = GroupInfo{Version: 1, Deleted: true}
	if origin, replicated := iamReplicationTime(ctx); replicated && previous.timestamp().After(origin) {
		if previous.Deleted || !origin.After(previous.RevokedBefore) {
			return ctx, nil, errIAMStaleUpdate
		}
		op.retained = true
		op.GroupInfo = group
		op.RevokedBefore = origin
		ctx = withIAMReplicationTime(ctx, previous.timestamp())
	}
	return ctx, &op.GroupInfo, nil
}

// A live STS parent mapping reserves the name for an external identity.
// Read storage because a peer may have added or removed the mapping.
func checkRegularUserName(ctx context.Context, store IAMStorageAPI, name string) error {
	path := getMappedPolicyPath(name, stsUser, false)
	var mp MappedPolicy
	if err := store.loadIAMConfig(ctx, &mp, path); err != nil {
		if errors.Is(err, errConfigNotFound) {
			return nil
		}
		return err
	}
	if store.revisionIndex().mappingAllowed(path, mp) {
		return errIAMActionNotAllowed
	}
	return nil
}

// saveIAMRevision updates the caller's record with the persisted revision
// under a cross-node revision lock before it is cached.
func saveIAMRevision(ctx context.Context, store IAMStorageAPI, path string, item any, opts ...options) error {
	return withIAMRevisionLock(ctx, store, path, func(ctx context.Context) error {
		previous, exists, err := loadIAMRevisionWithPresence(ctx, store, path)
		if err != nil {
			return err
		}
		// Check the live owner under the same lock as the snapshot, edit
		// or deletion. A sibling may have recreated the key for root since
		// this node last refreshed its cache.
		if err := previous.checkPeerCredential(ctx, store, path); err != nil {
			return err
		}
		retained := false
		switch op := item.(type) {
		case *UserIdentity:
			// The originating site decides whether the name is available.
			// Peers may receive the user and mapping revisions out of order.
			create := !op.Deleted && (!exists || previous.Deleted)
			if create && strings.HasPrefix(path, iamConfigUsersPrefix) && !iamReplicationMetaOf(ctx).peerCredential {
				if err := checkRegularUserName(ctx, store, op.Credentials.AccessKey); err != nil {
					return err
				}
			}
		case *iamIdentityCreate:
			if item, err = prepareIAMIdentityCreate(ctx, store, path, op); err != nil {
				return err
			}
		case *iamIdentityEdit:
			var done bool
			item, opts, done, err = prepareIAMIdentityEdit(ctx, store, path, previous, op, opts)
			if done || err != nil {
				return err
			}
		case *iamExpireIdentity:
			var done bool
			ctx, item, done, err = prepareIAMExpireIdentity(ctx, store, path, previous)
			if done || err != nil {
				return err
			}
		case *iamUserRevocation:
			if ctx, item, err = prepareIAMUserRevocation(ctx, previous, op); err != nil {
				return err
			}
			retained = op.retained
		case *iamGroupRevocation:
			if ctx, item, err = prepareIAMGroupRevocation(ctx, store, path, previous, op); err != nil {
				return err
			}
			retained = op.retained
		}
		if err := commitIAMRevisionLocked(ctx, store, path, previous, item, opts...); err != nil {
			return err
		}
		if retained {
			return errIAMRevocationRetained
		}
		return nil
	})
}

func commitIAMRevisionLocked(ctx context.Context, store IAMStorageAPI, path string, previous iamRevision, item any, opts ...options) error {
	at, deleted, boundary, ok := iamRecordMeta(item)
	if !ok {
		return errInvalidArgument
	}
	if boundary != nil {
		if b, hasB := iamRecordBoundary(ctx); hasB && b.After(*boundary) {
			*boundary = b
		}
		if gi, isGroup := item.(*GroupInfo); isGroup && !deleted {
			var group GroupInfo
			if err := store.loadIAMConfig(ctx, &group, path); err != nil && !errors.Is(err, errConfigNotFound) {
				return err
			}
			ctx = mergeIAMGroupMutation(ctx, group, gi)
		}
		if previous.RevokedBefore.After(*boundary) {
			*boundary = previous.RevokedBefore
		}
	}
	isSTS := strings.HasPrefix(path, iamConfigSTSPrefix)
	if isSTS && previous.Deleted && !deleted {
		return errIAMStaleUpdate
	}
	if isSTS && deleted {
		if origin, replicated := iamReplicationTime(ctx); replicated && previous.timestamp().After(origin) {
			ctx = withIAMReplicationTime(ctx, previous.timestamp())
		}
	}
	if origin, replicated := iamReplicationTime(ctx); replicated {
		*at = origin
		if previous.rejects(origin, deleted) {
			return errIAMStaleUpdate
		}
		if strings.HasPrefix(path, iamConfigServiceAccountsPrefix) && !deleted && previous.Credentials.AccessKey != "" && previous.timestamp().Equal(origin) {
			return store.loadIAMConfig(ctx, item, path)
		}
		if previous.Deleted && deleted && !origin.After(previous.timestamp()) {
			if boundary != nil {
				*boundary = previous.RevokedBefore
			}
			return nil
		}
	} else {
		if previous.Deleted && deleted {
			*at = previous.timestamp()
			if boundary != nil {
				*boundary = previous.RevokedBefore
			}
			return nil
		}
		if at.IsZero() {
			*at = UTCNow()
		}
		if !at.After(previous.timestamp()) {
			*at = previous.timestamp().Add(time.Nanosecond)
		}
	}
	switch v := item.(type) {
	case *UserIdentity:
		if deleted {
			if parent, ok := ctx.Value(iamImportParentKey{}).(string); ok && parent != previous.Credentials.ParentUser {
				return errIAMActionNotAllowed
			}
			v.Credentials = auth.Credentials{ParentUser: previous.Credentials.ParentUser}
			v.RevokedBefore = *at
			if isSTS {
				if expiration := previous.Credentials.Expiration; !expiration.IsZero() && !expiration.Equal(timeSentinel) && expiration.Add(globalMaxSkewTime).After(v.ExpiresAt) {
					v.ExpiresAt = expiration.Add(globalMaxSkewTime)
				}
				if previous.ExpiresAt.After(v.ExpiresAt) {
					v.ExpiresAt = previous.ExpiresAt
				}
				if !v.ExpiresAt.IsZero() {
					opts = []options{{ttl: max(1, int64(time.Until(v.ExpiresAt).Seconds())+1)}}
				}
			}
		} else {
			if v.Credentials.SessionToken != "" && v.Credentials.Claims == nil {
				claims, err := extractJWTClaims(*v)
				if err != nil {
					return err
				}
				v.Credentials.Claims = claims.Map()
			}
			if err := checkIAMParentRevision(ctx, store, v.Credentials); err != nil {
				return err
			}
		}
	case *GroupInfo:
		if deleted {
			v.RevokedBefore = *at
			v.Members, v.MemberGrants = nil, nil
		}
	case *MappedPolicy:
		if !deleted {
			if parentPath := iamMappingParentPath(path); parentPath != "" {
				parent, err := loadIAMRevision(ctx, store, parentPath)
				if err != nil {
					return err
				}
				if parent.Deleted {
					return errIAMStaleUpdate
				}
				if !parent.RevokedBefore.IsZero() && !at.After(parent.RevokedBefore) {
					if _, replicated := iamReplicationTime(ctx); replicated {
						return errIAMStaleUpdate
					}
					*at = parent.RevokedBefore.Add(time.Nanosecond)
				}
			}
		}
	}
	return store.saveIAMConfig(ctx, item, path, opts...)
}

func (iamOS *IAMObjectStore) listIAMConfigPaths(ctx context.Context) ([]string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var paths []string
	for item := range listIAMConfigItems(ctx, iamOS.objAPI, iamConfigPrefix+"/") {
		if item.Err != nil {
			return nil, item.Err
		}
		paths = append(paths, iamConfigPrefix+"/"+item.Item)
	}
	return paths, nil
}

func (ies *IAMEtcdStore) listIAMConfigPaths(ctx context.Context) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, defaultContextTimeout)
	defer cancel()
	r, err := ies.client.Get(ctx, iamConfigPrefix+"/", etcd.WithPrefix(), etcd.WithKeysOnly())
	if err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(r.Kvs))
	for _, kv := range r.Kvs {
		paths = append(paths, string(kv.Key))
	}
	return paths, nil
}

func iamDeletionItem(path string, r iamRevision) (item madmin.SRIAMItem, ok bool) {
	if (strings.HasPrefix(path, iamConfigUsersPrefix) || strings.HasPrefix(path, iamConfigGroupsPrefix)) && !r.RevokedBefore.IsZero() {
		r.Deleted = true
		r.UpdatedAt, r.UpdateDate = r.RevokedBefore, time.Time{}
	}
	if !r.Deleted {
		return item, false
	}
	item.UpdatedAt = r.timestamp()
	switch {
	case strings.HasPrefix(path, iamConfigUsersPrefix):
		name := strings.TrimSuffix(strings.TrimPrefix(path, iamConfigUsersPrefix), "/"+iamIdentityFile)
		item.Type = madmin.SRIAMItemIAMUser
		item.IAMUser = &madmin.SRIAMUser{AccessKey: name, IsDeleteReq: true}
	case strings.HasPrefix(path, iamConfigSTSPrefix):
		if !r.ExpiresAt.IsZero() && UTCNow().After(r.ExpiresAt) {
			return item, false
		}
		item.Type = iamSTSDeleteType
		item.Name = strings.TrimSuffix(strings.TrimPrefix(path, iamConfigSTSPrefix), "/"+iamIdentityFile)
	case strings.HasPrefix(path, iamConfigServiceAccountsPrefix):
		name := strings.TrimSuffix(strings.TrimPrefix(path, iamConfigServiceAccountsPrefix), "/"+iamIdentityFile)
		if name == siteReplicatorSvcAcc || r.Credentials.ParentUser == globalActiveCred.AccessKey {
			return item, false
		}
		item.Type = madmin.SRIAMItemSvcAcc
		item.SvcAccChange = &madmin.SRSvcAccChange{Delete: &madmin.SRSvcAccDelete{AccessKey: name}}
	case strings.HasPrefix(path, iamConfigGroupsPrefix):
		name := strings.TrimSuffix(strings.TrimPrefix(path, iamConfigGroupsPrefix), "/"+iamGroupMembersFile)
		item.Type = madmin.SRIAMItemGroupInfo
		item.GroupInfo = &madmin.SRGroupInfo{UpdateReq: madmin.GroupAddRemove{Group: name, IsRemove: true}}
	case strings.HasPrefix(path, iamConfigPoliciesPrefix):
		item.Type = madmin.SRIAMItemPolicy
		item.Name = strings.TrimSuffix(strings.TrimPrefix(path, iamConfigPoliciesPrefix), "/"+iamPolicyFile)
	case strings.HasPrefix(path, iamConfigPolicyDBPrefix):
		prefix, name, found := strings.Cut(strings.TrimPrefix(path, iamConfigPolicyDBPrefix), "/")
		if !found {
			return item, false
		}
		typ := regUser
		switch prefix {
		case "sts-users":
			typ = stsUser
		case "service-accounts":
			typ = svcUser
		}
		item.Type = madmin.SRIAMItemPolicyMapping
		item.PolicyMapping = &madmin.SRPolicyMapping{UserOrGroup: strings.TrimSuffix(name, ".json"), UserType: int(typ), IsGroup: prefix == "groups"}
	default:
		return item, false
	}
	return item, true
}

func iamDeletionPath(item madmin.SRIAMItem) string {
	switch item.Type {
	case iamSTSDeleteType:
		return getUserIdentityPath(item.Name, stsUser)
	case madmin.SRIAMItemIAMUser:
		if item.IAMUser != nil && item.IAMUser.IsDeleteReq {
			return getUserIdentityPath(item.IAMUser.AccessKey, regUser)
		}
	case madmin.SRIAMItemSvcAcc:
		if item.SvcAccChange != nil && item.SvcAccChange.Delete != nil {
			return getUserIdentityPath(item.SvcAccChange.Delete.AccessKey, svcUser)
		}
	case madmin.SRIAMItemGroupInfo:
		if item.GroupInfo != nil && item.GroupInfo.UpdateReq.IsRemove && len(item.GroupInfo.UpdateReq.Members) == 0 {
			return getGroupInfoPath(item.GroupInfo.UpdateReq.Group)
		}
	case madmin.SRIAMItemPolicy:
		if len(item.Policy) == 0 {
			return getPolicyDocPath(item.Name)
		}
	case madmin.SRIAMItemPolicyMapping:
		if p := item.PolicyMapping; p != nil && p.Policy == "" {
			return getMappedPolicyPath(p.UserOrGroup, IAMUserType(p.UserType), p.IsGroup)
		}
	}
	return ""
}

// applyIAMBoundaryEnvelope converts a user or group deletion item for a
// recreated live record into its revocation-boundary envelope.
func applyIAMBoundaryEnvelope(out *iamReplicationItem, r iamRevision) {
	if r.Deleted || r.RevokedBefore.IsZero() {
		return
	}
	switch out.Type {
	case madmin.SRIAMItemIAMUser:
		if out.IAMUser != nil && out.IAMUser.IsDeleteReq {
			out.Type = iamUserBoundaryType
			out.UserRevocation = &iamUserBoundary{User: out.IAMUser.AccessKey, Before: r.RevokedBefore}
			out.IAMUser = nil
			out.UpdatedAt = r.RevokedBefore
		}
	case madmin.SRIAMItemGroupInfo:
		if out.GroupInfo != nil && out.GroupInfo.UpdateReq.IsRemove && len(out.GroupInfo.UpdateReq.Members) == 0 {
			out.Type = iamGroupBoundaryType
			out.GroupRevocation = &iamGroupBoundary{Group: out.GroupInfo.UpdateReq.Group, Before: r.RevokedBefore}
			out.GroupInfo = nil
			out.UpdatedAt = r.RevokedBefore
		}
	}
}

func (c *SiteReplicationSys) healIAMDeletions(ctx context.Context) (err error) {
	started := time.Now()
	defer func() {
		c.iamRevisionMetrics.healDurationMillis.Store(time.Since(started).Milliseconds())
		if err != nil {
			c.iamRevisionMetrics.healFailures.Add(1)
		} else {
			c.iamRevisionMetrics.healLastSuccess.Store(time.Now().Unix())
		}
	}()
	c.iamHealMu.Lock()
	defer c.iamHealMu.Unlock()
	state, ok := c.stateSnapshot()
	if !ok {
		return nil
	}
	snapshot := globalIAMSys.store.revisionIndex().snapshot()
	paths := make([]string, 0, len(snapshot))
	for path := range snapshot {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	byType := make(map[string][]iamReplicationItem)
	for _, path := range paths {
		r := snapshot[path]
		item, ok := iamDeletionItem(path, r)
		if !ok {
			continue
		}
		out := iamReplicationItem{SRIAMItem: item}
		if item.Type == iamSTSDeleteType {
			out.STSExpiresAt = r.ExpiresAt
		}
		applyIAMBoundaryEnvelope(&out, r)
		byType[item.Type] = append(byType[item.Type], out)
	}
	var items []iamReplicationItem
	for _, typ := range []string{madmin.SRIAMItemPolicyMapping, madmin.SRIAMItemIAMUser, madmin.SRIAMItemSvcAcc, iamSTSDeleteType, madmin.SRIAMItemGroupInfo, madmin.SRIAMItemPolicy} {
		items = append(items, byType[typ]...)
	}
	if len(items) == 0 {
		return nil
	}
	if c.iamRevisionProgress == nil {
		c.iamRevisionProgress = make(map[string]iamRevisionProgress)
	}
	for id := range c.iamRevisionProgress {
		if _, present := state.Peers[id]; !present {
			delete(c.iamRevisionProgress, id)
		}
	}
	var progressMu sync.Mutex
	cerr := state.concDo(nil, func(id string, p madmin.PeerInfo) error {
		peerCtx, cancel := context.WithTimeout(ctx, defaultContextTimeout)
		defer cancel()
		client, err := state.getAdminClient(id)
		if err != nil {
			return err
		}
		remote, err := executeIAMRevisionRequest(peerCtx, client, http.MethodGet, nil)
		if err != nil {
			return err
		}
		progressMu.Lock()
		progress := c.iamRevisionProgress[id]
		progressMu.Unlock()
		progress.observePeer(remote)
		defer func() {
			progressMu.Lock()
			c.iamRevisionProgress[id] = progress
			progressMu.Unlock()
		}()
		var pending []iamReplicationItem
		for _, item := range items {
			path, version := iamReplicationMarker(item)
			if progress.Acknowledged[path] != version {
				pending = append(pending, item)
			}
		}
		for path := range progress.Acknowledged {
			if _, retained := snapshot[path]; !retained {
				delete(progress.Acknowledged, path)
			}
		}
		var failures []error
		for next := 0; next < len(pending); {
			end := min(next+maxIAMRevisionBatch, len(pending))
			batch := pending[next:end]
			remote, err = executeIAMRevisionRequest(peerCtx, client, http.MethodPut, &iamRevisionBatch{Version: iamRevisionProtocol, Items: batch})
			if err != nil {
				var batchErr *iamRevisionBatchError
				if !errors.As(err, &batchErr) {
					return errors.Join(append(failures, err)...)
				}
				failures = append(failures, err)
			} else {
				progress.observePeer(remote)
				for _, item := range batch {
					path, version := iamReplicationMarker(item)
					progress.Acknowledged[path] = version
				}
			}
			next = end
		}
		return errors.Join(failures...)
	}, "IAM revision convergence")
	return errors.Unwrap(cerr)
}

func iamReplicationMarker(item iamReplicationItem) (path, version string) {
	path = iamDeletionPath(item.SRIAMItem)
	if item.UserRevocation != nil {
		path = getUserIdentityPath(item.UserRevocation.User, regUser)
	}
	if item.GroupRevocation != nil {
		path = getGroupInfoPath(item.GroupRevocation.Group)
	}
	return path, item.Type + ":" + item.UpdatedAt.UTC().Format(time.RFC3339Nano)
}

func (store *IAMStoreSys) savePolicyDoc(ctx context.Context, policyName string, p *PolicyDoc) error {
	return store.saveIAMRevision(ctx, getPolicyDocPath(policyName), p)
}

func (store *IAMStoreSys) saveMappedPolicy(ctx context.Context, name string, userType IAMUserType, isGroup bool, mp *MappedPolicy, opts ...options) error {
	return store.saveIAMRevision(ctx, getMappedPolicyPath(name, userType, isGroup), mp, opts...)
}

func (store *IAMStoreSys) saveUserIdentity(ctx context.Context, name string, userType IAMUserType, u *UserIdentity, opts ...options) error {
	return store.saveIAMRevision(ctx, getUserIdentityPath(name, userType), u, opts...)
}

func (store *IAMStoreSys) saveGroupInfo(ctx context.Context, name string, gi *GroupInfo) error {
	return store.saveIAMRevision(ctx, getGroupInfoPath(name), gi)
}

func (store *IAMStoreSys) deletePolicyDoc(ctx context.Context, name string) error {
	return store.saveIAMRevision(ctx, getPolicyDocPath(name), &PolicyDoc{Version: 1, Deleted: true})
}

func (store *IAMStoreSys) deleteMappedPolicy(ctx context.Context, name string, userType IAMUserType, isGroup bool) error {
	return store.saveIAMRevision(ctx, getMappedPolicyPath(name, userType, isGroup), &MappedPolicy{Version: 1, Deleted: true})
}

func (store *IAMStoreSys) deleteUserIdentity(ctx context.Context, name string, userType IAMUserType) error {
	return store.saveIAMRevision(ctx, getUserIdentityPath(name, userType), &UserIdentity{Version: 1, Deleted: true})
}

func expireIAMSTSConfig(ctx context.Context, store IAMStorageAPI, path string) error {
	key := strings.TrimSuffix(strings.TrimPrefix(path, iamConfigSTSPrefix), "/"+iamIdentityFile)
	if err := store.deleteIAMConfig(ctx, getMappedPolicyPath(key, stsUser, false)); err != nil && !errors.Is(err, errConfigNotFound) {
		return err
	}
	return store.deleteIAMConfig(ctx, path)
}

type (
	iamExpirationCleanupKey   struct{}
	iamExpirationCleanupState struct{ failed atomic.Bool }
)

func withIAMExpirationCleanup(ctx context.Context) context.Context {
	if _, ok := ctx.Value(iamExpirationCleanupKey{}).(*iamExpirationCleanupState); ok {
		return ctx
	}
	return context.WithValue(ctx, iamExpirationCleanupKey{}, &iamExpirationCleanupState{})
}

func bestEffortIAMExpiration(ctx context.Context, store IAMStorageAPI, path string) {
	state, _ := ctx.Value(iamExpirationCleanupKey{}).(*iamExpirationCleanupState)
	if ctx.Err() != nil || (state != nil && state.failed.Load()) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err := saveIAMRevision(ctx, store, path, &iamExpireIdentity{}); err != nil {
		if state != nil {
			state.failed.Store(true)
		}
		iamLogIf(ctx, err)
	}
}
