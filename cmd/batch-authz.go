// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/minio/minio-go/v7/pkg/tags"
	"github.com/minio/minio/internal/auth"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/pgsty/silo-pkg/v3/policy"
	"github.com/pgsty/silo-pkg/v3/policy/condition"
	"github.com/puzpuzpuz/xsync/v3"
)

// A batch job acts on objects long after the request that submitted it has
// gone. It records who submitted it (batchJobSubmitter, defined alongside
// BatchJobRequest in batch-handlers.go), re-resolves that binding against IAM
// on every run and object action, and refuses any Deny that needs request
// context the job lacks while dropping Allows that need it.

const batchJobSubmitterVersion = 1

const (
	batchSubmitterRoot      = "root"
	batchSubmitterUser      = "user"
	batchSubmitterTemporary = "temporary"
	batchSubmitterService   = "service-account"
)

// batchJobAuthzError refuses a batch job, or one of its actions, for its
// submitter. It ends the job permanently and is never retried.
type batchJobAuthzError struct {
	reason string
}

func (e batchJobAuthzError) Error() string { return e.reason }

func isBatchJobAuthzError(err error) bool {
	var e batchJobAuthzError
	return errors.As(err, &e)
}

// batchJobUnavailableError marks a transient dependency failure (IAM, storage,
// plugin, signing key) that pauses and retries the job instead of deciding.
type batchJobUnavailableError struct {
	reason string
	err    error
}

func (e batchJobUnavailableError) Error() string { return fmt.Sprintf("%s: %v", e.reason, e.err) }
func (e batchJobUnavailableError) Unwrap() error { return e.err }

func batchUnavailable(reason string, err error) error {
	if err == nil || isBatchJobUnavailable(err) {
		return err
	}
	return batchJobUnavailableError{reason: reason, err: err}
}

func isBatchJobUnavailable(err error) bool {
	var e batchJobUnavailableError
	return errors.As(err, &e)
}

func isBatchJobStopped(err error) bool {
	return isBatchJobAuthzError(err) || isBatchJobUnavailable(err)
}

func batchListingError(err error) error {
	if isErrBucketNotFound(err) {
		return err
	}
	return batchUnavailable("object listing unavailable", err)
}

func batchServiceUnavailable(err error) APIError {
	return APIError{Code: "ServiceUnavailable", Description: err.Error(), HTTPStatusCode: http.StatusServiceUnavailable}
}

var (
	errBatchJobResubmit = batchJobAuthzError{reason: "the batch job does not record who submitted it; submit it again"}
	errBatchJobChanged  = batchJobAuthzError{reason: "the credential that submitted the batch job has changed since submission; submit it again"}
	errBatchJobInvalid  = batchJobAuthzError{reason: "the credential that submitted the batch job is no longer valid"}
	errBatchJobSections = batchJobAuthzError{reason: "a batch job must define exactly one job type"}
	errBatchCacheMiss   = errors.New("batch IAM cache miss")
)

func batchSubmitterType(cred auth.Credentials) string {
	switch {
	case cred.IsTemp():
		return batchSubmitterTemporary
	case cred.IsServiceAccount():
		return batchSubmitterService
	default:
		return batchSubmitterUser
	}
}

// batchSubmitterBinding is an HMAC-SHA256 fingerprint of a credential keyed by
// its secret, changing on secret, session token, or parent rotation.
func batchSubmitterBinding(typ string, cred auth.Credentials) []byte {
	mac := hmac.New(sha256.New, []byte(cred.SecretKey))
	for _, s := range []string{"silo batch-job submitter v1", typ, cred.AccessKey, cred.ParentUser, cred.SessionToken} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		mac.Write(n[:])
		mac.Write([]byte(s))
	}
	return mac.Sum(nil)
}

func (sys *IAMSys) identityRecord(accessKey string) (UserIdentity, bool, error) {
	if !sys.Initialized() {
		return UserIdentity{}, false, errServerNotInitialized
	}
	u, ok := sys.store.GetUser(accessKey)
	return u, ok, nil
}

// newBatchJobSubmitter binds the credential that authenticated a
// StartBatchJob request.
func newBatchJobSubmitter(cred auth.Credentials) (*batchJobSubmitter, error) {
	root := globalActiveCred
	if cred.AccessKey == "" {
		return nil, errBatchJobInvalid
	}
	if cred.AccessKey == root.AccessKey {
		if subtle.ConstantTimeCompare([]byte(cred.SecretKey), []byte(root.SecretKey)) != 1 {
			return nil, errBatchJobChanged
		}
		return &batchJobSubmitter{
			Version:   batchJobSubmitterVersion,
			Type:      batchSubmitterRoot,
			AccessKey: root.AccessKey,
			Binding:   batchSubmitterBinding(batchSubmitterRoot, root),
		}, nil
	}
	u, ok, err := globalIAMSys.identityRecord(cred.AccessKey)
	if err != nil {
		return nil, batchUnavailable("IAM identity lookup", err)
	}
	if !ok || u.Credentials.AccessKey != cred.AccessKey || u.Credentials.ParentUser != cred.ParentUser ||
		subtle.ConstantTimeCompare([]byte(u.Credentials.SecretKey), []byte(cred.SecretKey)) != 1 ||
		subtle.ConstantTimeCompare([]byte(u.Credentials.SessionToken), []byte(cred.SessionToken)) != 1 {
		return nil, errBatchJobChanged
	}
	typ := batchSubmitterType(u.Credentials)
	return &batchJobSubmitter{
		Version:       batchJobSubmitterVersion,
		Type:          typ,
		AccessKey:     u.Credentials.AccessKey,
		ParentUser:    u.Credentials.ParentUser,
		UpdatedAt:     u.UpdatedAt,
		RevokedBefore: u.RevokedBefore,
		Binding:       batchSubmitterBinding(typ, u.Credentials),
	}, nil
}

// validateBatchJobAdminReq authenticates StartBatchJob while preserving
// dependency errors as 503 ServiceUnavailable instead of permanent 403.
func validateBatchJobAdminReq(ctx context.Context, w http.ResponseWriter, r *http.Request) (ObjectLayer, auth.Credentials, *batchJobSubmitter) {
	api := newObjectLayerFn()
	if api == nil || globalNotificationSys == nil || !globalIAMSys.Ready() {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrServerNotInitialized), r.URL)
		return nil, auth.Credentials{}, nil
	}
	cred, owner, code := validateAdminSignature(ctx, r, "")
	if code != ErrNone {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(code), r.URL)
		return nil, cred, nil
	}
	submitter, err := newBatchJobSubmitter(cred)
	if err == nil {
		var principal batchJobPrincipal
		principal, err = submitter.principal(ctx)
		if err == nil {
			err = principal.authorizeArgs(policy.Args{
				AccountName:     cred.AccessKey,
				Groups:          cred.Groups,
				Action:          policy.Action(policy.StartBatchJobAction),
				ConditionValues: getConditionValues(r, "", cred),
				IsOwner:         owner,
				Claims:          principal.claims,
			}, nil)
		}
	}
	if err != nil {
		apiErr := errorCodes.ToAPIErrWithErr(ErrAccessDenied, err)
		if isBatchJobUnavailable(err) {
			apiErr = batchServiceUnavailable(err)
		}
		writeErrorResponseJSON(ctx, w, apiErr, r.URL)
		return nil, cred, nil
	}
	return api, cred, submitter
}

// batchJobPrincipal is a submitter resolved against current IAM state.
type batchJobPrincipal struct {
	ctx        context.Context
	typ        string
	accessKey  string
	parentUser string
	groups     []string
	claims     map[string]any
	owner      bool
	temp       bool
	service    bool
}

func (s *batchJobSubmitter) principal(ctx context.Context) (batchJobPrincipal, error) {
	if s == nil || s.AccessKey == "" {
		return batchJobPrincipal{}, errBatchJobResubmit
	}
	if s.Version != batchJobSubmitterVersion {
		return batchJobPrincipal{}, batchJobAuthzError{reason: fmt.Sprintf("unsupported batch job submitter version %d; submit the job again", s.Version)}
	}
	if !globalIAMSys.Ready() {
		return batchJobPrincipal{}, batchUnavailable("IAM is not initialized", errServerNotInitialized)
	}
	root := globalActiveCred
	if s.Type == batchSubmitterRoot {
		if s.AccessKey != root.AccessKey || !hmac.Equal(s.Binding, batchSubmitterBinding(batchSubmitterRoot, root)) {
			return batchJobPrincipal{}, errBatchJobChanged
		}
		if !globalAPIConfig.permitRootAccess() {
			return batchJobPrincipal{}, errBatchJobInvalid
		}
		return batchJobPrincipal{ctx: ctx, typ: batchSubmitterRoot, accessKey: root.AccessKey, owner: true}, nil
	}
	switch s.Type {
	case batchSubmitterUser, batchSubmitterTemporary, batchSubmitterService:
	default:
		return batchJobPrincipal{}, errBatchJobResubmit
	}
	if s.AccessKey == root.AccessKey {
		return batchJobPrincipal{}, errBatchJobChanged
	}
	u, ok, err := globalIAMSys.CheckKey(ctx, s.AccessKey)
	if err != nil {
		return batchJobPrincipal{}, batchUnavailable("IAM credential lookup", err)
	}
	if !ok {
		return batchJobPrincipal{}, errBatchJobInvalid
	}
	cred := u.Credentials
	typ := batchSubmitterType(cred)
	if typ != s.Type || cred.AccessKey != s.AccessKey || cred.ParentUser != s.ParentUser ||
		!u.RevokedBefore.Equal(s.RevokedBefore) ||
		!hmac.Equal(s.Binding, batchSubmitterBinding(typ, cred)) {
		return batchJobPrincipal{}, errBatchJobChanged
	}
	if cred.IsExpired() || cred.Status == auth.AccountOff {
		return batchJobPrincipal{}, errBatchJobInvalid
	}
	p := batchJobPrincipal{
		ctx:        ctx,
		typ:        typ,
		accessKey:  cred.AccessKey,
		parentUser: cred.ParentUser,
		groups:     cred.Groups,
		claims:     map[string]any{},
		temp:       cred.IsTemp(),
		service:    !cred.IsTemp() && cred.IsServiceAccount(),
	}
	if typ != batchSubmitterUser {
		jwtClaims, err := extractJWTClaims(u)
		if err != nil {
			if errors.Is(err, errTokenSigningKeyUnavailable) {
				return batchJobPrincipal{}, batchUnavailable("token signing key", err)
			}
			return batchJobPrincipal{}, errBatchJobInvalid
		}
		p.claims = jwtClaims.Map()
		if err := decodeBatchSessionPolicy(p.claims); err != nil {
			return batchJobPrincipal{}, errBatchJobInvalid
		}
	}
	p.owner = cred.ParentUser == root.AccessKey && cred.AccessKey != siteReplicatorSvcAcc
	if p.owner && !globalAPIConfig.permitRootAccess() {
		return batchJobPrincipal{}, errBatchJobInvalid
	}
	if _, ok := p.claims[policy.SessionPolicyName]; ok {
		p.owner = false
	}
	return p, nil
}

func decodeBatchSessionPolicy(claims map[string]any) error {
	sp, ok := claims[policy.SessionPolicyName]
	if !ok {
		return nil
	}
	s, ok := sp.(string)
	if !ok {
		return errAuthentication
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return errAuthentication
	}
	claims[sessionPolicyNameExtracted] = string(b)
	return nil
}

// batchAuthzRequest is one action a batch job is about to take.
type batchAuthzRequest struct {
	action      policy.Action
	bucket      string
	object      string
	versionID   string
	tags        string
	tagsUnknown bool
	values      map[string][]string
}

const batchAuthzMarker = "batch-job"

var batchServerConditionKeys = map[string]bool{
	condition.AWSCurrentTime.ToKey().String():    true,
	condition.AWSEpochTime.ToKey().String():      true,
	condition.AWSPrincipalType.ToKey().String():  true,
	condition.AWSUserID.ToKey().String():         true,
	condition.AWSUsername.ToKey().String():       true,
	condition.AWSGroups.ToKey().String():         true,
	condition.S3VersionID.ToKey().String():       true,
	condition.ExistingObjectTag.ToKey().String(): true,
}

var batchRequestConditionKeys = map[string]condition.KeyName{
	condition.S3Prefix.Name():                              condition.S3Prefix,
	condition.S3XAmzServerSideEncryption.Name():            condition.S3XAmzServerSideEncryption,
	condition.S3XAmzServerSideEncryptionAwsKmsKeyID.Name(): condition.S3XAmzServerSideEncryptionAwsKmsKeyID,
	condition.S3ObjectLockMode.Name():                      condition.S3ObjectLockMode,
	condition.S3ObjectLockRetainUntilDate.Name():           condition.S3ObjectLockRetainUntilDate,
	condition.S3ObjectLockLegalHold.Name():                 condition.S3ObjectLockLegalHold,
	condition.RequestObjectTagKeys.Name():                  condition.RequestObjectTagKeys,
}

func (req batchAuthzRequest) suppliedConditionKeys() map[string]bool {
	supplied := make(map[string]bool, len(batchServerConditionKeys)+len(req.values))
	for k := range batchServerConditionKeys {
		supplied[k] = true
	}
	if req.tagsUnknown {
		delete(supplied, condition.ExistingObjectTag.ToKey().String())
	}
	for name := range req.values {
		if key, ok := batchRequestConditionKeys[name]; ok {
			supplied[key.ToKey().String()] = true
		}
		if strings.HasPrefix(name, condition.RequestObjectTag.Name()+"/") {
			supplied[condition.RequestObjectTag.ToKey().String()] = true
		}
	}
	return supplied
}

func batchKeySupplied(supplied map[string]bool, name string) bool {
	if i := strings.IndexByte(name, '/'); i >= 0 {
		name = name[:i]
	}
	if strings.HasPrefix(name, "jwt:") || strings.HasPrefix(name, "ldap:") {
		return true
	}
	return supplied[name]
}

func (p batchJobPrincipal) conditionValues(req batchAuthzRequest) map[string][]string {
	now := UTCNow()
	username := p.accessKey
	if p.temp || p.service {
		username = p.parentUser
	}
	principalType := "User"
	if len(p.claims) > 0 {
		principalType = "AssumedRole"
	}
	if username == globalActiveCred.AccessKey {
		principalType = "Account"
	}
	values := map[string][]string{
		"CurrentTime":   {now.Format(time.RFC3339)},
		"EpochTime":     {strconv.FormatInt(now.Unix(), 10)},
		"principaltype": {principalType},
		"userid":        {username},
		"username":      {username},
	}
	for k, v := range p.claims {
		if s, ok := v.(string); ok {
			values[strings.ToLower(strings.TrimPrefix(k, "ldap"))] = []string{s}
		}
	}
	for k := range values {
		if k == "versionid" || k == "prefix" || k == "authtype" ||
			strings.HasPrefix(k, "existingobjecttag/") || strings.HasPrefix(k, "requestobjecttag") ||
			strings.HasPrefix(k, "x-amz-") || strings.HasPrefix(k, "object-lock-") {
			delete(values, k)
		}
	}
	values["authType"] = []string{batchAuthzMarker}
	if req.versionID != "" {
		values["versionid"] = []string{versionIDForPolicy(req.versionID)}
	}
	if req.tags != "" {
		if t, err := tags.ParseObjectTags(req.tags); err == nil {
			for k, v := range t.ToMap() {
				values[condition.NewKey(condition.ExistingObjectTag, k).Name()] = []string{v}
			}
		}
	}
	for k, v := range req.values {
		values[k] = v
	}
	if grpsVal, ok := p.claims["groups"]; ok {
		if grpsIs, ok := grpsVal.([]any); ok {
			var grps []string
			for _, gI := range grpsIs {
				if g, ok := gI.(string); ok {
					grps = append(grps, g)
				}
			}
			if len(grps) > 0 {
				values["groups"] = grps
			}
		}
	}
	if _, ok := values["groups"]; !ok && len(p.groups) > 0 {
		values["groups"] = p.groups
	}
	return values
}

// batchUniqueVersions avoids duplicate authorization passes when the read copy
// and the cross-pool logical view have identical authorization-relevant fields.
func batchUniqueVersions(a, b ObjectInfo) []ObjectInfo {
	if a.Bucket == b.Bucket && a.Name == b.Name && a.VersionID == b.VersionID &&
		a.UserTags == b.UserTags && a.DeleteMarker == b.DeleteMarker &&
		a.ModTime.Equal(b.ModTime) && maps.Equal(a.UserDefined, b.UserDefined) {
		return []ObjectInfo{a}
	}
	return []ObjectInfo{a, b}
}

func (p batchJobPrincipal) authorize(req batchAuthzRequest) error {
	args := policy.Args{
		AccountName:     p.accessKey,
		Groups:          p.groups,
		Action:          req.action,
		BucketName:      req.bucket,
		ObjectName:      req.object,
		ConditionValues: p.conditionValues(req),
		IsOwner:         p.owner,
		Claims:          p.claims,
	}
	return p.authorizeArgs(args, &req)
}

func (p batchJobPrincipal) authorizeArgs(args policy.Args, req *batchAuthzRequest) error {
	denied := batchJobAuthzError{reason: "the batch job submitter is not allowed " + string(args.Action)}
	if req != nil {
		denied.reason = batchDeniedReason(*req)
	}
	ctx := p.ctx
	if ctx == nil {
		ctx = GlobalContext
	}
	plugin := newGlobalAuthZPluginFn()
	mapped, session, err := globalIAMSys.batchLocalPolicies(ctx, p, args, plugin == nil)
	if err != nil {
		if errors.Is(err, errNoSuchPolicy) || errors.Is(err, errAuthentication) || errors.Is(err, errNoSuchUser) || errors.Is(err, errNoSuchGroup) {
			return denied
		}
		return batchUnavailable("IAM policy lookup", err)
	}
	if req != nil {
		supplied := req.suppliedConditionKeys()
		var refuse bool
		if mapped, _, refuse = batchContextFree(mapped, args, supplied); !refuse {
			session, _, refuse = batchContextFree(session, args, supplied)
		}
		if refuse {
			return batchJobAuthzError{reason: denied.reason + ": a policy statement depends on request context that a batch job does not have"}
		}
	}
	sessionDenies := func() bool {
		if session == nil {
			return false
		}
		spArgs := args
		spArgs.IsOwner, spArgs.DenyOnly = false, false
		return !session.IsAllowed(spArgs)
	}
	if plugin != nil {
		ok, err := plugin.IsAllowedContext(ctx, args)
		if err != nil {
			return batchUnavailable("authorization plugin", err)
		}
		if !ok || sessionDenies() {
			return denied
		}
		return nil
	}
	if args.IsOwner {
		return nil
	}
	if p.service {
		if p.claims[parentClaim] != p.parentUser {
			return denied
		}
		if _, ok := p.claims[iamPolicyClaimNameSA()].(string); !ok {
			return denied
		}
	}
	if sessionDenies() {
		return denied
	}
	ownerDerived := (p.temp || p.service) && p.parentUser != "" && p.parentUser == globalActiveCred.AccessKey
	if !ownerDerived {
		if p.service {
			args.AccountName = p.parentUser
		}
		if mapped == nil || !mapped.IsAllowed(args) {
			return denied
		}
	}
	return nil
}

// batchContextFree drops Allow statements needing unsupplied request context
// and sets refuse=true if any potentially matching Deny needs it.
func batchContextFree(pol *policy.Policy, args policy.Args, supplied map[string]bool) (out *policy.Policy, dropped, refuse bool) {
	if pol == nil {
		return nil, false, false
	}
	var kept []policy.Statement
	for i, st := range pol.Statements {
		if !batchStatementNeedsRequest(st, args, supplied) {
			if dropped {
				kept = append(kept, st)
			}
			continue
		}
		if st.Effect != policy.Allow {
			return pol, false, true
		}
		if !dropped {
			kept = append(make([]policy.Statement, 0, len(pol.Statements)-1), pol.Statements[:i]...)
			dropped = true
		}
	}
	if !dropped {
		return pol, false, false
	}
	return &policy.Policy{ID: pol.ID, Version: pol.Version, Statements: kept}, true, false
}

func batchDeniedReason(req batchAuthzRequest) string {
	resource := req.bucket
	if req.object != "" {
		resource = req.bucket + slashSeparator + req.object
	}
	if req.versionID != "" {
		resource += " (versionId " + req.versionID + ")"
	}
	return fmt.Sprintf("the batch job submitter is not allowed %s on %s", req.action, resource)
}

const batchIAMLoadTimeout = 5 * time.Second

// batchPolicySnapshot reads uncached mappings and policy documents at a single
// cache revision while releasing the cache read lock across storage I/O.
type batchPolicySnapshot struct {
	*IAMStoreSys
	ctx   context.Context
	cache *iamCache
	mu    sync.Mutex
	reads int
}

func (store *IAMStoreSys) batchSnapshot(ctx context.Context) *batchPolicySnapshot {
	store.writeMu.Lock()
	return &batchPolicySnapshot{IAMStoreSys: store, ctx: ctx, cache: store.rlock()}
}

func (s *batchPolicySnapshot) release() {
	s.runlock()
	s.writeMu.Unlock()
}

func (s *batchPolicySnapshot) read(fn func(ctx context.Context) error) error {
	s.mu.Lock()
	if s.reads == 0 {
		s.runlock()
	}
	s.reads++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.reads--
		if s.reads == 0 {
			s.rlock()
		}
	}()
	ctx, cancel := context.WithTimeout(s.ctx, batchIAMLoadTimeout)
	defer cancel()
	return fn(ctx)
}

func (s *batchPolicySnapshot) loadMappedPolicy(_ context.Context, name string, userType IAMUserType, isGroup bool, m *xsync.MapOf[string, MappedPolicy]) error {
	return s.read(func(ctx context.Context) error {
		return s.IAMStoreSys.loadMappedPolicy(ctx, name, userType, isGroup, m)
	})
}

func (s *batchPolicySnapshot) loadGroup(context.Context, string, map[string]GroupInfo) error {
	return errors.New("batch authorization does not load groups")
}

func (s *batchPolicySnapshot) loadPolicyDoc(name string, out map[string]PolicyDoc) error {
	return s.read(func(ctx context.Context) error { return s.IAMStoreSys.loadPolicyDoc(ctx, name, out) })
}

// batchLocalPolicies resolves the submitter's local mapped policy and inline
// session policy. Cached mappings and documents resolve under a single rlock()
// without taking writeMu; cache misses fall back to batchPolicySnapshot.
func (sys *IAMSys) batchLocalPolicies(ctx context.Context, p batchJobPrincipal, args policy.Args, withMapped bool) (mapped, session *policy.Policy, err error) {
	if withMapped && args.IsOwner {
		return nil, nil, nil
	}
	derived := p.temp || p.service
	ownerDerived := derived && p.parentUser != "" && p.parentUser == globalActiveCred.AccessKey
	if withMapped && p.typ != batchSubmitterRoot && !ownerDerived {
		targetName := p.accessKey
		if derived {
			targetName = p.parentUser
		}
		mapped, err = sys.resolveBatchMappedPolicy(ctx, targetName, derived, args.Groups, args.Claims)
		if err != nil {
			return nil, nil, err
		}
	}
	if derived && (!p.service || p.claims[iamPolicyClaimNameSA()] != inheritedPolicyType) {
		sp, has, perr := parseSessionPolicy(p.claims, p.service)
		if perr != nil {
			return nil, nil, fmt.Errorf("%w: %v", errAuthentication, perr)
		}
		if has {
			session = sp
		}
	}
	return mapped, session, nil
}

func (sys *IAMSys) resolveBatchMappedPolicy(ctx context.Context, name string, derived bool, groups []string, claims map[string]any) (*policy.Policy, error) {
	// Fast path: resolve entirely under rlock() when all mappings and docs are cached.
	cache := sys.store.rlock()
	names, err := sys.resolveMappedPolicyNames(cache, cacheOnlyMappingLoader{IAMStoreSys: sys.store, missErr: errBatchCacheMiss}, name, derived, groups, claims, false)
	if err == nil {
		selected := make([]policy.Policy, 0, len(names))
		allCached := true
		for _, n := range names {
			doc, ok := cache.iamPolicyDocsMap[n]
			if !ok {
				allCached = false
				break
			}
			selected = append(selected, doc.Policy)
		}
		if allCached {
			sys.store.runlock()
			merged := policy.MergePolicies(selected...)
			return &merged, nil
		}
	} else if !errors.Is(err, errBatchCacheMiss) {
		sys.store.runlock()
		return nil, err
	}
	sys.store.runlock()

	// Slow path: acquire snapshot (writeMu + release rlock during storage reads).
	snap := sys.store.batchSnapshot(ctx)
	defer snap.release()
	names, err = sys.resolveMappedPolicyNames(snap.cache, snap, name, derived, groups, claims, false)
	if err != nil {
		return nil, err
	}
	selected := make([]policy.Policy, 0, len(names))
	for _, n := range names {
		doc, ok := snap.cache.iamPolicyDocsMap[n]
		if !ok {
			loaded := make(map[string]PolicyDoc)
			if err := snap.loadPolicyDoc(n, loaded); errors.Is(err, errNoSuchPolicy) {
				continue
			} else if err != nil {
				return nil, err
			}
			doc, ok = loaded[n]
			if !ok {
				return nil, fmt.Errorf("load IAM policy %q returned no document", n)
			}
		}
		selected = append(selected, doc.Policy)
	}
	merged := policy.MergePolicies(selected...)
	return &merged, nil
}

func batchStatementNeedsRequest(st policy.Statement, args policy.Args, supplied map[string]bool) bool {
	if (!st.Actions.Match(args.Action) && !st.Actions.IsEmpty()) || st.NotActions.Match(args.Action) {
		return false
	}
	for _, resources := range []policy.ResourceSet{st.Resources, st.NotResources} {
		for r := range resources {
			if batchUnsuppliedVariable(r.Pattern, supplied) {
				return true
			}
		}
	}
	if !batchStatementMayApply(st, args) {
		return false
	}
	for key := range st.Conditions.Keys() {
		if !batchKeySupplied(supplied, key.String()) {
			return true
		}
	}
	if len(st.Conditions) > 0 {
		data, err := json.Marshal(st.Conditions)
		if err != nil || batchConditionsNeedVariables(data, supplied) {
			return true
		}
	}
	return false
}

func batchUnsuppliedVariable(s string, supplied map[string]bool) bool {
	for {
		i := strings.Index(s, "${")
		if i < 0 {
			return false
		}
		s = s[i+2:]
		j := strings.IndexByte(s, '}')
		if j < 0 {
			return false
		}
		if condition.CommonKeysMap[condition.KeyName(s[:j])] && !batchKeySupplied(supplied, s[:j]) {
			return true
		}
		s = s[j+1:]
	}
}

func batchConditionsNeedVariables(data []byte, supplied map[string]bool) bool {
	var conditions map[string]map[string]condition.ValueSet
	if err := json.Unmarshal(data, &conditions); err != nil {
		return true
	}
	for name, keys := range conditions {
		name = strings.TrimPrefix(strings.TrimPrefix(name, "ForAnyValue:"), "ForAllValues:")
		name = strings.TrimSuffix(name, "IfExists")
		switch name {
		case "StringEquals", "StringNotEquals", "StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase", "StringLike", "StringNotLike", "BinaryEquals":
		default:
			continue
		}
		for _, values := range keys {
			for value := range values {
				s, err := value.GetString()
				if err != nil {
					return true
				}
				if name == "BinaryEquals" {
					decoded, err := base64.StdEncoding.DecodeString(s)
					if err != nil {
						return true
					}
					s = string(decoded)
				}
				for _, key := range condition.CommonKeys {
					if strings.Contains(s, key.VarName()) && !batchKeySupplied(supplied, string(key)) {
						return true
					}
				}
			}
		}
	}
	return false
}

func batchStatementMayApply(st policy.Statement, args policy.Args) bool {
	for _, actions := range []policy.ActionSet{st.Actions, st.NotActions} {
		for action := range actions {
			if policy.TableAction(action).IsValid() || policy.VectorsAction(action).IsValid() {
				return true
			}
		}
	}
	for _, resources := range []policy.ResourceSet{st.Resources, st.NotResources} {
		for r := range resources {
			if r.Type != policy.ResourceARNS3 && (r.Type != policy.ResourceARNAll || r.Pattern != "*") {
				return true
			}
		}
	}
	resources := []string{args.BucketName + "/" + strings.TrimPrefix(args.ObjectName, "/")}
	if args.ObjectName == "" {
		resources = []string{args.BucketName, args.BucketName + "/"}
	}
	for _, resource := range resources {
		if len(st.Resources) > 0 && !st.Resources.Match(resource, args.ConditionValues) {
			continue
		}
		if len(st.NotResources) > 0 && st.NotResources.Match(resource, args.ConditionValues) {
			continue
		}
		return true
	}
	return false
}

// batchFilterReads describes the permissions needed to evaluate a filter.
// Derive them from the configured fields, even when a version lacks those fields.
type batchFilterReads struct {
	object, tagging, retention, legalHold bool
}

func (r *batchFilterReads) add(tags, metadata []BatchJobKV) {
	if len(tags) > 0 {
		r.tagging = true
	}
	if len(tags) > 0 || len(metadata) > 0 {
		r.object = true
	}
	for _, kv := range metadata {
		switch {
		case strings.EqualFold(kv.Key, xhttp.AmzObjectTagging), strings.EqualFold(kv.Key, xhttp.AmzTagCount):
			r.tagging = true
		case strings.EqualFold(kv.Key, xhttp.AmzObjectLockMode), strings.EqualFold(kv.Key, xhttp.AmzObjectLockRetainUntilDate):
			r.retention = true
		case strings.EqualFold(kv.Key, xhttp.AmzObjectLockLegalHold):
			r.legalHold = true
		}
	}
}

// Push and rotation stop at the tag filter when one is configured.
func batchWalkFilterReads(tags, metadata []BatchJobKV) batchFilterReads {
	if len(tags) > 0 {
		metadata = nil
	}
	var reads batchFilterReads
	reads.add(tags, metadata)
	return reads
}

func (r batchFilterReads) requests(bucket, object, versionID, userTags string) []batchAuthzRequest {
	if !r.object {
		return nil
	}
	if versionID == "" {
		versionID = nullVersionID
	}
	actions := []policy.Action{policy.GetObjectAction, policy.GetObjectVersionAction}
	if r.tagging {
		actions = append(actions, policy.GetObjectTaggingAction, policy.GetObjectVersionTaggingAction)
	}
	if r.retention {
		actions = append(actions, policy.GetObjectRetentionAction)
	}
	if r.legalHold {
		actions = append(actions, policy.GetObjectLegalHoldAction)
	}
	reqs := make([]batchAuthzRequest, 0, len(actions))
	for _, action := range actions {
		reqs = append(reqs, batchAuthzRequest{action: action, bucket: bucket, object: object, versionID: versionID, tags: userTags})
	}
	return reqs
}

// Walk filters run before FileInfo.ToObjectInfo decodes the stored name.
func (r batchFilterReads) authorizeFile(ctx context.Context, sub *batchJobSubmitter, bucket string, fi *FileInfo) error {
	if !r.object || fi.Deleted {
		return nil
	}
	return sub.authorize(ctx, r.requests(bucket, decodeDirObject(fi.Name), fi.VersionID, fi.Metadata[xhttp.AmzObjectTagging])...)
}

func (s *batchJobSubmitter) authorize(ctx context.Context, reqs ...batchAuthzRequest) error {
	p, err := s.principal(ctx)
	if err != nil {
		return err
	}
	for _, req := range reqs {
		if err := p.authorize(req); err != nil {
			return err
		}
	}
	return nil
}

func (j BatchJobRequest) startAuthzRequests() []batchAuthzRequest {
	list := func(bucket string, prefixes []string) []batchAuthzRequest {
		if len(prefixes) == 0 {
			prefixes = []string{""}
		}
		var reqs []batchAuthzRequest
		for _, prefix := range prefixes {
			values := map[string][]string{condition.S3Prefix.Name(): {prefix}}
			reqs = append(reqs,
				batchAuthzRequest{action: policy.ListBucketAction, bucket: bucket, values: values},
				batchAuthzRequest{action: policy.ListBucketVersionsAction, bucket: bucket, values: values},
			)
		}
		return reqs
	}
	switch {
	case j.Replicate != nil:
		if !j.Replicate.RemoteToLocal() {
			return list(j.Replicate.Source.Bucket, j.Replicate.Source.Prefix.F())
		}
	case j.KeyRotate != nil:
		return list(j.KeyRotate.Bucket, []string{j.KeyRotate.Prefix})
	case j.Expire != nil:
		return list(j.Expire.Bucket, batchCanonicalPrefixes(j.Expire.Prefix.F()))
	}
	return nil
}

func (j BatchJobRequest) jobSections() int {
	n := 0
	for _, set := range []bool{j.Replicate != nil, j.KeyRotate != nil, j.Expire != nil} {
		if set {
			n++
		}
	}
	return n
}

func (ri *batchJobInfo) pause(err error) {
	ri.mu.Lock()
	defer ri.mu.Unlock()
	if ri.FailureReason != "" {
		return
	}
	ri.Complete, ri.Failed = false, false
	ri.PausedReason = err.Error()
}

func (ri *batchJobInfo) savePaused(ctx context.Context, api ObjectLayer, job BatchJobRequest, err error) error {
	ri.pause(err)
	globalBatchJobsMetrics.save(job.ID, ri)
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if saveErr := ri.updateAfter(saveCtx, api, 0, job); saveErr != nil {
		return batchUnavailable("saving paused job", errors.Join(err, saveErr))
	}
	return err
}

func (ri *batchJobInfo) refuse(err error) {
	ri.mu.Lock()
	defer ri.mu.Unlock()
	if ri.FailureReason == "" {
		ri.FailureReason = err.Error()
	}
	ri.Complete = false
	ri.Failed = true
	ri.PausedReason = ""
}

func (ri *batchJobInfo) refused() bool {
	ri.mu.RLock()
	defer ri.mu.RUnlock()
	return ri.FailureReason != ""
}

func (ri *batchJobInfo) startAuthorized(ctx context.Context, api ObjectLayer, job BatchJobRequest) (done bool, err error) {
	if !ri.refused() {
		err := job.Submitter.authorize(ctx, job.startAuthzRequests()...)
		if err == nil && job.jobSections() != 1 {
			err = errBatchJobSections
		}
		if err == nil {
			ri.mu.Lock()
			ri.PausedReason = ""
			ri.mu.Unlock()
			if err := ri.updateAfter(ctx, api, 0, job); err != nil {
				return true, batchUnavailable("saving job progress", err)
			}
			return false, nil
		}
		if isBatchJobUnavailable(err) {
			return true, ri.savePaused(ctx, api, job, err)
		}
		if !isBatchJobAuthzError(err) {
			return true, err
		}
		ri.refuse(err)
		batchLogIf(ctx, fmt.Errorf("batch job %s refused: %w", job.ID, err))
	}
	globalBatchJobsMetrics.save(job.ID, ri)
	if err := ri.updateAfter(ctx, api, 0, job); err != nil {
		return true, batchUnavailable("saving job refusal", err)
	}
	return true, nil
}
