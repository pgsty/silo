// Copyright (c) 2026 Denis Babchuk
//
// This file is part of Silo Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/minio/minio-go/v7/pkg/set"
	"github.com/minio/minio-go/v7/pkg/tags"
	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/logger"
	"github.com/pgsty/silo-pkg/v3/policy"
	"github.com/pgsty/silo-pkg/v3/policy/condition"
)

func withScopedReqObject(ctx context.Context, bucket, object, versionID string, fn func() APIErrorCode) APIErrorCode {
	reqInfo := logger.GetReqInfo(ctx)
	if reqInfo == nil {
		return ErrAccessDenied
	}
	prevBucket, prevObject, prevVID := reqInfo.BucketName, reqInfo.ObjectName, reqInfo.VersionID
	reqInfo.BucketName = bucket
	reqInfo.ObjectName = object
	reqInfo.VersionID = versionID
	defer func() {
		reqInfo.BucketName = prevBucket
		reqInfo.ObjectName = prevObject
		reqInfo.VersionID = prevVID
	}()
	return fn()
}

func objectVersionAction(base policy.Action, versionID string) (policy.Action, bool) {
	if versionID == "" {
		return base, false
	}
	switch base {
	case policy.GetObjectAction:
		return policy.GetObjectVersionAction, true
	case policy.GetObjectTaggingAction:
		return policy.GetObjectVersionTaggingAction, true
	case policy.PutObjectTaggingAction:
		return policy.PutObjectVersionTaggingAction, true
	case policy.DeleteObjectTaggingAction:
		return policy.DeleteObjectVersionTaggingAction, true
	default:
		return base, false
	}
}

// isTargetActionExplicitlyDenied checks the target passed to authorizeTargetWithTags,
// which can differ from the bucket and object recorded on the request.
func isTargetActionExplicitlyDenied(ctx context.Context, r *http.Request, action policy.Action, bucket, object, versionID, existingTags string, requestTags *string) bool {
	reqInfo := logger.GetReqInfo(ctx)
	if reqInfo == nil {
		return true
	}
	if reqInfo.Owner {
		return false
	}
	cred := reqInfo.Cred

	if cred.AccessKey == "" {
		// BucketPolicy.IsAllowed evaluates explicit Deny statements first and
		// returns true when IsOwner is set, so !IsAllowed means explicitly denied.
		return !globalPolicySys.IsAllowed(policy.BucketPolicyArgs{
			Action:          action,
			BucketName:      bucket,
			ObjectName:      object,
			ConditionValues: buildAuthConditionValues(ctx, r, action, versionID, reqInfo.Region, auth.AnonymousCredentials, existingTags, requestTags),
			IsOwner:         true,
		})
	}

	args := policy.Args{
		AccountName:     cred.AccessKey,
		Groups:          cred.Groups,
		Action:          action,
		BucketName:      bucket,
		ObjectName:      object,
		ConditionValues: buildAuthConditionValues(ctx, r, action, versionID, "", cred, existingTags, requestTags),
		IsOwner:         false,
		Claims:          cred.Claims,
		DenyOnly:        true,
	}
	if newGlobalAuthZPluginFn() != nil {
		return !globalIAMSys.IsAllowed(args)
	}
	if !globalIAMSys.Initialized() {
		return false
	}
	sets, err := globalIAMSys.resolveCredentialPolicySets(cred, false)
	if err != nil {
		// Fail closed: an unreadable policy could hold an explicit Deny.
		return true
	}
	for _, policies := range sets {
		for _, p := range policies {
			if !p.IsAllowed(args) {
				return true
			}
		}
	}
	return false
}

func authorizeVersionedRequestWithTags(ctx context.Context, r *http.Request, baseAction policy.Action, versionID, existingTags string, requestTags *string) APIErrorCode {
	reqInfo := logger.GetReqInfo(ctx)
	if reqInfo == nil {
		return ErrAccessDenied
	}
	if verAction, ok := objectVersionAction(baseAction, versionID); ok {
		if authorizeTargetWithTags(ctx, r, verAction, reqInfo.BucketName, reqInfo.ObjectName, versionID, existingTags, requestTags) == ErrNone {
			// Either action can grant access, but an explicit Deny on either takes precedence.
			if isTargetActionExplicitlyDenied(ctx, r, baseAction, reqInfo.BucketName, reqInfo.ObjectName, versionID, existingTags, requestTags) {
				return ErrAccessDenied
			}
			return ErrNone
		}
		if isTargetActionExplicitlyDenied(ctx, r, verAction, reqInfo.BucketName, reqInfo.ObjectName, versionID, existingTags, requestTags) {
			return ErrAccessDenied
		}
	}
	return authorizeTargetWithTags(ctx, r, baseAction, reqInfo.BucketName, reqInfo.ObjectName, versionID, existingTags, requestTags)
}

func authorizeVersionedRequestWithExistingTags(ctx context.Context, r *http.Request, baseAction policy.Action, versionID, existingTags string) APIErrorCode {
	return authorizeVersionedRequestWithTags(ctx, r, baseAction, versionID, existingTags, nil)
}

// authorizeVersionedRequestWithUnreadTags decides whether to disclose readErr
// for an object whose stored tags could not be read. It never grants object
// access: for a 5xx storage error it tries a bounded set of tag candidates from
// cached policies and lets normal authorization decide.
func authorizeVersionedRequestWithUnreadTags(ctx context.Context, r *http.Request, baseAction policy.Action, versionID string, readErr error) APIErrorCode {
	s3Err := authorizeVersionedRequestWithExistingTags(ctx, r, baseAction, versionID, "")
	if s3Err == ErrNone || toAPIError(ctx, readErr).HTTPStatusCode < http.StatusInternalServerError {
		return s3Err
	}
	return authorizeVersionedRequestWithTagCandidates(ctx, r, baseAction, versionID, s3Err)
}

func authorizeVersionedRequestWithPotentialTags(ctx context.Context, r *http.Request, baseAction policy.Action, versionID string) APIErrorCode {
	s3Err := authorizeVersionedRequestWithExistingTags(ctx, r, baseAction, versionID, "")
	if s3Err == ErrNone {
		return ErrNone
	}
	return authorizeVersionedRequestWithTagCandidates(ctx, r, baseAction, versionID, s3Err)
}

func authorizeVersionedRequestWithTagCandidates(ctx context.Context, r *http.Request, baseAction policy.Action, versionID string, s3Err APIErrorCode) APIErrorCode {
	candidates := policyExistingObjectTags(ctx, r, baseAction)
	if verAction, ok := objectVersionAction(baseAction, versionID); ok {
		candidates = append(candidates, policyExistingObjectTags(ctx, r, verAction)...)
	}
	for _, existingTags := range slices.Compact(candidates) {
		if authorizeVersionedRequestWithExistingTags(ctx, r, baseAction, versionID, existingTags) == ErrNone {
			return ErrNone
		}
	}
	return s3Err
}

// canPotentiallyAllowAction reports whether the authenticated caller has any
// grant capable of allowing action on bucket/object once condition values
// (such as copied source tags on CopyObject) are resolved.
func canPotentiallyAllowAction(ctx context.Context, r *http.Request, action policy.Action, bucket, object string) bool {
	reqInfo := logger.GetReqInfo(ctx)
	if reqInfo == nil {
		return false
	}
	emptyTags := ""
	if authorizeTargetWithTags(ctx, r, action, bucket, object, "", "", &emptyTags) == ErrNone {
		return true
	}
	if reqInfo.Owner {
		return true
	}
	cred := reqInfo.Cred
	if cred.AccessKey == "" {
		p, err := globalPolicySys.Get(bucket)
		if err != nil {
			return false
		}
		values := getConditionValues(r, reqInfo.Region, auth.AnonymousCredentials)
		for _, st := range p.Statements {
			if st.Effect != policy.Allow {
				continue
			}
			probe := st
			probe.Conditions = nil
			if probe.IsAllowed(policy.BucketPolicyArgs{Action: action, BucketName: bucket, ObjectName: object, ConditionValues: values}) {
				return true
			}
		}
		return false
	}
	if newGlobalAuthZPluginFn() != nil || !globalIAMSys.Initialized() {
		return true
	}
	sets, err := globalIAMSys.resolveCredentialPolicySets(cred, false)
	if err != nil {
		return false
	}
	values := getConditionValues(r, "", cred)
	probeArgs := policy.Args{
		AccountName:     cred.AccessKey,
		Groups:          cred.Groups,
		Action:          action,
		BucketName:      bucket,
		ObjectName:      object,
		ConditionValues: values,
		Claims:          cred.Claims,
	}
	for _, policies := range sets {
		setAllows := false
		for _, p := range policies {
			for _, st := range p.Statements {
				if st.Effect != policy.Allow {
					continue
				}
				probe := st
				probe.Conditions = nil
				if probe.IsAllowed(probeArgs) {
					setAllows = true
					break
				}
			}
			if setAllows {
				break
			}
		}
		if len(policies) > 0 && !setAllows {
			return false
		}
		if len(policies) == 0 && cred.ParentUser != globalActiveCred.AccessKey && cred.AccessKey != globalActiveCred.AccessKey {
			return false
		}
	}
	return true
}

func canReturnObjectTagsHeader(ctx context.Context, r *http.Request, versionID, existingTags string) bool {
	reqInfo := logger.GetReqInfo(ctx)
	if reqInfo == nil {
		return false
	}
	if isTargetActionExplicitlyDenied(ctx, r, policy.GetObjectTaggingAction, reqInfo.BucketName, reqInfo.ObjectName, versionID, existingTags, nil) {
		return false
	}
	if verAction, ok := objectVersionAction(policy.GetObjectTaggingAction, versionID); ok {
		if isTargetActionExplicitlyDenied(ctx, r, verAction, reqInfo.BucketName, reqInfo.ObjectName, versionID, existingTags, nil) {
			return false
		}
	}
	if authorizeVersionedRequestWithExistingTags(ctx, r, policy.GetObjectTaggingAction, versionID, existingTags) == ErrNone {
		return true
	}
	return reqInfo.Cred.AccessKey != "" &&
		isRequestSignatureV4(r) &&
		!isRequestPresignedSignatureV4(r) &&
		authorizeTargetWithTags(ctx, r, policy.ReplicateTagsAction, reqInfo.BucketName, reqInfo.ObjectName, versionID, existingTags, nil) == ErrNone
}

// maxExistingTagCandidates bounds the tag sets tried for one request.
const maxExistingTagCandidates = 64

func (sys *IAMSys) unreadTagPolicySets(cred auth.Credentials) [][]policy.Policy {
	sets, _ := sys.resolveCredentialPolicySets(cred, true)
	return sets
}

// policyExistingObjectTags returns tag sets under which the caller's policies
// may allow action on the request's object: one Allow from each policy set,
// combined with alternatives keeping tag-dependent Deny statements from matching.
func policyExistingObjectTags(ctx context.Context, r *http.Request, action policy.Action) []string {
	reqInfo := logger.GetReqInfo(ctx)
	if reqInfo == nil {
		return nil
	}
	bucket, object := reqInfo.BucketName, reqInfo.ObjectName
	var (
		allows [][]map[string]string
		denies [][]map[string]string
	)
	add := func(effect policy.Effect, conditions condition.Functions, values map[string][]string, fromSet *[]map[string]string) {
		candidates := existingObjectTagsCandidatesFor(effect, conditions, values)
		if effect == policy.Allow {
			*fromSet = append(*fromSet, candidates...)
		} else if len(candidates) > 0 {
			denies = append(denies, candidates)
		}
	}
	switch {
	case reqInfo.Cred.AccessKey == "":
		p, err := globalPolicySys.Get(bucket)
		if err != nil {
			return nil
		}
		values := getConditionValues(r, reqInfo.Region, auth.AnonymousCredentials)
		var fromSet []map[string]string
		for _, st := range p.Statements {
			match := st
			match.Effect, match.Conditions = policy.Allow, nil
			if match.IsAllowed(policy.BucketPolicyArgs{Action: action, BucketName: bucket, ObjectName: object, ConditionValues: values}) {
				add(st.Effect, st.Conditions, values, &fromSet)
			}
		}
		allows = append(allows, fromSet)
	case newGlobalAuthZPluginFn() == nil && globalIAMSys.Initialized():
		values := getConditionValues(r, "", reqInfo.Cred)
		for _, policies := range globalIAMSys.unreadTagPolicySets(reqInfo.Cred) {
			var fromSet []map[string]string
			for _, p := range policies {
				for _, st := range p.Statements {
					match := st
					match.Effect, match.Conditions = policy.Allow, nil
					if match.IsAllowed(policy.Args{Action: action, BucketName: bucket, ObjectName: object, ConditionValues: values}) {
						add(st.Effect, st.Conditions, values, &fromSet)
					}
				}
			}
			allows = append(allows, fromSet)
		}
	}
	combos := []map[string]string{{}}
	for _, fromSet := range append(allows, denies...) {
		combos = mergeTagCandidates(combos, append(uniqueExistingObjectTagMaps(fromSet), nil), false)
	}
	var candidates []string
	for _, combo := range combos {
		if len(combo) != 0 { // empty tags were already authorized
			t, _ := tags.MapToObjectTags(combo)
			candidates = append(candidates, t.String())
		}
	}
	return candidates
}

// mergeTagCandidates computes a bounded, deduplicated Cartesian merge of combos
// and additions (capped at maxExistingTagCandidates). When overwrite is false,
// existing keys in combo win conflicts.
func mergeTagCandidates(combos, additions []map[string]string, overwrite bool) []map[string]string {
	var next []map[string]string
	seen := set.NewStringSet()
	for _, combo := range combos {
		for _, add := range additions {
			merged := maps.Clone(combo)
			for k, v := range add {
				if overwrite {
					merged[k] = v
				} else if _, ok := merged[k]; !ok {
					merged[k] = v
				}
			}
			t, err := tags.MapToObjectTags(merged)
			if err != nil || seen.Contains(t.String()) {
				continue
			}
			seen.Add(t.String())
			next = append(next, merged)
			if len(next) == maxExistingTagCandidates {
				return next
			}
		}
	}
	return next
}

func existingObjectTagsCandidatesFor(effect policy.Effect, conditions condition.Functions, values map[string][]string) []map[string]string {
	byKey := make(map[string]condition.Functions)
	for _, f := range conditions {
		for key := range condition.NewFunctions(f).Keys() {
			if key.Is(condition.ExistingObjectTag) {
				byKey[key.Name()] = append(byKey[key.Name()], f)
			}
		}
	}
	if len(byKey) == 0 {
		return nil
	}

	keys := slices.Sorted(maps.Keys(byKey))
	if effect == policy.Deny {
		var candidates []map[string]string
		for _, key := range keys {
			candidates = append(candidates, existingObjectTagValues(key, strings.TrimPrefix(key, condition.ExistingObjectTag.Name()+"/"), byKey[key], values, false)...)
		}
		return uniqueExistingObjectTagMaps(candidates)
	}

	candidates := []map[string]string{{}}
	for _, key := range keys {
		keyCandidates := existingObjectTagValues(key, strings.TrimPrefix(key, condition.ExistingObjectTag.Name()+"/"), byKey[key], values, true)
		if len(keyCandidates) == 0 {
			return nil
		}
		candidates = mergeTagCandidates(candidates, keyCandidates, true)
	}
	return uniqueExistingObjectTagMaps(candidates)
}

func uniqueExistingObjectTagMaps(candidates []map[string]string) []map[string]string {
	seen := set.NewStringSet()
	unique := make([]map[string]string, 0, len(candidates))
	for _, candidate := range candidates {
		t, err := tags.MapToObjectTags(candidate)
		if err != nil || seen.Contains(t.String()) {
			continue
		}
		seen.Add(t.String())
		unique = append(unique, candidate)
	}
	return unique
}

// existingObjectTagValues looks for values of tag tagKey, or its absence,
// under which the functions that test the condition key key evaluate to want.
func existingObjectTagValues(key, tagKey string, tests condition.Functions, values map[string][]string, want bool) []map[string]string {
	defer delete(values, key)
	delete(values, key)
	var candidates []map[string]string
	if tests.Evaluate(values) == want {
		candidates = append(candidates, map[string]string{})
	}
	// The functions keep their values unexported; JSON exposes them.
	buf, err := json.Marshal(tests)
	if err != nil {
		return candidates
	}
	var byName map[string]map[string]condition.ValueSet
	if err = json.Unmarshal(buf, &byName); err != nil {
		return candidates
	}
	var tried []string
	for name, byKey := range byName {
		if name == "Null" {
			continue
		}
		for _, valueSet := range byKey {
			for _, v := range valueSet.ToSlice() {
				s := substituteConditionVariables(v.String(), values)
				tried = append(tried, s, strings.NewReplacer("*", "", "?", "_").Replace(s))
			}
		}
	}
	slices.Sort(tried)
	for _, v := range append(slices.Compact(tried), "", "_") {
		if _, err := tags.MapToObjectTags(map[string]string{tagKey: v}); err != nil {
			continue
		}
		values[key] = []string{v}
		if tests.Evaluate(values) == want {
			candidates = append(candidates, map[string]string{tagKey: v})
			if len(candidates) == maxExistingTagCandidates {
				break
			}
		}
	}
	return uniqueExistingObjectTagMaps(candidates)
}

// substituteConditionVariables resolves the policy variables in v from values;
// silo-pkg keeps its own substitution helper unexported.
func substituteConditionVariables(v string, values map[string][]string) string {
	for _, key := range condition.CommonKeys {
		if rvalues, ok := values[key.Name()]; ok && len(rvalues) > 0 && rvalues[0] != "" {
			v = strings.ReplaceAll(v, key.VarName(), rvalues[0])
		}
	}
	return v
}
