// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7/pkg/signer"
	"github.com/minio/minio/internal/arn"
	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/config"
	"github.com/minio/minio/internal/config/identity/openid"
	polplugin "github.com/minio/minio/internal/config/policy/plugin"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/mux"
	xldap "github.com/pgsty/silo-pkg/v3/ldap"
	xnet "github.com/pgsty/silo-pkg/v3/net"
	"github.com/pgsty/silo-pkg/v3/policy"
)

func iamAdminFixture(t *testing.T) (context.Context, *IAMSys) {
	t.Helper()
	ctx, sys, obj := prepareIAMRevisionFixture(t)
	globalObjLayerMutex.Lock()
	globalObjectAPI = obj
	globalObjLayerMutex.Unlock()
	return ctx, sys
}

func iamAdminUser(ctx context.Context, t *testing.T, sys *IAMSys, name, policyName string) auth.Credentials {
	t.Helper()
	cred := auth.Credentials{AccessKey: name, SecretKey: "review-user-valid-secret"}
	_, err := sys.CreateUser(ctx, name, madmin.AddOrUpdateUserReq{SecretKey: cred.SecretKey, Status: madmin.AccountEnabled})
	mustIAM(t, err)
	if policyName != "" {
		_, err = sys.PolicyDBSet(ctx, name, policyName, regUser, false)
		mustIAM(t, err)
	}
	return cred
}

func iamAdminServiceAccount(ctx context.Context, t *testing.T, sys *IAMSys, parent, key, document string) auth.Credentials {
	t.Helper()
	var sp *policy.Policy
	var err error
	if document != "" {
		sp, err = policy.ParseConfig(strings.NewReader(document))
		mustIAM(t, err)
	}
	cred, _, err := sys.NewServiceAccount(ctx, parent, nil, newServiceAccountOpts{accessKey: key, secretKey: "review-service-valid-secret", sessionPolicy: sp})
	mustIAM(t, err)
	return cred
}

func iamAdminRequest(t *testing.T, cred auth.Credentials, method, target string, payload any) *http.Request {
	t.Helper()
	var body []byte
	if payload != nil {
		raw, err := json.Marshal(payload)
		mustIAM(t, err)
		body, err = madmin.EncryptData(cred.SecretKey, raw)
		mustIAM(t, err)
	}
	headers := map[string]string{}
	if cred.IsTemp() && !cred.IsServiceAccount() {
		headers["X-Amz-Security-Token"] = cred.SessionToken
	}
	req, err := newTestSignedRequestV4(method, "http://localhost"+target, int64(len(body)), bytes.NewReader(body), cred.AccessKey, cred.SecretKey, headers)
	mustIAM(t, err)
	mustIAM(t, req.ParseForm())
	return req
}

func iamAdminCall(t *testing.T, cred auth.Credentials, method, target string, payload any, vars map[string]string, handler http.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()
	req := iamAdminRequest(t, cred, method, target, payload)
	req = mux.SetURLVars(req, vars)
	rec := httptest.NewRecorder()
	req = req.WithContext(newContext(req, rec, "IAMAdminAuthorization"))
	handler(rec, req)
	return rec
}

func assertIAMAdminStatus(t *testing.T, operation string, rec *httptest.ResponseRecorder, want int) {
	t.Helper()
	if rec.Code != want {
		t.Errorf("%s status=%d want=%d body=%s", operation, rec.Code, want, rec.Body.String())
		return
	}
	if want == http.StatusForbidden || want == http.StatusNotFound {
		var response APIErrorResponse
		mustIAM(t, json.Unmarshal(rec.Body.Bytes(), &response))
		wantCode := errorCodes.ToAPIErr(ErrAccessDenied).Code
		if want == http.StatusNotFound {
			wantCode = errorCodes.ToAPIErr(ErrAdminServiceAccountNotFound).Code
		}
		if response.Code != wantCode {
			t.Errorf("%s error code=%s want=%s", operation, response.Code, wantCode)
		}
	}
}

func iamAdminPlugin(t *testing.T, allow bool) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]bool{"result": allow})
	}))
	t.Cleanup(server.Close)
	u, err := xnet.ParseHTTPURL(server.URL)
	mustIAM(t, err)
	previous := newGlobalAuthZPluginFn()
	setGlobalAuthZPlugin(polplugin.New(polplugin.Args{URL: u, CloseRespFn: func(r io.ReadCloser) { r.Close() }}))
	t.Cleanup(func() { setGlobalAuthZPlugin(previous) })
}

func TestIAMAdminUserCredentialRotation(t *testing.T) {
	ctx, sys := iamAdminFixture(t)
	api := adminAPIHandlers{}
	caller := iamAdminUser(ctx, t, sys, "rotation-user", "readwrite")
	update := madmin.AddOrUpdateUserReq{SecretKey: "updated-user-secret", Status: madmin.AccountEnabled}
	rec := iamAdminCall(t, caller, http.MethodPut, "/minio/admin/v3/add-user?accessKey="+caller.AccessKey,
		update, map[string]string{"accessKey": caller.AccessKey}, api.AddUser)
	assertIAMAdminStatus(t, "change own password", rec, http.StatusOK)

	if sys.isCredentialCurrent(ctx, caller) {
		t.Error("previous credential is still current after rotation")
	}
	caller.SecretKey = update.SecretKey
	if !sys.isCredentialCurrent(ctx, caller) {
		t.Error("updated credential is not current")
	}

	mustIAM(t, sys.DeleteUser(ctx, caller.AccessKey, false))
	if sys.isCredentialCurrent(ctx, caller) {
		t.Error("deleted user's credential is still current")
	}
}

func TestIAMAdminGroupMembershipActions(t *testing.T) {
	ctx, sys := iamAdminFixture(t)
	batchAuthzPolicy(ctx, t, sys, "group-add", `{"Effect":"Allow","Action":"admin:AddUserToGroup"}`)
	batchAuthzPolicy(ctx, t, sys, "group-remove", `{"Effect":"Allow","Action":"admin:RemoveUserFromGroup"}`)
	adder := iamAdminUser(ctx, t, sys, "group-adder", "group-add")
	remover := iamAdminUser(ctx, t, sys, "group-remover", "group-remove")
	member := iamAdminUser(ctx, t, sys, "group-member", "")

	router := mux.NewRouter()
	registerAdminRouter(router, true)
	update := func(name string, caller auth.Credentials, change madmin.GroupAddRemove, want int) {
		t.Helper()
		body, err := json.Marshal(change)
		mustIAM(t, err)
		req, err := newTestSignedRequestV4(http.MethodPut, adminPathPrefix+adminAPIVersionPrefix+"/update-group-members",
			int64(len(body)), bytes.NewReader(body), caller.AccessKey, caller.SecretKey, nil)
		mustIAM(t, err)
		mustIAM(t, req.ParseForm())
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		assertIAMAdminStatus(t, name, rec, want)
	}

	const group = "test-group"
	checkMembers := func(want ...string) {
		t.Helper()
		desc, err := sys.GetGroupDescription(group)
		mustIAM(t, err)
		if !slices.Equal(desc.Members, want) {
			t.Fatalf("group members = %v, want %v", desc.Members, want)
		}
	}

	add := madmin.GroupAddRemove{Group: group, Members: []string{member.AccessKey}}
	remove := add
	remove.IsRemove = true
	deleteGroup := madmin.GroupAddRemove{Group: group, IsRemove: true}

	update("create empty group", globalActiveCred, madmin.GroupAddRemove{Group: group}, http.StatusOK)
	update("no membership permissions", member, add, http.StatusForbidden)
	update("remove-only user adding", remover, add, http.StatusForbidden)
	checkMembers()
	update("add member", adder, add, http.StatusOK)
	checkMembers(member.AccessKey)
	update("add-only user removing", adder, remove, http.StatusForbidden)
	checkMembers(member.AccessKey)
	update("remove member", remover, remove, http.StatusOK)
	checkMembers()
	update("add-only user deleting", adder, deleteGroup, http.StatusForbidden)
	checkMembers()
	update("delete empty group", remover, deleteGroup, http.StatusOK)
	if _, err := sys.GetGroupDescription(group); !errors.Is(err, errNoSuchGroup) {
		t.Fatalf("group lookup after deletion = %v, want %v", err, errNoSuchGroup)
	}
}

func iamAdminAssumeRole(t *testing.T, parent auth.Credentials, session string) auth.Credentials {
	t.Helper()
	form := url.Values{stsAction: {assumeRole}, stsVersion: {stsAPIVersion}}
	if session != "" {
		form.Set(stsPolicy, session)
	}
	body := form.Encode()
	req := httptest.NewRequest(http.MethodPost, "https://example.org/", strings.NewReader(body))
	req.Header.Set(xhttp.ContentType, "application/x-www-form-urlencoded")
	req.Header.Set(xhttp.AmzContentSha256, getSHA256Hash([]byte(body)))
	req = signer.SignV4STS(*req, parent.AccessKey, parent.SecretKey, globalSite.Region())
	rec := httptest.NewRecorder()
	(&stsAPIHandlers{}).AssumeRole(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("AssumeRole returned HTTP %d", rec.Code)
	}
	var resp AssumeRoleResponse
	mustIAM(t, xml.Unmarshal(rec.Body.Bytes(), &resp))
	return resp.Result.Credentials
}

func TestIAMAdminPolicyMappingActions(t *testing.T) {
	ctx, sys := iamAdminFixture(t)
	api := adminAPIHandlers{}
	const (
		builtin    = adminPathPrefix + adminAPIVersionPrefix + "/idp/builtin/policy-entities"
		ldap       = adminPathPrefix + adminAPIVersionPrefix + "/idp/ldap/policy-entities"
		listGroups = `{"Effect":"Allow","Action":"admin:ListGroups"}`
		denyUsers  = `{"Effect":"Deny","Action":"admin:ListUsers"}`
	)
	user := func(name, statements string) auth.Credentials {
		t.Helper()
		batchAuthzPolicy(ctx, t, sys, name, statements)
		return iamAdminUser(ctx, t, sys, name, name)
	}
	list := func(t *testing.T, name string, caller auth.Credentials, want int) {
		t.Helper()
		rec := iamAdminCall(t, caller, http.MethodGet, builtin, nil, nil, api.ListPolicyMappingEntities)
		assertIAMAdminStatus(t, name, rec, want)
	}

	groups := user("mapping-groups", listGroups)
	restricted := user("mapping-restricted", listGroups+","+denyUsers)
	list(t, "owner", globalActiveCred, http.StatusOK)
	list(t, "single grant", groups, http.StatusOK)
	list(t, "no grant", iamAdminUser(ctx, t, sys, "mapping-none", ""), http.StatusForbidden)
	list(t, "later deny", restricted, http.StatusForbidden)
	list(t, "earlier deny", user("mapping-users", `{"Effect":"Allow","Action":"admin:ListUsers"},
		{"Effect":"Deny","Action":"admin:ListGroups"}`), http.StatusForbidden)
	list(t, "unmatched condition", user("mapping-conditional", listGroups+`,
		{"Effect":"Deny","Action":"admin:ListUserPolicies","Condition":{"Bool":{"aws:SecureTransport":"true"}}}`), http.StatusOK)
	rec := iamAdminCall(t, restricted, http.MethodGet, ldap, nil, nil, api.ListLDAPPolicyMappingEntities)
	assertIAMAdminStatus(t, "LDAP mapping permission", rec, http.StatusForbidden)

	member := iamAdminUser(ctx, t, sys, "mapping-member", "mapping-groups")
	batchAuthzPolicy(ctx, t, sys, "mapping-limit", `{"Effect":"Deny","Action":"admin:ListUserPolicies","Condition":{"Bool":{"aws:SecureTransport":"false"}}}`)
	_, err := sys.AddUsersToGroup(ctx, "mapping-team", []string{member.AccessKey})
	mustIAM(t, err)
	_, err = sys.PolicyDBSet(ctx, "mapping-team", "mapping-limit", regUser, true)
	mustIAM(t, err)
	list(t, "matching group condition", member, http.StatusForbidden)

	for _, tc := range []struct {
		name    string
		parent  auth.Credentials
		session string
		want    int
	}{
		{"mapping-inherited", groups, "", http.StatusOK},
		{"mapping-parent-deny", restricted, "", http.StatusForbidden},
		{"mapping-session", groups, listGroups, http.StatusOK},
		{"mapping-session-deny", groups, listGroups + "," + denyUsers, http.StatusForbidden},
		{"mapping-root", globalActiveCred, listGroups, http.StatusOK},
		{"mapping-root-deny", globalActiveCred, listGroups + "," + denyUsers, http.StatusForbidden},
	} {
		doc := ""
		if tc.session != "" {
			doc = `{"Version":"2012-10-17","Statement":[` + tc.session + `]}`
		}
		caller := iamAdminServiceAccount(ctx, t, sys, tc.parent.AccessKey, tc.name, doc)
		list(t, "service "+tc.name, caller, tc.want)
		list(t, "STS "+tc.name, iamAdminAssumeRole(t, tc.parent, doc), tc.want)
	}

	t.Run("plugin", func(t *testing.T) {
		startRecordingAuthzPlugin(t, func(args policy.Args) bool { return args.Action != "admin:ListUsers" })
		list(t, "plugin grants second action", restricted, http.StatusOK)
	})

	// Pool readers have independent permissions, even with a decommission restriction.
	reader := user("pool-reader", `{"Effect":"Allow","Action":"admin:ServerInfo"},
		{"Effect":"Deny","Action":"admin:Decommission"}`)
	req := iamAdminRequest(t, reader, http.MethodGet, adminPathPrefix+adminAPIVersionPrefix+"/pools/list", nil)
	rec = httptest.NewRecorder()
	if obj, _ := validateAdminReq(newContext(req, rec, "ListPools"), rec, req, policy.ServerInfoAdminAction, policy.DecommissionAdminAction); obj == nil {
		t.Errorf("pool read permission rejected: %s", rec.Body.String())
	}
}

func TestIAMAdminPolicyMappingExternalParents(t *testing.T) {
	ctx, sys := iamAdminFixture(t)
	api := adminAPIHandlers{}
	const grant = `{"Effect":"Allow","Action":"admin:ListGroups"}`
	batchAuthzPolicy(ctx, t, sys, "list-groups", grant)
	batchAuthzPolicy(ctx, t, sys, "list-restricted", grant+`,{"Effect":"Deny","Action":"admin:ListUsers"}`)

	// Use the same virtual parents and claims as the identity providers.
	session := func(parent string, claims map[string]any, groups ...string) auth.Credentials {
		t.Helper()
		claims[expClaim] = UTCNow().Add(time.Hour).Unix()
		cred, err := auth.GetNewCredentialsWithMetadata(claims, globalActiveCred.SecretKey)
		mustIAM(t, err)
		cred.ParentUser, cred.Groups = parent, groups
		_, err = sys.SetTempUser(ctx, cred.AccessKey, cred, "")
		mustIAM(t, err)
		return cred
	}
	cases := []struct {
		mapping string
		want    int
	}{
		{"list-groups", http.StatusOK},
		{"list-restricted", http.StatusForbidden},
	}

	const subject, issuer = "member", "https://idp.example"
	role, err := arn.NewIAMRoleARN("mapping-reader", "")
	mustIAM(t, err)
	oidc := session(openIDParentUser(subject, issuer), map[string]any{subClaim: subject, issClaim: issuer, roleArnClaim: role.String()})
	for _, tc := range cases {
		sys.rolesMap = map[arn.ARN]string{role: tc.mapping}
		rec := iamAdminCall(t, oidc, http.MethodGet, adminPathPrefix+adminAPIVersionPrefix+"/idp/builtin/policy-entities", nil, nil, api.ListPolicyMappingEntities)
		assertIAMAdminStatus(t, "OpenID role "+tc.mapping, rec, tc.want)
	}

	// With no DN selectors the LDAP handler only reads local mappings.
	store := sys.store.IAMStorageAPI.(*IAMObjectStore)
	store.usersSysType = LDAPUsersSysType
	sys.LDAPConfig.LDAP.Enabled = true
	const dn, group = "uid=member,ou=people,dc=example", "cn=staff,ou=groups,dc=example"
	ldap := session(dn, map[string]any{ldapUser: dn, ldapUserN: "member"}, group)
	for _, tc := range cases {
		_, err = sys.PolicyDBSet(ctx, group, tc.mapping, stsUser, true)
		mustIAM(t, err)
		rec := iamAdminCall(t, ldap, http.MethodGet, adminPathPrefix+adminAPIVersionPrefix+"/idp/ldap/policy-entities", nil, nil, api.ListLDAPPolicyMappingEntities)
		assertIAMAdminStatus(t, "LDAP group "+tc.mapping, rec, tc.want)
	}
}

func TestIAMAdminPolicyAssociationActions(t *testing.T) {
	ctx, sys := iamAdminFixture(t)
	router := mux.NewRouter()
	registerAdminRouter(router, true)
	const (
		update = `{"Effect":"Allow","Action":"admin:UpdatePolicyAssociation"}`
		legacy = `{"Effect":"Allow","Action":"admin:AttachUserOrGroupPolicy"}`
	)
	for _, tc := range []struct {
		name, operation, statements string
		want                        int
	}{
		{"deny-update", "attach", legacy + `,{"Effect":"Deny","Action":"admin:UpdatePolicyAssociation"}`, http.StatusForbidden},
		{"legacy-attach", "attach", legacy, http.StatusOK},
		{"deny-legacy", "detach", update + `,{"Effect":"Deny","Action":"admin:AttachUserOrGroupPolicy"}`, http.StatusForbidden},
		{"update-detach", "detach", update, http.StatusOK},
	} {
		batchAuthzPolicy(ctx, t, sys, tc.name, tc.statements)
		caller := iamAdminUser(ctx, t, sys, tc.name, tc.name)
		initial := ""
		if tc.operation == "detach" {
			initial = "readonly"
		}
		target := iamAdminUser(ctx, t, sys, tc.name+"-target", initial)
		path := adminPathPrefix + adminAPIVersionPrefix + "/idp/builtin/policy/" + tc.operation
		req := iamAdminRequest(t, caller, http.MethodPost, path, madmin.PolicyAssociationReq{User: target.AccessKey, Policies: []string{"readonly"}})
		req.Header.Set("Content-Type", "application/octet-stream")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		assertIAMAdminStatus(t, tc.name, rec, tc.want)
		got, err := sys.PolicyDBGet(target.AccessKey)
		mustIAM(t, err)
		wantAttached := initial != ""
		if tc.want == http.StatusOK {
			wantAttached = tc.operation == "attach"
		}
		if slices.Contains(got, "readonly") != wantAttached {
			t.Errorf("%s: target policies = %v, want readonly attached = %t", tc.name, got, wantAttached)
		}
	}
}

func TestIAMAdminServiceAccountBodyLimit(t *testing.T) {
	iamAdminFixture(t)
	api := adminAPIHandlers{}
	for _, route := range []struct {
		path    string
		handler http.HandlerFunc
	}{
		{"/add-service-account", api.AddServiceAccount},
		{"/idp/ldap/add-service-account", api.AddServiceAccountLDAP},
	} {
		for _, tc := range []struct {
			name   string
			length int64
			want   APIErrorCode
		}{
			{"unknown", -1, ErrAdminConfigTooLarge},
			{"over", maxEConfigJSONSize + 1, ErrAdminConfigTooLarge},
			// At the limit the unencrypted body reaches the normal decoder.
			{"exact", maxEConfigJSONSize, ErrAdminConfigBadJSON},
		} {
			t.Run(route.path+"/"+tc.name, func(t *testing.T) {
				body := make([]byte, max(1, tc.length))
				src := bytes.NewReader(body)
				req, err := buildAdminRequest(nil, http.MethodPut, route.path, tc.length, src)
				mustIAM(t, err)
				rec := httptest.NewRecorder()
				route.handler(rec, req.WithContext(newContext(req, rec, "AddServiceAccount")))

				var response APIErrorResponse
				mustIAM(t, json.Unmarshal(rec.Body.Bytes(), &response))
				want := errorCodes.ToAPIErr(tc.want)
				if rec.Code != want.HTTPStatusCode || response.Code != want.Code {
					t.Fatalf("got %d %s, want %d %s", rec.Code, response.Code, want.HTTPStatusCode, want.Code)
				}
				if tc.want == ErrAdminConfigTooLarge && src.Len() != len(body) {
					t.Error("read request body with rejected length")
				}
			})
		}
	}
}

func TestIAMAdminServiceAccountIssuer(t *testing.T) {
	ctx, sys := iamAdminFixture(t)
	issuer := iamAdminUser(ctx, t, sys, "issuing-admin", "consoleAdmin")
	parent := iamAdminUser(ctx, t, sys, "service-parent", "readwrite")
	create := madmin.AddServiceAccountReq{
		TargetUser: parent.AccessKey, AccessKey: "delegated-service", SecretKey: "delegated-service-secret",
	}
	req := iamAdminRequest(t, issuer, http.MethodPut, "/minio/admin/v3/add-service-account", create)
	req = req.WithContext(newContext(req, httptest.NewRecorder(), "AddServiceAccount"))
	_, _, opts, _, target, apiErr := commonAddServiceAccount(req, false)
	if apiErr.Code != "" {
		t.Fatalf("prepare service account: %s", apiErr.Code)
	}

	// The caller and the account's parent have independent lifecycles.
	_, err := sys.SetUserStatus(ctx, issuer.AccessKey, madmin.AccountDisabled)
	mustIAM(t, err)
	_, _, err = sys.NewServiceAccount(ctx, target, nil, opts)
	if got := toAdminAPIErr(ctx, err); got.HTTPStatusCode != http.StatusForbidden || got.Code != errorCodes.ToAPIErr(ErrAccessDenied).Code {
		t.Fatalf("disabled issuer: got %d %q, want 403 AccessDenied", got.HTTPStatusCode, got.Code)
	}
	if _, ok := sys.store.GetUser(create.AccessKey); ok {
		t.Fatal("service account created for a disabled issuer")
	}

	_, err = sys.SetUserStatus(ctx, issuer.AccessKey, madmin.AccountEnabled)
	mustIAM(t, err)
	child, _, err := sys.NewServiceAccount(ctx, target, nil, opts)
	mustIAM(t, err)
	if child.ParentUser != parent.AccessKey {
		t.Fatalf("service account parent = %q, want %q", child.ParentUser, parent.AccessKey)
	}
}

func TestIAMAdminRootEmptyPolicy(t *testing.T) {
	for _, doc := range []string{"", "null", "{}", `{"Statement":null}`} {
		t.Run("policy="+doc, func(t *testing.T) {
			ctx, sys := iamAdminFixture(t)
			caller := iamAdminServiceAccount(ctx, t, sys, globalActiveCred.AccessKey, "review-root-empty", doc)
			sibling := iamAdminServiceAccount(ctx, t, sys, globalActiveCred.AccessKey, "review-root-sibling", "")
			req := iamAdminRequest(t, caller, "GET", "/minio/admin/v3/list-service-accounts", nil)
			checked, owner, code := checkKeyValid(req, caller.AccessKey)
			if code != ErrNone {
				t.Fatalf("checkKeyValid: %v", code)
			}
			active, _ := isAllowedBySessionPolicyForServiceAccount(policy.Args{Claims: checked.Claims})
			t.Logf("owner=%v parsed_active_session_policy=%v", owner, active)
			api := adminAPIHandlers{}
			assertIAMAdminStatus(t, "create", iamAdminCall(t, caller, "PUT", "/minio/admin/v3/add-service-account", madmin.AddServiceAccountReq{AccessKey: "review-root-new", SecretKey: "review-service-valid-secret"}, nil, api.AddServiceAccount), 200)
			assertIAMAdminStatus(t, "update", iamAdminCall(t, caller, "POST", "/minio/admin/v3/update-service-account?accessKey="+sibling.AccessKey, madmin.UpdateServiceAccountReq{NewName: "review"}, map[string]string{"accessKey": sibling.AccessKey}, api.UpdateServiceAccount), 204)
			assertIAMAdminStatus(t, "delete", iamAdminCall(t, caller, "DELETE", "/minio/admin/v3/delete-service-account?accessKey="+sibling.AccessKey, nil, map[string]string{"accessKey": sibling.AccessKey}, api.DeleteServiceAccount), 204)
			assertIAMAdminStatus(t, "revoke", iamAdminCall(t, caller, "POST", "/minio/admin/v3/revoke-tokens/builtin?fullRevoke=true", nil, map[string]string{"userProvider": madmin.BuiltinProvider}, api.RevokeTokens), 204)
		})
	}
}

func TestIAMAdminEmptyPolicyDelegation(t *testing.T) {
	for _, parentType := range []string{"root", "user"} {
		for _, document := range []string{"null", "{}", `{"Statement":null}`} {
			t.Run(parentType+"/"+document, func(t *testing.T) {
				ctx, sys := iamAdminFixture(t)
				parent := globalActiveCred
				if parentType == "user" {
					parent = iamAdminUser(ctx, t, sys, "empty-policy-parent", "readwrite")
				}
				sp, err := policy.ParseConfig(strings.NewReader(document))
				mustIAM(t, err)
				caller, _, err := sys.NewServiceAccount(ctx, parent.AccessKey, nil, newServiceAccountOpts{
					accessKey: "empty-policy-caller", secretKey: "empty-policy-caller-secret", sessionPolicy: sp,
					claims: map[string]any{"identity-attribute": "preserved"},
				})
				mustIAM(t, err)
				const limitedPolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:ListServiceAccounts"]}]}`
				for _, tc := range []struct {
					policy      string
					listStatus  int
					allowObject bool
				}{
					{"", http.StatusOK, true},
					{"null", http.StatusOK, true},
					{"{}", http.StatusOK, true},
					{`{"Statement":null}`, http.StatusOK, true},
					{limitedPolicy, http.StatusOK, false},
					{`{"Version":"2012-10-17"}`, http.StatusOK, true},
					{`{"Statement":[]}`, http.StatusOK, true},
					{`{"Version":"2012-10-17","Statement":[]}`, http.StatusOK, true},
				} {
					expires := UTCNow().Add(time.Hour)
					req := madmin.AddServiceAccountReq{Expiration: &expires}
					if tc.policy != "" {
						req.Policy = json.RawMessage(tc.policy)
					}
					api := adminAPIHandlers{}
					rec := iamAdminCall(t, caller, "PUT", "/minio/admin/v3/add-service-account", req, nil, api.AddServiceAccount)
					assertIAMAdminStatus(t, "create expiring child", rec, http.StatusOK)
					data, err := madmin.DecryptData(caller.SecretKey, rec.Body)
					mustIAM(t, err)
					var response madmin.AddServiceAccountResp
					mustIAM(t, json.Unmarshal(data, &response))
					child, ok := sys.store.GetUser(response.Credentials.AccessKey)
					if !ok {
						t.Fatal("new service account missing")
					}
					// Exercise the issued key through authentication and authorization.
					assertIAMAdminStatus(t, "use expiring child policy="+tc.policy, iamAdminCall(t, child.Credentials, "GET", "/minio/admin/v3/list-service-accounts", nil, nil, api.ListServiceAccounts), tc.listStatus)
					signed := iamAdminRequest(t, child.Credentials, "GET", "/example/object", nil)
					checked, owner, code := checkKeyValid(signed, child.Credentials.AccessKey)
					if code != ErrNone {
						t.Fatalf("child authentication: %v", code)
					}
					if checked.Claims["identity-attribute"] != "preserved" {
						t.Fatal("creation lost the caller's identity context")
					}
					allowed := sys.IsAllowed(policy.Args{AccountName: checked.AccessKey, Claims: checked.Claims, IsOwner: owner, Action: policy.GetObjectAction, BucketName: "example", ObjectName: "object"})
					if allowed != tc.allowObject {
						t.Errorf("GetObject allowed=%v with requested policy=%s", allowed, tc.policy)
					}
				}
			})
		}
	}
}

func TestIAMAdminCorruptServiceCleanup(t *testing.T) {
	for _, status := range []string{auth.AccountOn, auth.AccountOff, "expired"} {
		t.Run(status, func(t *testing.T) {
			ctx, sys := iamAdminFixture(t)
			caller := iamAdminUser(ctx, t, sys, "review-admin", "consoleAdmin")
			parent := iamAdminUser(ctx, t, sys, "review-parent", "readwrite")
			svc := iamAdminServiceAccount(ctx, t, sys, parent.AccessKey, "rv-corrupt", "")
			if status == auth.AccountOff {
				_, err := sys.UpdateServiceAccount(ctx, svc.AccessKey, updateServiceAccountOpts{status: status})
				mustIAM(t, err)
			}
			cache := sys.store.lock()
			u := cache.iamUsersMap[svc.AccessKey]
			u.Credentials.SessionToken = "broken-session-token"
			if status == "expired" {
				u.Credentials.Expiration = UTCNow().Add(-time.Minute)
			}
			cache.iamUsersMap[svc.AccessKey] = u
			sys.store.unlock()
			_, _, err := sys.GetServiceAccount(ctx, svc.AccessKey)
			if err == nil {
				t.Fatal("fault injection failed")
			}
			raw, exists := sys.store.GetUser(svc.AccessKey)
			_, loginOK := sys.GetUser(ctx, svc.AccessKey)
			t.Logf("metadata_exists=%v parent_known=%v GetUser_ok=%v", exists, raw.Credentials.ParentUser == parent.AccessKey, loginOK)
			api := adminAPIHandlers{}
			outsider := iamAdminUser(ctx, t, sys, "cleanup-outsider", "readwrite")
			assertIAMAdminStatus(t, "unauthorized cleanup", iamAdminCall(t, outsider, "DELETE", "/minio/admin/v3/delete-service-account?accessKey="+svc.AccessKey, nil, map[string]string{"accessKey": svc.AccessKey}, api.DeleteServiceAccount), 404)
			assertIAMAdminStatus(t, "admin cleanup", iamAdminCall(t, caller, "DELETE", "/minio/admin/v3/delete-service-account?accessKey="+svc.AccessKey, nil, map[string]string{"accessKey": svc.AccessKey}, api.DeleteServiceAccount), 204)
			if _, ok := sys.store.GetUser(svc.AccessKey); ok {
				t.Fatal("deleted service account remains in the IAM cache")
			}
		})
	}
}

func TestIAMAdminPolicylessSelf(t *testing.T) {
	ctx, sys := iamAdminFixture(t)
	caller := iamAdminUser(ctx, t, sys, "review-policyless", "")
	svc := iamAdminServiceAccount(ctx, t, sys, caller.AccessKey, "rv-policyless-child", "")
	other := iamAdminUser(ctx, t, sys, "bulk-other", "readwrite")
	_ = iamAdminServiceAccount(ctx, t, sys, other.AccessKey, "bulk-other-child", "")
	api := adminAPIHandlers{}
	assertIAMAdminStatus(t, "list", iamAdminCall(t, caller, "GET", "/minio/admin/v3/list-service-accounts", nil, nil, api.ListServiceAccounts), 200)
	rec := iamAdminCall(t, caller, "GET", "/minio/admin/v3/list-access-keys-bulk?listType=all", nil, nil, api.ListAccessKeysBulk)
	assertIAMAdminStatus(t, "list bulk self", rec, 200)
	data, err := madmin.DecryptData(caller.SecretKey, rec.Body)
	mustIAM(t, err)
	var listed map[string]madmin.ListAccessKeysResp
	mustIAM(t, json.Unmarshal(data, &listed))
	entry, ok := listed[caller.AccessKey]
	if len(listed) != 1 || !ok || len(entry.ServiceAccounts) != 1 || entry.ServiceAccounts[0].AccessKey != svc.AccessKey || len(entry.STSKeys) != 0 {
		t.Fatalf("policyless bulk self returned unexpected identities: %+v", listed)
	}
	assertIAMAdminStatus(t, "info service", iamAdminCall(t, caller, "GET", "/minio/admin/v3/info-service-account?accessKey="+svc.AccessKey, nil, map[string]string{"accessKey": svc.AccessKey}, api.InfoServiceAccount), 200)
	assertIAMAdminStatus(t, "info access key", iamAdminCall(t, caller, "GET", "/minio/admin/v3/info-access-key?accessKey="+svc.AccessKey, nil, map[string]string{"accessKey": svc.AccessKey}, api.InfoAccessKey), 200)
	assertIAMAdminStatus(t, "delete", iamAdminCall(t, caller, "DELETE", "/minio/admin/v3/delete-service-account?accessKey="+svc.AccessKey, nil, map[string]string{"accessKey": svc.AccessKey}, api.DeleteServiceAccount), 204)
	assertIAMAdminStatus(t, "revoke", iamAdminCall(t, caller, "POST", "/minio/admin/v3/revoke-tokens/builtin?fullRevoke=true", nil, map[string]string{"userProvider": madmin.BuiltinProvider}, api.RevokeTokens), 204)
	assertIAMAdminStatus(t, "revoke explicit self", iamAdminCall(t, caller, http.MethodPost,
		adminPathPrefix+adminAPIVersionPrefix+"/revoke-tokens/builtin?fullRevoke=true&user="+caller.AccessKey,
		nil, map[string]string{"userProvider": madmin.BuiltinProvider}, api.RevokeTokens), http.StatusNoContent)
	assertIAMAdminStatus(t, "list another user", iamAdminCall(t, caller, "GET", "/minio/admin/v3/list-service-accounts?user="+globalActiveCred.AccessKey, nil, nil, api.ListServiceAccounts), 403)
	assertIAMAdminStatus(t, "revoke another user", iamAdminCall(t, caller, "POST", "/minio/admin/v3/revoke-tokens/builtin?fullRevoke=true&user="+globalActiveCred.AccessKey, nil, map[string]string{"userProvider": madmin.BuiltinProvider}, api.RevokeTokens), 403)
}

func TestIAMAdminRevokeTokensLDAP(t *testing.T) {
	ctx, sys := iamAdminFixture(t)
	member := iamAdminUser(ctx, t, sys, "revoke-member", "")
	sys.SetUsersSysType(LDAPUsersSysType)
	// Keep the directory offline without making a network connection.
	sys.LDAPConfig.LDAP.ServerAddr = "127.0.0.1:65536"

	const dn = "UID=former,OU=people,DC=example,DC=org"
	const parent = "uid=former,ou=people,dc=example,dc=org"
	key := addPurgeSession(ctx, t, sys, parent, map[string]any{ldapUser: parent, ldapActualUser: dn})
	if got, err := getUserWithProvider(ctx, madmin.LDAPProvider, dn, true); err == nil || got != "" {
		t.Fatalf("strict lookup accepted an unresolved DN: %q, %v", got, err)
	}

	revoke := func(t *testing.T, caller auth.Credentials, user, options string) *httptest.ResponseRecorder {
		t.Helper()
		target := adminPathPrefix + adminAPIVersionPrefix + "/revoke-tokens/" + madmin.LDAPProvider + "?user=" + url.QueryEscape(user) + options
		return iamAdminCall(t, caller, http.MethodPost, target, nil, map[string]string{"userProvider": madmin.LDAPProvider}, adminAPIHandlers{}.RevokeTokens)
	}
	const full = "&fullRevoke=true"
	for _, tc := range []struct {
		name    string
		caller  auth.Credentials
		user    string
		options string
		want    APIErrorCode
	}{
		{"missing selection", member, "former", "", ErrInvalidRequest},
		{"conflicting selections", member, "former", full + "&tokenRevokeType=selected", ErrInvalidRequest},
		{"login requires permission", member, "former", full, ErrAccessDenied},
		{"DN requires permission", member, dn, full, ErrAccessDenied},
		{"admin needs a full DN", globalActiveCred, "former", full, ErrAdminNoSuchUser},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := revoke(t, tc.caller, tc.user, tc.options)
			want := errorCodes.ToAPIErr(tc.want)
			var response APIErrorResponse
			mustIAM(t, json.Unmarshal(rec.Body.Bytes(), &response))
			if rec.Code != want.HTTPStatusCode || response.Code != want.Code {
				t.Errorf("got %d %s, want %d %s", rec.Code, response.Code, want.HTTPStatusCode, want.Code)
			}
		})
	}
	if _, ok := sys.store.GetUser(key); !ok {
		t.Fatal("unsuccessful requests removed the session")
	}
	assertIAMAdminStatus(t, "admin cleanup by DN", revoke(t, globalActiveCred, dn, full), http.StatusNoContent)
	if _, ok := sys.store.GetUser(key); ok {
		t.Fatal("session for the normalized DN is still present")
	}
}

func TestIAMAdminExpiringInheritedPolicy(t *testing.T) {
	ctx, sys := iamAdminFixture(t)
	parent := iamAdminUser(ctx, t, sys, "review-legacy-parent", "consoleAdmin")
	document := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:CreateServiceAccount","admin:UpdateServiceAccount"]}]}`
	// Model a credential persisted by the old handler: it copied its caller's
	// policy claims but set the newly created service's type to inherited.
	expires := UTCNow().Add(time.Hour)
	caller, _, err := sys.NewServiceAccount(ctx, parent.AccessKey, nil, newServiceAccountOpts{
		accessKey: "rv-exp-inherited", secretKey: "review-service-valid-secret", expiration: &expires,
		claims: map[string]any{policy.SessionPolicyName: base64.StdEncoding.EncodeToString([]byte(document))},
	})
	mustIAM(t, err)
	req := iamAdminRequest(t, caller, "GET", "/minio/admin/v3/list-service-accounts", nil)
	checked, owner, code := checkKeyValid(req, caller.AccessKey)
	if code != ErrNone {
		t.Fatalf("checkKeyValid: %v", code)
	}
	args := policy.Args{AccountName: caller.AccessKey, Claims: checked.Claims, IsOwner: owner, Action: policy.CreateServiceAccountAdminAction, DenyOnly: true}
	if !sys.IsAllowed(args) {
		t.Fatal("fixture cannot create")
	}
	args.Action = policy.CreateUserAdminAction
	args.DenyOnly = false
	if sys.IsAllowed(args) {
		t.Fatal("fixture not constrained")
	}
	t.Logf("service=%v temp=%v inherited=%v; create allowed, create-user denied", checked.IsServiceAccount(), checked.IsTemp(), checked.Claims[iamPolicyClaimNameSA()] == inheritedPolicyType)
	api := adminAPIHandlers{}
	rec := iamAdminCall(t, caller, "PUT", "/minio/admin/v3/add-service-account", madmin.AddServiceAccountReq{AccessKey: "review-escaped", SecretKey: "review-service-valid-secret"}, nil, api.AddServiceAccount)
	if rec.Code == 200 {
		child, ok := sys.GetUser(ctx, "review-escaped")
		if !ok {
			t.Fatal("new key missing")
		}
		childReq := iamAdminRequest(t, child.Credentials, "GET", "/minio/admin/v3/list-service-accounts", nil)
		childChecked, childOwner, childCode := checkKeyValid(childReq, child.Credentials.AccessKey)
		if childCode != ErrNone {
			t.Fatalf("child auth=%v", childCode)
		}
		allowed := sys.IsAllowed(policy.Args{AccountName: childChecked.AccessKey, Claims: childChecked.Claims, IsOwner: childOwner, Action: policy.CreateUserAdminAction})
		t.Errorf("constrained inherited service created a new key; new key CreateUser allowed=%v", allowed)
	} else {
		assertIAMAdminStatus(t, "reject derived creation", rec, 403)
	}
	updated := iamAdminCall(t, caller, "POST", "/minio/admin/v3/update-service-account?accessKey="+caller.AccessKey, madmin.UpdateServiceAccountReq{NewName: "metadata-only"}, map[string]string{"accessKey": caller.AccessKey}, api.UpdateServiceAccount)
	if updated.Code == 204 {
		after, ok := sys.GetUser(ctx, caller.AccessKey)
		if !ok {
			t.Fatal("updated key missing")
		}
		afterReq := iamAdminRequest(t, after.Credentials, "GET", "/minio/admin/v3/list-service-accounts", nil)
		afterChecked, afterOwner, afterCode := checkKeyValid(afterReq, caller.AccessKey)
		if afterCode != ErrNone {
			t.Fatalf("updated auth=%v", afterCode)
		}
		allowed := sys.IsAllowed(policy.Args{AccountName: caller.AccessKey, Claims: afterChecked.Claims, IsOwner: afterOwner, Action: policy.CreateUserAdminAction})
		t.Errorf("constrained inherited service updated itself; CreateUser allowed after update=%v", allowed)
	} else {
		assertIAMAdminStatus(t, "reject inherited self update", updated, 403)
	}
}

func TestIAMAdminSessionPolicyCannotDelegate(t *testing.T) {
	for _, temp := range []bool{false, true} {
		t.Run(map[bool]string{false: "service", true: "sts"}[temp], func(t *testing.T) {
			ctx, sys := iamAdminFixture(t)
			parent := iamAdminUser(ctx, t, sys, "rv-parent", "consoleAdmin")
			doc := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:CreateServiceAccount","admin:UpdateServiceAccount"]}]}`
			var caller auth.Credentials
			if !temp {
				caller = iamAdminServiceAccount(ctx, t, sys, parent.AccessKey, "review-restricted", doc)
			} else {
				var err error
				caller, err = auth.GetNewCredentialsWithMetadata(map[string]any{parentClaim: parent.AccessKey, "exp": UTCNow().Add(time.Hour).Unix(), policy.SessionPolicyName: base64.StdEncoding.EncodeToString([]byte(doc))}, globalActiveCred.SecretKey)
				mustIAM(t, err)
				caller.ParentUser = parent.AccessKey
				_, err = sys.SetTempUser(ctx, caller.AccessKey, caller, "")
				mustIAM(t, err)
			}
			sibling := iamAdminServiceAccount(ctx, t, sys, parent.AccessKey, "rv-sibling", "")
			api := adminAPIHandlers{}
			assertIAMAdminStatus(t, "restrict create", iamAdminCall(t, caller, "PUT", "/minio/admin/v3/add-service-account", madmin.AddServiceAccountReq{AccessKey: "review-bad-new", SecretKey: "review-service-valid-secret"}, nil, api.AddServiceAccount), 403)
			assertIAMAdminStatus(t, "restrict LDAP create", iamAdminCall(t, caller, "PUT", "/minio/admin/v3/idp/ldap/add-service-account", madmin.AddServiceAccountReq{AccessKey: "review-bad-new", SecretKey: "review-service-valid-secret"}, nil, api.AddServiceAccountLDAP), 403)
			assertIAMAdminStatus(t, "restrict update", iamAdminCall(t, caller, "POST", "/minio/admin/v3/update-service-account?accessKey="+sibling.AccessKey, madmin.UpdateServiceAccountReq{NewSecretKey: "review-known-new-secret"}, map[string]string{"accessKey": sibling.AccessKey}, api.UpdateServiceAccount), 403)
			if _, ok := sys.store.GetUser("review-bad-new"); ok {
				t.Fatal("denied creation persisted a credential")
			}
			u, ok := sys.store.GetUser(sibling.AccessKey)
			if !ok || u.Credentials.SecretKey != sibling.SecretKey {
				t.Fatal("denied update changed the target credential")
			}
		})
	}
}

func TestIAMAdminSelfDenials(t *testing.T) {
	for _, mode := range []string{"parent_deny", "group_deny", "session_implicit_deny", "session_explicit_deny", "plugin_deny"} {
		t.Run(mode, func(t *testing.T) {
			ctx, sys := iamAdminFixture(t)
			parent := iamAdminUser(ctx, t, sys, "rv-self-parent", "readwrite")
			target := iamAdminServiceAccount(ctx, t, sys, parent.AccessKey, "rv-self-target", "")
			caller := parent
			doc := `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["admin:ListServiceAccounts","admin:RemoveServiceAccount"]}]}`
			switch mode {
			case "parent_deny", "group_deny":
				p, err := policy.ParseConfig(strings.NewReader(doc))
				mustIAM(t, err)
				_, err = sys.SetPolicy(ctx, "review-self-deny", *p)
				mustIAM(t, err)
				if mode == "group_deny" {
					_, err = sys.AddUsersToGroup(ctx, "self-deny-group", []string{parent.AccessKey})
					mustIAM(t, err)
					_, err = sys.PolicyDBSet(ctx, "self-deny-group", "review-self-deny", regUser, true)
				} else {
					_, err = sys.PolicyDBSet(ctx, parent.AccessKey, "readwrite,review-self-deny", regUser, false)
				}
				mustIAM(t, err)
			case "session_implicit_deny":
				caller = iamAdminServiceAccount(ctx, t, sys, parent.AccessKey, "rv-self-caller", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::example/*"]}]}`)
			case "session_explicit_deny":
				caller = iamAdminServiceAccount(ctx, t, sys, parent.AccessKey, "rv-self-caller", doc)
			case "plugin_deny":
				iamAdminPlugin(t, false)
			}
			api := adminAPIHandlers{}
			assertIAMAdminStatus(t, "list", iamAdminCall(t, caller, "GET", "/minio/admin/v3/list-service-accounts", nil, nil, api.ListServiceAccounts), 403)
			assertIAMAdminStatus(t, "list bulk self", iamAdminCall(t, caller, "GET", "/minio/admin/v3/list-access-keys-bulk?listType=all", nil, nil, api.ListAccessKeysBulk), 403)
			assertIAMAdminStatus(t, "info service", iamAdminCall(t, caller, "GET", "/minio/admin/v3/info-service-account?accessKey="+target.AccessKey, nil, map[string]string{"accessKey": target.AccessKey}, api.InfoServiceAccount), 403)
			assertIAMAdminStatus(t, "info access key", iamAdminCall(t, caller, "GET", "/minio/admin/v3/info-access-key?accessKey="+target.AccessKey, nil, map[string]string{"accessKey": target.AccessKey}, api.InfoAccessKey), 403)
			assertIAMAdminStatus(t, "delete", iamAdminCall(t, caller, "DELETE", "/minio/admin/v3/delete-service-account?accessKey="+target.AccessKey, nil, map[string]string{"accessKey": target.AccessKey}, api.DeleteServiceAccount), 403)
			assertIAMAdminStatus(t, "revoke", iamAdminCall(t, caller, "POST", "/minio/admin/v3/revoke-tokens/builtin?fullRevoke=true", nil, map[string]string{"userProvider": madmin.BuiltinProvider}, api.RevokeTokens), 403)
		})
	}
}

func TestIAMAdminNonRootCannotManageRoot(t *testing.T) {
	ctx, sys := iamAdminFixture(t)
	caller := iamAdminUser(ctx, t, sys, "rv-console-admin", "consoleAdmin")
	target := iamAdminServiceAccount(ctx, t, sys, globalActiveCred.AccessKey, "rv-root-target", "")
	api := adminAPIHandlers{}
	assertIAMAdminStatus(t, "create root", iamAdminCall(t, caller, "PUT", "/minio/admin/v3/add-service-account", madmin.AddServiceAccountReq{AccessKey: "rv-new-root", SecretKey: "review-service-valid-secret", TargetUser: globalActiveCred.AccessKey}, nil, api.AddServiceAccount), 403)
	assertIAMAdminStatus(t, "update root", iamAdminCall(t, caller, "POST", "/minio/admin/v3/update-service-account?accessKey="+target.AccessKey, madmin.UpdateServiceAccountReq{NewSecretKey: "review-known-new-secret"}, map[string]string{"accessKey": target.AccessKey}, api.UpdateServiceAccount), 403)
	assertIAMAdminStatus(t, "delete root", iamAdminCall(t, caller, "DELETE", "/minio/admin/v3/delete-service-account?accessKey="+target.AccessKey, nil, map[string]string{"accessKey": target.AccessKey}, api.DeleteServiceAccount), 404)
	assertIAMAdminStatus(t, "revoke root", iamAdminCall(t, caller, "POST", "/minio/admin/v3/revoke-tokens/builtin?fullRevoke=true&user="+globalActiveCred.AccessKey, nil, map[string]string{"userProvider": madmin.BuiltinProvider}, api.RevokeTokens), 403)
	// Restricted root-derived credentials and the site replicator are not root
	// administrators, even when their effective policy allows these actions.
	limited := iamAdminServiceAccount(ctx, t, sys, globalActiveCred.AccessKey, "limited-root", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:*"]}]}`)
	assertIAMAdminStatus(t, "limited root delete", iamAdminCall(t, limited, "DELETE", "/minio/admin/v3/delete-service-account?accessKey="+target.AccessKey, nil, map[string]string{"accessKey": target.AccessKey}, api.DeleteServiceAccount), 404)
	assertIAMAdminStatus(t, "limited root revoke", iamAdminCall(t, limited, "POST", "/minio/admin/v3/revoke-tokens/builtin?fullRevoke=true", nil, map[string]string{"userProvider": madmin.BuiltinProvider}, api.RevokeTokens), 403)
	replicator, _, err := sys.NewServiceAccount(ctx, globalActiveCred.AccessKey, nil, newServiceAccountOpts{accessKey: siteReplicatorSvcAcc, secretKey: "replicator-valid-secret", allowSiteReplicatorAccount: true})
	mustIAM(t, err)
	assertIAMAdminStatus(t, "replicator create root", iamAdminCall(t, replicator, "PUT", "/minio/admin/v3/add-service-account", madmin.AddServiceAccountReq{}, nil, api.AddServiceAccount), 403)

	// An external plugin remains authoritative, including for root targets.
	iamAdminPlugin(t, true)
	assertIAMAdminStatus(t, "plugin update root", iamAdminCall(t, limited, "POST", "/minio/admin/v3/update-service-account?accessKey="+target.AccessKey, madmin.UpdateServiceAccountReq{NewName: "plugin-authorized"}, map[string]string{"accessKey": target.AccessKey}, api.UpdateServiceAccount), 204)
	assertIAMAdminStatus(t, "plugin create root", iamAdminCall(t, limited, "PUT", "/minio/admin/v3/add-service-account", madmin.AddServiceAccountReq{}, nil, api.AddServiceAccount), 200)
}

func TestIAMAdminDeleteCorruptServiceReplicates(t *testing.T) {
	ctx, sys := iamAdminFixture(t)
	caller := iamAdminUser(ctx, t, sys, "cleanup-admin", "consoleAdmin")
	parent := iamAdminUser(ctx, t, sys, "cleanup-parent", "readwrite")
	target := iamAdminServiceAccount(ctx, t, sys, parent.AccessKey, "cleanup-target", "")
	cache := sys.store.lock()
	u := cache.iamUsersMap[target.AccessKey]
	u.Credentials.SessionToken = "broken-session-token"
	u.Credentials.Status = auth.AccountOff
	cache.iamUsersMap[target.AccessKey] = u
	sys.store.unlock()

	var deletions atomic.Int32
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/minio/health/live" {
			return
		}
		var batch iamRevisionBatch
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if len(batch.Items) != 1 || batch.Items[0].SvcAccChange == nil || batch.Items[0].SvcAccChange.Delete == nil || batch.Items[0].SvcAccChange.Delete.AccessKey != target.AccessKey {
			t.Error("replication did not carry the service account deletion")
		} else {
			deletions.Add(1)
		}
		_ = json.NewEncoder(w).Encode(iamRevisionResponse{iamRevisionStatus: iamRevisionStatus{Version: iamRevisionProtocol, Node: "peer", Instance: "peer-boot", Digest: "deleted"}})
	}))
	t.Cleanup(peer.Close)
	globalSiteReplicatorCred.RLock()
	previousSecret := globalSiteReplicatorCred.secretKey
	globalSiteReplicatorCred.RUnlock()
	globalSiteReplicatorCred.Set(caller.SecretKey)
	t.Cleanup(func() { globalSiteReplicatorCred.Set(previousSecret) })
	globalSiteReplicationSys.Lock()
	globalSiteReplicationSys.enabled = true
	globalSiteReplicationSys.state = srState{ServiceAccountAccessKey: caller.AccessKey, Peers: map[string]madmin.PeerInfo{
		globalDeploymentID(): {DeploymentID: globalDeploymentID(), Name: "local"},
		"peer":               {DeploymentID: "peer", Name: "peer", Endpoint: peer.URL},
	}}
	globalSiteReplicationSys.Unlock()
	t.Cleanup(func() {
		globalSiteReplicationSys.Lock()
		globalSiteReplicationSys.enabled = false
		globalSiteReplicationSys.Unlock()
	})
	api := adminAPIHandlers{}
	assertIAMAdminStatus(t, "replicated cleanup", iamAdminCall(t, caller, "DELETE", "/minio/admin/v3/delete-service-account?accessKey="+target.AccessKey, nil, map[string]string{"accessKey": target.AccessKey}, api.DeleteServiceAccount), 204)
	if deletions.Load() != 1 {
		t.Fatalf("expected one immediate deletion notification, got %d", deletions.Load())
	}
}

func TestIAMAdminListSelfAliases(t *testing.T) {
	for _, kind := range []string{"service", "sts"} {
		t.Run(kind, func(t *testing.T) {
			ctx, sys := iamAdminFixture(t)
			parent := iamAdminUser(ctx, t, sys, "alias-parent", "readwrite")
			target := iamAdminServiceAccount(ctx, t, sys, parent.AccessKey, "alias-target", "")
			serviceCaller := iamAdminServiceAccount(ctx, t, sys, parent.AccessKey, "alias-caller", "")
			caller := serviceCaller
			other := iamAdminUser(ctx, t, sys, "alias-other", "readwrite")
			_ = iamAdminServiceAccount(ctx, t, sys, other.AccessKey, "alias-other-child", "")
			if kind == "sts" {
				var err error
				caller, err = auth.GetNewCredentialsWithMetadata(map[string]any{parentClaim: parent.AccessKey, "exp": UTCNow().Add(time.Hour).Unix()}, globalActiveCred.SecretKey)
				mustIAM(t, err)
				caller.ParentUser = parent.AccessKey
				_, err = sys.SetTempUser(ctx, caller.AccessKey, caller, "")
				mustIAM(t, err)
			}
			api := adminAPIHandlers{}
			for _, alias := range []string{"", caller.AccessKey, parent.AccessKey} {
				rec := iamAdminCall(t, caller, "GET", "/minio/admin/v3/list-service-accounts?user="+alias, nil, nil, api.ListServiceAccounts)
				assertIAMAdminStatus(t, "list self alias", rec, 200)
				data, err := madmin.DecryptData(caller.SecretKey, rec.Body)
				mustIAM(t, err)
				var response madmin.ListServiceAccountsResp
				mustIAM(t, json.Unmarshal(data, &response))
				found := false
				for _, account := range response.Accounts {
					found = found || account.AccessKey == target.AccessKey
				}
				if !found {
					t.Fatalf("self alias %q did not list the parent's service accounts", alias)
				}

				query := url.Values{"listType": {madmin.AccessKeyListAll}}
				if alias != "" {
					query.Set("users", alias)
				}
				bulk := iamAdminCall(t, caller, "GET", "/minio/admin/v3/list-access-keys-bulk?"+query.Encode(), nil, nil, api.ListAccessKeysBulk)
				assertIAMAdminStatus(t, "list bulk self alias", bulk, 200)
				data, err = madmin.DecryptData(caller.SecretKey, bulk.Body)
				mustIAM(t, err)
				var listed map[string]madmin.ListAccessKeysResp
				mustIAM(t, json.Unmarshal(data, &listed))
				entry, ok := listed[parent.AccessKey]
				if len(listed) != 1 || !ok || len(entry.ServiceAccounts) != 2 {
					t.Fatalf("bulk self alias %q returned unexpected identities: %+v", alias, listed)
				}
				want := map[string]bool{target.AccessKey: true, serviceCaller.AccessKey: true}
				for _, account := range entry.ServiceAccounts {
					if !want[account.AccessKey] {
						t.Fatalf("bulk self alias %q returned unexpected or duplicate service account %s", alias, account.AccessKey)
					}
					delete(want, account.AccessKey)
				}
				if kind == "sts" {
					if len(entry.STSKeys) != 1 || entry.STSKeys[0].AccessKey != caller.AccessKey {
						t.Fatalf("bulk self alias %q returned unexpected STS accounts: %+v", alias, entry.STSKeys)
					}
				} else if len(entry.STSKeys) != 0 {
					t.Fatalf("service caller returned unexpected STS accounts: %+v", entry.STSKeys)
				}
				if bytes.Contains(data, []byte(serviceCaller.SecretKey)) || bytes.Contains(data, []byte(`"secretKey"`)) || bytes.Contains(data, []byte(`"sessionToken"`)) {
					t.Fatal("bulk listing returned credential secrets")
				}
			}
		})
	}
}

func TestIAMAdminIDPBulkListing(t *testing.T) {
	ctx, sys := iamAdminFixture(t)
	cfg := newServerConfig()
	_, err := cfg.SetKVS(config.IdentityOpenIDSubSys+" config_url=https://idp.example/discovery client_id=example client_secret=example"+
		" claim_name=policy user_id_claim=preferred_username", config.DefaultKVS)
	mustIAM(t, err)
	sys.OpenIDConfig, err = openid.LookupConfig(cfg, &purgeProviderTransport{}, xhttp.DrainBody, "")
	mustIAM(t, err)

	// Local and OpenID accounts can share a username while having distinct parents.
	local := iamAdminUser(ctx, t, sys, "member", "readonly")
	const subject, issuer = "member-oidc", "https://idp.example"
	parent := openIDParentUser(subject, issuer)
	claims := map[string]any{
		subClaim:                   subject,
		issClaim:                   issuer,
		"preferred_username":       local.AccessKey,
		iamPolicyClaimNameOpenID(): "readonly",
	}
	openIDService, _, err := sys.NewServiceAccount(ctx, parent, nil, newServiceAccountOpts{claims: claims})
	mustIAM(t, err)
	key := addPurgeSession(ctx, t, sys, parent, claims)
	session := func(accessKey string) auth.Credentials {
		t.Helper()
		user, ok := sys.GetUser(ctx, accessKey)
		if !ok {
			t.Fatal("missing test session")
		}
		return user.Credentials
	}
	member := session(key)
	addPurgeSession(ctx, t, sys, openIDParentUser("other", issuer), map[string]any{
		subClaim: "other", issClaim: issuer, iamPolicyClaimNameOpenID(): "readonly",
	})

	api := adminAPIHandlers{}
	const openIDURL = "/minio/admin/v3/idp/openid/list-access-keys-bulk?listType=all"
	const ldapURL = "/minio/admin/v3/idp/ldap/list-access-keys-bulk?listType=all"
	emptyUser := iamAdminCall(t, local, http.MethodGet, openIDURL+"&users=", nil, nil, api.ListAccessKeysOpenIDBulk)
	assertIAMAdminStatus(t, "empty OpenID selector", emptyUser, http.StatusForbidden)
	emptyDN := iamAdminCall(t, local, http.MethodGet, ldapURL+"&userDNs=", nil, nil, api.ListAccessKeysLDAPBulk)
	assertIAMAdminStatus(t, "empty LDAP selector", emptyDN, http.StatusForbidden)
	byName := "&users=" + url.QueryEscape(local.AccessKey)
	byParent := "&users=" + url.QueryEscape(parent)
	byClaim := iamAdminCall(t, member, http.MethodGet, openIDURL+byName, nil, nil, api.ListAccessKeysOpenIDBulk)
	assertIAMAdminStatus(t, "ID claim lookup requires admin permission", byClaim, http.StatusForbidden)

	checkOpenID := func(name string, caller auth.Credentials, query string, wantMember bool) {
		t.Run(name, func(t *testing.T) {
			rec := iamAdminCall(t, caller, http.MethodGet, openIDURL+query, nil, nil, api.ListAccessKeysOpenIDBulk)
			assertIAMAdminStatus(t, name, rec, http.StatusOK)
			data, err := madmin.DecryptData(caller.SecretKey, rec.Body)
			mustIAM(t, err)
			var listed []madmin.ListAccessKeysOpenIDResp
			mustIAM(t, json.Unmarshal(data, &listed))
			if len(listed) != 1 || listed[0].ConfigName != madmin.Default {
				t.Fatalf("unexpected provider listing: %+v", listed)
			}
			users := listed[0].Users
			if !wantMember {
				if len(users) != 0 {
					t.Fatalf("expected no OpenID users, got %+v", users)
				}
				return
			}
			if len(users) != 1 || users[0].MinioAccessKey != parent || users[0].ID != local.AccessKey ||
				len(users[0].STSKeys) != 1 || users[0].STSKeys[0].AccessKey != key {
				t.Fatalf("expected the member's OpenID session, got %+v", users)
			}
		})
	}
	checkOpenID("OpenID self", member, "", true)
	checkOpenID("OpenID explicit parent", member, byParent, true)
	checkOpenID("OpenID service self", openIDService, byParent, true)
	checkOpenID("admin by parent", globalActiveCred, byParent, true)
	checkOpenID("admin by ID claim", globalActiveCred, byName, true)

	service := iamAdminServiceAccount(ctx, t, sys, local.AccessKey, "member-service", "")
	sts := session(addPurgeSession(ctx, t, sys, local.AccessKey, map[string]any{parentClaim: local.AccessKey}))
	for kind, caller := range map[string]auth.Credentials{"user": local, "service": service, "STS": sts} {
		checkOpenID("local self "+kind, caller, "", false)
		explicit := iamAdminCall(t, caller, http.MethodGet, openIDURL+byName, nil, nil, api.ListAccessKeysOpenIDBulk)
		assertIAMAdminStatus(t, "local OpenID selector", explicit, http.StatusForbidden)

		ldap := iamAdminCall(t, caller, http.MethodGet, ldapURL, nil, nil, api.ListAccessKeysLDAPBulk)
		assertIAMAdminStatus(t, "local LDAP self", ldap, http.StatusOK)
		data, err := madmin.DecryptData(caller.SecretKey, ldap.Body)
		mustIAM(t, err)
		var users map[string]madmin.ListAccessKeysLDAPResp
		mustIAM(t, json.Unmarshal(data, &users))
		if len(users) != 0 {
			t.Fatalf("expected no LDAP users, got %+v", users)
		}
		explicit = iamAdminCall(t, caller, http.MethodGet, ldapURL+"&userDNs="+local.AccessKey, nil, nil, api.ListAccessKeysLDAPBulk)
		assertIAMAdminStatus(t, "local LDAP selector", explicit, http.StatusForbidden)
	}

	// Grant only targeted listing. The same local identities may now search by ID.
	batchAuthzPolicy(ctx, t, sys, "list-accounts", `{"Effect":"Allow","Action":["admin:ListServiceAccounts"]}`)
	_, err = sys.PolicyDBSet(ctx, local.AccessKey, "list-accounts", regUser, false)
	mustIAM(t, err)
	checkOpenID("empty admin selector", local, "&users=", false)
	checkOpenID("mixed admin selectors", local, "&users="+byName, true)
	checkOpenID("service by ID claim", service, byName, true)
	checkOpenID("STS by ID claim", sts, byName, true)
	all := iamAdminCall(t, local, http.MethodGet, openIDURL+"&all=true", nil, nil, api.ListAccessKeysOpenIDBulk)
	assertIAMAdminStatus(t, "all users requires list users", all, http.StatusForbidden)
}

func TestIAMAdminLDAPSelfDN(t *testing.T) {
	const dn = "uid=member,ou=people,dc=example,dc=org"
	member := auth.Credentials{ParentUser: dn, Claims: map[string]any{ldapUser: dn}}
	lookup := func(user string) (*xldap.DNSearchResult, error) {
		switch user {
		case "member":
			return &xldap.DNSearchResult{NormDN: dn}, nil
		case "other":
			return &xldap.DNSearchResult{NormDN: "uid=other,ou=people,dc=example,dc=org"}, nil
		default:
			return nil, nil
		}
	}
	for _, tc := range []struct {
		name  string
		cred  auth.Credentials
		users []string
		want  string
	}{
		{"implicit", member, nil, dn},
		{"explicit DN", member, []string{dn}, dn},
		{"login name", member, []string{"member"}, dn},
		{"other DN", member, []string{"other"}, ""},
		{"missing", member, []string{"missing"}, ""},
		{"empty", member, []string{""}, ""},
		{"multiple", member, []string{dn, "other"}, ""},
		{"local parent", auth.Credentials{ParentUser: "member"}, []string{"member"}, ""},
		{"different parent", auth.Credentials{ParentUser: "member", Claims: member.Claims}, []string{"member"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ldapSelfDN(tc.cred, tc.users, lookup); got != tc.want {
				t.Errorf("ldapSelfDN = %q, want %q", got, tc.want)
			}
		})
	}
}
