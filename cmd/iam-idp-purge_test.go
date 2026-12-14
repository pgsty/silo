// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later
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
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7/pkg/set"
	"github.com/minio/minio/internal/arn"
	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/config"
	"github.com/minio/minio/internal/config/identity/openid"
	xhttp "github.com/minio/minio/internal/http"
)

func addPurgeSession(ctx context.Context, t *testing.T, sys *IAMSys, parent string, claims map[string]any) string {
	t.Helper()
	key, err := getTokenSigningKey()
	mustIAM(t, err)
	claims[expClaim] = UTCNow().Add(time.Hour).Unix()
	cred, err := auth.GetNewCredentialsWithMetadata(claims, key)
	mustIAM(t, err)
	cred.ParentUser = parent
	_, err = sys.store.SetTempUser(ctx, cred.AccessKey, cred, "")
	mustIAM(t, err)
	return cred.AccessKey
}

func TestIAMExternalParentUsers(t *testing.T) {
	ctx, sys, _ := prepareIAMRevisionFixture(t)
	const subject, issuer = "member", "https://idp.example"
	parent := openIDParentUser(subject, issuer)
	role, err := arn.NewIAMRoleARN("reader", "")
	mustIAM(t, err)
	addPurgeSession(ctx, t, sys, parent, map[string]any{subClaim: subject, issClaim: issuer, roleArnClaim: role.String()})
	_, _, err = sys.NewServiceAccount(ctx, parent, nil, newServiceAccountOpts{
		claims: map[string]any{subClaim: subject, issClaim: issuer},
	})
	mustIAM(t, err)

	// A group member can have just an LDAP session and no direct policy.
	const dn = "uid=member,ou=people,dc=example,dc=org"
	const actualDN = "UID=member,OU=people,DC=example,DC=org"
	addPurgeSession(ctx, t, sys, dn, map[string]any{ldapUser: dn, ldapActualUser: actualDN, ldapUserN: "member"})
	cert := "tls" + getKeySeparator() + "client"
	custom := "custom" + getKeySeparator() + "app"
	addPurgeSession(ctx, t, sys, cert, map[string]any{parentClaim: cert, subClaim: "client"})
	addPurgeSession(ctx, t, sys, custom, map[string]any{parentClaim: custom, subClaim: custom, roleArnClaim: role.String()})
	_, _, err = sys.NewServiceAccount(ctx, globalActiveCred.AccessKey, nil, newServiceAccountOpts{})
	mustIAM(t, err)

	parents := sys.store.GetAllParentUsers()
	if len(parents) != 2 || parents[dn].subClaimValue != actualDN {
		t.Errorf("expected the OpenID parent and LDAP user with actual DN, got %+v", parents)
	}
	wantRoles := set.CreateStringSet(role.String(), openid.DummyRoleARN.String())
	if info := parents[parent]; info.subClaimValue != subject || !info.roleArns.Equals(wantRoles) {
		t.Errorf("expected both roles for %q, got %+v", subject, info)
	}
	// A legacy service account without a subject must not supply a role
	// or replace the subject for another credential of the same parent.
	legacyRole, err := arn.NewIAMRoleARN("legacy", "")
	mustIAM(t, err)
	_, _, err = sys.NewServiceAccount(ctx, parent, nil, newServiceAccountOpts{
		claims: map[string]any{roleArnClaim: legacyRole.String()},
	})
	mustIAM(t, err)
	oidc := sys.store.getOpenIDParentUsers()
	if info := oidc[parent]; len(oidc) != 1 || info.subClaimValue != subject || !info.roleArns.Equals(wantRoles) {
		t.Errorf("expected only the OpenID parent with both roles, got %+v", oidc)
	}
	users, err := sys.store.GetAllSTSUserMappings(func(name string) bool { return name == dn })
	mustIAM(t, err)
	if policy, ok := users[dn]; !ok || policy != "" || len(users) != 1 {
		t.Errorf("expected only the LDAP user without a direct policy, got %v", users)
	}
}

type purgeProviderTransport struct {
	lookups []string
}

func (p *purgeProviderTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body string
	status := http.StatusOK
	switch req.URL.Path {
	case "/discovery":
		body = `{"issuer":"https://idp.example","jwks_uri":"https://idp.example/keys","token_endpoint":"https://idp.example/token"}`
	case "/keys":
		body = `{"keys":[]}`
	case "/token":
		body = `{"access_token":"test"}`
	default:
		id := strings.TrimPrefix(req.URL.Path, "/admin/realms/test/users/")
		p.lookups = append(p.lookups, id)
		switch id {
		case "active":
			body = `{"id":"active","enabled":true}`
		case "disabled":
			body = `{"id":"disabled","enabled":false}`
		default:
			status = http.StatusServiceUnavailable
		}
	}
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Body: io.NopCloser(strings.NewReader(body))}, nil
}

func configurePurgeProvider(t *testing.T, sys *IAMSys) *purgeProviderTransport {
	t.Helper()
	cfg := newServerConfig()
	_, err := cfg.SetKVS(config.IdentityOpenIDSubSys+" config_url=https://idp.example/discovery client_id=example client_secret=example"+
		" claim_name=policy vendor=keycloak keycloak_realm=test keycloak_admin_url=https://idp.example/admin", config.DefaultKVS)
	mustIAM(t, err)
	transport := &purgeProviderTransport{}
	sys.OpenIDConfig, err = openid.LookupConfig(cfg, transport, xhttp.DrainBody, "")
	mustIAM(t, err)
	return transport
}

func TestIAMOpenIDPurgeSTSSessions(t *testing.T) {
	ctx, sys, _ := prepareIAMRevisionFixture(t)
	transport := configurePurgeProvider(t, sys)
	directory := &sys.LDAPConfig.LDAP
	directory.Enabled = true
	directory.ServerAddr = "ldap.example:636"
	directory.LookupBindDN = "cn=lookup,dc=example,dc=org"
	directory.UserDNSearchBaseDistName = "ou=people,dc=example,dc=org"
	directory.UserDNSearchFilter = "(uid=%s)"
	if result := directory.ValidateOffline(); !result.IsOk() {
		t.Fatal(result)
	}

	const issuer = "https://idp.example"
	const dn = "uid=member,ou=people,dc=example,dc=org"
	local := iamAdminUser(ctx, t, sys, "local-member", "")
	keys := map[string]string{
		"local": addPurgeSession(ctx, t, sys, local.AccessKey, map[string]any{parentClaim: local.AccessKey}),
		"ldap":  addPurgeSession(ctx, t, sys, dn, map[string]any{ldapUser: dn, ldapActualUser: dn, ldapUserN: "member"}),
	}
	for _, sub := range []string{"active", "disabled", "unavailable"} {
		keys[sub] = addPurgeSession(ctx, t, sys, openIDParentUser(sub, issuer), map[string]any{subClaim: sub, issClaim: issuer})
	}

	sys.purgeExpiredCredentialsForExternalSSO(ctx)
	slices.Sort(transport.lookups)
	if !slices.Equal(transport.lookups, []string{"active", "disabled", "unavailable"}) {
		t.Errorf("unexpected OpenID lookups %v", transport.lookups)
	}
	for name, key := range keys {
		if _, ok := sys.store.GetUser(key); ok != (name != "disabled") {
			t.Errorf("%s session present = %t, only the disabled session should be removed", name, ok)
		}
	}
	if _, ok := sys.store.GetUser(local.AccessKey); !ok {
		t.Error("local parent should be retained")
	}
}

func TestIAMOpenIDPurgeServiceAccounts(t *testing.T) {
	ctx, sys, _ := prepareIAMRevisionFixture(t)
	transport := configurePurgeProvider(t, sys)
	service := func(parent string, claims map[string]any) string {
		t.Helper()
		cred, _, err := sys.NewServiceAccount(ctx, parent, nil, newServiceAccountOpts{claims: claims})
		mustIAM(t, err)
		return cred.AccessKey
	}

	const issuer = "https://idp.example"
	const dn = "uid=member,ou=people,dc=example,dc=org"
	local := iamAdminUser(ctx, t, sys, "local-member", "")
	custom := "custom" + getKeySeparator() + "app"
	keys := map[string]string{
		"local":       service(local.AccessKey, nil),
		"ldap":        service(dn, map[string]any{ldapUser: dn, ldapActualUser: dn, ldapUserN: "member"}),
		"certificate": service("tls"+getKeySeparator()+"client", map[string]any{subClaim: "client", issClaim: "ca"}),
		"custom":      service(custom, map[string]any{subClaim: custom}),
		"active":      service(openIDParentUser("active", ""), map[string]any{subClaim: "active"}),
		"disabled":    service(openIDParentUser("disabled", issuer), map[string]any{subClaim: "disabled", issClaim: issuer}),
	}
	// A regular user takes precedence over a virtual parent in older stores.
	regular := iamAdminUser(ctx, t, sys, openIDParentUser("member", issuer), "")
	keys["regular"] = service(regular.AccessKey, map[string]any{subClaim: "member", issClaim: issuer})

	parents := sys.store.GetAllParentUsers()
	if parents[local.AccessKey].subClaimValue != local.AccessKey || parents[dn].subClaimValue != dn {
		t.Errorf("missing local or directory parent in the full inventory: %+v", parents)
	}

	sys.purgeExpiredCredentialsForExternalSSO(ctx)
	slices.Sort(transport.lookups)
	if !slices.Equal(transport.lookups, []string{"active", "disabled"}) {
		t.Errorf("unexpected OpenID lookups %v", transport.lookups)
	}
	for name, key := range keys {
		if _, ok := sys.store.GetUser(key); ok != (name != "disabled") {
			t.Errorf("%s service account present = %t, only the disabled account should be removed", name, ok)
		}
	}
}
