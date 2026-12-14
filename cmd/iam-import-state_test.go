// Copyright (c) 2026 PGSTY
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
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/auth"
	"github.com/pgsty/silo-pkg/v3/policy"
)

func iamImportArchive(t *testing.T, assets map[string]any) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, value := range assets {
		w, err := zw.Create(pathJoin(iamAssetsDir, name))
		mustIAM(t, err)
		mustIAM(t, json.NewEncoder(w).Encode(value))
	}
	mustIAM(t, zw.Close())
	return buf.Bytes()
}

func iamImportCall(t *testing.T, data []byte) *httptest.ResponseRecorder {
	t.Helper()
	return iamImportAs(t, globalActiveCred, data)
}

func iamImportAs(t *testing.T, caller auth.Credentials, data []byte) *httptest.ResponseRecorder {
	t.Helper()
	req, err := newTestSignedRequestV4(http.MethodPut, "http://localhost/minio/admin/v3/import-iam-v2", int64(len(data)), bytes.NewReader(data), caller.AccessKey, caller.SecretKey, nil)
	mustIAM(t, err)
	mustIAM(t, req.ParseForm())
	rec := httptest.NewRecorder()
	adminAPIHandlers{}.ImportIAMV2(rec, req.WithContext(newContext(req, rec, "ImportIAM")))
	if rec.Code != http.StatusOK {
		t.Fatalf("import-iam-v2: %d %s", rec.Code, rec.Body.String())
	}
	return rec
}

func iamExportArchive(t *testing.T) []byte {
	t.Helper()
	rec := iamAdminCall(t, globalActiveCred, http.MethodGet, "/minio/admin/v3/export-iam", nil, nil, adminAPIHandlers{}.ExportIAM)
	if rec.Code != http.StatusOK {
		t.Fatalf("export-iam: %d %s", rec.Code, rec.Body.String())
	}
	return rec.Body.Bytes()
}

func iamExportedGroups(t *testing.T, data []byte) map[string]GroupInfo {
	t.Helper()
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	mustIAM(t, err)
	file, err := archive.Open(pathJoin(iamAssetsDir, allGroupsFile))
	mustIAM(t, err)
	defer file.Close()
	var groups map[string]GroupInfo
	mustIAM(t, json.NewDecoder(file).Decode(&groups))
	return groups
}

func TestIAMExportGroupMemberships(t *testing.T) {
	ctx, sys := iamAdminFixture(t)
	const current, former, removed, renewed = "export-current", "export-former", "export-removed", "export-renewed"
	members := []string{current, former, removed, renewed}
	for _, user := range members {
		iamAdminUser(ctx, t, sys, user, "")
	}
	grant, err := sys.AddUsersToGroup(ctx, "team", members)
	mustIAM(t, err)
	for _, user := range []string{former, removed, renewed} {
		mustIAM(t, sys.DeleteUser(ctx, user, false))
	}
	iamAdminUser(ctx, t, sys, former, "")
	iamAdminUser(ctx, t, sys, renewed, "")
	regrant, err := sys.AddUsersToGroup(ctx, "team", []string{renewed})
	mustIAM(t, err)

	// A group boundary also applies to a grant at the exact cutoff.
	empty := GroupInfo{
		Version: 1, Status: statusDisabled, UpdatedAt: grant, RevokedBefore: grant,
		Members: []string{current}, MemberGrants: map[string]time.Time{current: grant},
	}
	mustIAM(t, sys.store.saveIAMConfig(ctx, &empty, getGroupInfoPath("empty")))
	legacy := newGroupInfo([]string{current, former})
	mustIAM(t, sys.store.saveIAMConfig(ctx, &legacy, getGroupInfoPath("legacy")))

	data := iamExportArchive(t)
	groups := iamExportedGroups(t, data)
	team := groups["team"]
	if !slices.Equal(team.Members, []string{current, renewed}) || len(team.MemberGrants) != 2 ||
		!team.MemberGrants[current].Equal(grant) || !team.MemberGrants[renewed].Equal(regrant) {
		t.Errorf("expected current and renewed memberships with their grant times, got %+v", team)
	}
	if gi := groups["empty"]; gi.Status != statusDisabled || gi.Members == nil || len(gi.Members) != 0 || len(gi.MemberGrants) != 0 || !gi.RevokedBefore.Equal(grant) {
		t.Errorf("expected an empty disabled group with its boundary intact, got %+v", gi)
	}
	if gi := groups["legacy"]; !slices.Equal(gi.Members, []string{current}) || len(gi.MemberGrants) != 0 {
		t.Errorf("expected the current legacy member without a synthesized grant, got %+v", gi)
	}

	_, target := iamAdminFixture(t)
	rec := iamImportCall(t, data)
	var result madmin.ImportIAMResult
	mustIAM(t, json.Unmarshal(rec.Body.Bytes(), &result))
	if len(result.Failed.Groups) != 0 || len(result.Added.Groups) != 3 {
		t.Fatalf("group import failed: %s", rec.Body.String())
	}
	for name, want := range groups {
		got, err := target.GetGroupDescription(name)
		mustIAM(t, err)
		if got.Status != want.Status || !slices.Equal(got.Members, want.Members) {
			t.Errorf("group %s after import: status=%s members=%v, want %s %v", name, got.Status, got.Members, want.Status, want.Members)
		}
	}
}

func TestIAMExportGroupRevisions(t *testing.T) {
	ctx, sys := iamAdminFixture(t)
	const first, second = "export-first", "export-second"
	iamAdminUser(ctx, t, sys, first, "")
	iamAdminUser(ctx, t, sys, second, "")
	cutoff := UTCNow().Add(-time.Minute)
	later := cutoff.Add(time.Second)
	gi := GroupInfo{
		Version: 1, Status: statusEnabled, UpdatedAt: later, Members: []string{first, second},
		MemberGrants: map[string]time.Time{first: cutoff, second: later, "unlisted": later},
	}
	for _, name := range []string{"updated", "deleted"} {
		path := getGroupInfoPath(name)
		mustIAM(t, sys.store.saveIAMConfig(ctx, &gi, path))
		// Model a revision observed after the group's stored snapshot.
		data, err := json.Marshal(iamRevision{UpdatedAt: later.Add(time.Second), RevokedBefore: cutoff, Deleted: name == "deleted"})
		mustIAM(t, err)
		sys.store.revisionIndex().observe(path, data)
	}
	groups := iamExportedGroups(t, iamExportArchive(t))
	if _, ok := groups["deleted"]; ok {
		t.Error("export included a group with a newer deletion")
	}
	if got := groups["updated"]; !slices.Equal(got.Members, []string{second}) || len(got.MemberGrants) != 1 || !got.MemberGrants[second].Equal(later) {
		t.Errorf("expected only the member granted after the group cutoff, got %+v", got)
	}
}

func TestIAMImportExportState(t *testing.T) {
	for _, target := range []string{"fresh", "existing"} {
		t.Run(target, func(t *testing.T) {
			ctx, sys := iamAdminFixture(t)
			parent := iamAdminUser(ctx, t, sys, "import-parent", "")
			for _, status := range []string{statusDisabled, statusEnabled} {
				group := "import-" + status
				_, err := sys.AddUsersToGroup(ctx, group, []string{parent.AccessKey})
				mustIAM(t, err)
				_, err = sys.SetGroupStatus(ctx, group, status == statusEnabled)
				mustIAM(t, err)
			}
			_, err := sys.PolicyDBSet(ctx, "import-disabled", "readwrite", regUser, true)
			mustIAM(t, err)
			sp, err := policy.ParseConfig(strings.NewReader(svcAccEditPolicy))
			mustIAM(t, err)
			expires := UTCNow().Add(time.Hour).Truncate(time.Second)
			_, _, err = sys.NewServiceAccount(ctx, parent.AccessKey, nil, newServiceAccountOpts{
				accessKey: "import-service", secretKey: "import-service-secret", status: auth.AccountOff,
				sessionPolicy: sp, expiration: &expires, name: "disabled service", claims: map[string]any{"identity-attribute": "preserved"},
			})
			mustIAM(t, err)
			exported := iamExportArchive(t)
			if target == "fresh" {
				ctx, sys = iamAdminFixture(t)
			} else {
				// Import must also replace an existing enabled account/group and
				// restore an enabled group that is disabled on the target.
				_, err = sys.UpdateServiceAccount(ctx, "import-service", updateServiceAccountOpts{status: auth.AccountOn})
				mustIAM(t, err)
				_, err = sys.SetGroupStatus(ctx, "import-disabled", true)
				mustIAM(t, err)
				_, err = sys.SetGroupStatus(ctx, "import-enabled", false)
				mustIAM(t, err)
			}
			rec := iamImportCall(t, exported)
			var result madmin.ImportIAMResult
			mustIAM(t, json.Unmarshal(rec.Body.Bytes(), &result))
			if len(result.Failed.Groups) != 0 || len(result.Failed.ServiceAccounts) != 0 || len(result.Added.ServiceAccounts) != 1 {
				t.Fatalf("import did not restore the exported entities: %s", rec.Body.String())
			}
			mustIAM(t, sys.store.LoadIAMCache(ctx, false))
			for _, status := range []string{statusDisabled, statusEnabled} {
				group, err := sys.GetGroupDescription("import-" + status)
				mustIAM(t, err)
				if group.Status != status || len(group.Members) != 1 || group.Members[0] != parent.AccessKey {
					t.Fatalf("group status or members changed: %+v", group)
				}
			}
			if sys.IsAllowed(policy.Args{AccountName: parent.AccessKey, Action: policy.GetObjectAction, BucketName: "edit", ObjectName: "object"}) {
				t.Error("the disabled imported group grants access")
			}
			cr, gotPolicy, err := sys.GetServiceAccount(ctx, "import-service")
			mustIAM(t, err)
			if cr.Status != auth.AccountOff || !cr.Expiration.Equal(expires) || cr.Name != "disabled service" || gotPolicy == nil || !gotPolicy.Equals(*sp) {
				t.Fatal("import changed the service account status, expiration, name or inline policy")
			}
			if _, valid, err := sys.CheckKey(ctx, "import-service"); err != nil || valid {
				t.Fatalf("imported disabled credential is usable: valid=%v err=%v", valid, err)
			}
			var stored UserIdentity
			mustIAM(t, sys.store.loadIAMConfig(ctx, &stored, getUserIdentityPath("import-service", svcUser)))
			raw, err := auth.ExtractClaims(stored.Credentials.SessionToken, stored.Credentials.SecretKey)
			mustIAM(t, err)
			if _, ok := raw.Map()[sessionPolicyNameExtracted]; ok || raw.Map()["identity-attribute"] != "preserved" {
				t.Fatal("import polluted the raw JWT or lost identity claims")
			}
			// Old exports may contain a derived claim and omit the policy version.
			snapshot, err := serviceAccountSnapshot(stored)
			mustIAM(t, err)
			snapshot.Claims[sessionPolicyNameExtracted] = "stale decoded policy"
			snapshot.SessionPolicy = []byte(strings.ReplaceAll(svcAccEditPolicy, `"Version":"2012-10-17",`, ""))
			rec = iamImportCall(t, iamImportArchive(t, map[string]any{allSvcAcctsFile: map[string]madmin.SRSvcAccCreate{"import-service": snapshot}}))
			mustIAM(t, json.Unmarshal(rec.Body.Bytes(), &result))
			if len(result.Failed.ServiceAccounts) != 0 {
				t.Fatalf("legacy snapshot import failed: %s", rec.Body.String())
			}
			_, gotPolicy, err = sys.GetServiceAccount(ctx, "import-service")
			mustIAM(t, err)
			if gotPolicy == nil || !gotPolicy.Equals(*sp) {
				t.Fatal("import did not normalize the inline policy")
			}
			mustIAM(t, sys.store.loadIAMConfig(ctx, &stored, getUserIdentityPath("import-service", svcUser)))
			raw, err = auth.ExtractClaims(stored.Credentials.SessionToken, stored.Credentials.SecretKey)
			mustIAM(t, err)
			if _, ok := raw.Map()[sessionPolicyNameExtracted]; ok {
				t.Fatal("legacy import signed a derived claim into the JWT")
			}
		})
	}
}

func TestIAMImportServiceAccounts(t *testing.T) {
	ctx, sys := iamAdminFixture(t)
	admin := iamAdminUser(ctx, t, sys, "import-admin", "consoleAdmin")
	parent := iamAdminUser(ctx, t, sys, "import-parent", "")
	root := globalActiveCred.AccessKey
	owned := iamAdminServiceAccount(ctx, t, sys, root, "import-owned", "")
	ordinary := iamAdminServiceAccount(ctx, t, sys, parent.AccessKey, "import-ordinary", "")
	replicator, _, err := sys.NewServiceAccount(ctx, root, nil, newServiceAccountOpts{
		accessKey: siteReplicatorSvcAcc, secretKey: "replicator-valid-secret", allowSiteReplicatorAccount: true,
	})
	mustIAM(t, err)

	checkImport := func(caller auth.Credentials, accounts map[string]madmin.SRSvcAccCreate, added, failed []string) {
		t.Helper()
		rec := iamImportAs(t, caller, iamImportArchive(t, map[string]any{allSvcAcctsFile: accounts}))
		var result struct {
			Added  madmin.IAMEntities
			Failed struct {
				ServiceAccounts []struct{ Name string }
			}
		}
		mustIAM(t, json.Unmarshal(rec.Body.Bytes(), &result))
		var names []string
		for _, account := range result.Failed.ServiceAccounts {
			names = append(names, account.Name)
		}
		slices.Sort(names)
		slices.Sort(failed)
		if !slices.Equal(result.Added.ServiceAccounts, added) || !slices.Equal(names, failed) {
			t.Fatalf("expected added %v, failed %v, got %s", added, failed, rec.Body.String())
		}
		mustIAM(t, sys.store.LoadIAMCache(ctx, false))
	}
	checkAccount := func(key, owner, secret string) {
		t.Helper()
		u, ok := sys.store.GetUser(key)
		if !ok || u.Credentials.ParentUser != owner || u.Credentials.SecretKey != secret {
			t.Errorf("account %q did not retain the expected parent and key", key)
		}
	}

	// A regular administrator can restore ordinary accounts, including
	// earlier snapshots without a second copy of the access key.
	const restored = "restored-service-secret"
	newRoot := madmin.SRSvcAccCreate{AccessKey: "import-new", Parent: root, SecretKey: restored}
	checkImport(admin, map[string]madmin.SRSvcAccCreate{
		ordinary.AccessKey: {Parent: parent.AccessKey, SecretKey: restored},
		newRoot.AccessKey:  newRoot,
		owned.AccessKey:    {AccessKey: owned.AccessKey, Parent: parent.AccessKey, SecretKey: restored},
	}, []string{ordinary.AccessKey}, []string{newRoot.AccessKey, owned.AccessKey})
	checkAccount(ordinary.AccessKey, parent.AccessKey, restored)
	checkAccount(owned.AccessKey, root, owned.SecretKey)
	if _, ok := sys.store.GetUser(newRoot.AccessKey); ok {
		t.Error("unexpected new root-owned account")
	}

	// Root can restore its own accounts. All importers must respect the
	// archive key and leave replication credentials to site management.
	checkImport(globalActiveCred, map[string]madmin.SRSvcAccCreate{
		owned.AccessKey:      {AccessKey: owned.AccessKey, Parent: root, SecretKey: restored},
		"import-other":       {AccessKey: ordinary.AccessKey, Parent: parent.AccessKey, SecretKey: restored},
		replicator.AccessKey: {AccessKey: replicator.AccessKey, Parent: root, SecretKey: restored},
	}, []string{owned.AccessKey}, []string{"import-other", replicator.AccessKey})
	checkAccount(owned.AccessKey, root, restored)
	checkAccount(ordinary.AccessKey, parent.AccessKey, restored)
	checkAccount(replicator.AccessKey, root, replicator.SecretKey)

	// A sibling may have reassigned an account since our last refresh.
	other := &IAMSys{store: &IAMStoreSys{IAMStorageAPI: newIAMObjectStore(newObjectLayerFn(), sys.usersSysType)}}
	mustIAM(t, other.store.LoadIAMCache(ctx, false))
	mustIAM(t, other.DeleteServiceAccount(ctx, ordinary.AccessKey, false))
	reassigned := iamAdminServiceAccount(ctx, t, other, root, ordinary.AccessKey, "")
	checkAccount(ordinary.AccessKey, parent.AccessKey, restored)
	checkImport(admin, map[string]madmin.SRSvcAccCreate{
		ordinary.AccessKey: {AccessKey: ordinary.AccessKey, Parent: parent.AccessKey, SecretKey: restored},
	}, nil, []string{ordinary.AccessKey})
	checkAccount(reassigned.AccessKey, root, reassigned.SecretKey)

	iamAdminPlugin(t, true)
	checkImport(admin, map[string]madmin.SRSvcAccCreate{newRoot.AccessKey: newRoot}, []string{newRoot.AccessKey}, nil)
	checkAccount(newRoot.AccessKey, root, restored)
}

type iamImportGroupFailureStore struct {
	IAMStorageAPI
	statusOnly bool
	err        error
}

func (s *iamImportGroupFailureStore) saveIAMConfig(ctx context.Context, item any, path string, opts ...options) error {
	mutation, _ := ctx.Value(iamGroupMutationKey{}).(iamGroupMutation)
	if path == getGroupInfoPath("import-failure") && mutation.StatusOnly == s.statusOnly {
		return s.err
	}
	return s.IAMStorageAPI.saveIAMConfig(ctx, item, path, opts...)
}

func TestIAMImportGroupFailure(t *testing.T) {
	for _, operation := range []string{"members", "status"} {
		t.Run(operation, func(t *testing.T) {
			_, sys := iamAdminFixture(t)
			injected := madmin.ErrorResponse{Code: "InjectedGroupWrite", Message: operation + " write failed"}
			sys.store.IAMStorageAPI = &iamImportGroupFailureStore{IAMStorageAPI: sys.store.IAMStorageAPI, statusOnly: operation == "status", err: injected}
			rec := iamImportCall(t, iamImportArchive(t, map[string]any{allGroupsFile: map[string]GroupInfo{
				"import-failure": {Status: statusDisabled},
			}}))
			var result struct {
				Added  madmin.IAMEntities `json:"added"`
				Failed struct {
					Groups []struct {
						Name  string          `json:"name"`
						Error json.RawMessage `json:"error"`
					} `json:"groups"`
				} `json:"failed"`
			}
			mustIAM(t, json.Unmarshal(rec.Body.Bytes(), &result))
			wantError, err := json.Marshal(injected)
			mustIAM(t, err)
			if len(result.Added.Groups) != 0 || len(result.Failed.Groups) != 1 || result.Failed.Groups[0].Name != "import-failure" || !bytes.Equal(result.Failed.Groups[0].Error, wantError) {
				t.Fatalf("import did not report the actual %s error: %s", operation, rec.Body.String())
			}
		})
	}
}
