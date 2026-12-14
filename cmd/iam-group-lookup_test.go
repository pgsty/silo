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
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestIAMGroupLookup(t *testing.T) {
	ctx, sys, obj := prepareIAMRevisionFixture(t)
	const group = "lookup-team"
	member := iamAdminUser(ctx, t, sys, "lookup-member", "")
	members := []string{member.AccessKey}
	created, err := sys.AddUsersToGroup(ctx, group, members)
	mustIAM(t, err)
	mapped, err := sys.PolicyDBSet(ctx, group, "readonly", regUser, true)
	mustIAM(t, err)

	// A second node has the same storage but has missed the notification.
	store := &IAMStoreSys{IAMStorageAPI: newIAMObjectStore(obj, MinIOUsersSysType)}
	cache := store.rlock()
	policies, _, err := cache.policyDBGet(store, group, true, false)
	_, cached := cache.iamGroupsMap[group]
	store.runlock()
	mustIAM(t, err)
	if cached || !slices.Equal(policies, []string{"readonly"}) {
		t.Fatalf("read-only policy lookup returned %v, cached group = %v", policies, cached)
	}

	var readers sync.WaitGroup
	for range 4 {
		readers.Go(func() {
			gd, err := store.GetGroupDescription(group)
			if err != nil || gd.Name != group || gd.Status != statusEnabled || gd.Policy != "readonly" || !slices.Equal(gd.Members, members) || !gd.UpdatedAt.Equal(created) {
				t.Errorf("unexpected group description: %+v, %v", gd, err)
			}
		})
	}
	readers.Wait()

	// A successful description must leave the stored group available to edits.
	_, err = store.SetGroupStatus(ctx, group, false)
	mustIAM(t, err)
	gd, err := store.GetGroupDescription(group)
	mustIAM(t, err)
	if gd.Status != statusDisabled || gd.Policy != "" || !slices.Equal(gd.Members, members) {
		t.Fatalf("unexpected disabled group: %+v", gd)
	}
	if _, err = store.GetGroupDescription("absent-team"); !errors.Is(err, errNoSuchGroup) {
		t.Fatalf("missing group returned %v", err)
	}
	// A spelling normalized by storage does not define a second group.
	_, err = store.GetGroupDescription(group + "/")
	mustIAM(t, err)
	cache = store.rlock()
	count := len(cache.iamGroupsMap)
	store.runlock()
	if count != 1 {
		t.Fatalf("got %d cached groups, want one", count)
	}

	ldap := &IAMStoreSys{IAMStorageAPI: newIAMObjectStore(obj, LDAPUsersSysType)}
	gd, err = ldap.GetGroupDescription(group)
	mustIAM(t, err)
	if gd.Name != group || gd.Policy != "readonly" || !gd.UpdatedAt.Equal(mapped) || gd.Status != "" || len(gd.Members) != 0 {
		t.Fatalf("unexpected directory group: %+v", gd)
	}
}

type iamGroupLookupStore struct {
	*IAMObjectStore
	read func(name string, groups map[string]GroupInfo) error
}

func (s *iamGroupLookupStore) loadGroup(_ context.Context, name string, groups map[string]GroupInfo) error {
	return s.read(name, groups)
}

func TestIAMGroupLookupConcurrentUpdate(t *testing.T) {
	const group = "team"
	backend := &iamGroupLookupStore{IAMObjectStore: newIAMObjectStore(nil, MinIOUsersSysType)}
	store := &IAMStoreSys{IAMStorageAPI: backend}
	reads := 0
	backend.read = func(name string, groups map[string]GroupInfo) error {
		reads++
		if !backend.TryLock() {
			t.Fatal("group read held the cache lock")
		}
		defer backend.Unlock()
		if reads == 1 {
			// Simulate a completed removal between reading storage and
			// publishing the result. The second read sees the removal.
			groups[name] = newGroupInfo(nil)
			backend.updatedAt = time.Now()
			return nil
		}
		return errNoSuchGroup
	}
	if _, err := store.GetGroupDescription(group); !errors.Is(err, errNoSuchGroup) {
		t.Fatalf("group lookup after removal returned %v", err)
	}
	if _, ok := backend.iamGroupsMap[group]; ok || reads != 2 {
		t.Fatalf("group cached = %v after %d reads, want false after two reads", ok, reads)
	}
}
