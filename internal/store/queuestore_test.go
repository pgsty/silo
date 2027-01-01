// Copyright (c) 2015-2021 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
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

package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	jsoniter "github.com/json-iterator/go"
	"github.com/klauspost/compress/s2"
	"github.com/valyala/bytebufferpool"
)

type TestItem struct {
	Name     string `json:"Name"`
	Property string `json:"property"`
}

var (
	// TestDir
	queueDir = filepath.Join(os.TempDir(), "minio_test")
	// Sample test item.
	testItem = TestItem{Name: "test-item", Property: "property"}
	// Ext for test item
	testItemExt = ".test"
)

// Initialize the queue store.
func setUpQueueStore(directory string, limit uint64) (Store[TestItem], error) {
	queueStore := NewQueueStore[TestItem](queueDir, limit, testItemExt)
	if oErr := queueStore.Open(); oErr != nil {
		return nil, oErr
	}
	return queueStore, nil
}

// Tear down queue store.
func tearDownQueueStore() error {
	return os.RemoveAll(queueDir)
}

// TestQueueStorePut - tests for store.Put
func TestQueueStorePut(t *testing.T) {
	defer func() {
		if err := tearDownQueueStore(); err != nil {
			t.Fatal("Failed to tear down store ", err)
		}
	}()
	store, err := setUpQueueStore(queueDir, 100)
	if err != nil {
		t.Fatal("Failed to create a queue store ", err)
	}
	// Put 100 items.
	for range 100 {
		if _, err := store.Put(testItem); err != nil {
			t.Fatal("Failed to put to queue store ", err)
		}
	}
	// Count the items.
	keys := store.List()
	if len(keys) != 100 {
		t.Fatalf("List() Expected: 100, got %d", len(keys))
	}
}

// TestQueueStoreGet - tests for store.Get
func TestQueueStoreGet(t *testing.T) {
	defer func() {
		if err := tearDownQueueStore(); err != nil {
			t.Fatal("Failed to tear down store ", err)
		}
	}()
	store, err := setUpQueueStore(queueDir, 10)
	if err != nil {
		t.Fatal("Failed to create a queue store ", err)
	}
	// Put 10 items
	for range 10 {
		if _, err := store.Put(testItem); err != nil {
			t.Fatal("Failed to put to queue store ", err)
		}
	}
	itemKeys := store.List()
	// Get 10 items.
	if len(itemKeys) == 10 {
		for _, key := range itemKeys {
			item, eErr := store.Get(key)
			if eErr != nil {
				t.Fatal("Failed to Get the item from the queue store ", eErr)
			}
			if !reflect.DeepEqual(testItem, item) {
				t.Fatalf("Failed to read the item: error: expected = %v, got = %v", testItem, item)
			}
		}
	} else {
		t.Fatalf("List() Expected: 10, got %d", len(itemKeys))
	}
}

// TestQueueStoreDel - tests for store.Del
func TestQueueStoreDel(t *testing.T) {
	defer func() {
		if err := tearDownQueueStore(); err != nil {
			t.Fatal("Failed to tear down store ", err)
		}
	}()
	store, err := setUpQueueStore(queueDir, 20)
	if err != nil {
		t.Fatal("Failed to create a queue store ", err)
	}
	// Put 20 items.
	for range 20 {
		if _, err := store.Put(testItem); err != nil {
			t.Fatal("Failed to put to queue store ", err)
		}
	}
	itemKeys := store.List()
	// Remove all the items.
	if len(itemKeys) == 20 {
		for _, key := range itemKeys {
			err := store.Del(key)
			if err != nil {
				t.Fatal("queue store Del failed with ", err)
			}
		}
	} else {
		t.Fatalf("List() Expected: 20, got %d", len(itemKeys))
	}

	keys := store.List()
	if len(keys) != 0 {
		t.Fatalf("List() Expected: 0, got %d", len(keys))
	}
}

// TestQueueStoreLimit - tests the item limit for the store.
func TestQueueStoreLimit(t *testing.T) {
	defer func() {
		if err := tearDownQueueStore(); err != nil {
			t.Fatal("Failed to tear down store ", err)
		}
	}()
	// The max limit is set to 5.
	store, err := setUpQueueStore(queueDir, 5)
	if err != nil {
		t.Fatal("Failed to create a queue store ", err)
	}
	for range 5 {
		if _, err := store.Put(testItem); err != nil {
			t.Fatal("Failed to put to queue store ", err)
		}
	}
	// Should not allow 6th Put.
	if _, err := store.Put(testItem); err == nil {
		t.Fatalf("Expected to fail with %s, but passes", errLimitExceeded)
	}
}

// TestQueueStoreLimit - tests for store.LimitN.
func TestQueueStoreListN(t *testing.T) {
	defer func() {
		if err := tearDownQueueStore(); err != nil {
			t.Fatal("Failed to tear down store ", err)
		}
	}()
	store, err := setUpQueueStore(queueDir, 10)
	if err != nil {
		t.Fatal("Failed to create a queue store ", err)
	}
	for range 10 {
		if _, err := store.Put(testItem); err != nil {
			t.Fatal("Failed to put to queue store ", err)
		}
	}
	// Should return all the item keys in the store.
	keys := store.List()

	if len(keys) != 10 {
		t.Fatalf("List() Expected: 10, got %d", len(keys))
	}

	// re-open
	store, err = setUpQueueStore(queueDir, 10)
	if err != nil {
		t.Fatal("Failed to create a queue store ", err)
	}
	keys = store.List()

	if len(keys) != 10 {
		t.Fatalf("List() Expected: 10, got %d", len(keys))
	}
	if len(keys) != store.Len() {
		t.Fatalf("List() Expected: 10, got %d", len(keys))
	}

	// Delete all
	for _, key := range keys {
		err := store.Del(key)
		if err != nil {
			t.Fatal(err)
		}
	}
	// Re-list
	keys = store.List()
	if len(keys) > 0 || err != nil {
		t.Fatalf("Expected List() to return empty list and no error, got %v err: %v", keys, err)
	}
}

func TestMultiplePutGetRaw(t *testing.T) {
	defer func() {
		if err := tearDownQueueStore(); err != nil {
			t.Fatalf("Failed to tear down store; %v", err)
		}
	}()
	store, err := setUpQueueStore(queueDir, 10)
	if err != nil {
		t.Fatalf("Failed to create a queue store; %v", err)
	}
	// TestItem{Name: "test-item", Property: "property"}
	var items []TestItem
	for i := range 10 {
		items = append(items, TestItem{
			Name:     fmt.Sprintf("test-item-%d", i),
			Property: "property",
		})
	}

	buf := bytebufferpool.Get()
	defer bytebufferpool.Put(buf)

	enc := jsoniter.ConfigCompatibleWithStandardLibrary.NewEncoder(buf)
	for i := range items {
		if err = enc.Encode(items[i]); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := store.PutMultiple(items); err != nil {
		t.Fatalf("failed to put multiple; %v", err)
	}

	keys := store.List()
	if len(keys) != 1 {
		t.Fatalf("expected len(keys)=1, but found %d", len(keys))
	}

	key := keys[0]
	if !key.Compress {
		t.Fatal("expected the item to be compressed")
	}
	if key.ItemCount != 10 {
		t.Fatalf("expected itemcount=10 but found %v", key.ItemCount)
	}

	raw, err := store.GetRaw(key)
	if err != nil {
		t.Fatalf("unable to get multiple items; %v", err)
	}

	if !bytes.Equal(buf.Bytes(), raw) {
		t.Fatalf("expected bytes: %d vs read bytes is wrong %d", len(buf.Bytes()), len(raw))
	}

	if err := store.Del(key); err != nil {
		t.Fatalf("unable to Del; %v", err)
	}

	// Re-list
	keys = store.List()
	if len(keys) > 0 || err != nil {
		t.Fatalf("Expected List() to return empty list and no error, got %v err: %v", keys, err)
	}
}

func TestMultiplePutGets(t *testing.T) {
	defer func() {
		if err := tearDownQueueStore(); err != nil {
			t.Fatalf("Failed to tear down store; %v", err)
		}
	}()
	store, err := setUpQueueStore(queueDir, 10)
	if err != nil {
		t.Fatalf("Failed to create a queue store; %v", err)
	}
	// TestItem{Name: "test-item", Property: "property"}
	var items []TestItem
	for i := range 10 {
		items = append(items, TestItem{
			Name:     fmt.Sprintf("test-item-%d", i),
			Property: "property",
		})
	}

	if _, err := store.PutMultiple(items); err != nil {
		t.Fatalf("failed to put multiple; %v", err)
	}

	keys := store.List()
	if len(keys) != 1 {
		t.Fatalf("expected len(keys)=1, but found %d", len(keys))
	}

	key := keys[0]
	if !key.Compress {
		t.Fatal("expected the item to be compressed")
	}
	if key.ItemCount != 10 {
		t.Fatalf("expected itemcount=10 but found %v", key.ItemCount)
	}

	resultItems, err := store.GetMultiple(key)
	if err != nil {
		t.Fatalf("unable to get multiple items; %v", err)
	}

	if !reflect.DeepEqual(resultItems, items) {
		t.Fatalf("expected item list: %v; but got %v", items, resultItems)
	}

	if err := store.Del(key); err != nil {
		t.Fatalf("unable to Del; %v", err)
	}

	// Re-list
	keys = store.List()
	if len(keys) > 0 || err != nil {
		t.Fatalf("Expected List() to return empty list and no error, got %v err: %v", keys, err)
	}
}

func TestMixedPutGets(t *testing.T) {
	defer func() {
		if err := tearDownQueueStore(); err != nil {
			t.Fatalf("Failed to tear down store; %v", err)
		}
	}()
	store, err := setUpQueueStore(queueDir, 10)
	if err != nil {
		t.Fatalf("Failed to create a queue store; %v", err)
	}
	// TestItem{Name: "test-item", Property: "property"}
	var items []TestItem
	for i := range 5 {
		items = append(items, TestItem{
			Name:     fmt.Sprintf("test-item-%d", i),
			Property: "property",
		})
	}
	if _, err := store.PutMultiple(items); err != nil {
		t.Fatalf("failed to put multiple; %v", err)
	}

	for i := 5; i < 10; i++ {
		item := TestItem{
			Name:     fmt.Sprintf("test-item-%d", i),
			Property: "property",
		}
		if _, err := store.Put(item); err != nil {
			t.Fatalf("unable to store.Put(); %v", err)
		}
		items = append(items, item)
	}

	keys := store.List()
	if len(keys) != 6 {
		// 1 multiple + 5 single PUTs
		t.Fatalf("expected len(keys)=6, but found %d", len(keys))
	}

	var resultItems []TestItem
	for _, key := range keys {
		if key.ItemCount > 1 {
			items, err := store.GetMultiple(key)
			if err != nil {
				t.Fatalf("unable to get multiple items; %v", err)
			}
			resultItems = append(resultItems, items...)
			continue
		}
		item, err := store.Get(key)
		if err != nil {
			t.Fatalf("unable to get item; %v", err)
		}
		resultItems = append(resultItems, item)
	}

	if !reflect.DeepEqual(resultItems, items) {
		t.Fatalf("expected item list: %v; but got %v", items, resultItems)
	}

	// Delete all
	for _, key := range keys {
		if err := store.Del(key); err != nil {
			t.Fatalf("unable to Del; %v", err)
		}
	}
	// Re-list
	keys = store.List()
	if len(keys) > 0 || err != nil {
		t.Fatalf("Expected List() to return empty list and no error, got %v err: %v", keys, err)
	}
}

type damagedEntry struct {
	name string
	key  Key
	data []byte
}

func damagedEntries() []damagedEntry {
	item := []byte(`{"Name":"test-item","property":"property"}`)
	single := Key{Name: "damaged", Extension: testItemExt, ItemCount: 1}
	batch := Key{Name: "damaged", Extension: testItemExt, ItemCount: 2, Compress: true}
	return []damagedEntry{
		{name: "empty", key: single},
		{name: "whitespace", key: single, data: []byte("  \n")},
		{name: "trailing delimiter", key: single, data: slices.Concat(item, []byte("]"))},
		{name: "short batch", key: batch, data: s2.Encode(nil, item)},
		{name: "bad compression", key: batch, data: []byte{0xff}},
		{name: "truncated", key: single, data: item[:len(item)-9]},
		{name: "zero filled", key: single, data: make([]byte, len(item))},
		{name: "truncated batch", key: batch, data: s2.Encode(nil, slices.Concat(item, item[:9]))},
		{name: "zero filled batch", key: batch, data: make([]byte, len(item))},
	}
}

func TestQueueStoreQuarantinesDamagedEntry(t *testing.T) {
	for _, tc := range damagedEntries() {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, tc.key.String())
			if err := os.WriteFile(path, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			store := NewQueueStore[TestItem](dir, 1, testItemExt)
			if err := store.Open(); err != nil {
				t.Fatal(err)
			}
			if items, err := store.GetMultiple(tc.key); !errors.Is(err, errDamagedEntry) || len(items) != 0 {
				t.Errorf("read %v from a damaged entry, error %v", items, err)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Errorf("damaged file is still there: %v", err)
			}
			files, err := os.ReadDir(filepath.Join(dir, "quarantine"))
			if err != nil || len(files) != 1 {
				t.Fatalf("expected one quarantined entry: %v, %v", files, err)
			}
			got, err := os.ReadFile(filepath.Join(dir, "quarantine", files[0].Name()))
			if err != nil || !bytes.Equal(got, tc.data) {
				t.Fatalf("damaged bytes not preserved: %v", err)
			}
			store = NewQueueStore[TestItem](dir, 1, testItemExt)
			if err := store.Open(); err != nil || store.Len() != 0 {
				t.Fatalf("quarantined entry reappeared: %v, %v", store.List(), err)
			}
			if _, err := store.Put(testItem); err != nil {
				t.Errorf("damaged entry still counts against the limit: %v", err)
			}
		})
	}
}

type recordingTarget struct {
	store Store[TestItem]
	sent  []TestItem
}

func (r *recordingTarget) Name() string { return "recorder" }

func (r *recordingTarget) SendFromStore(key Key) error {
	var items []TestItem
	var err error
	if key.ItemCount == 1 {
		items = make([]TestItem, 1)
		items[0], err = r.store.Get(key)
	} else {
		items, err = r.store.GetMultiple(key)
	}
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	r.sent = append(r.sent, items...)
	return r.store.Del(key)
}

func TestStreamItemsContinuesAfterDamagedEntry(t *testing.T) {
	for _, tc := range damagedEntries() {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, tc.key.String())
			if err := os.WriteFile(path, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			oldest := time.Now().Add(-time.Hour)
			if err := os.Chtimes(path, oldest, oldest); err != nil {
				t.Fatal(err)
			}
			writer := NewQueueStore[TestItem](dir, 10, testItemExt)
			if err := writer.Open(); err != nil {
				t.Fatal(err)
			}
			if _, err := writer.Put(testItem); err != nil {
				t.Fatal(err)
			}
			if _, err := writer.PutMultiple([]TestItem{testItem, testItem}); err != nil {
				t.Fatal(err)
			}
			synctest.Test(t, func(t *testing.T) {
				store := NewQueueStore[TestItem](dir, 10, testItemExt)
				if err := store.Open(); err != nil {
					t.Fatal(err)
				}
				target := &recordingTarget{store: store}
				done := make(chan struct{})
				StreamItems(store, target, done, func(_ context.Context, err error, _ string, _ ...any) {
					t.Log(err)
				})
				time.Sleep(time.Minute)
				close(done)
				synctest.Wait()
				if want := []TestItem{testItem, testItem, testItem}; !slices.Equal(target.sent, want) {
					t.Errorf("sent %v, want %v", target.sent, want)
				}
				if left := store.Len(); left != 0 {
					t.Errorf("%d entries left in the queue", left)
				}
			})
		})
	}
}

func TestQueueStoreQuarantineFailureDoesNotBlockReplay(t *testing.T) {
	dir := t.TempDir()
	q := NewQueueStore[TestItem](dir, 10, testItemExt)
	if err := q.Open(); err != nil {
		t.Fatal(err)
	}
	bad, err := q.PutRaw([]byte("{"))
	if err != nil {
		t.Fatal(err)
	}
	good, err := q.Put(testItem)
	if err != nil {
		t.Fatal(err)
	}
	// Prevent creating the quarantine directory without relying on permissions.
	if err := os.WriteFile(filepath.Join(dir, "quarantine"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	keys := make(chan Key, 2)
	keys <- bad
	keys <- good
	close(keys)
	target := &recordingTarget{store: q}
	var logged error
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	sendItems(target, keys, ctx.Done(), func(_ context.Context, err error, _ string, _ ...any) { logged = err })
	if !errors.Is(logged, errDamagedEntry) || !slices.Equal(target.sent, []TestItem{testItem}) {
		t.Fatalf("replayed %v with error %v", target.sent, logged)
	}
	if data, err := q.GetRaw(bad); err != nil || string(data) != "{" || q.Len() != 1 {
		t.Fatalf("lost the damaged file: %q, %v, queue size %d", data, err, q.Len())
	}
}
