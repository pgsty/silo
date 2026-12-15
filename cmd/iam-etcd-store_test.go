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

package cmd

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"go.etcd.io/etcd/api/v3/mvccpb"
	etcd "go.etcd.io/etcd/client/v3"
)

func TestExtractPrefixAndSuffix(t *testing.T) {
	specs := []struct {
		path, prefix, suffix string
		expected             string
	}{
		{"config/iam/groups/foo.json", "config/iam/groups/", ".json", "foo"},
		{"config/iam/groups/./foo.json", "config/iam/groups/", ".json", "foo"},
		{"config/iam/groups/foo/config.json", "config/iam/groups/", "/config.json", "foo"},
		{"config/iam/groups/foo/config.json", "config/iam/groups/", "config.json", "foo"},
	}
	for i, test := range specs {
		result := extractPathPrefixAndSuffix(test.path, test.prefix, test.suffix)
		if result != test.expected {
			t.Errorf("unexpected result on test[%v]: expected[%s] but had [%s]", i, test.expected, result)
		}
	}
}

type iamTestWatcher struct {
	etcd.Watcher
	responses chan etcd.WatchResponse
}

func (w iamTestWatcher) Watch(context.Context, string, ...etcd.OpOption) etcd.WatchChan {
	return w.responses
}

func TestIAMEtcdWatchShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		responses := make(chan etcd.WatchResponse)
		store := newIAMEtcdStore(&etcd.Client{Watcher: iamTestWatcher{responses: responses}}, MinIOUsersSysType)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		events := store.watch(ctx, iamConfigPrefix)
		key := iamConfigPrefix + "test"
		kv := &mvccpb.KeyValue{Key: []byte(key)}
		responses <- etcd.WatchResponse{Events: []*etcd.Event{
			{Type: etcd.EventTypePut, Kv: kv},
			{Type: etcd.EventTypeDelete, Kv: kv},
			{Type: etcd.EventTypePut, Kv: kv},
		}}
		for _, created := range []bool{true, false} {
			if got, ok := <-events; !ok || got.keyPath != key || got.isCreated != created {
				t.Fatalf("event = %+v, open = %v, want key %q, created = %v", got, ok, key, created)
			}
		}

		// The last send has no consumer. Shutdown must still close the stream.
		synctest.Wait()
		cancel()
		synctest.Wait()
		select {
		case _, ok := <-events:
			if ok {
				t.Fatal("watch delivered a pending event after shutdown")
			}
		default:
			t.Fatal("watch remained open after cancellation")
		}
	})
}

func TestIAMEtcdWatchCancelDuringReconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		responses := make(chan etcd.WatchResponse)
		store := newIAMEtcdStore(&etcd.Client{Watcher: iamTestWatcher{responses: responses}}, MinIOUsersSysType)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		events := store.watch(ctx, iamConfigPrefix)
		close(responses)
		synctest.Wait()
		start := time.Now()
		cancel()
		if _, ok := <-events; ok || !time.Now().Equal(start) {
			t.Fatal("cancellation must interrupt the watch retry delay")
		}
	})
}
