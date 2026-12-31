// Copyright (c) 2015-2026 MinIO, Inc.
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

package target

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io"
	"slices"
	"testing"

	"github.com/gomodule/redigo/redis"
	"github.com/minio/minio/internal/event"
)

type namespaceRecorder struct {
	esClient
	redis.Conn
	calls []string
}

func (r *namespaceRecorder) isAtleastV7() bool { return false }

func (r *namespaceRecorder) removeEntry(_ context.Context, _, key string) error {
	r.calls = append(r.calls, "remove "+key)
	return nil
}

func (r *namespaceRecorder) updateEntry(_ context.Context, _, key string, _ event.Event) error {
	r.calls = append(r.calls, "update "+key)
	return nil
}

func (r *namespaceRecorder) Do(command string, args ...any) (any, error) {
	switch command {
	case "HDEL":
		r.calls = append(r.calls, fmt.Sprintf("remove %v", args[1]))
	case "HSET":
		r.calls = append(r.calls, fmt.Sprintf("update %v", args[1]))
	}
	return nil, nil
}

func (r *namespaceRecorder) Err() error   { return nil }
func (r *namespaceRecorder) Close() error { return nil }

func (r *namespaceRecorder) Connect(context.Context) (driver.Conn, error) {
	return namespaceSQLConn{r}, nil
}

func (r *namespaceRecorder) Driver() driver.Driver { return nil }

type namespaceSQLConn struct{ *namespaceRecorder }

func (c namespaceSQLConn) Prepare(query string) (driver.Stmt, error) {
	return namespaceSQLStmt{c.namespaceRecorder, query}, nil
}

func (c namespaceSQLConn) Begin() (driver.Tx, error) { return nil, driver.ErrSkip }

type namespaceSQLStmt struct {
	recorder *namespaceRecorder
	query    string
}

func (s namespaceSQLStmt) Close() error  { return nil }
func (s namespaceSQLStmt) NumInput() int { return -1 }

func (s namespaceSQLStmt) Exec(args []driver.Value) (driver.Result, error) {
	s.recorder.calls = append(s.recorder.calls, fmt.Sprintf("%s %v", s.query, args[0]))
	return driver.RowsAffected(1), nil
}

func (s namespaceSQLStmt) Query([]driver.Value) (driver.Rows, error) { return nil, io.EOF }

func TestNamespaceFormatDeleteEvents(t *testing.T) {
	const (
		remove = "remove bucket/a b.txt"
		update = "update bucket/a b.txt"
	)
	events := []struct {
		name event.Name
		want []string
	}{
		{event.ObjectCreatedPut, []string{update}},
		{event.ObjectRemovedDelete, []string{remove}},
		{event.ObjectRemovedDeleteMarkerCreated, []string{remove}},
		{event.ObjectRemovedDeleteAllVersions, []string{remove}},
		{event.ILMDelMarkerExpirationDelete, []string{remove}},
		{event.ObjectRemovedNoOP, nil},
	}

	prepare := func(t *testing.T, r *namespaceRecorder) (remove, update *sql.Stmt) {
		t.Helper()
		db := sql.OpenDB(r)
		t.Cleanup(func() { db.Close() })
		var err error
		if remove, err = db.Prepare("remove"); err != nil {
			t.Fatal(err)
		}
		if update, err = db.Prepare("update"); err != nil {
			t.Fatal(err)
		}
		return remove, update
	}

	targets := map[string]func(*testing.T, *namespaceRecorder) func(event.Event) error{
		"elasticsearch": func(_ *testing.T, r *namespaceRecorder) func(event.Event) error {
			return (&ElasticsearchTarget{args: ElasticsearchArgs{Format: event.NamespaceFormat}, client: r}).send
		},
		"redis": func(_ *testing.T, r *namespaceRecorder) func(event.Event) error {
			pool := &redis.Pool{Dial: func() (redis.Conn, error) { return r, nil }}
			return (&RedisTarget{args: RedisArgs{Format: event.NamespaceFormat, Key: "events"}, pool: pool}).send
		},
		"mysql": func(t *testing.T, r *namespaceRecorder) func(event.Event) error {
			remove, update := prepare(t, r)
			return (&MySQLTarget{args: MySQLArgs{Format: event.NamespaceFormat}, deleteStmt: remove, updateStmt: update}).send
		},
		"postgresql": func(t *testing.T, r *namespaceRecorder) func(event.Event) error {
			remove, update := prepare(t, r)
			return (&PostgreSQLTarget{args: PostgreSQLArgs{Format: event.NamespaceFormat}, deleteStmt: remove, updateStmt: update}).send
		},
	}

	for targetName, newSend := range targets {
		for _, tc := range events {
			t.Run(targetName+"/"+tc.name.String(), func(t *testing.T) {
				recorder := &namespaceRecorder{}
				eventData := event.Event{EventName: tc.name}
				eventData.S3.Bucket.Name = "bucket"
				eventData.S3.Object.Key = "a+b.txt"
				if err := newSend(t, recorder)(eventData); err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(recorder.calls, tc.want) {
					t.Errorf("got %q, want %q", recorder.calls, tc.want)
				}
			})
		}
	}
}
