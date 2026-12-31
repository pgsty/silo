// Copyright (c) 2026 Feng Ruohang
//
// This file is part of Silo Object Storage.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <http://www.gnu.org/licenses/>.

package target

import (
	"errors"
	"testing"

	"github.com/gomodule/redigo/redis"
	"github.com/minio/minio/internal/event"
	"github.com/minio/minio/internal/store"
)

func TestBlankFormatDoesNotAcknowledge(t *testing.T) {
	for _, target := range []interface {
		event.Target
		send(event.Event) error
	}{&MySQLTarget{}, &PostgreSQLTarget{}, &RedisTarget{}, &ElasticsearchTarget{}} {
		if err := target.Save(event.Event{}); err != errInvalidFormat {
			t.Errorf("%T.Save: got %v, want format error", target, err)
		}
		if err := target.SendFromStore(store.Key{}); err != errInvalidFormat {
			t.Errorf("%T.SendFromStore: got %v, want format error", target, err)
		}
		if err := target.send(event.Event{}); err != errInvalidFormat {
			t.Errorf("%T.send: got %v, want format error", target, err)
		}
	}
}

func TestRedisSendPropagatesWriteError(t *testing.T) {
	unavailable := errors.New("redis unavailable")
	pool := &redis.Pool{Dial: func() (redis.Conn, error) { return nil, unavailable }}
	defer pool.Close()

	for _, format := range []string{event.AccessFormat, event.NamespaceFormat} {
		target := RedisTarget{args: RedisArgs{Format: format}, pool: pool}
		if err := target.send(event.Event{EventName: event.ObjectCreatedPut}); err != unavailable {
			t.Errorf("format %q: got %v, want %v", format, err, unavailable)
		}
	}
}
