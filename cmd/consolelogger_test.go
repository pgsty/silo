// Copyright (c) 2027 Dwin Gharibi
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"io"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/madmin-go/v3/logger/log"
)

func TestConsoleLoggerNodeName(t *testing.T) {
	wasDist, wasName := globalIsDistErasure, globalLocalNodeName
	t.Cleanup(func() { globalIsDistErasure, globalLocalNodeName = wasDist, wasName })

	sys := NewConsoleLogger(t.Context(), io.Discard)
	live := make(chan log.Info, 1)
	if err := sys.pubsub.Subscribe(madmin.LogMaskAll, live, t.Context().Done(), nil); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		message, local, want string
		dist                 bool
	}{
		{message: "single", local: "127.0.0.1:9000"},
		{message: "host", local: "node1.example.com:9000", want: "node1.example.com", dist: true},
		{message: "ipv6", local: "[2001:db8::1]:9000", want: "2001:db8::1", dist: true},
	} {
		t.Run(tc.message, func(t *testing.T) {
			globalIsDistErasure, globalLocalNodeName = tc.dist, tc.local
			if err := sys.Send(t.Context(), log.Entry{Level: madmin.LogKindEvent, Time: time.Now(), Message: tc.message}); err != nil {
				t.Fatal(err)
			}
			buffered := make(chan log.Info, 1)
			if err := sys.Subscribe(buffered, t.Context().Done(), tc.want, 1, madmin.LogMaskAll, nil); err != nil {
				t.Fatal(err)
			}
			for source, ch := range map[string]chan log.Info{"live": live, "buffered": buffered} {
				select {
				case got := <-ch:
					if got.Message != tc.message || got.NodeName != tc.want {
						t.Errorf("%s entry %q of node %q, want %q of node %q", source, got.Message, got.NodeName, tc.message, tc.want)
					}
				default:
					t.Errorf("no %s entry for node %q", source, tc.want)
				}
			}
		})
	}
}
