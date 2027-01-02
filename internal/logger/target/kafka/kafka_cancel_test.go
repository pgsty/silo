// Copyright (c) 2027 Dwin Gharibi
//
// This file is part of Silo Object Storage stack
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

package kafka

import (
	"context"
	"testing"
	"time"

	"github.com/IBM/sarama"
	xnet "github.com/pgsty/silo-pkg/v3/net"
)

func newTargetToCancel(t *testing.T, queueDir string, produce sarama.MockResponse) (*sarama.MockBroker, *Target) {
	t.Helper()
	broker := sarama.NewMockBroker(t, 1)
	t.Cleanup(broker.Close)
	broker.SetHandlerByMap(map[string]sarama.MockResponse{
		"ApiVersionsRequest": sarama.NewMockApiVersionsResponse(t).SetApiKeys([]sarama.ApiVersionsResponseKey{
			{ApiKey: 0, MinVersion: 0, MaxVersion: 8},
			{ApiKey: 3, MinVersion: 0, MaxVersion: 11},
			{ApiKey: 18, MinVersion: 0, MaxVersion: 3},
		}),
		"MetadataRequest": sarama.NewMockMetadataResponse(t).SetBroker(broker.Addr(), broker.BrokerID()).SetLeader("events", 0, broker.BrokerID()),
		"ProduceRequest":  produce,
	})
	host, err := xnet.ParseHost(broker.Addr())
	if err != nil {
		t.Fatal(err)
	}
	return broker, New(Config{
		Enabled: true, Brokers: []xnet.Host{*host}, Topic: "events", QueueSize: 1000, QueueDir: queueDir,
		LogOnce: func(context.Context, error, string, ...any) {},
	})
}

func TestCancelWithQueuedEntries(t *testing.T) {
	const queued = 1000
	for _, test := range []struct {
		name     string
		produce  sarama.MockResponse
		sendsAll bool
	}{
		{name: "broker accepts", produce: sarama.NewMockProduceResponse(t), sendsAll: true},
		{name: "broker refuses", produce: sarama.NewMockProduceResponse(t).SetError("events", 0, sarama.ErrMessageSizeTooLarge)},
	} {
		t.Run(test.name, func(t *testing.T) {
			broker, target := newTargetToCancel(t, "", test.produce)
			for range queued {
				if err := target.Send(t.Context(), "entry"); err != nil {
					t.Fatal(err)
				}
			}
			if err := target.Init(t.Context()); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(10 * time.Second)
			for target.Stats().TotalMessages < 3 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			target.Cancel()

			sent := 0
			for _, exchange := range broker.History() {
				if _, ok := exchange.Request.(*sarama.ProduceRequest); ok {
					sent++
				}
			}
			stats := target.Stats()
			if stats.TotalMessages != queued || test.sendsAll && stats.FailedMessages != 0 || !test.sendsAll && stats.FailedMessages != queued {
				t.Errorf("lost track of queued entries on shutdown: %+v", stats)
			}
			if (sent == queued) != test.sendsAll {
				t.Errorf("broker got %d of %d queued entries", sent, queued)
			}
		})
	}
}

func TestSendFromStoreAfterCancel(t *testing.T) {
	dir := t.TempDir()
	_, target := newTargetToCancel(t, dir, sarama.NewMockProduceResponse(t))
	if err := target.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	target.Cancel()
	key, err := target.store.Put("entry")
	if err != nil {
		t.Fatal(err)
	}
	if err := target.SendFromStore(key); err != nil {
		t.Error(err)
	}
	if got := target.store.Len(); got != 1 {
		t.Errorf("%d entries left in the queue, want 1", got)
	}

	// A replacement target must reopen the same file, retain it after a
	// failed delivery and delete it only after a successful replay.
	refusal := sarama.NewMockProduceResponse(t).SetError("events", 0, sarama.ErrMessageSizeTooLarge)
	for _, produce := range []sarama.MockResponse{refusal, sarama.NewMockProduceResponse(t)} {
		_, next := newTargetToCancel(t, dir, produce)
		if err := next.Init(t.Context()); err != nil {
			next.Cancel()
			t.Fatal(err)
		}
		deadline := time.Now().Add(10 * time.Second)
		for next.Stats().TotalMessages == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		next.Cancel()
		stats := next.Stats()
		want := int64(0)
		if produce == refusal {
			want = 1
		}
		if stats.TotalMessages != 1 || stats.FailedMessages != want || int64(next.store.Len()) != want {
			t.Fatalf("replay stats %+v, %d entries left, want %d", stats, next.store.Len(), want)
		}
	}
}

func TestImmediateKafkaCancel(t *testing.T) {
	broker, target := newTargetToCancel(t, "", sarama.NewMockProduceResponse(t))
	if err := target.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := target.Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := target.Send(t.Context(), "entry"); err != nil {
		t.Fatal(err)
	}
	target.Cancel()
	target.Cancel()
	if target.IsOnline(t.Context()) {
		t.Fatal("closed target still online")
	}
	if err := target.Init(t.Context()); err == nil {
		t.Fatal("restarted a closed target")
	}
	sent := 0
	for _, exchange := range broker.History() {
		if _, ok := exchange.Request.(*sarama.ProduceRequest); ok {
			sent++
		}
	}
	if sent != 1 {
		t.Fatalf("broker got %d entries, want exactly one", sent)
	}
}
