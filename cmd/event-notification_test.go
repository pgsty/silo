// Copyright (c) 2026 PGSTY
//
// This file is part of PGSTY SILO
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

package cmd

import (
	"maps"
	"testing"

	"github.com/minio/minio/internal/event"
)

func TestEventNotifierRulesSnapshot(t *testing.T) {
	notifier := &EventNotifier{bucketRulesMap: make(map[string]event.RulesMap)}
	first := event.TargetID{ID: "first", Name: "webhook"}
	second := event.TargetID{ID: "second", Name: "webhook"}
	names := []event.Name{event.ObjectCreatedPut}
	rules := event.NewRulesMap(names, "images/*", first)
	notifier.AddRulesMap("photos", rules)
	clear(rules[event.ObjectCreatedPut]["images/*"])

	// A reader can keep its snapshot while writers replace and remove rules.
	snapshot := notifier.rulesForBucket("photos")
	if !notifier.TryLock() {
		t.Fatal("rule lookup retained the notifier lock")
	}
	notifier.Unlock()
	notifier.AddRulesMap("photos", event.NewRulesMap(names, "images/*", second))
	current := notifier.rulesForBucket("photos")
	notifier.RemoveNotification("photos")

	if got := snapshot.Match(event.ObjectCreatedPut, "images/a.jpg"); !maps.Equal(got, event.NewTargetIDSet(first)) {
		t.Errorf("original targets = %v, want %v", got, first)
	}
	if got := current.Match(event.ObjectCreatedPut, "images/a.jpg"); !maps.Equal(got, event.NewTargetIDSet(second)) {
		t.Errorf("replacement targets = %v, want %v", got, second)
	}
	if notifier.rulesForBucket("photos") != nil {
		t.Error("removed bucket still has rules")
	}
}

func TestEventNotifierSend(t *testing.T) {
	notifier := NewEventNotifier(t.Context())
	target := event.TargetID{ID: "images", Name: "webhook"}
	notifier.AddRulesMap("photos", event.NewRulesMap([]event.Name{event.ObjectCreatedPut}, "*.jpg", target))
	send := func(bucket, object string, wantTotal int64) {
		t.Helper()
		notifier.Send(eventArgs{BucketName: bucket, EventName: event.ObjectCreatedPut, Object: ObjectInfo{Name: object}})
		// Without workers, a matching event is either queued or sent synchronously.
		stats := notifier.targetList.Stats()
		if got := stats.CurrentQueuedCalls + stats.TotalEvents; got != wantTotal {
			t.Fatalf("after %s/%s, got %d events, want %d", bucket, object, got, wantTotal)
		}
	}

	send("archive", "a.jpg", 0)
	send("photos", "a.png", 0)
	send("photos", "a.jpg", 1)
	notifier.AddRulesMap("photos", nil)
	send("photos", "a.jpg", 1)
}
