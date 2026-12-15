// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"

	"github.com/tinylib/msgp/msgp"
)

// A canceled storage RPC can outlive the namespace lock. Exclude only other
// writers of the same physical object (and removal of its stage) until the
// actual disk worker returns. A blocked device must not block unrelated keys.
// Claim both paths atomically so opposite moves cannot deadlock.
type driveMutations struct {
	mu   sync.Mutex
	busy map[string]chan struct{}
}

func (m *driveMutations) acquire(ctx context.Context, path, stage string) (func(), error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		m.mu.Lock()
		wait := m.busy[path]
		if wait == nil && stage != "" {
			wait = m.busy[stage]
		}
		if wait == nil {
			if m.busy == nil {
				m.busy = make(map[string]chan struct{})
			}
			done := make(chan struct{})
			m.busy[path] = done
			if stage != "" {
				m.busy[stage] = done
			}
			m.mu.Unlock()
			return func() {
				m.mu.Lock()
				delete(m.busy, path)
				delete(m.busy, stage)
				m.mu.Unlock()
				close(done)
			}, nil
		}
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-wait:
		}
	}
}

// A distributed lease can expire after dispatch, even before its owner
// notices a lost refresh. Match the manifest seen on this particular disk
// under the lease. ReadXL(false) omits inline bytes, as does this digest.
// Hash absence too, since an empty condition means a legacy request.
func manifestDigest(buf []byte) []byte {
	if payload, major, minor, err := checkXL2V1(buf); err == nil && major == 1 && minor >= 1 {
		if meta, _, err := msgp.ReadBytesZC(payload); err == nil {
			buf = meta
		}
	}
	sum := sha256.Sum256(buf)
	return sum[:]
}

func manifestMatch(buf []byte) string {
	return hex.EncodeToString(manifestDigest(buf))
}

// Wait for an earlier publication before using a manifest as a precondition.
// No guard is retained for I/O: a change after the read fails the digest check.
func (m *driveMutations) wait(ctx context.Context, key string) error {
	m.mu.Lock()
	wait := m.busy[key]
	m.mu.Unlock()
	if wait != nil {
		select {
		case <-wait:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// A single-request grid handler cannot be stopped by a client disconnect.
// Allow a short drain to collect commit receipts, bounded by both the request
// deadline and the drive timeout. A lost response remains ambiguous.
const mutationDrain = time.Second

func mutationRPCContext(parent context.Context) (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(globalDriveConfig.GetMaxTimeout())
	if d, ok := parent.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	ctx, cancel := context.WithDeadline(context.WithoutCancel(parent), deadline)
	stop := context.AfterFunc(parent, func() {
		if parent.Err() == context.Canceled {
			time.AfterFunc(mutationDrain, cancel)
		}
	})
	return ctx, func() {
		stop()
		cancel()
	}
}
