// Copyright (c) 2026 Feng Ruohang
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
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package dsync

import (
	"context"
	"errors"
	"math/rand"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// retryTestLocker deliberately leaves unexpected methods unimplemented.
// These tests exercise the real DRWMutex retry and cleanup code without HTTP.
type retryTestLocker struct {
	NetLocker
	acquire func(context.Context, LockArgs) (bool, error)
	release func(context.Context, LockArgs) (bool, error)
	online  func() bool
}

func (l retryTestLocker) IsOnline() bool { return l.online == nil || l.online() }

func (l retryTestLocker) Lock(ctx context.Context, args LockArgs) (bool, error) {
	return l.acquire(ctx, args)
}

func (l retryTestLocker) RLock(ctx context.Context, args LockArgs) (bool, error) {
	return l.acquire(ctx, args)
}

func (l retryTestLocker) Unlock(ctx context.Context, args LockArgs) (bool, error) {
	return l.release(ctx, args)
}

func (l retryTestLocker) RUnlock(ctx context.Context, args LockArgs) (bool, error) {
	return l.release(ctx, args)
}

func (l retryTestLocker) String() string { return "retry-test-locker" }

func newRetryTestMutex(lockers []NetLocker) *DRWMutex {
	dm := NewDRWMutex(&Dsync{
		GetLockers: func() ([]NetLocker, string) { return lockers, "retry-test-owner" },
		Timeouts:   DefaultTimeouts,
	}, "retry-test-resource")
	dm.rng = rand.New(&lockedRandSource{src: rand.NewSource(1)})
	return dm
}

func retryTestAcquire(ctx context.Context, dm *DRWMutex, read bool, opts Options) bool {
	if read {
		return dm.GetRLock(ctx, nil, "retry-test-uid", "retry-test", opts)
	}
	return dm.GetLock(ctx, nil, "retry-test-uid", "retry-test", opts)
}

func TestDRWMutexRetryCancellation(t *testing.T) {
	for _, read := range []bool{false, true} {
		for _, opts := range []Options{
			{Timeout: time.Hour},
			{Timeout: time.Hour, RetryInterval: time.Hour},
		} {
			synctest.Test(t, func(t *testing.T) {
				var calls atomic.Int64
				lockers := make([]NetLocker, 4)
				for i := range lockers {
					lockers[i] = retryTestLocker{acquire: func(context.Context, LockArgs) (bool, error) {
						calls.Add(1)
						return false, nil
					}}
				}
				dm := newRetryTestMutex(lockers)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan bool, 1)
				go func() {
					done <- retryTestAcquire(ctx, dm, read, opts)
				}()
				synctest.Wait()
				if got := calls.Load(); got != 4 {
					t.Fatalf("first attempt made %d RPCs, want 4", got)
				}
				cancel()
				synctest.Wait()
				select {
				case locked := <-done:
					if locked {
						t.Fatal("canceled waiter acquired lock")
					}
				default:
					t.Errorf("read=%v opts=%+v: cancellation did not interrupt retry wait", read, opts)
					<-done
				}
				time.Sleep(time.Second)
				synctest.Wait()
				if got := calls.Load(); got != 4 {
					t.Fatalf("canceled waiter issued a new RPC attempt: %d calls", got)
				}
			})
		}
	}
}

func TestDRWMutexRetryDeadline(t *testing.T) {
	for _, interval := range []time.Duration{0, time.Hour} {
		synctest.Test(t, func(t *testing.T) {
			locker := retryTestLocker{acquire: func(context.Context, LockArgs) (bool, error) {
				return false, nil
			}}
			dm := newRetryTestMutex([]NetLocker{locker})
			start := time.Now()
			if retryTestAcquire(t.Context(), dm, false, Options{Timeout: 10 * time.Millisecond, RetryInterval: interval}) {
				t.Fatal("unavailable lock was acquired")
			}
			if elapsed := time.Since(start); elapsed != 10*time.Millisecond {
				t.Fatalf("retry wait overran deadline: %v", elapsed)
			}
		})
	}
}

// A deadline is visible to callers even while its timer is still waiting
// to run and close Done.
type delayedDeadlineContext struct {
	context.Context
	deadline time.Time
}

func (c delayedDeadlineContext) Deadline() (time.Time, bool) { return c.deadline, true }

func TestDRWMutexDeadlineAtQuorumLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const grace = 3 * time.Second
		start := time.Now()
		parent, cancel := context.WithTimeout(t.Context(), grace+time.Millisecond)
		defer cancel()
		ctx := delayedDeadlineContext{Context: parent, deadline: start.Add(grace)}
		dm := newRetryTestMutex([]NetLocker{nil, nil})
		err := dm.Acquire(ctx, nil, id, source, true, Options{
			Timeout: time.Minute, RetryInterval: time.Hour, QuorumLossGrace: grace,
		})
		if err != context.DeadlineExceeded || time.Since(start) != grace {
			t.Fatalf("acquire: %v after %v, want deadline at %v", err, time.Since(start), grace)
		}
	})
}

func TestDRWMutexDisconnectedQuorum(t *testing.T) {
	const grace, timeout = 3 * time.Second, time.Minute
	rpcErr := errors.New("locker RPC failed")
	for _, tc := range []struct {
		name           string
		voters, online int
		read, grant    bool
		onlineErr      error
		wantErr        error
		wantWait       time.Duration
	}{
		{"both offline, read", 2, 0, true, false, nil, ErrLockQuorum, grace},
		{"half grants read", 2, 1, true, true, nil, nil, 0},
		{"half cannot grant write", 2, 1, false, true, nil, ErrLockQuorum, grace},
		{"half connected but contended", 4, 2, true, false, nil, context.DeadlineExceeded, timeout},
		{"minority and contention", 4, 2, false, false, nil, ErrLockQuorum, grace},
		{"odd read needs majority", 3, 1, true, true, nil, ErrLockQuorum, grace},
		{"odd write majority", 3, 2, false, true, nil, nil, 0},
		{"connected RPC errors", 3, 2, false, false, rpcErr, context.DeadlineExceeded, timeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var grants, releases atomic.Int64
				lockers := make([]NetLocker, tc.voters)
				for i := range lockers {
					online := i < tc.online
					lockers[i] = retryTestLocker{
						online: func() bool { return online },
						acquire: func(context.Context, LockArgs) (bool, error) {
							if !online {
								return false, rpcErr
							}
							if tc.grant {
								grants.Add(1)
							}
							return tc.grant, tc.onlineErr
						},
						release: func(context.Context, LockArgs) (bool, error) {
							releases.Add(1)
							return true, nil
						},
					}
				}
				dm := newRetryTestMutex(lockers)
				start := time.Now()
				err := dm.Acquire(t.Context(), nil, id, source, tc.read, Options{
					Timeout: timeout, RetryInterval: time.Hour, QuorumLossGrace: grace,
				})
				if err != tc.wantErr || time.Since(start) != tc.wantWait {
					t.Fatalf("acquire: %v after %v, want %v after %v", err, time.Since(start), tc.wantErr, tc.wantWait)
				}
				if err == nil {
					if tc.read {
						dm.RUnlock(t.Context())
					} else {
						dm.Unlock(t.Context())
					}
				}
				synctest.Wait()
				if grants.Load() != releases.Load() {
					t.Fatalf("%d grants, %d releases", grants.Load(), releases.Load())
				}
			})
		})
	}
}

func TestDRWMutexReconnectDuringContention(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		// Two disjoint outages of 2s each, with ordinary contention in between.
		online := func() bool {
			elapsed := time.Since(start)
			return elapsed >= 2*time.Second && elapsed < 4*time.Second || elapsed >= 6*time.Second
		}
		connected := retryTestLocker{
			acquire: func(context.Context, LockArgs) (bool, error) {
				return time.Since(start) >= 7*time.Second, nil
			},
			release: func(context.Context, LockArgs) (bool, error) { return true, nil },
		}
		// Re-read the handle for the same voter on each attempt.
		dm := NewDRWMutex(&Dsync{Timeouts: DefaultTimeouts, GetLockers: func() ([]NetLocker, string) {
			if online() {
				return []NetLocker{connected}, "owner"
			}
			return []NetLocker{nil}, "owner"
		}}, "resource")
		err := dm.Acquire(t.Context(), nil, id, source, false, Options{
			Timeout: time.Minute, RetryInterval: time.Second, QuorumLossGrace: 3 * time.Second,
		})
		if err != nil || time.Since(start) != 7*time.Second {
			t.Fatalf("acquire after reconnect: %v at %v", err, time.Since(start))
		}
		dm.Unlock(t.Context())
	})
}

func TestDRWMutexCanceledPartialAndLateGrants(t *testing.T) {
	for _, read := range []bool{false, true} {
		for _, slowRelease := range []bool{false, true} {
			synctest.Test(t, func(t *testing.T) {
				lateGrant := make(chan struct{})
				releaseGate := make(chan struct{})
				if !slowRelease {
					close(releaseGate)
				}
				var calls, releases atomic.Int64
				var held [4]atomic.Bool
				lockers := make([]NetLocker, len(held))
				for i := range lockers {
					lockers[i] = retryTestLocker{
						acquire: func(ctx context.Context, _ LockArgs) (bool, error) {
							calls.Add(1)
							if i > 0 {
								<-lateGrant
							}
							if ctx.Err() != nil {
								t.Error("NetLocker acquisition unexpectedly inherits caller cancellation")
							}
							held[i].Store(true)
							return true, nil
						},
						release: func(context.Context, LockArgs) (bool, error) {
							if i == 0 {
								<-releaseGate
							}
							held[i].Store(false)
							releases.Add(1)
							return true, nil
						},
					}
				}
				dm := newRetryTestMutex(lockers)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan bool, 1)
				go func() { done <- retryTestAcquire(ctx, dm, read, Options{Timeout: time.Hour}) }()
				synctest.Wait()
				if !held[0].Load() || calls.Load() != 4 {
					t.Fatal("partial acquisition was not established")
				}
				cancel()
				synctest.Wait()
				if slowRelease {
					// Cancellation of retry sleep is not a whole-call bound:
					// synchronous cleanup of a partial grant can still block.
					select {
					case <-done:
						t.Fatal("acquisition returned before partial-grant cleanup completed")
					default:
					}
					close(releaseGate)
					synctest.Wait()
				}
				select {
				case locked := <-done:
					if locked {
						t.Fatal("canceled partial acquisition returned success")
					}
				default:
					t.Error("acquisition did not return after partial-grant cleanup")
					<-done
				}
				if held[0].Load() || releases.Load() != 1 {
					t.Fatal("partial grant was not released")
				}
				close(lateGrant)
				synctest.Wait()
				for i := range held {
					if held[i].Load() {
						t.Errorf("late grant on node %d was not released", i)
					}
				}
				if calls.Load() != 4 || releases.Load() != 4 {
					t.Fatalf("calls=%d releases=%d, want 4/4", calls.Load(), releases.Load())
				}
			})
		}
	}
}
