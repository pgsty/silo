// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package ringbuffer

import (
	"errors"
	"io"
	"testing"
	"testing/synctest"
)

// Run wake only after the operation is blocked, then check that it resumed
// without relying on the scheduler or a wall-clock timeout.
func blockedCall(t *testing.T, rb *RingBuffer, op func(*RingBuffer) error, wake func()) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- op(rb) }()
	synctest.Wait()
	select {
	case err := <-done:
		t.Fatalf("operation returned early with %v", err)
	default:
	}
	wake()
	synctest.Wait()
	select {
	case err := <-done:
		return err
	default:
		rb.CloseWithError(errors.New("test cleanup"))
		t.Fatal("operation still blocked")
		return nil
	}
}

func TestRingBufferBlockedOperations(t *testing.T) {
	for _, tc := range []struct {
		name   string
		full   bool
		writes bool
		op     func(*RingBuffer) error
	}{
		{"read", false, false, func(r *RingBuffer) error { _, err := r.Read(make([]byte, 1)); return err }},
		{"readByte", false, false, func(r *RingBuffer) error { _, err := r.ReadByte(); return err }},
		{"flush", true, false, (*RingBuffer).Flush},
		{"write", true, true, func(r *RingBuffer) error { _, err := r.Write([]byte{'b'}); return err }},
		{"writeByte", true, true, func(r *RingBuffer) error { return r.WriteByte('b') }},
	} {
		setup := func(t *testing.T) *RingBuffer {
			t.Helper()
			rb := New(1).SetBlocking(true)
			if tc.full {
				if err := rb.WriteByte('a'); err != nil {
					t.Fatal(err)
				}
			}
			return rb
		}
		t.Run(tc.name+"/reset", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rb := setup(t)
				if err := blockedCall(t, rb, tc.op, rb.Reset); err == nil {
					t.Fatal("operation survived reset")
				}
				if !rb.IsEmpty() {
					t.Fatal("data carried across reset")
				}
				if err := rb.TryWriteByte('c'); err != nil {
					t.Fatal(err)
				}
				if b, err := rb.ReadByte(); b != 'c' || err != nil {
					t.Fatalf("read after reset returned %q, %v", b, err)
				}
			})
		})
		if !tc.full {
			continue
		}
		t.Run(tc.name+"/readByte", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rb := setup(t)
				err := blockedCall(t, rb, tc.op, func() {
					if b, err := rb.ReadByte(); err != nil || b != 'a' {
						t.Fatalf("first read returned %q, %v", b, err)
					}
				})
				if err != nil {
					t.Fatal(err)
				}
				rb.CloseWriter()
				if tc.writes {
					if b, err := rb.ReadByte(); err != nil || b != 'b' {
						t.Fatalf("last read returned %q, %v", b, err)
					}
				}
				if _, err := rb.ReadByte(); err != io.EOF {
					t.Fatalf("expected EOF, got %v", err)
				}
			})
		})
		if tc.writes {
			t.Run(tc.name+"/closeWriter", func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					rb := setup(t)
					if err := blockedCall(t, rb, tc.op, rb.CloseWriter); err != ErrWriteOnClosed {
						t.Fatalf("write after close returned %v", err)
					}
				})
			})
		}
	}
}

func TestRingBufferPartialWriteOnClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rb := New(1).SetBlocking(true)
		var n int
		err := blockedCall(t, rb, func(r *RingBuffer) error {
			var err error
			n, err = r.Write([]byte("ab"))
			return err
		}, rb.CloseWriter)
		if n != 1 || err != ErrWriteOnClosed {
			t.Fatalf("partial write returned %d, %v", n, err)
		}
		if data, err := io.ReadAll(rb); err != nil || string(data) != "a" {
			t.Fatalf("read after close returned %q, %v", data, err)
		}
	})
}
