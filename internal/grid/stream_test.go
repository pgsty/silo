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

package grid

import (
	"context"
	"errors"
	"testing"
)

func TestStreamResultsClosedWithCause(t *testing.T) {
	for _, cause := range []error{RemoteErr("read failed"), context.Canceled, context.DeadlineExceeded} {
		t.Run(cause.Error(), func(t *testing.T) {
			// Both select cases are ready. Either must report the same failure.
			for range 64 {
				ctx, cancel := context.WithCancelCause(t.Context())
				responses := make(chan Response)
				cancel(cause)
				close(responses)
				stream := Stream{ctx: ctx, cancel: cancel, responses: responses}
				err := stream.Results(func([]byte) error {
					t.Fatal("unexpected response")
					return nil
				})
				if !errors.Is(err, cause) {
					t.Fatalf("got %v, want %v", err, cause)
				}
			}
		})
	}
}

func TestStreamResultsDrainsSuccessfulClose(t *testing.T) {
	for _, eof := range []bool{false, true} {
		ctx, cancel := context.WithCancelCause(t.Context())
		responses := make(chan Response, 1)
		responses <- Response{Msg: []byte("last")}
		close(responses)
		if eof {
			cancel(errStreamEOF)
		}
		stream := Stream{ctx: ctx, cancel: cancel, responses: responses}
		var got string
		err := stream.Results(func(b []byte) error {
			got += string(b)
			return nil
		})
		cancel(nil)
		if err != nil || got != "last" {
			t.Fatalf("EOF %v returned %q, %v", eof, got, err)
		}
	}
}
