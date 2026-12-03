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

package cmd

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/minio/minio/internal/grid"
)

func TestStorageRESTClientCheckPartsCompletion(t *testing.T) {
	for _, tc := range []struct {
		name       string
		reply      []int
		disconnect bool
		remoteErr  error
		wantErr    error
	}{
		{name: "one-response", reply: []int{checkPartSuccess, checkPartFileNotFound}},
		{name: "zero-parts", reply: []int{}},
		{name: "empty-completion", wantErr: errDiskNotFound},
		{name: "disconnect", disconnect: true, wantErr: errDiskNotFound},
		{name: "storage-error", remoteErr: errFileCorrupt, wantErr: errFileCorrupt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, err := grid.SetupTestGrid(2)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(g.Cleanup)
			const route = "/disk"
			handled := make(chan error, 1)
			handle := func(_ context.Context, _ *CheckPartsHandlerParams, _ <-chan grid.NoPayload, out chan<- *CheckPartsResp) *grid.RemoteErr {
				var closeErr error
				if tc.reply != nil {
					out <- &CheckPartsResp{Results: slices.Clone(tc.reply)}
				}
				if tc.disconnect {
					closeErr = g.ClosePeerConnection(1, 0)
				}
				handled <- closeErr
				return grid.NewRemoteErr(tc.remoteErr)
			}
			for _, mgr := range g.Managers {
				if err := storageCheckPartsRPC.Register(mgr, handle, route); err != nil {
					t.Fatal(err)
				}
			}
			client := &storageRESTClient{gridConn: g.Managers[0].Connection(g.Hosts[1]).Subroute(route)}
			client.SetDiskID("synthetic")
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			fi := FileInfo{Parts: []ObjectPartInfo{{Number: 1}, {Number: 2}}}
			if tc.reply != nil && len(tc.reply) == 0 {
				fi.Parts = nil
			}
			resp, err := client.CheckParts(ctx, "bucket", "object", fi)
			select {
			case closeErr := <-handled:
				if closeErr != nil {
					t.Fatalf("closing peer connection: %v", closeErr)
				}
			case <-ctx.Done():
				t.Fatalf("peer did not complete the handler: %v", ctx.Err())
			}
			if ctx.Err() != nil {
				t.Fatalf("caller context ended: %v", ctx.Err())
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("CheckParts returned %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				if resp != nil {
					t.Fatalf("unexpected response on error: %+v", resp)
				}
				return
			}
			if resp == nil || !slices.Equal(resp.Results, tc.reply) {
				t.Fatalf("got %+v, want part results %v", resp, tc.reply)
			}
		})
	}
}
