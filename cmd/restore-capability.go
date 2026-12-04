// Copyright (c) 2026 Feng Ruohang
//
// This file is part of Silo Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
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
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/minio/minio/internal/grid"
)

// Native restore runs only while every cluster peer positively reports
// nativeRestoreCapability on an uninterrupted connection, preventing older
// servers during a rolling upgrade from running incompatible restores.
const (
	nativeRestoreCapability   = "2"
	peerRESTRestoreCapability = "restore"
	restoreCapabilityTTL      = 10 * time.Second
	restoreCapabilityTimeout  = 5 * time.Second
)

var (
	errNativeRestoreUnavailable     = errors.New("native restore is unavailable")
	errNativeRestoreUnsupported     = fmt.Errorf("%w during a rolling upgrade: not every server of the cluster supports it yet", errNativeRestoreUnavailable)
	errNativeRestorePeerUnreachable = fmt.Errorf("%w: a server of the cluster is not reachable", errNativeRestoreUnavailable)
)

type nativeRestoreUnreachableError struct{ server string }

func (e nativeRestoreUnreachableError) Error() string {
	server := "a server of the cluster"
	if e.server != "" {
		server = "server " + e.server
	}
	return fmt.Sprintf("native restore is unavailable: %s is not reachable, so it cannot be shown to have stopped an older restore", server)
}

func (nativeRestoreUnreachableError) Unwrap() error { return errNativeRestorePeerUnreachable }

func restoreCapabilityHandler(*grid.MSS) (*grid.MSS, *grid.RemoteErr) {
	return grid.NewMSSWith(map[string]string{peerRESTRestoreCapability: nativeRestoreCapability}), nil
}

type restoreCapabilityPeer interface {
	restoreServer() string
	restoreConnection() (key string, ok bool)
	restoreCapability(ctx context.Context) (string, error)
}

type restorePeerClient struct{ *peerRESTClient }

func (c restorePeerClient) restoreServer() string {
	if c.peerRESTClient == nil || c.host == nil {
		return ""
	}
	return c.host.String()
}

func (c restorePeerClient) restoreConnection() (string, bool) {
	if c.peerRESTClient == nil || c.gridConn == nil {
		return "", false
	}
	conn := c.gridConn()
	if conn == nil {
		return "", false
	}
	st := conn.Stats()
	if st.Connected == 0 {
		return "", false
	}
	return fmt.Sprintf("%d/%d", st.LastConnectTime.UnixNano(), st.ReconnectCount), true
}

func (c restorePeerClient) restoreCapability(ctx context.Context) (string, error) {
	conn := c.gridConn()
	if conn == nil {
		return "", errPeerOffline
	}
	resp, err := restoreCapabilityRPC.Call(ctx, conn, grid.NewMSS())
	if err != nil {
		return "", err
	}
	return resp.Get(peerRESTRestoreCapability), nil
}

// restoreCapabilityGate caches a positive cluster capability check for
// restoreCapabilityTTL while all peer connection keys remain unchanged.
type restoreCapabilityGate struct {
	peers func() []restoreCapabilityPeer

	once    sync.Once
	turn    chan struct{}
	checked time.Time
	keys    []string
}

var globalRestoreCapability = &restoreCapabilityGate{peers: notificationRestorePeers}

func notificationRestorePeers() []restoreCapabilityPeer {
	if globalNotificationSys == nil {
		return nil
	}
	peers := make([]restoreCapabilityPeer, 0, len(globalNotificationSys.peerClients))
	for _, client := range globalNotificationSys.peerClients {
		peers = append(peers, restorePeerClient{client})
	}
	return peers
}

func nativeRestoreAvailable(ctx context.Context) error {
	return globalRestoreCapability.check(ctx)
}

func (g *restoreCapabilityGate) check(ctx context.Context) error {
	g.once.Do(func() { g.turn = make(chan struct{}, 1) })
	ctx, cancel := context.WithTimeout(ctx, restoreCapabilityTimeout)
	defer cancel()
	ended := func() error { return fmt.Errorf("%w: %w", errNativeRestoreUnavailable, ctx.Err()) }
	select {
	case g.turn <- struct{}{}:
	case <-ctx.Done():
		return ended()
	}
	defer func() { <-g.turn }()

	peers := g.peers()
	connections := func() ([]string, error) {
		keys := make([]string, len(peers))
		for i, p := range peers {
			key, ok := p.restoreConnection()
			if !ok {
				return nil, nativeRestoreUnreachableError{server: p.restoreServer()}
			}
			keys[i] = key
		}
		return keys, nil
	}
	keys, err := connections()
	if err != nil {
		g.checked, g.keys = time.Time{}, nil
		return err
	}
	if ctx.Err() != nil {
		return ended()
	}
	if !g.checked.IsZero() && time.Since(g.checked) < restoreCapabilityTTL && slices.Equal(keys, g.keys) {
		return nil
	}
	g.checked, g.keys = time.Time{}, nil
	answers := make([]bool, len(peers))
	var wg sync.WaitGroup
	for i, p := range peers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			version, err := p.restoreCapability(ctx)
			answers[i] = err == nil && version == nativeRestoreCapability
		}()
	}
	wg.Wait()
	after, err := connections()
	switch {
	case err != nil:
		return err
	case ctx.Err() != nil:
		return ended()
	case !slices.Equal(keys, after), slices.Contains(answers, false):
		return errNativeRestoreUnsupported
	}
	g.checked, g.keys = time.Now(), keys
	return nil
}
