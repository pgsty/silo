// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"testing"

	"github.com/minio/madmin-go/v3"
)

type bucketHealPeer struct {
	localPeerS3Client
	infoErr error
	got     madmin.HealOpts
}

func (p *bucketHealPeer) GetBucketInfo(context.Context, string, BucketOptions) (BucketInfo, error) {
	return BucketInfo{}, p.infoErr
}

func (p *bucketHealPeer) HealBucket(_ context.Context, _ string, opts madmin.HealOpts) (madmin.HealResultItem, error) {
	p.got = opts
	return madmin.HealResultItem{}, nil
}

func TestPeerHealBucketOptions(t *testing.T) {
	for _, tc := range []struct {
		name     string
		poolErrs []error
		opts     madmin.HealOpts
		want     madmin.HealOpts
	}{
		{
			name:     "explicit recreate takes precedence",
			poolErrs: []error{nil, errVolumeNotFound},
			opts:     madmin.HealOpts{Recreate: true, Remove: true},
			want:     madmin.HealOpts{Recreate: true},
		},
		{
			name:     "explicit recreate overrides missing pools",
			poolErrs: []error{errVolumeNotFound, errVolumeNotFound},
			opts:     madmin.HealOpts{Recreate: true, DryRun: true},
			want:     madmin.HealOpts{Recreate: true, DryRun: true},
		},
		{
			name:     "automatically repair a missing pool",
			poolErrs: []error{errVolumeNotFound, nil},
			opts:     madmin.HealOpts{Remove: true},
			want:     madmin.HealOpts{Recreate: true},
		},
		{
			name:     "automatically remove when all pools report missing",
			poolErrs: []error{errVolumeNotFound, errVolumeNotFound},
			want:     madmin.HealOpts{Remove: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peers := make([]bucketHealPeer, len(tc.poolErrs))
			sys := S3PeerSys{poolsCount: len(peers)}
			for i, err := range tc.poolErrs {
				peers[i].SetPools([]int{i})
				peers[i].infoErr = err
				sys.peerClients = append(sys.peerClients, &peers[i])
			}
			if _, err := sys.HealBucket(t.Context(), "heal-options", tc.opts); err != nil {
				t.Fatal(err)
			}
			for i, peer := range peers {
				if peer.got != tc.want {
					t.Errorf("peer %d got %+v, want %+v", i, peer.got, tc.want)
				}
			}
		})
	}
}
