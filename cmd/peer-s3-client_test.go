// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"slices"
	"testing"

	"github.com/minio/madmin-go/v3"
)

type bucketHealPeer struct {
	localPeerS3Client
	infoErr error
	got     madmin.HealOpts
	observe func(string)
}

func (p *bucketHealPeer) GetBucketInfo(context.Context, string, BucketOptions) (BucketInfo, error) {
	if p.observe != nil {
		p.observe("lookup")
	}
	return BucketInfo{}, p.infoErr
}

func (p *bucketHealPeer) HealBucket(_ context.Context, _ string, opts madmin.HealOpts) (madmin.HealResultItem, error) {
	if p.observe != nil {
		p.observe("heal")
	}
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

func TestHealBucketNameLock(t *testing.T) {
	const bucket = "heal-lock"
	for _, tc := range []struct {
		name, bucket string
		opts         madmin.HealOpts
		infoErr      error
		wantLocked   bool
	}{
		{"repair", bucket, madmin.HealOpts{}, nil, true},
		{"remove with object locking disabled", bucket, madmin.HealOpts{NoLock: true}, errVolumeNotFound, true},
		{"dry run", bucket, madmin.HealOpts{DryRun: true, Recreate: true}, nil, false},
		{"internal metadata", minioMetaBucket, madmin.HealOpts{}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := &bucketHealPeer{infoErr: tc.infoErr}
			peer.SetPools([]int{0})
			set := &erasureObjects{nsMutex: newNSLock(false)}
			z := &erasureServerPools{
				serverPools: []*erasureSets{{sets: []*erasureObjects{set}}},
				s3Peer:      &S3PeerSys{poolsCount: 1, peerClients: []peerS3Client{peer}},
			}
			// A reader on the MakeBucket/DeleteBucket name must wait during both phases.
			nameLock := func() RWLocker { return z.NewNSLock(minioMetaTmpBucket, tc.bucket+".lck") }
			var calls []string
			peer.observe = func(stage string) {
				calls = append(calls, stage)
				if locked := !ldTry(t, nameLock(), false); locked != tc.wantLocked {
					t.Errorf("%s: bucket name write lock held = %v, want %v", stage, locked, tc.wantLocked)
				}
			}
			if _, err := z.HealBucket(t.Context(), tc.bucket, tc.opts); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(calls, []string{"lookup", "heal"}) {
				t.Fatalf("unexpected peer calls: %v", calls)
			}
			if !ldTry(t, nameLock(), true) {
				t.Fatal("bucket name still locked after heal")
			}
		})
	}
}
