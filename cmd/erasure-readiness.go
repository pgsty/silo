// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import "github.com/minio/minio/internal/config/storageclass"

// Cluster health counts the peers' local drives. Routing traffic to this
// node also requires that its own disk clients and write lockers are usable.
// Read their existing state only, without probing every drive over the network
// or creating objects on each readiness check.
func (z *erasureServerPools) localQuorumReady() bool {
	parity := globalStorageClass.GetParityForSC(storageclass.STANDARD)
	for _, pool := range z.serverPools {
		if !pool.localQuorumReady(parity, globalIsDistErasure) {
			return false
		}
	}
	return len(z.serverPools) != 0
}

func (s *erasureSets) localQuorumReady(parity int, distributed bool) bool {
	if parity < 0 {
		parity = s.defaultParityCount
	}
	quorum := s.setDriveCount - parity
	if quorum == parity {
		quorum++
	}

	s.erasureDisksMu.RLock()
	defer s.erasureDisksMu.RUnlock()
	for i, disks := range s.erasureDisks {
		online := 0
		for _, disk := range disks {
			if driveReady(disk) {
				online++
			}
		}
		if online < quorum {
			return false
		}
		if distributed {
			lockers := s.erasureLockers[i]
			online = 0
			for _, locker := range lockers {
				if locker != nil && locker.IsOnline() {
					online++
				}
			}
			if online <= len(lockers)/2 {
				return false
			}
		}
	}
	return len(s.erasureDisks) != 0
}

func driveReady(disk StorageAPI) bool {
	switch d := disk.(type) {
	case nil:
		return false
	case *storageRESTClient:
		// Metadata uses the grid. The data stream also needs HTTP.
		return d.IsOnlineWS() && d.restClient.IsOnline()
	case *xlStorageDiskIDCheck:
		// Do not issue a synchronous stat on a possibly blocked drive.
		id := d.diskID.Load()
		return id != nil && *id != emptyDiskID && !d.health.isFaulty()
	default:
		return disk.IsOnline()
	}
}
