// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/auth"
)

// An extension keeps the current group's account. A new group must get a
// fresh account even if an earlier teardown left the reserved name in use.
func replicatorAccount(ctx context.Context, parent string, fresh bool) (auth.Credentials, error) {
	if !fresh {
		if err := reloadReplicatorAccount(ctx); err != nil {
			return auth.Credentials{}, err
		}
		sa, _, err := globalIAMSys.getServiceAccount(ctx, siteReplicatorSvcAcc)
		return sa.Credentials, err
	}
	if err := removeReplicatorAccount(ctx, siteReplicatorSvcAcc); err != nil {
		return auth.Credentials{}, err
	}
	_, key, err := auth.GenerateCredentials()
	if err != nil {
		return auth.Credentials{}, err
	}
	creds, _, err := globalIAMSys.NewServiceAccount(ctx, parent, nil, newServiceAccountOpts{
		accessKey: siteReplicatorSvcAcc, secretKey: key, allowSiteReplicatorAccount: true,
	})
	return creds, err
}

// Service accounts share the IAM cache with users. A service account reload
// for an absent key must not evict a different kind of identity.
func reloadReplicatorAccount(ctx context.Context) error {
	if !globalIAMSys.Initialized() {
		return errServerNotInitialized
	}
	if account, ok := globalIAMSys.store.GetUser(siteReplicatorSvcAcc); ok && !account.Credentials.IsServiceAccount() {
		return errIAMServiceAccountNotAllowed
	}
	return globalIAMSys.LoadServiceAccount(ctx, siteReplicatorSvcAcc)
}

func removeReplicatorAccount(ctx context.Context, accessKey string) error {
	defer globalSiteReplicatorCred.Set("")
	if accessKey != siteReplicatorSvcAcc {
		return nil
	}
	if err := reloadReplicatorAccount(ctx); err != nil {
		return err
	}
	// Revoking a parent can hide its child from the cache before the
	// reserved record is removed. Check the service-account store itself.
	if _, err := globalIAMSys.store.loadSecretKey(ctx, accessKey, svcUser); err != nil {
		if errors.Is(err, errNoSuchUser) {
			return nil
		}
		return err
	}
	return globalIAMSys.deleteStoredServiceAccount(ctx, accessKey, true)
}

// Update the stored target under the same metadata lock as other bucket
// edits. Do not contact the destination here: it may still be rotating.
func updateReplicatorTargets(ctx context.Context, obj ObjectLayer, peers map[string]madmin.PeerInfo, key string) error {
	if obj == nil {
		return errSRObjectLayerNotReady
	}
	endpoints := make(map[string]string, len(peers))
	for id, peer := range peers {
		if id == globalDeploymentID() {
			continue
		}
		ep, err := url.Parse(peer.Endpoint)
		if err != nil {
			return err
		}
		endpoints[ep.Scheme+"://"+ep.Host] = id
	}
	buckets, err := obj.ListBuckets(ctx, BucketOptions{})
	if err != nil {
		return err
	}
	for _, b := range buckets {
		var targets *madmin.BucketTargets
		err = globalBucketMetadataSys.mutateLocked(ctx, b.Name, true, func(ctx context.Context, _ ObjectLayer, meta *BucketMetadata) (bool, error) {
			if meta.bucketTargetConfig == nil {
				return false, nil
			}
			for i, target := range meta.bucketTargetConfig.Targets {
				cred := target.Credentials
				if target.Type != madmin.ReplicationService || cred == nil || cred.AccessKey != siteReplicatorSvcAcc || cred.SecretKey == key {
					continue
				}
				id, ok := endpoints[target.URL().String()]
				if !ok || target.DeploymentID != "" && target.DeploymentID != id {
					continue
				}
				if targets == nil {
					targets = &madmin.BucketTargets{Targets: slices.Clone(meta.bucketTargetConfig.Targets)}
				}
				replacement := *cred
				replacement.SecretKey = key
				targets.Targets[i].Credentials = &replacement
			}
			if targets == nil {
				return false, nil
			}
			data, err := json.Marshal(targets)
			if err != nil {
				return false, err
			}
			return true, meta.setBucketTargets(ctx, data, UTCNow())
		})
		if isErrBucketNotFound(err) {
			continue // Deleted after ListBuckets, including during rollback.
		}
		if err != nil {
			return err
		}
		if targets != nil {
			globalBucketTargetSys.UpdateAllTargets(b.Name, targets)
		}
	}
	return nil
}

// Publish the account after its targets. A failed target write leaves the
// current account usable for retry and for restoring any targets already saved.
func replaceReplicatorSecret(ctx context.Context, peers map[string]madmin.PeerInfo, oldKey, newKey string) error {
	if !auth.IsSecretKeyValid(newKey) {
		return auth.ErrInvalidSecretKeyLength
	}
	obj := newObjectLayerFn()
	if obj == nil {
		return errSRObjectLayerNotReady
	}
	// Serialize the local account and target changes across nodes. No
	// cross-site requests run under this lock.
	lock := obj.NewNSLock(minioMetaBucket, srStatePrefix+"/replicator.lock")
	lc, err := lock.GetLock(ctx, globalOperationTimeout)
	if err != nil {
		return err
	}
	defer lock.Unlock(lc)
	ctx = lc.Context()
	stored, err := globalIAMSys.store.loadSecretKey(ctx, siteReplicatorSvcAcc, svcUser)
	if err != nil {
		return err
	}
	if stored != oldKey {
		return errIAMStaleUpdate
	}
	if err = updateReplicatorTargets(ctx, obj, peers, newKey); err != nil {
		return errors.Join(err, updateReplicatorTargets(bgContext(ctx), obj, peers, oldKey))
	}
	if _, err = globalIAMSys.UpdateServiceAccount(ctx, siteReplicatorSvcAcc, updateServiceAccountOpts{secretKey: newKey}); err != nil {
		// Persistence may have succeeded before a cache refresh failed.
		rollback := bgContext(ctx)
		stored, readErr := globalIAMSys.store.loadSecretKey(rollback, siteReplicatorSvcAcc, svcUser)
		if readErr == nil && stored == newKey {
			_, readErr = globalIAMSys.UpdateServiceAccount(rollback, siteReplicatorSvcAcc, updateServiceAccountOpts{secretKey: oldKey})
		}
		globalSiteReplicatorCred.Set("")
		return errors.Join(err, readErr, updateReplicatorTargets(rollback, obj, peers, oldKey))
	}
	globalSiteReplicatorCred.Set(newKey)
	return nil
}

// A rotation is an encrypted join carrying only the other destinations to
// keep. Omitting the receiver makes older servers reject it before writing
// anything. An ordinary join always includes the receiver and a parent.
func (c *SiteReplicationSys) peerRotateReplicator(ctx context.Context, req madmin.SRPeerJoinReq, caller auth.Credentials) error {
	state, enabled := c.stateSnapshot()
	if !enabled || state.ServiceAccountAccessKey != siteReplicatorSvcAcc || caller.AccessKey != siteReplicatorSvcAcc {
		return errSRRequestorNotFound
	}
	if len(req.Peers) == 0 || state.bucketScope == "" {
		return errSRInvalidRequest(errInvalidArgument)
	}
	peers := make(map[string]madmin.PeerInfo, len(req.Peers))
	for id := range req.Peers {
		peer, ok := state.Peers[id]
		if !ok || id == globalDeploymentID() {
			return errSRPeerNotFound
		}
		peers[id] = peer
	}
	if err := replaceReplicatorSecret(ctx, peers, caller.SecretKey, req.SvcAcctSecretKey); err != nil {
		return errSRServiceAccount(err)
	}
	return nil
}

// Keep membership and its bucket scope intact until all remaining sites
// acknowledge the change. Restore contacted peers on a failure, including a
// peer whose reply may have been lost after it committed the change.
func rotateReplicatorSecret(ctx context.Context, peers map[string]madmin.PeerInfo, oldKey string) error {
	_, key, err := auth.GenerateCredentials()
	if err != nil {
		return errSRServiceAccount(err)
	}
	send := func(id, current, next string) error {
		client, err := getAdminClient(peers[id].Endpoint, siteReplicatorSvcAcc, current)
		if err != nil {
			return err
		}
		others := maps.Clone(peers)
		delete(others, id)
		if err = client.SRPeerJoin(ctx, madmin.SRPeerJoinReq{
			SvcAcctAccessKey: siteReplicatorSvcAcc, SvcAcctSecretKey: next, Peers: others,
		}); err != nil {
			return err
		}
		client, err = getAdminClient(peers[id].Endpoint, siteReplicatorSvcAcc, next)
		if err != nil {
			return err
		}
		_, err = client.SRPeerGetIDPSettings(ctx)
		return err
	}

	var changed []string
	restore := func() {
		for _, id := range changed {
			if err := send(id, key, oldKey); err != nil {
				replLogIf(ctx, fmt.Errorf("restoring replication account on %s: %w", peers[id].Name, err))
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(peers)) {
		if id == globalDeploymentID() {
			continue
		}
		changed = append(changed, id)
		if err := send(id, oldKey, key); err != nil {
			restore()
			return errSRPeerResp(fmt.Errorf("updating replication account on %s: %w", peers[id].Name, err))
		}
	}
	if err := replaceReplicatorSecret(ctx, peers, oldKey, key); err != nil {
		restore()
		return errSRServiceAccount(err)
	}
	return nil
}

// Never delegate a removal to an older coordinator that would skip rotation.
func (s srState) delegateRemoval(ctx context.Context, remaining map[string]madmin.PeerInfo, req madmin.SRRemoveReq) (madmin.ReplicateRemoveStatus, error) {
	var status madmin.ReplicateRemoveStatus
	for _, id := range slices.Sorted(maps.Keys(remaining)) {
		client, err := s.getAdminClient(id)
		if err != nil {
			continue
		}
		settings, err := fetchPeerIAMSettings(ctx, client, false)
		if err != nil || !settings.ReplicatorRotation {
			continue
		}
		status, err = client.SiteReplicationRemove(ctx, req)
		if err != nil {
			return status, errSRPeerResp(s.annotatePeerErr(remaining[id].Name, "removing site", err))
		}
		return status, nil
	}
	return status, errSRPeerResp(errors.New("no remaining site available to coordinate replication account rotation"))
}
