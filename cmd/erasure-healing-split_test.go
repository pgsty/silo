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
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/crypto"
	"github.com/minio/minio/internal/hash"
)

type interruptHealRename struct {
	StorageAPI
	remaining      *atomic.Int32
	stagingRemoved *atomic.Bool
}

func (d interruptHealRename) RenameData(ctx context.Context, sv, sp string, fi FileInfo, dv, dp string, opts RenameOptions) (RenameDataResp, error) {
	if d.remaining.Add(-1) < 0 {
		if d.stagingRemoved == nil {
			return RenameDataResp{}, errDiskFull
		}
		// Exercise the real destination-side rename when its staged data
		// directory disappeared. Only discard the test's temporary output.
		if sv != minioMetaTmpBucket || fi.DataDir == "" {
			return RenameDataResp{}, errInvalidArgument
		}
		if err := d.Delete(ctx, sv, pathJoin(sp, fi.DataDir), DeleteOptions{Recursive: true, Immediate: true}); err != nil {
			return RenameDataResp{}, err
		}
		d.stagingRemoved.Store(true)
	}
	return d.StorageAPI.RenameData(ctx, sv, sp, fi, dv, dp, opts)
}

type emptyCheckPartsDisk struct {
	StorageAPI
}

func (d emptyCheckPartsDisk) CheckParts(context.Context, string, string, FileInfo) (*CheckPartsResp, error) {
	return &CheckPartsResp{}, nil
}

func (d emptyCheckPartsDisk) VerifyFile(context.Context, string, string, FileInfo) (*CheckPartsResp, error) {
	return &CheckPartsResp{}, nil
}

type splitHealCase struct {
	name                   string
	size                   int
	externalSmall          bool
	keep                   []int
	missingParts           []int
	corruptPartIndex       int
	adjust                 func(*FileInfo)
	reject                 bool
	interruptAfter         int32
	sharedDataDir          bool
	loseStaging            bool
	offlineIndex           int
	checkPartsOfflineIndex int
}

func TestHealSplitObject(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	layer, roots, err := prepareErasure(ctx, 10)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	z := layer.(*erasureServerPools)
	previous := newObjectLayerFn()
	setObjectLayer(z)
	t.Cleanup(func() {
		cancel()
		z.Shutdown(context.Background())
		removeRoots(roots)
		setObjectLayer(previous)
	})
	bucket, router, err := initAPIHandlerTest(ctx, z, nil, MakeBucketOptions{})
	if err != nil {
		t.Fatal(err)
	}
	set := z.serverPools[0].sets[0]
	disks := set.getDisks()
	a := time.Unix(1700000000, 0).UTC()
	b := a.Add(61 * time.Second)
	const small, medium, large = 733, 200 << 10, 2<<20 + 17
	body := make([]byte, large)
	if _, err := rand.Read(body); err != nil {
		t.Fatal(err)
	}

	// The seventh source can pass its own bitrot check yet belong to another
	// PUT. Use its actual encoded shard to exercise that case.
	nullQuorumPut(t, z, bucket, "other", bytes.Repeat([]byte("x"), small), ObjectOptions{})
	other, errs := readAllFileInfo(ctx, disks, "", bucket, "other", nullVersionID, true, true)
	var otherShard []byte
	for i, m := range other {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if m.Erasure.Index == 10 {
			otherShard = m.Data
		}
	}
	if len(otherShard) == 0 {
		t.Fatal("missing inline control shard")
	}

	// EC 6+4: A has indices 1,8,10 and B has 4,5,6,9. The other three
	// drives have no copy. Give every survivor its own physical directory.
	seven := []int{1, 4, 5, 6, 8, 9, 10}
	for _, tc := range []splitHealCase{
		{name: "inline", size: small},
		{name: "empty", size: 0},
		{name: "external", size: large},
		{name: "six-shards", size: small, keep: seven[:6]},
		{name: "all-readable-split", size: large, keep: []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, adjust: func(m *FileInfo) {
			if m.Erasure.Index <= 5 {
				m.ModTime = a
			} else {
				m.ModTime = b
			}
		}},
		{name: "full-object-checksum", size: large, adjust: func(m *FileInfo) {
			m.Checksum = hash.NewChecksumFromData(hash.ChecksumCRC32C|hash.ChecksumFullObject|hash.ChecksumTrailing, body).AppendTo(nil, nil)
		}},
		{name: "retry-before-time-quorum", size: large, interruptAfter: 2},
		{name: "retry-after-time-quorum", size: large, interruptAfter: 5},
		{name: "small-external-missing-source-part", size: medium, externalSmall: true, missingParts: []int{4}, interruptAfter: 5},
		{name: "lost-staging-at-read-quorum", size: large, keep: seven[:6], sharedDataDir: true, loseStaging: true},
		{name: "returning-source", size: large, offlineIndex: 4},
		{name: "six-shards-returning-source", size: small, keep: seven[:6], offlineIndex: 4},
		{name: "returning-conflict", size: large, offlineIndex: 4, reject: true, adjust: func(m *FileInfo) {
			if m.Erasure.Index == 4 {
				m.Metadata["content-type"] = "text/plain"
			}
		}},
		{name: "returning-conflict-other-slot", size: large, offlineIndex: 9, reject: true, adjust: func(m *FileInfo) {
			if m.Erasure.Index == 1 {
				m.Metadata["content-type"] = "text/plain"
			}
		}},
		{name: "checkparts-unavailable-drive", size: large, checkPartsOfflineIndex: 4},
		{name: "external-bitrot-shard", size: large, corruptPartIndex: 10, reject: true},
		{name: "small-external-missing-part-conflict", size: medium, externalSmall: true, missingParts: []int{4}, reject: true, adjust: func(m *FileInfo) {
			if m.Erasure.Index == 4 {
				m.Metadata["x-amz-object-lock-legal-hold"] = "ON"
			}
		}},
		{name: "missing-inline-payload", size: small, reject: true, adjust: func(m *FileInfo) {
			if m.Erasure.Index == 4 {
				m.Data = nil
				m.Fresh = true
			}
		}},
		{name: "five-shards", size: small, keep: seven[:5], reject: true},
		{name: "five-readable-parts", size: large, missingParts: []int{8, 10}, reject: true},
		{name: "different-content-type", size: small, reject: true, adjust: func(m *FileInfo) {
			if m.ModTime.Equal(a) {
				m.Metadata["content-type"] = "text/plain"
			}
		}},
		{name: "multipart-etag", size: small, reject: true, adjust: func(m *FileInfo) {
			m.Metadata["etag"] += "-1"
		}},
		{name: "encrypted", size: small, reject: true, adjust: func(m *FileInfo) {
			m.Metadata[crypto.MetaIV] = "opaque"
		}},
		{name: "compressed", size: small, reject: true, adjust: func(m *FileInfo) {
			m.Metadata[ReservedMetadataPrefix+"compression"] = compressionAlgorithmV2
		}},
		{name: "different-block-size", size: small, reject: true, adjust: func(m *FileInfo) {
			if m.Erasure.Index == 10 {
				m.Erasure.BlockSize *= 2
			}
		}},
		{name: "different-etag", size: small, reject: true, adjust: func(m *FileInfo) {
			if m.ModTime.Equal(b) {
				m.Metadata["etag"] = other[0].Metadata["etag"]
			}
		}},
		{name: "wrong-redundant-shard", size: small, reject: true, adjust: func(m *FileInfo) {
			if m.Erasure.Index == 10 {
				m.Data = otherShard
			}
		}},
		{name: "wrong-object-md5", size: large, reject: true, adjust: func(m *FileInfo) {
			m.Metadata["etag"] = strings.Repeat("0", 32)
		}},
		{name: "wrong-upload-checksum", size: large, reject: true, adjust: func(m *FileInfo) {
			m.Checksum = hash.NewChecksumFromData(hash.ChecksumSHA256, otherShard).AppendTo(nil, nil)
		}},
		{name: "misplaced-index", size: small, reject: true, adjust: func(m *FileInfo) {
			if m.Erasure.Index == 10 {
				m.Erasure.Index = 9
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			key := tc.name
			putOpts := ObjectOptions{}
			if tc.externalSmall {
				// Versioned sizing keeps >16 KiB shards in external part.1 while
				// ReadVersion still attempts the <=128 KiB inline fast path.
				putOpts = ObjectOptions{Versioned: true, VersionID: nullVersionID}
			}
			nullQuorumPut(t, z, bucket, key, body[:tc.size], putOpts)
			if tc.keep == nil {
				tc.keep = seven
			}
			dirs := tc.splitCopies(t, disks, bucket, a, b, !tc.externalSmall && tc.size <= small)

			before := splitHealSnapshot(t, disks, bucket, key, dirs)
			if tc.offlineIndex != 0 || tc.checkPartsOfflineIndex != 0 {
				// An absent or non-answering drive must pause split heal and report
				// the offline drive count rather than claim a permanent conflict.
				targetIdx := max(tc.offlineIndex, tc.checkPartsOfflineIndex)
				metas, _ := readAllFileInfo(ctx, disks, "", bucket, key, nullVersionID, false, true)
				slot := slices.IndexFunc(metas, func(m FileInfo) bool { return m.Erasure.Index == targetIdx })
				if slot < 0 {
					t.Fatal("missing test source")
				}
				offline := slices.Clone(disks)
				if tc.offlineIndex != 0 {
					offline[slot] = nil
				} else {
					offline[slot] = emptyCheckPartsDisk{StorageAPI: disks[slot]}
				}
				degraded := *set
				degraded.getDisks = func() []StorageAPI { return offline }
				for _, dry := range []bool{true, false} {
					item, err := degraded.HealObject(ctx, bucket, key, nullVersionID, madmin.HealOpts{DryRun: dry})
					var q InsufficientReadQuorum
					if !errors.As(err, &q) || q.Type != RQInsufficientOnlineDrives {
						t.Fatalf("dry=%v: expected unavailable drive, got %v", dry, err)
					}
					offBefore, offAfter := item.GetOfflineCounts()
					corBefore, corAfter := item.GetCorruptedCounts()
					if len(item.Before.Drives) != len(disks) || offBefore != 1 || offAfter != 1 || corBefore != 0 || corAfter != 0 {
						t.Fatalf("dry=%v: unexpected degraded drive counts: %+v", dry, item)
					}
					if !slices.Equal(splitHealSnapshot(t, disks, bucket, key, dirs), before) {
						t.Fatalf("dry=%v: unavailable drive allowed the object to change", dry)
					}
				}
			}
			for _, dry := range []bool{true, false} {
				if !dry && (tc.interruptAfter > 0 || tc.loseStaging) {
					var remaining atomic.Int32
					remaining.Store(tc.interruptAfter)
					var stagingRemoved *atomic.Bool
					if tc.loseStaging {
						stagingRemoved = new(atomic.Bool)
					}
					failing := slices.Clone(disks)
					for i := range failing {
						failing[i] = interruptHealRename{StorageAPI: disks[i], remaining: &remaining, stagingRemoved: stagingRemoved}
					}
					interrupted := *set
					interrupted.getDisks = func() []StorageAPI { return failing }
					if _, err := interrupted.HealObject(ctx, bucket, key, nullVersionID, madmin.HealOpts{}); err == nil || remaining.Load() != -1 {
						t.Fatalf("expected a partial commit: remaining=%d, err=%v", remaining.Load(), err)
					}
					if tc.loseStaging && !slices.Equal(splitHealSnapshot(t, disks, bucket, key, dirs), before) {
						t.Fatal("failed first publication changed a live source")
					}
					if stagingRemoved != nil && !stagingRemoved.Load() {
						t.Fatal("did not reach the destination rename with missing staging data")
					}
				}
				item, err := z.HealObject(ctx, bucket, key, nullVersionID, madmin.HealOpts{DryRun: dry})
				switch {
				case tc.reject:
					var q InsufficientReadQuorum
					if !errors.As(err, &q) || q.Type != RQInconsistentMeta {
						t.Fatalf("dry=%v: expected inconsistent metadata, got %v", dry, err)
					}
					offBefore, offAfter := item.GetOfflineCounts()
					corBefore, corAfter := item.GetCorruptedCounts()
					if len(item.Before.Drives) != len(disks) || offBefore != 0 || offAfter != 0 || corBefore == 0 || corAfter != corBefore {
						t.Fatalf("dry=%v: expected answered conflict drive states, got %+v", dry, item)
					}
				case err != nil:
					t.Fatalf("dry=%v: %v", dry, err)
				case dry:
					before, after := item.GetOnlineCounts()
					wantVerified := len(tc.keep) - len(tc.missingParts)
					if before != wantVerified || after != before || !strings.Contains(item.Detail, "metadata repair required") {
						t.Fatalf("expected %d verified sources still needing repair: %+v", wantVerified, item)
					}
				}
				if (dry || tc.reject) && !slices.Equal(splitHealSnapshot(t, disks, bucket, key, dirs), before) {
					t.Fatalf("dry=%v: original metadata or shard changed", dry)
				}
			}
			if tc.reject {
				return
			}
			checked, err := z.HealObject(ctx, bucket, key, nullVersionID, madmin.HealOpts{DryRun: true, ScanMode: madmin.HealDeepScan})
			if err != nil || len(checked.Before.Drives) != len(disks) {
				t.Fatalf("fresh audit: %v, %v", checked.Before, err)
			}
			for i, d := range checked.Before.Drives {
				m, err := disks[i].ReadVersion(ctx, "", bucket, key, nullVersionID, ReadOptions{})
				if err != nil || !m.ModTime.Equal(b) || d.State != madmin.DriveStateOk {
					t.Fatalf("drive %d: state=%s time=%v err=%v", i, d.State, m.ModTime, err)
				}
			}
			r := nullQuorumRequest(t, router, http.MethodGet, getGetObjectURL("", bucket, key))
			if r.Code != http.StatusOK || !bytes.Equal(r.Body.Bytes(), body[:tc.size]) {
				t.Fatalf("GET: %d, original bytes match=%v", r.Code, bytes.Equal(r.Body.Bytes(), body[:tc.size]))
			}
		})
	}

	t.Run("competing-multipart-missing-part-preserved", func(t *testing.T) {
		ctx := t.Context()
		const plainKey, mpKey = "split-plain-4", "split-mp-missing-part"
		nullQuorumPut(t, z, bucket, plainKey, body[:small], ObjectOptions{})
		up, err := z.NewMultipartUpload(ctx, bucket, mpKey, ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		pi, err := z.PutObjectPart(ctx, bucket, mpKey, up.UploadID, 1, mustGetPutObjReader(t, bytes.NewReader(body[:small]), int64(small), "", ""), ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := z.CompleteMultipartUpload(ctx, bucket, mpKey, up.UploadID, []CompletePart{{PartNumber: 1, ETag: pi.ETag}}, ObjectOptions{}); err != nil {
			t.Fatal(err)
		}

		dirs := make([]string, len(disks))
		for i, d := range disks {
			pm, err := d.ReadVersion(ctx, "", bucket, plainKey, nullVersionID, ReadOptions{ReadData: true, Healing: true})
			if err != nil {
				t.Fatal(err)
			}
			mm, err := d.ReadVersion(ctx, "", bucket, mpKey, nullVersionID, ReadOptions{ReadData: true, Healing: true})
			if err != nil {
				t.Fatal(err)
			}
			if mm.InlineData() {
				t.Fatal("expected external part for 1-part multipart object")
			}
			switch mm.Erasure.Index {
			case 1, 2, 3, 4:
				// Four plain inline shards from write A; drop the multipart copy first.
				if err := d.Delete(ctx, bucket, mpKey, DeleteOptions{Recursive: true, Immediate: true}); err != nil {
					t.Fatal(err)
				}
				pm.ModTime = a
				pm.Fresh = true
				dirs[i] = pm.DataDir
				if err := d.WriteMetadata(ctx, "", bucket, mpKey, pm); err != nil {
					t.Fatal(err)
				}
			case 5, 6, 7:
				// Three competing 1-part multipart headers from write B whose part.1 is missing.
				dirs[i] = mm.DataDir
				if err := d.Delete(ctx, bucket, pathJoin(mpKey, mm.DataDir, "part.1"), DeleteOptions{Immediate: true}); err != nil {
					t.Fatal(err)
				}
				mm.ModTime = b
				mm.Data = nil
				if err := d.WriteMetadata(ctx, "", bucket, mpKey, mm); err != nil {
					t.Fatal(err)
				}
			default:
				if err := d.Delete(ctx, bucket, mpKey, DeleteOptions{Recursive: true, Immediate: true}); err != nil {
					t.Fatal(err)
				}
			}
		}

		before := splitHealSnapshot(t, disks, bucket, mpKey, dirs)
		for _, dry := range []bool{true, false} {
			item, err := z.HealObject(ctx, bucket, mpKey, nullVersionID, madmin.HealOpts{DryRun: dry})
			var q InsufficientReadQuorum
			if !errors.As(err, &q) || q.Type != RQInconsistentMeta {
				t.Fatalf("dry=%v: expected inconsistent metadata, got %v", dry, err)
			}
			offBefore, offAfter := item.GetOfflineCounts()
			corBefore, corAfter := item.GetCorruptedCounts()
			if len(item.Before.Drives) != len(disks) || offBefore != 0 || offAfter != 0 || corBefore != 7 || corAfter != 7 {
				t.Fatalf("dry=%v: unexpected competing multipart drive states: %+v", dry, item)
			}
			if !slices.Equal(splitHealSnapshot(t, disks, bucket, mpKey, dirs), before) {
				t.Fatalf("dry=%v: competing copies changed or were deleted as dangling", dry)
			}
		}
	})
}

// Compare the raw metadata (including inline bytes) and each external
// source before and after dry-run or a refused repair.
func splitHealSnapshot(t *testing.T, disks []StorageAPI, bucket, key string, dirs []string) [][sha256.Size]byte {
	t.Helper()
	var sums [][sha256.Size]byte
	for i, d := range disks {
		for _, name := range []string{pathJoin(key, xlStorageFormatFile), pathJoin(key, dirs[i], "part.1")} {
			buf, err := d.ReadAll(t.Context(), bucket, name)
			if errors.Is(err, errFileNotFound) {
				sums = append(sums, [sha256.Size]byte{})
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			sums = append(sums, sha256.Sum256(buf))
		}
	}
	return sums
}

func (tc splitHealCase) splitCopies(t *testing.T, disks []StorageAPI, bucket string, a, b time.Time, inline bool) []string {
	t.Helper()
	ctx := t.Context()
	key := tc.name
	dirs := make([]string, len(disks))
	for i, d := range disks {
		m, err := d.ReadVersion(ctx, "", bucket, key, nullVersionID, ReadOptions{ReadData: true, Healing: true})
		if err != nil {
			t.Fatal(err)
		}
		if m.Erasure.DataBlocks != 6 || m.Erasure.ParityBlocks != 4 || m.InlineData() != inline {
			t.Fatal("unexpected storage layout")
		}
		if !slices.Contains(tc.keep, m.Erasure.Index) {
			if err := d.Delete(ctx, bucket, key, DeleteOptions{Recursive: true, Immediate: true}); err != nil {
				t.Fatal(err)
			}
			continue
		}
		m.ModTime = b
		switch m.Erasure.Index {
		case 1, 8, 10:
			m.ModTime = a
		}
		dirs[i] = m.DataDir
		if !tc.sharedDataDir {
			dirs[i] = mustGetUUID()
		}
		if !m.InlineData() && dirs[i] != m.DataDir {
			if err := d.RenameFile(ctx, bucket, pathJoin(key, m.DataDir, "part.1"), bucket, pathJoin(key, dirs[i], "part.1")); err != nil {
				t.Fatal(err)
			}
		}
		if slices.Contains(tc.missingParts, m.Erasure.Index) {
			if err := d.Delete(ctx, bucket, pathJoin(key, dirs[i], "part.1"), DeleteOptions{Immediate: true}); err != nil {
				t.Fatal(err)
			}
		}
		if tc.corruptPartIndex == m.Erasure.Index {
			partPath := pathJoin(key, dirs[i], "part.1")
			raw, err := d.ReadAll(ctx, bucket, partPath)
			if err != nil {
				t.Fatal(err)
			}
			raw[len(raw)/2] ^= 0xff
			if err := d.WriteAll(ctx, bucket, partPath, raw); err != nil {
				t.Fatal(err)
			}
		}
		m.DataDir = dirs[i]
		if !m.InlineData() {
			m.Data = nil
		}
		if tc.adjust != nil {
			tc.adjust(&m)
		}
		if err := d.WriteMetadata(ctx, "", bucket, key, m); err != nil {
			t.Fatal(err)
		}
	}

	return dirs
}

func TestSplitHealMixedStorageMetadata(t *testing.T) {
	const etag = "d41d8cd98f00b204e9800998ecf8427e"
	when := time.Unix(1700000000, 0).UTC()
	ref := FileInfo{
		ModTime: when, Metadata: map[string]string{"etag": etag},
		Parts: []ObjectPartInfo{{Number: 1, ModTime: when}},
		Erasure: ErasureInfo{
			Algorithm: ReedSolomon.String(), BlockSize: 1 << 20,
			DataBlocks: 2, ParityBlocks: 2, Distribution: []int{1, 2, 3, 4}, Index: 1,
		},
	}
	metas := make([]FileInfo, len(ref.Erasure.Distribution))
	for i := range metas {
		m := ref
		m.ModTime = when.Add(time.Duration(i) * time.Minute)
		m.Erasure.Index = i + 1
		if i%2 == 0 {
			metas[i] = m
			continue
		}
		// A storage RPC returns this MessagePack representation. Local
		// storage returns m directly, even on the same server.
		buf, err := m.MarshalMsg(nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := metas[i].UnmarshalMsg(buf); err != nil {
			t.Fatal(err)
		}
	}
	errs := make([]error, len(metas))
	selected, _, err := healETagQuorum(ref, metas, errs)
	if err != nil || !selected.ModTime.Equal(metas[3].ModTime) {
		t.Fatalf("mixed storage: selected %v, err %v", selected.ModTime, err)
	}
	for _, change := range []func(*FileInfo){
		func(m *FileInfo) { m.Parts[0].ModTime = m.Parts[0].ModTime.Add(time.Second) },
		func(m *FileInfo) { m.ReplicationState.ResetStatusesMap["target"] = "reset" },
		func(m *FileInfo) { m.Metadata["x-amz-object-lock-legal-hold"] = "ON" },
	} {
		m := metas[1]
		m.Parts = slices.Clone(m.Parts)
		m.Metadata = maps.Clone(m.Metadata)
		m.ReplicationState.ResetStatusesMap = map[string]string{}
		change(&m)
		conflict := slices.Clone(metas)
		conflict[1] = m
		if _, _, err := healETagQuorum(ref, conflict, errs); !errors.Is(err, errHealInconsistent) {
			t.Fatalf("conflicting metadata accepted: %v", err)
		}
		unanswered := slices.Clone(errs)
		unanswered[len(unanswered)-1] = errFaultyDisk
		mpRef := ref
		mpRef.Metadata = map[string]string{"etag": etag + "-1"}
		if _, _, err := healETagQuorum(mpRef, conflict, unanswered); !errors.Is(err, errHealUnavailableDrives) {
			t.Fatalf("unanswered drive masked by earlier conflict or non-MD5 ETag: %v", err)
		}
	}
	missingVol := slices.Clone(errs)
	missingVol[0] = errVolumeNotFound
	if selected, _, err := healETagQuorum(ref, metas, missingVol); err != nil || !selected.ModTime.Equal(metas[3].ModTime) {
		t.Fatalf("missing volume should cast no vote: selected %v, err %v", selected.ModTime, err)
	}
}
