// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"archive/tar"
	"bytes"
	"fmt"
	"maps"
	"net/http"
	"net/textproto"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio/internal/auth"
	objectlock "github.com/minio/minio/internal/bucket/object/lock"
	"github.com/minio/minio/internal/config/storageclass"
	xhttp "github.com/minio/minio/internal/http"
)

func TestExtractReplicationMetadataPreservesNormalizedMetadata(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire []string
		want string
	}{
		{name: "absent"},
		{name: "transport-only", wire: []string{"aws-chunked"}},
		{name: "mixed", wire: []string{"aws-chunked,gzip"}, want: "gzip"},
		{name: "gzip", wire: []string{"gzip"}, want: "gzip"},
		{name: "transport-last", wire: []string{"gzip,aws-chunked"}, want: "gzip"},
		{name: "multiple-values", wire: []string{"aws-chunked", "gzip"}, want: "gzip"},
		{name: "space-before-gzip", wire: []string{"aws-chunked, gzip"}, want: "gzip"},
		{name: "space-before-transport", wire: []string{"gzip, aws-chunked"}, want: "gzip"},
	} {
		for _, lowercase := range []bool{false, true} {
			name := tc.name + "/canonical"
			if lowercase {
				name = tc.name + "/lowercase"
			}
			t.Run(name, func(t *testing.T) {
				header := http.Header{
					"Content-Type":      []string{"application/octet-stream"},
					"X-Amz-Meta-Source": []string{"raw"},
					"X-Minio-Replication-Server-Side-Encryption-Sealed-Key":     []string{"sealed-key"},
					"X-Minio-Replication-Server-Side-Encryption-Seal-Algorithm": []string{"DAREv2-HMAC-SHA256"},
					"X-Minio-Replication-Server-Side-Encryption-Iv":             []string{"iv"},
					"X-Minio-Replication-Encrypted-Multipart":                   []string{""},
					"X-Minio-Replication-Actual-Object-Size":                    []string{"1"},
					ReplicationSsecChecksumHeader:                               []string{"checksum"},
					xhttp.AmzMetaUnencryptedContentLength:                       []string{"injected-length"},
					xhttp.AmzMetaUnencryptedContentMD5:                          []string{"injected-md5"},
				}
				if tc.wire != nil {
					header[xhttp.ContentEncoding] = tc.wire
				}
				if lowercase {
					h := make(http.Header, len(header))
					for k, v := range header {
						h[strings.ToLower(k)] = v
					}
					header = h
				}
				metadata, err := extractMetadata(t.Context(), textproto.MIMEHeader(header))
				if err != nil {
					t.Fatal(err)
				}
				if metadata["content-encoding"] != tc.want {
					t.Fatalf("ordinary encoding=%q want=%q", metadata["content-encoding"], tc.want)
				}
				for _, internal := range replicationToInternalHeaders {
					if _, ok := metadata[internal]; ok {
						t.Fatalf("ordinary request accepted internal field %s", internal)
					}
				}
				// Callers own ordinary metadata and may transform it after extraction.
				metadata["content-type"] = "application/wasm"
				for k := range metadata {
					if strings.EqualFold(k, "x-amz-meta-source") {
						metadata[k] = "caller"
					}
				}
				want := maps.Clone(metadata)
				maps.Copy(want, map[string]string{
					"X-Minio-Internal-Server-Side-Encryption-Sealed-Key":     "sealed-key",
					"X-Minio-Internal-Server-Side-Encryption-Seal-Algorithm": "DAREv2-HMAC-SHA256",
					"X-Minio-Internal-Server-Side-Encryption-Iv":             "iv",
					"X-Minio-Internal-Encrypted-Multipart":                   "",
					"X-Minio-Internal-Actual-Object-Size":                    "1",
					ReplicationSsecChecksumHeader:                            "checksum",
				})
				for range 2 {
					if err := extractReplicationMetadataFromMime(t.Context(), textproto.MIMEHeader(header), metadata); err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(metadata, want) {
						t.Errorf("restoration changed normalized metadata: got %#v want %#v", metadata, want)
					}
				}
				if tc.want == "" {
					if _, present := metadata["content-encoding"]; present {
						t.Error("transport-only content-encoding key restored")
					}
				}
				for _, key := range []string{xhttp.AmzMetaUnencryptedContentLength, xhttp.AmzMetaUnencryptedContentMD5} {
					if _, present := caseInsensitiveMap(metadata).Lookup(key); present {
						t.Errorf("redacted metadata restored: %s", key)
					}
				}
			})
		}
	}
}

func TestExtractSnowballMetadataTags(t *testing.T) {
	for _, trusted := range []bool{false, true} {
		header := http.Header{}
		header.Set(ReplicationSsecChecksumHeader, "checksum")
		for _, raw := range []string{"", "stage=in%20review", "stage=" + strings.Repeat("a", 256)} {
			header.Set(xhttp.AmzObjectTagging, raw)
			authHeader := http.Header{xhttp.AmzObjectTagging: {"stage=archive"}}
			if err := setSnowballEntryConditions(authHeader, header); err != nil {
				t.Fatal(err)
			}
			if got := authHeader.Get(xhttp.AmzObjectTagging); got != raw {
				t.Errorf("policy tags = %q, want %q", got, raw)
			}
			meta, err := extractSnowballMetadata(t.Context(), textproto.MIMEHeader(header), storageclass.STANDARD, trusted)
			if err != nil {
				t.Fatal(err)
			}
			if got, ok := meta[xhttp.AmzObjectTagging]; !ok || got != raw {
				t.Errorf("trusted=%t: got tags %q, present=%t, want %q", trusted, got, ok, raw)
			}
			if got, ok := meta[ReplicationSsecChecksumHeader]; ok != trusted || (ok && got != "checksum") {
				t.Errorf("trusted=%t: got replica checksum %q, present=%t", trusted, got, ok)
			}
		}
	}
	for _, raw := range []string{"stage=" + strings.Repeat("a", 257), "stage=%"} {
		err := setSnowballEntryConditions(http.Header{}, http.Header{xhttp.AmzObjectTagging: {raw}})
		if got := toAPIError(t.Context(), err); got.Code != "InvalidTag" || got.HTTPStatusCode != http.StatusBadRequest {
			t.Errorf("tag error = %+v, want InvalidTag (400)", got)
		}
	}
}

func TestSnowballEntryStorageClass(t *testing.T) {
	key := http.CanonicalHeaderKey(xhttp.AmzStorageClass)
	for _, tc := range []struct {
		name string
		hdrs http.Header
		want string
	}{
		{"inherit", nil, storageclass.RRS},
		{"override", http.Header{key: {storageclass.STANDARD}}, storageclass.STANDARD},
		{"empty", http.Header{key: {""}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := &http.Request{Header: http.Header{}, Form: map[string][]string{xhttp.AmzStorageClass: {storageclass.RRS}}}
			if err := setSnowballEntryConditions(req.Header, tc.hdrs); err != nil {
				t.Fatal(err)
			}
			if got, ok := getRequestHeaderOrQueryValue(req, xhttp.AmzStorageClass); !ok || got != tc.want {
				t.Errorf("policy storage class = %q, present=%t, want %q", got, ok, tc.want)
			}
			if tc.hdrs != nil {
				meta, err := extractSnowballMetadata(t.Context(), textproto.MIMEHeader(tc.hdrs), storageclass.RRS, false)
				if err != nil || meta[xhttp.AmzStorageClass] != tc.want {
					t.Errorf("entry storage class = %q, %v, want %q", meta[xhttp.AmzStorageClass], err, tc.want)
				}
			}
		})
	}
}

func TestAPISnowballEntryTags(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, creds auth.Credentials, t *testing.T) {
		const pax = "minio.metadata."
		const tagKey = pax + xhttp.AmzObjectTagging
		for _, tc := range []struct {
			name   string
			ignore bool
			status int
		}{
			{"strict", false, http.StatusBadRequest},
			{"skip", true, http.StatusOK},
		} {
			t.Run(instance+"/"+tc.name, func(t *testing.T) {
				var body bytes.Buffer
				tw := tar.NewWriter(&body)
				entries := []tar.Header{{Name: "over-limit", PAXRecords: map[string]string{tagKey: "stage=" + strings.Repeat("a", 257)}}}
				if tc.ignore {
					entries = append(entries,
						tar.Header{Name: "large-label", PAXRecords: map[string]string{pax + "X-Amz-Meta-Label": strings.Repeat("a", maxUserDataSize)}},
						tar.Header{Name: "tagged", PAXRecords: map[string]string{tagKey: "stage=ready"}},
						tar.Header{Name: "plain"})
				}
				for i := range entries {
					if err := tw.WriteHeader(&entries[i]); err != nil {
						t.Fatal(err)
					}
				}
				if err := tw.Close(); err != nil {
					t.Fatal(err)
				}
				headers := map[string]string{xhttp.AmzSnowballExtract: "true", xhttp.AmzObjectTagging: "stage=archive"}
				if tc.ignore {
					headers[xhttp.MinIOSnowballIgnoreErrors] = "true"
				}
				req, err := newTestSignedRequestV4(http.MethodPut, getPutObjectURL("", bucket, "archive.tar"),
					int64(body.Len()), bytes.NewReader(body.Bytes()), creds.AccessKey, creds.SecretKey, headers)
				if err != nil {
					t.Fatal(err)
				}
				rec := replicaEncodingServe(t, router, req, tc.status)
				if _, err := obj.GetObjectInfo(t.Context(), bucket, "over-limit", ObjectOptions{}); !isErrObjectNotFound(err) {
					t.Fatalf("over-limit entry: got %v, want object not found", err)
				}
				if !tc.ignore {
					if code := apiErrorCode(t, rec); code != "InvalidTag" {
						t.Errorf("error code = %q, want InvalidTag", code)
					}
					return
				}
				if _, err := obj.GetObjectInfo(t.Context(), bucket, "large-label", ObjectOptions{}); !isErrObjectNotFound(err) {
					t.Fatalf("large-label entry: got %v, want object not found", err)
				}
				for key, want := range map[string]string{"tagged": "stage=ready", "plain": ""} {
					info, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{})
					if err != nil || info.UserTags != want {
						t.Errorf("%s: tags = %q, err = %v, want %q", key, info.UserTags, err, want)
					}
				}
			})
		}
	}})
}

func TestAPISnowballEntryPolicy(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t:          t,
		wrapDisk:   func(d StorageAPI) StorageAPI { return plentySpaceStorage{StorageAPI: d} },
		objAPITest: testAPISnowballEntryPolicy,
	})
}

func testAPISnowballEntryPolicy(obj ObjectLayer, instance, bucket string, router http.Handler, owner auth.Credentials, t *testing.T) {
	// Admit the upload prefix separately from the objects under it.
	user := createTestPolicyUser(t, fmt.Sprintf(`{
		"Version":"2012-10-17",
		"Statement":[
			{"Effect":"Allow","Action":"s3:PutObject","Resource":["arn:aws:s3:::%[1]s/import/","arn:aws:s3:::%[1]s/import/docs/*"]},
			{"Effect":"Allow","Action":["s3:PutObject","s3:PutObjectTagging"],"Resource":"arn:aws:s3:::%[1]s/import/tagged/*",
			 "Condition":{"StringEquals":{"s3:RequestObjectTag/stage":"ready"}}},
			{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%[1]s/import/reduced/*",
			 "Condition":{"StringEquals":{"s3:x-amz-storage-class":"REDUCED_REDUNDANCY"}}},
			{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%[1]s/import/records/*",
			 "Condition":{"StringEquals":{"s3:object-lock-mode":"GOVERNANCE","s3:object-lock-legal-hold":"ON"}}},
			{"Effect":"Allow","Action":["s3:PutObjectRetention","s3:PutObjectLegalHold"],
			 "Resource":["arn:aws:s3:::%[1]s/import/docs/locked/*","arn:aws:s3:::%[1]s/import/records/*"]}
		]
	}`, bucket))

	putAs := func(t *testing.T, cred auth.Credentials, archive string, entry tar.Header, headers map[string]string, wantErr APIErrorCode) ObjectInfo {
		t.Helper()
		var body bytes.Buffer
		tw := tar.NewWriter(&body)
		if err := tw.WriteHeader(&entry); err != nil {
			t.Fatal(err)
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		headers[xhttp.AmzSnowballExtract] = "true"
		headers[xhttp.MinIOSnowballPrefix] = "import"
		rec := retentionAuthzRequest(t, router, cred, http.MethodPut, getPutObjectURL("", bucket, archive), body.Bytes(), headers)
		info, err := obj.GetObjectInfo(t.Context(), bucket, "import/"+entry.Name, ObjectOptions{})
		if wantErr != ErrNone {
			want := errorCodes.ToAPIErr(wantErr)
			if rec.Code != want.HTTPStatusCode || apiErrorCode(t, rec) != want.Code || !isErrObjectNotFound(err) {
				t.Fatalf("got %d %s, lookup %v, want %s and no object", rec.Code, rec.Body, err, want.Code)
			}
			return ObjectInfo{}
		}
		if rec.Code != http.StatusOK || err != nil {
			t.Fatalf("got %d %s, lookup %v", rec.Code, rec.Body, err)
		}
		return info
	}
	put := func(t *testing.T, archive string, entry tar.Header, headers map[string]string, wantErr APIErrorCode) ObjectInfo {
		t.Helper()
		return putAs(t, user, archive, entry, headers, wantErr)
	}

	const pax = "minio.metadata."
	t.Run(instance+"/metadata-size", func(t *testing.T) {
		// The storage class is inherited from the archive and counts alongside
		// the entry's own content headers.
		const contentType = "text/plain"
		n := maxHeaderSize - len(xhttp.AmzStorageClass) - len(storageclass.RRS) -
			len(xhttp.ContentType) - len(contentType) - len(xhttp.ContentDisposition)
		entry := tar.Header{Name: "docs/at-limit", PAXRecords: map[string]string{
			pax + xhttp.ContentType:        contentType,
			pax + xhttp.ContentDisposition: strings.Repeat("a", n),
		}}
		headers := map[string]string{xhttp.AmzStorageClass: storageclass.RRS}
		put(t, "archive.tar", entry, headers, ErrNone)
		entry.Name = "docs/replica-at-limit"
		replicaHeaders := maps.Clone(headers)
		replicaHeaders[xhttp.MinIOSourceReplicationRequest] = "true"
		replicaHeaders[xhttp.AmzBucketReplicationStatus] = "REPLICA"
		info := putAs(t, owner, "archive.tar", entry, replicaHeaders, ErrNone)
		if info.ReplicationStatus != "REPLICA" || info.UserDefined["content-disposition"] != entry.PAXRecords[pax+xhttp.ContentDisposition] {
			t.Errorf("replica at limit: status %q, disposition length %d, want REPLICA and %d", info.ReplicationStatus, len(info.UserDefined["content-disposition"]), n)
		}
		entry.Name = "docs/over-limit"
		entry.PAXRecords[pax+xhttp.ContentDisposition] += "a"
		put(t, "archive.tar", entry, headers, ErrMetadataTooLarge)
	})
	t.Run(instance+"/lock-disabled", func(t *testing.T) {
		put(t, "archive.tar", tar.Header{Name: "docs/locked/disabled", PAXRecords: map[string]string{
			pax + xhttp.AmzObjectLockLegalHold: "ON",
		}}, map[string]string{}, ErrInvalidBucketObjectLockConfiguration)
	})
	enableBucketObjectLock(t, bucket)

	for _, tc := range []struct {
		name, field, archive, entry string
		wantErr                     APIErrorCode
	}{
		{"docs/plain", xhttp.AmzObjectTagging, "stage=archive", "", ErrNone},
		{"docs/tagged", xhttp.AmzObjectTagging, "", "stage=ready", ErrAccessDenied},
		{"tagged/ready", xhttp.AmzObjectTagging, "stage=archive", "stage=ready", ErrNone},
		{"tagged/plain", xhttp.AmzObjectTagging, "stage=ready", "", ErrAccessDenied},
		{"tagged/draft", xhttp.AmzObjectTagging, "stage=ready", "stage=draft", ErrAccessDenied},
		{"reduced/override", xhttp.AmzStorageClass, storageclass.STANDARD, storageclass.RRS, ErrNone},
		{"reduced/inherit", xhttp.AmzStorageClass, storageclass.RRS, "", ErrNone},
		{"reduced/standard", xhttp.AmzStorageClass, storageclass.RRS, storageclass.STANDARD, ErrAccessDenied},
		{"docs/invalid", xhttp.AmzStorageClass, storageclass.STANDARD, "unknown", ErrInvalidStorageClass},
	} {
		t.Run(instance+"/"+tc.name, func(t *testing.T) {
			entry := tar.Header{Name: tc.name}
			if tc.entry != "" {
				entry.PAXRecords = map[string]string{pax + tc.field: tc.entry}
			}
			info := put(t, "archive.tar", entry, map[string]string{tc.field: tc.archive}, tc.wantErr)
			if tc.wantErr != ErrNone {
				return
			}
			if tc.field == xhttp.AmzObjectTagging && info.UserTags != tc.entry {
				t.Errorf("stored tags = %q, want %q", info.UserTags, tc.entry)
			}
			if tc.field == xhttp.AmzStorageClass && info.StorageClass != storageclass.RRS {
				t.Errorf("stored class = %q, want %q", info.StorageClass, storageclass.RRS)
			}
		})
	}

	until := UTCNow().Add(24 * time.Hour).Truncate(time.Second)
	t.Run(instance+"/entry-lock", func(t *testing.T) {
		locks := map[string]string{
			pax + xhttp.AmzObjectLockMode:            "GOVERNANCE",
			pax + xhttp.AmzObjectLockRetainUntilDate: until.Format(time.RFC3339),
			pax + xhttp.AmzObjectLockLegalHold:       "ON",
		}
		headers := map[string]string{
			xhttp.AmzObjectLockMode:            "COMPLIANCE",
			xhttp.AmzObjectLockRetainUntilDate: until.Add(time.Hour).Format(time.RFC3339),
			xhttp.AmzObjectLockLegalHold:       "OFF",
		}
		info := put(t, "archive.tar", tar.Header{Name: "records/report", PAXRecords: locks}, headers, ErrNone)
		ret := objectlock.GetObjectRetentionMeta(info.UserDefined)
		hold := objectlock.GetObjectLegalHoldMeta(info.UserDefined)
		if ret.Mode != objectlock.RetGovernance || !ret.RetainUntilDate.Equal(until) || hold.Status != objectlock.LegalHoldOn {
			t.Errorf("stored retention = %+v, hold = %q, want GOVERNANCE until %s and ON", ret, hold.Status, until)
		}

		holdOnly := map[string]string{pax + xhttp.AmzObjectLockLegalHold: "ON"}
		info = put(t, "archive.tar", tar.Header{Name: "docs/locked/combined", PAXRecords: holdOnly}, headers, ErrNone)
		ret = objectlock.GetObjectRetentionMeta(info.UserDefined)
		hold = objectlock.GetObjectLegalHoldMeta(info.UserDefined)
		if ret.Mode != objectlock.RetCompliance || !ret.RetainUntilDate.Equal(until.Add(time.Hour)) || hold.Status != objectlock.LegalHoldOn {
			t.Errorf("expected archive retention and entry hold, got %+v and %q", ret, hold.Status)
		}

		put(t, "archive.tar", tar.Header{Name: "docs/entry-hold", PAXRecords: holdOnly}, map[string]string{}, ErrAccessDenied)
		delete(locks, pax+xhttp.AmzObjectLockLegalHold)
		put(t, "archive.tar", tar.Header{Name: "docs/entry-retain", PAXRecords: locks}, map[string]string{}, ErrAccessDenied)
		delete(locks, pax+xhttp.AmzObjectLockRetainUntilDate)
		put(t, "archive.tar", tar.Header{Name: "docs/locked/incomplete", PAXRecords: locks}, map[string]string{}, ErrObjectLockInvalidHeaders)
	})

	for _, tc := range []struct {
		name, archive string
		retain, hold  bool
		wantErr       APIErrorCode
	}{
		{"docs/locked/both", "archive.tar", true, true, ErrNone},
		{"docs/retain", "import/docs/locked/archive.tar", true, false, ErrAccessDenied},
		{"docs/hold", "import/docs/locked/archive.tar", false, true, ErrAccessDenied},
	} {
		t.Run(instance+"/"+tc.name, func(t *testing.T) {
			headers := make(map[string]string)
			if tc.retain {
				headers[xhttp.AmzObjectLockMode] = "GOVERNANCE"
				headers[xhttp.AmzObjectLockRetainUntilDate] = until.Format(time.RFC3339)
			}
			if tc.hold {
				headers[xhttp.AmzObjectLockLegalHold] = "ON"
			}
			info := put(t, tc.archive, tar.Header{Name: tc.name}, headers, tc.wantErr)
			if tc.wantErr != ErrNone {
				return
			}
			ret := objectlock.GetObjectRetentionMeta(info.UserDefined)
			if ret.Mode != objectlock.RetGovernance || !ret.RetainUntilDate.Equal(until) {
				t.Errorf("stored retention = %+v, want GOVERNANCE until %s", ret, until)
			}
			if hold := objectlock.GetObjectLegalHoldMeta(info.UserDefined); hold.Status != objectlock.LegalHoldOn {
				t.Errorf("stored legal hold = %q, want ON", hold.Status)
			}
		})
	}
}

func TestExtractReplicationMetadataNilHeader(t *testing.T) {
	metadata := map[string]string{"content-type": "application/wasm"}
	want := maps.Clone(metadata)
	if err := extractReplicationMetadataFromMime(t.Context(), nil, metadata); err != errInvalidArgument {
		t.Fatalf("nil header: got %v want %v", err, errInvalidArgument)
	}
	if !reflect.DeepEqual(metadata, want) {
		t.Fatalf("nil input changed metadata: %#v", metadata)
	}
}
