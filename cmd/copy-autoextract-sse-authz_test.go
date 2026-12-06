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
	"archive/tar"
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/crypto"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/minio/internal/kms"
	"github.com/minio/mux"
)

type plentySpaceStorage struct {
	StorageAPI
}

func TestUploadRejectsCopySourceEncryptionHeaders(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t, endpoints: []string{"PutObject", "NewMultipart"},
		wrapDisk: func(d StorageAPI) StorageAPI { return plentySpaceStorage{StorageAPI: d} },
		objAPITest: func(_ ObjectLayer, _ string, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
			oldAuto, oldTLS := globalAutoEncryption, globalIsTLS
			globalAutoEncryption, globalIsTLS = false, true
			defer func() { globalAutoEncryption, globalIsTLS = oldAuto, oldTLS }()
			for _, op := range []struct{ method, url string }{
				{http.MethodPut, getPutObjectURL("", bucket, "upload")},
				{http.MethodPost, getNewMultipartURL("", bucket, "multipart")},
			} {
				for _, h := range []string{xhttp.AmzServerSideEncryptionCopyCustomerAlgorithm, xhttp.AmzServerSideEncryptionCopyCustomerKey, xhttp.AmzServerSideEncryptionCopyCustomerKeyMD5} {
					req, err := newTestSignedRequestV4(op.method, op.url, 0, nil, cred.AccessKey, cred.SecretKey, map[string]string{h: "AES256"})
					if err != nil {
						t.Fatal(err)
					}
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					var resp APIErrorResponse
					want := errorCodes.ToAPIErr(ErrInvalidEncryptionParameters)
					if err := xml.Unmarshal(rec.Body.Bytes(), &resp); err != nil || rec.Code != want.HTTPStatusCode || resp.Code != want.Code || resp.Message != want.Description {
						t.Errorf("%s with %s: got %d %q, want %d %s", op.method, h, rec.Code, rec.Body.String(), want.HTTPStatusCode, want.Description)
					}
				}
			}
		},
	})
}

func (d plentySpaceStorage) DiskInfo(ctx context.Context, opts DiskInfoOptions) (DiskInfo, error) {
	di, err := d.StorageAPI.DiskInfo(ctx, opts)
	if err == nil && di.Total > 0 {
		di.Used = di.Total / 10
		di.Free = di.Total - di.Used
	}
	return di, err
}

func TestPutObjectExtractValidatesArchiveEncryption(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t, endpoints: []string{"PutObject"},
		wrapDisk: func(d StorageAPI) StorageAPI { return plentySpaceStorage{StorageAPI: d} },
		objAPITest: func(obj ObjectLayer, instance, bucket string, _ http.Handler, cred auth.Credentials, t *testing.T) {
			oldKMS, oldTLS := GlobalKMS, globalIsTLS
			GlobalKMS, globalIsTLS = kms.NewStub("archive-key"), true
			defer func() { GlobalKMS, globalIsTLS = oldKMS, oldTLS }()
			api := objectAPIHandlers{ObjectAPI: func() ObjectLayer { return obj }}
			router := mux.NewRouter()
			router.Methods(http.MethodPut).Path("/{bucket}/{object:.+}").HandlerFunc(s3APIMiddleware(api.PutObjectExtractHandler))
			var empty bytes.Buffer
			if err := tar.NewWriter(&empty).Close(); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name, header, value string
				empty, ignore       bool
				want                int
			}{
				{"empty-valid", xhttp.AmzServerSideEncryption, "AES256", true, false, http.StatusOK},
				{"file-valid", xhttp.AmzServerSideEncryption, "AES256", false, true, http.StatusOK},
				{"empty-invalid", xhttp.AmzServerSideEncryption, "aes256", true, false, http.StatusBadRequest},
				{"file-invalid", xhttp.AmzServerSideEncryption, "aes256", false, false, http.StatusBadRequest},
				{"file-ignore-errors", xhttp.AmzServerSideEncryption, "aes256", false, true, http.StatusBadRequest},
				{"empty-copy-headers", xhttp.AmzServerSideEncryptionCopyCustomerAlgorithm, "AES256", true, true, http.StatusBadRequest},
				{"file-incomplete-sse-c", xhttp.AmzServerSideEncryptionCustomerAlgorithm, "AES256", false, true, http.StatusBadRequest},
			} {
				t.Run(instance+"/"+tc.name, func(t *testing.T) {
					body := empty.Bytes()
					if !tc.empty {
						var err error
						if body, err = newTestTarArchive(tc.name, []byte("archive entry")); err != nil {
							t.Fatal(err)
						}
					}
					headers := map[string]string{xhttp.AmzSnowballExtract: "true", tc.header: tc.value}
					if tc.ignore {
						headers[xhttp.MinIOSnowballIgnoreErrors] = "true"
					}
					req, err := newTestSignedRequestV4(http.MethodPut, getPutObjectURL("", bucket, "archive.tar"),
						int64(len(body)), bytes.NewReader(body), cred.AccessKey, cred.SecretKey, headers)
					if err != nil {
						t.Fatal(err)
					}
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					if rec.Code != tc.want {
						t.Errorf("extract returned %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
					}
					if tc.empty {
						return
					}
					info, err := obj.GetObjectInfo(t.Context(), bucket, tc.name, ObjectOptions{})
					if tc.want == http.StatusOK {
						if err != nil || !crypto.S3.IsEncrypted(info.UserDefined) {
							t.Errorf("expected an SSE-S3 object, got error %v", err)
						}
					} else if !isErrObjectNotFound(err) {
						t.Errorf("after rejected upload: got %v, want object not found", err)
					}
				})
			}
		},
	})
}

func TestCopyAndAutoExtractSSEPolicyConditionUsesClientHeaders(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t:         t,
		endpoints: []string{"CopyObject", "PutObject", "GetObject", "NewMultipart"},
		wrapDisk:  func(d StorageAPI) StorageAPI { return plentySpaceStorage{StorageAPI: d} },
		objAPITest: func(obj ObjectLayer, instanceType, bucket string, apiRouter http.Handler, rootCred auth.Credentials, t *testing.T) {
			oldKMS, oldTLS := GlobalKMS, globalIsTLS
			GlobalKMS, globalIsTLS = kms.NewStub("default-key"), true
			defer func() { GlobalKMS, globalIsTLS = oldKMS, oldTLS }()

			// Enable default SSE-S3 encryption on the bucket.
			encXML := []byte(`<ServerSideEncryptionConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`)
			if _, err := globalBucketMetadataSys.Update(t.Context(), bucket, bucketSSEConfig, encXML); err != nil {
				t.Fatalf("%s: failed to configure bucket SSE: %v", instanceType, err)
			}

			// Seed a source object as root.
			srcPayload := []byte("source payload")
			putReq, err := newTestSignedRequestV4(http.MethodPut, getPutObjectURL("", bucket, "src/plain.txt"),
				int64(len(srcPayload)), bytes.NewReader(srcPayload), rootCred.AccessKey, rootCred.SecretKey, nil)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			apiRouter.ServeHTTP(rec, putReq)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: seed PUT status %d: %s", instanceType, rec.Code, rec.Body.String())
			}

			// Policy requires the client itself to supply x-amz-server-side-encryption.
			user := createTestPolicyUser(t, fmt.Sprintf(`{
				"Version":"2012-10-17",
				"Statement":[
					{
						"Effect":"Allow",
						"Action":["s3:GetObject","s3:PutObject"],
						"Resource":"arn:aws:s3:::%s/*"
					},
					{
						"Effect":"Deny",
						"Action":"s3:PutObject",
						"Resource":"arn:aws:s3:::%s/*",
						"Condition":{"Null":{"s3:x-amz-server-side-encryption":"true"}}
					}
				]
			}`, bucket, bucket))

			for _, directive := range []string{"", "REPLACE"} {
				hdrs := map[string]string{
					xhttp.AmzCopySource: SlashSeparator + bucket + "/src/plain.txt",
				}
				if directive != "" {
					hdrs[xhttp.AmzTagDirective] = directive
				}
				req, err := newTestSignedRequestV4(http.MethodPut, getPutObjectURL("", bucket, "dst/denied-"+directive+".txt"),
					0, nil, user.AccessKey, user.SecretKey, hdrs)
				if err != nil {
					t.Fatal(err)
				}
				rec = httptest.NewRecorder()
				apiRouter.ServeHTTP(rec, req)
				if rec.Code != http.StatusForbidden {
					t.Fatalf("%s: CopyObject directive=%q without SSE header got %d, want 403: %s",
						instanceType, directive, rec.Code, rec.Body.String())
				}

				hdrs[xhttp.AmzServerSideEncryption] = xhttp.AmzEncryptionAES
				req, err = newTestSignedRequestV4(http.MethodPut, getPutObjectURL("", bucket, "dst/allowed-"+directive+".txt"),
					0, nil, user.AccessKey, user.SecretKey, hdrs)
				if err != nil {
					t.Fatal(err)
				}
				rec = httptest.NewRecorder()
				apiRouter.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("%s: CopyObject directive=%q with SSE header got %d, want 200: %s",
						instanceType, directive, rec.Code, rec.Body.String())
				}
			}

			// Build a 1-file tar archive for PutObjectExtractHandler.
			var tarBuf bytes.Buffer
			tw := tar.NewWriter(&tarBuf)
			entry := []byte("archived body")
			if err := tw.WriteHeader(&tar.Header{Name: "extracted/item.txt", Mode: 0o644, Size: int64(len(entry))}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(entry); err != nil {
				t.Fatal(err)
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}

			extractRouter := mux.NewRouter()
			api := objectAPIHandlers{ObjectAPI: func() ObjectLayer { return obj }}
			extractRouter.Methods(http.MethodPut).Path("/{bucket}/{object:.+}").
				HeadersRegexp(xhttp.AmzSnowballExtract, "true").
				HandlerFunc(s3APIMiddleware(api.PutObjectExtractHandler))

			tarBytes := tarBuf.Bytes()
			req, err := newTestSignedRequestV4(http.MethodPut, getPutObjectURL("", bucket, "archive.tar"),
				int64(len(tarBytes)), bytes.NewReader(tarBytes), user.AccessKey, user.SecretKey, map[string]string{
					xhttp.AmzSnowballExtract: "true",
				})
			if err != nil {
				t.Fatal(err)
			}
			rec = httptest.NewRecorder()
			extractRouter.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s: PutObjectExtract without SSE header got %d, want 403: %s",
					instanceType, rec.Code, rec.Body.String())
			}

			req, err = newTestSignedRequestV4(http.MethodPut, getPutObjectURL("", bucket, "archive.tar"),
				int64(len(tarBytes)), bytes.NewReader(tarBytes), user.AccessKey, user.SecretKey, map[string]string{
					xhttp.AmzSnowballExtract:      "true",
					xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionAES,
				})
			if err != nil {
				t.Fatal(err)
			}
			rec = httptest.NewRecorder()
			extractRouter.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: PutObjectExtract with SSE header got %d, want 200: %s",
					instanceType, rec.Code, rec.Body.String())
			}

			// Incompatible or malformed SSE headers must fail closed across
			// NewMultipartUpload, CopyObject, and PutObjectExtract (where SSE-KMS
			// headers are rejected upfront with 501 NotImplemented).
			for _, tc := range []struct {
				hdrs            map[string]string
				wantExtractCode int
			}{
				{
					hdrs: map[string]string{
						xhttp.AmzServerSideEncryption:      xhttp.AmzEncryptionAES,
						xhttp.AmzServerSideEncryptionKmsID: "unexpected-key",
					},
					wantExtractCode: http.StatusNotImplemented,
				},
				{
					hdrs: map[string]string{
						xhttp.AmzServerSideEncryption: "aes256",
					},
					wantExtractCode: http.StatusBadRequest,
				},
				{
					hdrs: map[string]string{
						xhttp.AmzServerSideEncryption:                  xhttp.AmzEncryptionAES,
						xhttp.AmzServerSideEncryptionCustomerAlgorithm: xhttp.AmzEncryptionAES,
						xhttp.AmzServerSideEncryptionCustomerKey:       "MzJieXRlc2xvbmdzZWNyZXRrZXltdXN0YmVnaXZlbjE=",
						xhttp.AmzServerSideEncryptionCustomerKeyMD5:    "7PpPLAK26ONlVUGOWlusfg==",
					},
					wantExtractCode: http.StatusBadRequest,
				},
			} {
				badHdrs := tc.hdrs
				mpReq, err := newTestSignedRequestV4(http.MethodPost, getNewMultipartURL("", bucket, "dst/bad-mp.txt"),
					0, nil, rootCred.AccessKey, rootCred.SecretKey, badHdrs)
				if err != nil {
					t.Fatal(err)
				}
				rec = httptest.NewRecorder()
				apiRouter.ServeHTTP(rec, mpReq)
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("%s: NewMultipartUpload with incompatible SSE headers %v got %d, want 400: %s",
						instanceType, badHdrs, rec.Code, rec.Body.String())
				}

				cpHdrs := map[string]string{xhttp.AmzCopySource: SlashSeparator + bucket + "/src/plain.txt"}
				for k, v := range badHdrs {
					cpHdrs[k] = v
				}
				cpReq, err := newTestSignedRequestV4(http.MethodPut, getPutObjectURL("", bucket, "dst/bad-copy.txt"),
					0, nil, rootCred.AccessKey, rootCred.SecretKey, cpHdrs)
				if err != nil {
					t.Fatal(err)
				}
				rec = httptest.NewRecorder()
				apiRouter.ServeHTTP(rec, cpReq)
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("%s: CopyObject with incompatible SSE headers %v got %d, want 400: %s",
						instanceType, badHdrs, rec.Code, rec.Body.String())
				}

				extHdrs := map[string]string{xhttp.AmzSnowballExtract: "true"}
				for k, v := range badHdrs {
					extHdrs[k] = v
				}
				extReq, err := newTestSignedRequestV4(http.MethodPut, getPutObjectURL("", bucket, "archive.tar"),
					int64(len(tarBytes)), bytes.NewReader(tarBytes), rootCred.AccessKey, rootCred.SecretKey, extHdrs)
				if err != nil {
					t.Fatal(err)
				}
				rec = httptest.NewRecorder()
				extractRouter.ServeHTTP(rec, extReq)
				if rec.Code != tc.wantExtractCode {
					t.Fatalf("%s: PutObjectExtract with incompatible SSE headers %v got %d, want %d: %s",
						instanceType, badHdrs, rec.Code, tc.wantExtractCode, rec.Body.String())
				}
			}
		},
	})
}
