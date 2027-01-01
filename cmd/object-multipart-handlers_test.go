// Copyright (c) 2015-2025 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dustin/go-humanize"
	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/config/storageclass"
	"github.com/minio/minio/internal/crypto"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/minio/internal/kms"
)

func TestAPIListObjectPartsStorageClass(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t:         t,
		endpoints: []string{"NewMultipart", "ListObjectParts"},
		objAPITest: func(_ ObjectLayer, instanceType, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
			request := func(method, url string, headers map[string]string, out any) {
				t.Helper()
				req, err := newTestSignedRequestV4(method, url, 0, nil, credentials.AccessKey, credentials.SecretKey, headers)
				if err != nil {
					t.Fatal(err)
				}
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("%s: %s %s: HTTP %d: %s", instanceType, method, url, rec.Code, rec.Body)
				}
				if err := xml.Unmarshal(rec.Body.Bytes(), out); err != nil {
					t.Fatal(err)
				}
			}

			for _, tc := range []struct {
				key     string
				headers map[string]string
				want    string
			}{
				{"default", nil, storageclass.STANDARD},
				{"reduced", map[string]string{xhttp.AmzStorageClass: storageclass.RRS}, storageclass.RRS},
			} {
				var upload InitiateMultipartUploadResponse
				request(http.MethodPost, getNewMultipartURL("", bucket, tc.key), tc.headers, &upload)

				// The storage class is known even before the first part arrives.
				var parts ListPartsResponse
				request(http.MethodGet, getListMultipartURLWithParams("", bucket, tc.key, upload.UploadID, "1", "", ""), nil, &parts)
				if parts.StorageClass != tc.want {
					t.Errorf("%s: ListParts for %s returned storage class %q, want %q", instanceType, tc.key, parts.StorageClass, tc.want)
				}
			}
		},
	})
}

func TestAPIEncryptionResponseHeaders(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t, endpoints: []string{"CopyObjectPart", "NewMultipart", "CompleteMultipart", "CopyObject", "PutObject"},
		objAPITest: func(_ ObjectLayer, backend, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
			const keyID = "reports-key"
			builtin, err := kms.NewBuiltin(keyID, bytes.Repeat([]byte{1}, 32))
			if err != nil {
				t.Fatal(err)
			}
			oldKMS, oldTLS := GlobalKMS, globalIsTLS
			GlobalKMS, globalIsTLS = builtin, true
			defer func() { GlobalKMS, globalIsTLS = oldKMS, oldTLS }()
			putCopyChecksumSource(t, router, cred, bucket, "source", []byte("report"), nil)

			aes := map[string]string{xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionAES}
			kmsKey := map[string]string{
				xhttp.AmzServerSideEncryption:           xhttp.AmzEncryptionKMS,
				xhttp.AmzServerSideEncryptionKmsID:      crypto.ARNPrefix + keyID,
				xhttp.AmzServerSideEncryptionKmsContext: base64.StdEncoding.EncodeToString([]byte(`{"team":"reports"}`)),
			}
			customer := attributesPartsSSECHeaders(bytes.Repeat([]byte{2}, 32))
			customerReply := maps.Clone(customer)
			delete(customerReply, xhttp.AmzServerSideEncryptionCustomerKey)
			for _, tc := range []struct {
				name                          string
				request, part, want, complete map[string]string
			}{
				{"none", nil, nil, nil, nil},
				{"SSE-S3", aes, nil, aes, aes},
				{"SSE-KMS", kmsKey, nil, kmsKey, kmsKey},
				{"SSE-C", customer, customer, customerReply, nil},
			} {
				t.Run(backend+"/"+tc.name, func(t *testing.T) {
					send := func(operation, method, target string, body []byte, want map[string]string, headers ...map[string]string) []byte {
						t.Helper()
						request := make(map[string]string)
						for _, h := range headers {
							maps.Copy(request, h)
						}
						rec := attributesPartsSignedRequest(t, router, cred, method, target, body, request)
						if rec.Code != http.StatusOK {
							t.Fatalf("%s: HTTP %d: %s", operation, rec.Code, rec.Body)
						}
						got := make(map[string]string)
						for name := range rec.Header() {
							if strings.HasPrefix(name, xhttp.AmzServerSideEncryption) {
								got[name] = rec.Header().Get(name)
							}
						}
						if !maps.Equal(got, want) {
							t.Errorf("%s returned encryption headers %v, want %v", operation, got, want)
						}
						return rec.Body.Bytes()
					}
					copySource := map[string]string{xhttp.AmzCopySource: SlashSeparator + bucket + "/source"}
					send("CopyObject", http.MethodPut, getCopyObjectURL("", bucket, tc.name+"-copy"), nil, tc.want, copySource, tc.request)

					object := tc.name + "-multipart"
					var upload InitiateMultipartUploadResponse
					if err := xml.Unmarshal(send("CreateMultipartUpload", http.MethodPost, getNewMultipartURL("", bucket, object), nil, tc.want, tc.request), &upload); err != nil {
						t.Fatal(err)
					}
					var part CopyObjectPartResponse
					if err := xml.Unmarshal(send("UploadPartCopy", http.MethodPut, getCopyObjectPartURL("", bucket, object, upload.UploadID, "1"), nil, tc.want, copySource, tc.part), &part); err != nil {
						t.Fatal(err)
					}
					body, err := xml.Marshal(CompleteMultipartUpload{Parts: []CompletePart{{PartNumber: 1, ETag: part.ETag}}})
					if err != nil {
						t.Fatal(err)
					}
					send("CompleteMultipartUpload", http.MethodPost, getCompleteMultipartUploadURL("", bucket, object, upload.UploadID), body, tc.complete)
				})
			}
		},
	})
}

func TestValidateCompletePartNumbers(t *testing.T) {
	for _, tc := range []struct {
		number int
		want   APIErrorCode
	}{
		{-1, ErrInvalidPart},
		{0, ErrInvalidPart},
		{1, ErrNone},
		{globalMaxPartID, ErrNone},
		{globalMaxPartID + 1, ErrInvalidMaxParts},
	} {
		got := validateCompletePartNumbers([]CompletePart{{PartNumber: tc.number}})
		if got != tc.want {
			t.Errorf("part number %d: got %v, want %v", tc.number, got, tc.want)
		}
	}
}

// Completion accepts strictly increasing part numbers in the upload range,
// including gaps. Rejected lists must leave the upload available for retry.
func TestAPICompleteMultipartHandlerPartOrder(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t:          t,
		objAPITest: testAPICompleteMultipartHandlerPartOrder,
		endpoints:  []string{"NewMultipart", "PutObjectPart", "CompleteMultipart"},
	})
}

func testAPICompleteMultipartHandlerPartOrder(obj ObjectLayer, instanceType, bucketName string, apiRouter http.Handler,
	credentials auth.Credentials, t *testing.T,
) {
	ctx := context.Background()

	// Every uploaded part is >= the minimum part size so that a part is never
	// rejected for being too small when it is not the last one.
	partData := strings.Repeat("a", 5*humanize.MiByte)
	partETag := getMD5Hash([]byte(partData))

	testCases := []struct {
		name string
		// Part numbers uploaded before the completion request.
		upload []int
		// Part numbers listed in the completion request, in this order.
		complete           []int
		expectedRespStatus int
		// Only checked when expectedRespStatus is not http.StatusOK.
		expectedErr APIErrorCode
	}{
		// Defect reproduction. A duplicated part number is the case that
		// sort.SliceIsSorted() used to accept, because its '<' predicate treats
		// equal neighbors as sorted. Each of these assembled the same part into
		// the object more than once, inflating it past what was uploaded.
		{
			name:               "duplicate-part",
			upload:             []int{1},
			complete:           []int{1, 1},
			expectedRespStatus: http.StatusBadRequest,
			expectedErr:        ErrInvalidPartOrder,
		},
		{
			name:               "trailing-duplicate",
			upload:             []int{1, 2},
			complete:           []int{1, 2, 2},
			expectedRespStatus: http.StatusBadRequest,
			expectedErr:        ErrInvalidPartOrder,
		},
		{
			name:               "duplicate-max-part-number",
			upload:             []int{globalMaxPartID},
			complete:           []int{globalMaxPartID, globalMaxPartID},
			expectedRespStatus: http.StatusBadRequest,
			expectedErr:        ErrInvalidPartOrder,
		},

		// Regression guard. Ordering violations that were already rejected
		// before the fix and must stay rejected with the same error.
		{
			name:               "descending",
			upload:             []int{1, 2},
			complete:           []int{2, 1},
			expectedRespStatus: http.StatusBadRequest,
			expectedErr:        ErrInvalidPartOrder,
		},
		{
			name:               "repeat-after-increase",
			upload:             []int{1, 2},
			complete:           []int{1, 2, 1},
			expectedRespStatus: http.StatusBadRequest,
			expectedErr:        ErrInvalidPartOrder,
		},

		{
			name:               "part-below-minimum",
			upload:             []int{1},
			complete:           []int{0, 1},
			expectedRespStatus: http.StatusBadRequest,
			expectedErr:        ErrInvalidPart,
		},
		{
			name:               "part-above-maximum",
			upload:             []int{1},
			complete:           []int{1, globalMaxPartID + 1},
			expectedRespStatus: http.StatusBadRequest,
			expectedErr:        ErrInvalidMaxParts,
		},
		{
			name:               "empty-parts",
			upload:             []int{1},
			complete:           nil,
			expectedRespStatus: http.StatusBadRequest,
			expectedErr:        ErrMissingPart,
		},

		// Valid part numbers need not start at 1 or be consecutive.
		{
			name:               "single-part",
			upload:             []int{1},
			complete:           []int{1},
			expectedRespStatus: http.StatusOK,
		},
		{
			name:               "strictly-increasing",
			upload:             []int{1, 2},
			complete:           []int{1, 2},
			expectedRespStatus: http.StatusOK,
		},
		{
			name:               "non-consecutive",
			upload:             []int{1, 3},
			complete:           []int{1, 3},
			expectedRespStatus: http.StatusOK,
		},
		{
			name:               "gap-not-starting-at-one",
			upload:             []int{5, 9},
			complete:           []int{5, 9},
			expectedRespStatus: http.StatusOK,
		},
		{
			name:               "single-part-not-one",
			upload:             []int{3},
			complete:           []int{3},
			expectedRespStatus: http.StatusOK,
		},
		{
			name:               "part-number-bounds",
			upload:             []int{1, globalMaxPartID},
			complete:           []int{1, globalMaxPartID},
			expectedRespStatus: http.StatusOK,
		},
	}

	// completeReq issues a CompleteMultipartUpload request listing partNumbers
	// in the given order and returns the recorded response.
	completeReq := func(objectName, uploadID string, partNumbers []int) *httptest.ResponseRecorder {
		t.Helper()

		completeUploads := &CompleteMultipartUpload{}
		for _, partNumber := range partNumbers {
			completeUploads.Parts = append(completeUploads.Parts, CompletePart{
				PartNumber: partNumber,
				ETag:       partETag,
			})
		}
		completeBytes, err := xml.Marshal(completeUploads)
		if err != nil {
			t.Fatalf("%s: error XML encoding of parts: %v", instanceType, err)
		}

		req, err := newTestSignedRequestV4(http.MethodPost,
			getCompleteMultipartUploadURL("", bucketName, objectName, uploadID),
			int64(len(completeBytes)), bytes.NewReader(completeBytes),
			credentials.AccessKey, credentials.SecretKey, nil)
		if err != nil {
			t.Fatalf("%s: failed to create HTTP request for CompleteMultipartUpload: %v", instanceType, err)
		}

		rec := httptest.NewRecorder()
		apiRouter.ServeHTTP(rec, req)
		return rec
	}

	for i, testCase := range testCases {
		objectName := fmt.Sprintf("test-part-order-%d-%s", i, testCase.name)

		res, err := obj.NewMultipartUpload(ctx, bucketName, objectName, ObjectOptions{})
		if err != nil {
			t.Fatalf("%s: %s: failed to initiate multipart upload: %v", instanceType, testCase.name, err)
		}
		for _, partNumber := range testCase.upload {
			_, err = obj.PutObjectPart(ctx, bucketName, objectName, res.UploadID, partNumber,
				mustGetPutObjReader(t, strings.NewReader(partData), int64(len(partData)), partETag, ""), ObjectOptions{})
			if err != nil {
				t.Fatalf("%s: %s: failed to upload part %d: %v", instanceType, testCase.name, partNumber, err)
			}
		}

		rec := completeReq(objectName, res.UploadID, testCase.complete)
		if rec.Code != testCase.expectedRespStatus {
			t.Errorf("%s: %s: expected response status %d, got %d: %s",
				instanceType, testCase.name, testCase.expectedRespStatus, rec.Code, rec.Body.String())
		}

		objInfo, statErr := obj.GetObjectInfo(ctx, bucketName, objectName, ObjectOptions{})

		if testCase.expectedRespStatus != http.StatusOK {
			var errResp APIErrorResponse
			if err = xml.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
				t.Errorf("%s: %s: failed parsing error response %s: %v",
					instanceType, testCase.name, rec.Body.String(), err)
			} else if wantCode := getAPIError(testCase.expectedErr).Code; errResp.Code != wantCode {
				t.Errorf("%s: %s: expected error code %s, got %s",
					instanceType, testCase.name, wantCode, errResp.Code)
			}
			// A rejected completion must not have touched the target object.
			if statErr == nil {
				t.Errorf("%s: %s: expected no object to be created, found one of size %d",
					instanceType, testCase.name, objInfo.Size)
			} else if !isErrObjectNotFound(statErr) {
				t.Errorf("%s: %s: expected ObjectNotFound after a rejected completion, got %v",
					instanceType, testCase.name, statErr)
			}

			// The rejection must also leave the upload itself untouched, so
			// that a client can retry with a well formed list. testCase.upload
			// is always strictly increasing, so it is the corrected list.
			retry := completeReq(objectName, res.UploadID, testCase.upload)
			if retry.Code != http.StatusOK {
				t.Errorf("%s: %s: expected the upload to survive a rejected completion, retry got %d: %s",
					instanceType, testCase.name, retry.Code, retry.Body.String())
				continue
			}
			objInfo, statErr = obj.GetObjectInfo(ctx, bucketName, objectName, ObjectOptions{})
			if statErr != nil {
				t.Errorf("%s: %s: expected the object to exist after the retry: %v", instanceType, testCase.name, statErr)
				continue
			}
			if wantSize := int64(len(testCase.upload) * len(partData)); objInfo.Size != wantSize {
				t.Errorf("%s: %s: expected the retried object to be %d bytes, got %d",
					instanceType, testCase.name, wantSize, objInfo.Size)
			}
			continue
		}

		if statErr != nil {
			t.Errorf("%s: %s: expected the object to exist after completion: %v", instanceType, testCase.name, statErr)
			continue
		}
		if wantSize := int64(len(testCase.complete) * len(partData)); objInfo.Size != wantSize {
			t.Errorf("%s: %s: expected the completed object to be %d bytes, got %d",
				instanceType, testCase.name, wantSize, objInfo.Size)
		}
	}
}
