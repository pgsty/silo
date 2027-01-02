// Copyright (c) 2026 baisiqi6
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
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/event"
)

func notificationFilterConfigXML(arn event.ARN, ruleName, value string) []byte {
	return []byte(`<NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
   <QueueConfiguration>
      <Id>rule-1</Id>
      <Filter>
         <S3Key>
            <FilterRule>
               <Name>` + ruleName + `</Name>
               <Value>` + value + `</Value>
            </FilterRule>
         </S3Key>
      </Filter>
      <Queue>` + arn.String() + `</Queue>
      <Event>s3:ObjectCreated:Put</Event>
   </QueueConfiguration>
</NotificationConfiguration>`)
}

func TestPutBucketNotificationFilterValueValidation(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t:         t,
		endpoints: []string{"PutBucketNotification", "GetBucketNotification"},
		objAPITest: func(_ ObjectLayer, backend, bucket string, api http.Handler, cred auth.Credentials, t *testing.T) {
			oldNotifier := globalEventNotifier
			globalEventNotifier = NewEventNotifier(t.Context())
			defer func() { globalEventNotifier = oldNotifier }()

			target := startupWebhook{}
			if err := globalEventNotifier.targetList.Add(target); err != nil {
				t.Fatal(err)
			}
			arn := target.ID().ToARN(globalSite.Region())
			notifURL := getPutNotificationURL("", bucket)

			put := func(body []byte, want int) *httptest.ResponseRecorder {
				t.Helper()
				req, err := newTestSignedRequestV4(http.MethodPut, notifURL, int64(len(body)), bytes.NewReader(body), cred.AccessKey, cred.SecretKey, nil)
				if err != nil {
					t.Fatal(err)
				}
				rec := httptest.NewRecorder()
				api.ServeHTTP(rec, req)
				if rec.Code != want {
					t.Fatalf("%s: PUT %s status = %d, want %d: %s", backend, notifURL, rec.Code, want, rec.Body)
				}
				return rec
			}

			// Install a valid notification rule first so we verify rejected PUTs leave it intact.
			validBody := notificationFilterConfigXML(arn, "prefix", "images/")
			put(validBody, http.StatusOK)

			for _, tc := range []struct {
				name     string
				ruleName string
				value    string
			}{
				{"parent-segment", "prefix", "../bad"},
				{"dot-segment", "prefix", "dir/."},
				{"backslash", "prefix", `bad\key`},
				{"too-long", "suffix", strings.Repeat("a", 1025)},
			} {
				t.Run(backend+"/"+tc.name, func(t *testing.T) {
					rec := put(notificationFilterConfigXML(arn, tc.ruleName, tc.value), http.StatusBadRequest)
					if code := apiErrorCode(t, rec); code != "InvalidArgument" {
						t.Fatalf("%s: error code = %q, want InvalidArgument", backend, code)
					}
				})
			}

			// Confirm the previously installed valid configuration is unchanged.
			getReq, err := newTestSignedRequestV4(http.MethodGet, notifURL, 0, nil, cred.AccessKey, cred.SecretKey, nil)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, getReq)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: GET status = %d, want 200: %s", backend, rec.Code, rec.Body)
			}
			var got event.Config
			if err := xml.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if len(got.QueueList) != 1 || len(got.QueueList[0].Filter.RuleList.Rules) != 1 || got.QueueList[0].Filter.RuleList.Rules[0].Value != "images/" {
				t.Fatalf("%s: existing valid notification config changed: %+v", backend, got.QueueList)
			}
		},
	})
}

func TestLegacyInvalidNotificationFilterRemainsRepairable(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t:         t,
		endpoints: []string{"PutBucketNotification", "GetBucketNotification"},
		objAPITest: func(obj ObjectLayer, backend, bucket string, api http.Handler, cred auth.Credentials, t *testing.T) {
			oldNotifier := globalEventNotifier
			globalEventNotifier = NewEventNotifier(t.Context())
			defer func() { globalEventNotifier = oldNotifier }()

			target := startupWebhook{}
			if err := globalEventNotifier.targetList.Add(target); err != nil {
				t.Fatal(err)
			}
			arn := target.ID().ToARN(globalSite.Region())
			legacyXML := notificationFilterConfigXML(arn, "prefix", `legacy\path`)

			// Persist a legacy .metadata.bin written by an older build that did not validate filter values.
			meta, err := readBucketMetadata(t.Context(), obj, bucket)
			if err != nil {
				t.Fatal(err)
			}
			meta.NotificationConfigXML = legacyXML
			meta.NotificationConfigUpdatedAt = UTCNow()
			data := make([]byte, 4, meta.Msgsize()+4)
			binary.LittleEndian.PutUint16(data[0:2], bucketMetadataFormat)
			binary.LittleEndian.PutUint16(data[2:4], bucketMetadataVersion)
			data, err = meta.MarshalMsg(data)
			if err != nil {
				t.Fatal(err)
			}
			if err := saveConfig(t.Context(), obj, pathJoin(bucketMetaPrefix, bucket, bucketMetadataFile), data); err != nil {
				t.Fatal(err)
			}
			globalBucketMetadataSys.Remove(bucket)

			// Persisted metadata must still load and be inspectable via GetBucketNotification.
			notifURL := getPutNotificationURL("", bucket)
			getReq, err := newTestSignedRequestV4(http.MethodGet, notifURL, 0, nil, cred.AccessKey, cred.SecretKey, nil)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, getReq)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: GET legacy notification status = %d, want 200: %s", backend, rec.Code, rec.Body)
			}
			var got event.Config
			if err := xml.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if len(got.QueueList) != 1 || got.QueueList[0].Filter.RuleList.Rules[0].Value != `legacy\path` {
				t.Fatalf("%s: unexpected legacy notification config: %+v", backend, got.QueueList)
			}

			// Operator must be able to replace and clear the legacy configuration.
			for _, body := range [][]byte{
				notificationFilterConfigXML(arn, "prefix", "repaired/"),
				[]byte(`<NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></NotificationConfiguration>`),
			} {
				putReq, err := newTestSignedRequestV4(http.MethodPut, notifURL, int64(len(body)), bytes.NewReader(body), cred.AccessKey, cred.SecretKey, nil)
				if err != nil {
					t.Fatal(err)
				}
				putRec := httptest.NewRecorder()
				api.ServeHTTP(putRec, putReq)
				if putRec.Code != http.StatusOK {
					t.Fatalf("%s: repair PUT status = %d, want 200: %s", backend, putRec.Code, putRec.Body)
				}
			}
		},
	})
}
