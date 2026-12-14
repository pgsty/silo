// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio/internal/auth"
	objectlock "github.com/minio/minio/internal/bucket/object/lock"
	xhttp "github.com/minio/minio/internal/http"
)

func setTestBucketDefaultRetention(t *testing.T, bucket, mode string) {
	t.Helper()
	enableBucketObjectLock(t, bucket)
	if mode == "" {
		return
	}
	meta, err := globalBucketMetadataSys.Get(bucket)
	if err != nil {
		t.Fatal(err)
	}
	meta.ObjectLockConfigXML = fmt.Appendf(nil, `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>%s</Mode><Days>2</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, mode)
	if err := meta.parseAllConfigs(t.Context(), newObjectLayerFn()); err != nil {
		t.Fatal(err)
	}
	globalBucketMetadataSys.Set(bucket, meta)
}

func TestAPIObjectLockDefaultRetentionWithLegalHold(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t:         t,
		endpoints: []string{"NewMultipart", "PutObjectPart", "CompleteMultipart", "CopyObject", "PutObject", "DeleteObject"},
		objAPITest: func(obj ObjectLayer, instanceType, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
			data := []byte("default retention and legal hold are independent")
			putCopyChecksumSource(t, router, cred, bucket, "source", data, nil)
			for _, mode := range []string{"GOVERNANCE", "COMPLIANCE", ""} {
				setTestBucketDefaultRetention(t, bucket, mode)
				for _, hold := range []string{"ON", "OFF"} {
					for _, operation := range []string{"put", "copy", "multipart"} {
						t.Run(instanceType+"/"+mode+"/"+hold+"/"+operation, func(t *testing.T) {
							object := mode + "-" + hold + "-" + operation
							headers := map[string]string{xhttp.AmzObjectLockLegalHold: hold}
							// The stored retention date carries millisecond precision.
							before := UTCNow().Truncate(time.Millisecond)
							switch operation {
							case "put":
								putCopyChecksumSource(t, router, cred, bucket, object, data, headers)
							case "copy":
								rec := federatedCopyRequest(t, router, cred, bucket, "source", bucket, object, headers)
								if rec.Code != http.StatusOK {
									t.Fatalf("copy: %d %s", rec.Code, rec.Body.String())
								}
							case "multipart":
								putFederationMultipartSource(t, router, cred, bucket, object, [][]byte{data}, headers)
							}
							info, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
							if err != nil {
								t.Fatal(err)
							}
							ret := objectlock.GetObjectRetentionMeta(info.UserDefined)
							if string(ret.Mode) != mode {
								t.Errorf("stored retention mode = %q, want %q", ret.Mode, mode)
							}
							if mode != "" && (ret.RetainUntilDate.Before(before.Add(48*time.Hour)) || ret.RetainUntilDate.After(UTCNow().Add(48*time.Hour))) {
								t.Errorf("default retention date = %s, want write time + 2 days", ret.RetainUntilDate)
							}
							if got := objectlock.GetObjectLegalHoldMeta(info.UserDefined).Status; string(got) != hold {
								t.Errorf("stored legal hold = %q, want %q", got, hold)
							}
							if mode == "COMPLIANCE" && hold == "OFF" {
								req, err := newTestSignedRequestV4(http.MethodDelete, getPutObjectURL("", bucket, object)+"?versionId="+info.VersionID, 0, nil, cred.AccessKey, cred.SecretKey, nil)
								if err != nil {
									t.Fatal(err)
								}
								rec := httptest.NewRecorder()
								router.ServeHTTP(rec, req)
								if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "InvalidRequest") {
									t.Errorf("version DELETE must enforce retention: %d %s", rec.Code, rec.Body.String())
								}
							}
						})
					}
				}
			}
		},
	})
}

func newObjectLockPostRequest(t *testing.T, bucket, prefix string, signer auth.Credentials, lockFields map[string]string, fanOut bool) (*http.Request, []string) {
	t.Helper()
	now, region := UTCNow(), globalMinioDefaultRegion
	var form struct {
		Expiration string     `json:"expiration"`
		Conditions [][]string `json:"conditions"`
	}
	if err := json.Unmarshal(buildGenericPolicy(now, signer.AccessKey, region, bucket, prefix, false), &form); err != nil {
		t.Fatal(err)
	}
	fields := make(map[string]string)
	for name, value := range lockFields {
		form.Conditions = append(form.Conditions, []string{"eq", "$" + strings.ToLower(name), value})
		fields[name] = value
	}
	keys := []string{prefix + "/upload.txt"}
	if fanOut {
		for _, cond := range form.Conditions {
			if cond[1] == "$key" {
				cond[0], cond[2] = "starts-with", prefix+"/"
			}
		}
		form.Conditions = append(form.Conditions, []string{"starts-with", "$" + postPolicyFanOutList, ""})
		keys = []string{prefix + "/a.txt", prefix + "/b.txt"}
		fields[postPolicyFanOutList] = fmt.Sprintf(`{"key":%q} {"key":%q}`, keys[0], keys[1])
	}
	doc, err := json.Marshal(form)
	if err != nil {
		t.Fatal(err)
	}
	req, err := newPostRequestV4Generic("", bucket, prefix, []byte("report"),
		signer.AccessKey, signer.SecretKey, region, now, doc, fields, false, false, false)
	if err != nil {
		t.Fatal(err)
	}
	return req, keys
}

func TestAPIObjectLockPostPolicy(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t, endpoints: []string{"PostPolicy"},
		wrapDisk: func(d StorageAPI) StorageAPI { return plentySpaceStorage{StorageAPI: d} },
		objAPITest: func(obj ObjectLayer, backend, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
			writer := createTestPolicyUser(t, fmt.Sprintf(`{"Version":"2012-10-17","Statement":[
				{"Effect":"Allow","Action":["s3:PutObject","s3:PutObjectFanOut"],"Resource":"arn:aws:s3:::%[1]s/*"},
				{"Effect":"Allow","Action":"s3:PutObjectLegalHold","Resource":[
					"arn:aws:s3:::%[1]s/held/*","arn:aws:s3:::%[1]s/limited/upload.txt","arn:aws:s3:::%[1]s/limited/a.txt"]}
			]}`, bucket))
			until := UTCNow().Add(72 * time.Hour).Truncate(time.Second).Add(789 * time.Millisecond)
			retention := map[string]string{
				xhttp.AmzObjectLockMode:            "Governance",
				xhttp.AmzObjectLockRetainUntilDate: until.Format(time.RFC3339Nano),
			}
			hold := map[string]string{xhttp.AmzObjectLockLegalHold: "on"}
			t.Run(backend+"/disabled", func(t *testing.T) {
				req, _ := newObjectLockPostRequest(t, bucket, "disabled", root, hold, false)
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				want := errorCodes.ToAPIErr(ErrInvalidBucketObjectLockConfiguration)
				if rec.Code != want.HTTPStatusCode || apiErrorCode(t, rec) != want.Code {
					t.Fatalf("POST to bucket without lock: %d %s", rec.Code, rec.Body.String())
				}
			})
			setTestBucketDefaultRetention(t, bucket, "COMPLIANCE")
			for _, tc := range []struct {
				prefix string
				signer auth.Credentials
				fields map[string]string
				fanOut bool
				status int
				mode   objectlock.RetMode
				hold   objectlock.LegalHoldStatus
			}{
				{"default", writer, nil, false, http.StatusNoContent, objectlock.RetCompliance, ""},
				{"held", writer, hold, false, http.StatusNoContent, objectlock.RetCompliance, objectlock.LegalHoldOn},
				{"explicit", root, retention, false, http.StatusNoContent, objectlock.RetGovernance, ""},
				{"no-retention", writer, retention, false, http.StatusForbidden, "", ""},
				{"no-hold", writer, hold, false, http.StatusForbidden, "", ""},
				{"copies", writer, nil, true, http.StatusOK, objectlock.RetCompliance, ""},
				{"held/copies", writer, hold, true, http.StatusOK, objectlock.RetCompliance, objectlock.LegalHoldOn},
				{"explicit/copies", root, retention, true, http.StatusOK, objectlock.RetGovernance, ""},
				{"limited", writer, hold, true, http.StatusForbidden, "", ""},
			} {
				t.Run(backend+"/"+tc.prefix, func(t *testing.T) {
					req, keys := newObjectLockPostRequest(t, bucket, tc.prefix, tc.signer, tc.fields, tc.fanOut)
					before := UTCNow().Truncate(time.Millisecond)
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					if rec.Code != tc.status {
						t.Fatalf("POST status %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
					}
					for _, key := range keys {
						info, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{})
						if tc.status == http.StatusForbidden {
							if !isErrObjectNotFound(err) {
								t.Errorf("expected %q to be absent, got %v", key, err)
							}
							continue
						}
						if err != nil {
							t.Fatal(err)
						}
						ret := objectlock.GetObjectRetentionMeta(info.UserDefined)
						if ret.Mode != tc.mode {
							t.Errorf("%q: mode %q, want %q", key, ret.Mode, tc.mode)
						}
						if tc.mode == objectlock.RetGovernance {
							if !ret.RetainUntilDate.Equal(until) {
								t.Errorf("%q: explicit deadline %v, want %v", key, ret.RetainUntilDate, until)
							}
						} else if ret.RetainUntilDate.Before(before.Add(48*time.Hour)) || ret.RetainUntilDate.After(UTCNow().Add(48*time.Hour)) {
							t.Errorf("%q: expected two days of retention, got %v", key, ret.RetainUntilDate)
						}
						if got := objectlock.GetObjectLegalHoldMeta(info.UserDefined).Status; got != tc.hold {
							t.Errorf("%q: legal hold %q, want %q", key, got, tc.hold)
						}
					}
				})
			}
		},
	})
}

func TestObjectLockDefaultRetentionBoundaries(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t,
		objAPITest: func(obj ObjectLayer, instanceType, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
			setTestBucketDefaultRetention(t, bucket, "COMPLIANCE")
			for _, tc := range []struct {
				name                      string
				replica, marker, explicit bool
				retentionErr, holdErr     APIErrorCode
				wantMode                  objectlock.RetMode
				wantErr                   APIErrorCode
			}{
				{name: "trusted replica", replica: true},
				{name: "marker-only ordinary write", marker: true, wantMode: objectlock.RetCompliance},
				{name: "explicit retention", explicit: true, wantMode: objectlock.RetGovernance},
				{name: "retention permission denied", retentionErr: ErrAccessDenied, wantErr: ErrAccessDenied},
				{name: "legal hold permission denied", holdErr: ErrAccessDenied, wantErr: ErrAccessDenied},
			} {
				t.Run(instanceType+"/"+tc.name, func(t *testing.T) {
					r := httptest.NewRequest(http.MethodPut, "http://minio.local/"+bucket+"/object", nil)
					r.Header.Set(xhttp.AmzObjectLockLegalHold, "OFF")
					if tc.marker {
						r.Header.Set(xhttp.MinIOSourceReplicationRequest, "true")
					}
					until := UTCNow().Add(24 * time.Hour).Truncate(time.Second).Add(789 * time.Millisecond)
					if tc.explicit {
						r.Header.Set(xhttp.AmzObjectLockMode, "GOVERNANCE")
						r.Header.Set(xhttp.AmzObjectLockRetainUntilDate, until.Format(time.RFC3339Nano))
					}
					mode, date, _, code := checkPutObjectLockAllowed(t.Context(), r, bucket, "object", obj.GetObjectInfo, tc.retentionErr, tc.holdErr, tc.replica)
					if code != tc.wantErr || mode != tc.wantMode {
						t.Fatalf("got mode %s error %s, want mode %s error %s", mode, niceError(code), tc.wantMode, niceError(tc.wantErr))
					}
					if tc.explicit && !date.Equal(until) {
						t.Errorf("explicit retention lost precision: %s != %s", date, until)
					}
					if tc.replica && !date.IsZero() {
						t.Errorf("replica acquired a destination default: %s", date)
					}
				})
			}
		},
	})
}
