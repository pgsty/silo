// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later

package lifecycle

import (
	"encoding/xml"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio/internal/bucket/object/lock"
)

func TestAbortIncompleteMultipartUpload(t *testing.T) {
	const action = "<AbortIncompleteMultipartUpload><DaysAfterInitiation>7</DaysAfterInitiation></AbortIncompleteMultipartUpload>"
	const prefix = "<Filter><Prefix>uploads/</Prefix></Filter>"
	for _, tc := range []struct {
		name, filter, value string
		ok                  bool
	}{
		{"all", "<Filter/>", action, true},
		{"prefix", prefix, action, true},
		{"legacy-prefix", "<Prefix>uploads/</Prefix>", action, true},
		{"combined", prefix, action + "<Expiration><Days>35</Days></Expiration>", true},
		{"tag", "<Filter><Tag><Key>k</Key><Value>v</Value></Tag></Filter>", action, false},
		{"and", "<Filter><And><Prefix>p</Prefix><Tag><Key>k</Key><Value>v</Value></Tag></And></Filter>", action, false},
		{"size", "<Filter><ObjectSizeLessThan>50</ObjectSizeLessThan></Filter>", action, false},
		{"none", prefix, "<AbortIncompleteMultipartUpload/>", false},
		{"zero", prefix, strings.Replace(action, "7", "0", 1), false},
		{"negative", prefix, strings.Replace(action, "7", "-1", 1), false},
		{"overflow", prefix, strings.Replace(action, "7", "2147483648", 1), false},
		{"duplicate-day", prefix, strings.Replace(action, "7", "7</DaysAfterInitiation><DaysAfterInitiation>1", 1), false},
		{"duplicate-rule-action", prefix, action + action, false},
		{"unexpected", prefix, strings.Replace(action, "<Days", "<Unknown/><Days", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := "<LifecycleConfiguration><Rule><ID>clean</ID><Status>Enabled</Status>" + tc.filter + tc.value + "</Rule></LifecycleConfiguration>"
			lc, err := ParseLifecycleConfig(strings.NewReader(input))
			if err == nil {
				err = lc.Validate(lock.Retention{})
			}
			if (err == nil) != tc.ok {
				t.Fatalf("accepted=%v, want %v (%v)", err == nil, tc.ok, err)
			}
			if !tc.ok {
				return
			}
			if !lc.HasUploadExpiry() || !lc.HasExpiry() {
				t.Fatal("lost cleanup rule")
			}
			for _, v := range []any{lc, lc.Rules[0].CloneNonTransition()} {
				out, err := xml.Marshal(v)
				if err != nil || !strings.Contains(string(out), action) {
					t.Fatalf("missing action on round trip: %s, %v", out, err)
				}
			}
		})
	}
}

func TestUploadExpiry(t *testing.T) {
	const config = `<LifecycleConfiguration>
	<Rule><ID>default</ID><Filter><Prefix>tmp/</Prefix></Filter><Status>Enabled</Status><AbortIncompleteMultipartUpload><DaysAfterInitiation>7</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule>
	<Rule><ID>short</ID><Filter><Prefix>tmp/fast/</Prefix></Filter><Status>Enabled</Status><AbortIncompleteMultipartUpload><DaysAfterInitiation>2</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule>
	<Rule><ID>off</ID><Status>Disabled</Status><AbortIncompleteMultipartUpload><DaysAfterInitiation>1</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule>
	</LifecycleConfiguration>`
	lc, err := ParseLifecycleConfig(strings.NewReader(config))
	if err != nil {
		t.Fatal(err)
	}
	if lc.HasActiveRules("") {
		t.Fatal("abort alone must not schedule scans of completed objects")
	}
	start := time.Date(2026, 2, 26, 2, 0, 0, 0, time.FixedZone("UTC+8", 8*3600))
	for _, tc := range []struct {
		key         string
		before      time.Duration
		want, match bool
	}{
		{"tmp/fast/a", time.Nanosecond, false, true},
		{"tmp/fast/a", 0, true, true},
		{"tmp/a", 0, false, true},
		{"other/a", 0, false, false},
	} {
		due := ExpectedExpiryTime(start, 2)
		got, ok := lc.UploadExpiry(tc.key, start, due.Add(-tc.before))
		if got != tc.want || ok != tc.match {
			t.Errorf("%+v: expired=%v matched=%v", tc, got, ok)
		}
	}
	// A distant expiry must not wrap around to an immediate abort.
	lc.Rules[0].AbortIncompleteMultipartUpload.DaysAfterInitiation = 1<<31 - 1
	if yes, ok := lc.UploadExpiry("tmp/a", start, start.AddDate(10, 0, 0)); yes || !ok {
		t.Fatal("duration overflow")
	}
}
