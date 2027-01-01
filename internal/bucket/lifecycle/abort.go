// Copyright (c) 2026 Feng Ruohang
// SPDX-License-Identifier: AGPL-3.0-or-later

package lifecycle

import (
	"encoding/xml"
	"strings"
	"time"
)

// AbortIncompleteMultipartUpload applies only to unfinished uploads.
type AbortIncompleteMultipartUpload struct {
	DaysAfterInitiation int32 `xml:"DaysAfterInitiation"`
}

// UnmarshalXML rejects duplicate and empty actions instead of treating
// malformed expiry instructions as an immediate abort.
func (a *AbortIncompleteMultipartUpload) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	var v struct {
		Days    []int32    `xml:"DaysAfterInitiation"`
		Unknown []struct{} `xml:",any"`
	}
	if err := d.DecodeElement(&v, &start); err != nil {
		return err
	}
	if len(v.Days) != 1 || v.Days[0] <= 0 || a.DaysAfterInitiation != 0 || len(v.Unknown) != 0 {
		return errXMLNotWellFormed
	}
	a.DaysAfterInitiation = v.Days[0]
	return nil
}

// HasExpiry includes actions replicated with lifecycle expiry rules.
func (r Rule) HasExpiry() bool {
	return !r.Expiration.IsNull() || !r.NoncurrentVersionExpiration.IsNull() || r.AbortIncompleteMultipartUpload != nil || !r.DelMarkerExpiration.Empty()
}

// HasUploadExpiry reports whether an upload's bucket and key are needed.
func (lc Lifecycle) HasUploadExpiry() bool {
	for _, r := range lc.Rules {
		if r.Status == Enabled && r.AbortIncompleteMultipartUpload != nil {
			return true
		}
	}
	return false
}

// UploadExpiry returns the earliest matching action. UTC day arithmetic
// avoids overflowing a duration on a long retention period. As with other
// lifecycle actions, round up to the following midnight UTC.
func (lc Lifecycle) UploadExpiry(key string, initiated, now time.Time) (expired, matched bool) {
	days := (now.UTC().Truncate(24*time.Hour).Unix() - initiated.UTC().Truncate(24*time.Hour).Unix()) / 86400
	for _, r := range lc.Rules {
		a := r.AbortIncompleteMultipartUpload
		if r.Status != Enabled || a == nil || !strings.HasPrefix(key, r.GetPrefix()) {
			continue
		}
		matched = true
		if a.DaysAfterInitiation > 0 && days > int64(a.DaysAfterInitiation) {
			return true, true
		}
	}
	return false, matched
}
