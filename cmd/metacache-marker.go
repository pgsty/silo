// Copyright (c) 2015-2021 MinIO, Inc.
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
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

// markerTagVersion is the marker version.
// Should not need to be updated unless a fundamental change is made to the marker format.
const markerTagVersion = "v2"

// parseMarker will parse a marker possibly encoded with encodeMarker
func (o *listPathOptions) parseMarker() {
	const prefix = "[minio_cache:" + markerTagVersion + ","
	start := strings.LastIndex(o.Marker, prefix)
	if start <= 0 || !strings.HasSuffix(o.Marker, "]") {
		return
	}
	tag := o.Marker[start+len(prefix) : len(o.Marker)-1]
	if tag == "return:" {
		o.Marker = o.Marker[:start]
		o.ID, o.Create = mustGetUUID(), true
		return
	}
	// Recognize only the complete form emitted by encodeMarker. Text in a
	// key may resemble a cache tag without referring to a stored listing.
	payload, ok := strings.CutPrefix(tag, "id:")
	if !ok {
		return
	}
	id, indices, ok := strings.Cut(payload, ",p:")
	parsed, err := uuid.Parse(id)
	if !ok || err != nil || parsed.String() != id {
		return
	}
	pool, set, ok := strings.Cut(indices, ",s:")
	p, perr := strconv.Atoi(pool)
	s, serr := strconv.Atoi(set)
	// A sign or a leading zero also distinguishes a literal key from a cursor.
	if !ok || perr != nil || serr != nil || p < 0 || s < 0 || strconv.Itoa(p) != pool || strconv.Itoa(s) != set {
		return
	}
	o.Marker, o.ID, o.pool, o.set = o.Marker[:start], id, p, s
}

// encodeMarker will encode a uuid and return it as a marker.
// uuid cannot contain '[', ':' or ','.
func (o listPathOptions) encodeMarker(marker string) string {
	if o.ID == "" {
		// Mark as returning listing...
		return fmt.Sprintf("%s[minio_cache:%s,return:]", marker, markerTagVersion)
	}
	if strings.ContainsAny(o.ID, "[:,") {
		internalLogIf(context.Background(), fmt.Errorf("encodeMarker: uuid %s contained invalid characters", o.ID))
	}
	return fmt.Sprintf("%s[minio_cache:%s,id:%s,p:%d,s:%d]", marker, markerTagVersion, o.ID, o.pool, o.set)
}
