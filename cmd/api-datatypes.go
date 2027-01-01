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
	"encoding/xml"
	"errors"
	"time"
)

// DeletedObject objects deleted
type DeletedObject struct {
	DeleteMarker          bool   `xml:"DeleteMarker,omitempty"`
	DeleteMarkerVersionID string `xml:"DeleteMarkerVersionId,omitempty"`
	ObjectName            string `xml:"Key,omitempty"`
	VersionID             string `xml:"VersionId,omitempty"`
	// MTime of DeleteMarker on source that needs to be propagated to replica
	DeleteMarkerMTime DeleteMarkerMTime `xml:"-"`
	// MinIO extensions to support delete marker replication
	ReplicationState ReplicationState `xml:"-"`

	found bool // the object was found during deletion
	noOp  bool // a successful delete with no observed mutation
}

// DeleteMarkerMTime is an embedded type containing time.Time for XML marshal
type DeleteMarkerMTime struct {
	time.Time
}

// MarshalXML encodes expiration date if it is non-zero and encodes
// empty string otherwise
func (t DeleteMarkerMTime) MarshalXML(e *xml.Encoder, startElement xml.StartElement) error {
	if t.IsZero() {
		return nil
	}
	return e.EncodeElement(t.Format(time.RFC3339), startElement)
}

// ObjectV object version key/versionId
type ObjectV struct {
	ObjectName string `xml:"Key"`
	VersionID  string `xml:"VersionId"`
}

// Keep the condition comparable by value for DeleteObjects deduplication.
// Empty, repeated and nested ETags are present but cannot authorize deletion.
type deleteETag struct {
	value string
	set   bool
}

func (e *deleteETag) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	if e.set {
		e.value = ""
		return d.Skip()
	}
	e.set = true
	// Decoding directly into a string silently skips child elements.
	var tag struct {
		Value string    `xml:",chardata"`
		Child *struct{} `xml:",any"`
	}
	if err := d.DecodeElement(&tag, &start); err != nil {
		return err
	}
	if tag.Child == nil {
		e.value = tag.Value
	}
	return nil
}

func (e deleteETag) MarshalXML(enc *xml.Encoder, start xml.StartElement) error {
	if !e.set {
		return nil
	}
	return enc.EncodeElement(e.value, start)
}

// ObjectToDelete identifies an object to delete by key and optional version ID.
type ObjectToDelete struct {
	ObjectV

	ETag deleteETag `xml:"ETag"`

	// Replication state is computed by the server and excluded from DeleteObjects XML.
	DeleteMarkerReplicationStatus string `xml:"-"`
	// Status of versioned delete (of object or DeleteMarker)
	VersionPurgeStatus VersionPurgeStatusType `xml:"-"`
	// VersionPurgeStatuses holds the per-target purge statuses.
	VersionPurgeStatuses string `xml:"-"`
	// ReplicateDecisionStr stringified representation of replication decision
	ReplicateDecisionStr string `xml:"-"`
}

// createBucketLocationConfiguration container for bucket configuration request from client.
// Used for parsing the location from the request body for Makebucket.
type createBucketLocationConfiguration struct {
	XMLName  xml.Name `xml:"CreateBucketConfiguration" json:"-"`
	Location string   `xml:"LocationConstraint"`
}

// Allow 8 KiB per entry for a 1024-byte key with XML escaping, version ID and markup.
const maxDeleteRequestSize = maxDeleteList * 8 * 1024

var errTooManyDeleteObjects = errors.New("too many objects in DeleteObjects request")

// DeleteObjectsRequest - xml carrying the object key names which needs to be deleted.
type DeleteObjectsRequest struct {
	// Element to enable quiet mode for the request
	Quiet bool
	// List of objects to be deleted
	Objects deleteObjectsList `xml:"Object"`
}

type deleteObjectsList []ObjectToDelete

// UnmarshalXML is called for each Object element. Stop before decoding an
// extra entry so the request and its audit context stay within maxDeleteList.
func (objects *deleteObjectsList) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	if len(*objects) >= maxDeleteList {
		return errTooManyDeleteObjects
	}
	var object ObjectToDelete
	if err := d.DecodeElement(&object, &start); err != nil {
		return err
	}
	*objects = append(*objects, object)
	return nil
}
