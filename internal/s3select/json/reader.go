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

package json

import (
	"io"
	"sync"

	xioutil "github.com/minio/minio/internal/ioutil"
	"github.com/minio/minio/internal/s3select/jstream"
	"github.com/minio/minio/internal/s3select/sql"
)

// Limit single document size to 10MiB, 10x the AWS limit:
// https://docs.aws.amazon.com/AmazonS3/latest/userguide/selecting-content-from-objects.html
const maxDocumentSize = 10 << 20

// A compact array can fit one value per two bytes of a record. Use that
// count to bound decoded values while still allowing larger sparse documents.
const maxDocumentValues = maxCharsPerRecord / 2

// Reader - JSON record reader for S3Select.
type Reader struct {
	args       *ReaderArgs
	decoder    *jstream.Decoder
	valueCh    chan *jstream.MetaValue
	readCloser io.ReadCloser

	// Expand a DOCUMENT root array one row at a time for a FROM wildcard.
	// The decoder already bounds the document. Avoid a second array of
	// cloned records, especially for queries with a small LIMIT.
	ExpandRootArray bool
	remaining       []any
}

// Read - reads single record.
func (r *Reader) Read(dst sql.Record) (sql.Record, error) {
	var value any
	for len(r.remaining) == 0 {
		v, ok := <-r.valueCh
		if !ok {
			if err := r.decoder.Err(); err != nil {
				parseErr := errJSONParsingError(err)
				if de, ok := err.(jstream.DecoderError); ok && de.ReaderErr() == xioutil.ErrOverread {
					parseErr.message = "JSON DOCUMENT input exceeds the 10 MiB limit."
				}
				return nil, parseErr
			}
			return nil, io.EOF
		}
		if r.ExpandRootArray && v.ValueType == jstream.Array {
			r.remaining, _ = v.Value.([]any)
			continue
		}
		value = v.Value
		break
	}
	fromArray := len(r.remaining) > 0
	if fromArray {
		value = r.remaining[0]
		r.remaining[0] = nil
		r.remaining = r.remaining[1:]
	}
	kvs, ok := value.(jstream.KVS)
	if !ok {
		// Non-object rows have one unnamed column, including scalar
		// elements of an explicitly selected array.
		kvs = jstream.KVS{{Key: "_1", Value: value}}
	}

	dstRec, ok := dst.(*Record)
	if !ok {
		dstRec = &Record{}
	}
	dstRec.KVS = kvs
	dstRec.fromArray = fromArray
	dstRec.SelectFormat = sql.SelectFmtJSON
	return dstRec, nil
}

// Close - closes underlying reader.
func (r *Reader) Close() error {
	// Close the input.
	err := r.readCloser.Close()
	for range r.valueCh {
		// Drain values so we don't leak a goroutine.
		// Since we have closed the input, it should fail rather quickly.
	}
	return err
}

// NewReader - creates new JSON reader using readCloser.
func NewReader(readCloser io.ReadCloser, args *ReaderArgs) *Reader {
	readCloser = &syncReadCloser{rc: readCloser}
	d := jstream.NewDecoder(xioutil.HardLimitReader(readCloser, maxDocumentSize), 0).
		ObjectAsKVS().PreserveLargeInts().MaxDepth(100).MaxValues(maxDocumentValues)
	return &Reader{
		args:       args,
		decoder:    d,
		valueCh:    d.Stream(),
		readCloser: readCloser,
	}
}

// syncReadCloser will wrap a readcloser and make it safe to call Close while
// reads are running.
type syncReadCloser struct {
	rc io.ReadCloser
	mu sync.Mutex
}

func (pr *syncReadCloser) Read(p []byte) (n int, err error) {
	// This ensures that Close will block until Read has completed.
	// This allows another goroutine to close the reader.
	pr.mu.Lock()
	defer pr.mu.Unlock()
	if pr.rc == nil {
		return 0, io.EOF
	}
	return pr.rc.Read(p)
}

func (pr *syncReadCloser) Close() error {
	pr.mu.Lock()
	defer pr.mu.Unlock()
	if pr.rc != nil {
		err := pr.rc.Close()
		pr.rc = nil
		return err
	}
	return nil
}
