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
	"bufio"
	"bytes"
	"io"
	"runtime"
	"sync"

	"github.com/minio/minio/internal/bpool"
	"github.com/minio/minio/internal/s3select/jstream"
	"github.com/minio/minio/internal/s3select/sql"
)

// PReader - JSON record reader for S3Select.
// Operates concurrently on line-delimited JSON.
type PReader struct {
	args        *ReaderArgs
	readCloser  io.ReadCloser             // raw input
	buf         *bufio.Reader             // input to the splitter
	item        *queueItem                // block being consumed in input order
	current     []jstream.KVS             // current batch of records within the block
	recordsRead int                       // number of records read in current slice
	input       chan *queueItem           // input for workers
	queue       chan *queueItem           // output from workers in order
	err         error                     // global error state, only touched by Read and Close
	bufferPool  bpool.Pool[[]byte]        // pool of []byte objects for input
	kvDstPool   bpool.Pool[[]jstream.KVS] // pool of []jstream.KVS used for output
	close       chan struct{}             // stops the splitter and workers
	readerWg    sync.WaitGroup            // waits for the splitter and workers
}

// queueItem is an item in the queue.
type queueItem struct {
	input []byte             // raw input sent to the worker
	dst   chan []jstream.KVS // ordered batches, closed after err is final
	err   error              // any error encountered will be set here
}

// Read - reads single record.
// Once Read is called the previous record should no longer be referenced.
func (r *PReader) Read(dst sql.Record) (sql.Record, error) {
	// Finish each block's batches before reporting its error or advancing.
	for r.recordsRead == len(r.current) {
		if r.err != nil {
			return nil, r.err
		}
		if r.item == nil {
			r.item = <-r.queue
			if r.item == nil {
				r.err = io.EOF
				return nil, r.err
			}
		}
		if r.current != nil {
			clear(r.current)
			r.kvDstPool.Put(r.current[:0])
		}
		var ok bool
		r.current, ok = <-r.item.dst
		r.recordsRead = 0
		if !ok {
			r.err = r.item.err
			r.item = nil
		}
	}
	kvRecord := r.current[r.recordsRead]
	r.recordsRead++

	dstRec, ok := dst.(*Record)
	if !ok {
		dstRec = &Record{}
	}
	dstRec.KVS = kvRecord
	dstRec.SelectFormat = sql.SelectFmtJSON
	return dstRec, nil
}

// Close - closes underlying reader.
func (r *PReader) Close() error {
	if r.close != nil {
		close(r.close)
		r.readerWg.Wait()
		r.close = nil
		r.input = nil
		r.queue = nil
	}
	r.item = nil
	r.current = nil
	r.recordsRead = 0
	if r.err == nil {
		r.err = io.EOF
	}
	return r.readCloser.Close()
}

// nextSplit will attempt to skip a number of bytes and
// return the buffer until the next newline occurs.
// The last block will be sent along with an io.EOF.
func (r *PReader) nextSplit(skip int, dst []byte) ([]byte, error) {
	if cap(dst) < skip {
		dst = make([]byte, 0, skip+1024)
	}
	dst = dst[:skip]
	if skip > 0 {
		n, err := io.ReadFull(r.buf, dst)
		if err != nil && err != io.ErrUnexpectedEOF {
			// If an EOF happens after reading some but not all the bytes,
			// ReadFull returns ErrUnexpectedEOF.
			return dst[:n], err
		}
		dst = dst[:n]
		if err == io.ErrUnexpectedEOF {
			return dst, io.EOF
		}
	}

	tailLen := len(dst)
	if i := bytes.LastIndexByte(dst, '\n'); i >= 0 {
		tailLen = len(dst) - i - 1
	}
	tailStart := len(dst) - tailLen
	if tailLen > maxCharsPerRecord {
		return dst[:tailStart], errOverMaxRecordSize(errLineTooLong)
	}

	for {
		in, err := r.buf.ReadSlice('\n')
		switch err {
		case nil:
			if tailLen+len(in)-1 > maxCharsPerRecord {
				return dst[:tailStart], errOverMaxRecordSize(errLineTooLong)
			}
			dst = append(dst, in...)
			return dst, nil
		case bufio.ErrBufferFull:
			if tailLen+len(in) > maxCharsPerRecord {
				return dst[:tailStart], errOverMaxRecordSize(errLineTooLong)
			}
			dst = append(dst, in...)
			tailLen += len(in)
		default:
			if tailLen+len(in) > maxCharsPerRecord {
				return dst[:tailStart], errOverMaxRecordSize(errLineTooLong)
			}
			dst = append(dst, in...)
			return dst, err
		}
	}
}

// jsonSplitSize is the size of each block.
// Blocks will read this much and find the first following newline.
// 128KB appears to be a very reasonable default.
const jsonSplitSize = 128 << 10

// Bound decoded records independently of the input byte limit. A typical
// split averaging at least 16 bytes per record still fits in one batch.
const maxRecordsPerBatch = jsonSplitSize / 16

// S3 Select allows up to 1 MiB per input record.
const maxCharsPerRecord = 1 << 20

// startReaders starts the input splitter and parallel JSON decoders.
func (r *PReader) startReaders() {
	r.bufferPool.New = func() []byte {
		return make([]byte, jsonSplitSize+1024)
	}

	r.kvDstPool.New = func() []jstream.KVS {
		return make([]jstream.KVS, 0, 1000)
	}

	workers := runtime.GOMAXPROCS(0)
	r.queue = make(chan *queueItem, workers)
	r.input = make(chan *queueItem, workers)

	// Start splitter
	r.readerWg.Go(func() {
		defer close(r.input)
		defer close(r.queue)
		for {
			next, err := r.nextSplit(jsonSplitSize, r.bufferPool.Get())
			q := queueItem{
				input: next,
				dst:   make(chan []jstream.KVS),
				err:   err,
			}
			select {
			case <-r.close:
				return
			case r.queue <- &q:
			}

			select {
			case <-r.close:
				return
			case r.input <- &q:
			}
			if err != nil {
				// Exit on any error.
				return
			}
		}
	})

	for range workers {
		r.readerWg.Go(func() {
			for in := range r.input {
				select {
				case <-r.close:
					return
				default:
				}
				if len(in.input) != 0 {
					r.decode(in)
				}
				r.bufferPool.Put(in.input[:0])
				in.input = nil
				close(in.dst)
			}
		})
	}
}

// decode hands off one batch at a time. An unbuffered send keeps each
// worker from accumulating batches while Read is on an earlier block.
func (r *PReader) decode(in *queueItem) {
	d := jstream.NewDecoder(bytes.NewBuffer(in.input), 0).ObjectAsKVS().PreserveLargeInts().MaxDepth(100)
	stream := d.Stream()
	batch := r.kvDstPool.Get()
	for mv := range stream {
		if len(batch) == maxRecordsPerBatch {
			select {
			case in.dst <- batch:
				batch = r.kvDstPool.Get()
			case <-r.close:
				// The decoder must finish before its input can be reused.
				for range stream {
				}
				return
			}
		}
		var kvs jstream.KVS
		if mv.ValueType == jstream.Object {
			// Preserve object key order.
			kvs, _ = mv.Value.(jstream.KVS)
		} else {
			// S3 Select returns non-objects as a single column.
			kvs = jstream.KVS{{Key: "_1", Value: mv.Value}}
		}
		batch = append(batch, kvs)
	}
	if err := d.Err(); err != nil {
		in.err = errJSONParsingError(err)
	}
	if len(batch) != 0 {
		select {
		case in.dst <- batch:
		case <-r.close:
		}
	}
}

// NewPReader - creates new parallel JSON reader using readCloser.
// Should only be used for LINES types.
func NewPReader(readCloser io.ReadCloser, args *ReaderArgs) *PReader {
	r := &PReader{
		args:       args,
		buf:        bufio.NewReaderSize(readCloser, jsonSplitSize*2),
		readCloser: readCloser,
		close:      make(chan struct{}),
	}
	r.startReaders()
	return r
}
