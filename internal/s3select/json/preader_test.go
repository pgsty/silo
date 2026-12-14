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
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"

	"github.com/minio/minio/internal/s3select/sql"
)

func TestNewPReader(t *testing.T) {
	files, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		t.Run(file.Name(), func(t *testing.T) {
			f, err := os.Open(filepath.Join("testdata", file.Name()))
			if err != nil {
				t.Fatal(err)
			}
			r := NewPReader(f, &ReaderArgs{})
			var record sql.Record
			for {
				record, err = r.Read(record)
				if err != nil {
					break
				}
			}
			r.Close()
			if err != io.EOF {
				t.Fatalf("Reading failed with %s, %s", err, file.Name())
			}
		})

		t.Run(file.Name()+"-close", func(t *testing.T) {
			f, err := os.Open(filepath.Join("testdata", file.Name()))
			if err != nil {
				t.Fatal(err)
			}
			r := NewPReader(f, &ReaderArgs{})
			r.Close()
			var record sql.Record
			for {
				record, err = r.Read(record)
				if err != nil {
					break
				}
			}
			if err != io.EOF {
				t.Fatalf("Reading failed with %s, %s", err, file.Name())
			}
		})
	}
}

func TestPReaderBatches(t *testing.T) {
	// Each line has two values. Check their order across batches and splits.
	var input strings.Builder
	const pairs = 2*maxRecordsPerBatch + 1
	for i := range pairs {
		fmt.Fprintf(&input, "{\"id\":%d} %d\n", i, i)
	}
	r := NewPReader(io.NopCloser(strings.NewReader(input.String())), &ReaderArgs{})
	defer r.Close()

	dst := &Record{}
	for i := range pairs {
		for _, key := range []string{"id", "_1"} {
			rec, err := r.Read(dst)
			if err != nil {
				t.Fatalf("pair %d, key %q: %v", i, key, err)
			}
			if len(r.current) > maxRecordsPerBatch {
				t.Fatalf("batch has %d records, limit %d", len(r.current), maxRecordsPerBatch)
			}
			if rec != dst || len(dst.KVS) != 1 || dst.KVS[0].Key != key || dst.KVS[0].Value != float64(i) {
				t.Fatalf("want %s=%d in reused record, got %v", key, i, rec)
			}
		}
	}
	if _, err := r.Read(dst); err != io.EOF {
		t.Fatalf("want EOF, got %v", err)
	}
}

func TestPReaderBatchError(t *testing.T) {
	// An input error belongs after the last record, even at a batch boundary.
	for _, count := range []int{maxRecordsPerBatch, maxRecordsPerBatch + 1} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			input := io.MultiReader(strings.NewReader(strings.Repeat("true\n", count)), iotest.ErrReader(io.ErrClosedPipe))
			r := NewPReader(io.NopCloser(input), &ReaderArgs{})
			defer r.Close()
			dst := &Record{}
			for i := range count {
				if _, err := r.Read(dst); err != nil {
					t.Fatalf("record %d of %d: %v", i, count, err)
				}
			}
			if _, err := r.Read(dst); err != io.ErrClosedPipe {
				t.Fatalf("after %d records, want %v, got %v", count, io.ErrClosedPipe, err)
			}
		})
	}
}

func TestPReaderCloseMidBatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		input := strings.Repeat("true\n", 4*maxRecordsPerBatch)
		r := NewPReader(io.NopCloser(strings.NewReader(input)), &ReaderArgs{})
		if _, err := r.Read(nil); err != nil {
			t.Fatal(err)
		}
		// Let workers reach their next send with no reader taking batches.
		synctest.Wait()
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Read(nil); err != io.EOF {
			t.Fatalf("after Close, want EOF, got %v", err)
		}
	})
}

func BenchmarkPReader(b *testing.B) {
	files, err := os.ReadDir("testdata")
	if err != nil {
		b.Fatal(err)
	}
	for _, file := range files {
		b.Run(file.Name(), func(b *testing.B) {
			f, err := os.ReadFile(filepath.Join("testdata", file.Name()))
			if err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(len(f)))
			b.ReportAllocs()
			b.ResetTimer()
			var record sql.Record
			for b.Loop() {
				r := NewPReader(io.NopCloser(bytes.NewBuffer(f)), &ReaderArgs{})
				for {
					record, err = r.Read(record)
					if err != nil {
						break
					}
				}
				r.Close()
				if err != io.EOF {
					b.Fatalf("Reading failed with %s, %s", err, file.Name())
				}
			}
		})
	}
}
