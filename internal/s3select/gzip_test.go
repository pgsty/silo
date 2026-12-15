// Copyright (c) 2026 Feng Ruohang
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <http://www.gnu.org/licenses/>.

package s3select

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"hash/crc32"
	"io"
	"testing"
)

func TestGzipOptionalHeaderChecksum(t *testing.T) {
	const want = "id,title\n1,first\n"
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Name = "reports.csv"
	w.Comment = "S3 Select"
	if _, err := io.WriteString(w, want); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	// RFC 1952 includes the zero-terminated name and comment in FHCRC.
	headerEnd := 10 + len(w.Name) + 1 + len(w.Comment) + 1
	stream := buf.Bytes()
	stream[3] |= 1 << 1 // FHCRC
	crc := uint16(crc32.ChecksumIEEE(stream[:headerEnd]))
	data := binary.LittleEndian.AppendUint16(bytes.Clone(stream[:headerEnd]), crc)
	data = append(data, stream[headerEnd:]...)

	r, err := newProgressReader(io.NopCloser(bytes.NewReader(data)), gzipType)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
