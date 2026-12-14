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
	"encoding/base64"
	"io"
	"slices"
	"testing"
	"testing/iotest"
)

func TestBZIP2Input(t *testing.T) {
	// Each CSV row was compressed separately with bzip2 -1.
	const want = "red,1\nblue,2\n"
	red, err := base64.StdEncoding.DecodeString("QlpoMTFBWSZTWSnZiYQAAALZgAAQAAQgAAYAEAAgACGADAHJduLuSKcKEgU7MTCA")
	if err != nil {
		t.Fatal(err)
	}
	blue, err := base64.StdEncoding.DecodeString("QlpoMTFBWSZTWUgAYtsAAAHZgAAQAAQQABIEAgAgACIYAhgC0rLhdyRThQkEgAYtsA==")
	if err != nil {
		t.Fatal(err)
	}
	input := slices.Concat(red, blue)
	request := []byte(`<SelectObjectContentRequest>
<Expression>SELECT * FROM S3Object</Expression><ExpressionType>SQL</ExpressionType>
<InputSerialization><CompressionType>BZIP2</CompressionType><CSV><FileHeaderInfo>NONE</FileHeaderInfo></CSV></InputSerialization>
<OutputSerialization><CSV/></OutputSerialization></SelectObjectContentRequest>`)
	got, err := evaluateSelectForTest(t, request, input)
	if err != nil || string(got) != want {
		t.Fatalf("select returned %q, %v", got, err)
	}

	// Fragment input so buffering cannot pull in the next stream on the first read.
	source := &testResponseBody{Reader: iotest.OneByteReader(bytes.NewReader(input)), closed: make(chan struct{})}
	reader, err := newProgressReader(source, bzip2Type)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	var first [1]byte
	if _, err := io.ReadFull(reader, first[:]); err != nil {
		t.Fatal(err)
	}
	if scanned, processed := reader.Stats(); scanned <= 0 || scanned > int64(len(red)) || processed != 1 {
		t.Fatalf("after one byte: scanned=%d processed=%d", scanned, processed)
	}
	rest, err := io.ReadAll(reader)
	if err != nil || string(first[:])+string(rest) != want {
		t.Fatalf("fragmented input returned %q + %q, %v", first, rest, err)
	}
	if scanned, processed := reader.Stats(); scanned != int64(len(input)) || processed != int64(len(want)) {
		t.Fatalf("at EOF: scanned=%d processed=%d", scanned, processed)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-source.closed:
	default:
		t.Error("Close did not close the input")
	}
	if _, err := reader.Read(first[:]); err == nil {
		t.Error("read after Close succeeded")
	}
}
