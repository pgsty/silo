// Copyright (c) 2026 Dwin Gharibi
//
// This file is part of Silo Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"archive/tar"
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"sync"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestUntarZstdSkippableFrames(t *testing.T) {
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	want := map[string]string{"first": "one", "dir/second": "two"}
	for _, name := range []string{"first", "dir/second"} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(want[name])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, want[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()

	pzstd := func(magic uint32) []byte {
		var out []byte
		half := archive.Len() / 2
		for _, chunk := range [][]byte{archive.Bytes()[:half], archive.Bytes()[half:]} {
			frame := enc.EncodeAll(chunk, nil)
			out = binary.LittleEndian.AppendUint32(out, magic)
			out = binary.LittleEndian.AppendUint32(out, 4)
			out = binary.LittleEndian.AppendUint32(out, uint32(len(frame)))
			out = append(out, frame...)
		}
		return out
	}

	for name, input := range map[string][]byte{
		"no compression":       archive.Bytes(),
		"plain zstd":           enc.EncodeAll(archive.Bytes(), nil),
		"first skippable type": pzstd(0x184D2A50),
		"last skippable type":  pzstd(0x184D2A5F),
	} {
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			got := map[string]string{}
			err := untar(t.Context(), bytes.NewReader(input), func(r io.Reader, _ os.FileInfo, name string) error {
				data, err := io.ReadAll(r)
				mu.Lock()
				got[name] = string(data)
				mu.Unlock()
				return err
			}, untarOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(want) {
				t.Fatalf("got %v, want %v", got, want)
			}
			for name, data := range want {
				if got[name] != data {
					t.Errorf("object %q is %q, want %q", name, got[name], data)
				}
			}
		})
	}
}
