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

package cmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"sync/atomic"
	"testing"
	"testing/iotest"
)

func TestUntarBzip2(t *testing.T) {
	// Two bzip2 -1 streams: a USTAR entry with its data, then two zero blocks.
	entry, err := base64.StdEncoding.DecodeString("QlpoMTFBWSZTWUEKIgQAACxbgMqQQAFvgAEAambfQEgIIABUVGjEekYhhB6GUGhTTEepkMgGgFH/G5gILSDxFXuIGBmnCRYCYYITQgl8lOU2m1KB6CFvvF+1EV1SgjIwIw45w/F3JFOFCQQQoiBA")
	if err != nil {
		t.Fatal(err)
	}
	end, err := base64.StdEncoding.DecodeString("QlpoMTFBWSZTWXT1rfcAAARAAMAAAAggADCAKmlFrDi7kinChIOnrW+4")
	if err != nil {
		t.Fatal(err)
	}

	// Put optional blocking-factor padding in its own stream. The tar reader
	// should finish at the end marker without requesting any of this padding.
	padding := bytes.NewReader(end)
	source := io.MultiReader(iotest.OneByteReader(bytes.NewReader(entry)), bytes.NewReader(end), padding)
	var uploads atomic.Int32
	err = untar(t.Context(), source, func(r io.Reader, info os.FileInfo, name string) error {
		uploads.Add(1)
		data, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		if name != "import/sample.txt" || string(data) != "silo archive\n" || info.Size() != int64(len(data)) {
			t.Errorf("got %q with size %d and content %q", name, info.Size(), data)
		}
		return nil
	}, untarOptions{prefixAll: "import/"})
	if err != nil {
		t.Fatal(err)
	}
	if n := uploads.Load(); n != 1 {
		t.Fatalf("got %d uploads, want 1", n)
	}
	if padding.Len() != len(end) {
		t.Error("read past the tar end marker")
	}

	noUpload := func(io.Reader, os.FileInfo, string) error {
		t.Error("unexpected upload")
		return nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := untar(ctx, bytes.NewReader(entry), noUpload, untarOptions{}); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled untar returned %v", err)
	}
	if err := untar(t.Context(), bytes.NewReader(entry[:len(entry)/2]), noUpload, untarOptions{}); err == nil {
		t.Error("accepted an incomplete bzip2 stream")
	}
}
