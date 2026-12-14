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
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"slices"
	"sync"
	"testing"
)

func TestUntarEntryNames(t *testing.T) {
	// Exercise untar's name checks independently of archive/tar's optional path check.
	t.Setenv("GODEBUG", os.Getenv("GODEBUG")+",tarinsecurepath=1")

	dir := tar.Header{Name: "./docs/", Typeflag: tar.TypeDir}
	file := tar.Header{Name: "tmp/../docs/readme..txt", Typeflag: tar.TypeReg}
	parentDir := tar.Header{Name: "../", Typeflag: tar.TypeDir}
	parentFile := tar.Header{Name: "..", Typeflag: tar.TypeReg}
	for _, tc := range []struct {
		name    string
		opts    untarOptions
		entries []tar.Header
		want    []string
		wantErr error
	}{
		{
			name:    "clean names and preserve directory markers",
			opts:    untarOptions{prefixAll: "import/"},
			entries: []tar.Header{{Name: "./", Typeflag: tar.TypeDir}, dir, file},
			want:    []string{"import/docs/", "import/docs/readme..txt"},
		},
		{
			name:    "validate the complete destination",
			opts:    untarOptions{prefixAll: "import" + globalDirSuffixWithSlash},
			entries: []tar.Header{file},
			wantErr: ObjectNameInvalid{Object: "import" + globalDirSuffixWithSlash + "docs/readme..txt"},
		},
		{
			name:    "skip reserved file and keep explicit directory",
			opts:    untarOptions{ignoreErrs: true},
			entries: []tar.Header{{Name: "file" + globalDirSuffix}, {Name: "docs" + globalDirSuffixWithSlash, Typeflag: tar.TypeDir}},
			want:    []string{"docs" + globalDirSuffixWithSlash},
		},
		{
			name:    "stop on invalid file",
			opts:    untarOptions{prefixAll: "import/"},
			entries: []tar.Header{dir, parentFile, file},
			want:    []string{"import/docs/"},
			wantErr: ObjectNameInvalid{Object: ".."},
		},
		{
			name:    "invalid directory without prefix",
			entries: []tar.Header{parentDir},
			wantErr: ObjectNameInvalid{Object: "../"},
		},
		{
			name:    "skip invalid entries and continue",
			opts:    untarOptions{prefixAll: "import/", ignoreErrs: true},
			entries: []tar.Header{parentDir, parentFile, file},
			want:    []string{"import/docs/readme..txt"},
		},
		{
			name:    "skip directories before validation",
			opts:    untarOptions{ignoreDirs: true},
			entries: []tar.Header{parentDir, dir, file},
			want:    []string{"docs/readme..txt"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			tw := tar.NewWriter(&buf)
			for i := range tc.entries {
				if err := tw.WriteHeader(&tc.entries[i]); err != nil {
					t.Fatal(err)
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}

			var mu sync.Mutex
			var got []string
			err := untar(t.Context(), &buf, func(_ io.Reader, _ os.FileInfo, name string) error {
				mu.Lock()
				got = append(got, name)
				mu.Unlock()
				return nil
			}, tc.opts)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("untar returned %v, want %v", err, tc.wantErr)
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("uploaded names = %q, want %q", got, tc.want)
			}
		})
	}
}
