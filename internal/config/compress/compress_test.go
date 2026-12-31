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

package compress

import (
	"reflect"
	"testing"

	"github.com/minio/minio/internal/config"
)

func TestParseCompressIncludes(t *testing.T) {
	testCases := []struct {
		str              string
		expectedPatterns []string
		success          bool
	}{
		// invalid input
		{",,,", []string{}, false},
		{"", []string{}, false},
		{",", []string{}, false},
		{"/", []string{}, false},
		{"text/*,/", []string{}, false},

		// valid input
		{".txt,.log", []string{".txt", ".log"}, true},
		{"text/*,application/json", []string{"text/*", "application/json"}, true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.str, func(t *testing.T) {
			gotPatterns, err := parseCompressIncludes(testCase.str)
			if !testCase.success && err == nil {
				t.Error("expected failure but success instead")
			}
			if testCase.success && err != nil {
				t.Errorf("expected success but failed instead %s", err)
			}
			if testCase.success && !reflect.DeepEqual(testCase.expectedPatterns, gotPatterns) {
				t.Errorf("expected patterns %s but got %s", testCase.expectedPatterns, gotPatterns)
			}
		})
	}
}

func TestLookupConfigLegacyEnvironment(t *testing.T) {
	defaults := []string{".txt", ".log", ".csv", ".json", ".tar", ".xml", ".bin"}
	mimeTypes := []string{"text/*", "application/json", "application/xml", "binary/octet-stream"}
	tests := []struct {
		name       string
		env        map[string]string
		stored     map[string]string
		extensions []string
		mimeTypes  []string
		wantErr    bool
	}{
		{name: "defaults", extensions: defaults, mimeTypes: mimeTypes},
		{name: "extensions", env: map[string]string{EnvCompressExtensions: ".new"}, extensions: []string{".new"}, mimeTypes: mimeTypes},
		{name: "legacy extensions", env: map[string]string{EnvCompressExtensionsLegacy: ".foo,.bar"}, extensions: []string{".foo", ".bar"}, mimeTypes: mimeTypes},
		{name: "legacy extensions without stored extensions", env: map[string]string{EnvCompressExtensionsLegacy: ".foo"}, stored: map[string]string{Extensions: ""}, extensions: []string{".foo"}, mimeTypes: mimeTypes},
		{name: "invalid legacy extensions", env: map[string]string{EnvCompressExtensionsLegacy: ".foo,,.bar"}, wantErr: true},
		{name: "legacy mime types", env: map[string]string{EnvCompressMimeTypesLegacy2: "image/x-raw"}, extensions: defaults, mimeTypes: []string{"image/x-raw"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, name := range []string{EnvCompressState, EnvCompress, EnvCompressAllowEncryption, EnvCompressAllowEncryptionLegacy, EnvCompressExtensions, EnvCompressExtensionsLegacy, EnvCompressMimeTypes, EnvCompressMimeTypesLegacy1, EnvCompressMimeTypesLegacy2} {
				t.Setenv(name, "")
			}
			t.Setenv(EnvCompressEnableLegacy, config.EnableOn)
			for name, value := range test.env {
				t.Setenv(name, value)
			}
			kvs := append(config.KVS{}, DefaultKVS...)
			for key, value := range test.stored {
				kvs.Set(key, value)
			}
			cfg, err := LookupConfig(kvs)
			if test.wantErr {
				if err == nil {
					t.Fatalf("got %+v, want an error", cfg)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(cfg.Extensions, test.extensions) {
				t.Errorf("got extensions %q, want %q", cfg.Extensions, test.extensions)
			}
			if !reflect.DeepEqual(cfg.MimeTypes, test.mimeTypes) {
				t.Errorf("got MIME types %q, want %q", cfg.MimeTypes, test.mimeTypes)
			}
		})
	}
}
