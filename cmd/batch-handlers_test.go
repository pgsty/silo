// Copyright (c) 2015-2024 MinIO, Inc.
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
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func TestBatchJobPrefix_UnmarshalYAML(t *testing.T) {
	type args struct {
		yamlStr string
	}
	type PrefixTemp struct {
		Prefix BatchJobPrefix `yaml:"prefix"`
	}
	tests := []struct {
		name    string
		b       PrefixTemp
		args    args
		want    []string
		wantErr bool
	}{
		{
			name: "test1",
			b:    PrefixTemp{},
			args: args{
				yamlStr: `
prefix: "foo"
`,
			},
			want:    []string{"foo"},
			wantErr: false,
		},
		{
			name: "test2",
			b:    PrefixTemp{},
			args: args{
				yamlStr: `
prefix:
  - "foo"
  - "bar"
`,
			},
			want: []string{"foo", "bar"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := yaml.Unmarshal([]byte(tt.args.yamlStr), &tt.b); (err != nil) != tt.wantErr {
				t.Errorf("UnmarshalYAML() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !slices.Equal(tt.b.Prefix.F(), tt.want) {
				t.Errorf("UnmarshalYAML() = %v, want %v", tt.b.Prefix.F(), tt.want)
			}
		})
	}
}

func TestBatchJobYAMLAliases(t *testing.T) {
	const definition = `expire:
  apiVersion: v1
  bucket: logs
  rules:
    - {type: object, olderThan: &age 7d, name: daily/*}
    - &rule {type: object, olderThan: *age, name: weekly/*}
    - <<: *rule
      name: monthly/*
`
	var job BatchJobRequest
	if err := yaml.Unmarshal([]byte(definition), &job); err != nil {
		t.Fatal(err)
	}
	if job.Expire == nil || len(job.Expire.Rules) != 3 {
		t.Fatal("expected three expiration rules")
	}
	for i, name := range []string{"daily/*", "weekly/*", "monthly/*"} {
		rule := job.Expire.Rules[i]
		if rule.Name != name || rule.Type != BatchJobExpireObject || rule.OlderThan.D() != 7*24*time.Hour {
			t.Errorf("unexpected rule %d: %+v", i, rule)
		}
	}

	// The second rule references one scalar. The merge visits the mapping,
	// three key/value pairs and the scalar reached through its nested alias.
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(definition), &doc); err != nil {
		t.Fatal(err)
	}
	var accepted, rejected BatchJobRequest
	if err := accepted.decodeYAML(&doc, 9); err != nil {
		t.Fatalf("at the alias limit: %v", err)
	}
	err := rejected.decodeYAML(&doc, 8)
	var yamlErr BatchJobYamlErr
	if !errors.As(err, &yamlErr) || yamlErr.line != 7 || yamlErr.col != 11 {
		t.Fatalf("one node over the limit: got %v, want an error at the merge alias", err)
	}
	if rejected.Expire != nil {
		t.Fatal("decoded job fields before checking the alias limit")
	}
}

func TestBatchJobDefinitionSize(t *testing.T) {
	var job BatchJobRequest
	if err := yaml.Unmarshal([]byte(`
expire:
  apiVersion: v1
  bucket: logs
  prefix: [daily/, weekly/]
  rules:
    - type: object
      olderThan: 7d
`), &job); err != nil {
		t.Fatal(err)
	}
	if err := job.validateDefinition(maxBatchJobEncodedSize); err != nil {
		t.Fatalf("ordinary job rejected: %v", err)
	}

	// Use the size of this small definition to exercise the inclusive limit.
	limit := job.Msgsize()
	if err := job.validateDefinition(limit); err != nil {
		t.Fatalf("job at the limit rejected: %v", err)
	}
	job.Expire.Prefix[1] += "a"
	if err := job.validateDefinition(limit); !errors.Is(err, errBatchJobTooLarge) {
		t.Fatalf("one byte over the limit: got %v, want %v", err, errBatchJobTooLarge)
	}
}

func TestBatchSnowballGrouping(t *testing.T) {
	// Exercise the real byte limit with listing metadata only.
	const mib = 1 << 20
	items := []ObjectInfo{
		{Name: "a", Size: 100 * mib},
		{Name: "b", Size: 100 * mib},
		{Name: "c", Size: 300 * mib},
		{Name: "d", Size: 500*mib + 1},
		{Name: "e", Size: 1},
		{Name: "f", Size: 500*mib - 1},
		{Name: "g", Size: 0},
		{Name: "h", Size: 500 * mib},
		{Name: "i", Size: 1024 * mib},
	}
	for _, tt := range []struct {
		name     string
		inMemory bool
		batch    int
		archives []string
		single   []string
	}{
		{"memory", true, 100, []string{"a,b,c", "e,f,g", "h"}, []string{"d", "i"}},
		{"count resets bytes", true, 2, []string{"a,b", "c,e", "f,g", "h"}, []string{"d", "i"}},
		{"disk", false, 100, []string{"a,b,c,d,e,f,g,h"}, []string{"i"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var r BatchJobReplicateV1
			r.Source.Snowball = BatchJobSnowball{
				Batch: ptr(tt.batch), InMemory: ptr(tt.inMemory), SmallerThan: ptr("1GiB"),
			}
			walk := make(chan itemOrErr[ObjectInfo], len(items))
			slow := make(chan itemOrErr[ObjectInfo], len(items))
			for _, item := range items {
				walk <- itemOrErr[ObjectInfo]{Item: item}
			}
			close(walk)

			var archives, single []string
			r.groupSnowballObjects(t.Context(), walk, slow, func(batch []ObjectInfo) {
				var names []string
				for _, obj := range batch {
					names = append(names, obj.Name)
				}
				archives = append(archives, strings.Join(names, ","))
			})
			close(slow)
			for obj := range slow {
				single = append(single, obj.Item.Name)
			}
			if !slices.Equal(archives, tt.archives) || !slices.Equal(single, tt.single) {
				t.Fatalf("archives %q, individual %q, want %q and %q", archives, single, tt.archives, tt.single)
			}
		})
	}
}
