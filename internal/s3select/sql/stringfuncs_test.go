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

package sql

import (
	"strings"
	"testing"
)

func TestEvalSQLLike(t *testing.T) {
	evalCases := []struct {
		iText, iPat   string
		iEsc          rune
		matchExpected bool
		errExpected   error
	}{
		{"abcd", "abc", likeNoEscape, false, nil},
		{"abcd", "abcd", likeNoEscape, true, nil},
		{"abcd", "abc_", likeNoEscape, true, nil},
		{"abcd", "_bdd", likeNoEscape, false, nil},
		{"abcd", "_b_d", likeNoEscape, true, nil},

		{"abcd", "____", likeNoEscape, true, nil},
		{"abcd", "____%", likeNoEscape, true, nil},
		{"abcd", "%____", likeNoEscape, true, nil},
		{"abcd", "%__", likeNoEscape, true, nil},

		{"", "_", likeNoEscape, false, nil},
		{"", "%", likeNoEscape, true, nil},
		{"abcd", "%%%%%", likeNoEscape, true, nil},
		{"abcd", "_____", likeNoEscape, false, nil},
		{"", "", likeNoEscape, true, nil},

		{"_", "\x00_", '\x00', true, nil},
		{"\x00", "\x00\x00", '\x00', true, nil},
		{"", "\x00", '\x00', false, errMalformedEscapeSequence},
		{"_", "\x00_", likeNoEscape, false, nil},

		{"aaaxb", "%aa_b%", likeNoEscape, true, nil},
		{"axxa界b", "%a_b%", likeNoEscape, true, nil},
		{"ab", "%_ab%", likeNoEscape, false, nil},
		{"猫ab", "%_ab%", likeNoEscape, true, nil},
		{"a\xff", "%_\ufffd%", likeNoEscape, true, nil},
		{"a界_猫", "%_!_猫%", '!', true, nil},
		{"aaaxb", "aa_b%", likeNoEscape, false, nil},
		{"abc", "ab%bc", likeNoEscape, false, nil},
		{"界x界猫b尾", "%界_b%尾", likeNoEscape, true, nil},
		{"界x界猫猫b尾", "%界_b%尾", likeNoEscape, false, nil},
		{"a%猫b", "%§%_b", '§', true, nil},
		{"a_b", "a__b", '_', true, nil},
		{"abc", "abc!", '!', false, errMalformedEscapeSequence},
		{"abc", "x%!a", '!', false, errMalformedEscapeSequence},

		{"a%%d", `a\%\%d`, '\\', true, nil},
		{"a%%d", `a\%d`, '\\', false, nil},
		{`a%%\d`, `a\%\%\\d`, '\\', true, nil},
		{`a%%\`, `a\%\%\\`, '\\', true, nil},
		{`a%__%\`, `a\%\_\_\%\\`, '\\', true, nil},

		{`a%__%\`, `a\%\_\_\%_`, '\\', true, nil},
		{`a%__%\`, `a\%\_\__`, '\\', false, nil},
		{`a%__%\`, `a\%\_\_%`, '\\', true, nil},
		{`a%__%\`, `a?%?_?_?%\`, '?', true, nil},
	}

	for _, tc := range evalCases {
		res, err := evalSQLLike(tc.iText, tc.iPat, tc.iEsc)
		if res != tc.matchExpected || err != tc.errExpected {
			t.Errorf("evalSQLLike(%q, %q, %q) = (%v, %v), want (%v, %v)",
				tc.iText, tc.iPat, tc.iEsc, res, err, tc.matchExpected, tc.errExpected)
		}
	}
}

func BenchmarkEvalSQLLike(b *testing.B) {
	repeated := strings.Repeat("a", 65536)
	periodic := strings.Repeat("ab", 32768)
	for _, tc := range []struct {
		name, text, pattern string
		want                bool
	}{
		{"short", "mail delivered", "%mail%", true},
		{"unicode", "a界a猫犬尾", "%a_犬%尾", true},
		{"leading", repeated, "%_" + strings.Repeat("a", 2048) + "b%", false},
		{"inner", repeated, "%a" + strings.Repeat("_", 2048) + "b%", false},
		{"anchored", repeated, "%" + strings.Repeat("a", 2048) + "_b", false},
		{"periodic", periodic, "%_" + strings.Repeat("ab", 1024) + "b%", false},
		{"mixed", periodic, "%" + strings.Repeat("a_", 1024) + "b%", false},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				got, err := evalSQLLike(tc.text, tc.pattern, likeNoEscape)
				if err != nil || got != tc.want {
					b.Fatalf("got (%v, %v), want (%v, nil)", got, err, tc.want)
				}
			}
		})
	}
}
