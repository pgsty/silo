// Copyright (c) 2026 Feng Ruohang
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
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package audit

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestToEntryRequestHeaders(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	original := []string{"AWS example", "Bearer first", " \tBEARER\tsecond", "BearerExample third"}
	req.Header["authorization"] = slices.Clone(original)
	req.Header["X-Test"] = []string{"one", "two"}

	entry := ToEntry(httptest.NewRecorder(), req, nil, "test")
	const want = "AWS example,Bearer **REDACTED**,Bearer **REDACTED**,BearerExample third"
	if got := entry.ReqHeader["authorization"]; got != want {
		t.Errorf("audit authorization = %q, want %q", got, want)
	}
	if got := entry.ReqHeader["X-Test"]; got != "one,two" {
		t.Errorf("audit X-Test = %q, want one,two", got)
	}
	if !slices.Equal(req.Header["authorization"], original) {
		t.Error("auditing modified the request")
	}
}
