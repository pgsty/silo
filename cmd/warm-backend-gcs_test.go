// Copyright (c) 2027 Dwin Gharibi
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
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWarmBackendGCSNotFound(t *testing.T) {
	gcs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":{"code":404,"message":"Not Found","errors":[{"message":"Not Found","domain":"global","reason":"notFound"}]}}`))
	}))
	defer gcs.Close()
	t.Setenv("STORAGE_EMULATOR_HOST", gcs.Listener.Addr().String())

	backend, err := newWarmBackendGCS(*tierEditFixture()["GCS"].GCS, "GCS")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.client.Close()

	if err := backend.Remove(t.Context(), "object", ""); !isErrObjectNotFound(err) {
		t.Errorf("Remove: got %T %v, want ObjectNotFound", err, err)
	}
	if _, err := backend.Get(t.Context(), "object", "", WarmBackendGetOpts{length: 1}); !isErrObjectNotFound(err) {
		t.Errorf("Get: got %T %v, want ObjectNotFound", err, err)
	}
	if _, err := backend.InUse(t.Context()); !isErrBucketNotFound(err) {
		t.Errorf("InUse: got %T %v, want BucketNotFound", err, err)
	}
}
