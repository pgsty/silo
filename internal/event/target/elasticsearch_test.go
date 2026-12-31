// Copyright (c) 2026 Feng Ruohang
//
// This file is part of Silo Object Storage.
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

package target

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	elasticsearch7 "github.com/elastic/go-elasticsearch/v7"
	"github.com/elastic/go-elasticsearch/v7/esapi"
	"github.com/minio/minio/internal/event"
	"github.com/minio/minio/internal/store"
)

type esDeleteTransport struct {
	head, del int
	methods   []string
}

func (tr *esDeleteTransport) Perform(r *http.Request) (*http.Response, error) {
	tr.methods = append(tr.methods, r.Method)
	status := tr.head
	if r.Method == http.MethodDelete {
		status = tr.del
	}
	return &http.Response{StatusCode: status, Body: http.NoBody}, nil
}

func TestElasticsearchNamespaceDeleteReplay(t *testing.T) {
	for _, tc := range []struct {
		head, del            int
		wantMethods, wantErr string
	}{
		{200, 200, "HEAD DELETE", ""},
		{404, 200, "HEAD", ""},
		{403, 200, "HEAD", "403"},
		{500, 200, "HEAD", "500"},
		{204, 200, "HEAD", "204"},
		{200, 403, "HEAD DELETE", "403"},
	} {
		t.Run(fmt.Sprintf("HEAD%d-DELETE%d", tc.head, tc.del), func(t *testing.T) {
			q := store.NewQueueStore[event.Event](t.TempDir(), 1, event.StoreExtension)
			if err := q.Open(); err != nil {
				t.Fatal(err)
			}
			key, err := q.Put(event.Event{EventName: event.ObjectRemovedDelete})
			if err != nil {
				t.Fatal(err)
			}
			tr := &esDeleteTransport{head: tc.head, del: tc.del}
			target := ElasticsearchTarget{
				args:   ElasticsearchArgs{Format: event.NamespaceFormat, Index: "events"},
				client: &esClientV7{&elasticsearch7.Client{API: esapi.New(tr)}},
				store:  q,
			}
			err = target.SendFromStore(key)
			if got := strings.Join(tr.methods, " "); got != tc.wantMethods {
				t.Errorf("requests = %q, want %q", got, tc.wantMethods)
			}
			if tc.wantErr == "" {
				if err != nil || q.Len() != 0 {
					t.Errorf("got err=%v, pending=%d, want success and empty queue", err, q.Len())
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) || q.Len() != 1 {
				t.Errorf("got err=%v, pending=%d, want error containing %s and one pending event", err, q.Len(), tc.wantErr)
			}
		})
	}
}
