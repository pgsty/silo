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

package s3select

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	parquetgo "github.com/fraugster/parquet-go"
	"github.com/fraugster/parquet-go/parquetschema"
	"github.com/klauspost/cpuid/v2"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio/internal/s3select/sql"
	"github.com/minio/simdjson-go"
)

func newStringRSC(s string) io.ReadSeekCloser {
	return newBytesRSC([]byte(s))
}

func newBytesRSC(b []byte) io.ReadSeekCloser {
	r := bytes.NewReader(b)
	segmentReader := func(offset int64) (io.ReadCloser, error) {
		_, err := r.Seek(offset, io.SeekStart)
		if err != nil {
			return nil, err
		}
		return io.NopCloser(r), nil
	}
	return NewObjectReadSeekCloser(segmentReader, int64(len(b)))
}

type testResponseWriter struct {
	statusCode int
	response   []byte
}

func (w *testResponseWriter) Header() http.Header {
	return nil
}

func (w *testResponseWriter) Write(p []byte) (int, error) {
	w.response = append(w.response, p...)
	return len(p), nil
}

func (w *testResponseWriter) WriteHeader(statusCode int) {
	w.statusCode = statusCode
}

func (w *testResponseWriter) Flush() {
}

type testResponseBody struct {
	io.Reader
	closed    chan struct{}
	closeOnce sync.Once
}

func (b *testResponseBody) Close() error {
	b.closeOnce.Do(func() { close(b.closed) })
	return nil
}

func evaluateSelectForTest(t *testing.T, requestXML, input []byte) ([]byte, error) {
	t.Helper()

	s3Select, err := NewS3Select(bytes.NewReader(requestXML))
	if err != nil {
		t.Fatal(err)
	}
	if err = s3Select.Open(newBytesRSC(input)); err != nil {
		t.Fatal(err)
	}

	w := &testResponseWriter{}
	s3Select.Evaluate(w)
	s3Select.Close()

	body := &testResponseBody{
		Reader: bytes.NewReader(w.response),
		closed: make(chan struct{}),
	}
	resp := http.Response{
		StatusCode:    http.StatusOK,
		Body:          body,
		ContentLength: int64(len(w.response)),
	}
	res, err := minio.NewSelectResults(&resp, "testbucket")
	if err != nil {
		t.Fatal(err)
	}
	result, readErr := io.ReadAll(res)
	// minio-go's parser closes the response after signaling EOF or an event
	// error. Wait for that owner instead of racing it with SelectResults.Close.
	<-body.closed
	return result, readErr
}

func TestJSONLinesRejectsOversizedRecord(t *testing.T) {
	requestXML := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT id from S3Object s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <JSON>
            <Type>LINES</Type>
        </JSON>
    </InputSerialization>
    <OutputSerialization>
        <JSON>
        </JSON>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>`)

	input := []byte(`{"id":1}` + "\n" + `{"id":2,"pad":"` + strings.Repeat("a", maxRecordSize) + `"}`)
	got, err := evaluateSelectForTest(t, requestXML, input)
	if err == nil {
		t.Fatal("expected OverMaxRecordSize error")
	}
	if !strings.Contains(err.Error(), "OverMaxRecordSize") {
		t.Fatalf("expected OverMaxRecordSize error, got %v", err)
	}
	if gotS := strings.TrimSpace(string(got)); gotS != `{"id":1}` {
		t.Fatalf("expected records before oversized record to be returned, got %q", gotS)
	}
}

type projectionRecorder struct {
	sql.Record
	columns int
}

func (r *projectionRecorder) Set(string, *sql.Value) (sql.Record, error) {
	r.columns++
	return r, nil
}

func TestSelectResultSize(t *testing.T) {
	s := S3Select{Output: OutputSerialization{format: jsonFormat}}
	input, err := s.outputRecord().Set("part", sql.FromString(strings.Repeat("a", maxRecordSize/2)))
	if err != nil {
		t.Fatal(err)
	}

	// Test the evaluation boundary separately from the encoded size limit.
	for _, tc := range []struct {
		name     string
		query    string
		columns  int
		tooLarge bool
	}{
		{"exact payload limit", "SELECT s.part, s.part FROM S3Object s", 2, false},
		{"one byte over", "SELECT s.part, s.part, 'x' FROM S3Object s", 2, true},
		{"nested values", "SELECT (s.part, 1), (s.part, 2) FROM S3Object s", 1, true},
		{"list in predicate", "SELECT 1 FROM S3Object s WHERE (s.part, s.part, 'x') IS NOT NULL", 0, true},
		{"membership candidates", "SELECT 1 FROM S3Object s WHERE 'ok' IN (s.part, s.part, 'ok')", 1, false},
		{"single array candidate", "SELECT 1 FROM S3Object s WHERE 2 IN ((1, 2))", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stmt, err := sql.ParseSelectStatement(tc.query + " LIMIT 1")
			if err != nil {
				t.Fatal(err)
			}
			out := &projectionRecorder{}
			row, err := stmt.Eval(input, out)
			if tc.tooLarge {
				var selErr SelectError
				if !errors.As(err, &selErr) || selErr.ErrorCode() != "OverMaxRecordSize" || selErr.HTTPStatusCode() != http.StatusBadRequest {
					t.Fatalf("expected OverMaxRecordSize, got %v", err)
				}
				if row != nil || stmt.LimitReached() {
					t.Fatal("incomplete row was returned or counted")
				}
			} else if err != nil || row != out || !stmt.LimitReached() {
				t.Fatalf("expected one result row, got %v", err)
			}
			if out.columns != tc.columns {
				t.Fatalf("Set called %d times, want %d", out.columns, tc.columns)
			}
		})
	}
}

func TestSelectResultSizeEvent(t *testing.T) {
	request := []byte(`<SelectObjectContentRequest>
	<Expression>SELECT s._1, s._1 FROM S3Object s</Expression>
	<ExpressionType>SQL</ExpressionType>
	<InputSerialization><CSV/></InputSerialization>
	<OutputSerialization><CSV/></OutputSerialization>
</SelectObjectContentRequest>`)
	for _, tc := range []struct {
		name  string
		input string
		want  string
	}{
		{"payload too large", "ok\n" + strings.Repeat("a", maxRecordSize/2+1), "ok,ok\n"},
		{"delimiters exceed limit", strings.Repeat("a", maxRecordSize/2), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := evaluateSelectForTest(t, request, []byte(tc.input+"\n"))
			if err == nil || !strings.Contains(err.Error(), "OverMaxRecordSize") {
				t.Fatalf("expected OverMaxRecordSize, got %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("expected %q before size error, got %d bytes", tc.want, len(got))
			}
		})
	}
}

type testRecordReader func(sql.Record) (sql.Record, error)

func (r testRecordReader) Read(dst sql.Record) (sql.Record, error) { return r(dst) }
func (testRecordReader) Close() error                              { return nil }

func TestEvaluateOutputBatching(t *testing.T) {
	for _, tc := range []struct {
		name    string
		records int
		size    int
	}{
		{"bytes", 2, maxRecordSize / 2},
		{"count", 100, 2048},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stmt, err := sql.ParseSelectStatement("SELECT * FROM S3Object")
			if err != nil {
				t.Fatal(err)
			}
			s := &S3Select{
				statement: &stmt,
				Input:     InputSerialization{format: jsonFormat},
				Output:    OutputSerialization{format: jsonFormat},
			}
			s.Output.JSONArgs.RecordDelimiter = "\n"
			w := &testResponseWriter{}
			var want bytes.Buffer
			synctest.Test(t, func(t *testing.T) {
				n := 0
				s.recordReader = testRecordReader(func(dst sql.Record) (sql.Record, error) {
					if n > tc.records {
						return nil, io.EOF
					}
					if n == tc.records-1 || n == tc.records {
						// Let the writer stage any batch before supplying another row.
						synctest.Wait()
						if got, want := bytes.Contains(w.response, recordsHeader), n == tc.records; got != want {
							t.Errorf("Records event after %d rows: got %t, want %t", n, got, want)
						}
					}
					value := "tail"
					if n < tc.records {
						value = fmt.Sprintf("%0*d", tc.size-len(`{"v":""}`)-1, n)
					}
					n++
					fmt.Fprintf(&want, "{\"v\":%q}\n", value)
					if dst == nil {
						dst = s.outputRecord()
					}
					dst.Reset()
					return dst.Set("v", sql.FromString(value))
				})
				s.Evaluate(w)
				if n != tc.records+1 {
					t.Fatalf("read %d rows, want %d", n, tc.records+1)
				}
			})
			got, err := decodeEvents(t, w.response)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want.Bytes()) {
				t.Fatalf("unexpected record data, got %d bytes, want %d", len(got), want.Len())
			}
			if !bytes.Contains(w.response, newStatsMessage(-1, -1, int64(want.Len()))) {
				t.Fatalf("missing final stats for %d returned bytes", want.Len())
			}
		})
	}
}

func TestEvaluateOutputRecordSize(t *testing.T) {
	const request = `<SelectRequest>
		<Expression>SELECT * FROM S3Object</Expression>
		<ExpressionType>SQL</ExpressionType>
		<InputSerialization><JSON><Type>LINES</Type></JSON></InputSerialization>
		<OutputSerialization><JSON><RecordDelimiter>&#13;&#10;</RecordDelimiter></JSON></OutputSerialization>
	</SelectRequest>`
	for _, size := range []int{maxRecordSize, maxRecordSize + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			s, err := NewS3Select(strings.NewReader(request))
			if err != nil {
				t.Fatal(err)
			}
			// Isolate the output limit and count both bytes of the delimiter.
			value := strings.Repeat("x", size-len(`{"v":""}`)-2)
			rows := []string{"first", value}
			s.recordReader = testRecordReader(func(sql.Record) (sql.Record, error) {
				if len(rows) == 0 {
					if size > maxRecordSize {
						t.Error("read past the output size error")
					}
					return nil, io.EOF
				}
				v := rows[0]
				rows = rows[1:]
				return s.outputRecord().Set("v", sql.FromString(v))
			})
			w := &testResponseWriter{}
			s.Evaluate(w)
			got, err := decodeEvents(t, w.response)
			want := `{"v":"first"}` + "\r\n"
			if size == maxRecordSize {
				if err != nil {
					t.Fatal(err)
				}
				want += `{"v":"` + value + `"}` + "\r\n"
			} else if err == nil || !strings.Contains(err.Error(), "OverMaxRecordSize") {
				t.Fatalf("expected OverMaxRecordSize, got %v", err)
			}
			if string(got) != want {
				t.Fatalf("unexpected record data, got %d bytes, want %d", len(got), len(want))
			}
		})
	}
}

type failingJSONRecord struct {
	sql.Record
	writes int
}

func (r *failingJSONRecord) Clone(sql.Record) sql.Record { return r }

func (r *failingJSONRecord) WriteJSON(w io.Writer) error {
	r.writes++
	_, _ = io.WriteString(w, "partial")
	return io.ErrShortWrite
}

func TestEvaluateMarshalError(t *testing.T) {
	marshalEvent := NewErrorMessage("InternalError", io.ErrShortWrite.Error())
	readErr := errTruncatedInput(io.ErrUnexpectedEOF)
	readEvent := NewErrorMessage(readErr.ErrorCode(), readErr.ErrorMessage())
	for _, tc := range []struct {
		name    string
		query   string
		readErr error
		prefix  bool
		want    []byte
	}{
		{"end of input", "SELECT * FROM S3Object", io.EOF, false, marshalEvent},
		{"limit", "SELECT * FROM S3Object LIMIT 1", readErr, false, marshalEvent},
		{"prior read error", "SELECT * FROM S3Object", readErr, false, readEvent},
		{"complete row before error", "SELECT * FROM S3Object", io.EOF, true, append(newRecordsMessage([]byte(`{"v":1}`)), marshalEvent...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stmt, err := sql.ParseSelectStatement(tc.query)
			if err != nil {
				t.Fatal(err)
			}
			record := &failingJSONRecord{}
			s := &S3Select{
				statement: &stmt,
				Input:     InputSerialization{format: jsonFormat},
				Output:    OutputSerialization{format: jsonFormat},
			}
			s.recordReader = testRecordReader(func(prev sql.Record) (sql.Record, error) {
				if prev == nil && tc.prefix {
					return s.outputRecord().Set("v", sql.FromInt(1))
				}
				if prev != record {
					return record, nil
				}
				return nil, tc.readErr
			})
			w := &testResponseWriter{}
			synctest.Test(t, func(t *testing.T) {
				s.Evaluate(w)
			})
			if record.writes != 1 {
				t.Fatalf("got %d marshal attempts, want one", record.writes)
			}
			if !bytes.Equal(w.response, tc.want) {
				t.Fatalf("got %q, want %q", w.response, tc.want)
			}
		})
	}
}

func TestEvaluateStopsWriterOnPanic(t *testing.T) {
	stmt, err := sql.ParseSelectStatement("SELECT * FROM S3Object")
	if err != nil {
		t.Fatal(err)
	}
	// synctest requires all goroutines started in the test to exit.
	synctest.Test(t, func(t *testing.T) {
		s := &S3Select{
			statement: &stmt,
			recordReader: testRecordReader(func(sql.Record) (sql.Record, error) {
				panic(io.ErrUnexpectedEOF)
			}),
		}
		w := &testResponseWriter{}
		defer func() {
			if got := recover(); got != io.ErrUnexpectedEOF {
				t.Fatalf("unexpected panic value %v", got)
			}
			if len(w.response) != 0 {
				t.Fatalf("unexpected response %q", w.response)
			}
		}()
		s.Evaluate(w)
	})
}

func TestEvaluatePreservesSelectErrorEvents(t *testing.T) {
	requestXML := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT * from S3Object</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <JSON>
            <Type>LINES</Type>
        </JSON>
    </InputSerialization>
    <OutputSerialization>
        <JSON>
        </JSON>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>`)

	_, err := evaluateSelectForTest(t, requestXML, []byte("{bad}\n"))
	if err == nil {
		t.Fatal("expected JSONParsingError")
	}
	if !strings.Contains(err.Error(), "JSONParsingError") {
		t.Fatalf("expected JSONParsingError, got %v", err)
	}
	if strings.Contains(err.Error(), "InternalError") {
		t.Fatalf("select error was folded into InternalError: %v", err)
	}
}

func TestSelectSignedExponents(t *testing.T) {
	const records = `{"id":"a","v":1e-7}
{"id":"b","v":1.5E-10}
{"id":"c","v":6.02214076e+23}
{"id":"d","v":2.5e3}
`
	const want = `{"id":"a","v":1e-7}
{"id":"b","v":1.5e-10}
{"id":"c","v":6.02214076e+23}
{"id":"d","v":2500}`
	tests := []struct {
		name  string
		query string
		want  string
	}{
		{"whole record", "SELECT * FROM S3Object s", want},
		{"fields", "SELECT s.id, s.v FROM S3Object s", want},
		{"small value", "SELECT s.id FROM S3Object s WHERE s.v > 0.00000005 AND s.v < 1", `{"id":"a"}`},
		{"large value", "SELECT s.id FROM S3Object s WHERE s.v > 10000 AND s.v < 1000000000000000000000000", `{"id":"c"}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var query bytes.Buffer
			if err := xml.EscapeText(&query, []byte(test.query)); err != nil {
				t.Fatal(err)
			}
			request := fmt.Appendf(nil, `<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>%s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>%s</InputSerialization>
    <OutputSerialization>%s</OutputSerialization>
</SelectObjectContentRequest>`, query.String(), `<JSON><Type>LINES</Type></JSON>`, `<JSON></JSON>`)
			got, err := evaluateSelectForTest(t, request, []byte(records))
			if err != nil {
				t.Fatalf("%s: %v", test.query, err)
			}
			if result := strings.TrimSpace(string(got)); result != test.want {
				t.Errorf("%s:\ngot  %s\nwant %s", test.query, result, test.want)
			}
		})
	}
}

func TestSelectInvalidExponentWithLimit(t *testing.T) {
	// A failed decode must not satisfy LIMIT before the reader reports the error.
	for _, mode := range []string{"LINES", "DOCUMENT"} {
		request := fmt.Appendf(nil, `<SelectObjectContentRequest>
    <Expression>SELECT * FROM S3Object LIMIT 1</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization><JSON><Type>%s</Type></JSON></InputSerialization>
    <OutputSerialization><JSON/></OutputSerialization>
</SelectObjectContentRequest>`, mode)
		for _, input := range []string{"1e+", "1E-", "1e+309", `{"v":1e-}`} {
			got, err := evaluateSelectForTest(t, request, []byte(input))
			if len(got) != 0 || err == nil || !strings.Contains(err.Error(), "JSONParsingError") {
				t.Errorf("%s %q: got %q, %v, want no records and JSONParsingError", mode, input, got, err)
			}
		}
	}
}

func TestJSONQueries(t *testing.T) {
	input := `{"id": 0,"title": "Test Record","desc": "Some text","synonyms": ["foo", "bar", "whatever"]}
	{"id": 1,"title": "Second Record","desc": "another text","synonyms": ["some", "synonym", "value"]}
	{"id": 2,"title": "Second Record","desc": "another text","numbers": [2, 3.0, 4]}
	{"id": 3,"title": "Second Record","desc": "another text","nested": [[2, 3.0, 4], [7, 8.5, 9]]}`

	testTable := []struct {
		name       string
		query      string
		requestXML []byte // override request XML
		wantResult string
		withJSON   string // Override JSON input
	}{
		{
			name:  "like-nul-escape-column",
			query: `SELECT s.title LIKE s.pat ESCAPE s.esc AS explicit, s.title LIKE s.pat AS implicit FROM S3Object s`,
			withJSON: `{"title":"_","pat":"\u0000_","esc":"\u0000"}
{"title":"_","pat":"\u0000_","esc":""}`,
			wantResult: `{"explicit":true,"implicit":false}
{"explicit":false,"implicit":false}`,
		},
		{
			name:  "like-escape-underscore",
			query: `SELECT s.id FROM S3Object s WHERE s.title LIKE 'a!_b' ESCAPE '!'`,
			withJSON: `{"id":1,"title":"a_b"}
{"id":2,"title":"a!xb"}`,
			wantResult: `{"id":1}`,
		},
		{
			name:  "not-like-escape-percent",
			query: `SELECT s.id FROM S3Object s WHERE s.title NOT LIKE 'a!%b' ESCAPE '!'`,
			withJSON: `{"id":1,"title":"a%b"}
{"id":2,"title":"a!xb"}`,
			wantResult: `{"id":2}`,
		},
		{
			name:  "like-retry-after-percent",
			query: `SELECT s.id FROM S3Object s WHERE s.title LIKE '%a_b'`,
			withJSON: `{"id":1,"title":"axayb"}
{"id":2,"title":"axaybc"}`,
			wantResult: `{"id":1}`,
		},
		{
			name:  "like-retry-escaped-underscore",
			query: `SELECT s.id FROM S3Object s WHERE s.title LIKE '%!__b' ESCAPE '!'`,
			withJSON: `{"id":1,"title":"_x_yb"}
{"id":2,"title":"_yb"}
{"id":3,"title":"ayb"}`,
			wantResult: `{"id":1}
{"id":2}`,
		},
		{
			name:       "like-escape-unicode",
			query:      `SELECT s.id FROM S3Object s WHERE s.title LIKE 'a§_b' ESCAPE '§'`,
			withJSON:   `{"id":1,"title":"a_b"}`,
			wantResult: `{"id":1}`,
		},
		{
			name:       "like-escape-after-unicode",
			query:      `SELECT s.id FROM S3Object s WHERE s.title LIKE 'é!_' ESCAPE '!'`,
			withJSON:   `{"id":1,"title":"é_"}`,
			wantResult: `{"id":1}`,
		},
		{
			name:  "like-escape-wildcard",
			query: `SELECT s.id FROM S3Object s WHERE s.title LIKE 'a%_b' ESCAPE '%'`,
			withJSON: `{"id":1,"title":"a_b"}
{"id":2,"title":"axb"}`,
			wantResult: `{"id":1}`,
		},
		{
			name:       "like-no-escape",
			query:      `SELECT s.id FROM S3Object s WHERE s.title LIKE 'a!_b'`,
			withJSON:   `{"id":1,"title":"a!xb"}`,
			wantResult: `{"id":1}`,
		},
		{
			name:       "select-in-array-full",
			query:      `SELECT * from s3object s WHERE 'bar' IN s.synonyms[*]`,
			wantResult: `{"id":0,"title":"Test Record","desc":"Some text","synonyms":["foo","bar","whatever"]}`,
		},
		{
			name:  "simple-in-array",
			query: `SELECT * from s3object s WHERE s.id IN (1,3)`,
			wantResult: `{"id":1,"title":"Second Record","desc":"another text","synonyms":["some","synonym","value"]}
{"id":3,"title":"Second Record","desc":"another text","nested":[[2,3,4],[7,8.5,9]]}`,
		},
		{
			name:       "select-in-array-single",
			query:      `SELECT synonyms from s3object s WHERE 'bar' IN s.synonyms[*] `,
			wantResult: `{"synonyms":["foo","bar","whatever"]}`,
		},
		{
			name:       "donatello-1",
			query:      `SELECT * from s3object s WHERE 'bar' in s.synonyms`,
			wantResult: `{"id":0,"title":"Test Record","desc":"Some text","synonyms":["foo","bar","whatever"]}`,
		},
		{
			name:       "donatello-2",
			query:      `SELECT * from s3object s WHERE 'bar' in s.synonyms[*]`,
			wantResult: `{"id":0,"title":"Test Record","desc":"Some text","synonyms":["foo","bar","whatever"]}`,
		},
		{
			name:       "in-expression-precedence-1",
			query:      "select * from s3object s where 'bar' in s.synonyms and s.id = 0",
			wantResult: `{"id":0,"title":"Test Record","desc":"Some text","synonyms":["foo","bar","whatever"]}`,
		},
		{
			name:       "in-expression-precedence-2",
			query:      "select * from s3object s where 'some' in ('somex', s.synonyms[0]) and s.id = 1",
			wantResult: `{"id":1,"title":"Second Record","desc":"another text","synonyms":["some","synonym","value"]}`,
		},
		{
			name:       "wrapped-aggregate-nullif",
			query:      `SELECT NULLIF(COUNT(*),4) AS n FROM S3Object s`,
			wantResult: `{"n":null}`,
		},
		{
			name:       "wrapped-aggregate-like",
			query:      `SELECT CAST(COUNT(*) AS STRING) LIKE '4' AS matches FROM S3Object s`,
			wantResult: `{"matches":true}`,
		},
		{
			name:       "wrapped-aggregate-cast",
			query:      `SELECT CAST(COUNT(*) AS INT) AS n FROM S3Object s WHERE s.id >= 2`,
			wantResult: `{"n":2}`,
		},
		{
			name:       "wrapped-aggregate-coalesce",
			query:      `SELECT COALESCE(MAX(s.id), 9) AS n, SUM(s.id) AS total FROM S3Object s`,
			wantResult: `{"n":3,"total":6}`,
		},
		{
			name:       "wrapped-aggregate-no-rows",
			query:      `SELECT COALESCE(MAX(s.id), 9) AS n FROM S3Object s WHERE s.id > 3`,
			wantResult: `{"n":9}`,
		},
		{
			name:       "wrapped-aggregate-substring",
			query:      `SELECT SUBSTRING('abcdef', 2, COUNT(*)) AS part FROM S3Object`,
			wantResult: `{"part":"bcde"}`,
		},
		{
			name:       "wrapped-aggregate-nested",
			query:      `SELECT SUBSTRING(CAST(COUNT(*) AS STRING) FROM 1 FOR 1) AS digit FROM S3Object`,
			wantResult: `{"digit":"4"}`,
		},
		{
			name:       "wrapped-aggregate-substring-for",
			query:      `SELECT SUBSTRING('abcdef' FROM 2 FOR COUNT(*)) AS part FROM S3Object`,
			wantResult: `{"part":"bcde"}`,
		},
		{
			name:       "wrapped-aggregate-date",
			query:      `SELECT EXTRACT(DAY FROM DATE_ADD(DAY, COUNT(*), '2020-01-01T')) AS d FROM S3Object`,
			wantResult: `{"d":5}`,
		},
		{
			name:       "in-expression-with-aggregation",
			query:      "select SUM(s.id) from s3object s Where 2 in s.numbers[*] or 'some' in s.synonyms[*]",
			wantResult: `{"_1":3}`,
		},
		{
			name:  "bignum-1",
			query: `SELECT id from s3object s WHERE s.id <= 9223372036854775807`,
			wantResult: `{"id":0}
{"id":1}
{"id":2}
{"id":3}`,
		},
		{
			name:  "bignum-2",
			query: `SELECT id from s3object s WHERE s.id >= -9223372036854775808`,
			wantResult: `{"id":0}
{"id":1}
{"id":2}
{"id":3}`,
		},
		{
			name:       "donatello-3",
			query:      `SELECT * from s3object s WHERE 'value' IN s.synonyms[*]`,
			wantResult: `{"id":1,"title":"Second Record","desc":"another text","synonyms":["some","synonym","value"]}`,
		},
		{
			name:       "select-in-number",
			query:      `SELECT * from s3object s WHERE 4 in s.numbers[*]`,
			wantResult: `{"id":2,"title":"Second Record","desc":"another text","numbers":[2,3,4]}`,
		},
		{
			name:       "select-in-number-float",
			query:      `SELECT * from s3object s WHERE 3 in s.numbers[*]`,
			wantResult: `{"id":2,"title":"Second Record","desc":"another text","numbers":[2,3,4]}`,
		},
		{
			name:       "select-in-number-float-in-sql",
			query:      `SELECT * from s3object s WHERE 3.0 in s.numbers[*]`,
			wantResult: `{"id":2,"title":"Second Record","desc":"another text","numbers":[2,3,4]}`,
		},
		{
			name:       "select-in-list-match",
			query:      `SELECT * from s3object s WHERE (2,3,4) IN s.nested[*]`,
			wantResult: `{"id":3,"title":"Second Record","desc":"another text","nested":[[2,3,4],[7,8.5,9]]}`,
		},
		{
			name:       "select-in-nested-float",
			query:      `SELECT s.nested from s3object s WHERE 8.5 IN s.nested[*][*]`,
			wantResult: `{"nested":[[2,3,4],[7,8.5,9]]}`,
		},
		{
			name:       "select-in-combine-and",
			query:      `SELECT s.nested from s3object s WHERE (8.5 IN s.nested[*][*]) AND (s.id > 0)`,
			wantResult: `{"nested":[[2,3,4],[7,8.5,9]]}`,
		},
		{
			name:       "select-in-combine-and-no",
			query:      `SELECT s.nested from s3object s WHERE (8.5 IN s.nested[*][*]) AND (s.id = 0)`,
			wantResult: ``,
		},
		{
			name:       "select-in-nested-float-no-flat",
			query:      `SELECT s.nested from s3object s WHERE 8.5 IN s.nested[*]`,
			wantResult: ``,
		},
		{
			name:       "select-empty-field-result",
			query:      `SELECT * from s3object s WHERE s.nested[0][0] = 2`,
			wantResult: `{"id":3,"title":"Second Record","desc":"another text","nested":[[2,3,4],[7,8.5,9]]}`,
		},
		{
			name:       "select-arrays-specific",
			query:      `SELECT * from s3object s WHERE s.nested[1][0] = 7`,
			wantResult: `{"id":3,"title":"Second Record","desc":"another text","nested":[[2,3,4],[7,8.5,9]]}`,
		},
		{
			name:       "wrong-index-no-result",
			query:      `SELECT * from s3object s WHERE s.nested[0][0] = 7`,
			wantResult: ``,
		},
		{
			name:  "not-equal-result",
			query: `SELECT * from s3object s WHERE s.nested[1][0] != 7`,
			wantResult: `{"id":0,"title":"Test Record","desc":"Some text","synonyms":["foo","bar","whatever"]}
{"id":1,"title":"Second Record","desc":"another text","synonyms":["some","synonym","value"]}
{"id":2,"title":"Second Record","desc":"another text","numbers":[2,3,4]}`,
		},
		{
			name:       "indexed-list-match",
			query:      `SELECT * from s3object s WHERE (7,8.5,9) IN s.nested[1]`,
			wantResult: ``,
		},
		{
			name:       "indexed-list-match-equals",
			query:      `SELECT * from s3object s WHERE (7,8.5,9) = s.nested[1]`,
			wantResult: `{"id":3,"title":"Second Record","desc":"another text","nested":[[2,3,4],[7,8.5,9]]}`,
		},
		{
			name:       "indexed-list-match-equals-s-star",
			query:      `SELECT s.* from s3object s WHERE (7,8.5,9) = s.nested[1]`,
			wantResult: `{"id":3,"title":"Second Record","desc":"another text","nested":[[2,3,4],[7,8.5,9]]}`,
		},
		{
			name:       "indexed-list-match-equals-s-index",
			query:      `SELECT s.nested[1], s.nested[0] from s3object s WHERE (7,8.5,9) = s.nested[1]`,
			wantResult: `{"_1":[7,8.5,9],"_2":[2,3,4]}`,
		},
		{
			name:  "indexed-list-match-not-equals",
			query: `SELECT * from s3object s WHERE (7,8.5,9) != s.nested[1]`,
			wantResult: `{"id":0,"title":"Test Record","desc":"Some text","synonyms":["foo","bar","whatever"]}
{"id":1,"title":"Second Record","desc":"another text","synonyms":["some","synonym","value"]}
{"id":2,"title":"Second Record","desc":"another text","numbers":[2,3,4]}`,
		},
		{
			name:       "indexed-list-square-bracket",
			query:      `SELECT * from s3object s WHERE [7,8.5,9] = s.nested[1]`,
			wantResult: `{"id":3,"title":"Second Record","desc":"another text","nested":[[2,3,4],[7,8.5,9]]}`,
		},
		{
			name:       "indexed-list-square-bracket",
			query:      `SELECT * from s3object s WHERE [7,8.5,9] IN s.nested`,
			wantResult: `{"id":3,"title":"Second Record","desc":"another text","nested":[[2,3,4],[7,8.5,9]]}`,
		},
		{
			name:  "indexed-list-square-bracket",
			query: `SELECT * from s3object s WHERE id IN [3,2]`,
			wantResult: `{"id":2,"title":"Second Record","desc":"another text","numbers":[2,3,4]}
{"id":3,"title":"Second Record","desc":"another text","nested":[[2,3,4],[7,8.5,9]]}`,
		},
		{
			name:       "index-wildcard-in",
			query:      `SELECT * from s3object s WHERE (8.5) IN s.nested[1][*]`,
			wantResult: `{"id":3,"title":"Second Record","desc":"another text","nested":[[2,3,4],[7,8.5,9]]}`,
		},
		{
			name:       "index-wildcard-in",
			query:      `SELECT * from s3object s WHERE (8.0+0.5) IN s.nested[1][*]`,
			wantResult: `{"id":3,"title":"Second Record","desc":"another text","nested":[[2,3,4],[7,8.5,9]]}`,
		},
		{
			name:       "compare-mixed",
			query:      `SELECT id from s3object s WHERE value = true`,
			wantResult: `{"id":1}`,
			withJSON: `{"id":0, "value": false}
{"id":1, "value": true}
{"id":2, "value": 42}
{"id":3, "value": "true"}
`,
		},
		{
			name:       "compare-mixed-not",
			query:      `SELECT COUNT(id) as n from s3object s WHERE value != true`,
			wantResult: `{"n":3}`,
			withJSON: `{"id":0, "value": false}
{"id":1, "value": true}
{"id":2, "value": 42}
{"id":3, "value": "true"}
`,
		},
		{
			name:       "index-wildcard-in",
			query:      `SELECT * from s3object s WHERE title = 'Test Record'`,
			wantResult: `{"id":0,"title":"Test Record","desc":"Some text","synonyms":["foo","bar","whatever"]}`,
		},
		{
			name: "select-output-field-as-csv",
			requestXML: []byte(`<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT s.synonyms from s3object s WHERE 'whatever' IN s.synonyms</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <JSON>
            <Type>DOCUMENT</Type>
        </JSON>
    </InputSerialization>
    <OutputSerialization>
        <CSV>
	   <QuoteCharacter>"</QuoteCharacter>
        </CSV>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>`),
			wantResult: `"[""foo"",""bar"",""whatever""]"`,
		},
		{
			name:  "document",
			query: "",
			requestXML: []byte(`
<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>select * from s3object[*].elements[*] s where s.element_type = '__elem__merfu'</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <JSON>
            <Type>DOCUMENT</Type>
        </JSON>
    </InputSerialization>
    <OutputSerialization>
        <JSON>
        </JSON>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>`),
			withJSON: `
{
  "name": "small_pdf1.pdf",
  "lume_id": "9507193e-572d-4f95-bcf1-e9226d96be65",
  "elements": [
    {
      "element_type": "__elem__image",
      "element_id": "859d09c4-7cf1-4a37-9674-3a7de8b56abc",
      "attributes": {
        "__attr__image_dpi": 300,
        "__attr__image_size": [
          2550,
          3299
        ],
        "__attr__image_index": 1,
        "__attr__image_format": "JPEG",
        "__attr__file_extension": "jpg",
        "__attr__data": null
      }
    },
    {
      "element_type": "__elem__merfu",
      "element_id": "d868aefe-ef9a-4be2-b9b2-c9fd89cc43eb",
      "attributes": {
        "__attr__image_dpi": 300,
        "__attr__image_size": [
          2550,
          3299
        ],
        "__attr__image_index": 2,
        "__attr__image_format": "JPEG",
        "__attr__file_extension": "jpg",
        "__attr__data": null
      }
    }
  ],
  "data": "asdascasdc1234e123erdasdas"
}`,
			wantResult: `{"element_type":"__elem__merfu","element_id":"d868aefe-ef9a-4be2-b9b2-c9fd89cc43eb","attributes":{"__attr__image_dpi":300,"__attr__image_size":[2550,3299],"__attr__image_index":2,"__attr__image_format":"JPEG","__attr__file_extension":"jpg","__attr__data":null}}`,
		},
		{
			name:       "date_diff_long_days",
			query:      `SELECT DATE_DIFF(day, '1600T', '2000T') FROM S3Object LIMIT 1`,
			wantResult: `{"_1":146097}`,
		},
		{
			name:       "date_diff_long_seconds_reversed",
			query:      `SELECT DATE_DIFF(second, '2000T', '1600T') FROM S3Object LIMIT 1`,
			wantResult: `{"_1":-12622780800}`,
		},
		{
			name:       "date_diff_long_fractional",
			query:      `SELECT DATE_DIFF(hour, '1600-01-01T00:00:00.1Z', '2000T') FROM S3Object LIMIT 1`,
			wantResult: `{"_1":3506327}`,
		},
		{
			name:       "date_diff_subsecond",
			query:      `SELECT DATE_DIFF(second, '2020-01-01T00:00:00.9Z', '2020-01-01T00:00:01.1Z') FROM S3Object LIMIT 1`,
			wantResult: `{"_1":0}`,
		},
		{
			name:       "date_diff_month",
			query:      `SELECT date_diff(MONTH, '2019-10-20T', '2020-01-20T') FROM S3Object LIMIT 1`,
			wantResult: `{"_1":3}`,
		},
		{
			name:       "date_diff_month_neg",
			query:      `SELECT date_diff(MONTH, '2020-01-20T', '2019-10-20T') FROM S3Object LIMIT 1`,
			wantResult: `{"_1":-3}`,
		},
		// Examples from https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-glacier-select-sql-reference-date.html#s3-glacier-select-sql-reference-date-diff
		{
			name:       "date_diff_year",
			query:      `SELECT date_diff(year, '2010-01-01T', '2011-01-01T') FROM S3Object LIMIT 1`,
			wantResult: `{"_1":1}`,
		},
		{
			name:       "date_diff_year",
			query:      `SELECT date_diff(month, '2010-01-01T', '2010-05T') FROM S3Object LIMIT 1`,
			wantResult: `{"_1":4}`,
		},
		{
			name:       "date_diff_month_oney",
			query:      `SELECT date_diff(month, '2010T', '2011T') FROM S3Object LIMIT 1`,
			wantResult: `{"_1":12}`,
		},
		{
			name:       "date_diff_month_neg",
			query:      `SELECT date_diff(month, '2011T', '2010T') FROM S3Object LIMIT 1`,
			wantResult: `{"_1":-12}`,
		},
		{
			name:       "date_diff_days",
			query:      `SELECT date_diff(day, '2010-01-01T23:00:00Z', '2010-01-02T01:00:00Z') FROM S3Object LIMIT 1`,
			wantResult: `{"_1":0}`,
		},
		{
			name:       "date_diff_days_one",
			query:      `SELECT date_diff(day, '2010-01-01T23:00:00Z', '2010-01-02T23:00:00Z') FROM S3Object LIMIT 1`,
			wantResult: `{"_1":1}`,
		},
		{
			name:       "cast_from_int_to_float",
			query:      `SELECT cast(1 as float) FROM S3Object LIMIT 1`,
			wantResult: `{"_1":1}`,
		},
		{
			name:       "cast_from_float_to_float",
			query:      `SELECT cast(1.0 as float) FROM S3Object LIMIT 1`,
			wantResult: `{"_1":1}`,
		},
		{
			name:       "arithmetic_integer_operand",
			query:      `SELECT 1 / 2 FROM S3Object LIMIT 1`,
			wantResult: `{"_1":0}`,
		},
		{
			name:       "arithmetic_float_operand",
			query:      `SELECT 1.0 / 2.0 * .3 FROM S3Object LIMIT 1`,
			wantResult: `{"_1":0.15}`,
		},
		{
			name:       "arithmetic_integer_float_operand",
			query:      `SELECT 3.0 / 2, 5 / 2.0 FROM S3Object LIMIT 1`,
			wantResult: `{"_1":1.5,"_2":2.5}`,
		},
		{
			name:  "limit-1",
			query: `SELECT * FROM S3Object[*].elements[*] LIMIT 1`,
			requestXML: []byte(`
<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>select * from s3object[*].elements[*] s where s.element_type = '__elem__merfu'</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <JSON>
            <Type>DOCUMENT</Type>
        </JSON>
    </InputSerialization>
    <OutputSerialization>
        <JSON>
        </JSON>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>`),
			wantResult: `{"element_type":"__elem__merfu","element_id":"d868aefe-ef9a-4be2-b9b2-c9fd89cc43eb","attributes":{"__attr__image_dpi":300,"__attr__image_size":[2550,3299],"__attr__image_index":2,"__attr__image_format":"JPEG","__attr__file_extension":"jpg","__attr__data":null}}`,
			withJSON: `
{
  "name": "small_pdf1.pdf",
  "lume_id": "9507193e-572d-4f95-bcf1-e9226d96be65",
  "elements": [
    {
      "element_type": "__elem__image",
      "element_id": "859d09c4-7cf1-4a37-9674-3a7de8b56abc",
      "attributes": {
        "__attr__image_dpi": 300,
        "__attr__image_size": [
          2550,
          3299
        ],
        "__attr__image_index": 1,
        "__attr__image_format": "JPEG",
        "__attr__file_extension": "jpg",
        "__attr__data": null
      }
    },
    {
      "element_type": "__elem__merfu",
      "element_id": "d868aefe-ef9a-4be2-b9b2-c9fd89cc43eb",
      "attributes": {
        "__attr__image_dpi": 300,
        "__attr__image_size": [
          2550,
          3299
        ],
        "__attr__image_index": 2,
        "__attr__image_format": "JPEG",
        "__attr__file_extension": "jpg",
        "__attr__data": null
      }
    }
  ],
  "data": "asdascasdc1234e123erdasdas"
}`,
		},
		{
			name:       "limit-2",
			query:      `select * from s3object[*].person[*] limit 1`,
			wantResult: `{"Id":1,"Name":"Anshu","Address":"Templestowe","Car":"Jeep"}`,
			withJSON:   `{ "person": [ { "Id": 1, "Name": "Anshu", "Address": "Templestowe", "Car": "Jeep" }, { "Id": 2, "Name": "Ben Mostafa", "Address": "Las Vegas", "Car": "Mustang" }, { "Id": 3, "Name": "Rohan Wood", "Address": "Wooddon", "Car": "VW" } ] }`,
		},
		{
			name:  "nullif-number",
			query: `SELECT NULLIF(s.id, 0) AS n FROM S3Object s LIMIT 2`,
			wantResult: `{"n":null}
{"n":1}`,
		},
		{
			name:       "nullif-mixed-numbers",
			query:      `SELECT NULLIF(1, 1.0) AS n FROM S3Object LIMIT 1`,
			wantResult: `{"n":null}`,
		},
		{
			name:       "nullif-string-filter",
			query:      `SELECT s.id FROM S3Object s WHERE NULLIF(s.title, 'Test Record') IS NULL`,
			wantResult: `{"id":0}`,
		},
		{
			name:       "nullif-null-arguments",
			query:      `SELECT NULLIF(NULL, 7) AS a, NULLIF(7, NULL) AS b FROM S3Object LIMIT 1`,
			wantResult: `{"a":null,"b":7}`,
		},
		{
			name:       "lower-case-is",
			query:      `select * from s3object[*] as s where s.request.header['User-Agent'] is not null`,
			wantResult: `{"request":{"uri":"/1","header":{"User-Agent":"test"}}}`,
			withJSON: `{"request":{"uri":"/1","header":{"User-Agent":"test"}}}
{"request":{"uri":"/2","header":{}}}`,
		},
		{
			name:       "is-not-missing",
			query:      `select * from s3object[*] as s where s.request.header['User-Agent'] is not missing`,
			wantResult: `{"request":{"uri":"/1","header":{"User-Agent":"test"}}}`,
			withJSON: `{"request":{"uri":"/1","header":{"User-Agent":"test"}}}
{"request":{"uri":"/2","header":{}}}`,
		},
		{
			name:  "is-not-missing-2",
			query: `select * from s3object[*] as s where s.request.header is not missing`,
			wantResult: `{"request":{"uri":"/1","header":{"User-Agent":"test"}}}
{"request":{"uri":"/2","header":{}}}`,
			withJSON: `{"request":{"uri":"/1","header":{"User-Agent":"test"}}}
{"request":{"uri":"/2","header":{}}}`,
		},
		{
			name:  "is-not-missing-null",
			query: `select * from s3object[*] as s where s.request.header is not missing`,
			wantResult: `{"request":{"uri":"/1","header":{"User-Agent":"test"}}}
{"request":{"uri":"/2","header":null}}`,
			withJSON: `{"request":{"uri":"/1","header":{"User-Agent":"test"}}}
{"request":{"uri":"/2","header":null}}`,
		},
		{
			name:       "is-not-missing",
			query:      `select * from s3object[*] as s where s.request.header['User-Agent'] is not missing`,
			wantResult: `{"request":{"uri":"/1","header":{"User-Agent":"test"}}}`,
			withJSON: `{"request":{"uri":"/1","header":{"User-Agent":"test"}}}
{"request":{"uri":"/2","header":{}}}`,
		},
		{
			name:  "is-not-missing-2",
			query: `select * from s3object[*] as s where s.request.header is not missing`,
			wantResult: `{"request":{"uri":"/1","header":{"User-Agent":"test"}}}
{"request":{"uri":"/2","header":{}}}`,
			withJSON: `{"request":{"uri":"/1","header":{"User-Agent":"test"}}}
{"request":{"uri":"/2","header":{}}}`,
		},
		{
			name:  "is-not-missing-null",
			query: `select * from s3object[*] as s where s.request.header is not missing`,
			wantResult: `{"request":{"uri":"/1","header":{"User-Agent":"test"}}}
{"request":{"uri":"/2","header":null}}`,
			withJSON: `{"request":{"uri":"/1","header":{"User-Agent":"test"}}}
{"request":{"uri":"/2","header":null}}`,
		},

		{
			name:       "is-missing",
			query:      `select * from s3object[*] as s where s.request.header['User-Agent'] is missing`,
			wantResult: `{"request":{"uri":"/2","header":{}}}`,
			withJSON: `{"request":{"uri":"/1","header":{"User-Agent":"test"}}}
{"request":{"uri":"/2","header":{}}}`,
		},
		{
			name:       "is-missing-2",
			query:      `select * from s3object[*] as s where s.request.header is missing`,
			wantResult: ``,
			withJSON: `{"request":{"uri":"/1","header":{"User-Agent":"test"}}}
{"request":{"uri":"/2","header":{}}}`,
		},
		{
			name:       "is-missing",
			query:      `select * from s3object[*] as s where s.request.header['User-Agent'] = missing`,
			wantResult: `{"request":{"uri":"/2","header":{}}}`,
			withJSON: `{"request":{"uri":"/1","header":{"User-Agent":"test"}}}
{"request":{"uri":"/2","header":{}}}`,
		},
		{
			name:       "is-missing-null",
			query:      `select * from s3object[*] as s where s.request.header is missing`,
			wantResult: ``,
			withJSON: `{"request":{"uri":"/1","header":{"User-Agent":"test"}}}
{"request":{"uri":"/2","header":null}}`,
		},
		{
			name:  "is-missing-select",
			query: `select s.request.header['User-Agent'] as h from s3object[*] as s`,
			wantResult: `{"h":"test"}
{}`,
			withJSON: `{"request":{"uri":"/1","header":{"User-Agent":"test"}}}
{"request":{"uri":"/2","header":{}}}`,
		},
	}

	defRequest := `<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>%s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <JSON>
            <Type>LINES</Type>
        </JSON>
    </InputSerialization>
    <OutputSerialization>
        <JSON>
        </JSON>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>`

	for _, testCase := range testTable {
		t.Run(testCase.name, func(t *testing.T) {
			// Hack cpuid to the CPU doesn't appear to support AVX2.
			// Restore whatever happens.
			if cpuid.CPU.Supports(cpuid.AVX2) {
				cpuid.CPU.Disable(cpuid.AVX2)
				defer cpuid.CPU.Enable(cpuid.AVX2)
			}
			if simdjson.SupportedCPU() {
				t.Fatal("setup error: expected cpu to be unsupported")
			}
			testReq := testCase.requestXML
			if len(testReq) == 0 {
				var escaped bytes.Buffer
				xml.EscapeText(&escaped, []byte(testCase.query))
				testReq = fmt.Appendf(nil, defRequest, escaped.String())
			}
			s3Select, err := NewS3Select(bytes.NewReader(testReq))
			if err != nil {
				t.Fatal(err)
			}

			in := input
			if len(testCase.withJSON) > 0 {
				in = testCase.withJSON
			}
			if err = s3Select.Open(newStringRSC(in)); err != nil {
				t.Fatal(err)
			}

			w := &testResponseWriter{}
			s3Select.Evaluate(w)
			s3Select.Close()
			resp := http.Response{
				StatusCode:    http.StatusOK,
				Body:          io.NopCloser(bytes.NewReader(w.response)),
				ContentLength: int64(len(w.response)),
			}
			res, err := minio.NewSelectResults(&resp, "testbucket")
			if err != nil {
				t.Error(err)
				return
			}
			got, err := io.ReadAll(res)
			if err != nil {
				t.Error(err)
				return
			}
			gotS := strings.TrimSpace(string(got))
			if !reflect.DeepEqual(gotS, testCase.wantResult) {
				t.Errorf("received response does not match with expected reply. Query: %s\ngot: %s\nwant:%s", testCase.query, gotS, testCase.wantResult)
			}
		})
		t.Run("simd-"+testCase.name, func(t *testing.T) {
			if !simdjson.SupportedCPU() {
				t.Skip("No CPU support")
			}
			testReq := testCase.requestXML
			if len(testReq) == 0 {
				var escaped bytes.Buffer
				xml.EscapeText(&escaped, []byte(testCase.query))
				testReq = fmt.Appendf(nil, defRequest, escaped.String())
			}
			s3Select, err := NewS3Select(bytes.NewReader(testReq))
			if err != nil {
				t.Fatal(err)
			}

			in := input
			if len(testCase.withJSON) > 0 {
				in = testCase.withJSON
			}
			if err = s3Select.Open(newStringRSC(in)); err != nil {
				t.Fatal(err)
			}

			w := &testResponseWriter{}
			s3Select.Evaluate(w)
			s3Select.Close()
			resp := http.Response{
				StatusCode:    http.StatusOK,
				Body:          io.NopCloser(bytes.NewReader(w.response)),
				ContentLength: int64(len(w.response)),
			}
			res, err := minio.NewSelectResults(&resp, "testbucket")
			if err != nil {
				t.Error(err)
				return
			}
			got, err := io.ReadAll(res)
			if err != nil {
				t.Error(err)
				return
			}
			gotS := strings.TrimSpace(string(got))
			if !reflect.DeepEqual(gotS, testCase.wantResult) {
				t.Errorf("received response does not match with expected reply. Query: %s\ngot: %s\nwant:%s", testCase.query, gotS, testCase.wantResult)
			}
		})
	}
}

func TestSelectLargeIntegers(t *testing.T) {
	const jsonLines = `<JSON><Type>LINES</Type></JSON>`
	const jsonDocument = `<JSON><Type>DOCUMENT</Type></JSON>`
	const csvRows = `<CSV></CSV>`
	const records = `{"id":1234567890123456789,"n":5}
{"id":1234567890123456790,"n":-3}
{"id":-9007199254740993,"n":2.5}
`
	const rows = "1234567890123456789,a\n1234567890123456790,b\n"
	const bounds = `{"id":-9223372036854775808,"k":"min"}
{"id":-9223372036854775807,"k":"next"}
{"id":9223372036854775807,"k":"max"}
`
	runSelectTests(t, []selectTest{
		{"whole record", "SELECT * FROM S3Object s", jsonLines, "JSON", records, strings.TrimSpace(records)},
		{"document", "SELECT * FROM S3Object s", jsonDocument, "JSON", records, strings.TrimSpace(records)},
		{"whole record as CSV", "SELECT * FROM S3Object s", jsonLines, "CSV", records, "1234567890123456789,5\n1234567890123456790,-3\n-9007199254740993,2.5"},
		{"field", "SELECT s.id FROM S3Object s LIMIT 1", jsonLines, "JSON", records, `{"id":1234567890123456789}`},
		{"field as CSV", "SELECT s.id FROM S3Object s", jsonLines, "CSV", records, "1234567890123456789\n1234567890123456790\n-9007199254740993"},
		{"nested", "SELECT s.a FROM S3Object s", jsonLines, "JSON", `{"a":{"ids":[9223372036854775807,-9223372036854775808]}}`, `{"a":{"ids":[9223372036854775807,-9223372036854775808]}}`},
		{"equal literal", "SELECT s.n FROM S3Object s WHERE s.id = 1234567890123456789", jsonLines, "JSON", records, `{"n":5}`},
		{"unequal literal", "SELECT s.n FROM S3Object s WHERE s.id > 1234567890123456789", jsonLines, "JSON", records, `{"n":-3}`},
		{"negative literal", "SELECT s.n FROM S3Object s WHERE s.id = -9007199254740993", jsonLines, "JSON", records, `{"n":2.5}`},
		{"mixed comparison", "SELECT s.i = s.f, s.f < s.i, s.i IN (s.f, 0), s.i BETWEEN 0 AND s.f FROM S3Object s", jsonLines, "CSV", `{"i":9007199254740993,"f":9007199254740992.0}`, "false,true,false,false"},
		{"mixed bounds", "SELECT s.k FROM S3Object s WHERE s.id > -9223372036854775808.0 AND s.id < 9223372036854775808.0", jsonLines, "CSV", bounds, "next\nmax"},
		{"mixed CSV columns", "SELECT _1 > _2, _2 < _1, _1 != _2 FROM S3Object", csvRows, "CSV", "9007199254740993,9007199254740992.0\n", "true,true,true"},
		{"in", "SELECT s.n FROM S3Object s WHERE s.id IN (1, 1234567890123456790)", jsonLines, "JSON", records, `{"n":-3}`},
		{"maximum", "SELECT MAX(s.id) FROM S3Object s", jsonLines, "JSON", records, `{"_1":1234567890123456790}`},
		{"literal", "SELECT 9223372036854775807 AS a, 9007199254740993 AS b FROM S3Object LIMIT 1", jsonLines, "JSON", records, `{"a":9223372036854775807,"b":9007199254740993}`},
		{"literal arithmetic", "SELECT 9223372036854775807 * 2 > 0, -9223372036854775808 * 2 < 0, 9007199254740993 % 2 FROM S3Object", jsonLines, "CSV", "{}", "true,true,1"},
		{"mixed tolerance", "SELECT 1 = 1.0000001, 1 IN (1.0000001, 2), 1 < 1.0000001 FROM S3Object", jsonLines, "CSV", "{}", "true,true,true"},
		{"cast", "SELECT CAST(_1 AS INT) AS id FROM S3Object LIMIT 1", csvRows, "JSON", rows, `{"id":1234567890123456789}`},
		{"CSV column", "SELECT _2 FROM S3Object WHERE _1 = 1234567890123456789", csvRows, "CSV", rows, "a"},
		{"CSV cast", "SELECT _2 FROM S3Object WHERE CAST(_1 AS INT) = 1234567890123456790", csvRows, "CSV", rows, "b"},
		{"division keeps fractions", "SELECT s.n / 2 AS h FROM S3Object s", jsonLines, "JSON", records, `{"h":2.5}
{"h":-1.5}
{"h":1.25}`},
		{"arithmetic", "SELECT s.id / 1000000000 AS d, s.id * 10 AS m, 2 * s.id AS t FROM S3Object s LIMIT 1", jsonLines, "JSON", records, `{"d":1234567890.1234567,"m":12345678901234567000,"t":2469135780246913500}`},
		{"outside the integer range", "SELECT s.id, 18446744073709551616 AS b FROM S3Object s", jsonLines, "JSON", `{"id":100000000000000000000}`, `{"id":100000000000000000000,"b":18446744073709552000}`},
		{"lowest value", "SELECT s.k FROM S3Object s WHERE s.id = -9223372036854775808", jsonLines, "JSON", bounds, `{"k":"min"}`},
		{"value above the lowest", "SELECT s.k FROM S3Object s WHERE s.id = -9223372036854775807", jsonLines, "JSON", bounds, `{"k":"next"}`},
		{"not the lowest value", "SELECT s.k FROM S3Object s WHERE s.id != -9223372036854775808", jsonLines, "JSON", bounds, "{\"k\":\"next\"}\n{\"k\":\"max\"}"},
		{"in with the lowest value", "SELECT s.k FROM S3Object s WHERE s.id IN (-9223372036854775808, 0)", jsonLines, "JSON", bounds, `{"k":"min"}`},
		{"in with a single value", "SELECT s.k FROM S3Object s WHERE s.id IN (-9223372036854775807)", jsonLines, "JSON", bounds, `{"k":"next"}`},
		{"between", "SELECT s.k FROM S3Object s WHERE s.id BETWEEN -9223372036854775807 AND 0", jsonLines, "JSON", bounds, `{"k":"next"}`},
		{"lowest literal", "SELECT -9223372036854775808 AS a FROM S3Object s LIMIT 1", jsonLines, "JSON", bounds, `{"a":-9223372036854775808}`},
		{"negate document bounds", "SELECT -s._1 > 0, -s._1 = 9223372036854775807 FROM S3Object[*] s", jsonDocument, "CSV", "[-9223372036854775808,-9223372036854775807]", "true,false\ntrue,true"},
		{"negate CSV minimum", "SELECT -_1 > 0, -CAST(_1 AS INT) > 0 FROM S3Object", csvRows, "CSV", "-9223372036854775808\n", "true,true"},
		{"document arithmetic", "SELECT s.v/2, 1/s.v, CAST(s.v AS INT)/2, s.f FROM S3Object[*].rows[*] s", jsonDocument, "CSV", `{"rows":[{"v":5,"f":-1.25e+2}]}`, "2.5,0.2,2,-125"},
		{"document aggregates", "SELECT SUM(s._1)/2, AVG(s._1), MAX(s._1)/2 FROM S3Object[*] s", jsonDocument, "CSV", "[5,2]", "3.5,3.5,2.5"},
		{"CSV lowest value", "SELECT _2 FROM S3Object WHERE CAST(_1 AS INT) = -9223372036854775808", csvRows, "CSV", "-9223372036854775808,min\n-9223372036854775807,next\n", "min"},
		{"array element", "SELECT s.k FROM S3Object s WHERE 9007199254740993 IN s.ids[*]", jsonLines, "JSON", "{\"k\":1,\"ids\":[9007199254740992]}\n{\"k\":2,\"ids\":[7,9007199254740993]}", `{"k":2}`},
		{"nested rows", "SELECT s.id, s.id / 2 AS h FROM S3Object[*].rows[*] s WHERE s.id = 9007199254740995", jsonLines, "JSON", `{"rows":[{"id":9007199254740995},{"id":9007199254740997}]}`, `{"id":9007199254740995,"h":4503599627370498}`},
	})
}

func TestSelectLargeIntegerAggregates(t *testing.T) {
	const jsonLines = `<JSON><Type>LINES</Type></JSON>`
	const csvRows = `<CSV></CSV>`
	var tests []selectTest
	for _, test := range []struct {
		name   string
		query  string
		values []string
		want   string
	}{
		{"maximum of mixed sizes", "MAX(%s)", []string{"1", "9007199254740993"}, "9007199254740993"},
		{"minimum of mixed sizes", "MIN(%s)", []string{"1", "-9007199254740993"}, "-9007199254740993"},
		{"small minimum", "MIN(%s)", []string{"1", "9007199254740993"}, "1"},
		{"small maximum", "MAX(%s)", []string{"1", "-9007199254740993"}, "1"},
		{"maximum with a fraction", "MAX(%s)", []string{"0.5", "9007199254740993"}, "9007199254740993"},
		{"minimum with a fraction", "MIN(%s)", []string{"0.5", "9007199254740993"}, "0.5"},
		{"maximum of large values", "MAX(%s)", []string{"9007199254740993", "9007199254740992"}, "9007199254740993"},
		{"bounds", "MIN(%s)", []string{"-9223372036854775808", "-9223372036854775807"}, "-9223372036854775808"},
		{"maximum tied with float", "MAX(%s)", []string{"-9223372036854775808", "-9223372036854775808.0"}, "-9223372036854775808"},
		{"minimum below rounded float", "MIN(%s)", []string{"9223372036854775807", "9223372036854775808.0"}, "9223372036854775807"},
		{"sum of mixed sizes", "SUM(%s)", []string{"1", "9007199254740993"}, "9007199254740994"},
		{"sum of large values", "SUM(%s)", []string{"1234567890123456789", "1234567890123456790"}, "2469135780246913579"},
		{"sum with an intermediate overflow", "SUM(%s)", []string{"9223372036854775807", "9223372036854775807", "-9223372036854775807"}, "9223372036854775807"},
		{"sum with an intermediate underflow", "SUM(%s)", []string{"-9223372036854775808", "-1", "9223372036854775807"}, "-2"},
		{"sum outside the integer range", "SUM(%s)", []string{"9223372036854775807", "9223372036854775807"}, "18446744073709552000"},
		{"sum with a fraction", "SUM(%s)", []string{"1", "2.5"}, "3.5"},
		{"half of the maximum", "MAX(%s) / 2", []string{"5", "2.5"}, "2.5"},
		{"half of the sum", "SUM(%s) / 2", []string{"5", "2"}, "3.5"},
	} {
		reversed := slices.Clone(test.values)
		slices.Reverse(reversed)
		for order, values := range map[string][]string{"ascending": test.values, "reversed": reversed} {
			var records strings.Builder
			for _, value := range values {
				fmt.Fprintf(&records, "{\"v\":%s}\n", value)
			}
			name := test.name + " " + order
			want := fmt.Sprintf(`{"_1":%s}`, test.want)
			tests = append(
				tests,
				selectTest{name + " JSON", "SELECT " + fmt.Sprintf(test.query, "s.v") + " FROM S3Object s", jsonLines, "JSON", records.String(), want},
				selectTest{name + " CSV", "SELECT " + fmt.Sprintf(test.query, "_1") + " FROM S3Object", csvRows, "JSON", strings.Join(values, "\n") + "\n", want},
			)
		}
	}
	runSelectTests(t, tests)
}

func TestSelectParquetIntegers(t *testing.T) {
	saved := parquetSupport
	defer func() {
		parquetSupport = saved
	}()
	parquetSupport = true

	schema, err := parquetschema.ParseSchemaDefinition("message test { required int64 n; required int32 i; }")
	if err != nil {
		t.Fatal(err)
	}
	write := func(rows ...map[string]any) string {
		var data bytes.Buffer
		w := parquetgo.NewFileWriter(&data, parquetgo.WithSchemaDefinition(schema))
		for _, row := range rows {
			if err := w.AddData(row); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return data.String()
	}

	const input = `<Parquet></Parquet>`
	row := write(map[string]any{"n": int64(9007199254740993), "i": int32(5)})
	bounds := write(
		map[string]any{"n": int64(math.MinInt64), "i": int32(1)},
		map[string]any{"n": int64(math.MinInt64 + 1), "i": int32(2)},
	)
	runSelectTests(t, []selectTest{
		{"modulo and division", "SELECT s.n % 2, s.i / 2 FROM S3Object s", input, "CSV", row, "1,2"},
		{"arithmetic", "SELECT s.n + 2, s.n - 1, s.n * 3, -s.n FROM S3Object s", input, "CSV", row, "9007199254740995,9007199254740992,27021597764222979,-9007199254740993"},
		{"float operand", "SELECT s.i / 2.0 FROM S3Object s", input, "CSV", row, "2.5"},
		{"aggregates", "SELECT MAX(s.n) % 2, MIN(s.i) / 2, SUM(s.i) / 2 FROM S3Object s", input, "CSV", row, "1,2,2.5"},
		{"whole record", "SELECT * FROM S3Object s", input, "JSON", row, `{"n":9007199254740993,"i":5}`},
		{"field", "SELECT s.n, s.i FROM S3Object s", input, "JSON", row, `{"n":9007199254740993,"i":5}`},
		{"equal literal", "SELECT s.i FROM S3Object s WHERE s.n = 9007199254740993", input, "CSV", row, "5"},
		{"unequal literal", "SELECT s.i FROM S3Object s WHERE s.n = 9007199254740992", input, "CSV", row, ""},
		{"lowest value", "SELECT s.i FROM S3Object s WHERE s.n = -9223372036854775808", input, "CSV", bounds, "1"},
		{"negate minimum", "SELECT -s.n > 0 FROM S3Object s", input, "CSV", bounds, "true\ntrue"},
		{"in", "SELECT s.i FROM S3Object s WHERE s.n IN (-9223372036854775807, 0)", input, "CSV", bounds, "2"},
	})
}

func TestSelectParquetTimestamps(t *testing.T) {
	saved := parquetSupport
	defer func() {
		parquetSupport = saved
	}()
	parquetSupport = true

	write := func(annotation string, value int64) string {
		schema, err := parquetschema.ParseSchemaDefinition("message test { required int64 t (" + annotation + "); }")
		if err != nil {
			t.Fatal(err)
		}
		var data bytes.Buffer
		w := parquetgo.NewFileWriter(&data, parquetgo.WithSchemaDefinition(schema))
		if err := w.AddData(map[string]any{"t": value}); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return data.String()
	}

	var tests []selectTest
	for want, at := range map[string]time.Time{
		"2020-01-02T03:04:05Z": time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC),
		"9999-12-31T23:59:59Z": time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
		"1600-01-01T00:00:01Z": time.Date(1600, 1, 1, 0, 0, 1, 0, time.UTC),
	} {
		for annotation, value := range map[string]int64{
			"TIMESTAMP_MILLIS":       at.UnixMilli(),
			"TIMESTAMP_MICROS":       at.UnixMicro(),
			"TIMESTAMP(MILLIS,true)": at.UnixMilli(),
			"TIMESTAMP(MICROS,true)": at.UnixMicro(),
		} {
			tests = append(tests, selectTest{annotation + " " + want, "SELECT * FROM S3Object", "<Parquet></Parquet>", "JSON", write(annotation, value), fmt.Sprintf(`{"t":%q}`, want)})
		}
	}
	tests = append(
		tests,
		selectTest{"nanoseconds", "SELECT * FROM S3Object", "<Parquet></Parquet>", "JSON", write("TIMESTAMP(NANOS,true)", 1577934245000000006), `{"t":"2020-01-02T03:04:05.000000006Z"}`},
		selectTest{"local time", "SELECT * FROM S3Object", "<Parquet></Parquet>", "JSON", write("TIMESTAMP(MILLIS,false)", 1577934245000), `{"t":1577934245000}`},
		selectTest{"year", "SELECT EXTRACT(YEAR FROM CAST(s.t AS TIMESTAMP)) FROM S3Object s", "<Parquet></Parquet>", "CSV", write("TIMESTAMP_MILLIS", 1577934245000), "2020"},
	)
	runSelectTests(t, tests)
}

type selectTest struct {
	name   string
	query  string
	input  string
	output string
	data   string
	want   string
}

func runSelectTests(t *testing.T, tests []selectTest) {
	t.Helper()
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var query bytes.Buffer
			if err := xml.EscapeText(&query, []byte(test.query)); err != nil {
				t.Fatal(err)
			}
			request := fmt.Appendf(nil, `<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>%s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>%s</InputSerialization>
    <OutputSerialization><%[3]s></%[3]s></OutputSerialization>
</SelectObjectContentRequest>`, query.String(), test.input, test.output)
			got, err := evaluateSelectForTest(t, request, []byte(test.data))
			if err != nil {
				t.Fatalf("%s: %v", test.query, err)
			}
			if result := strings.TrimSpace(string(got)); result != test.want {
				t.Errorf("%s:\ngot  %s\nwant %s", test.query, result, test.want)
			}
		})
	}
}

func TestSelectLargeIntegerLimit(t *testing.T) {
	for limit, valid := range map[string]bool{"0": true, "10": true, "9223372036854775807": true, "9223372036854775808": false, "1.5": false, "-1": false} {
		_, err := sql.ParseSelectStatement("SELECT * FROM S3Object LIMIT " + limit)
		if (err == nil) != valid {
			t.Errorf("LIMIT %s: got error %v, want valid %t", limit, err, valid)
		}
	}
}

func TestCSVQueries(t *testing.T) {
	input := `index,ID,CaseNumber,Date,Day,Month,Year,Block,IUCR,PrimaryType,Description,LocationDescription,Arrest,Domestic,Beat,District,Ward,CommunityArea,FBI Code,XCoordinate,YCoordinate,UpdatedOn,Latitude,Longitude,Location
2700763,7732229,,2010-05-26 00:00:00,26,May,2010,113XX S HALSTED ST,1150,,CREDIT CARD FRAUD,,False,False,2233,22.0,34.0,,11,,,,41.688043288,-87.6422444,"(41.688043288, -87.6422444)"`

	testTable := []struct {
		name       string
		query      string
		requestXML []byte
		wantResult string
	}{
		{
			name:       "select-in-text-simple",
			query:      `SELECT index FROM s3Object s WHERE "Month"='May'`,
			wantResult: `2700763`,
		},
	}

	defRequest := `<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>%s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <CSV>
        	<FieldDelimiter>,</FieldDelimiter>
        	<FileHeaderInfo>USE</FileHeaderInfo>
        	<QuoteCharacter>"</QuoteCharacter>
        	<QuoteEscapeCharacter>"</QuoteEscapeCharacter>
        	<RecordDelimiter>\n</RecordDelimiter>
        </CSV>
    </InputSerialization>
    <OutputSerialization>
        <CSV>
        </CSV>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>`

	for _, testCase := range testTable {
		t.Run(testCase.name, func(t *testing.T) {
			testReq := testCase.requestXML
			if len(testReq) == 0 {
				testReq = fmt.Appendf(nil, defRequest, testCase.query)
			}
			s3Select, err := NewS3Select(bytes.NewReader(testReq))
			if err != nil {
				t.Fatal(err)
			}

			if err = s3Select.Open(newStringRSC(input)); err != nil {
				t.Fatal(err)
			}

			w := &testResponseWriter{}
			s3Select.Evaluate(w)
			s3Select.Close()
			resp := http.Response{
				StatusCode:    http.StatusOK,
				Body:          io.NopCloser(bytes.NewReader(w.response)),
				ContentLength: int64(len(w.response)),
			}
			res, err := minio.NewSelectResults(&resp, "testbucket")
			if err != nil {
				t.Error(err)
				return
			}
			got, err := io.ReadAll(res)
			if err != nil {
				t.Error(err)
				return
			}
			gotS := strings.TrimSpace(string(got))
			if !reflect.DeepEqual(gotS, testCase.wantResult) {
				t.Errorf("received response does not match with expected reply. Query: %s\ngot: %s\nwant:%s", testCase.query, gotS, testCase.wantResult)
			}
		})
	}
}

func TestSelectSkipsMissingValues(t *testing.T) {
	const input = `{"id":1,"v":10}
{"id":2}
{"id":3,"v":null}
{"id":4,"v":30}
`
	tests := []struct {
		name  string
		query string
		want  string
	}{
		{"count", "SELECT COUNT(s.v) FROM S3Object s", `{"_1":2}`},
		{"count all records", "SELECT COUNT(*) FROM S3Object s", `{"_1":4}`},
		{"sum", "SELECT SUM(s.v) FROM S3Object s", `{"_1":40}`},
		{"average", "SELECT AVG(s.v) FROM S3Object s", `{"_1":20}`},
		{"minimum and maximum", "SELECT MIN(s.v), MAX(s.v) FROM S3Object s", `{"_1":10,"_2":30}`},
		{"first record lacks the field", "SELECT MIN(s.v) FROM S3Object s WHERE s.id > 1", `{"_1":30}`},
		{"no record has the field", "SELECT COUNT(s.x), AVG(s.x), MIN(s.x), MAX(s.x) FROM S3Object s", `{"_1":0,"_2":null,"_3":null,"_4":null}`},
		{"coalesce field", "SELECT s.id, COALESCE(s.v, 0) AS v FROM S3Object s", `{"id":1,"v":10}
{"id":2,"v":0}
{"id":3,"v":0}
{"id":4,"v":30}`},
		{"coalesce missing literal", "SELECT COALESCE(missing, 1) AS a, COALESCE(null, missing, 'x') AS b FROM S3Object s LIMIT 1", `{"a":1,"b":"x"}`},
		{"coalesce without a value", "SELECT COALESCE(missing) AS a, COALESCE(missing, missing) AS b, COALESCE(null, missing) AS c FROM S3Object s LIMIT 1", `{"a":null,"b":null,"c":null}`},
		{"coalesce keeps the first value", "SELECT COALESCE(1, missing) AS a, COALESCE(false, 1) AS b, COALESCE('', 1) AS c FROM S3Object s LIMIT 1", `{"a":1,"b":false,"c":""}`},
		{"sum of defaults", "SELECT SUM(COALESCE(s.v, 1)) FROM S3Object s", `{"_1":42}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var query bytes.Buffer
			if err := xml.EscapeText(&query, []byte(test.query)); err != nil {
				t.Fatal(err)
			}
			request := fmt.Appendf(nil, `<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>%s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>%s</InputSerialization>
    <OutputSerialization>%s</OutputSerialization>
</SelectObjectContentRequest>`, query.String(), `<JSON><Type>LINES</Type></JSON>`, `<JSON></JSON>`)
			got, err := evaluateSelectForTest(t, request, []byte(input))
			if err != nil {
				t.Fatalf("%s: %v", test.query, err)
			}
			if result := strings.TrimSpace(string(got)); result != test.want {
				t.Errorf("%s:\ngot  %s\nwant %s", test.query, result, test.want)
			}
		})
	}
}

func TestCSVQueries2(t *testing.T) {
	testInput := []byte(`id,time,num,num2,text
1,2010-01-01T,7867786,4565.908123,"a text, with comma"
2,2017-01-02T03:04Z,-5, 0.765111,
`)
	testTable := []struct {
		name       string
		query      string
		input      []byte
		requestXML []byte // override request XML
		wantResult string
	}{
		{
			name:       "select-all",
			input:      testInput,
			query:      `SELECT * from s3object AS s WHERE id = '1'`,
			wantResult: `{"id":"1","time":"2010-01-01T","num":"7867786","num2":"4565.908123","text":"a text, with comma"}`,
		},
		{
			name:       "select-all-2",
			input:      testInput,
			query:      `SELECT * from s3object s WHERE id = 2`,
			wantResult: `{"id":"2","time":"2017-01-02T03:04Z","num":"-5","num2":" 0.765111","text":""}`,
		},
		{
			name:       "like-escape-character",
			input:      []byte("id,title\n1,pay!now\n2,pay!!now\n"),
			query:      `SELECT id FROM S3Object s WHERE title LIKE 'pay!!now' ESCAPE '!'`,
			wantResult: `{"id":"1"}`,
		},
		{
			name:       "select-text-convert",
			input:      testInput,
			query:      `SELECT CAST(text AS STRING) AS text from s3object s WHERE id = 1`,
			wantResult: `{"text":"a text, with comma"}`,
		},
		{
			name:       "select-text-direct",
			input:      testInput,
			query:      `SELECT text from s3object s WHERE id = 1`,
			wantResult: `{"text":"a text, with comma"}`,
		},
		{
			name:       "select-time-direct",
			input:      testInput,
			query:      `SELECT time from s3object s WHERE id = 2`,
			wantResult: `{"time":"2017-01-02T03:04Z"}`,
		},
		{
			name:       "select-int-direct",
			input:      testInput,
			query:      `SELECT num from s3object s WHERE id = 2`,
			wantResult: `{"num":"-5"}`,
		},
		{
			name:       "select-float-direct",
			input:      testInput,
			query:      `SELECT num2 from s3object s WHERE id = 2`,
			wantResult: `{"num2":" 0.765111"}`,
		},
		{
			name:       "select-in-array",
			input:      testInput,
			query:      `select id from S3Object s WHERE id in [1,3]`,
			wantResult: `{"id":"1"}`,
		},
		{
			name:       "select-in-array-matchnone",
			input:      testInput,
			query:      `select id from S3Object s WHERE s.id in [4,3]`,
			wantResult: ``,
		},
		{
			name:       "select-float-by-val",
			input:      testInput,
			query:      `SELECT num2 from s3object s WHERE num2 = 0.765111`,
			wantResult: `{"num2":" 0.765111"}`,
		},
		{
			name:       "select-non_exiting_values",
			input:      testInput,
			query:      `SELECT _1 as first, s._100 from s3object s LIMIT 1`,
			wantResult: `{"first":"1","_100":null}`,
		},
		{
			name:  "nullif-empty-string",
			input: testInput,
			query: `SELECT NULLIF(text, '') AS cleaned FROM S3Object s`,
			wantResult: `{"cleaned":"a text, with comma"}
{"cleaned":null}`,
		},
		{
			name:       "select-is_null_noresults",
			input:      testInput,
			query:      `select _2 from S3object where _2 IS NULL`,
			wantResult: ``,
		},
		{
			name:  "select-is_null_results",
			input: testInput,
			query: `select _2 from S3object WHERE _100 IS NULL`,
			wantResult: `{"_2":"2010-01-01T"}
{"_2":"2017-01-02T03:04Z"}`,
		},
		{
			name:  "select-is_not_null_results",
			input: testInput,
			query: `select _2 from S3object where _2 IS NOT NULL`,
			wantResult: `{"_2":"2010-01-01T"}
{"_2":"2017-01-02T03:04Z"}`,
		},
		{
			name:       "select-is_not_null_noresults",
			input:      testInput,
			query:      `select _2 from S3object WHERE _100 IS NOT NULL`,
			wantResult: ``,
		},
		{
			name: "select-is_not_string",
			input: []byte(`c1,c2,c3
1,2,3
1,,3`),
			query:      `select * from S3object where _2 IS NOT ''`,
			wantResult: `{"c1":"1","c2":"2","c3":"3"}`,
		},
		{
			name: "select-is_not_string",
			input: []byte(`c1,c2,c3
1,2,3
1,,3`),
			query:      `select * from S3object where _2 != '' AND _2 > 1`,
			wantResult: `{"c1":"1","c2":"2","c3":"3"}`,
		},
	}

	defRequest := `<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>%s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <CSV>
            <FileHeaderInfo>USE</FileHeaderInfo>
	    <QuoteCharacter>"</QuoteCharacter>
        </CSV>
    </InputSerialization>
    <OutputSerialization>
        <JSON>
        </JSON>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>`

	for _, testCase := range testTable {
		t.Run(testCase.name, func(t *testing.T) {
			testReq := testCase.requestXML
			if len(testReq) == 0 {
				testReq = fmt.Appendf(nil, defRequest, testCase.query)
			}
			s3Select, err := NewS3Select(bytes.NewReader(testReq))
			if err != nil {
				t.Fatal(err)
			}

			if err = s3Select.Open(newBytesRSC(testCase.input)); err != nil {
				t.Fatal(err)
			}

			w := &testResponseWriter{}
			s3Select.Evaluate(w)
			s3Select.Close()
			resp := http.Response{
				StatusCode:    http.StatusOK,
				Body:          io.NopCloser(bytes.NewReader(w.response)),
				ContentLength: int64(len(w.response)),
			}
			res, err := minio.NewSelectResults(&resp, "testbucket")
			if err != nil {
				t.Error(err)
				return
			}
			got, err := io.ReadAll(res)
			if err != nil {
				t.Error(err)
				return
			}
			gotS := strings.TrimSpace(string(got))
			if !reflect.DeepEqual(gotS, testCase.wantResult) {
				t.Errorf("received response does not match with expected reply. Query: %s\ngot: %s\nwant:%s", testCase.query, gotS, testCase.wantResult)
			}
		})
	}
}

func TestSelectNotEqualOperators(t *testing.T) {
	const jsonLines = `<JSON><Type>LINES</Type></JSON>`
	const csvHeader = `<CSV><FileHeaderInfo>USE</FileHeaderInfo></CSV>`
	const records = `{"id":1,"v":10,"name":"ab","ok":true,"at":"2024-01-01T00:00:00Z","list":[1,2]}
{"id":2,"v":20.5,"name":"cd","ok":false,"at":"2025-01-01T00:00:00Z","list":[3,4]}
{"id":3,"v":null}
{"id":4}
`
	const listPairs = `{"id":1,"a":[1,2],"b":[1]}
{"id":2,"a":[1],"b":[]}
{"id":3,"a":[],"b":[]}
`
	const rows = "id,v,name\n1,10,ab\n2,20.5,cd\n"
	tests := []struct {
		name  string
		input string
		data  string
		where string
		want  string
	}{
		{"integer", jsonLines, records, "s.v %s 10", "2 3 4"},
		{"float", jsonLines, records, "s.v %s 20.5", "1 3 4"},
		{"string", jsonLines, records, "s.name %s 'ab'", "2 3 4"},
		{"boolean", jsonLines, records, "s.ok %s true", "2 3 4"},
		{"different types", jsonLines, records, "s.name %s 1", "1 2 3 4"},
		{"null", jsonLines, records, "s.v %s NULL", "1 2 4"},
		{"list", jsonLines, records, "s.id < 3 AND s.list %s (1, 2)", "2"},
		{"longer list on left", jsonLines, listPairs, "s.a %s s.b", "1 2"},
		{"longer list on right", jsonLines, listPairs, "s.b %s s.a", "1 2"},
		{"timestamp", jsonLines, records, "s.id < 3 AND CAST(s.at AS TIMESTAMP) %s CAST('2024-01-01T00:00:00Z' AS TIMESTAMP)", "2"},
		{"fields", jsonLines, records, "s.id %s s.id", ""},
		{"negated", jsonLines, records, "NOT (s.v %s 10)", "1"},
		{"combined", jsonLines, records, "s.v %s 10 AND s.name %[1]s 'x' AND s.id < 3", "2"},
		{"CSV number", csvHeader, rows, "s.v %s 10", "2"},
		{"CSV string", csvHeader, rows, "s.name %s 'cd'", "1"},
	}
	for _, test := range tests {
		for _, operator := range []string{"!=", "<>"} {
			t.Run(test.name+" "+operator, func(t *testing.T) {
				var query bytes.Buffer
				where := fmt.Sprintf(test.where, operator)
				if err := xml.EscapeText(&query, []byte("SELECT s.id FROM S3Object s WHERE "+where)); err != nil {
					t.Fatal(err)
				}
				request := fmt.Appendf(nil, `<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>%s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>%s</InputSerialization>
    <OutputSerialization><CSV></CSV></OutputSerialization>
</SelectObjectContentRequest>`, query.String(), test.input)
				got, err := evaluateSelectForTest(t, request, []byte(test.data))
				if err != nil {
					t.Fatalf("%s: %v", where, err)
				}
				if ids := strings.Join(strings.Fields(string(got)), " "); ids != test.want {
					t.Errorf("%s: got ids %q, want %q", where, ids, test.want)
				}
			})
		}
	}
}

func TestCSVQueries3(t *testing.T) {
	input := `na.me,qty,CAST
apple,1,true
mango,3,false
`
	testTable := []struct {
		name       string
		query      string
		requestXML []byte // override request XML
		wantResult string
	}{
		{
			name:  "Select a column containing dot",
			query: `select "na.me" from S3Object s`,
			wantResult: `apple
mango`,
		},
		{
			name:       "Select column containing dot with table name prefix",
			query:      `select count(S3Object."na.me") from S3Object`,
			wantResult: `2`,
		},
		{
			name:  "Select column containing dot with table alias prefix",
			query: `select s."na.me" from S3Object as s`,
			wantResult: `apple
mango`,
		},
		{
			name:  "Select column simplest",
			query: `select qty from S3Object`,
			wantResult: `1
3`,
		},
		{
			name:  "Select column with table name prefix",
			query: `select S3Object.qty from S3Object`,
			wantResult: `1
3`,
		},
		{
			name:  "Select column without table alias",
			query: `select qty from S3Object s`,
			wantResult: `1
3`,
		},
		{
			name:  "Select column with table alias",
			query: `select s.qty from S3Object s`,
			wantResult: `1
3`,
		},
		{
			name:  "Select reserved word column",
			query: `select "CAST"  from s3object`,
			wantResult: `true
false`,
		},
		{
			name:  "Select reserved word column with table alias",
			query: `select S3Object."CAST" from s3object`,
			wantResult: `true
false`,
		},
		{
			name:  "Select reserved word column with unused table alias",
			query: `select "CAST"  from s3object s`,
			wantResult: `true
false`,
		},
		{
			name:  "Select reserved word column with table alias",
			query: `select s."CAST"  from s3object s`,
			wantResult: `true
false`,
		},
		{
			name:  "Select reserved word column with table alias",
			query: `select NOT CAST(s."CAST" AS Bool)  from s3object s`,
			wantResult: `false
true`,
		},
	}

	defRequest := `<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>%s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <CSV>
            <FileHeaderInfo>USE</FileHeaderInfo>
	    <QuoteCharacter>"</QuoteCharacter>
        </CSV>
    </InputSerialization>
    <OutputSerialization>
        <CSV/>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>`

	for _, testCase := range testTable {
		t.Run(testCase.name, func(t *testing.T) {
			testReq := testCase.requestXML
			if len(testReq) == 0 {
				testReq = fmt.Appendf(nil, defRequest, testCase.query)
			}
			s3Select, err := NewS3Select(bytes.NewReader(testReq))
			if err != nil {
				t.Fatal(err)
			}

			if err = s3Select.Open(newStringRSC(input)); err != nil {
				t.Fatal(err)
			}

			w := &testResponseWriter{}
			s3Select.Evaluate(w)
			s3Select.Close()
			resp := http.Response{
				StatusCode:    http.StatusOK,
				Body:          io.NopCloser(bytes.NewReader(w.response)),
				ContentLength: int64(len(w.response)),
			}
			res, err := minio.NewSelectResults(&resp, "testbucket")
			if err != nil {
				t.Error(err)
				return
			}
			got, err := io.ReadAll(res)
			if err != nil {
				t.Error(err)
				return
			}
			gotS := strings.TrimSpace(string(got))
			if gotS != testCase.wantResult {
				t.Errorf("received response does not match with expected reply.\nQuery: %s\n=====\ngot: %s\n=====\nwant: %s\n=====\n", testCase.query, gotS, testCase.wantResult)
			}
		})
	}
}

func TestCSVOutputFloat(t *testing.T) {
	const csvInput = `<CSV></CSV>`
	const jsonInput = `<JSON><Type>LINES</Type></JSON>`
	const inventory = `"DOC-EXAMPLE-BUCKET","example-folder/","0"
"DOC-EXAMPLE-BUCKET","example-folder/object1","2011267"
"DOC-EXAMPLE-BUCKET","example-folder/object2","1570024"
`
	tests := []struct {
		name  string
		query string
		input string
		data  string
		want  string
	}{
		{"sum of sizes", "SELECT SUM(CAST(_3 as INT)) FROM s3object s WHERE _2 LIKE 'example-folder/%' AND _2 != 'example-folder/'", csvInput, inventory, "3581291"},
		{"average", "SELECT AVG(CAST(_3 as INT)) FROM s3object s WHERE CAST(_3 as INT) > 0", csvInput, inventory, "1790645.5"},
		{"arithmetic", "SELECT CAST(_3 AS FLOAT) * 2 FROM s3object s WHERE _3 = 1570024", csvInput, inventory, "3140048"},
		{"field", "SELECT s.p FROM S3Object s", jsonInput, `{"p":1234567.5}`, "1234567.5"},
		{"whole record", "SELECT * FROM S3Object s", jsonInput, `{"p":1234567.5}`, "1234567.5"},
		{"negative", "SELECT s.p FROM S3Object s", jsonInput, `{"p":-20000000}`, "-20000000"},
		{"below the old limit", "SELECT s.p FROM S3Object s", jsonInput, `{"p":999999.25}`, "999999.25"},
		{"small", "SELECT s.p FROM S3Object s", jsonInput, `{"p":0.00001}`, "0.00001"},
		{"zero", "SELECT s.p FROM S3Object s", jsonInput, `{"p":0}`, "0"},
		{"exponent for large values", "SELECT s.p FROM S3Object s", jsonInput, `{"p":1e21}`, "1e+21"},
		{"exponent for small values", "SELECT s.p FROM S3Object s", jsonInput, `{"p":1.5e-10}`, "1.5e-10"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var query bytes.Buffer
			if err := xml.EscapeText(&query, []byte(test.query)); err != nil {
				t.Fatal(err)
			}
			request := fmt.Appendf(nil, `<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>%s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>%s</InputSerialization>
    <OutputSerialization>%s</OutputSerialization>
</SelectObjectContentRequest>`, query.String(), test.input, `<CSV></CSV>`)
			got, err := evaluateSelectForTest(t, request, []byte(test.data))
			if err != nil {
				t.Fatalf("%s: %v", test.query, err)
			}
			if result := strings.TrimSpace(string(got)); result != test.want {
				t.Errorf("%s:\ngot  %s\nwant %s", test.query, result, test.want)
			}
		})
	}
}

func TestCSVOutputFieldDelimiter(t *testing.T) {
	const request = `<SelectObjectContentRequest>
	<Expression>SELECT * FROM S3Object</Expression>
	<ExpressionType>SQL</ExpressionType>
	<InputSerialization><CSV/></InputSerialization>
	<OutputSerialization><CSV>%s</CSV></OutputSerialization>
</SelectObjectContentRequest>`
	for _, tc := range []struct {
		name   string
		option string
		want   string
	}{
		{"omitted", "", "east,west\n"},
		{"empty", "<FieldDelimiter/>", "east,west\n"},
		{"custom", "<FieldDelimiter>|</FieldDelimiter>", "east|west\n"},
		{"space", "<FieldDelimiter> </FieldDelimiter>", "east west\n"},
		{"unicode", "<FieldDelimiter>·</FieldDelimiter>", "east·west\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := fmt.Sprintf(request, tc.option)
			got, err := evaluateSelectForTest(t, []byte(req), []byte("east,west\n"))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSelectWithoutRows(t *testing.T) {
	const request = `<SelectObjectContentRequest>
	<Expression>%s</Expression>
	<ExpressionType>SQL</ExpressionType>
	<InputSerialization>%s</InputSerialization>
	<OutputSerialization><CSV/></OutputSerialization>
</SelectObjectContentRequest>`
	const header = `<CSV><FileHeaderInfo>USE</FileHeaderInfo></CSV>`
	for _, tc := range []struct{ name, serialization, input string }{
		{"empty CSV", `<CSV/>`, ""},
		{"empty CSV with header", header, ""},
		{"CSV header", header, "id,name\n"},
		{"CSV header without newline", header, "id,name"},
		{"empty JSON lines", `<JSON><Type>LINES</Type></JSON>`, ""},
		{"empty JSON document", `<JSON><Type>DOCUMENT</Type></JSON>`, ""},
	} {
		for query, want := range map[string]string{
			"SELECT * FROM S3Object":        "",
			"SELECT COUNT(*) FROM S3Object": "0\n",
		} {
			t.Run(tc.name+"/"+query, func(t *testing.T) {
				got, err := evaluateSelectForTest(t, []byte(fmt.Sprintf(request, query, tc.serialization)), []byte(tc.input))
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != want {
					t.Fatalf("got %q, want %q", got, want)
				}
			})
		}
	}
}

func TestJSONNestedObjectCSVOutput(t *testing.T) {
	const request = `<SelectObjectContentRequest>
	<Expression>%s</Expression>
	<ExpressionType>SQL</ExpressionType>
	<InputSerialization><JSON><Type>%s</Type></JSON></InputSerialization>
	<OutputSerialization><CSV/></OutputSerialization>
</SelectObjectContentRequest>`
	const input = `{"id":1,"owner":{"name":"ann","tags":["a",{"b":2}]}}` + "\n"
	const nested = `"{""name"":""ann"",""tags"":[""a"",{""b"":2}]}"` + "\n"
	for _, inputType := range []string{"LINES", "DOCUMENT"} {
		for _, tc := range []struct{ query, want string }{
			{"SELECT * FROM S3Object", "1," + nested},
			{"SELECT s.id, s.owner FROM S3Object s", "1," + nested},
		} {
			t.Run(inputType+"/"+tc.query, func(t *testing.T) {
				got, err := evaluateSelectForTest(t, []byte(fmt.Sprintf(request, tc.query, inputType)), []byte(input))
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != tc.want {
					t.Fatalf("got %q, want %q", got, tc.want)
				}
			})
		}
	}
}

func TestSelectListInequality(t *testing.T) {
	tests := []struct {
		name  string
		query string
		data  string
		want  string
	}{
		{"longer right", "SELECT s.id FROM S3Object s WHERE s.a != s.b", `{"id":1,"a":[1],"b":[1,2]}`, `{"id":1}`},
		{"longer left", "SELECT s.id FROM S3Object s WHERE s.a != s.b", `{"id":1,"a":[1,2],"b":[1]}`, `{"id":1}`},
		{"empty right", "SELECT s.id FROM S3Object s WHERE s.a != s.b", `{"id":1,"a":[1],"b":[]}`, `{"id":1}`},
		{"empty left", "SELECT s.id FROM S3Object s WHERE s.a != s.b", `{"id":1,"a":[],"b":[1]}`, `{"id":1}`},
		{"nested", "SELECT s.id FROM S3Object s WHERE s.a != s.b", `{"id":1,"a":[[1,2]],"b":[[1]]}`, `{"id":1}`},
		{"literal", "SELECT s.id FROM S3Object s WHERE s.a != (1, 2, 3)", `{"id":1,"a":[1,2]}`, `{"id":1}`},
		{"is not", "SELECT s.id FROM S3Object s WHERE s.a IS NOT s.b", `{"id":1,"a":[1],"b":[1,2]}`, `{"id":1}`},
		{"different element", "SELECT s.id FROM S3Object s WHERE s.a != s.b", `{"id":1,"a":[1,2],"b":[1,3]}`, `{"id":1}`},
		{"equal lists", "SELECT s.id FROM S3Object s WHERE s.a != s.b", `{"id":1,"a":[1,2],"b":[1,2]}`, ""},
		{"both empty", "SELECT s.id FROM S3Object s WHERE s.a != s.b", `{"id":1,"a":[],"b":[]}`, ""},
		{"equality of different lengths", "SELECT s.id FROM S3Object s WHERE s.a = s.b", `{"id":1,"a":[1,2],"b":[1]}`, ""},
		{"equality of equal lists", "SELECT s.id FROM S3Object s WHERE s.a = s.b", `{"id":1,"a":[1,2],"b":[1,2]}`, `{"id":1}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var query bytes.Buffer
			if err := xml.EscapeText(&query, []byte(test.query)); err != nil {
				t.Fatal(err)
			}
			request := fmt.Appendf(nil, `<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>%s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>%s</InputSerialization>
    <OutputSerialization>%s</OutputSerialization>
</SelectObjectContentRequest>`, query.String(), `<JSON><Type>LINES</Type></JSON>`, `<JSON></JSON>`)
			got, err := evaluateSelectForTest(t, request, []byte(test.data))
			if err != nil {
				t.Fatalf("%s: %v", test.query, err)
			}
			if result := strings.TrimSpace(string(got)); result != test.want {
				t.Errorf("%s:\ngot  %s\nwant %s", test.query, result, test.want)
			}
		})
	}
}

func TestCSVInput(t *testing.T) {
	testTable := []struct {
		requestXML     []byte
		expectedResult []byte
	}{
		{
			[]byte(`
<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT one, two, three from S3Object</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <CSV>
            <FileHeaderInfo>USE</FileHeaderInfo>
        </CSV>
    </InputSerialization>
    <OutputSerialization>
        <CSV>
        </CSV>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>
`), []byte{
				0, 0, 0, 137, 0, 0, 0, 85, 194, 213, 168, 241, 13, 58, 109, 101, 115, 115, 97, 103, 101, 45, 116, 121, 112, 101, 7, 0, 5, 101, 118, 101, 110, 116, 13, 58, 99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 24, 97, 112, 112, 108, 105, 99, 97, 116, 105, 111, 110, 47, 111, 99, 116, 101, 116, 45, 115, 116, 114, 101, 97, 109, 11, 58, 101, 118, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 7, 82, 101, 99, 111, 114, 100, 115, 45, 49, 44, 102, 111, 111, 44, 116, 114, 117, 101, 10, 44, 98, 97, 114, 44, 102, 97, 108, 115, 101, 10, 50, 46, 53, 44, 98, 97, 122, 44, 116, 114, 117, 101, 10, 75, 182, 193, 80, 0, 0, 0, 235, 0, 0, 0, 67, 213, 243, 57, 141, 13, 58, 109, 101, 115, 115, 97, 103, 101, 45, 116, 121, 112, 101, 7, 0, 5, 101, 118, 101, 110, 116, 13, 58, 99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 8, 116, 101, 120, 116, 47, 120, 109, 108, 11, 58, 101, 118, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 5, 83, 116, 97, 116, 115, 60, 63, 120, 109, 108, 32, 118, 101, 114, 115, 105, 111, 110, 61, 34, 49, 46, 48, 34, 32, 101, 110, 99, 111, 100, 105, 110, 103, 61, 34, 85, 84, 70, 45, 56, 34, 63, 62, 60, 83, 116, 97, 116, 115, 62, 60, 66, 121, 116, 101, 115, 83, 99, 97, 110, 110, 101, 100, 62, 53, 48, 60, 47, 66, 121, 116, 101, 115, 83, 99, 97, 110, 110, 101, 100, 62, 60, 66, 121, 116, 101, 115, 80, 114, 111, 99, 101, 115, 115, 101, 100, 62, 53, 48, 60, 47, 66, 121, 116, 101, 115, 80, 114, 111, 99, 101, 115, 115, 101, 100, 62, 60, 66, 121, 116, 101, 115, 82, 101, 116, 117, 114, 110, 101, 100, 62, 51, 54, 60, 47, 66, 121, 116, 101, 115, 82, 101, 116, 117, 114, 110, 101, 100, 62, 60, 47, 83, 116, 97, 116, 115, 62, 253, 105, 8, 216, 0, 0, 0, 56, 0, 0, 0, 40, 193, 198, 132, 212, 13, 58, 109, 101, 115, 115, 97, 103, 101, 45, 116, 121, 112, 101, 7, 0, 5, 101, 118, 101, 110, 116, 11, 58, 101, 118, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 3, 69, 110, 100, 207, 151, 211, 146,
			},
		},
		{
			[]byte(`
<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT COUNT(*) AS total_record_count from S3Object</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <CSV>
            <FileHeaderInfo>USE</FileHeaderInfo>
        </CSV>
    </InputSerialization>
    <OutputSerialization>
        <JSON>
        </JSON>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>
`), []byte{
				0, 0, 0, 126, 0, 0, 0, 85, 56, 193, 36, 188, 13, 58, 109, 101, 115, 115, 97, 103, 101, 45, 116, 121, 112, 101, 7, 0, 5, 101, 118, 101, 110, 116, 13, 58, 99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 24, 97, 112, 112, 108, 105, 99, 97, 116, 105, 111, 110, 47, 111, 99, 116, 101, 116, 45, 115, 116, 114, 101, 97, 109, 11, 58, 101, 118, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 7, 82, 101, 99, 111, 114, 100, 115, 123, 34, 116, 111, 116, 97, 108, 95, 114, 101, 99, 111, 114, 100, 95, 99, 111, 117, 110, 116, 34, 58, 51, 125, 10, 196, 183, 134, 242, 0, 0, 0, 235, 0, 0, 0, 67, 213, 243, 57, 141, 13, 58, 109, 101, 115, 115, 97, 103, 101, 45, 116, 121, 112, 101, 7, 0, 5, 101, 118, 101, 110, 116, 13, 58, 99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 8, 116, 101, 120, 116, 47, 120, 109, 108, 11, 58, 101, 118, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 5, 83, 116, 97, 116, 115, 60, 63, 120, 109, 108, 32, 118, 101, 114, 115, 105, 111, 110, 61, 34, 49, 46, 48, 34, 32, 101, 110, 99, 111, 100, 105, 110, 103, 61, 34, 85, 84, 70, 45, 56, 34, 63, 62, 60, 83, 116, 97, 116, 115, 62, 60, 66, 121, 116, 101, 115, 83, 99, 97, 110, 110, 101, 100, 62, 53, 48, 60, 47, 66, 121, 116, 101, 115, 83, 99, 97, 110, 110, 101, 100, 62, 60, 66, 121, 116, 101, 115, 80, 114, 111, 99, 101, 115, 115, 101, 100, 62, 53, 48, 60, 47, 66, 121, 116, 101, 115, 80, 114, 111, 99, 101, 115, 115, 101, 100, 62, 60, 66, 121, 116, 101, 115, 82, 101, 116, 117, 114, 110, 101, 100, 62, 50, 53, 60, 47, 66, 121, 116, 101, 115, 82, 101, 116, 117, 114, 110, 101, 100, 62, 60, 47, 83, 116, 97, 116, 115, 62, 47, 153, 24, 28, 0, 0, 0, 56, 0, 0, 0, 40, 193, 198, 132, 212, 13, 58, 109, 101, 115, 115, 97, 103, 101, 45, 116, 121, 112, 101, 7, 0, 5, 101, 118, 101, 110, 116, 11, 58, 101, 118, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 3, 69, 110, 100, 207, 151, 211, 146,
			},
		},
		{
			[]byte(`
<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT * from S3Object</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <CSV>
            <FileHeaderInfo>USE</FileHeaderInfo>
        </CSV>
    </InputSerialization>
    <OutputSerialization>
        <JSON>
        </JSON>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>
`), []byte{0x0, 0x0, 0x0, 0xdd, 0x0, 0x0, 0x0, 0x55, 0xf, 0x46, 0xc1, 0xfa, 0xd, 0x3a, 0x6d, 0x65, 0x73, 0x73, 0x61, 0x67, 0x65, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x5, 0x65, 0x76, 0x65, 0x6e, 0x74, 0xd, 0x3a, 0x63, 0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x74, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x18, 0x61, 0x70, 0x70, 0x6c, 0x69, 0x63, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x2f, 0x6f, 0x63, 0x74, 0x65, 0x74, 0x2d, 0x73, 0x74, 0x72, 0x65, 0x61, 0x6d, 0xb, 0x3a, 0x65, 0x76, 0x65, 0x6e, 0x74, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x7, 0x52, 0x65, 0x63, 0x6f, 0x72, 0x64, 0x73, 0x7b, 0x22, 0x6f, 0x6e, 0x65, 0x22, 0x3a, 0x22, 0x2d, 0x31, 0x22, 0x2c, 0x22, 0x74, 0x77, 0x6f, 0x22, 0x3a, 0x22, 0x66, 0x6f, 0x6f, 0x22, 0x2c, 0x22, 0x74, 0x68, 0x72, 0x65, 0x65, 0x22, 0x3a, 0x22, 0x74, 0x72, 0x75, 0x65, 0x22, 0x7d, 0xa, 0x7b, 0x22, 0x6f, 0x6e, 0x65, 0x22, 0x3a, 0x22, 0x22, 0x2c, 0x22, 0x74, 0x77, 0x6f, 0x22, 0x3a, 0x22, 0x62, 0x61, 0x72, 0x22, 0x2c, 0x22, 0x74, 0x68, 0x72, 0x65, 0x65, 0x22, 0x3a, 0x22, 0x66, 0x61, 0x6c, 0x73, 0x65, 0x22, 0x7d, 0xa, 0x7b, 0x22, 0x6f, 0x6e, 0x65, 0x22, 0x3a, 0x22, 0x32, 0x2e, 0x35, 0x22, 0x2c, 0x22, 0x74, 0x77, 0x6f, 0x22, 0x3a, 0x22, 0x62, 0x61, 0x7a, 0x22, 0x2c, 0x22, 0x74, 0x68, 0x72, 0x65, 0x65, 0x22, 0x3a, 0x22, 0x74, 0x72, 0x75, 0x65, 0x22, 0x7d, 0xa, 0x7e, 0xb5, 0x99, 0xfb, 0x0, 0x0, 0x0, 0xec, 0x0, 0x0, 0x0, 0x43, 0x67, 0xd3, 0xe5, 0x9d, 0xd, 0x3a, 0x6d, 0x65, 0x73, 0x73, 0x61, 0x67, 0x65, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x5, 0x65, 0x76, 0x65, 0x6e, 0x74, 0xd, 0x3a, 0x63, 0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x74, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x8, 0x74, 0x65, 0x78, 0x74, 0x2f, 0x78, 0x6d, 0x6c, 0xb, 0x3a, 0x65, 0x76, 0x65, 0x6e, 0x74, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x5, 0x53, 0x74, 0x61, 0x74, 0x73, 0x3c, 0x3f, 0x78, 0x6d, 0x6c, 0x20, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x3d, 0x22, 0x31, 0x2e, 0x30, 0x22, 0x20, 0x65, 0x6e, 0x63, 0x6f, 0x64, 0x69, 0x6e, 0x67, 0x3d, 0x22, 0x55, 0x54, 0x46, 0x2d, 0x38, 0x22, 0x3f, 0x3e, 0x3c, 0x53, 0x74, 0x61, 0x74, 0x73, 0x3e, 0x3c, 0x42, 0x79, 0x74, 0x65, 0x73, 0x53, 0x63, 0x61, 0x6e, 0x6e, 0x65, 0x64, 0x3e, 0x35, 0x30, 0x3c, 0x2f, 0x42, 0x79, 0x74, 0x65, 0x73, 0x53, 0x63, 0x61, 0x6e, 0x6e, 0x65, 0x64, 0x3e, 0x3c, 0x42, 0x79, 0x74, 0x65, 0x73, 0x50, 0x72, 0x6f, 0x63, 0x65, 0x73, 0x73, 0x65, 0x64, 0x3e, 0x35, 0x30, 0x3c, 0x2f, 0x42, 0x79, 0x74, 0x65, 0x73, 0x50, 0x72, 0x6f, 0x63, 0x65, 0x73, 0x73, 0x65, 0x64, 0x3e, 0x3c, 0x42, 0x79, 0x74, 0x65, 0x73, 0x52, 0x65, 0x74, 0x75, 0x72, 0x6e, 0x65, 0x64, 0x3e, 0x31, 0x32, 0x30, 0x3c, 0x2f, 0x42, 0x79, 0x74, 0x65, 0x73, 0x52, 0x65, 0x74, 0x75, 0x72, 0x6e, 0x65, 0x64, 0x3e, 0x3c, 0x2f, 0x53, 0x74, 0x61, 0x74, 0x73, 0x3e, 0x5a, 0xe5, 0xd, 0x84, 0x0, 0x0, 0x0, 0x38, 0x0, 0x0, 0x0, 0x28, 0xc1, 0xc6, 0x84, 0xd4, 0xd, 0x3a, 0x6d, 0x65, 0x73, 0x73, 0x61, 0x67, 0x65, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x5, 0x65, 0x76, 0x65, 0x6e, 0x74, 0xb, 0x3a, 0x65, 0x76, 0x65, 0x6e, 0x74, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x3, 0x45, 0x6e, 0x64, 0xcf, 0x97, 0xd3, 0x92},
		},
		{
			[]byte(`
<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT one from S3Object limit 1</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <CSV>
            <FileHeaderInfo>USE</FileHeaderInfo>
        </CSV>
    </InputSerialization>
    <OutputSerialization>
        <CSV>
        </CSV>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>
`), []byte{
				0x0, 0x0, 0x0, 0x68, 0x0, 0x0, 0x0, 0x55, 0xd7, 0x61, 0x46, 0x9e, 0xd, 0x3a, 0x6d, 0x65, 0x73, 0x73, 0x61, 0x67, 0x65, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x5, 0x65, 0x76, 0x65, 0x6e, 0x74, 0xd, 0x3a, 0x63, 0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x74, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x18, 0x61, 0x70, 0x70, 0x6c, 0x69, 0x63, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x2f, 0x6f, 0x63, 0x74, 0x65, 0x74, 0x2d, 0x73, 0x74, 0x72, 0x65, 0x61, 0x6d, 0xb, 0x3a, 0x65, 0x76, 0x65, 0x6e, 0x74, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x7, 0x52, 0x65, 0x63, 0x6f, 0x72, 0x64, 0x73, 0x2d, 0x31, 0xa, 0x17, 0xfb, 0x1, 0x90, 0x0, 0x0, 0x0, 0xea, 0x0, 0x0, 0x0, 0x43, 0xe8, 0x93, 0x10, 0x3d, 0xd, 0x3a, 0x6d, 0x65, 0x73, 0x73, 0x61, 0x67, 0x65, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x5, 0x65, 0x76, 0x65, 0x6e, 0x74, 0xd, 0x3a, 0x63, 0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x74, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x8, 0x74, 0x65, 0x78, 0x74, 0x2f, 0x78, 0x6d, 0x6c, 0xb, 0x3a, 0x65, 0x76, 0x65, 0x6e, 0x74, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x5, 0x53, 0x74, 0x61, 0x74, 0x73, 0x3c, 0x3f, 0x78, 0x6d, 0x6c, 0x20, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x3d, 0x22, 0x31, 0x2e, 0x30, 0x22, 0x20, 0x65, 0x6e, 0x63, 0x6f, 0x64, 0x69, 0x6e, 0x67, 0x3d, 0x22, 0x55, 0x54, 0x46, 0x2d, 0x38, 0x22, 0x3f, 0x3e, 0x3c, 0x53, 0x74, 0x61, 0x74, 0x73, 0x3e, 0x3c, 0x42, 0x79, 0x74, 0x65, 0x73, 0x53, 0x63, 0x61, 0x6e, 0x6e, 0x65, 0x64, 0x3e, 0x35, 0x30, 0x3c, 0x2f, 0x42, 0x79, 0x74, 0x65, 0x73, 0x53, 0x63, 0x61, 0x6e, 0x6e, 0x65, 0x64, 0x3e, 0x3c, 0x42, 0x79, 0x74, 0x65, 0x73, 0x50, 0x72, 0x6f, 0x63, 0x65, 0x73, 0x73, 0x65, 0x64, 0x3e, 0x35, 0x30, 0x3c, 0x2f, 0x42, 0x79, 0x74, 0x65, 0x73, 0x50, 0x72, 0x6f, 0x63, 0x65, 0x73, 0x73, 0x65, 0x64, 0x3e, 0x3c, 0x42, 0x79, 0x74, 0x65, 0x73, 0x52, 0x65, 0x74, 0x75, 0x72, 0x6e, 0x65, 0x64, 0x3e, 0x33, 0x3c, 0x2f, 0x42, 0x79, 0x74, 0x65, 0x73, 0x52, 0x65, 0x74, 0x75, 0x72, 0x6e, 0x65, 0x64, 0x3e, 0x3c, 0x2f, 0x53, 0x74, 0x61, 0x74, 0x73, 0x3e, 0x15, 0x72, 0x19, 0x94, 0x0, 0x0, 0x0, 0x38, 0x0, 0x0, 0x0, 0x28, 0xc1, 0xc6, 0x84, 0xd4, 0xd, 0x3a, 0x6d, 0x65, 0x73, 0x73, 0x61, 0x67, 0x65, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x5, 0x65, 0x76, 0x65, 0x6e, 0x74, 0xb, 0x3a, 0x65, 0x76, 0x65, 0x6e, 0x74, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x3, 0x45, 0x6e, 0x64, 0xcf, 0x97, 0xd3, 0x92,
			},
		},
	}

	csvData := []byte(`one,two,three
-1,foo,true
,bar,false
2.5,baz,true
`)

	for i, testCase := range testTable {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			s3Select, err := NewS3Select(bytes.NewReader(testCase.requestXML))
			if err != nil {
				t.Fatal(err)
			}

			if err = s3Select.Open(newBytesRSC(csvData)); err != nil {
				t.Fatal(err)
			}

			w := &testResponseWriter{}
			s3Select.Evaluate(w)
			s3Select.Close()

			if !reflect.DeepEqual(w.response, testCase.expectedResult) {
				resp := http.Response{
					StatusCode:    http.StatusOK,
					Body:          io.NopCloser(bytes.NewReader(w.response)),
					ContentLength: int64(len(w.response)),
				}
				res, err := minio.NewSelectResults(&resp, "testbucket")
				if err != nil {
					t.Error(err)
					return
				}
				got, err := io.ReadAll(res)
				if err != nil {
					t.Error(err)
					return
				}

				t.Errorf("received response does not match with expected reply\ngot: %#v\nwant:%#v\ndecoded:%s", w.response, testCase.expectedResult, string(got))
			}
		})
	}
}

func TestSelectComparesNullValues(t *testing.T) {
	const jsonLines = `<JSON><Type>LINES</Type></JSON>`
	const csvHeader = `<CSV><FileHeaderInfo>USE</FileHeaderInfo></CSV>`
	const records = `{"id":1,"v":10,"name":"ab","ok":true}
{"id":2}
{"id":3,"v":null,"name":null,"ok":null}
{"id":4,"v":30,"name":"cd","ok":false}
`
	const columns = "id,v,w\n1,10,5\n2\n3,30,40\n"
	tests := []struct {
		name  string
		input string
		data  string
		where string
		want  string
	}{
		{"greater", jsonLines, records, "s.v > 5", "1 4"},
		{"greater or equal", jsonLines, records, "s.v >= 30", "4"},
		{"less", jsonLines, records, "s.v < 50 AND s.id > 0", "1 4"},
		{"less or equal", jsonLines, records, "s.v <= 10", "1"},
		{"reversed", jsonLines, records, "5 < s.v", "1 4"},
		{"string", jsonLines, records, "s.name > 'b'", "4"},
		{"null literal", jsonLines, records, "s.id > NULL", ""},
		{"not", jsonLines, records, "NOT (s.v > 15)", "1"},
		{"or with a true side", jsonLines, records, "s.v > 15 OR s.id = 2", "2 4"},
		{"or with a false side", jsonLines, records, "s.v > 15 OR s.id = 9", "4"},
		{"not and", jsonLines, records, "NOT (s.v > 15 AND s.id = 3)", "1 2 4"},
		{"not or", jsonLines, records, "NOT (s.v > 15 OR s.id = 9)", "1"},
		{"between", jsonLines, records, "s.v BETWEEN 5 AND 50", "1 4"},
		{"not between", jsonLines, records, "s.v NOT BETWEEN 5 AND 20", "4"},
		{"between with a null bound", jsonLines, records, "s.id BETWEEN NULL AND 2", ""},
		{"not between with a null bound", jsonLines, records, "s.id NOT BETWEEN NULL AND 2", "3 4"},
		{"boolean field", jsonLines, records, "s.ok", "1"},
		{"not boolean field", jsonLines, records, "NOT s.ok", "4"},
		{"short row", csvHeader, columns, "s.v > 5", "1 3"},
		{"two columns", csvHeader, columns, "s.v > s.w", "1"},
		{"equal columns", csvHeader, columns, "s.v = s.w", "2"},
		{"equality", jsonLines, records, "s.v = 10", "1"},
		{"inequality", jsonLines, records, "s.v != 10", "2 3 4"},
		{"in", jsonLines, records, "s.v IN (10, 20)", "1"},
		{"is null", jsonLines, records, "s.v IS NULL", "2 3"},
		{"is missing", jsonLines, records, "s.v IS MISSING", "2"},
		{"is not null", jsonLines, records, "s.v IS NOT NULL", "1 4"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var query bytes.Buffer
			if err := xml.EscapeText(&query, []byte("SELECT s.id FROM S3Object s WHERE "+test.where)); err != nil {
				t.Fatal(err)
			}
			request := fmt.Appendf(nil, `<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>%s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>%s</InputSerialization>
    <OutputSerialization><CSV></CSV></OutputSerialization>
</SelectObjectContentRequest>`, query.String(), test.input)
			got, err := evaluateSelectForTest(t, request, []byte(test.data))
			if err != nil {
				t.Fatalf("%s: %v", test.where, err)
			}
			if ids := strings.Join(strings.Fields(string(got)), " "); ids != test.want {
				t.Errorf("%s: got ids %q, want %q", test.where, ids, test.want)
			}
		})
	}
}

func TestSelectRejectsMismatchedComparisons(t *testing.T) {
	for _, where := range []string{"s.a > s.b", "s.a > 'x'", "s.b LIKE 'x'", "s.n AND s.a", "s.n"} {
		t.Run(where, func(t *testing.T) {
			var query bytes.Buffer
			if err := xml.EscapeText(&query, []byte("SELECT * FROM S3Object s WHERE "+where)); err != nil {
				t.Fatal(err)
			}
			request := fmt.Appendf(nil, `<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>%s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization><JSON><Type>LINES</Type></JSON></InputSerialization>
    <OutputSerialization><JSON></JSON></OutputSerialization>
</SelectObjectContentRequest>`, query.String())
			if got, err := evaluateSelectForTest(t, request, []byte(`{"a":true,"b":false,"n":1}`)); err == nil {
				t.Fatalf("got %q, want an error", got)
			}
		})
	}
}

func TestJSONInput(t *testing.T) {
	testTable := []struct {
		requestXML     []byte
		expectedResult []byte
	}{
		{
			[]byte(`
<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT one, two, three from S3Object</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <JSON>
            <Type>DOCUMENT</Type>
        </JSON>
    </InputSerialization>
    <OutputSerialization>
        <CSV>
        </CSV>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>
`), []byte{
				0, 0, 0, 137, 0, 0, 0, 85, 194, 213, 168, 241, 13, 58, 109, 101, 115, 115, 97, 103, 101, 45, 116, 121, 112, 101, 7, 0, 5, 101, 118, 101, 110, 116, 13, 58, 99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 24, 97, 112, 112, 108, 105, 99, 97, 116, 105, 111, 110, 47, 111, 99, 116, 101, 116, 45, 115, 116, 114, 101, 97, 109, 11, 58, 101, 118, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 7, 82, 101, 99, 111, 114, 100, 115, 45, 49, 44, 102, 111, 111, 44, 116, 114, 117, 101, 10, 44, 98, 97, 114, 44, 102, 97, 108, 115, 101, 10, 50, 46, 53, 44, 98, 97, 122, 44, 116, 114, 117, 101, 10, 75, 182, 193, 80, 0, 0, 0, 237, 0, 0, 0, 67, 90, 179, 204, 45, 13, 58, 109, 101, 115, 115, 97, 103, 101, 45, 116, 121, 112, 101, 7, 0, 5, 101, 118, 101, 110, 116, 13, 58, 99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 8, 116, 101, 120, 116, 47, 120, 109, 108, 11, 58, 101, 118, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 5, 83, 116, 97, 116, 115, 60, 63, 120, 109, 108, 32, 118, 101, 114, 115, 105, 111, 110, 61, 34, 49, 46, 48, 34, 32, 101, 110, 99, 111, 100, 105, 110, 103, 61, 34, 85, 84, 70, 45, 56, 34, 63, 62, 60, 83, 116, 97, 116, 115, 62, 60, 66, 121, 116, 101, 115, 83, 99, 97, 110, 110, 101, 100, 62, 49, 49, 50, 60, 47, 66, 121, 116, 101, 115, 83, 99, 97, 110, 110, 101, 100, 62, 60, 66, 121, 116, 101, 115, 80, 114, 111, 99, 101, 115, 115, 101, 100, 62, 49, 49, 50, 60, 47, 66, 121, 116, 101, 115, 80, 114, 111, 99, 101, 115, 115, 101, 100, 62, 60, 66, 121, 116, 101, 115, 82, 101, 116, 117, 114, 110, 101, 100, 62, 51, 54, 60, 47, 66, 121, 116, 101, 115, 82, 101, 116, 117, 114, 110, 101, 100, 62, 60, 47, 83, 116, 97, 116, 115, 62, 181, 40, 50, 250, 0, 0, 0, 56, 0, 0, 0, 40, 193, 198, 132, 212, 13, 58, 109, 101, 115, 115, 97, 103, 101, 45, 116, 121, 112, 101, 7, 0, 5, 101, 118, 101, 110, 116, 11, 58, 101, 118, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 3, 69, 110, 100, 207, 151, 211, 146,
			},
		},
		{
			[]byte(`
<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT COUNT(*) AS total_record_count from S3Object</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <JSON>
            <Type>DOCUMENT</Type>
        </JSON>
    </InputSerialization>
    <OutputSerialization>
        <CSV>
        </CSV>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>
`), []byte{
				0, 0, 0, 103, 0, 0, 0, 85, 85, 49, 209, 79, 13, 58, 109, 101, 115, 115, 97, 103, 101, 45, 116, 121, 112, 101, 7, 0, 5, 101, 118, 101, 110, 116, 13, 58, 99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 24, 97, 112, 112, 108, 105, 99, 97, 116, 105, 111, 110, 47, 111, 99, 116, 101, 116, 45, 115, 116, 114, 101, 97, 109, 11, 58, 101, 118, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 7, 82, 101, 99, 111, 114, 100, 115, 51, 10, 175, 58, 213, 152, 0, 0, 0, 236, 0, 0, 0, 67, 103, 211, 229, 157, 13, 58, 109, 101, 115, 115, 97, 103, 101, 45, 116, 121, 112, 101, 7, 0, 5, 101, 118, 101, 110, 116, 13, 58, 99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 8, 116, 101, 120, 116, 47, 120, 109, 108, 11, 58, 101, 118, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 5, 83, 116, 97, 116, 115, 60, 63, 120, 109, 108, 32, 118, 101, 114, 115, 105, 111, 110, 61, 34, 49, 46, 48, 34, 32, 101, 110, 99, 111, 100, 105, 110, 103, 61, 34, 85, 84, 70, 45, 56, 34, 63, 62, 60, 83, 116, 97, 116, 115, 62, 60, 66, 121, 116, 101, 115, 83, 99, 97, 110, 110, 101, 100, 62, 49, 49, 50, 60, 47, 66, 121, 116, 101, 115, 83, 99, 97, 110, 110, 101, 100, 62, 60, 66, 121, 116, 101, 115, 80, 114, 111, 99, 101, 115, 115, 101, 100, 62, 49, 49, 50, 60, 47, 66, 121, 116, 101, 115, 80, 114, 111, 99, 101, 115, 115, 101, 100, 62, 60, 66, 121, 116, 101, 115, 82, 101, 116, 117, 114, 110, 101, 100, 62, 50, 60, 47, 66, 121, 116, 101, 115, 82, 101, 116, 117, 114, 110, 101, 100, 62, 60, 47, 83, 116, 97, 116, 115, 62, 52, 192, 77, 114, 0, 0, 0, 56, 0, 0, 0, 40, 193, 198, 132, 212, 13, 58, 109, 101, 115, 115, 97, 103, 101, 45, 116, 121, 112, 101, 7, 0, 5, 101, 118, 101, 110, 116, 11, 58, 101, 118, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 3, 69, 110, 100, 207, 151, 211, 146,
			},
		},
		{
			[]byte(`
<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT * from S3Object</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <JSON>
            <Type>DOCUMENT</Type>
        </JSON>
    </InputSerialization>
    <OutputSerialization>
        <CSV>
        </CSV>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>
`), []byte{0x0, 0x0, 0x0, 0x89, 0x0, 0x0, 0x0, 0x55, 0xc2, 0xd5, 0xa8, 0xf1, 0xd, 0x3a, 0x6d, 0x65, 0x73, 0x73, 0x61, 0x67, 0x65, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x5, 0x65, 0x76, 0x65, 0x6e, 0x74, 0xd, 0x3a, 0x63, 0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x74, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x18, 0x61, 0x70, 0x70, 0x6c, 0x69, 0x63, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x2f, 0x6f, 0x63, 0x74, 0x65, 0x74, 0x2d, 0x73, 0x74, 0x72, 0x65, 0x61, 0x6d, 0xb, 0x3a, 0x65, 0x76, 0x65, 0x6e, 0x74, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x7, 0x52, 0x65, 0x63, 0x6f, 0x72, 0x64, 0x73, 0x74, 0x72, 0x75, 0x65, 0x2c, 0x66, 0x6f, 0x6f, 0x2c, 0x2d, 0x31, 0xa, 0x66, 0x61, 0x6c, 0x73, 0x65, 0x2c, 0x62, 0x61, 0x72, 0x2c, 0xa, 0x74, 0x72, 0x75, 0x65, 0x2c, 0x62, 0x61, 0x7a, 0x2c, 0x32, 0x2e, 0x35, 0xa, 0xef, 0x22, 0x13, 0xa3, 0x0, 0x0, 0x0, 0xed, 0x0, 0x0, 0x0, 0x43, 0x5a, 0xb3, 0xcc, 0x2d, 0xd, 0x3a, 0x6d, 0x65, 0x73, 0x73, 0x61, 0x67, 0x65, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x5, 0x65, 0x76, 0x65, 0x6e, 0x74, 0xd, 0x3a, 0x63, 0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x74, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x8, 0x74, 0x65, 0x78, 0x74, 0x2f, 0x78, 0x6d, 0x6c, 0xb, 0x3a, 0x65, 0x76, 0x65, 0x6e, 0x74, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x5, 0x53, 0x74, 0x61, 0x74, 0x73, 0x3c, 0x3f, 0x78, 0x6d, 0x6c, 0x20, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x3d, 0x22, 0x31, 0x2e, 0x30, 0x22, 0x20, 0x65, 0x6e, 0x63, 0x6f, 0x64, 0x69, 0x6e, 0x67, 0x3d, 0x22, 0x55, 0x54, 0x46, 0x2d, 0x38, 0x22, 0x3f, 0x3e, 0x3c, 0x53, 0x74, 0x61, 0x74, 0x73, 0x3e, 0x3c, 0x42, 0x79, 0x74, 0x65, 0x73, 0x53, 0x63, 0x61, 0x6e, 0x6e, 0x65, 0x64, 0x3e, 0x31, 0x31, 0x32, 0x3c, 0x2f, 0x42, 0x79, 0x74, 0x65, 0x73, 0x53, 0x63, 0x61, 0x6e, 0x6e, 0x65, 0x64, 0x3e, 0x3c, 0x42, 0x79, 0x74, 0x65, 0x73, 0x50, 0x72, 0x6f, 0x63, 0x65, 0x73, 0x73, 0x65, 0x64, 0x3e, 0x31, 0x31, 0x32, 0x3c, 0x2f, 0x42, 0x79, 0x74, 0x65, 0x73, 0x50, 0x72, 0x6f, 0x63, 0x65, 0x73, 0x73, 0x65, 0x64, 0x3e, 0x3c, 0x42, 0x79, 0x74, 0x65, 0x73, 0x52, 0x65, 0x74, 0x75, 0x72, 0x6e, 0x65, 0x64, 0x3e, 0x33, 0x36, 0x3c, 0x2f, 0x42, 0x79, 0x74, 0x65, 0x73, 0x52, 0x65, 0x74, 0x75, 0x72, 0x6e, 0x65, 0x64, 0x3e, 0x3c, 0x2f, 0x53, 0x74, 0x61, 0x74, 0x73, 0x3e, 0xb5, 0x28, 0x32, 0xfa, 0x0, 0x0, 0x0, 0x38, 0x0, 0x0, 0x0, 0x28, 0xc1, 0xc6, 0x84, 0xd4, 0xd, 0x3a, 0x6d, 0x65, 0x73, 0x73, 0x61, 0x67, 0x65, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x5, 0x65, 0x76, 0x65, 0x6e, 0x74, 0xb, 0x3a, 0x65, 0x76, 0x65, 0x6e, 0x74, 0x2d, 0x74, 0x79, 0x70, 0x65, 0x7, 0x0, 0x3, 0x45, 0x6e, 0x64, 0xcf, 0x97, 0xd3, 0x92},
		},
	}

	jsonData := []byte(`{"three":true,"two":"foo","one":-1}
{"three":false,"two":"bar","one":null}
{"three":true,"two":"baz","one":2.5}
`)

	for i, testCase := range testTable {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			s3Select, err := NewS3Select(bytes.NewReader(testCase.requestXML))
			if err != nil {
				t.Fatal(err)
			}

			if err = s3Select.Open(newBytesRSC(jsonData)); err != nil {
				t.Fatal(err)
			}

			w := &testResponseWriter{}
			s3Select.Evaluate(w)
			s3Select.Close()

			if !reflect.DeepEqual(w.response, testCase.expectedResult) {
				resp := http.Response{
					StatusCode:    http.StatusOK,
					Body:          io.NopCloser(bytes.NewReader(w.response)),
					ContentLength: int64(len(w.response)),
				}
				res, err := minio.NewSelectResults(&resp, "testbucket")
				if err != nil {
					t.Error(err)
					return
				}
				got, err := io.ReadAll(res)
				if err != nil {
					t.Error(err)
					return
				}

				t.Errorf("received response does not match with expected reply\ngot: %#v\nwant:%#v\ndecoded:%s", w.response, testCase.expectedResult, string(got))
			}
		})
	}
}

func TestCSVRanges(t *testing.T) {
	testInput := []byte(`id,time,num,num2,text
1,2010-01-01T,7867786,4565.908123,"a text, with comma"
2,2017-01-02T03:04Z,-5, 0.765111,
`)
	testTable := []struct {
		name       string
		query      string
		input      []byte
		requestXML []byte // override request XML
		wantResult string
		wantErr    bool
	}{
		{
			name:  "select-all",
			input: testInput,
			query: ``,
			// Since we are doing offset, no headers are used.
			wantResult: `{"_1":"2","_2":"2017-01-02T03:04Z","_3":"-5","_4":" 0.765111","_5":""}`,
			requestXML: []byte(`<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT * from s3object AS s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <CSV>
        <FileHeaderInfo>NONE</FileHeaderInfo>
	    <QuoteCharacter>"</QuoteCharacter>
        </CSV>
    </InputSerialization>
    <OutputSerialization>
        <JSON>
        </JSON>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
	<ScanRange><Start>76</Start><End>109</End></ScanRange>
</SelectObjectContentRequest>`),
		},
		{
			name:  "select-remain",
			input: testInput,
			// Since we are doing offset, no headers are used.
			wantResult: `{"_1":"2","_2":"2017-01-02T03:04Z","_3":"-5","_4":" 0.765111","_5":""}`,
			requestXML: []byte(`<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT * from s3object AS s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <CSV>
        <FileHeaderInfo>NONE</FileHeaderInfo>
	    <QuoteCharacter>"</QuoteCharacter>
        </CSV>
    </InputSerialization>
    <OutputSerialization>
        <JSON>
        </JSON>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
	<ScanRange><Start>76</Start></ScanRange>
</SelectObjectContentRequest>`),
		},
		{
			name:  "select-end-bytes",
			input: testInput,
			query: ``,
			// Since we are doing offset, no headers are used.
			wantResult: `{"_1":"2","_2":"2017-01-02T03:04Z","_3":"-5","_4":" 0.765111","_5":""}`,
			requestXML: []byte(`<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT * from s3object AS s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <CSV>
        <FileHeaderInfo>NONE</FileHeaderInfo>
	    <QuoteCharacter>"</QuoteCharacter>
        </CSV>
    </InputSerialization>
    <OutputSerialization>
        <JSON>
        </JSON>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
	<ScanRange><End>35</End></ScanRange>
</SelectObjectContentRequest>`),
		},
		{
			name:  "select-middle",
			input: testInput,
			// Since we are doing offset, no headers are used.
			wantResult: `{"_1":"a text, with comma"}`,
			requestXML: []byte(`<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT * from s3object AS s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <CSV>
        <FileHeaderInfo>NONE</FileHeaderInfo>
	    <QuoteCharacter>"</QuoteCharacter>
        </CSV>
    </InputSerialization>
    <OutputSerialization>
        <JSON>
        </JSON>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
	<ScanRange><Start>56</Start><End>76</End></ScanRange>
</SelectObjectContentRequest>`),
		},
		{
			name:  "error-end-before-start",
			input: testInput,
			// Since we are doing offset, no headers are used.
			wantResult: ``,
			wantErr:    true,
			requestXML: []byte(`<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT * from s3object AS s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <CSV>
        <FileHeaderInfo>NONE</FileHeaderInfo>
	    <QuoteCharacter>"</QuoteCharacter>
        </CSV>
    </InputSerialization>
    <OutputSerialization>
        <JSON>
        </JSON>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
	<ScanRange><Start>56</Start><End>26</End></ScanRange>
</SelectObjectContentRequest>`),
		},
		{
			name:  "error-empty",
			input: testInput,
			// Since we are doing offset, no headers are used.
			wantResult: ``,
			wantErr:    true,
			requestXML: []byte(`<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT * from s3object AS s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <CSV>
        <FileHeaderInfo>NONE</FileHeaderInfo>
	    <QuoteCharacter>"</QuoteCharacter>
        </CSV>
    </InputSerialization>
    <OutputSerialization>
        <JSON>
        </JSON>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
	<ScanRange></ScanRange>
</SelectObjectContentRequest>`),
		},
		{
			name: "var-field-count",
			input: []byte(`id,time,num,num2,text
1,2010-01-01T,7867786,4565.908123
2,2017-01-02T03:04Z,-5, 0.765111,Some some
`),
			// Since we are doing offset, no headers are used.
			wantResult: `{"id":"1","time":"2010-01-01T","num":"7867786","num2":"4565.908123"}
{"id":"2","time":"2017-01-02T03:04Z","num":"-5","num2":" 0.765111","text":"Some some"}`,
			wantErr: false,
			requestXML: []byte(`<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT * from s3object</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <CSV>
        <FileHeaderInfo>USE</FileHeaderInfo>
	    <QuoteCharacter>"</QuoteCharacter>
        </CSV>
    </InputSerialization>
    <OutputSerialization>
        <JSON>
        </JSON>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>`),
		},
		{
			name:  "error-after-eof",
			input: testInput,
			// Since we are doing offset, no headers are used.
			wantResult: ``,
			wantErr:    true,
			requestXML: []byte(`<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT * from s3object AS s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <CSV>
        <FileHeaderInfo>NONE</FileHeaderInfo>
	    <QuoteCharacter>"</QuoteCharacter>
        </CSV>
    </InputSerialization>
    <OutputSerialization>
        <JSON>
        </JSON>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
	<ScanRange><Start>2600000</Start></ScanRange>
</SelectObjectContentRequest>`),
		},
		{
			name:  "error-after-eof",
			input: testInput,
			// Since we are doing offset, no headers are used.
			wantResult: ``,
			wantErr:    true,
			requestXML: []byte(`<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT * from s3object AS s</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <CSV>
        <FileHeaderInfo>NONE</FileHeaderInfo>
	    <QuoteCharacter>"</QuoteCharacter>
        </CSV>
    </InputSerialization>
    <OutputSerialization>
        <JSON>
        </JSON>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
	<ScanRange><Start>2600000</Start><End>2600001</End></ScanRange>
</SelectObjectContentRequest>`),
		},
	}

	for _, testCase := range testTable {
		t.Run(testCase.name, func(t *testing.T) {
			testReq := testCase.requestXML
			s3Select, err := NewS3Select(bytes.NewReader(testReq))
			if err != nil {
				if !testCase.wantErr {
					t.Fatal(err)
				}
				t.Logf("got expected error: %v", err)
				return
			}

			if err = s3Select.Open(newBytesRSC(testCase.input)); err != nil {
				if !testCase.wantErr {
					t.Fatal(err)
				}
				t.Logf("got expected error: %v", err)
				return
			} else if testCase.wantErr {
				t.Error("did not get expected error")
				return
			}

			w := &testResponseWriter{}
			s3Select.Evaluate(w)
			s3Select.Close()
			resp := http.Response{
				StatusCode:    http.StatusOK,
				Body:          io.NopCloser(bytes.NewReader(w.response)),
				ContentLength: int64(len(w.response)),
			}
			res, err := minio.NewSelectResults(&resp, "testbucket")
			if err != nil {
				t.Error(err)
				return
			}
			got, err := io.ReadAll(res)
			if err != nil {
				t.Error(err)
				return
			}
			gotS := strings.TrimSpace(string(got))
			if !reflect.DeepEqual(gotS, testCase.wantResult) {
				t.Errorf("received response does not match with expected reply. Query: %s\ngot: %s\nwant:%s", testCase.query, gotS, testCase.wantResult)
			}
		})
	}
}

func TestParquetInput(t *testing.T) {
	saved := parquetSupport
	defer func() {
		parquetSupport = saved
	}()
	parquetSupport = true

	testTable := []struct {
		requestXML     []byte
		expectedResult []byte
	}{
		{
			[]byte(`
<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT one, two, three from S3Object</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <Parquet>
        </Parquet>
    </InputSerialization>
    <OutputSerialization>
        <CSV>
        </CSV>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>
`), []byte{
				0, 0, 0, 137, 0, 0, 0, 85, 194, 213, 168, 241, 13, 58, 109, 101, 115, 115, 97, 103, 101, 45, 116, 121, 112, 101, 7, 0, 5, 101, 118, 101, 110, 116, 13, 58, 99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 24, 97, 112, 112, 108, 105, 99, 97, 116, 105, 111, 110, 47, 111, 99, 116, 101, 116, 45, 115, 116, 114, 101, 97, 109, 11, 58, 101, 118, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 7, 82, 101, 99, 111, 114, 100, 115, 45, 49, 44, 102, 111, 111, 44, 116, 114, 117, 101, 10, 44, 98, 97, 114, 44, 102, 97, 108, 115, 101, 10, 50, 46, 53, 44, 98, 97, 122, 44, 116, 114, 117, 101, 10, 75, 182, 193, 80, 0, 0, 0, 235, 0, 0, 0, 67, 213, 243, 57, 141, 13, 58, 109, 101, 115, 115, 97, 103, 101, 45, 116, 121, 112, 101, 7, 0, 5, 101, 118, 101, 110, 116, 13, 58, 99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 8, 116, 101, 120, 116, 47, 120, 109, 108, 11, 58, 101, 118, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 5, 83, 116, 97, 116, 115, 60, 63, 120, 109, 108, 32, 118, 101, 114, 115, 105, 111, 110, 61, 34, 49, 46, 48, 34, 32, 101, 110, 99, 111, 100, 105, 110, 103, 61, 34, 85, 84, 70, 45, 56, 34, 63, 62, 60, 83, 116, 97, 116, 115, 62, 60, 66, 121, 116, 101, 115, 83, 99, 97, 110, 110, 101, 100, 62, 45, 49, 60, 47, 66, 121, 116, 101, 115, 83, 99, 97, 110, 110, 101, 100, 62, 60, 66, 121, 116, 101, 115, 80, 114, 111, 99, 101, 115, 115, 101, 100, 62, 45, 49, 60, 47, 66, 121, 116, 101, 115, 80, 114, 111, 99, 101, 115, 115, 101, 100, 62, 60, 66, 121, 116, 101, 115, 82, 101, 116, 117, 114, 110, 101, 100, 62, 51, 54, 60, 47, 66, 121, 116, 101, 115, 82, 101, 116, 117, 114, 110, 101, 100, 62, 60, 47, 83, 116, 97, 116, 115, 62, 128, 96, 253, 66, 0, 0, 0, 56, 0, 0, 0, 40, 193, 198, 132, 212, 13, 58, 109, 101, 115, 115, 97, 103, 101, 45, 116, 121, 112, 101, 7, 0, 5, 101, 118, 101, 110, 116, 11, 58, 101, 118, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 3, 69, 110, 100, 207, 151, 211, 146,
			},
		},
		{
			[]byte(`
<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT COUNT(*) AS total_record_count from S3Object</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <Parquet>
        </Parquet>
    </InputSerialization>
    <OutputSerialization>
        <CSV>
        </CSV>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>
`), []byte{
				0, 0, 0, 103, 0, 0, 0, 85, 85, 49, 209, 79, 13, 58, 109, 101, 115, 115, 97, 103, 101, 45, 116, 121, 112, 101, 7, 0, 5, 101, 118, 101, 110, 116, 13, 58, 99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 24, 97, 112, 112, 108, 105, 99, 97, 116, 105, 111, 110, 47, 111, 99, 116, 101, 116, 45, 115, 116, 114, 101, 97, 109, 11, 58, 101, 118, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 7, 82, 101, 99, 111, 114, 100, 115, 51, 10, 175, 58, 213, 152, 0, 0, 0, 234, 0, 0, 0, 67, 232, 147, 16, 61, 13, 58, 109, 101, 115, 115, 97, 103, 101, 45, 116, 121, 112, 101, 7, 0, 5, 101, 118, 101, 110, 116, 13, 58, 99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 8, 116, 101, 120, 116, 47, 120, 109, 108, 11, 58, 101, 118, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 5, 83, 116, 97, 116, 115, 60, 63, 120, 109, 108, 32, 118, 101, 114, 115, 105, 111, 110, 61, 34, 49, 46, 48, 34, 32, 101, 110, 99, 111, 100, 105, 110, 103, 61, 34, 85, 84, 70, 45, 56, 34, 63, 62, 60, 83, 116, 97, 116, 115, 62, 60, 66, 121, 116, 101, 115, 83, 99, 97, 110, 110, 101, 100, 62, 45, 49, 60, 47, 66, 121, 116, 101, 115, 83, 99, 97, 110, 110, 101, 100, 62, 60, 66, 121, 116, 101, 115, 80, 114, 111, 99, 101, 115, 115, 101, 100, 62, 45, 49, 60, 47, 66, 121, 116, 101, 115, 80, 114, 111, 99, 101, 115, 115, 101, 100, 62, 60, 66, 121, 116, 101, 115, 82, 101, 116, 117, 114, 110, 101, 100, 62, 50, 60, 47, 66, 121, 116, 101, 115, 82, 101, 116, 117, 114, 110, 101, 100, 62, 60, 47, 83, 116, 97, 116, 115, 62, 190, 146, 162, 21, 0, 0, 0, 56, 0, 0, 0, 40, 193, 198, 132, 212, 13, 58, 109, 101, 115, 115, 97, 103, 101, 45, 116, 121, 112, 101, 7, 0, 5, 101, 118, 101, 110, 116, 11, 58, 101, 118, 101, 110, 116, 45, 116, 121, 112, 101, 7, 0, 3, 69, 110, 100, 207, 151, 211, 146,
			},
		},
	}

	for i, testCase := range testTable {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			testdataFile := "testdata/testdata.parquet"
			file, err := os.Open(testdataFile)
			if err != nil {
				t.Fatal(err)
			}

			s3Select, err := NewS3Select(bytes.NewReader(testCase.requestXML))
			if err != nil {
				t.Fatal(err)
			}

			if err = s3Select.Open(file); err != nil {
				t.Fatal(err)
			}

			fmt.Printf("R: \nE: %s\n" /* string(w.response), */, string(testCase.expectedResult))

			w := &testResponseWriter{}
			s3Select.Evaluate(w)
			s3Select.Close()

			if !reflect.DeepEqual(w.response, testCase.expectedResult) {
				resp := http.Response{
					StatusCode:    http.StatusOK,
					Body:          io.NopCloser(bytes.NewReader(w.response)),
					ContentLength: int64(len(w.response)),
				}
				res, err := minio.NewSelectResults(&resp, "testbucket")
				if err != nil {
					t.Error(err)
					return
				}
				got, err := io.ReadAll(res)
				if err != nil {
					t.Error(err)
					return
				}

				t.Errorf("received response does not match with expected reply\ngot: %#v\nwant:%#v\ndecoded:%s", w.response, testCase.expectedResult, string(got))
			}
		})
	}
}

func TestParquetInputSchema(t *testing.T) {
	saved := parquetSupport
	defer func() {
		parquetSupport = saved
	}()
	parquetSupport = true

	testTable := []struct {
		requestXML []byte
		wantResult string
	}{
		{
			requestXML: []byte(`
<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT * FROM S3Object LIMIT 5</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <Parquet>
        </Parquet>
    </InputSerialization>
    <OutputSerialization>
        <JSON>
        </JSON>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>
`), wantResult: `{"shipdate":"1996-03-13T"}
{"shipdate":"1996-04-12T"}
{"shipdate":"1996-01-29T"}
{"shipdate":"1996-04-21T"}
{"shipdate":"1996-03-30T"}`,
		},
		{
			requestXML: []byte(`
<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT DATE_ADD(day, 2, shipdate) as shipdate FROM S3Object LIMIT 5</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <Parquet>
        </Parquet>
    </InputSerialization>
    <OutputSerialization>
        <JSON>
        </JSON>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>
`), wantResult: `{"shipdate":"1996-03-15T"}
{"shipdate":"1996-04-14T"}
{"shipdate":"1996-01-31T"}
{"shipdate":"1996-04-23T"}
{"shipdate":"1996-04T"}`,
		},
	}

	for i, testCase := range testTable {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			testdataFile := "testdata/lineitem_shipdate.parquet"
			file, err := os.Open(testdataFile)
			if err != nil {
				t.Fatal(err)
			}

			s3Select, err := NewS3Select(bytes.NewReader(testCase.requestXML))
			if err != nil {
				t.Fatal(err)
			}

			if err = s3Select.Open(file); err != nil {
				t.Fatal(err)
			}

			w := &testResponseWriter{}
			s3Select.Evaluate(w)
			s3Select.Close()
			resp := http.Response{
				StatusCode:    http.StatusOK,
				Body:          io.NopCloser(bytes.NewReader(w.response)),
				ContentLength: int64(len(w.response)),
			}
			res, err := minio.NewSelectResults(&resp, "testbucket")
			if err != nil {
				t.Error(err)
				return
			}
			got, err := io.ReadAll(res)
			if err != nil {
				t.Error(err)
				return
			}
			gotS := strings.TrimSpace(string(got))
			if !reflect.DeepEqual(gotS, testCase.wantResult) {
				t.Errorf("received response does not match with expected reply. Query: %s\ngot: %s\nwant:%s", testCase.requestXML, gotS, testCase.wantResult)
			}
		})
	}
}

func TestParquetInputSchemaCSV(t *testing.T) {
	saved := parquetSupport
	defer func() {
		parquetSupport = saved
	}()
	parquetSupport = true

	testTable := []struct {
		requestXML []byte
		wantResult string
	}{
		{
			requestXML: []byte(`
<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT * FROM S3Object LIMIT 5</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <Parquet>
        </Parquet>
    </InputSerialization>
    <OutputSerialization>
        <CSV/>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>
`), wantResult: `1996-03-13T
1996-04-12T
1996-01-29T
1996-04-21T
1996-03-30T`,
		},
		{
			requestXML: []byte(`
<?xml version="1.0" encoding="UTF-8"?>
<SelectObjectContentRequest>
    <Expression>SELECT DATE_ADD(day, 2, shipdate) as shipdate FROM S3Object LIMIT 5</Expression>
    <ExpressionType>SQL</ExpressionType>
    <InputSerialization>
        <CompressionType>NONE</CompressionType>
        <Parquet>
        </Parquet>
    </InputSerialization>
    <OutputSerialization>
        <CSV/>
    </OutputSerialization>
    <RequestProgress>
        <Enabled>FALSE</Enabled>
    </RequestProgress>
</SelectObjectContentRequest>
`), wantResult: `1996-03-15T
1996-04-14T
1996-01-31T
1996-04-23T
1996-04T`,
		},
	}

	for i, testCase := range testTable {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			testdataFile := "testdata/lineitem_shipdate.parquet"
			file, err := os.Open(testdataFile)
			if err != nil {
				t.Fatal(err)
			}

			s3Select, err := NewS3Select(bytes.NewReader(testCase.requestXML))
			if err != nil {
				t.Fatal(err)
			}

			if err = s3Select.Open(file); err != nil {
				t.Fatal(err)
			}

			w := &testResponseWriter{}
			s3Select.Evaluate(w)
			s3Select.Close()
			resp := http.Response{
				StatusCode:    http.StatusOK,
				Body:          io.NopCloser(bytes.NewReader(w.response)),
				ContentLength: int64(len(w.response)),
			}
			res, err := minio.NewSelectResults(&resp, "testbucket")
			if err != nil {
				t.Error(err)
				return
			}
			got, err := io.ReadAll(res)
			if err != nil {
				t.Error(err)
				return
			}
			gotS := strings.TrimSpace(string(got))
			if !reflect.DeepEqual(gotS, testCase.wantResult) {
				t.Errorf("received response does not match with expected reply. Query: %s\ngot: %s\nwant:%s", testCase.requestXML, gotS, testCase.wantResult)
			}
		})
	}
}

func TestJSONDocumentSizeLimit(t *testing.T) {
	const request = `<SelectObjectContentRequest>
		<Expression>SELECT COUNT(*) FROM S3Object</Expression><ExpressionType>SQL</ExpressionType>
		<InputSerialization><JSON><Type>%s</Type></JSON></InputSerialization>
		<OutputSerialization><CSV/></OutputSerialization>
	</SelectObjectContentRequest>`
	// The limit falls exactly between complete values. Truncating the
	// stream here used to produce a successful but incorrect COUNT.
	row := []byte(`{"a":"` + strings.Repeat("a", 1015) + "\"}\n")
	if len(row) != 1024 {
		t.Fatal("expected 1 KiB test row")
	}
	rows := bytes.Repeat(row, 12288)
	for _, tc := range []struct {
		name, mode string
		input      []byte
		want       string
	}{
		{"at limit", "DOCUMENT", rows[:10<<20], "10240\n"},
		{"one extra byte", "DOCUMENT", rows[:10<<20+1], ""},
		{"between rows", "DOCUMENT", rows, ""},
		{"single object", "DOCUMENT", []byte(strings.Repeat(" ", 10<<20) + "{}"), ""},
		{"lines", "LINES", rows, "12288\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := evaluateSelectForTest(t, fmt.Appendf(nil, request, tc.mode), tc.input)
			if tc.want == "" {
				if err == nil || !strings.Contains(err.Error(), "10 MiB") || len(got) != 0 {
					t.Fatalf("got %q, %v, want a document size error with no count", got, err)
				}
			} else if err != nil || string(got) != tc.want {
				t.Fatalf("got %q, %v, want %q", got, err, tc.want)
			}
		})
	}
}
