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

package cmd

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/minio/minio/internal/auth"
	xhttp "github.com/minio/minio/internal/http"
)

func TestUnsignedChunkedTrailerCompletion(t *testing.T) {
	const body = "3\r\nabc\r\n0\r\n"
	emptyMD5, dataMD5 := getMD5Hash(nil), getMD5Hash([]byte("abc"))
	for _, tc := range []struct {
		name     string
		body     string
		data     string
		md5Hex   string
		declared bool
		want     APIErrorCode
	}{
		{"empty object", "0\r\n\r\n", "", emptyMD5, false, ErrNone},
		{"empty trailers", body + "\r\n", "abc", dataMD5, false, ErrNone},
		{"empty trailers verify digest", body + "\r\n", "abc", emptyMD5, false, ErrBadDigest},
		{"declared field", body + "x-amz-checksum-crc32:" + crc32Base64([]byte("abc")) + "\r\n\r\n", "abc", dataMD5, true, ErrNone},
		{"missing declared field", body + "\r\n", "abc", dataMD5, true, ErrIncompleteBody},
		{"incomplete terminator", body + "\r", "abc", dataMD5, false, ErrIncompleteBody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(tc.body))
			if tc.declared {
				req.Header.Set(awsTrailerHeader, "x-amz-checksum-crc32")
			}
			rd, code := newUnsignedV4ChunkedReader(req, true)
			if code != ErrNone {
				t.Fatal(code)
			}
			defer rd.Close()

			r := mustGetPutObjReader(t, rd, int64(len(tc.data)), tc.md5Hex, "")
			got, err := io.ReadAll(r)
			if string(got) != tc.data || toAPIErrorCode(t.Context(), err) != tc.want {
				t.Fatalf("read = %q, %v, want %q, %v", got, err, tc.data, tc.want)
			}
			if tc.want == ErrNone {
				if n, err := rd.Read(make([]byte, 1)); n != 0 || err != io.EOF {
					t.Fatalf("read after completion = %d, %v, want 0, EOF", n, err)
				}
			}
		})
	}
}

func TestUnsignedChunkedReaderChunkSizes(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), maxChunkSize/16+1)
	chunk := func(b []byte) string { return fmt.Sprintf("%x\r\n%s\r\n", len(b), b) }
	const end = "0\r\n\r\n"
	for _, tc := range []struct {
		name string
		body string
		data []byte
		want string
	}{
		{"one chunk above 16 MiB", chunk(data) + end, data, ""},
		{"chunks of different sizes", chunk(data[:1]) + chunk(data[1:70000]) + chunk(data[70000:70016]) + end, data[:70016], ""},
		{"5 GiB chunk cut off", fmt.Sprintf("%x\r\nabc", 5<<30), []byte("abc"), "IncompleteBody"},
		{"cut off before the line break", "3\r\nabc", []byte("abc"), "IncompleteBody"},
		{"data longer than the chunk", "3\r\nabcd\r\n" + end, []byte("abcd"), "BadRequest"},
		{"chunk above the object size limit", fmt.Sprintf("%x\r\nabc\r\n", globalMaxObjectSize+1) + end, []byte("abc"), "BadRequest"},
		{"chunk size above 64 bits", "10000000000000003\r\nabc\r\n" + end, []byte("abc"), "BadRequest"},
	} {
		for source, wrap := range map[string]func(io.Reader) io.Reader{
			"plain":         func(r io.Reader) io.Reader { return r },
			"half reads":    iotest.HalfReader,
			"data with EOF": iotest.DataErrReader,
		} {
			t.Run(tc.name+"/"+source, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPut, "/", wrap(strings.NewReader(tc.body)))
				rd, code := newUnsignedV4ChunkedReader(req, true)
				if code != ErrNone {
					t.Fatal(code)
				}
				defer rd.Close()

				got, err := io.ReadAll(mustGetPutObjReader(t, rd, int64(len(tc.data)), getMD5Hash(tc.data), ""))
				if tc.want == "" {
					if err != nil || !bytes.Equal(got, tc.data) {
						t.Fatalf("read %d bytes, %v, want %d bytes", len(got), err, len(tc.data))
					}
				} else if err == nil || toAPIError(t.Context(), err).Code != tc.want {
					t.Fatalf("error = %v, want %s", err, tc.want)
				}
			})
		}
	}
}

func TestUnsignedTrailerUploadInOneChunk(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t:         t,
		endpoints: []string{"PutObjectPart", "PutObject"},
		objAPITest: func(obj ObjectLayer, backend, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
			data := bytes.Repeat([]byte("0123456789abcdef"), maxChunkSize/16+1)
			body := fmt.Sprintf("%x\r\n%s\r\n0\r\nx-amz-checksum-crc32:%s\r\n\r\n", len(data), data, crc32Base64(data))
			send := func(url string) string {
				req, err := newStreamingUnsignedTrailerRequest(http.MethodPut, url, data, UTCNow())
				if err != nil {
					t.Fatal(err)
				}
				req.Body, req.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
				if err := signRequestV4(req, cred.AccessKey, cred.SecretKey); err != nil {
					t.Fatal(err)
				}
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("%s %s: status %d, body %s", backend, url, rec.Code, rec.Body.String())
				}
				return canonicalizeETag(rec.Header()[xhttp.ETag][0])
			}

			send(getPutObjectURL("", bucket, "object"))
			upload, err := obj.NewMultipartUpload(t.Context(), bucket, "parts", ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			part := CompletePart{PartNumber: 1, ETag: send(getPutObjectPartURL("", bucket, "parts", upload.UploadID, "1"))}
			if _, err := obj.CompleteMultipartUpload(t.Context(), bucket, "parts", upload.UploadID, []CompletePart{part}, ObjectOptions{}); err != nil {
				t.Fatal(err)
			}
			for _, object := range []string{"object", "parts"} {
				rd, err := obj.GetObjectNInfo(t.Context(), bucket, object, nil, http.Header{}, ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(rd)
				rd.Close()
				if err != nil || !bytes.Equal(got, data) {
					t.Errorf("%s %s: read %d bytes, %v, want %d bytes", backend, object, len(got), err, len(data))
				}
			}
		},
	})
}

// Test read chunk line.
func TestReadChunkLine(t *testing.T) {
	type testCase struct {
		reader         *bufio.Reader
		expectedErr    error
		chunkSize      []byte
		chunkSignature []byte
	}
	// List of readers used.
	readers := []io.Reader{
		// Test - 1
		bytes.NewReader([]byte("1000;chunk-signature=111123333333333333334444211\r\n")),
		// Test - 2
		bytes.NewReader([]byte("1000;")),
		// Test - 3
		bytes.NewReader(fmt.Appendf(nil, "%4097d", 1)),
		// Test - 4
		bytes.NewReader([]byte("1000;chunk-signature=111123333333333333334444211\r\n")),
	}
	testCases := []testCase{
		// Test - 1 - small bufio reader.
		{
			bufio.NewReaderSize(readers[0], 16),
			errLineTooLong,
			nil,
			nil,
		},
		// Test - 2 - unexpected end of the reader.
		{
			bufio.NewReader(readers[1]),
			io.ErrUnexpectedEOF,
			nil,
			nil,
		},
		// Test - 3 - line too long bigger than 4k+1
		{
			bufio.NewReader(readers[2]),
			errLineTooLong,
			nil,
			nil,
		},
		// Test - 4 - parse the chunk reader properly.
		{
			bufio.NewReader(readers[3]),
			nil,
			[]byte("1000"),
			[]byte("111123333333333333334444211"),
		},
	}
	// Valid test cases for each chunk line.
	for i, tt := range testCases {
		chunkSize, chunkSignature, err := readChunkLine(tt.reader)
		if err != tt.expectedErr {
			t.Errorf("Test %d: Expected %s, got %s", i+1, tt.expectedErr, err)
		}
		if !bytes.Equal(chunkSize, tt.chunkSize) {
			t.Errorf("Test %d: Expected %s, got %s", i+1, string(tt.chunkSize), string(chunkSize))
		}
		if !bytes.Equal(chunkSignature, tt.chunkSignature) {
			t.Errorf("Test %d: Expected %s, got %s", i+1, string(tt.chunkSignature), string(chunkSignature))
		}
	}
}

// Test parsing s3 chunk extension.
func TestParseS3ChunkExtension(t *testing.T) {
	type testCase struct {
		buf       []byte
		chunkSize []byte
		chunkSign []byte
	}

	tests := []testCase{
		// Test - 1 valid case.
		{
			[]byte("10000;chunk-signature=ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648"),
			[]byte("10000"),
			[]byte("ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648"),
		},
		// Test - 2 no chunk extension, return same buffer.
		{
			[]byte("10000;"),
			[]byte("10000;"),
			nil,
		},
		// Test - 3 no chunk size, return error.
		{
			[]byte(";chunk-signature="),
			nil,
			nil,
		},
		// Test - 4 removes trailing slash.
		{
			[]byte("10000;chunk-signature=ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648    \t \n"),
			[]byte("10000"),
			[]byte("ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648"),
		},
	}
	// Validate chunk extension removal.
	for i, tt := range tests {
		// Extract chunk size and chunk signature after parsing a standard chunk-extension format.
		hexChunkSize, hexChunkSignature := parseS3ChunkExtension(tt.buf)
		if !bytes.Equal(hexChunkSize, tt.chunkSize) {
			t.Errorf("Test %d: Expected %s, got %s", i+1, string(tt.chunkSize), string(hexChunkSize))
		}
		if !bytes.Equal(hexChunkSignature, tt.chunkSign) {
			t.Errorf("Test %d: Expected %s, got %s", i+1, string(tt.chunkSign), string(hexChunkSignature))
		}
	}
}

// Test read CRLF characters on input reader.
func TestReadCRLF(t *testing.T) {
	type testCase struct {
		reader      io.Reader
		expectedErr error
	}
	tests := []testCase{
		// Test - 1 valid buffer with CRLF.
		{bytes.NewReader([]byte("\r\n")), nil},
		// Test - 2 invalid buffer with no CRLF.
		{bytes.NewReader([]byte("he")), errMalformedEncoding},
		// Test - 3 invalid buffer with more characters.
		{bytes.NewReader([]byte("he\r\n")), errMalformedEncoding},
		// Test - 4 smaller buffer than expected.
		{bytes.NewReader([]byte("h")), io.ErrUnexpectedEOF},
	}
	for i, tt := range tests {
		err := readCRLF(tt.reader)
		if err != tt.expectedErr {
			t.Errorf("Test %d: Expected %s, got %s this", i+1, tt.expectedErr, err)
		}
	}
}

// Tests parsing hex number into its uint64 decimal equivalent.
func TestParseHexUint(t *testing.T) {
	type testCase struct {
		in      string
		want    uint64
		wantErr string
	}
	tests := []testCase{
		{"x", 0, "invalid byte in chunk length"},
		{"0000000000000000", 0, ""},
		{"0000000000000001", 1, ""},
		{"ffffffffffffffff", 1<<64 - 1, ""},
		{"FFFFFFFFFFFFFFFF", 1<<64 - 1, ""},
		{"000000000000bogus", 0, "invalid byte in chunk length"},
		{"00000000000000000", 0, "http chunk length too large"}, // could accept if we wanted
		{"10000000000000000", 0, "http chunk length too large"},
		{"00000000000000001", 0, "http chunk length too large"}, // could accept if we wanted
	}
	for i := uint64(0); i <= 1234; i++ {
		tests = append(tests, testCase{in: fmt.Sprintf("%x", i), want: i})
	}
	for _, tt := range tests {
		got, err := parseHexUint([]byte(tt.in))
		if tt.wantErr != "" {
			if err != nil && !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("parseHexUint(%q) = %v, %v; want error %q", tt.in, got, err, tt.wantErr)
			}
		} else {
			if err != nil || got != tt.want {
				t.Errorf("parseHexUint(%q) = %v, %v; want %v", tt.in, got, err, tt.want)
			}
		}
	}
}
