// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/auth"
	"github.com/minio/minio/internal/handlers"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func TestSFTPWriterAtQueuedWrite(t *testing.T) {
	pr, pw := io.Pipe()
	w := &writerAt{r: pr, w: pw, wg: &sync.WaitGroup{}, buffer: make(map[int64][]byte)}
	var got bytes.Buffer
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		defer pr.Close()
		_, w.uploadErr = io.Copy(&got, pr)
	}()
	defer pw.Close()
	for _, part := range []struct {
		offset int64
		data   string
	}{{4, "efg"}, {1, "bcd"}, {0, "a"}} {
		n, err := w.WriteAt([]byte(part.data), part.offset)
		if err != nil || n != len(part.data) {
			t.Fatalf("write at %d: n=%d, err=%v", part.offset, n, err)
		}
	}
	if err := w.Close(); err != nil || got.String() != "abcdefg" {
		t.Fatalf("received %q, close: %v", got.String(), err)
	}
}

func TestSFTPWriterAtPipeFailure(t *testing.T) {
	for _, tc := range []struct {
		name   string
		queued bool
	}{
		{"direct", false},
		{"queued", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pr, pw := io.Pipe()
			w := &writerAt{r: pr, w: pw, wg: &sync.WaitGroup{}, buffer: make(map[int64][]byte)}
			defer w.Close()
			defer pr.Close()
			if tc.queued {
				if n, err := w.WriteAt([]byte("cd"), 2); n != 2 || err != nil {
					t.Fatalf("queue: n=%d, err=%v", n, err)
				}
			}
			// Stop reading midway through the direct write or the queued segment.
			want := 1
			if tc.queued {
				want = 3
			}
			go func() {
				_, _ = io.ReadFull(pr, make([]byte, want))
				_ = pr.CloseWithError(io.ErrUnexpectedEOF)
			}()
			n, err := w.WriteAt([]byte("ab"), 0)
			if n != min(want, 2) || !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("write: n=%d, err=%v", n, err)
			}
		})
	}
}

// Exercise the SDK signature and the shared FTP/SFTP transport over HTTP.
func TestSFTPClientSourceIP(t *testing.T) {
	t.Cleanup(func() {
		if err := handlers.ConfigureSourceIPTrust(); err != nil {
			t.Errorf("restore proxy settings: %v", err)
		}
	})
	t.Setenv(handlers.EnvTrustedProxies, handlers.TrustNoProxies)
	if err := handlers.ConfigureSourceIPTrust(); err != nil {
		t.Fatal(err)
	}

	const clientIP = "198.51.100.12"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-Forwarded-For"); got != clientIP {
			t.Errorf("X-Forwarded-For = %q, want %q", got, clientIP)
		}
		if got := getConditionValues(r, "", auth.Credentials{})["SourceIp"]; len(got) != 1 || got[0] != clientIP {
			t.Errorf("aws:SourceIp = %v, want %s", got, clientIP)
		}
		io.WriteString(w, "<ListAllMyBucketsResult><Buckets/></ListAllMyBucketsResult>")
	}))
	defer server.Close()

	previousTLS, previousTransport := globalIsTLS, globalRemoteFTPClientTransport
	globalIsTLS = false
	globalRemoteFTPClientTransport = server.Client().Transport.(*http.Transport)
	defer func() {
		globalIsTLS, globalRemoteFTPClientTransport = previousTLS, previousTransport
	}()
	driver := sftpDriver{
		endpoint: server.Listener.Addr().String(),
		remoteIP: clientIP,
		permissions: &ssh.Permissions{CriticalOptions: map[string]string{
			"AccessKey": "test-user", "SecretKey": "test-secret",
		}},
	}
	client, err := driver.getMinIOClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListBuckets(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// Exercise the production RequestServer driver against a real S3 backend.
// The library's filesystem Server and its ReadOnly option are a different path.
func TestSFTPRequestServerObjectOperations(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run(fmt.Sprintf("TLS=%t", secure), func(t *testing.T) {
			c := &check{t, "ErasureSD"}
			suite := newTestSuiteIAM(TestSuiteCommon{serverType: "ErasureSD", signer: signerV4, secure: secure}, false)
			suite.SetUpSuite(c)
			t.Cleanup(func() { suite.TearDownSuite(c) })
			previousTLS, previousTransport := globalIsTLS, globalRemoteFTPClientTransport
			globalIsTLS = secure
			globalRemoteFTPClientTransport = suite.TestSuiteCommon.client.Transport.(*http.Transport)
			t.Cleanup(func() {
				globalIsTLS, globalRemoteFTPClientTransport = previousTLS, previousTransport
			})

			ctx, cancel := context.WithTimeout(context.Background(), testDefaultTimeout)
			defer cancel()
			connect := func(policy string) *sftp.Client {
				t.Helper()
				accessKey, secretKey := mustGenerateCredentials(c)
				if err := suite.adm.SetUser(ctx, accessKey, secretKey, madmin.AccountEnabled); err != nil {
					t.Fatal(err)
				}
				if _, err := suite.adm.AttachPolicy(ctx, madmin.PolicyAssociationReq{Policies: []string{policy}, User: accessKey}); err != nil {
					t.Fatal(err)
				}
				perms, err := sshPasswordAuth(newSSHConnMock(accessKey), []byte(secretKey))
				if err != nil {
					t.Fatal(err)
				}
				return newSFTPRequestTestClient(t, perms)
			}
			client := connect("readwrite")
			bucket := "/" + getRandomBucketName()
			if err := client.Mkdir(bucket); err != nil {
				t.Fatal(err)
			}
			read := func(client *sftp.Client, name string) []byte {
				t.Helper()
				f, err := client.Open(name)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				data, err := io.ReadAll(f)
				if err != nil {
					t.Fatal(err)
				}
				return data
			}
			for _, size := range []int{0, 32767, 32768, 65537} {
				name := fmt.Sprintf("%s/中文-café-%d", bucket, size)
				data := bytes.Repeat([]byte{byte(size)}, size)
				f, err := client.Create(name)
				if err != nil {
					t.Fatal(err)
				}
				if n, err := f.ReadFrom(bytes.NewReader(data)); err != nil || n != int64(size) {
					f.Close()
					t.Fatalf("upload %s: n=%d, err=%v", name, n, err)
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
				if got := read(client, name); !bytes.Equal(got, data) {
					t.Fatalf("download %s: byte mismatch", name)
				}
				info, err := client.Stat(name)
				if err != nil || info.Size() != int64(size) {
					t.Fatalf("stat %s: info=%v, err=%v", name, info, err)
				}
			}
			entries, err := client.ReadDir(bucket)
			if err != nil || len(entries) != 4 {
				t.Fatalf("list: %d entries, err=%v", len(entries), err)
			}
			name := bucket + "/中文-café-65537"
			original := read(client, name)
			// Client.Remove retries Rmdir after a failed file deletion.
			// Give the first reader permission to list the directory.
			readonly := connect("consolereadonly")
			if !bytes.Equal(read(readonly, name), original) {
				t.Fatal("readonly download changed content")
			}
			if f, err := readonly.OpenFile(name, os.O_WRONLY|os.O_TRUNC); err == nil {
				_, writeErr := f.Write([]byte("forbidden"))
				closeErr := f.Close()
				// The backend may reject publication after all bytes were buffered.
				if writeErr == nil && closeErr == nil {
					t.Error("SFTP reported success for a rejected upload")
				}
			}
			if !bytes.Equal(read(client, name), original) {
				t.Fatal("readonly upload modified content")
			}
			if err := readonly.Remove(name); err == nil {
				t.Fatal("readonly delete succeeded")
			}
			if !bytes.Equal(read(client, name), original) {
				t.Fatal("denied operation modified content")
			}
			// Without ListBucket, both Stat and the Rmdir fallback must report listing errors.
			withoutList := connect("readonly")
			if info, err := withoutList.Stat(name); err != nil || info.IsDir() {
				t.Errorf("stat exact object without listing permission: info=%v, err=%v", info, err)
			}
			if _, err := withoutList.Stat(name + ".missing"); err == nil || errors.Is(err, os.ErrNotExist) {
				t.Errorf("stat without listing permission hid the listing error: %v", err)
			}
			if err := withoutList.Remove(name); err == nil {
				t.Fatal("readonly delete without listing permission reported success")
			}
			if !bytes.Equal(read(client, name), original) {
				t.Fatal("readonly user without listing permission deleted content")
			}
			for operation, err := range map[string]error{
				"hardlink": client.Link(name, bucket+"/hardlink"),
				"symlink":  client.Symlink(name, bucket+"/symlink"),
				"rename":   client.Rename(name, bucket+"/renamed"),
			} {
				if status, ok := err.(*sftp.StatusError); !ok || status.Code != uint32(sftp.ErrSSHFxOpUnsupported) {
					t.Fatalf("%s: expected unsupported operation, got %v", operation, err)
				}
			}
			for _, entry := range entries {
				if err := client.Remove(bucket + "/" + entry.Name()); err != nil {
					t.Fatal(err)
				}
			}
			dir := bucket + "/folder"
			if err := client.Mkdir(dir); err != nil {
				t.Fatal(err)
			}
			checkDir := func(name string, want int) {
				t.Helper()
				if info, err := client.Stat(name); err != nil || !info.IsDir() {
					t.Fatalf("stat directory %s: info=%v, err=%v", name, info, err)
				}
				if entries, err := client.ReadDir(name); err != nil || len(entries) != want {
					t.Fatalf("list %s: %d entries, want %d, err=%v", name, len(entries), want, err)
				}
			}
			checkDir(dir, 0) // Only the directory marker exists.
			upload := func(name string) {
				t.Helper()
				f, err := client.Create(name)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.Write([]byte(name)); err != nil {
					t.Fatal(err)
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
			}
			upload(dir + "/nested/sub/file")
			checkDir(dir+"/nested", 1) // Implicit directory, no marker.
			// The object "folder" can coexist with "folder/" and its children.
			siblings := []string{dir, dir + ".txt", dir + "-other/file"}
			for _, sibling := range siblings {
				upload(sibling)
			}
			if info, err := client.Stat(dir); err != nil || info.IsDir() || info.Size() != int64(len(dir)) {
				t.Fatalf("stat object with same-named directory: info=%v, err=%v", info, err)
			}
			if _, err := client.Stat(dir + "-oth"); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("stat partial prefix: got %v, want not found", err)
			}
			if err := readonly.RemoveDirectory(dir); err == nil {
				t.Fatal("readonly directory removal succeeded")
			}
			if err := client.RemoveDirectory(dir); err != nil {
				t.Fatal(err)
			}
			entries, err = client.ReadDir(bucket)
			if err != nil || len(entries) != len(siblings) {
				t.Fatalf("list after directory removal: %d entries, want %d, err=%v", len(entries), len(siblings), err)
			}
			if err := client.RemoveDirectory(dir); err == nil {
				t.Fatal("directory removal succeeded with only the same-named file left")
			}
			for _, sibling := range siblings {
				if got := read(client, sibling); string(got) != sibling {
					t.Fatalf("directory removal changed %s: %q", sibling, got)
				}
				if err := client.Remove(sibling); err != nil {
					t.Fatal(err)
				}
			}
			if err := client.RemoveDirectory(dir); err != nil {
				t.Fatalf("directory removal is not repeatable: %v", err)
			}
			entries, err = client.ReadDir(bucket)
			if err != nil || len(entries) != 0 {
				t.Fatalf("list after deletion: %d entries, err=%v", len(entries), err)
			}
			if _, err := client.Stat(name); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("stat deleted object: got %v, want not found", err)
			}
			// OpenSSH put appends the local basename only for directory targets.
			target := bucket + "/new.txt"
			dest := target
			if info, err := client.Stat(target); err == nil && info.IsDir() {
				dest += "/a.txt"
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("stat new target: info=%v, err=%v", info, err)
			}
			upload(dest)
			entries, err = client.ReadDir(bucket)
			if err != nil || len(entries) != 1 {
				t.Fatalf("list after upload to %s: %d entries, want 1, err=%v", dest, len(entries), err)
			}
			if entry := entries[0]; entry.IsDir() || entry.Name() != "new.txt" {
				t.Fatalf("upload to %s created %q (dir=%t), want file new.txt", dest, entry.Name(), entry.IsDir())
			}
			if got := read(client, target); string(got) != target {
				t.Fatalf("upload to %s: got %q", target, got)
			}
			if err := client.Remove(target); err != nil {
				t.Fatal(err)
			}
			if err := client.RemoveDirectory(bucket); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func newSFTPRequestTestClient(t *testing.T, perms *ssh.Permissions) *sftp.Client {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	deadline := time.Now().Add(time.Minute)
	serverConn.SetDeadline(deadline)
	clientConn.SetDeadline(deadline)
	server := sftp.NewRequestServer(serverConn, NewSFTPDriver(perms, "127.0.0.1"), sftp.WithRSAllocator())
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.Serve()
	}()
	t.Cleanup(func() {
		clientConn.Close()
		server.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("SFTP request server did not stop")
		}
	})
	client, err := sftp.NewClientPipe(clientConn, clientConn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}
