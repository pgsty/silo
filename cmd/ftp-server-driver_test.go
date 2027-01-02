// Copyright (c) 2026 PGSTY
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7"
	idldap "github.com/minio/minio/internal/config/identity/ldap"
	xldap "github.com/pgsty/silo-pkg/v3/ldap"
	"github.com/pkg/sftp"
	ftp "goftp.io/server/v2"
	"golang.org/x/crypto/ssh"
)

func TestFTPTraceRedactsPassword(t *testing.T) {
	const password = "example-password"
	for _, test := range []struct {
		cmd, param, want string
		err              error
	}{
		{"PASS", password, "*REDACTED*", nil},
		{"pass", password, "*REDACTED*", errAuthentication},
		{"RETR", "/bucket/object", "/bucket/object", nil},
	} {
		t.Run(test.cmd, func(t *testing.T) {
			ctx := &ftp.Context{Sess: &ftp.Session{}, Cmd: test.cmd, Param: test.param}
			trace := ftpTrace(ctx, time.Now(), "source", "target", test.err, 0)
			if got := trace.Custom["param"]; got != test.want {
				t.Errorf("trace parameter = %q, want %q", got, test.want)
			}
			if ctx.Param != test.param {
				t.Error("tracing changed the command parameter")
			}
			data, err := json.Marshal(trace)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(data, []byte(password)) {
				t.Error("serialized trace contains the password")
			}
		})
	}
}

func TestFTPTraceRecordsErrors(t *testing.T) {
	traces := make(chan madmin.TraceInfo, 1)
	done := make(chan struct{})
	defer close(done)
	if err := globalTrace.Subscribe(madmin.TraceFTP, traces, done, nil); err != nil {
		t.Fatal(err)
	}

	ftpDrv := &ftpDriver{}
	ctx := &ftp.Context{Sess: &ftp.Session{}}
	sftpDrv := &sftpDriver{
		endpoint:    "127.0.0.1:9000",
		permissions: &ssh.Permissions{CriticalOptions: map[string]string{"AccessKey": "test-user", "SecretKey": "test-secret"}},
	}
	for _, test := range []struct {
		name string
		call func() error
	}{
		{"FTP download", func() error { _, _, err := ftpDrv.GetFile(ctx, "/", 0); return err }},
		{"FTP upload", func() error { _, err := ftpDrv.PutFile(ctx, "/", nil, -1); return err }},
		{"FTP delete", func() error { return ftpDrv.DeleteFile(ctx, "/") }},
		{"FTP rmdir", func() error { return ftpDrv.DeleteDir(ctx, "/") }},
		{"FTP mkdir", func() error { return ftpDrv.MakeDir(ctx, "/") }},
		{"SFTP download", func() error { _, err := sftpDrv.Fileread(sftp.NewRequest("Get", "/bucket/object")); return err }},
		{"SFTP rename", func() error { return sftpDrv.Filecmd(sftp.NewRequest("Rename", "/bucket/object")) }},
		{"SFTP rmdir", func() error { return sftpDrv.Filecmd(sftp.NewRequest("Rmdir", "/")) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := test.call()
			if err == nil || err.Error() == "" {
				t.Fatalf("unexpected request error: %v", err)
			}
			select {
			case trace := <-traces:
				if trace.Error != err.Error() {
					t.Errorf("trace error = %q, want %q", trace.Error, err)
				}
			default:
				t.Fatal("request was not traced")
			}
		})
	}
}

func TestFTPDrainRemoveErrors(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		results := make(chan minio.RemoveObjectError)
		close(results)
		if err := drainFTPRemoveErrors(results, func() {
			t.Error("unexpected listing cancellation")
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("multiple errors", func(t *testing.T) {
		first := errors.New("first removal failed")
		results := make(chan minio.RemoveObjectError, 3)
		results <- minio.RemoveObjectError{}
		results <- minio.RemoveObjectError{Err: first}
		results <- minio.RemoveObjectError{Err: errors.New("second removal failed")}
		close(results)

		cancels := 0
		err := drainFTPRemoveErrors(results, func() {
			cancels++
			if len(results) != 1 {
				t.Error("listing should stop at the first error")
			}
		})
		if err != first {
			t.Errorf("got %v, want %v", err, first)
		}
		if cancels != 1 {
			t.Errorf("canceled listing %d times, want once", cancels)
		}
		if n := len(results); n != 0 {
			t.Errorf("%d unread results", n)
		}
	})
}

func TestFTPObjectsToRemove(t *testing.T) {
	listing := []minio.ObjectInfo{
		{Key: "dir/one"},
		{Key: "dir/sub/two"},
		{Err: io.ErrUnexpectedEOF},
		{Key: "dir/three"},
	}
	var keys []string
	for obj := range ftpObjectsToRemove(t.Context(), slices.Values(listing)) {
		keys = append(keys, obj.Key)
	}
	if !slices.Equal(keys, []string{"dir/one", "dir/sub/two"}) {
		t.Errorf("expected only objects listed before the error, got %q", keys)
	}
}

func TestFTPRemovalCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		listing := []minio.ObjectInfo{{Key: "first"}, {Key: "pending"}}
		objects := ftpObjectsToRemove(ctx, slices.Values(listing))
		if obj, ok := <-objects; !ok || obj.Key != "first" {
			t.Fatalf("expected first object, got %q (open=%v)", obj.Key, ok)
		}
		synctest.Wait() // The next send is blocked until removal accepts more objects.

		first := errors.New("first removal failed")
		results := make(chan minio.RemoveObjectError)
		go func() {
			defer close(results)
			results <- minio.RemoveObjectError{Err: first}
			<-ctx.Done()
			results <- minio.RemoveObjectError{Err: errors.New("another removal failed")}
		}()
		if err := drainFTPRemoveErrors(results, cancel); err != first {
			t.Errorf("got %v, want %v", err, first)
		}
		synctest.Wait()
		if obj, ok := <-objects; ok {
			t.Errorf("forwarded %q after listing was canceled", obj.Key)
		}
	})
}

type ftpTestDirectory struct {
	username   string
	dn         string
	attributes map[string][]string
	groups     []string
	binds      int
	bindErr    error
}

func (d *ftpTestDirectory) from(addr net.Addr) ftpLoginDirectory {
	return ftpLoginDirectory{d, func() net.Addr { return addr }}
}

func (d *ftpTestDirectory) Enabled() bool { return true }

func (d *ftpTestDirectory) Bind(username, password string) (*idldap.User, []string, error) {
	d.binds++
	if d.bindErr != nil {
		return nil, nil, d.bindErr
	}
	if password != "directory-password" {
		return nil, nil, errAuthentication
	}
	return d.LookupUserDN(username)
}

func (d *ftpTestDirectory) LookupUserDN(username string) (*idldap.User, []string, error) {
	if !strings.EqualFold(username, d.username) {
		return nil, nil, errNoSuchUser
	}
	return &idldap.User{
		DNSearchResult: xldap.DNSearchResult{NormDN: d.dn, ActualDN: d.dn, Attributes: d.attributes},
		Username:       d.username,
	}, d.groups, nil
}

func (d *ftpTestDirectory) GetExpiryDuration(string) (time.Duration, error) {
	return time.Hour, nil
}

func TestFTPLDAPLoginLimit(t *testing.T) {
	ctx, sys, _ := prepareIAMRevisionFixture(t)
	dir := &ftpTestDirectory{username: "reader", dn: "uid=reader,dc=example,dc=org"}
	_, err := sys.PolicyDBSet(ctx, dir.dn, "readonly", stsUser, false)
	mustIAM(t, err)

	sess := &ftp.Session{Data: make(map[string]any)}
	ftpPeer := dir.from(&net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1200})
	sftpPeer := dir.from(&net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1300})
	req := &http.Request{RemoteAddr: "192.0.2.1:1400"}
	const password = "directory-password"

	withGlobalSTSLDAPLoginRateLimiterForTest(newSTSLDAPLoginRateLimiter(time.Hour, 1, time.Hour), func() {
		held := reserveSTSLDAPLogin(req)
		if held == nil {
			t.Fatal("expected an initial STS reservation")
		}
		if ok, err := checkFTPPasswd(sess, dir.username, password, ftpPeer); ok || !errors.Is(err, errLDAPLoginThrottled) || dir.binds != 0 {
			t.Fatalf("FTP must respect an outstanding STS reservation, got ok=%t err=%v binds=%d", ok, err, dir.binds)
		}
		held.Cancel()

		if ok, err := checkFTPPasswd(sess, dir.username, password, ftpPeer); !ok || err != nil {
			t.Fatalf("FTP login failed after cancellation: %v", err)
		}
		login := sess.Data[ftpSessionLogin]
		dir.bindErr = io.ErrUnexpectedEOF
		if ok, err := checkFTPPasswd(sess, dir.username, password, ftpPeer); ok || !errors.Is(err, dir.bindErr) {
			t.Fatalf("expected a directory error after successful login, got ok=%t err=%v", ok, err)
		}

		dir.bindErr = matchingAuthError{}
		if perms, err := processLDAPAuthentication(nil, []byte(password), dir.username, sftpPeer); perms != nil || !idldap.IsAuthError(err) {
			t.Fatalf("expected an SFTP bind after a directory error, got %v", err)
		}
		dir.bindErr = nil
		if reserveSTSLDAPLogin(req) != nil {
			t.Fatal("STS must count the SFTP authentication failure")
		}
		before := dir.binds
		if ok, err := checkFTPPasswd(sess, dir.username, password, ftpPeer); ok || !errors.Is(err, errLDAPLoginThrottled) {
			t.Fatalf("expected FTP throttling, got ok=%t err=%v", ok, err)
		}
		if perms, err := processLDAPAuthentication(nil, []byte(password), dir.username, sftpPeer); perms != nil || !errors.Is(err, errLDAPLoginThrottled) {
			t.Fatalf("expected SFTP throttling, got %v", err)
		}
		if dir.binds != before || sess.Data[ftpSessionLogin] != login {
			t.Fatal("throttled logins must leave the directory and current FTP login untouched")
		}

		other := dir.from(&net.TCPAddr{IP: net.ParseIP("192.0.2.2"), Port: 1200})
		if ok, err := checkFTPPasswd(sess, dir.username, password, other); !ok || err != nil {
			t.Fatalf("independent peer login failed: %v", err)
		}
	})
}

func TestFTPPasswordIdentities(t *testing.T) {
	ctx, sys, _ := prepareIAMRevisionFixture(t)
	sa, _, err := sys.NewServiceAccount(ctx, "ftp-parent", nil, newServiceAccountOpts{
		accessKey: "READER", secretKey: "service-password",
	})
	mustIAM(t, err)
	dir := &ftpTestDirectory{username: "reader", dn: "uid=reader,dc=example,dc=org"}
	directory := dir.from(nil)
	_, err = sys.PolicyDBSet(ctx, dir.dn, "readonly", stsUser, false)
	mustIAM(t, err)

	checkDirectoryUser := func(t *testing.T, key, token string) {
		t.Helper()
		u, ok := sys.store.GetUser(key)
		if !ok || !u.Credentials.IsTemp() || u.Credentials.ParentUser != dir.dn || token == "" || token != u.Credentials.SessionToken {
			t.Fatal("expected temporary credentials for the directory user")
		}
		if got := u.Credentials.Claims[ldapUserN]; got != dir.username {
			t.Fatalf("directory username = %v, want %q", got, dir.username)
		}
	}

	t.Run("FTP", func(t *testing.T) {
		sess := &ftp.Session{Data: make(map[string]any)}
		login := func(password string) ftpLogin {
			t.Helper()
			ok, err := checkFTPPasswd(sess, sa.AccessKey, password, directory)
			if err != nil || !ok {
				t.Fatalf("login failed: %v", err)
			}
			got, ok := sess.Data[ftpSessionLogin].(ftpLogin)
			if !ok || got.username != sa.AccessKey {
				t.Fatal("missing FTP login")
			}
			return got
		}

		ldapLogin := login("directory-password")
		creds, err := ldapLogin.credentials(dir)
		mustIAM(t, err)
		value, err := creds.GetWithContext(nil)
		mustIAM(t, err)
		checkDirectoryUser(t, value.AccessKeyID, value.SessionToken)

		if ok, err := checkFTPPasswd(sess, sa.AccessKey, "incorrect", directory); ok || err != nil || sess.Data[ftpSessionLogin] != ldapLogin {
			t.Fatal("failed password check changed the active FTP login")
		}
		before := dir.binds
		serviceLogin := login(sa.SecretKey)
		creds, err = serviceLogin.credentials(dir)
		mustIAM(t, err)
		value, err = creds.GetWithContext(nil)
		mustIAM(t, err)
		if dir.binds != before || value.AccessKeyID != sa.AccessKey || value.SessionToken != "" {
			t.Fatal("service account login must use its own access key without a bind")
		}
	})

	t.Run("SFTP", func(t *testing.T) {
		before := dir.binds
		perms, err := processLDAPAuthentication(nil, []byte(sa.SecretKey), sa.AccessKey, directory)
		mustIAM(t, err)
		if dir.binds != before || perms.CriticalOptions["AccessKey"] != sa.AccessKey || perms.CriticalOptions["SessionToken"] != "" {
			t.Fatal("expected service account permissions without a bind")
		}
		perms, err = processLDAPAuthentication(nil, []byte("directory-password"), sa.AccessKey, directory)
		mustIAM(t, err)
		checkDirectoryUser(t, perms.CriticalOptions["AccessKey"], perms.CriticalOptions["SessionToken"])
		if perms, err = processLDAPAuthentication(nil, []byte("incorrect"), sa.AccessKey, directory); err == nil || perms != nil {
			t.Fatal("invalid password returned permissions")
		}
	})
}

func TestFTPLoginConstraints(t *testing.T) {
	ctx, sys, _ := prepareIAMRevisionFixture(t)
	dir := &ftpTestDirectory{username: "reader", dn: "uid=reader,dc=example,dc=org"}
	directory := dir.from(nil)
	sess := &ftp.Session{Data: make(map[string]any)}
	if ok, err := checkFTPPasswd(sess, dir.username, "directory-password", directory); err != nil || ok || sess.Data[ftpSessionLogin] != nil {
		t.Fatal("directory login requires a policy")
	}
	if perms, err := processLDAPAuthentication(nil, []byte("directory-password"), dir.username, directory); !errors.Is(err, errSFTPUserHasNoPolicies) || perms != nil {
		t.Fatal("SFTP directory login requires a policy")
	}

	_, err := sys.PolicyDBSet(ctx, dir.dn, "readonly", stsUser, false)
	mustIAM(t, err)
	ok, err := checkFTPPasswd(sess, dir.username, "directory-password", directory)
	if err != nil || !ok {
		t.Fatalf("directory login failed: %v", err)
	}
	login, ok := sess.Data[ftpSessionLogin].(ftpLogin)
	if !ok || login.ldapDN != dir.dn {
		t.Fatal("expected the authenticated directory identity")
	}
	dir.dn = "uid=other,dc=example,dc=org"
	_, err = sys.PolicyDBSet(ctx, dir.dn, "readonly", stsUser, false)
	mustIAM(t, err)
	if _, err = login.credentials(dir); !errors.Is(err, errAuthentication) {
		t.Fatal("a change of directory identity must require a new login")
	}
	dir.dn = login.ldapDN
	_, err = sys.PolicyDBSet(ctx, dir.dn, "", stsUser, false)
	mustIAM(t, err)
	if _, err = login.credentials(dir); !errors.Is(err, errAuthentication) {
		t.Fatal("FTP must recheck current directory policies")
	}
}

func TestFTPAccessKeyLogin(t *testing.T) {
	ctx, sys, _ := prepareIAMRevisionFixture(t)
	sa, _, err := sys.NewServiceAccount(ctx, "ftp-parent", nil, newServiceAccountOpts{})
	mustIAM(t, err)
	driver := &ftpDriver{}
	c := &ftp.Context{Sess: &ftp.Session{Data: make(map[string]any)}}
	if _, err := driver.getMinIOClient(c); !errors.Is(err, errAuthentication) {
		t.Fatal("client creation requires a successful login")
	}
	if ok, err := driver.CheckPasswd(c, sa.AccessKey, sa.SecretKey); err != nil || !ok {
		t.Fatalf("access key login failed: %v", err)
	}
	login, ok := c.Sess.Data[ftpSessionLogin].(ftpLogin)
	if !ok || login.username != sa.AccessKey || login.ldapDN != "" {
		t.Fatal("expected an access key login with LDAP disabled")
	}
	mustIAM(t, sys.DeleteServiceAccount(ctx, sa.AccessKey, false))
	dir := &ftpTestDirectory{username: sa.AccessKey, dn: "uid=reader,dc=example,dc=org"}
	if _, err := login.credentials(dir); !errors.Is(err, errNoSuchUser) {
		t.Fatal("an unavailable access key must not switch to a directory identity")
	}
}
