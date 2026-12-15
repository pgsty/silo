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
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"slices"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/minio/madmin-go/v3"
	xsftp "github.com/pgsty/silo-pkg/v3/sftp"
	"golang.org/x/crypto/ssh"
)

type MockConnMeta struct {
	username string
}

func (m *MockConnMeta) User() string {
	return m.username
}

func (m *MockConnMeta) SessionID() []byte {
	return []byte{}
}

func (m *MockConnMeta) ClientVersion() []byte {
	return []byte{}
}

func (m *MockConnMeta) ServerVersion() []byte {
	return []byte{}
}

func (m *MockConnMeta) RemoteAddr() net.Addr {
	return nil
}

func (m *MockConnMeta) LocalAddr() net.Addr {
	return nil
}

func newSSHConnMock(username string) ssh.ConnMetadata {
	return &MockConnMeta{username: username}
}

func TestSFTPCertificatePermissions(t *testing.T) {
	ctx, sys, _ := prepareIAMRevisionFixture(t)
	account, _, err := sys.NewServiceAccount(ctx, "sftp-parent", nil, newServiceAccountOpts{})
	mustIAM(t, err)
	conn := newSSHConnMock(account.AccessKey)

	newSigner := func() ssh.Signer {
		t.Helper()
		_, key, err := ed25519.GenerateKey(rand.Reader)
		mustIAM(t, err)
		signer, err := ssh.NewSignerFromKey(key)
		mustIAM(t, err)
		return signer
	}
	ca := newSigner()
	userKey := newSigner().PublicKey()
	previousCA := globalSFTPTrustedCAPubkey
	globalSFTPTrustedCAPubkey = ca.PublicKey()
	t.Cleanup(func() { globalSFTPTrustedCAPubkey = previousCA })

	credentials := map[string]string{"AccessKey": account.AccessKey, "SecretKey": account.SecretKey}
	t.Run("password", func(t *testing.T) {
		perms, err := sshPasswordAuth(conn, []byte(account.SecretKey))
		mustIAM(t, err)
		if !maps.Equal(perms.CriticalOptions, credentials) {
			t.Fatal("password login should return only account credentials")
		}
	})

	for _, tc := range []struct {
		name    string
		options map[string]string
		wantErr bool
	}{
		{"unrestricted", nil, false},
		{"address list", map[string]string{"source-address": "192.0.2.0/24,2001:db8::/32"}, false},
		{"empty address list", map[string]string{"source-address": ""}, false},
		{"unsupported option", map[string]string{"force-command": "example"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := &ssh.Certificate{
				Key:             userKey,
				CertType:        ssh.UserCert,
				ValidPrincipals: []string{conn.User()},
				ValidBefore:     ssh.CertTimeInfinity,
				Permissions: ssh.Permissions{
					CriticalOptions: maps.Clone(tc.options),
					Extensions:      map[string]string{"permit-pty": ""},
				},
			}
			mustIAM(t, cert.SignCert(rand.Reader, ca))
			perms, err := sshPubKeyAuth(conn, cert)
			if tc.wantErr {
				if !errors.Is(err, errAuthentication) || perms != nil {
					t.Fatalf("expected authentication failure without permissions, got %v", err)
				}
				return
			}
			mustIAM(t, err)
			verified, err := sshVerifiedPubKeyAuth(conn, cert, perms, userKey.Type())
			mustIAM(t, err)
			if verified != perms {
				t.Fatal("verification replaced the certificate permissions")
			}
			want := maps.Clone(credentials)
			maps.Copy(want, tc.options)
			if !maps.Equal(perms.CriticalOptions, want) || len(perms.Extensions) != 0 {
				t.Fatal("expected only account credentials and the certificate's source-address option")
			}
			if !maps.Equal(cert.CriticalOptions, tc.options) {
				t.Fatal("authentication modified the certificate's critical options")
			}
		})
	}
}

func TestSFTPLDAPKeyLogin(t *testing.T) {
	ctx, sys, _ := prepareIAMRevisionFixture(t)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	mustIAM(t, err)
	key, err := ssh.NewPublicKey(pub)
	mustIAM(t, err)
	dir := &ftpTestDirectory{
		username: "reader",
		dn:       "uid=reader,dc=example,dc=org",
		groups:   []string{"cn=readers,dc=example,dc=org"},
		attributes: map[string][]string{
			"sshPublicKey": {string(ssh.MarshalAuthorizedKey(key))},
			"cn":           {"Reader"},
		},
	}
	conn := newSSHConnMock("READER")
	directory := ftpLoginDirectory{dir, conn.RemoteAddr}
	if perms, err := processLDAPAuthentication(key, nil, conn.User(), directory); !errors.Is(err, errSFTPUserHasNoPolicies) || perms != nil {
		t.Fatal("a directory key login requires a policy")
	}
	_, err = sys.PolicyDBSet(ctx, dir.dn, "readonly", stsUser, false)
	mustIAM(t, err)

	pending, err := processLDAPAuthentication(key, nil, conn.User(), directory)
	mustIAM(t, err)
	accounts, err := sys.ListSTSAccounts(ctx, dir.dn)
	mustIAM(t, err)
	if pending == nil || len(pending.CriticalOptions) != 0 || len(pending.Extensions) != 0 || len(accounts) != 0 {
		t.Fatal("key acceptance must not return or store credentials")
	}

	perms, err := sshVerifiedPubKeyAuth(conn, key, pending, key.Type())
	mustIAM(t, err)
	if perms == nil || len(perms.ExtraData) != 0 {
		t.Fatal("expected final permissions without pending login data")
	}
	opts := perms.CriticalOptions
	accounts, err = sys.ListSTSAccounts(ctx, dir.dn)
	mustIAM(t, err)
	if len(accounts) != 1 || accounts[0].AccessKey != opts["AccessKey"] {
		t.Fatal("verification should create one temporary account for the directory user")
	}
	ui, ok := sys.store.GetUser(opts["AccessKey"])
	cred := ui.Credentials
	if !ok || !cred.IsTemp() || cred.SecretKey != opts["SecretKey"] || cred.SessionToken != opts["SessionToken"] {
		t.Fatal("permissions must match the stored temporary credentials")
	}
	if cred.Claims[ldapUserN] != dir.username || cred.Claims[ldapUser] != dir.dn ||
		cred.Claims[ldapAttribPrefix+"cn"] != "Reader" || !slices.Equal(cred.Groups, dir.groups) {
		t.Fatal("verification must preserve the directory identity, attributes and groups")
	}
}

func TestSFTPAuthentication(t *testing.T) {
	for i, testCase := range iamTestSuites {
		t.Run(
			fmt.Sprintf("Test: %d, ServerType: %s", i+1, testCase.ServerTypeDescription),
			func(t *testing.T) {
				c := &check{t, testCase.serverType}
				suite := testCase

				suite.SetUpSuite(c)
				defer suite.TearDownSuite(c)

				suite.SFTPServiceAccountLogin(c)
				suite.SFTPInvalidServiceAccountPassword(c)

				// LDAP tests
				ldapServer := os.Getenv(EnvTestLDAPServer)
				if ldapServer == "" {
					c.Skipf("Skipping LDAP test as no LDAP server is provided via %s", EnvTestLDAPServer)
				}

				suite.SetUpLDAP(c, ldapServer)

				suite.SFTPFailedAuthDueToMissingPolicy(c)
				suite.SFTPFailedAuthDueToInvalidUser(c)
				suite.SFTPFailedForcedServiceAccountAuthOnLDAPUser(c)
				suite.SFTPFailedAuthDueToInvalidPassword(c)

				suite.SFTPValidLDAPLoginWithPassword(c)

				suite.SFTPPublicKeyAuthentication(c)
				suite.SFTPFailedPublicKeyAuthenticationInvalidKey(c)
				suite.SFTPPublicKeyAuthNoPubKey(c)
			},
		)
	}
}

func (s *TestSuiteIAM) SFTPFailedPublicKeyAuthenticationInvalidKey(c *check) {
	keyBytes, err := os.ReadFile("./testdata/invalid_test_key.pub")
	if err != nil {
		c.Fatalf("could not read test key file: %s", err)
	}

	testKey, _, _, _, err := ssh.ParseAuthorizedKey(keyBytes)
	if err != nil {
		c.Fatalf("could not parse test key file: %s", err)
	}

	newSSHCon := newSSHConnMock("dillon=ldap")
	_, err = sshPubKeyAuth(newSSHCon, testKey)
	if err == nil || !errors.Is(err, errAuthentication) {
		c.Fatalf("expected err(%s) but got (%s)", errAuthentication, err)
	}

	newSSHCon = newSSHConnMock("dillon")
	_, err = sshPubKeyAuth(newSSHCon, testKey)
	if err == nil || !errors.Is(err, errNoSuchUser) {
		c.Fatalf("expected err(%s) but got (%s)", errNoSuchUser, err)
	}
}

func (s *TestSuiteIAM) SFTPPublicKeyAuthentication(c *check) {
	keyBytes, err := os.ReadFile("./testdata/dillon_test_key.pub")
	if err != nil {
		c.Fatalf("could not read test key file: %s", err)
	}

	testKey, _, _, _, err := ssh.ParseAuthorizedKey(keyBytes)
	if err != nil {
		c.Fatalf("could not parse test key file: %s", err)
	}

	for _, username := range []string{"dillon=ldap", "dillon"} {
		conn := newSSHConnMock(username)
		pending, err := sshPubKeyAuth(conn, testKey)
		if err != nil || pending == nil || len(pending.CriticalOptions) != 0 {
			c.Fatalf("expected a pending directory login for %s, got error %v", username, err)
		}
		perms, err := sshVerifiedPubKeyAuth(conn, testKey, pending, testKey.Type())
		if err != nil || perms == nil || perms.CriticalOptions["SessionToken"] == "" {
			c.Fatalf("expected temporary credentials for %s, got error %v", username, err)
		}
	}
}

// A user without an sshpubkey attribute in LDAP (here: fahim) should not be
// able to authenticate.
func (s *TestSuiteIAM) SFTPPublicKeyAuthNoPubKey(c *check) {
	keyBytes, err := os.ReadFile("./testdata/dillon_test_key.pub")
	if err != nil {
		c.Fatalf("could not read test key file: %s", err)
	}

	testKey, _, _, _, err := ssh.ParseAuthorizedKey(keyBytes)
	if err != nil {
		c.Fatalf("could not parse test key file: %s", err)
	}

	newSSHCon := newSSHConnMock("fahim=ldap")
	_, err = sshPubKeyAuth(newSSHCon, testKey)
	if err == nil {
		c.Fatalf("expected error but got none")
	}

	newSSHCon = newSSHConnMock("fahim")
	_, err = sshPubKeyAuth(newSSHCon, testKey)
	if err == nil {
		c.Fatalf("expected error but got none")
	}
}

func (s *TestSuiteIAM) SFTPFailedAuthDueToMissingPolicy(c *check) {
	newSSHCon := newSSHConnMock("dillon=ldap")
	_, err := sshPasswordAuth(newSSHCon, []byte("dillon"))
	if err == nil || !errors.Is(err, errSFTPUserHasNoPolicies) {
		c.Fatalf("expected err(%s) but got (%s)", errSFTPUserHasNoPolicies, err)
	}

	newSSHCon = newSSHConnMock("dillon")
	_, err = sshPasswordAuth(newSSHCon, []byte("dillon"))
	if err == nil || !errors.Is(err, errNoSuchUser) {
		c.Fatalf("expected err(%s) but got (%s)", errNoSuchUser, err)
	}
}

func (s *TestSuiteIAM) SFTPFailedAuthDueToInvalidUser(c *check) {
	newSSHCon := newSSHConnMock("dillon_error")
	_, err := sshPasswordAuth(newSSHCon, []byte("dillon_error"))
	if err == nil || !errors.Is(err, errNoSuchUser) {
		c.Fatalf("expected err(%s) but got (%s)", errNoSuchUser, err)
	}
}

func (s *TestSuiteIAM) SFTPFailedForcedServiceAccountAuthOnLDAPUser(c *check) {
	newSSHCon := newSSHConnMock("dillon=svc")
	_, err := sshPasswordAuth(newSSHCon, []byte("dillon"))
	if err == nil || !errors.Is(err, errNoSuchUser) {
		c.Fatalf("expected err(%s) but got (%s)", errNoSuchUser, err)
	}
}

func (s *TestSuiteIAM) SFTPFailedAuthDueToInvalidPassword(c *check) {
	newSSHCon := newSSHConnMock("dillon")
	_, err := sshPasswordAuth(newSSHCon, []byte("dillon_error"))
	if err == nil || !errors.Is(err, errNoSuchUser) {
		c.Fatalf("expected err(%s) but got (%s)", errNoSuchUser, err)
	}
}

func (s *TestSuiteIAM) SFTPInvalidServiceAccountPassword(c *check) {
	ctx, cancel := context.WithTimeout(context.Background(), testDefaultTimeout)
	defer cancel()

	accessKey, secretKey := mustGenerateCredentials(c)
	err := s.adm.SetUser(ctx, accessKey, secretKey, madmin.AccountEnabled)
	if err != nil {
		c.Fatalf("Unable to set user: %v", err)
	}

	userReq := madmin.PolicyAssociationReq{
		Policies: []string{"readwrite"},
		User:     accessKey,
	}
	if _, err := s.adm.AttachPolicy(ctx, userReq); err != nil {
		c.Fatalf("Unable to attach policy: %v", err)
	}

	newSSHCon := newSSHConnMock(accessKey + "=svc")
	_, err = sshPasswordAuth(newSSHCon, []byte("invalid"))
	if err == nil || !errors.Is(err, errAuthentication) {
		c.Fatalf("expected err(%s) but got (%s)", errAuthentication, err)
	}

	newSSHCon = newSSHConnMock(accessKey)
	_, err = sshPasswordAuth(newSSHCon, []byte("invalid"))
	if err == nil || !errors.Is(err, errAuthentication) {
		c.Fatalf("expected err(%s) but got (%s)", errAuthentication, err)
	}
}

func (s *TestSuiteIAM) SFTPServiceAccountLogin(c *check) {
	ctx, cancel := context.WithTimeout(context.Background(), testDefaultTimeout)
	defer cancel()

	accessKey, secretKey := mustGenerateCredentials(c)
	err := s.adm.SetUser(ctx, accessKey, secretKey, madmin.AccountEnabled)
	if err != nil {
		c.Fatalf("Unable to set user: %v", err)
	}

	userReq := madmin.PolicyAssociationReq{
		Policies: []string{"readwrite"},
		User:     accessKey,
	}
	if _, err := s.adm.AttachPolicy(ctx, userReq); err != nil {
		c.Fatalf("Unable to attach policy: %v", err)
	}

	newSSHCon := newSSHConnMock(accessKey + "=svc")
	_, err = sshPasswordAuth(newSSHCon, []byte(secretKey))
	if err != nil {
		c.Fatalf("expected no error but got (%s)", err)
	}

	newSSHCon = newSSHConnMock(accessKey)
	_, err = sshPasswordAuth(newSSHCon, []byte(secretKey))
	if err != nil {
		c.Fatalf("expected no error but got (%s)", err)
	}
}

func (s *TestSuiteIAM) SFTPValidLDAPLoginWithPassword(c *check) {
	ctx, cancel := context.WithTimeout(context.Background(), testDefaultTimeout)
	defer cancel()

	// we need to do this so that the user has a policy before authentication.
	// ldap user accounts without policies are denied access in sftp.
	policy := "mypolicy"
	policyBytes := []byte(`{
 "Version": "2012-10-17",
 "Statement": [
  {
   "Effect": "Allow",
   "Action": [
    "s3:PutObject",
    "s3:GetObject",
    "s3:ListBucket"
   ],
   "Resource": [
    "arn:aws:s3:::BUCKET/*"
   ]
  }
 ]
}`)

	err := s.adm.AddCannedPolicy(ctx, policy, policyBytes)
	if err != nil {
		c.Fatalf("policy add error: %v", err)
	}

	{
		userDN := "uid=dillon,ou=people,ou=swengg,dc=min,dc=io"
		userReq := madmin.PolicyAssociationReq{
			Policies: []string{policy},
			User:     userDN,
		}
		if _, err := s.adm.AttachPolicyLDAP(ctx, userReq); err != nil {
			c.Fatalf("Unable to attach policy: %v", err)
		}

		newSSHCon := newSSHConnMock("dillon=ldap")
		_, err = sshPasswordAuth(newSSHCon, []byte("dillon"))
		if err != nil {
			c.Fatal("Password authentication failed for user (dillon):", err)
		}

		newSSHCon = newSSHConnMock("dillon")
		_, err = sshPasswordAuth(newSSHCon, []byte("dillon"))
		if err != nil {
			c.Fatal("Password authentication failed for user (dillon):", err)
		}
	}
	{
		userDN := "uid=fahim,ou=people,ou=swengg,dc=min,dc=io"
		userReq := madmin.PolicyAssociationReq{
			Policies: []string{policy},
			User:     userDN,
		}
		if _, err := s.adm.AttachPolicyLDAP(ctx, userReq); err != nil {
			c.Fatalf("Unable to attach policy: %v", err)
		}

		newSSHCon := newSSHConnMock("fahim=ldap")
		_, err = sshPasswordAuth(newSSHCon, []byte("fahim"))
		if err != nil {
			c.Fatal("Password authentication failed for user (fahim):", err)
		}

		newSSHCon = newSSHConnMock("fahim")
		_, err = sshPasswordAuth(newSSHCon, []byte("fahim"))
		if err != nil {
			c.Fatal("Password authentication failed for user (fahim):", err)
		}
	}
}

type sftpAcceptTestLogger struct {
	sftpLogger
	tag xsftp.LogType
	err error
}

func (l *sftpAcceptTestLogger) Error(tag xsftp.LogType, err error) {
	l.tag, l.err = tag, err
}

func TestSFTPAcceptRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log := new(sftpAcceptTestLogger)
		beforeHandle := sftpAcceptRetry(log)
		check := func(err error, wantDelay time.Duration) {
			t.Helper()
			log.err = nil
			start := time.Now()
			pass := beforeHandle(nil, err)
			if elapsed := time.Since(start); elapsed != wantDelay {
				t.Fatalf("delay for %v = %v, want %v", err, elapsed, wantDelay)
			}
			if wantDelay == 0 {
				if !pass || log.err != nil {
					t.Fatalf("expected %v to pass through, got pass=%v, log=%v", err, pass, log.err)
				}
				return
			}
			if pass || log.tag != xsftp.AcceptNetworkError || !errors.Is(log.err, err) {
				t.Fatalf("expected retry for %v, got pass=%v, log=%s %v", err, pass, log.tag, log.err)
			}
		}

		temporary := &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept", syscall.EMFILE)}
		for delay := 5 * time.Millisecond; delay < time.Second; delay *= 2 {
			check(temporary, delay)
		}
		check(temporary, time.Second)
		check(temporary, time.Second)

		check(nil, 0)
		check(fmt.Errorf("listener: %w", temporary), 5*time.Millisecond)
		check(&net.OpError{Op: "accept", Net: "tcp", Err: net.ErrClosed}, 0)
		check(temporary, 5*time.Millisecond)
		check(&net.OpError{Op: "accept", Net: "tcp", Err: syscall.EINVAL}, 0)
		check(errors.New("listener stopped"), 0)
	})
}
