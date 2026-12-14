package ldap

import (
	"errors"
	"slices"
	"strings"
	"testing"

	xldap "github.com/pgsty/silo-pkg/v3/ldap"
)

func TestWrapAuthError(t *testing.T) {
	baseErr := errors.New("LDAP auth failed for DN uid=dillon,dc=min,dc=io")
	err := wrapAuthError(baseErr)

	if !IsAuthError(err) {
		t.Fatal("expected wrapped error to be recognized as auth failure")
	}
	if err.Error() != baseErr.Error() {
		t.Fatalf("expected error text %q, got %q", baseErr.Error(), err.Error())
	}
}

func TestWrapAuthErrorNil(t *testing.T) {
	if wrapAuthError(nil) != nil {
		t.Fatal("expected nil input to stay nil")
	}
}

func TestIsAuthErrorNegative(t *testing.T) {
	if IsAuthError(errors.New("ldap unavailable")) {
		t.Fatal("expected plain errors to not be classified as auth failures")
	}
}

func TestIsUserDNNotFoundError(t *testing.T) {
	if isUserDNNotFoundError(nil) {
		t.Fatal("expected nil error to not be detected as user-not-found")
	}
	if !isUserDNNotFoundError(errors.New("user DN not found for: dillon")) {
		t.Fatal("expected lowercase user-not-found error to be detected")
	}
	if !isUserDNNotFoundError(errors.New("User DN not found for: dillon")) {
		t.Fatal("expected legacy uppercase user-not-found error to be detected")
	}
	if isUserDNNotFoundError(errors.New("base DN (dc=min,dc=io) for user DN search does not exist")) {
		t.Fatal("expected infrastructure lookup error to not be detected as user-not-found")
	}
}

func TestDNLengthLimit(t *testing.T) {
	cfg := Config{LDAP: xldap.Config{
		Enabled:                  true,
		ServerAddr:               "ldap.example.org",
		LookupBindDN:             "cn=reader,dc=example",
		UserDNSearchBaseDistName: "ou=people,dc=example",
		UserDNSearchFilter:       "(uid=%s)",
		GroupSearchBaseDistName:  "ou=groups,dc=example",
		GroupSearchFilter:        "(member=%d)",
	}}
	if v := cfg.LDAP.ValidateOffline(); v.Result != xldap.ConfigOk {
		t.Fatal(v.Detail)
	}

	for _, tc := range []struct {
		name, base string
		matches    func(string) bool
	}{
		{"user", cfg.LDAP.UserDNSearchBaseDistName, cfg.IsLDAPUserDN},
		{"group", cfg.LDAP.GroupSearchBaseDistName, cfg.IsLDAPGroupDN},
	} {
		t.Run(tc.name, func(t *testing.T) {
			suffix := "," + tc.base
			value := strings.Repeat("a", maxDNLength-len("CN=")-len(suffix))
			for _, name := range []string{"Alice", value} {
				dn := "CN=" + name + suffix
				if !cfg.ParsesAsDN(dn) || !tc.matches(dn) {
					t.Fatalf("expected a matching DN of %d bytes", len(dn))
				}
				if cfg.QuickNormalizeDN(dn) != "cn="+name+suffix {
					t.Fatalf("expected normalization for a DN of %d bytes", len(dn))
				}
			}

			// One extra byte, with the same number of characters.
			longDN := "CN=é" + value[1:] + suffix
			if cfg.ParsesAsDN(longDN) || tc.matches(longDN) {
				t.Error("accepted a DN over the byte limit")
			}
			if cfg.QuickNormalizeDN(longDN) != longDN {
				t.Error("normalized a DN over the byte limit")
			}
		})
	}
}

func TestSetSTSTrustedProxies(t *testing.T) {
	var cfg Config
	if err := cfg.SetSTSTrustedProxies("192.0.2.10,198.51.100.0/24;2001:db8::/126"); err != nil {
		t.Fatalf("expected trusted proxies to parse, got %v", err)
	}

	tests := []struct {
		peerIP string
		want   bool
	}{
		{peerIP: "192.0.2.10", want: true},
		{peerIP: "198.51.100.23", want: true},
		{peerIP: "198.51.101.23", want: false},
		{peerIP: "2001:db8::2", want: true},
		{peerIP: "2001:db8::8", want: false},
	}

	for _, tt := range tests {
		if got := cfg.IsSTSTrustedProxy(tt.peerIP); got != tt.want {
			t.Fatalf("peer %q: expected %v, got %v", tt.peerIP, tt.want, got)
		}
	}
}

func TestSetSTSTrustedProxiesRejectsInvalidEntries(t *testing.T) {
	var cfg Config
	if err := cfg.SetSTSTrustedProxies("192.0.2.0/24,not-an-ip"); err == nil {
		t.Fatal("expected invalid trusted proxy list to fail")
	}
}

func TestSetSTSTrustedProxiesRejectsCatchAll(t *testing.T) {
	for _, value := range []string{"0.0.0.0/0", "::/0", "192.0.2.0/24,0.0.0.0/0"} {
		var cfg Config
		if err := cfg.SetSTSTrustedProxies(value); err == nil {
			t.Fatalf("expected catch-all trusted proxy %q to be rejected", value)
		}
	}
}

func TestDirectoryUsernameLocalValues(t *testing.T) {
	tests := []struct {
		name, filter, dn, login, want string
		attrs                         map[string][]string
	}{
		{
			name: "leaf DN", filter: "(&(objectClass=person)(uid=%s))",
			dn: "UID=ReAdEr,ou=people,dc=example", login: "reader", want: "ReAdEr",
		},
		{
			name: "multi-valued RDN", filter: "(cn=%s)",
			dn: `uid=12+CN=Smith\, Pat,dc=example`, login: "  smith,  pat ", want: "Smith, Pat",
		},
		{
			name: "fixed prefix and suffix", filter: "(&(objectClass=user)(|(uid=%s)(userPrincipalName=dev-%s@example.org)))",
			dn: "cn=Pat,dc=example", login: "pat", want: "Pat",
			attrs: map[string][]string{"uid": {"employee42"}, "userprincipalname": {"DEV-Pat@EXAMPLE.ORG"}},
		},
		{
			name: "stored attribute takes precedence", filter: "(uid=%s)",
			dn: "uid=Alice,dc=example", login: "ALICE", want: "alice",
			attrs: map[string][]string{"UID": {"alice"}},
		},
		{
			name: "alternatives with constraints", filter: "(|(&(objectClass=person)(uid=%s))(&(objectClass=service)(cn=%s)))",
			dn: "cn=Reports,dc=example", login: "reports", want: "Reports",
			attrs: map[string][]string{"uid": {"svc42"}, "cn": {"Reports"}},
		},
		{
			name: "independent constraints", filter: "(&(uid=%s)(|(objectClass=inetOrgPerson)(objectClass=posixAccount)))",
			dn: "uid=Alice,dc=example", login: "alice", want: "Alice",
		},
		{
			name: "optional equality ignored", filter: "(&(|(uid=%s)(objectClass=person))(mail=%s@example.org))",
			dn: "uid=pat,dc=example", login: "pat", want: "Pat",
			attrs: map[string][]string{"mail": {"Pat@example.org"}},
		},
		{
			name: "exact value preferred", filter: "(uid=%s)",
			dn: "cn=Reader,dc=example", login: "reader", want: "reader",
			attrs: map[string][]string{"uid": {"Reader", "reader"}},
		},
		{
			name: "directory matching rules", filter: "(uid=%s)",
			dn: "cn=Reader,dc=example", login: "Mu\u0308ller", want: "Müller",
			attrs: map[string][]string{"uid": {"Müller"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry := &xldap.DNSearchResult{ActualDN: tt.dn, Attributes: tt.attrs}
			cfg := Config{LDAP: xldap.Config{UserDNSearchFilter: tt.filter}}
			// No connection is needed for a known name and a disabled group search.
			user, groups, err := cfg.userWithGroups(nil, tt.login, entry)
			if err != nil || user == nil || user.Username != tt.want || user.ActualDN != tt.dn || len(groups) != 0 {
				t.Fatalf("got user %+v, groups %v, error %v, want username %q", user, groups, err, tt.want)
			}
		})
	}
}

func TestDirectoryUsernameLookup(t *testing.T) {
	entry := &xldap.DNSearchResult{
		ActualDN:   "cn=Pat,uid=people,dc=example",
		Attributes: map[string][]string{"displayName": {"Pat"}},
	}
	const filter = "(&(!(displayName=%s))(|(uid=%s)(UID=%s)(mail=%s@example.org)))"
	got, err := directoryUsername(filter, "pat", entry, func(attrs []string) (*xldap.DNSearchResult, error) {
		if !slices.Equal(attrs, []string{"uid", "mail"}) {
			t.Fatalf("unexpected lookup attributes %v", attrs)
		}
		return &xldap.DNSearchResult{Attributes: map[string][]string{
			"uid":  {"employee42"},
			"MAIL": {"other@example.org", "PaT@example.org"},
		}}, nil
	})
	if err != nil || got != "PaT" {
		t.Fatalf("got %q, %v, want PaT", got, err)
	}
	if len(entry.Attributes) != 1 || !slices.Equal(entry.Attributes["displayName"], []string{"Pat"}) {
		t.Fatalf("lookup changed claim attributes: %v", entry.Attributes)
	}
}

func TestDirectoryUsernameLookupAttributes(t *testing.T) {
	entry := &xldap.DNSearchResult{ActualDN: "uid=Alice,dc=example"}
	for _, tt := range []struct {
		name, filter string
		attrs        map[string][]string
		want         string
	}{
		{
			name: "stored value replaces RDN", filter: "(|(uid=%s)(mail=%s@example.org))",
			attrs: map[string][]string{"UID": {"alice"}, "mail": {"alice@example.org"}}, want: "alice",
		},
		{
			name: "RDN still available", filter: "(|(uid=%s)(mail=%s@example.org))",
			attrs: map[string][]string{"mail": {"office@example.org"}}, want: "Alice",
		},
		{
			name: "single alias", filter: "(userid=%s)",
			attrs: map[string][]string{"uid": {"alice"}}, want: "alice",
		},
		{
			name: "alias alongside exact attribute", filter: "(|(userid=%s)(mail=%s))",
			attrs: map[string][]string{"uid": {"alice"}, "MAIL": {"alice@example.org"}}, want: "alice",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, login := range []string{"ALICE", "Alice", "alice"} {
				got, err := directoryUsername(tt.filter, login, entry, func([]string) (*xldap.DNSearchResult, error) {
					return &xldap.DNSearchResult{Attributes: tt.attrs}, nil
				})
				if err != nil || got != tt.want {
					t.Fatalf("login %q: got %q, %v, want %q", login, got, err, tt.want)
				}
			}
		})
	}
}

func TestDirectoryUsernameAlternatives(t *testing.T) {
	const filter = "(|(uid=%s)(mail=%s@example.org))"
	entry := &xldap.DNSearchResult{
		ActualDN:   "cn=Pat,dc=example",
		Attributes: map[string][]string{"uid": {"Pat"}},
	}
	for _, tt := range []struct {
		name, login, mail, want string
	}{
		{"exact second attribute", "pat", "pat@example.org", "pat"},
		{"duplicate value", "pat", "Pat@example.org", "Pat"},
		{"conflicting spellings", "pat", "PAT@example.org", ""},
		{"unreadable alternative", "kim", "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := directoryUsername(filter, tt.login, entry, func(attrs []string) (*xldap.DNSearchResult, error) {
				if !slices.Equal(attrs, []string{"mail"}) {
					t.Fatalf("unexpected lookup attributes %v", attrs)
				}
				if tt.mail == "" {
					return &xldap.DNSearchResult{}, nil
				}
				return &xldap.DNSearchResult{Attributes: map[string][]string{"mail": {tt.mail}}}, nil
			})
			if got != tt.want || (err == nil) != (tt.want != "") || IsAuthError(err) != (tt.want == "") {
				t.Fatalf("got %q, %v, want %q", got, err, tt.want)
			}
		})
	}
}

func TestDirectoryUsernameConstraints(t *testing.T) {
	entry := &xldap.DNSearchResult{ActualDN: "cn=Reader,dc=example"}
	for _, filter := range []string{
		"(uid=%s", "(!(uid=%s))", "(uid=%s*)", "(uid~=%s)", "(uid=%s%s)", "(objectClass=*)",
		"(|(uid=%s)(mail=%s*))", "(|(uid=%s)(cn~=%s))", "(|(uid=%s)(!(other=%s)))",
		"(|(uid=%s)(objectClass=person))", "(|(uid=%s)(uid:caseExactMatch:=%s))",
	} {
		got, err := directoryUsername(filter, "reader", entry, nil)
		if err == nil || IsAuthError(err) || got != "" {
			t.Errorf("filter %q: got %q, %v, want configuration error", filter, got, err)
		}
	}

	got, err := directoryUsername("(uid=%s)", "reader", entry, func([]string) (*xldap.DNSearchResult, error) {
		return nil, nil
	})
	if got != "" || err == nil || IsAuthError(err) {
		t.Fatalf("missing directory entry: got %q, %v, want lookup error", got, err)
	}

	unavailable := errors.New("directory unavailable")
	for _, tt := range []struct {
		name    string
		values  []string
		err     error
		authErr bool
	}{
		{name: "lookup error", err: unavailable},
		{name: "unreadable attribute"},
		{name: "empty attribute", values: []string{""}},
		{name: "ambiguous spelling", values: []string{"Reader", "READER"}, authErr: true},
		{name: "no unique value", values: []string{"Pat", "Kim"}, authErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := directoryUsername("(sAMAccountName=%s)", "reader", entry, func(attrs []string) (*xldap.DNSearchResult, error) {
				return &xldap.DNSearchResult{Attributes: map[string][]string{"sAMAccountName": tt.values}}, tt.err
			})
			if err == nil || got != "" || IsAuthError(err) != tt.authErr || (tt.err != nil && !errors.Is(err, tt.err)) {
				t.Fatalf("got %q, %v, want failure with auth classification %t", got, err, tt.authErr)
			}
		})
	}
}
