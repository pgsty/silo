// Copyright (c) 2015-2022 MinIO, Inc.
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

package ldap

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	ldap "github.com/go-ldap/ldap/v3"
	"github.com/minio/minio-go/v7/pkg/set"
	"github.com/minio/minio/internal/auth"
	xldap "github.com/pgsty/silo-pkg/v3/ldap"
)

var errAuthentication = errors.New("ldap authentication failed")

func isUserDNNotFoundError(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "user dn not found for")
}

// authError marks authentication failures without changing the returned
// message, so callers can distinguish auth failures from upstream outages.
type authError struct {
	err error
}

func (e authError) Error() string {
	return e.err.Error()
}

func (e authError) Unwrap() error {
	return e.err
}

func (e authError) Is(target error) bool {
	return target == errAuthentication
}

func wrapAuthError(err error) error {
	if err == nil {
		return nil
	}
	return authError{err: err}
}

// IsAuthError reports whether err is an LDAP authentication failure.
func IsAuthError(err error) bool {
	return errors.Is(err, errAuthentication)
}

// User pairs a directory entry with the short name to use in claims and group searches.
type User struct {
	xldap.DNSearchResult
	Username string
}

type loginTerm struct {
	attribute, prefix, suffix string
}

// loginTerms returns the positive equality terms that can identify the login.
// An AND needs at least one such constraint. Every branch of an OR needs one,
// since any branch on its own can select the directory entry.
func loginTerms(node *ber.Packet) []loginTerm {
	switch node.Tag {
	case ldap.FilterEqualityMatch:
		before, after, ok := strings.Cut(node.Children[1].Data.String(), "%s")
		if ok && !strings.Contains(after, "%s") {
			return []loginTerm{{node.Children[0].Data.String(), before, after}}
		}
	case ldap.FilterAnd, ldap.FilterOr:
		var terms []loginTerm
		for _, child := range node.Children {
			sub := loginTerms(child)
			if node.Tag == ldap.FilterOr && len(sub) == 0 {
				return nil
			}
			terms = append(terms, sub...)
		}
		return terms
	}
	return nil
}

// loginNames extracts the directory's spelling of the part substituted for %s.
func loginNames(terms []loginTerm, attrs map[string][]string) []string {
	var names []string
	for _, term := range terms {
		for _, value := range attrs[strings.ToLower(term.attribute)] {
			start, end := len(term.prefix), len(value)-len(term.suffix)
			if start < end && strings.EqualFold(value[:start], term.prefix) && strings.EqualFold(value[end:], term.suffix) {
				names = append(names, value[start:end])
			}
		}
	}
	return names
}

// Prefer an exact value, then a unique match ignoring case and insignificant spaces.
// Always return the original directory value, including its case and spacing.
func matchingLogin(login string, names []string) string {
	if i := slices.Index(names, login); i >= 0 {
		return names[i]
	}
	login = strings.Join(strings.Fields(login), " ")
	var match string
	for _, name := range names {
		if strings.EqualFold(login, strings.Join(strings.Fields(name), " ")) {
			if match != "" && match != name {
				return ""
			}
			match = name
		}
	}
	return match
}

// mergeLoginAttributes replaces any leaf RDN fallback with the stored attribute
// values. A base search requests only missing login attributes, so a single
// unmatched response and request can be paired even if the schema uses an alias.
func mergeLoginAttributes(attrs map[string][]string, missing []string, returned map[string][]string) {
	pending := make(map[string]bool, len(missing))
	for _, key := range missing {
		pending[strings.ToLower(key)] = true
	}
	var aliases [][]string
	for key, values := range returned {
		key = strings.ToLower(key)
		if pending[key] {
			attrs[key] = values
			delete(pending, key)
		} else {
			aliases = append(aliases, values)
		}
	}
	if len(pending) == 1 && len(aliases) == 1 {
		for key := range pending {
			attrs[key] = aliases[0]
		}
	}
}

// directoryUsername runs after LookupUsername has identified one entry. A login
// attribute need not be in the DN or in the list of attributes exposed as claims.
func directoryUsername(filter, login string, user *xldap.DNSearchResult, lookup func([]string) (*xldap.DNSearchResult, error)) (string, error) {
	root, err := ldap.CompileFilter(filter)
	if err != nil {
		return "", fmt.Errorf("invalid LDAP user DN search filter: %w", err)
	}
	terms := loginTerms(root)
	if len(terms) == 0 {
		return "", errors.New("LDAP user DN search filter requires a login name equality term")
	}
	dn, err := ldap.ParseDN(user.ActualDN)
	if err != nil {
		return "", err
	}

	// Keep extra attributes separate from the configured claim attributes.
	// A leaf RDN can preserve different casing from the stored attribute.
	attrs := make(map[string][]string, len(user.Attributes))
	for key, values := range user.Attributes {
		attrs[strings.ToLower(key)] = values
	}
	var missing []string
	for _, term := range terms {
		key := strings.ToLower(term.attribute)
		if _, ok := attrs[key]; ok {
			continue
		}
		missing = append(missing, term.attribute)
		attrs[key] = nil
		if len(dn.RDNs) > 0 {
			for _, attr := range dn.RDNs[0].Attributes {
				if strings.EqualFold(attr.Type, key) {
					attrs[key] = append(attrs[key], attr.Value)
				}
			}
		}
	}

	names := loginNames(terms, attrs)
	match := matchingLogin(login, names)
	// For alternatives, read the same missing attributes regardless of the
	// input spelling. A stored value can supersede even an exact RDN match.
	if len(missing) > 0 && (len(terms) > 1 || match == "") {
		entry, err := lookup(missing)
		if err != nil {
			return "", err
		}
		if entry == nil {
			return "", errors.New("LDAP user entry unavailable during login name lookup")
		}
		mergeLoginAttributes(attrs, missing, entry.Attributes)
		names = loginNames(terms, attrs)
		match = matchingLogin(login, names)
	}
	if match != "" {
		return match, nil
	}
	if len(names) == 0 {
		return "", errors.New("LDAP login attribute is unavailable")
	}
	// A directory may apply additional matching rules, such as Unicode
	// normalization. Only infer the name for a single term with one value.
	// With alternative terms, some matching attributes may be unreadable.
	if len(terms) == 1 && len(slices.Compact(names)) == 1 {
		return names[0], nil
	}
	return "", wrapAuthError(errors.New("LDAP login does not identify a unique directory name"))
}

func (l *Config) userWithGroups(conn *ldap.Conn, login string, entry *xldap.DNSearchResult) (*User, []string, error) {
	name, err := directoryUsername(l.LDAP.UserDNSearchFilter, login, entry, func(attrs []string) (*xldap.DNSearchResult, error) {
		return xldap.LookupDN(conn, entry.ActualDN, attrs)
	})
	if err != nil {
		return nil, nil, err
	}
	groups, err := l.LDAP.SearchForUserGroups(conn, name, entry.ActualDN)
	if err != nil {
		return nil, nil, err
	}
	return &User{DNSearchResult: *entry, Username: name}, groups, nil
}

// LookupUserDN resolves a short login name to a directory user and groups.
func (l *Config) LookupUserDN(username string) (*User, []string, error) {
	conn, err := l.LDAP.Connect()
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close()

	// Bind to the lookup user account
	if err = l.LDAP.LookupBind(conn); err != nil {
		return nil, nil, err
	}

	// Lookup user DN
	lookupRes, err := l.LDAP.LookupUsername(conn, username)
	if err != nil {
		errRet := fmt.Errorf("Unable to find user DN: %w", err)
		return nil, nil, errRet
	}

	return l.userWithGroups(conn, username, lookupRes)
}

// GetValidatedDNForUsername checks if the given username exists in the LDAP directory.
// The given username could be just the short "login" username or the full DN.
//
// When the username/DN is found, the full DN returned by the **server** is
// returned, otherwise the returned string is empty. The value returned here is
// the value sent by the LDAP server and is used in minio as the server performs
// LDAP specific normalization (including Unicode normalization).
//
// If the user is not found, err = nil, otherwise, err != nil.
func (l *Config) GetValidatedDNForUsername(username string) (*xldap.DNSearchResult, error) {
	conn, err := l.LDAP.Connect()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	// Bind to the lookup user account
	if err = l.LDAP.LookupBind(conn); err != nil {
		return nil, err
	}

	// Check if the passed in username is a valid DN.
	if !l.ParsesAsDN(username) {
		// We consider it as a login username and attempt to check it exists in
		// the directory.
		bindDN, err := l.LDAP.LookupUsername(conn, username)
		if err != nil {
			if isUserDNNotFoundError(err) {
				return nil, nil
			}
			return nil, fmt.Errorf("Unable to find user DN: %w", err)
		}
		return bindDN, nil
	}

	// Since the username parses as a valid DN, check that it exists and is
	// under a configured base DN in the LDAP directory.
	validDN, isUnderBaseDN, err := l.GetValidatedUserDN(conn, username)
	if err == nil && !isUnderBaseDN {
		// Not under any configured base DN, so treat as not found.
		return nil, nil
	}
	return validDN, err
}

// GetValidatedUserDN validates the given user DN. Will error out if conn is nil. The returned
// boolean is true iff the user DN is found under one of the LDAP user base DNs.
func (l *Config) GetValidatedUserDN(conn *ldap.Conn, userDN string) (*xldap.DNSearchResult, bool, error) {
	return l.GetValidatedDNUnderBaseDN(conn, userDN,
		l.LDAP.GetUserDNSearchBaseDistNames(), l.LDAP.GetUserDNAttributesList())
}

// GetValidatedGroupDN validates the given group DN. If conn is nil, creates a
// connection. The returned boolean is true iff the group DN is found under one
// of the configured LDAP base DNs.
func (l *Config) GetValidatedGroupDN(conn *ldap.Conn, groupDN string) (*xldap.DNSearchResult, bool, error) {
	if conn == nil {
		var err error
		conn, err = l.LDAP.Connect()
		if err != nil {
			return nil, false, err
		}
		defer conn.Close()

		// Bind to the lookup user account
		if err = l.LDAP.LookupBind(conn); err != nil {
			return nil, false, err
		}
	}

	return l.GetValidatedDNUnderBaseDN(conn, groupDN,
		l.LDAP.GetGroupSearchBaseDistNames(), nil)
}

// GetValidatedDNUnderBaseDN checks if the given DN exists in the LDAP
// directory.
//
// The `NormDN` value returned here in the search result may not be equal to the
// input DN, as LDAP equality is not a simple Golang string equality. However,
// we assume the value returned by the LDAP server is canonical. Additionally,
// the attribute type names in the DN are lower-cased.
//
// Return values:
//
// If the DN is found, the normalized (string) value and any requested
// attributes are returned and error is nil.
//
// If the DN is not found, a nil result and error are returned.
//
// The returned boolean is true iff the DN is found under one of the LDAP
// subtrees listed in `baseDNList`.
func (l *Config) GetValidatedDNUnderBaseDN(conn *ldap.Conn, dn string, baseDNList []xldap.BaseDNInfo, attrs []string) (*xldap.DNSearchResult, bool, error) {
	if len(baseDNList) == 0 {
		return nil, false, errors.New("no Base DNs given")
	}

	// Check that DN exists in the LDAP directory.
	searchRes, err := xldap.LookupDN(conn, dn, attrs)
	if err != nil {
		return nil, false, fmt.Errorf("Error looking up DN %s: %w", dn, err)
	}
	if searchRes == nil {
		return nil, false, nil
	}

	// This will not return an error as the argument is validated to be a DN.
	pdn, _ := ldap.ParseDN(searchRes.NormDN)

	// Check that the DN is under a configured base DN in the LDAP
	// directory.
	for _, baseDN := range baseDNList {
		if baseDN.Parsed.AncestorOf(pdn) {
			return searchRes, true, nil
		}
	}

	// Not under any configured base DN so return false.
	return searchRes, false, nil
}

// GetValidatedDNWithGroups - Gets validated DN from given DN or short username
// and returns the DN and the groups the user is a member of.
//
// If username is required in group search but a DN is passed, no groups are
// returned.
func (l *Config) GetValidatedDNWithGroups(username string) (*xldap.DNSearchResult, []string, error) {
	conn, err := l.LDAP.Connect()
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close()

	// Bind to the lookup user account
	if err = l.LDAP.LookupBind(conn); err != nil {
		return nil, nil, err
	}

	var lookupRes *xldap.DNSearchResult
	// Check if the passed in username is a valid DN.
	if !l.ParsesAsDN(username) {
		// We consider it as a login username and attempt to check it exists in
		// the directory.
		lookupRes, err = l.LDAP.LookupUsername(conn, username)
		if err != nil {
			if isUserDNNotFoundError(err) {
				return nil, nil, nil
			}
			return nil, nil, fmt.Errorf("Unable to find user DN: %w", err)
		}
		if strings.Contains(l.LDAP.GroupSearchFilter, "%s") {
			_, groups, err := l.userWithGroups(conn, username, lookupRes)
			if err != nil {
				return nil, nil, err
			}
			return lookupRes, groups, nil
		}
	} else {
		// Since the username parses as a valid DN, check that it exists and is
		// under a configured base DN in the LDAP directory.
		var isUnderBaseDN bool
		lookupRes, isUnderBaseDN, err = l.GetValidatedUserDN(conn, username)
		if err == nil && !isUnderBaseDN {
			return nil, nil, fmt.Errorf("Unable to find user DN: %w", err)
		}
	}

	groups, err := l.LDAP.SearchForUserGroups(conn, "", lookupRes.ActualDN)
	if err != nil {
		return nil, nil, err
	}
	return lookupRes, groups, nil
}

// Bind authenticates the login and returns the directory user and groups.
func (l *Config) Bind(username, password string) (*User, []string, error) {
	conn, err := l.LDAP.Connect()
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close()

	// Bind to the lookup user account
	if err = l.LDAP.LookupBind(conn); err != nil {
		return nil, nil, err
	}

	// Lookup user DN
	lookupResult, err := l.LDAP.LookupUsername(conn, username)
	if err != nil {
		errRet := fmt.Errorf("Unable to find user DN: %w", err)
		if isUserDNNotFoundError(err) {
			return nil, nil, wrapAuthError(errRet)
		}
		return nil, nil, errRet
	}

	// Authenticate the user credentials.
	err = conn.Bind(lookupResult.ActualDN, password)
	if err != nil {
		errRet := fmt.Errorf("LDAP auth failed for DN %s: %w", lookupResult.ActualDN, err)
		return nil, nil, wrapAuthError(errRet)
	}

	// Bind to the lookup user account again to perform group search.
	if err = l.LDAP.LookupBind(conn); err != nil {
		return nil, nil, err
	}

	return l.userWithGroups(conn, username, lookupResult)
}

// GetExpiryDuration - return parsed expiry duration.
func (l Config) GetExpiryDuration(dsecs string) (time.Duration, error) {
	if dsecs == "" {
		return l.stsExpiryDuration, nil
	}

	d, err := strconv.Atoi(dsecs)
	if err != nil {
		return 0, auth.ErrInvalidDuration
	}

	dur := time.Duration(d) * time.Second

	if dur < minLDAPExpiry || dur > maxLDAPExpiry {
		return 0, auth.ErrInvalidDuration
	}
	return dur, nil
}

// Limit the bytes parsed when deciding whether a supplied name is a DN.
const maxDNLength = 4096

// parseCandidateDN returns nil for names outside the limit or invalid DNs.
func parseCandidateDN(name string) *ldap.DN {
	if len(name) > maxDNLength {
		return nil
	}
	dn, err := ldap.ParseDN(name)
	if err != nil {
		return nil
	}
	return dn
}

// ParsesAsDN reports whether the name parses as a DN within the size limit.
func (l Config) ParsesAsDN(dn string) bool {
	return parseCandidateDN(dn) != nil
}

// IsLDAPUserDN determines if the given string could be a user DN from LDAP.
func (l Config) IsLDAPUserDN(user string) bool {
	udn := parseCandidateDN(user)
	if udn == nil {
		return false
	}
	for _, baseDN := range l.LDAP.GetUserDNSearchBaseDistNames() {
		if baseDN.Parsed.AncestorOf(udn) {
			return true
		}
	}
	return false
}

// IsLDAPGroupDN determines if the given string could be a group DN from LDAP.
func (l Config) IsLDAPGroupDN(group string) bool {
	gdn := parseCandidateDN(group)
	if gdn == nil {
		return false
	}
	for _, baseDN := range l.LDAP.GetGroupSearchBaseDistNames() {
		if baseDN.Parsed.AncestorOf(gdn) {
			return true
		}
	}
	return false
}

// GetNonEligibleUserDistNames - find user accounts (DNs) that are no longer
// present in the LDAP server or do not meet filter criteria anymore
func (l *Config) GetNonEligibleUserDistNames(userDistNames []string) ([]string, error) {
	conn, err := l.LDAP.Connect()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	// Bind to the lookup user account
	if err = l.LDAP.LookupBind(conn); err != nil {
		return nil, err
	}

	// Evaluate the filter again with generic wildcard instead of specific values
	filter := strings.ReplaceAll(l.LDAP.UserDNSearchFilter, "%s", "*")

	nonExistentUsers := []string{}
	for _, dn := range userDistNames {
		searchRequest := ldap.NewSearchRequest(
			dn,
			ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
			filter,
			[]string{}, // only need DN, so pass no attributes here
			nil,
		)

		searchResult, err := conn.Search(searchRequest)
		if err != nil {
			// Object does not exist error?
			if ldap.IsErrorWithCode(err, 32) {
				ndn, err := ldap.ParseDN(dn)
				if err != nil {
					return nil, err
				}
				nonExistentUsers = append(nonExistentUsers, ndn.String())
				continue
			}
			return nil, err
		}
		if len(searchResult.Entries) == 0 {
			// DN was not found - this means this user account is
			// expired.
			ndn, err := ldap.ParseDN(dn)
			if err != nil {
				return nil, err
			}
			nonExistentUsers = append(nonExistentUsers, ndn.String())
		}
	}
	return nonExistentUsers, nil
}

// LookupGroupMemberships - for each DN finds the set of LDAP groups they are a
// member of.
func (l *Config) LookupGroupMemberships(userDistNames []string, userDNToUsernameMap map[string]string) (map[string]set.StringSet, error) {
	conn, err := l.LDAP.Connect()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	// Bind to the lookup user account
	if err = l.LDAP.LookupBind(conn); err != nil {
		return nil, err
	}

	res := make(map[string]set.StringSet, len(userDistNames))
	for _, userDistName := range userDistNames {
		username := userDNToUsernameMap[userDistName]
		groups, err := l.LDAP.SearchForUserGroups(conn, username, userDistName)
		if err != nil {
			return nil, err
		}
		res[userDistName] = set.CreateStringSet(groups...)
	}

	return res, nil
}

// QuickNormalizeDN normalizes a DN without a directory lookup. It returns
// the input unchanged if it is too long or cannot be parsed.
func (l Config) QuickNormalizeDN(dn string) string {
	if len(dn) > maxDNLength {
		return dn
	}
	if normDN, err := xldap.NormalizeDN(dn); err == nil {
		return normDN
	}
	return dn
}

// DecodeDN - denormalizes the given DN by unescaping any escaped characters.
// Returns input if error
func (l Config) DecodeDN(dn string) string {
	if decodedDN, err := xldap.DecodeDN(dn); err == nil {
		return decodedDN
	}
	return dn
}
