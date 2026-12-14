// Copyright (c) 2015-2021 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

// Originally from https://github.com/gorilla/handlers with following license
// https://raw.githubusercontent.com/gorilla/handlers/master/LICENSE, forked
// and heavily modified for MinIO's internal needs.

package handlers

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"regexp"
	"strings"

	"github.com/minio/minio/internal/config"
	"github.com/pgsty/silo-pkg/v3/env"
)

var (
	xForwardedFor    = http.CanonicalHeaderKey("X-Forwarded-For")
	xForwardedHost   = http.CanonicalHeaderKey("X-Forwarded-Host")
	xForwardedPort   = http.CanonicalHeaderKey("X-Forwarded-Port")
	xForwardedProto  = http.CanonicalHeaderKey("X-Forwarded-Proto")
	xForwardedScheme = http.CanonicalHeaderKey("X-Forwarded-Scheme")
	xRealIP          = http.CanonicalHeaderKey("X-Real-IP")
	xLocalSourceIP   = http.CanonicalHeaderKey("X-Silo-Local-Source-Ip")
)

var (
	// RFC 7239 Forwarded header, e.g. Forwarded: for=192.0.2.60;proto=https;by=203.0.113.43
	forwarded  = http.CanonicalHeaderKey("Forwarded")
	forRegex   = regexp.MustCompile(`(?i)(?:for=)([^(;|,| )]+)(.*)`)
	protoRegex = regexp.MustCompile(`(?i)^(;|,| )+(?:proto=)(https|http)`)
)

const (
	// EnvXFFHeader disables X-Forwarded-For parsing only (inherited upstream
	// switch; not a trust boundary — use EnvTrustedProxies for trust policy).
	EnvXFFHeader = "_MINIO_API_XFF_HEADER"

	// EnvTrustedProxies selects source-IP trust: unset honors any peer (legacy
	// default), TrustNoProxies honors none, or a comma-separated peer/CIDR list.
	EnvTrustedProxies = "MINIO_API_TRUSTED_PROXIES"

	// TrustNoProxies ignores all forwarded source-address headers.
	TrustNoProxies = "none"
)

type sourceIPTrust int

const (
	trustAnyPeer     sourceIPTrust = iota // legacy default: honor headers from any peer
	trustNoPeer                           // ignore proxy headers
	trustListedPeers                      // honor headers only from allow-listed peers
)

var (
	sourceIPPolicy sourceIPTrust
	trustedProxies config.TrustedProxies

	// FTP and SFTP call the S3 API in this process over loopback.
	// Only this process can authenticate their session addresses.
	localSourceIPKey [sha256.Size]byte
)

// Read at init only (matching upstream) so env-file reloads do not change it.
var enableXFFHeader = env.Get(EnvXFFHeader, config.EnableOn) == config.EnableOn

func init() {
	_, _ = rand.Read(localSourceIPKey[:])
	_ = ConfigureSourceIPTrust()
}

// ConfigureSourceIPTrust reads EnvTrustedProxies and installs the policy.
// Called at startup after MINIO_CONFIG_ENV_FILE is loaded; fails closed to
// trustNoPeer on lookup or parse error. Not safe for concurrent request use.
func ConfigureSourceIPTrust() error {
	value, _, _, err := env.LookupEnv(EnvTrustedProxies)
	if err != nil {
		sourceIPPolicy, trustedProxies = trustNoPeer, nil
		return config.Errorf("%s could not be read: %v", EnvTrustedProxies, err)
	}

	policy, prefixes, err := lookupSourceIPTrust(value)
	sourceIPPolicy, trustedProxies = policy, prefixes
	return err
}

func lookupSourceIPTrust(proxies string) (sourceIPTrust, config.TrustedProxies, error) {
	switch strings.ToLower(strings.TrimSpace(proxies)) {
	case "":
		return trustAnyPeer, nil, nil
	case TrustNoProxies, config.EnableOff:
		return trustNoPeer, nil, nil
	}

	prefixes, err := config.ParseTrustedProxies(proxies, EnvTrustedProxies)
	if err != nil {
		return trustNoPeer, nil, err
	}
	if len(prefixes) == 0 {
		return trustNoPeer, nil, config.Errorf("%s %q names no proxy", EnvTrustedProxies, proxies)
	}
	return trustListedPeers, prefixes, nil
}

// GetSourceScheme retrieves the scheme from X-Forwarded-Proto, X-Forwarded-Scheme,
// and RFC 7239 Forwarded headers (in that order).
func GetSourceScheme(r *http.Request) string {
	var scheme string

	if proto := r.Header.Get(xForwardedProto); proto != "" {
		scheme = strings.ToLower(proto)
	} else if proto = r.Header.Get(xForwardedScheme); proto != "" {
		scheme = strings.ToLower(proto)
	} else if proto := r.Header.Get(forwarded); proto != "" {
		if match := forRegex.FindStringSubmatch(proto); len(match) > 1 {
			if match = protoRegex.FindStringSubmatch(match[2]); len(match) > 1 {
				scheme = strings.ToLower(match[2])
			}
		}
	}

	return scheme
}

// SetLocalSourceIP records the FTP or SFTP session address on a signed
// request to the local API. Bind it to the SDK's request signature so the
// address is only valid with that Authorization header.
func SetLocalSourceIP(r *http.Request, addr string) {
	ip := CanonicalSourceIP(addr)
	auth := r.Header.Get("Authorization")
	if ip == "" || auth == "" {
		r.Header.Del(xLocalSourceIP)
		return
	}
	r.Header.Set(xLocalSourceIP, ip+";"+hex.EncodeToString(localSourceIPMAC(ip, auth)))
}

func localSourceIPMAC(ip, auth string) []byte {
	mac := hmac.New(sha256.New, localSourceIPKey[:])
	mac.Write([]byte(ip + "\n" + auth))
	return mac.Sum(nil)
}

func localSourceIP(r *http.Request) string {
	values := r.Header.Values(xLocalSourceIP)
	if len(values) != 1 {
		return ""
	}
	ip, tag, ok := strings.Cut(values[0], ";")
	if !ok || len(tag) != 2*sha256.Size || !net.ParseIP(CanonicalSourceIP(r.RemoteAddr)).IsLoopback() {
		return ""
	}
	auth := r.Header.Get("Authorization")
	sum, err := hex.DecodeString(tag)
	if err != nil || auth == "" || !hmac.Equal(sum, localSourceIPMAC(ip, auth)) {
		return ""
	}
	return ip
}

// GetSourceIPFromHeaders resolves the client IP for aws:SourceIp and audit
// logs, or returns "" to fall back to the TCP peer. Local session addresses
// take precedence. EnvTrustedProxies governs all proxy headers as usual.
func GetSourceIPFromHeaders(r *http.Request) string {
	if ip := localSourceIP(r); ip != "" {
		return ip
	}
	switch sourceIPPolicy {
	case trustNoPeer:
		return ""
	case trustListedPeers:
		if !peerMayForward(r) {
			return ""
		}
		return forwardedSourceIP(r)
	default:
		return unverifiedSourceIP(r)
	}
}

func unverifiedSourceIP(r *http.Request) string {
	var addr string

	if enableXFFHeader {
		if fwd := r.Header.Get(xForwardedFor); fwd != "" {
			s := strings.Index(fwd, ", ")
			if s == -1 {
				s = len(fwd)
			}
			addr = fwd[:s]
		}
	}

	if addr == "" {
		if fwd := r.Header.Get(xRealIP); fwd != "" {
			addr = fwd
		} else if fwd := r.Header.Get(forwarded); fwd != "" {
			if match := forRegex.FindStringSubmatch(fwd); len(match) > 1 {
				addr = strings.Trim(match[1], `"`)
			}
		}
	}

	return addr
}

func forwardedSourceIP(r *http.Request) string {
	return ResolveTrustedProxyIP(r, isTrustedHop, false, enableXFFHeader, true)
}

// ResolveTrustedProxyIP resolves the client IP from forwarding headers sent by
// an already-verified trusted proxy peer. Chain headers are walked right-to-left
// skipping hops matched by isTrusted; X-Real-IP uses the final header line verbatim.
func ResolveTrustedProxyIP(r *http.Request, isTrusted func(string) bool, preferRealIP, allowXFF, allowForwarded bool) string {
	if preferRealIP {
		if addr := CanonicalSourceIP(lastValue(r.Header.Values(xRealIP))); addr != "" {
			return addr
		}
	}
	if allowXFF {
		if addr := untrustedHop(r.Header.Values(xForwardedFor), CanonicalSourceIP, isTrusted); addr != "" {
			return addr
		}
	}
	if !preferRealIP {
		if addr := CanonicalSourceIP(lastValue(r.Header.Values(xRealIP))); addr != "" {
			return addr
		}
	}
	if allowForwarded {
		return untrustedHop(r.Header.Values(forwarded), forwardedForAddr, isTrusted)
	}
	return ""
}

const maxForwardedHops = 100

func lastValue(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[len(values)-1]
}

// untrustedHop scans forwarding header lines right-to-left without splitting,
// returning the first canonical IP not matched by isTrusted within maxForwardedHops.
func untrustedHop(values []string, addrOf func(string) string, isTrusted func(string) bool) string {
	budget := maxForwardedHops
	for i := len(values) - 1; i >= 0 && budget > 0; i-- {
		for s := values[i]; len(s) > 0 && budget > 0; budget-- {
			element := s
			if comma := strings.LastIndexByte(s, ','); comma >= 0 {
				element, s = s[comma+1:], s[:comma]
			} else {
				s = ""
			}
			if addr := addrOf(element); addr != "" && (isTrusted == nil || !isTrusted(addr)) {
				return addr
			}
		}
	}
	return ""
}

func forwardedForAddr(element string) string {
	match := forRegex.FindStringSubmatch(element)
	if len(match) <= 1 {
		return ""
	}
	return CanonicalSourceIP(strings.Trim(match[1], `"`))
}

// CanonicalSourceIP normalizes an IP (stripping whitespace, port, brackets, and
// IPv6 link-local zone) or returns "" if addr is not a valid IP literal.
func CanonicalSourceIP(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	}
	addr = strings.TrimPrefix(addr, "[")
	addr = strings.TrimSuffix(addr, "]")
	if zone := strings.IndexByte(addr, '%'); zone != -1 {
		addr = addr[:zone]
	}
	if ip := net.ParseIP(addr); ip != nil {
		return ip.String()
	}
	return ""
}

// Loopback is trusted as a direct peer (local FTP/SFTP front-ends) via
// peerMayForward, but never skipped as an intermediate forwarding hop here.
func isTrustedHop(addr string) bool {
	return trustedProxies.Contains(addr)
}

func peerMayForward(r *http.Request) bool {
	peer := CanonicalSourceIP(r.RemoteAddr)
	if peer == "" {
		return false
	}
	if ip := net.ParseIP(peer); ip != nil && ip.IsLoopback() {
		return true
	}
	return trustedProxies.Contains(peer)
}

// TrustsForwardedHeaders reports whether forwarding headers on r may be trusted.
func TrustsForwardedHeaders(r *http.Request) bool {
	switch sourceIPPolicy {
	case trustNoPeer:
		return false
	case trustListedPeers:
		return peerMayForward(r)
	default:
		return true
	}
}

// GetSourceIPRaw retrieves the IP from request headers or r.RemoteAddr without brackets.
func GetSourceIPRaw(r *http.Request) string {
	addr := GetSourceIPFromHeaders(r)
	if addr == "" {
		addr = r.RemoteAddr
	}
	raddr, _, _ := net.SplitHostPort(addr)
	if raddr == "" {
		return addr
	}
	return raddr
}

// GetSourceIP retrieves the IP from request headers or r.RemoteAddr (bracketed for IPv6).
func GetSourceIP(r *http.Request) string {
	addr := GetSourceIPRaw(r)
	if strings.ContainsRune(addr, ':') {
		return "[" + addr + "]"
	}
	return addr
}
