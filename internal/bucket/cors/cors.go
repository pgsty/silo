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

// Package cors implements the S3 per-bucket CORS configuration type,
// its validation, and origin/method/header matching helpers.
package cors

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// maxCORSRules is the maximum number of rules allowed per bucket (AWS S3 limit).
const maxCORSRules = 100

// maxCORSRuleIDLen is the maximum length of a CORSRule <ID> (AWS S3 limit).
const maxCORSRuleIDLen = 255

// maxCORSMaxAgeSeconds is the largest value representable by the int32
// MaxAgeSeconds shape used by the S3 API model.
const maxCORSMaxAgeSeconds = 1<<31 - 1

// supportedMethods are the HTTP methods permitted in an AllowedMethod element.
var supportedMethods = map[string]bool{
	"GET":    true,
	"PUT":    true,
	"HEAD":   true,
	"POST":   true,
	"DELETE": true,
}

// Config is the S3 <CORSConfiguration> document.
type Config struct {
	XMLName   xml.Name `xml:"CORSConfiguration"`
	CORSRules []Rule   `xml:"CORSRule"`
}

// Rule is a single <CORSRule>.
type Rule struct {
	ID             string   `xml:"ID,omitempty"`
	AllowedHeaders []string `xml:"AllowedHeader"`
	AllowedMethods []string `xml:"AllowedMethod"`
	AllowedOrigins []string `xml:"AllowedOrigin"`
	ExposeHeaders  []string `xml:"ExposeHeader"`
	MaxAgeSeconds  int      `xml:"MaxAgeSeconds"`

	maxAgeSecondsSet bool
}

// ParseBucketCorsConfig parses a strict S3 <CORSConfiguration> XML document.
func ParseBucketCorsConfig(r io.Reader) (*Config, error) {
	decoder := xml.NewDecoder(r)
	root, err := nextCORSStartElement(decoder)
	if err != nil {
		return nil, err
	}
	if root.Name.Local != "CORSConfiguration" {
		return nil, xml.UnmarshalError(fmt.Sprintf("expected element type <CORSConfiguration> but have <%s>", root.Name.Local))
	}

	c := Config{XMLName: root.Name}
	for {
		tok, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		switch tok := tok.(type) {
		case xml.EndElement:
			if err := ensureCORSTrailingOnly(decoder); err != nil {
				return nil, err
			}
			return &c, nil
		case xml.CharData:
			if strings.TrimSpace(string(tok)) != "" {
				return nil, xml.UnmarshalError("unexpected character data in CORSConfiguration")
			}
		case xml.StartElement:
			if tok.Name.Local != "CORSRule" {
				return nil, xml.UnmarshalError(fmt.Sprintf("unexpected element <%s> in CORSConfiguration", tok.Name.Local))
			}
			rule, err := parseCORSRuleElement(decoder)
			if err != nil {
				return nil, err
			}
			c.CORSRules = append(c.CORSRules, rule)
		}
	}
}

func nextCORSStartElement(decoder *xml.Decoder) (xml.StartElement, error) {
	for {
		tok, err := decoder.Token()
		if err != nil {
			return xml.StartElement{}, err
		}
		if se, ok := tok.(xml.StartElement); ok {
			return se, nil
		}
	}
}

func ensureCORSTrailingOnly(decoder *xml.Decoder) error {
	for {
		tok, err := decoder.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch tok := tok.(type) {
		case xml.CharData:
			if strings.TrimSpace(string(tok)) == "" {
				continue
			}
		case xml.Comment, xml.ProcInst:
			continue
		}
		return errors.New("unexpected XML content after CORSConfiguration")
	}
}

func parseCORSRuleElement(decoder *xml.Decoder) (Rule, error) {
	var rule Rule
	var idSet bool
	for {
		tok, err := decoder.Token()
		if err != nil {
			return Rule{}, err
		}
		switch tok := tok.(type) {
		case xml.EndElement:
			return rule, nil
		case xml.CharData:
			if strings.TrimSpace(string(tok)) != "" {
				return Rule{}, xml.UnmarshalError("unexpected character data in CORSRule")
			}
		case xml.StartElement:
			name := tok.Name.Local
			val, err := readCORSTextElement(decoder, name)
			if err != nil {
				return Rule{}, err
			}
			switch name {
			case "ID":
				if idSet {
					return Rule{}, xml.UnmarshalError("duplicate ID element in CORSRule")
				}
				rule.ID, idSet = val, true
			case "AllowedHeader":
				rule.AllowedHeaders = append(rule.AllowedHeaders, val)
			case "AllowedMethod":
				rule.AllowedMethods = append(rule.AllowedMethods, val)
			case "AllowedOrigin":
				rule.AllowedOrigins = append(rule.AllowedOrigins, val)
			case "ExposeHeader":
				rule.ExposeHeaders = append(rule.ExposeHeaders, val)
			case "MaxAgeSeconds":
				if rule.maxAgeSecondsSet {
					return Rule{}, xml.UnmarshalError("duplicate MaxAgeSeconds element in CORSRule")
				}
				age, parseErr := strconv.ParseInt(strings.TrimSpace(val), 10, 32)
				if parseErr != nil {
					return Rule{}, xml.UnmarshalError("invalid MaxAgeSeconds value")
				}
				rule.MaxAgeSeconds, rule.maxAgeSecondsSet = int(age), true
			default:
				return Rule{}, xml.UnmarshalError(fmt.Sprintf("unexpected element <%s> in CORSRule", name))
			}
		}
	}
}

func readCORSTextElement(decoder *xml.Decoder, name string) (string, error) {
	var text strings.Builder
	for {
		tok, err := decoder.Token()
		if err != nil {
			return "", err
		}
		switch tok := tok.(type) {
		case xml.EndElement:
			return text.String(), nil
		case xml.CharData:
			text.Write(tok)
		case xml.StartElement:
			return "", xml.UnmarshalError(fmt.Sprintf("element <%s> must not contain child element <%s>", name, tok.Name.Local))
		}
	}
}

// Validate checks the config against the S3 constraints.
func (c *Config) Validate() error {
	if len(c.CORSRules) == 0 {
		return errors.New("CORSConfiguration must contain at least one rule")
	}
	if len(c.CORSRules) > maxCORSRules {
		return errors.New("CORSConfiguration exceeds the maximum number of rules")
	}
	for _, r := range c.CORSRules {
		if !utf8.ValidString(r.ID) {
			return errors.New("CORSRule ID must contain valid UTF-8")
		}
		if utf8.RuneCountInString(r.ID) > maxCORSRuleIDLen {
			return errors.New("CORSRule ID exceeds the maximum length of 255 characters")
		}
		if len(r.AllowedOrigins) == 0 {
			return errors.New("CORSRule must contain at least one AllowedOrigin")
		}
		if len(r.AllowedMethods) == 0 {
			return errors.New("CORSRule must contain at least one AllowedMethod")
		}
		for _, o := range r.AllowedOrigins {
			if o == "" {
				return errors.New("AllowedOrigin must not be empty")
			}
			if strings.Contains(o, "?") {
				return errors.New("AllowedOrigin may not contain wildcard '?': " + o)
			}
			if strings.Count(o, "*") > 1 {
				return errors.New("AllowedOrigin may contain at most one wildcard '*': " + o)
			}
		}
		for _, m := range r.AllowedMethods {
			if !supportedMethods[m] {
				return errors.New("unsupported method in CORSRule: " + m)
			}
		}
		for _, h := range r.AllowedHeaders {
			if h == "" {
				return errors.New("AllowedHeader must not be empty")
			}
			if strings.Contains(h, "?") {
				return errors.New("AllowedHeader may not contain wildcard '?': " + h)
			}
			if strings.Count(h, "*") > 1 {
				return errors.New("AllowedHeader may contain at most one wildcard '*': " + h)
			}
		}
		for _, h := range r.ExposeHeaders {
			if h == "" {
				return errors.New("ExposeHeader must not be empty")
			}
		}
		if r.MaxAgeSeconds < 0 {
			return errors.New("MaxAgeSeconds must not be negative")
		}
		if int64(r.MaxAgeSeconds) > maxCORSMaxAgeSeconds {
			return errors.New("MaxAgeSeconds exceeds the maximum S3 integer value")
		}
	}
	return nil
}

func matchSingleWildcard(pattern, value string) bool {
	prefix, suffix, found := strings.Cut(pattern, "*")
	if !found {
		return pattern == value
	}
	return len(value) >= len(prefix)+len(suffix) &&
		strings.HasPrefix(value, prefix) && strings.HasSuffix(value, suffix)
}

func (r Rule) matchAllowedOrigin(origin string) (string, bool) {
	for _, allowedOrigin := range r.AllowedOrigins {
		if matchSingleWildcard(allowedOrigin, origin) {
			return allowedOrigin, true
		}
	}
	return "", false
}

// HasAllowedMethod reports whether the rule allows the given HTTP method.
func (r Rule) HasAllowedMethod(method string) bool {
	for _, m := range r.AllowedMethods {
		if m == method {
			return true
		}
	}
	return false
}

// FilterAllowedHeaders returns the subset of reqHeaders permitted by the rule
// and whether every requested header was allowed.
func (r Rule) FilterAllowedHeaders(reqHeaders []string) ([]string, bool) {
	var allowed []string
	for _, h := range reqHeaders {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if !r.headerAllowed(h) {
			return nil, false
		}
		allowed = append(allowed, h)
	}
	return allowed, true
}

func (r Rule) headerAllowed(header string) bool {
	for _, pattern := range r.AllowedHeaders {
		if matchHeader(pattern, header) {
			return true
		}
	}
	return false
}

func matchHeader(pattern, header string) bool {
	// Only '*' can match zero bytes. Check the length before scanning
	// the pattern so the literal parts always fit without overlapping.
	if len(pattern) > len(header)+1 {
		return false
	}
	prefix, suffix, wildcard := strings.Cut(pattern, "*")
	if !wildcard {
		return equalFoldASCII(pattern, header)
	}
	return equalFoldASCII(prefix, header[:len(prefix)]) &&
		equalFoldASCII(suffix, header[len(header)-len(suffix):])
}

// HTTP field names use ASCII case folding. Compare in place to avoid
// allocating lowercase copies for each requested name and allowed pattern.
func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}
	return true
}

func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

// MatchRule returns the first rule whose origin and method both match, along
// with the configured origin pattern that matched.
func (c *Config) MatchRule(origin, method string) (rule *Rule, allowedOrigin string, ok bool) {
	for i := range c.CORSRules {
		r := &c.CORSRules[i]
		matchedOrigin, originOK := r.matchAllowedOrigin(origin)
		if originOK && r.HasAllowedMethod(method) {
			return r, matchedOrigin, true
		}
	}
	return nil, "", false
}

// MatchPreflight returns the first rule whose origin and method match and
// whose AllowedHeaders permit every header in reqHeaders. Unlike MatchRule,
// this keeps evaluating subsequent rules until one fully satisfies the
// preflight request, since an earlier origin/method match with a more
// restrictive header list must not shadow a later, more permissive rule.
func (c *Config) MatchPreflight(origin, method string, reqHeaders []string) (rule *Rule, allowedOrigin string, allowedHeaders []string, maxAgeSeconds *int, ok bool) {
	for i := range c.CORSRules {
		r := &c.CORSRules[i]
		matchedOrigin, originOK := r.matchAllowedOrigin(origin)
		if !originOK || !r.HasAllowedMethod(method) {
			continue
		}
		allowed, headersOK := r.FilterAllowedHeaders(reqHeaders)
		if !headersOK {
			continue
		}
		if r.maxAgeSecondsSet || r.MaxAgeSeconds != 0 {
			maxAgeSeconds = &r.MaxAgeSeconds
		}
		return r, matchedOrigin, allowed, maxAgeSeconds, true
	}
	return nil, "", nil, nil, false
}
