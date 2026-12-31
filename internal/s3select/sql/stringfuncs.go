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

package sql

import (
	"errors"
	"slices"
	"strings"
	"unicode/utf8"
)

var (
	errMalformedEscapeSequence  = errors.New("Malformed escape sequence in LIKE clause")
	errInvalidTrimArg           = errors.New("Trim argument is invalid - this should not happen")
	errInvalidSubstringIndexLen = errors.New("Substring start index or length falls outside the string")
)

const (
	percent    rune = '%'
	underscore rune = '_'

	// Keep wildcards and the absence of ESCAPE distinct from all literals, including NUL.
	likeAny      rune = -1
	likeOne      rune = -2
	likeNoEscape rune = -3
)

func evalSQLLike(text, pattern string, escape rune) (bool, error) {
	// Validate escapes and compact the pattern in place before matching.
	runes := []rune(pattern)
	tokens := runes[:0]
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case r == escape:
			i++
			if i == len(runes) || (runes[i] != percent && runes[i] != underscore && runes[i] != escape) {
				return false, errMalformedEscapeSequence
			}
			r = runes[i]
		case r == percent:
			r = likeAny
		case r == underscore:
			r = likeOne
		}
		tokens = append(tokens, r)
	}

	// Each % lets the next chunk start anywhere. Its earliest complete
	// match leaves the most text for subsequent chunks.
	start := 0
	for i, token := range tokens {
		if token != likeAny {
			continue
		}
		var ok bool
		text, ok = matchLikeChunk(text, tokens[start:i], start > 0)
		if !ok {
			return false, nil
		}
		start = i + 1
	}

	// The last chunk must end at the end of the text. Match it just once.
	for i := len(tokens) - 1; i >= start; i-- {
		r, size := utf8.DecodeLastRuneInString(text)
		if size == 0 || (tokens[i] != likeOne && tokens[i] != r) {
			return false, nil
		}
		text = text[:len(text)-size]
	}
	return start > 0 || text == "", nil
}

func matchLikeChunk(text string, chunk []rune, search bool) (string, bool) {
	// Use the literal prefix to find candidate positions in long fields.
	n := slices.Index(chunk, likeOne)
	// %_ is equivalent to _%. Consume leading wildcards once so we can
	// search for the following literal. Keep RuneError on the decoder
	// path since it can also match an invalid UTF-8 byte.
	if search && n == 0 && !slices.Contains(chunk, utf8.RuneError) {
		for len(chunk) > 0 && chunk[0] == likeOne {
			_, size := utf8.DecodeRuneInString(text)
			if size == 0 {
				return "", false
			}
			text, chunk = text[size:], chunk[1:]
		}
		n = slices.Index(chunk, likeOne)
	}
	if n < 0 {
		n = len(chunk)
	}
	prefix := string(chunk[:n])
	chunk = chunk[n:]

retry:
	for {
		if search {
			pos := strings.Index(text, prefix)
			if pos < 0 {
				return "", false
			}
			text = text[pos:]
		} else if !strings.HasPrefix(text, prefix) {
			return "", false
		}
		rest := text[len(prefix):]
		for _, token := range chunk {
			r, size := utf8.DecodeRuneInString(rest)
			if size == 0 {
				return "", false
			}
			if token != likeOne && token != r {
				if !search {
					return "", false
				}
				// This literal has a fixed rune offset in the chunk.
				// Shift the start by the distance to its next occurrence.
				next := strings.IndexRune(rest, token)
				if next < 0 {
					return "", false
				}
				for range rest[:next] {
					_, size = utf8.DecodeRuneInString(text)
					text = text[size:]
				}
				continue retry
			}
			rest = rest[size:]
		}
		return rest, true
	}
}

func evalSQLSubstring(s string, startIdx, length int) (res string, err error) {
	rs := []rune(s)

	// According to s3 document, if startIdx < 1, it is set to 1.
	if startIdx < 1 {
		startIdx = 1
	}

	if startIdx > len(rs) {
		startIdx = len(rs) + 1
	}

	// StartIdx is 1-based in the input
	startIdx--
	endIdx := len(rs)
	if length != -1 {
		if length < 0 {
			return "", errInvalidSubstringIndexLen
		}

		if length > (endIdx - startIdx) {
			length = endIdx - startIdx
		}

		endIdx = startIdx + length
	}

	return string(rs[startIdx:endIdx]), nil
}

const (
	trimLeading  = "LEADING"
	trimTrailing = "TRAILING"
	trimBoth     = "BOTH"
)

func evalSQLTrim(where *string, trimChars, text string) (result string, err error) {
	cutSet := " "
	if trimChars != "" {
		cutSet = trimChars
	}

	trimFunc := strings.Trim
	switch {
	case where == nil:
	case *where == trimBoth:
	case *where == trimLeading:
		trimFunc = strings.TrimLeft
	case *where == trimTrailing:
		trimFunc = strings.TrimRight
	default:
		return "", errInvalidTrimArg
	}

	return trimFunc(text, cutSet), nil
}
