// Copyright 2026 XiaoXi <admin@soraharu.com>
// SPDX-License-Identifier: Apache-2.0

package detector

import (
	"strings"

	blregexp "github.com/betterleaks/betterleaks/v2/regexp"
)

// Only optimize the exact bundled expression. All other expressions, including
// custom rules and filter helpers, retain the standard engine.
const barePattern = `(?:^|[\s"'` + "`" + `(\[{<,;:=])?([A-Za-z0-9_\-+/.~!@#$%^&*?]{16,256}={0,2})(?:$|[\s"'` + "`" + `)\]}>,;])`

type candidateEngine struct{ blregexp.Stdlib }

func (candidateEngine) Compile(expr string) (blregexp.CompiledRegexp, error) {
	re, err := blregexp.Stdlib{}.Compile(expr)
	if err != nil || expr != barePattern {
		return re, err
	}
	return bareMatcher{re}, nil
}

type bareMatcher struct{ blregexp.CompiledRegexp }

var bareAlphabet = func() (table [256]bool) {
	for _, ch := range []byte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-+/.~!@#$%^&*?") {
		table[ch] = true
	}
	return
}()

// The optional left delimiter in the original regexp permits the final 256
// bytes of an oversized run. Compute that offset directly instead of keeping
// hundreds of possible starting positions active at every byte. The standard
// filters still receive exactly the same capture, full match and line context.
func (bareMatcher) FindAllStringSubmatchIndex(s string, n int) [][]int {
	const left = " \t\n\r\f\"'`([{<,;:="
	const right = " \t\n\r\f\"'`)]}>,;"
	var hits [][]int
	for i, prev := 0, 0; i < len(s) && len(hits) != n; {
		if !bareAlphabet[s[i]] {
			i++
			continue
		}
		begin := i
		for i < len(s) && bareAlphabet[s[i]] {
			i++
		}
		if i-begin < 16 {
			continue
		}
		start := max(begin, i-256)
		end := i
		for end < len(s) && end-i < 2 && s[end] == '=' {
			end++
		}
		stop := end
		if stop < len(s) {
			if strings.IndexByte(right, s[stop]) < 0 {
				continue
			}
			stop++
		}
		full := start
		if start > prev && strings.IndexByte(left, s[start-1]) >= 0 {
			full--
		}
		hits = append(hits, []int{full, stop, start, end})
		i, prev = stop, stop
	}
	return hits
}
