// Copyright 2026 XiaoXi <admin@soraharu.com>
// SPDX-License-Identifier: Apache-2.0

package detector

import (
	"math/rand"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func TestBareMatcherParity(t *testing.T) {
	if !strings.Contains(string(builtinRules), "regex = '''"+barePattern+"'''") {
		t.Fatal("fast path no longer matches the embedded rule")
	}
	ref := regexp.MustCompile(barePattern)
	fast, err := candidateEngine{}.Compile(barePattern)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := fast.(bareMatcher); !ok {
		t.Fatal("fast matcher not selected")
	}
	check := func(s string, n int) {
		t.Helper()
		want := ref.FindAllStringSubmatchIndex(s, n)
		got := fast.FindAllStringSubmatchIndex(s, n)
		if !reflect.DeepEqual(want, got) {
			t.Fatalf("%q limit %d: got %v want %v", s, n, got, want)
		}
	}
	for _, size := range []int{0, 15, 16, 17, 255, 256, 257, 258, 4096} {
		run := strings.Repeat("a", size)
		for _, pad := range []string{"", "=", "==", "==="} {
			check("\""+run+pad+"\""+run+";"+run+pad, -1)
		}
	}
	rng := rand.New(rand.NewSource(15))
	const chars = "abcXYZ123_-+/.~!@#$%^&*?"
	for range 300 {
		var b strings.Builder
		for range 4 {
			b.WriteByte(byte(rng.Intn(256)))
			for range rng.Intn(330) {
				b.WriteByte(chars[rng.Intn(len(chars))])
			}
			b.WriteString([]string{" ", "\f", "\t", "…", "\n", "=", ":", "==;", "'", "[]", "|"}[rng.Intn(11)])
		}
		check(b.String(), rng.Intn(6)-2)
	}
}

func BenchmarkBareRun(b *testing.B) {
	re, _ := candidateEngine{}.Compile(barePattern)
	s := strings.Repeat("zQr8GhP9", 4096) + "\""
	b.SetBytes(int64(len(s)))
	b.ResetTimer()
	for b.Loop() {
		re.FindAllStringSubmatchIndex(s, -1)
	}
}
