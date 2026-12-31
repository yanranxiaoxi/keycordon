// Copyright 2026 XiaoXi <admin@soraharu.com>
// SPDX-License-Identifier: Apache-2.0

package rewrite

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestScanIndexPromotion(t *testing.T) {
	for _, n := range []int{1, 2, 31, 32, 33, 64} {
		for _, size := range []int{12, 1024, 1025} {
			var idx scanIndex
			var units []*unit
			for i := 0; i < n; i++ {
				units = append(units, &unit{text: strings.Repeat("X", size-2) + fmt.Sprintf("%02d", i)})
			}
			units = append(units, &unit{prefix: "another", text: units[0].text})
			count := len(units)
			units = append(units, units...)
			for i := range units {
				if got := idx.lookup(units, i); got != i%count {
					t.Fatalf("n=%d size=%d index=%d got=%d", n, size, i, got)
				}
			}
		}
	}
}

// Run with -bench Short -benchmem -cpu 1,4. The fresh scans deliberately
// disable memoization; warm runs must replay the entire cached history.
func BenchmarkShort(b *testing.B) {
	a := adapter(b, "/v1/responses")
	for _, tc := range []struct {
		name         string
		count        int
		warm, repeat bool
	}{
		{"single", 1, false, false}, {"singleMemo", 1, true, false}, {"distinct", 24, false, false}, {"repeated", 24, false, true}, {"historyMemo", 24, true, false},
	} {
		b.Run(tc.name, func(b *testing.B) {
			rw, c := newRW(true), caller()
			if !tc.warm {
				rw.Sent = nil
			}
			parts := make([]map[string]string, tc.count)
			for i := range parts {
				suffix := i
				if tc.repeat {
					suffix = 0
				}
				parts[i] = map[string]string{"role": "user", "content": fmt.Sprintf("Explain this short example in plain English. Item %c", 'a'+suffix)}
			}
			raw, err := json.Marshal(map[string]any{"model": "gpt-5", "input": parts})
			if err != nil {
				b.Fatal(err)
			}
			ctx := b.Context()
			if _, err := rw.JSON(ctx, a, raw, c); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					r, err := rw.JSON(ctx, a, raw, c)
					if err != nil || tc.warm && r.Frozen != tc.count || tc.repeat && r.DeduplicatedUnits != tc.count-1 {
						b.Errorf("unexpected rewrite: %v frozen=%d duplicates=%d", err, r.Frozen, r.DeduplicatedUnits)
						return
					}
				}
			})
		})
	}
}
