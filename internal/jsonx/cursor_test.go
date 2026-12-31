// Copyright 2026 XiaoXi <admin@soraharu.com>
// SPDX-License-Identifier: Apache-2.0

package jsonx

import "testing"

func TestRangeCursor(t *testing.T) {
	raw := []byte(`"A\n\u4e2d\ud83d\ude80键\ud800Z"`)
	d, err := Parse(raw, 32)
	if err != nil {
		t.Fatal(err)
	}
	if d.Root.Str != "A\n中🚀键�Z" {
		t.Fatal(d.Root.Str)
	}
	var cur RangeCursor
	for _, tc := range []struct {
		a, b int
		want string
	}{{0, 1, "A"}, {1, 2, `\n`}, {3, 4, `\u4e2d`}, {6, 8, `\ud83d\ude80`}, {9, 12, "键"}, {12, 15, `\ud800`}, {15, 16, "Z"}, {16, 20, ""}, {2, 9, `\u4e2d\ud83d\ude80`}, {2, 2, ""}} {
		a, b := cur.Map(d, d.Root, tc.a, tc.b)
		if got := string(raw[a:b]); got != tc.want {
			t.Fatalf("%d:%d: %q want %q", tc.a, tc.b, got, tc.want)
		}
	}
}
