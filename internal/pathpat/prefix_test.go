// Copyright 2026 XiaoXi <admin@soraharu.com>
// SPDX-License-Identifier: Apache-2.0

package pathpat

import (
	"testing"

	"gitlab.soraharu.com/XiaoXi/keycordon/internal/jsonx"
)

// Compare the single traversal with exact matching at each possible depth.
func TestPrefixMatchesAncestors(t *testing.T) {
	d, err := jsonx.Parse([]byte(`{"input":[{"type":"tool","output":{"text":"value","nested":["item"]}},{"type":"other","output":"direct"}],"meta":{"text":"hello"}}`), 32)
	if err != nil {
		t.Fatal(err)
	}
	for _, expr := range []string{"**", "*", "?input", "input.[]", "input.[].?type=tool", "**.?type!=tool.output", "**.output.**.[]", "**.text", "*.**.nested", "input.[].*.text", "**.?missing", "input.**.out*", "input.[].output.**.?text", "**.**.absent"} {
		p := MustCompile(expr)
		jsonx.Walk(d.Root, func(path []string, leaf *jsonx.Node, parents []*jsonx.Node) {
			want := p.Match(path, parents, leaf)
			for i, parent := range parents {
				want = want || p.Match(path[:i], parents[:i], parent)
			}
			if p.MatchPrefix(path, parents, leaf) != want {
				t.Errorf("%s at %v: expected %t", expr, path, want)
			}
		})
	}
}
