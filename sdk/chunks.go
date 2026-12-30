// Copyright 2026 XiaoXi <admin@soraharu.com>
// SPDX-License-Identifier: Apache-2.0

package sdk

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"

	"gitlab.soraharu.com/XiaoXi/keycordon/internal/jsonx"
	"gitlab.soraharu.com/XiaoXi/keycordon/internal/protocol"
	"gitlab.soraharu.com/XiaoXi/keycordon/internal/restore"
	"gitlab.soraharu.com/XiaoXi/keycordon/internal/vault"
)

// chunks handles hosts that require one output per complete JSON or SSE chunk.
// Unlike a buffered Stream, it cannot defer the entire event until the next call.
type chunks struct {
	a       *protocol.Adapter
	lookup  restore.Lookup
	pending map[string]string
}

// Apply accepts complete JSON objects or complete SSE events with single-line data.
func (c *chunks) Apply(b []byte) []byte {
	if bytes.HasPrefix(bytes.TrimSpace(b), []byte("{")) {
		return c.payload(b, "")
	}
	var out bytes.Buffer
	var name string
	for len(b) > 0 {
		i := bytes.IndexAny(b, "\r\n")
		if i < 0 {
			i = len(b)
		}
		text := b[:i]
		b = b[i:]
		var term []byte
		if len(b) > 0 {
			size := 1
			if bytes.HasPrefix(b, []byte("\r\n")) {
				size = 2
			}
			term = b[:size]
			b = b[size:]
		}
		switch {
		case len(text) == 0:
			name = ""
		case bytes.HasPrefix(text, []byte("event:")):
			name = string(bytes.TrimSpace(text[6:]))
		case bytes.HasPrefix(text, []byte("data:")):
			out.Write(text[:5])
			text = c.payload(text[5:], name)
		}
		out.Write(text)
		out.Write(term)
	}
	return out.Bytes()
}

func (c *chunks) payload(b []byte, name string) []byte {
	if len(c.pending) == 0 && !bytes.Contains(b, []byte("<")) && !bytes.Contains(b, []byte(`\u003`)) {
		return b
	}
	doc, err := jsonx.Parse(b, 512)
	if err != nil {
		return b
	}
	if name == "" {
		name = doc.Root.GetString("type")
	}
	var edits []jsonx.Edit
	change := func(n *jsonx.Node, v string) {
		if v != n.Str {
			edits = append(edits, jsonx.Edit{Start: n.Start + 1, End: n.End - 1, Text: jsonx.AppendEscaped(nil, v)})
		}
	}
	jsonx.Walk(doc.Root, func(path []string, n *jsonx.Node, parents []*jsonx.Node) {
		if c.a.Skip.Match(path, parents, n) {
			return
		}
		for i, d := range c.a.Deltas {
			if (d.Event != "" && d.Event != name) || !d.Field.Match(path, parents, n) {
				continue
			}
			if d.Kind == protocol.KindReasoning {
				return
			}
			key := c.streamKey(i, doc.Root, path, parents, n)
			text := c.pending[key] + n.Str
			delete(c.pending, key)
			tail := text[len(text)-vault.PendingTail(text):]
			value, _ := restore.Text(c.lookup, text, d.Kind == protocol.KindJSONFragment)
			if tail != "" && len(c.pending) < 32 && len(key) <= 1024 {
				c.pending[key] = strings.Clone(tail)
				value = strings.TrimSuffix(value, tail)
			}
			if value != n.Str {
				change(n, value)
			}
			return
		}
		if v, ok := restore.Text(c.lookup, n.Str, json.Valid([]byte(n.Str))); ok {
			change(n, v)
		}
	})
	if c.a.EndEvents[name] {
		clear(c.pending)
	}
	out, err := jsonx.Apply(b, edits)
	if err != nil {
		return b
	}
	return out
}

// Distinguish parallel choices, tool calls and protocol-specific output IDs.
func (c *chunks) streamKey(rule int, root *jsonx.Node, path []string, parents []*jsonx.Node, n *jsonx.Node) string {
	parts := []string{strconv.Itoa(rule)}
	for i, seg := range path {
		if seg != "[]" {
			parts = append(parts, seg)
			continue
		}
		child := n
		if i+1 < len(parents) {
			child = parents[i+1]
		}
		if idx := child.Get("index"); idx != nil && idx.Kind == jsonx.Number {
			parts = append(parts, "#"+idx.Str)
			continue
		}
		for j, e := range parents[i].Elems {
			if e == child {
				parts = append(parts, strconv.Itoa(j))
				break
			}
		}
	}
	for _, key := range c.a.StreamKeys {
		if v := root.Get(key); v != nil {
			parts = append(parts, key, v.Str)
		}
	}
	encoded, _ := json.Marshal(parts)
	return string(encoded)
}
