// Copyright 2026 XiaoXi <admin@soraharu.com>
// SPDX-License-Identifier: Apache-2.0

package jsonx

import "unicode/utf8"

// RangeCursor maps decoded spans in document order, without a per-byte index.
// Use one cursor per string in a rewrite. Out-of-order calls rewind safely.
type RangeCursor struct{ raw, decoded int }

func (d *Doc) RawRange(n *Node, from, to int) (int, int) {
	var cur RangeCursor
	return cur.Map(d, n, from, to)
}

func (c *RangeCursor) Map(d *Doc, n *Node, from, to int) (int, int) {
	base := n.Start + 1
	if !n.escaped {
		return base + from, base + to
	}
	if from < c.decoded {
		*c = RangeCursor{}
	}
	b := d.RawBody(n)
	start := -1
	for c.raw < len(b) {
		width, decoded := 1, 1
		if b[c.raw] == '\\' {
			r, w := escape(b[c.raw:])
			width, decoded = w, utf8.RuneLen(r)
		} else if b[c.raw] >= utf8.RuneSelf {
			_, width = utf8.DecodeRune(b[c.raw:])
			decoded = width
		}
		if start < 0 && c.decoded+decoded > from {
			start = base + c.raw
			if to <= from {
				return start, start
			}
		}
		c.raw += width
		c.decoded += decoded
		if start >= 0 && c.decoded >= to {
			return start, base + c.raw
		}
	}
	if start < 0 {
		start = base + len(b)
	}
	return start, base + len(b)
}

// RawBody returns the raw (still escaped) bytes between a String node's quotes.
func (d *Doc) RawBody(n *Node) []byte {
	return d.Raw[n.Start+1 : n.End-1]
}

// AppendEscaped appends s to dst as the body of a JSON string (no quotes).
// Only characters that JSON requires to be escaped are escaped, so the
// output of a placeholder made of [A-Za-z0-9_<>] is byte-identical to its
// input. That keeps rewritten requests stable across turns.
func AppendEscaped(dst []byte, s string) []byte {
	const hex = "0123456789abcdef"
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"' || c == '\\':
			dst = append(dst, '\\', c)
		case c == '\n':
			dst = append(dst, '\\', 'n')
		case c == '\r':
			dst = append(dst, '\\', 'r')
		case c == '\t':
			dst = append(dst, '\\', 't')
		case c < 0x20:
			dst = append(dst, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xF])
		default:
			dst = append(dst, c)
		}
	}
	return dst
}

// Walk calls fn for every String leaf (object values and array elements, not
// keys) with its path. Paths are built from object keys and "[]" for array
// elements, e.g. ["messages", "[]", "content"]. parents[i] is the container
// that path[i] indexes into. fn must not retain path or parents.
func Walk(root *Node, fn func(path []string, n *Node, parents []*Node)) {
	var path []string
	var parents []*Node
	var rec func(n *Node)
	rec = func(n *Node) {
		switch n.Kind {
		case String:
			fn(path, n, parents)
		case Object:
			parents = append(parents, n)
			for _, m := range n.Members {
				path = append(path, m.Key)
				rec(m.Value)
				path = path[:len(path)-1]
			}
			parents = parents[:len(parents)-1]
		case Array:
			parents = append(parents, n)
			for _, e := range n.Elems {
				path = append(path, "[]")
				rec(e)
				path = path[:len(path)-1]
			}
			parents = parents[:len(parents)-1]
		}
	}
	rec(root)
}
