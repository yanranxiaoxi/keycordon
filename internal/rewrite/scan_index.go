// Copyright 2026 XiaoXi <admin@soraharu.com>
// SPDX-License-Identifier: Apache-2.0

package rewrite

// scanIndex keeps a small bounded list of indices for short messages. Promote
// once when comparing many fields or long common prefixes would be costly.
type scanIndex struct {
	small [32]int
	n     int
	large map[scanKey]int
}

type scanKey struct{ prefix, text string }

// lookup returns i on first sight and the original index on a duplicate.
func (idx *scanIndex) lookup(units []*unit, i int) int {
	if len(units) == 1 {
		return i
	}
	u := units[i]
	key := scanKey{u.prefix, u.text}
	if idx.large == nil {
		if idx.n < len(idx.small) && len(u.text)+len(u.prefix) <= 1024 {
			for _, j := range idx.small[:idx.n] {
				if units[j].prefix == key.prefix && units[j].text == key.text {
					return j
				}
			}
			idx.small[idx.n] = i
			idx.n++
			return i
		}
		idx.large = make(map[scanKey]int, idx.n+1)
		for _, j := range idx.small[:idx.n] {
			idx.large[scanKey{units[j].prefix, units[j].text}] = j
		}
	}
	if j, ok := idx.large[key]; ok {
		return j
	}
	idx.large[key] = i
	return i
}
