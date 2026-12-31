// Copyright 2026 XiaoXi <admin@soraharu.com>
// SPDX-License-Identifier: Apache-2.0

package rewrite

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"io"
	"strings"
)

func (r *Result) skipBinary(n int) {
	r.BinaryUnitsSkipped++
	r.BinaryBytesSkipped += n
}

func (r *Result) observeUnit(u *unit) {
	// Diagnostic only: base64-shaped runs are not proof of binary content.
	const threshold = 2048
	if len(u.text) >= threshold {
		for i := 0; i < len(u.text); {
			if !isEncodedByte(u.text[i]) {
				i++
				continue
			}
			start := i
			for i < len(u.text) && isEncodedByte(u.text[i]) {
				i++
			}
			if size := i - start; size >= threshold {
				r.LongEncodedRuns++
				r.LongEncodedBytes += size
				r.LargestEncodedRunBytes = max(r.LargestEncodedRunBytes, size)
			}
		}
	}
	if len(u.text) <= r.LargestUnitBytes {
		return
	}
	r.LargestUnitBytes = len(u.text)
	// A JSON key can itself contain private data. Emit only fixed categories.
	switch u.prefix {
	case `"input": "`:
		r.LargestUnitPath = "input"
	case `"output": "`:
		r.LargestUnitPath = "output"
	case `"text": "`:
		r.LargestUnitPath = "text"
	case `"content": "`:
		r.LargestUnitPath = "content"
	case `"arguments": "`:
		r.LargestUnitPath = "arguments"
	case `"data": "`:
		r.LargestUnitPath = "data"
	case `"image_url": "`:
		r.LargestUnitPath = "image_url"
	default:
		r.LargestUnitPath = "other"
	}
}

func (r *Result) observeTexts(texts []string) {
	r.Chunks = len(texts)
	for _, text := range texts {
		r.ScanBytes += len(text)
	}
}

// A long PNG may appear as bare base64 or inside Markdown, HTML or tool
// output. Split only complete candidates; do not modify the source document.
const pngPrefix = "iVBORw0KGgo"
const minImageBytes = 4096

func appendTextUnits(units []*unit, u *unit, r *Result) []*unit {
	s := u.text
	// Avoid multiplying a large, untrusted property name across fragments.
	if len(s) < minImageBytes || len(u.prefix) > 256 {
		return append(units, u)
	}
	start := 0
	add := func(end int) {
		if end > start {
			part := *u
			part.text = s[start:end]
			part.offset = start
			units = append(units, &part)
		}
	}
	for pos := 0; pos < len(s); {
		i := strings.Index(s[pos:], pngPrefix)
		if i < 0 {
			break
		}
		i += pos
		pos = i + len(pngPrefix)
		// Bare base64 must occupy the whole field. In mixed text require an
		// explicit image media type, not just a magic sequence inside a token.
		const header = "data:image/png;base64,"
		left := i
		if i != 0 {
			if i < len(header) || !strings.EqualFold(s[i-len(header):i], header) {
				continue
			}
			left -= len(header)
		}
		for pos < len(s) && isEncodedByte(s[pos]) {
			pos++
		}
		if pos-i < minImageBytes || (i == 0 && pos != len(s)) || (pos < len(s) && !strings.ContainsRune(" \t\r\n)\"'`>]", rune(s[pos]))) {
			continue
		}
		if !plainPNG(s[i:pos]) {
			continue
		}
		add(left)
		r.skipBinary(pos - left)
		start = pos
	}
	if start == 0 {
		return append(units, u)
	}
	add(len(s))
	return units
}

func isEncodedByte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '='
}

// Only accept ordinary non-interlaced 8-bit raster PNGs with no metadata,
// palette, extra streams or trailing bytes. Check the decoded row layout
// without allocating a pixel buffer. On any doubt the normal detector runs.
func plainPNG(s string) bool {
	data, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(data) < 45 || !bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")) {
		return false
	}
	data = data[8:]
	var row, rows int
	// Compact IDAT chunks into the already consumed portion of the decoded buffer.
	compressed := data[:0]
	for len(data) >= 12 {
		length := binary.BigEndian.Uint32(data)
		if uint64(length) > uint64(len(data)-12) {
			return false
		}
		n := int(length)
		chunk := data[4 : 8+n]
		value := chunk[4:]
		if crc32.ChecksumIEEE(chunk) != binary.BigEndian.Uint32(data[8+n:]) {
			return false
		}
		data = data[12+n:]
		switch string(chunk[:4]) {
		case "IHDR":
			if row != 0 || n != 13 || value[8] != 8 || value[10] != 0 || value[11] != 0 || value[12] != 0 {
				return false
			}
			channels := map[byte]int{0: 1, 2: 3, 4: 2, 6: 4}[value[9]]
			w, h := binary.BigEndian.Uint32(value), binary.BigEndian.Uint32(value[4:])
			if channels == 0 || w == 0 || h == 0 || w > 16384 || h > 16384 {
				return false
			}
			row, rows = int(w)*channels+1, int(h)
			size := int64(row) * int64(rows)
			if size > 32<<20 || size > int64(len(s))*64 {
				return false
			}
		case "IDAT":
			if row == 0 {
				return false
			}
			compressed = append(compressed, value...)
		case "IEND":
			if n != 0 || len(data) != 0 || len(compressed) == 0 {
				return false
			}
			src := bytes.NewReader(compressed)
			z, err := zlib.NewReader(src)
			if err != nil {
				return false
			}
			defer z.Close()
			buf := make([]byte, row)
			for range rows {
				if _, err := io.ReadFull(z, buf); err != nil || buf[0] > 4 {
					return false
				}
			}
			n, err := z.Read(buf[:1])
			return n == 0 && err == io.EOF && src.Len() == 0
		default:
			return false
		}
	}
	return false
}
