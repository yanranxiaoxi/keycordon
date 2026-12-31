// Copyright 2026 XiaoXi <admin@soraharu.com>
// SPDX-License-Identifier: Apache-2.0

package rewrite

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"image"
	"image/png"
	"math/rand"
	"strings"
	"testing"

	"gitlab.soraharu.com/XiaoXi/keycordon/internal/restore"
)

func samplePNG(t testing.TB, size int) []byte {
	t.Helper()
	im := image.NewNRGBA(image.Rect(0, 0, size, size))
	rand.New(rand.NewSource(1)).Read(im.Pix)
	var b bytes.Buffer
	if err := png.Encode(&b, im); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestImageFragments(t *testing.T) {
	a := adapter(t, "/v1/responses")
	data := base64.StdEncoding.EncodeToString(samplePNG(t, 96))
	uri := "data:image/png;base64," + data
	for _, text := range []string{data, "Screenshot: " + uri, "![图](" + uri + ")", `<img src="` + uri + `">`} {
		raw, _ := json.Marshal(map[string]string{"input": text})
		res, err := newRW(false).JSON(t.Context(), a, raw, caller())
		if err != nil || !bytes.Equal(raw, res.Body) || res.BinaryUnitsSkipped != 1 || res.ScanBytes > 128 || res.BinaryBytesSkipped < len(data) {
			t.Fatalf("image changed or scanned: %v skipped=%d scanned=%d", err, res.BinaryUnitsSkipped, res.ScanBytes)
		}
	}
	// Escaped characters, nested JSON and multiple images exercise offset mapping.
	text := "前缀\n" + ghToken + " ![one](" + uri + ")\n" + ghToken + ` <img src="` + uri + `"> ` + ghToken
	inner, _ := json.Marshal(map[string]string{"text": text})
	raw, _ := json.Marshal(map[string]string{"input": string(inner)})
	rw, c := newRW(false), caller()
	for i := 0; i < 2; i++ {
		res, err := rw.JSON(t.Context(), a, raw, c)
		if err != nil || res.Count() != 3 || bytes.Contains(res.Body, []byte(ghToken)) || res.BinaryUnitsSkipped != 2 || bytes.Count(res.Body, []byte(data)) != 2 || !json.Valid(res.Body) {
			t.Fatalf("bad offsets or leak: %v count=%d", err, res.Count())
		}
		if !bytes.Equal(restore.JSON(a, c, res.Body), raw) {
			t.Error("restoration changed original bytes")
		}
		if i == 1 && (res.ScanBytes != 0 || res.Frozen != 3) {
			t.Errorf("memo: frozen=%d bytes=%d", res.Frozen, res.ScanBytes)
		}
	}
}

func TestPNGRejectsAmbiguousData(t *testing.T) {
	data := samplePNG(t, 64)
	encode := base64.StdEncoding.EncodeToString
	meta := []byte("tEXtComment\x00" + ghToken)
	extra := binary.BigEndian.AppendUint32(nil, uint32(len(meta)-4))
	extra = append(extra, meta...)
	extra = binary.BigEndian.AppendUint32(extra, crc32.ChecksumIEEE(meta))
	withMeta := append(append(bytes.Clone(data[:33]), extra...), data[33:]...)
	damaged := bytes.Clone(data)
	damaged[64] ^= 1
	for _, invalid := range []string{encode(withMeta), encode(damaged), encode(data[:len(data)-1]), encode(append(bytes.Clone(data), ghToken...)), encode([]byte(ghToken)), pngPrefix + strings.Repeat("A", 8192), encode(data) + "!"} {
		if plainPNG(invalid) {
			t.Fatal("invalid image accepted")
		}
		u := &unit{text: "prefix data:image/png;base64," + invalid + " tail"}
		res := Result{}
		units := appendTextUnits(nil, u, &res)
		if len(units) != 1 || units[0] != u || res.BinaryUnitsSkipped != 0 {
			t.Fatal("expected original text to reach detector")
		}
	}
}

func TestMultimodalDiagnostics(t *testing.T) {
	a := adapter(t, "/v1/responses")
	data := base64.StdEncoding.EncodeToString(samplePNG(t, 64))
	uri := "data:image/png;base64," + data
	parts := []any{map[string]string{"type": "input_text", "text": "normal text with a few words"}}
	for range 16 {
		parts = append(parts, map[string]string{"type": "input_image", "image_url": uri})
	}
	raw, _ := json.Marshal(map[string]any{"input": []any{map[string]any{"type": "function_call_output", "output": parts}}})
	res, err := newRW(false).JSON(context.Background(), a, raw, caller())
	if err != nil || res.BinaryUnitsSkipped != 16 || res.BinaryBytesSkipped != 16*len(uri) || res.ScanBytes > 1024 || res.LargestUnitPath != "text" || !bytes.Equal(raw, res.Body) {
		t.Fatalf("unexpected stats: %v %d %d %s", err, res.BinaryUnitsSkipped, res.ScanBytes, res.LargestUnitPath)
	}
}

func BenchmarkInlinePNG(b *testing.B) {
	a := adapter(b, "/v1/responses")
	data := base64.StdEncoding.EncodeToString(samplePNG(b, 420))
	raw, _ := json.Marshal(map[string]string{"input": "Screenshot: data:image/png;base64," + data})
	rw := newRW(false)
	rw.Sent = nil
	c := caller()
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := rw.JSON(b.Context(), a, raw, c); err != nil {
			b.Fatal(err)
		}
	}
}

func TestStandaloneImageURIsAndEncodedText(t *testing.T) {
	a := adapter(t, "/v1/responses")
	for _, mime := range []string{"jpeg", "png", "webp", "gif"} {
		// Existing standalone media policy is independent of the image codec.
		uri := "data:image/" + mime + ";base64," + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xf1, 0, 0x81}, 2048))
		raw, _ := json.Marshal(map[string]string{"image_url": uri, "input": ghToken})
		res, err := newRW(false).JSON(t.Context(), a, raw, caller())
		if err != nil || res.BinaryUnitsSkipped != 1 || !bytes.Contains(res.Body, []byte(uri)) || bytes.Contains(res.Body, []byte(ghToken)) {
			t.Fatalf("%s: %v", mime, err)
		}
	}
	// Non-image base64 must still reach the recursive decoder.
	encoded := base64.StdEncoding.EncodeToString([]byte("my token is " + ghToken + " please"))
	raw, _ := json.Marshal(map[string]string{"input": encoded})
	res, err := newRW(false).JSON(t.Context(), a, raw, caller())
	if err != nil || res.BinaryUnitsSkipped != 0 || res.ScanBytes == 0 || res.Count() == 0 || bytes.Contains(res.Body, []byte(encoded)) {
		t.Fatalf("encoded text: %v, %d hits", err, res.Count())
	}
}
