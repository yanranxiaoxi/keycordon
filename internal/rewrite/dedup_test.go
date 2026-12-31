// Copyright 2026 XiaoXi <admin@soraharu.com>
// SPDX-License-Identifier: Apache-2.0

package rewrite

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"gitlab.soraharu.com/XiaoXi/keycordon/internal/restore"
)

func TestDuplicateScanContext(t *testing.T) {
	a := adapter(t, "/v1/responses")
	rw, c := newRW(false), caller()
	text := "sample\n" + ghToken + "\n" + strings.Repeat("AbCd", 1024) + "…123 chars truncated…" + strings.Repeat("A", 2048)
	raw, _ := json.Marshal(map[string]any{"input": []any{map[string]string{"text": text}, map[string]string{"text": text}, map[string]string{"text": text}, map[string]string{"output": text}}})
	res, err := rw.JSON(t.Context(), a, raw, c)
	if err != nil {
		t.Fatal(err)
	}
	if res.DeduplicatedUnits != 2 || res.DeduplicatedBytes != 2*len(text) || res.Chunks != 2 || res.LongEncodedRuns != 4 || res.LongEncodedBytes != 12288 || res.LargestEncodedRunBytes != 4096 {
		t.Fatalf("dedup %d, chunks %d, runs %d", res.DeduplicatedUnits, res.Chunks, res.LongEncodedRuns)
	}
	if bytes.Contains(res.Body, []byte(ghToken)) || !bytes.Equal(raw, restore.JSON(a, c, res.Body)) {
		t.Fatal("missing replacement or wrong offsets")
	}
	again, err := rw.JSON(t.Context(), a, raw, c)
	if err != nil || again.Frozen != 4 || again.DeduplicatedUnits != 0 || again.ScanBytes != 0 || !bytes.Equal(again.Body, res.Body) {
		t.Fatal("memo semantics changed")
	}
}

func TestDuplicateEscapes(t *testing.T) {
	a := adapter(t, "/v1/responses")
	raw := []byte(`{"input":[{"text":"中文 ` + ghToken + `"},{"text":"\u4e2d\u6587 ` + ghToken + `"}]}`)
	res, err := newRW(false).JSON(t.Context(), a, raw, caller())
	if err != nil || res.DeduplicatedUnits != 1 || res.Count() != 2 || bytes.Contains(res.Body, []byte(ghToken)) || !json.Valid(res.Body) || !bytes.Contains(res.Body, []byte(`\u4e2d\u6587`)) {
		t.Fatal("decoded duplicate did not preserve raw offsets")
	}
}
