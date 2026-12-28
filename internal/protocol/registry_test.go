// Copyright 2026 XiaoXi <admin@soraharu.com>
// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadAndMatch(t *testing.T) {
	r, err := Load(Options{})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		method, path string
		upgrade      bool
		want         string
	}{
		{"POST", "/v1/chat/completions", false, "openai-chat"},
		{"POST", "/api/paas/v4/chat/completions", false, "openai-chat"},
		{"POST", "//v1//chat/completions/", false, "openai-chat"},
		{"POST", "/V1/Chat/Completions", false, "openai-chat"},
		{"POST", "/v1/completions", false, "openai-completions"},
		{"POST", "/v1/responses", false, "openai-responses"},
		{"POST", "/backend-api/codex/responses", false, "openai-responses"},
		{"POST", "/v1/responses/compact", false, "openai-responses"},
		{"POST", "/v1/responses/input_tokens", false, "openai-responses"},
		{"GET", "/v1/responses", true, "websocket-ai"},
		{"POST", "/v1/messages", false, "anthropic-messages"},
		{"POST", "/v1/messages/count_tokens", false, "anthropic-messages"},
		{"POST", "/v1/messages/batches", false, "anthropic-batches"},
		{"POST", "/v1/projects/p/locations/us-east5/publishers/anthropic/models/claude-sonnet-4@20250514:streamRawPredict", false, "anthropic-messages"},
		{"POST", "/v1beta/models/gemini-2.5-pro:streamGenerateContent", false, "gemini"},
		{"POST", "/v1beta/models/gemini-2.5-pro:generateContent", false, "gemini"},
		{"POST", "/v1/projects/p/locations/global/publishers/google/models/gemini-2.5-flash:generateContent", false, "gemini"},
		{"POST", "/v1beta/tunedModels/foo/models/x:countTokens", false, "gemini"},
		{"POST", "/v1internal:streamGenerateContent", false, "gemini-cli"},
		{"POST", "/v1/embeddings", false, "openai-embeddings"},
		{"POST", "/v1/images/edits", false, "openai-images"},
		{"POST", "/v1/videos", false, "openai-videos"},
		{"POST", "/v1/videos/video_123/remix", false, "openai-videos"},
		{"POST", "/v1/audio/transcriptions", false, "openai-audio-transcription"},
		{"POST", "/v1/systemone", false, "litellm-systemone"},
		{"POST", "/v1/decisions", false, "litellm-decisions"},
		{"POST", "/api/chat", false, "ollama-chat"},
		// xAI's own TTS and Codex's standalone search (CLIProxyAPI routes).
		{"POST", "/v1/tts", false, "xai-tts"},
		{"POST", "/v1/alpha/search", false, "codex-alpha-search"},
		{"POST", "/backend-api/codex/alpha/search", false, "codex-alpha-search"},
		// Muse Code CLI relays: only the two POST routes carry user text;
		// the GETs are model and config listings.
		{"POST", "/muse-code/search", false, "muse-code"},
		{"POST", "/muse-code/browser_open", false, "muse-code"},
		{"GET", "/muse-code/config", false, ""},
		{"GET", "/muse-code/models", false, ""},
		// Realtime HTTP control endpoints cannot be filtered.
		{"POST", "/v1/realtime", false, "openai-realtime-http"},
		{"POST", "/v1/realtime/calls", false, "openai-realtime-http"},
		{"POST", "/v1/realtime/calls/abc/hangup", false, "openai-realtime-http"},
		{"POST", "/v1/realtime/client_secrets", false, "openai-realtime-http"},
		{"GET", "/v1/realtime/translations", false, "openai-realtime-http"},
		{"POST", "/v1/live", false, "openai-realtime-http"},
		{"GET", "/v1/live/call_1", false, ""},
		{"GET", "/v1/live/call_1", true, "websocket-ai"},
		{"GET", "/v1/realtime/calls/call_1", true, "websocket-ai"},
		{"GET", "/v1/realtime/calls/call_1", false, ""},
		{"GET", "/v1/realtime", true, "websocket-ai"},
		{"GET", "/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent", true, "websocket-ai"},
		{"GET", "/v1/models", false, ""},
		{"GET", "/v1/videos/video_123", false, ""},
		{"POST", "/v1/files", false, ""},
		{"GET", "/v1/chat/completions", false, ""},
		{"POST", "/v0/management/config", false, ""},
	}
	for _, c := range cases {
		a := r.Match(c.method, c.path, c.upgrade)
		got := ""
		if a != nil {
			got = a.ID
		}
		if got != c.want {
			t.Errorf("%s %s upgrade=%v: got %q want %q", c.method, c.path, c.upgrade, got, c.want)
		}
	}
}

func TestExtendsMerge(t *testing.T) {
	r, err := Load(Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range r.Adapters() {
		if a.ID == "gemini-cli" {
			if len(a.Frozen) < 30 || len(a.Payload) == 0 || len(a.Deltas) != 4 || !a.JSONArrayStream {
				t.Fatalf("gemini-cli not merged: frozen=%d payload=%d deltas=%d", len(a.Frozen), len(a.Payload), len(a.Deltas))
			}
			if a.Instruction == nil || a.Instruction.Path != "request.systemInstruction|request.system_instruction" {
				t.Fatal("instruction not taken from child")
			}
			return
		}
	}
	t.Fatal("gemini-cli missing")
}

func TestExtraDirOverride(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "x.yaml"), []byte(`
id: openai-chat
extends: [_common]
match:
  - method: POST
    path_suffix: /my/chat
---
id: custom-ai
extends: [_common]
match:
  - method: POST
    path_suffix: /chat/completions
`), 0o600)
	r, err := Load(Options{ExtraDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if a := r.Match("POST", "/x/my/chat", false); a == nil || a.ID != "openai-chat" {
		t.Fatalf("override not applied: %v", a)
	}
	if a := r.Match("POST", "/v1/chat/completions", false); a == nil || a.ID != "custom-ai" {
		t.Fatalf("new adapter should win: %v", a)
	}
	if _, err := Load(Options{Enabled: []string{"nope"}}); err == nil {
		t.Fatal("unknown enabled adapter accepted")
	}
}

// fullScanExceptions are the adapters that scan every string because the
// provider's request shape is not known, not because full scanning is the
// right design. They are recorded in design.md 4.7.1 and marked with a
// "full-scan exception:" comment in their YAML.
//
// A new entry here must come with a row in that table: full scanning is safe
// but costs more than it needs to, and the whole point of the record is that
// someone can switch it to a `fields` list the day the shape is known.
var fullScanExceptions = map[string]bool{
	"muse-code": true,
}

func TestFullScanExceptionsAreRecorded(t *testing.T) {
	r, err := Load(Options{})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile("../../docs/design.md")
	if err != nil {
		t.Fatal(err)
	}
	// Only the 4.7.1 section counts: appendix B also has a row per adapter,
	// and matching there would hide a missing 4.7.1 record.
	design := string(doc)
	start := strings.Index(design, "### 4.7.1 ")
	end := strings.Index(design[start:], "### 4.8 ")
	if start < 0 || end < 0 {
		t.Fatal("design.md 4.7.1 section not found")
	}
	section := design[start : start+end]

	for _, a := range r.Adapters() {
		if a.Scan != ScanAllStrings {
			continue
		}
		recorded := strings.Contains(section, "| `"+a.ID+"` |")
		if fullScanExceptions[a.ID] {
			if !recorded {
				t.Errorf("%s is a full-scan exception with no row in design.md 4.7.1", a.ID)
			}
			continue
		}
		// Everything else is a conversation protocol, where scanning all
		// strings is the design (design.md 4.2), not a compromise. Guard the
		// list from silently growing into one though: each exception has to
		// be added here on purpose.
		if recorded {
			t.Errorf("%s has a 4.7.1 row but is not in fullScanExceptions", a.ID)
		}
	}
}

// TestExceptionYAMLIsMarked keeps the marker next to the code, so grepping
// the rule set finds the same list the design doc holds.
func TestExceptionYAMLIsMarked(t *testing.T) {
	data, err := os.ReadFile("protocols/30-prompt-only.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for id := range fullScanExceptions {
		if !strings.Contains(string(data), "# full-scan exception:") {
			t.Errorf("%s: no \"full-scan exception:\" marker in 30-prompt-only.yaml", id)
		}
		_ = id
	}
}
