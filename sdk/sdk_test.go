// Copyright 2026 XiaoXi <admin@soraharu.com>
// SPDX-License-Identifier: Apache-2.0

package sdk_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"gitlab.soraharu.com/XiaoXi/keycordon/sdk"
)

func TestProtection(t *testing.T) {
	e, err := sdk.New()
	if err != nil {
		t.Fatal(err)
	}
	token := "ghp_" + "aB9x2QdM8sZk4Wp7Hn3Yv6Lf1Rg5Ct0Ju2Xe"
	for path, body := range map[string]string{
		"/v1/chat/completions":                 `{"messages":[{"role":"user","content":"token %"}]}`,
		"/v1/responses":                        `{"input":"token %"}`,
		"/v1/messages":                         `{"messages":[{"role":"user","content":"token %"}]}`,
		"/v1beta/models/model:generateContent": `{"contents":[{"role":"user","parts":[{"text":"token %"}]}]}`,
	} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			raw := []byte(strings.ReplaceAll(body, "%", token))
			s, b, err := e.Rewrite(t.Context(), path, raw)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if bytes.Contains(b, []byte(token)) || !bytes.Contains(b, []byte("SECRET_")) {
				t.Fatal("unmasked")
			}
			other, _, err := e.Rewrite(t.Context(), path, raw)
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			if !bytes.Equal(other.RestoreJSON(b), b) {
				t.Fatal("cross session")
			}
			if !bytes.Contains(s.RestoreJSON(b), []byte(token)) {
				t.Fatal("not restored")
			}
			if path == "/v1/chat/completions" {
				var doc struct{ Messages []struct{ Content string } }
				if err := json.Unmarshal(b, &doc); err != nil {
					t.Fatal(err)
				}
				text := doc.Messages[len(doc.Messages)-1].Content
				for _, prefix := range []string{"", "data: "} {
					var joined strings.Builder
					for _, r := range text {
						piece, _ := json.Marshal(string(r))
						chunk := fmt.Sprintf(`%s{"choices":[{"index":0,"delta":{"content":%s}}]}`, prefix, piece)
						out := s.RestoreChunk([]byte(chunk))
						var d struct {
							Choices []struct{ Delta struct{ Content string } }
						}
						if err := json.Unmarshal(out[len(prefix):], &d); err != nil {
							t.Fatal(err)
						}
						joined.WriteString(d.Choices[0].Delta.Content)
					}
					if joined.String() != "token "+token {
						t.Fatal("split placeholder")
					}
				}
			}
			s.Close()
			if !bytes.Equal(s.RestoreJSON(b), b) {
				t.Fatal("session retained")
			}
		})
	}
}
func TestReject(t *testing.T) {
	e, err := sdk.New()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		ctx  context.Context
		path string
		body []byte
		want error
	}{{ctx, "/v1/messages", []byte(`{}`), context.Canceled}, {t.Context(), "/unknown", []byte(`{}`), sdk.ErrUnsupported}, {t.Context(), "/v1/messages", []byte(`[]`), sdk.ErrInvalid}, {t.Context(), "/v1/messages", make([]byte, 17<<20), sdk.ErrTooLarge}} {
		s, b, err := e.Rewrite(tc.ctx, tc.path, tc.body)
		if !errors.Is(err, tc.want) || s != nil || b != nil {
			t.Fatalf("unexpected result: %v", err)
		}
	}
}
