// Copyright 2026 XiaoXi <admin@soraharu.com>
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gitlab.soraharu.com/XiaoXi/keycordon/internal/config"
)

func TestScanErrorLabel(t *testing.T) {
	for err, want := range map[error]string{
		fmt.Errorf("private: %w", context.DeadlineExceeded): "detector: context deadline exceeded",
		fmt.Errorf("private: %w", context.Canceled):         "detector: context canceled",
		errors.New("private"):                               "scan failed",
	} {
		if got := scanErrorLabel(err); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestScanDiagnostics(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		t.Run(fmt.Sprintf("timeout=%t", timeout), func(t *testing.T) {
			ps, up, logs := newProxyLog(t, func(c *config.Config) { c.Limits.ScanTimeout = 5 * time.Second })
			body := []byte(`{"input":"short text","privateField":"` + strings.Repeat("privateValue ", 50) + `"}`)
			compressed := gz(body)
			ctx := context.Background()
			if timeout {
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, time.Unix(0, 0))
				defer cancel()
			}
			req := httptest.NewRequestWithContext(ctx, "POST", "/privatePath/v1/responses?key=privateQuery", bytes.NewReader(compressed))
			req.Header.Set("Content-Encoding", "gzip")
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer privateCredential")
			w := httptest.NewRecorder()
			ps.Config.Handler.ServeHTTP(w, req)
			line := logs.String()
			if timeout {
				if w.Code != http.StatusServiceUnavailable || up.url != "" || !strings.Contains(line, "detector: context deadline exceeded") {
					t.Fatalf("expected timeout without forwarding, status=%d logs=%s", w.Code, line)
				}
			} else if w.Code != http.StatusOK || !strings.Contains(line, "request filtered") {
				t.Fatalf("expected successful scan, status=%d logs=%s", w.Code, line)
			}
			if strings.Contains(line, "private") {
				t.Fatal("scan log included private request data")
			}
			for _, field := range []string{"units", "frozen", "binary_units_skipped", "binary_bytes_skipped", "scan_bytes", "chunks", "largest_unit_bytes", "read_ms", "scan_ms",
				"deduplicated_units", "deduplicated_bytes", "long_encoded_runs", "long_encoded_bytes", "largest_encoded_run_bytes"} {
				fieldMillis(t, line, " "+field+"=")
			}
			if !strings.Contains(line, " largest_unit_path=") || fieldMillis(t, line, " body_bytes=") != int64(len(compressed)) ||
				fieldMillis(t, line, " decoded_bytes=") != int64(len(body)) || fieldMillis(t, line, " scan_timeout_ms=") != 5000 {
				t.Fatalf("incomplete diagnostics: %s", line)
			}
		})
	}
}
