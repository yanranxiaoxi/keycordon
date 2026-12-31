// Copyright 2026 XiaoXi <admin@soraharu.com>
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestExampleMatchesDefaults(t *testing.T) {
	clearOverrides(t)
	c, err := Load("../../keycordon.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c, Default()) {
		t.Fatalf("example config drifted from defaults:\n%+v\n%+v", c, Default())
	}
}

func TestValidate(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.yaml")
	os.WriteFile(bad, []byte("mode: block\nupstream: ftp://x\n"), 0o600)
	if _, err := Load(bad); err == nil {
		t.Fatal("invalid config accepted")
	}
	unknown := filepath.Join(dir, "unknown.yaml")
	os.WriteFile(unknown, []byte("listn: 1\n"), 0o600)
	if _, err := Load(unknown); err == nil {
		t.Fatal("unknown key accepted")
	}
	c := Default()
	if !c.ListenIsLoopback() {
		t.Fatal("default listen must be loopback")
	}
	c.Listen = "0.0.0.0:8318"
	if c.ListenIsLoopback() {
		t.Fatal("0.0.0.0 is not loopback")
	}
}

func TestLimitsValidation(t *testing.T) {
	c := Default()
	base := *c
	for _, mutate := range []func(*Config){
		func(c *Config) { c.Limits.MaxBodyBytes = -1 },
		func(c *Config) { c.Limits.MaxDecodedBytes = -1 },
		func(c *Config) { c.Limits.MaxResponseBytes = -1 },
		func(c *Config) { c.Limits.ScanTimeout = -time.Second },
	} {
		bad := base
		mutate(&bad)
		if err := bad.Validate(); err == nil {
			t.Errorf("negative limit accepted: %+v", bad.Limits)
		}
	}
	// Zero means "use the default", so it must stay valid before applyDefaults
	// has run (Load calls applyDefaults first, but a hand-built Config should
	// not be rejected for leaving them unset).
	if err := Default().Validate(); err != nil {
		t.Fatalf("defaults rejected: %v", err)
	}
}

func TestLimitsDefaults(t *testing.T) {
	c := Default()
	if c.Limits.MaxBodyBytes != 8<<20 {
		t.Errorf("max_body_bytes = %d", c.Limits.MaxBodyBytes)
	}
	if c.Limits.MaxDecodedBytes != 16<<20 {
		t.Errorf("max_decoded_bytes = %d", c.Limits.MaxDecodedBytes)
	}
	if c.Limits.MaxResponseBytes != 16<<20 {
		t.Errorf("max_response_bytes = %d", c.Limits.MaxResponseBytes)
	}
	if c.Limits.MaxJSONDepth != 128 {
		t.Errorf("max_json_depth = %d", c.Limits.MaxJSONDepth)
	}
	if c.Limits.ScanTimeout != 2*time.Second {
		t.Errorf("scan_timeout = %v", c.Limits.ScanTimeout)
	}
}

// TestLogEnvOverrides covers the container case: the config file is baked
// into the image, so the log settings have to be changeable from the
// environment without rebuilding it.
func TestLogEnvOverrides(t *testing.T) {
	clearOverrides(t)
	t.Setenv("KEYCORDON_LOG_LEVEL", "debug")
	t.Setenv("KEYCORDON_LOG_USAGE", "1")
	c, err := Load("../../keycordon.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if c.Log.Level != "debug" || !c.Log.Usage {
		t.Fatalf("env ignored: %+v", c.Log)
	}
	if def := Default(); def.Log.Usage {
		t.Fatal("usage logging must stay off by default")
	}
}

func clearOverrides(t *testing.T) {
	t.Helper()
	for _, name := range []string{"LOG_LEVEL", "LOG_USAGE", "SCAN_TIMEOUT", "MAX_JSON_DEPTH", "MAX_BODY_BYTES", "MAX_DECODED_BYTES", "MAX_RESPONSE_BYTES"} {
		t.Setenv("KEYCORDON_"+name, "")
	}
}

func TestLimitEnvOverrides(t *testing.T) {
	clearOverrides(t)
	path := filepath.Join(t.TempDir(), "limits.yaml")
	if err := os.WriteFile(path, []byte("limits:\n  scan_timeout: 7s\n  max_body_bytes: 12345\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYCORDON_SCAN_TIMEOUT", "  ")
	c, err := Load(path)
	if err != nil || c.Limits.ScanTimeout != 7*time.Second || c.Limits.MaxBodyBytes != 12345 {
		t.Fatalf("empty override changed YAML: %+v, %v", c, err)
	}
	t.Setenv("KEYCORDON_SCAN_TIMEOUT", " 10s ")
	t.Setenv("KEYCORDON_MAX_BODY_BYTES", "32MiB")
	t.Setenv("KEYCORDON_MAX_DECODED_BYTES", "67108864")
	t.Setenv("KEYCORDON_MAX_RESPONSE_BYTES", "512 kib")
	t.Setenv("KEYCORDON_MAX_JSON_DEPTH", "256")
	want := Limits{ScanTimeout: 10 * time.Second, MaxBodyBytes: 32 << 20, MaxDecodedBytes: 64 << 20, MaxResponseBytes: 512 << 10, MaxJSONDepth: 256}
	for _, file := range []string{path, ""} {
		c, err = Load(file)
		if err != nil || c.Limits != want {
			t.Fatalf("%q: %+v, %v", file, c, err)
		}
	}
	if Default().Limits.ScanTimeout != 2*time.Second {
		t.Fatal("environment leaked into SDK defaults")
	}
}

func TestInvalidLimitEnv(t *testing.T) {
	clearOverrides(t)
	for name, values := range map[string][]string{
		"KEYCORDON_SCAN_TIMEOUT":       {"0s", "-1s", "10", "invalid-secret"},
		"KEYCORDON_MAX_JSON_DEPTH":     {"7", "8.5", "9999999999999999999999"},
		"KEYCORDON_MAX_BODY_BYTES":     {"0", "-1", "1.5MiB", "32MB", "GiB"},
		"KEYCORDON_MAX_DECODED_BYTES":  {"9223372036854775807", "8589934592GiB"},
		"KEYCORDON_MAX_RESPONSE_BYTES": {"123invalid", "0B"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, v := range values {
				t.Setenv(name, v)
				if _, err := Load(""); err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "invalid-secret") {
					t.Errorf("%s=%s: %v", name, v, err)
				}
			}
		})
	}
}
