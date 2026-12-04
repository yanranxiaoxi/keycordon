// Copyright 2026 XiaoXi <admin@soraharu.com>
// SPDX-License-Identifier: Apache-2.0

// Package license holds no code: its test keeps the files Apache-2.0 requires
// to travel with a distributed binary from going missing.
package license

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const root = "../.."

func TestLicenseFiles(t *testing.T) {
	lic, err := os.ReadFile(filepath.Join(root, "LICENSE"))
	if err != nil {
		t.Fatalf("LICENSE: %v", err)
	}
	body := string(lic)
	for _, want := range []string{
		"Apache License",
		"Version 2.0, January 2004",
		"END OF TERMS AND CONDITIONS",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("LICENSE lacks %q", want)
		}
	}
	// The appendix must be filled in, not left as the template.
	for _, placeholder := range []string{"[yyyy]", "[name of copyright owner]"} {
		if strings.Contains(body, placeholder) {
			t.Errorf("LICENSE still holds the template placeholder %s", placeholder)
		}
	}

	notices, err := os.ReadFile(filepath.Join(root, "THIRD-PARTY-NOTICES.md"))
	if err != nil {
		t.Fatalf("THIRD-PARTY-NOTICES.md: %v", err)
	}
	text := string(notices)
	for _, want := range []string{"betterleaks", "MPL-2.0", "hashicorp/go-version"} {
		if !strings.Contains(text, want) {
			t.Errorf("notices lack %q", want)
		}
	}

	// The image is a distribution of the binary, so it must carry both.
	dockerfile, err := os.ReadFile(filepath.Join(root, "Dockerfile"))
	if err != nil {
		t.Fatalf("Dockerfile: %v", err)
	}
	if !strings.Contains(string(dockerfile), "COPY LICENSE") {
		t.Error("the image does not carry LICENSE")
	}
	if !strings.Contains(string(dockerfile), "org.opencontainers.image.licenses") {
		t.Error("the image has no licenses label")
	}
}

// TestEveryGoFileHasSPDX catches a new file arriving without a header, which
// is the usual way a repository's licensing drifts out of date.
func TestEveryGoFileHasSPDX(t *testing.T) {
	var missing []string
	err := filepath.Walk(root, func(path string, info fs.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			if info.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		if !strings.Contains(string(body), "SPDX-License-Identifier: Apache-2.0") {
			missing = append(missing, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(missing) > 0 {
		t.Errorf("%d Go files without an SPDX header: %v", len(missing), missing)
	}
}

// TestBilingualReadme keeps the two READMEs from drifting apart. Both must
// exist, both must link to each other, and they must carry the same number of
// top-level sections: a section added to one and not the other is how a
// translated document silently falls behind.
func TestBilingualReadme(t *testing.T) {
	en, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatalf("README.md: %v", err)
	}
	zh, err := os.ReadFile(filepath.Join(root, "README.zh-Hans.md"))
	if err != nil {
		t.Fatalf("README.zh-Hans.md: %v", err)
	}

	if !strings.Contains(string(en), "](./README.zh-Hans.md)") {
		t.Error("README.md has no link to the Chinese version")
	}
	if !strings.Contains(string(zh), "](./README.md)") {
		t.Error("README.zh-Hans.md has no link to the English version")
	}

	count := func(b []byte) int {
		n := 0
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "## ") {
				n++
			}
		}
		return n
	}
	if a, b := count(en), count(zh); a != b {
		t.Errorf("section count differs: README.md has %d, README.zh-Hans.md has %d", a, b)
	}
}
