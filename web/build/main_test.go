package main

import (
	"crypto/sha256"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateBase(t *testing.T) {
	for _, base := range []string{
		defaultBase,
		"https://example.invalid/",
		"https://example.invalid:8443/a/b/",
		"https://example.invalid/%E6%A4%9C%E8%A8%BC/",
		"http://127.0.0.1:4173/tc-sign/",
	} {
		if err := validateBase(base); err != nil {
			t.Errorf("有効な -base %q が拒否されました: %v", base, err)
		}
	}
	for _, base := range []string{
		"", "/tc-sign/", "https:///tc-sign/", "https://example.invalid", "https://example.invalid/tc-sign",
		"http://example.invalid:4173/tc-sign/", "http://127.0.0.1/tc-sign/", "http://localhost:4173/tc-sign/",
		"http://127.0.0.1:0/tc-sign/", "http://127.0.0.1:65536/tc-sign/", "http://127.0.0.1:no/tc-sign/",
		"https://example.invalid:/tc-sign/", "https://*.example.invalid/tc-sign/", "https://user@example.invalid/tc-sign/",
		"https://example.invalid/?q=/", "https://example.invalid/#/", "https://example.invalid/%zz/",
		"https://example.invalid/a b/", "https://example.invalid/a\nb/", `https://example.invalid/"/`,
		"https://example.invalid/;connect-src/", "https://example.invalid/,/", `https://example.invalid/\x/`,
	} {
		if err := validateBase(base); err == nil {
			t.Errorf("無効な -base %q が受理されました", base)
		}
	}
}

func TestRenderIndexCSP(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ base, want, label string }{
		{
			defaultBase,
			"default-src 'none'; script-src https://tik-choco.github.io/tc-sign/ 'wasm-unsafe-eval'; style-src https://tik-choco.github.io/tc-sign/; connect-src https://tik-choco.github.io/tc-sign/; worker-src blob:; base-uri 'none'; form-action 'none'",
			"tik-choco.github.io/tc-sign/",
		},
		{
			"http://127.0.0.1:4173/tc-sign/",
			"default-src 'none'; script-src http://127.0.0.1:4173/tc-sign/ 'wasm-unsafe-eval'; style-src http://127.0.0.1:4173/tc-sign/; connect-src http://127.0.0.1:4173/tc-sign/; worker-src blob:; base-uri 'none'; form-action 'none'",
			"127.0.0.1:4173/tc-sign/",
		},
	} {
		rendered := string(renderIndex(source, tc.base))
		_, rest, found := strings.Cut(rendered, `<meta http-equiv="Content-Security-Policy" content="`)
		value, _, closed := strings.Cut(rest, `">`)
		if !found || !closed || html.UnescapeString(value) != tc.want {
			t.Errorf("%s の CSP が一致しません\n実際: %s\n期待: %s", tc.base, value, tc.want)
		}
		if strings.Contains(rendered, "__MISTSIGN_BASE") {
			t.Errorf("%s の HTML に置換用の目印が残っています", tc.base)
		}
		if !strings.Contains(rendered, "ページ自身のファイル("+tc.label+" の下)") {
			t.Errorf("%s が説明文に反映されていません", tc.label)
		}
	}
}

func TestWebSHA256SUMS(t *testing.T) {
	dist := t.TempDir()
	var want strings.Builder
	for _, name := range []string{
		"index.html", "app.js", "worker.js", "style.css",
		"mistsign.wasm", "wasm_exec.js", "LICENSE", "THIRD_PARTY_NOTICES",
	} {
		data := []byte("テスト用\x00" + name)
		if err := os.WriteFile(filepath.Join(dist, name), data, 0644); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&want, "%x  %s\n", sha256.Sum256(data), name)
	}
	if err := writeChecksums(dist); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dist, "web-SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want.String() {
		t.Errorf("チェックサム一覧が一致しません\n実際:\n%s\n期待:\n%s", got, want.String())
	}
}

func TestPageDoesNotUseSharedStorage(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "*.js"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range append(files, filepath.Join("..", "index.html")) {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, api := range []string{"localStorage", "sessionStorage", "indexedDB", "document.cookie", "serviceWorker", "caches"} {
			if strings.Contains(string(data), api) {
				t.Errorf("%s に共有ストレージ API %q が含まれています", name, api)
			}
		}
	}
}
