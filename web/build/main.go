package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"flag"
	"fmt"
	"html"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const defaultBase = "https://tik-choco.github.io/tc-sign/"

func main() {
	base := flag.String("base", defaultBase, "配信先のベース URL (末尾は /)")
	flag.Parse()
	if err := run(*base); err != nil {
		fmt.Fprintf(os.Stderr, "エラー: %v\n", err)
		os.Exit(1)
	}
}

func run(base string) error {
	if err := validateBase(base); err != nil {
		return err
	}
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		return fmt.Errorf("リポジトリのルートディレクトリで実行してください: %w", err)
	}

	distDir := filepath.Join(root, "web", "dist")
	if err := os.RemoveAll(distDir); err != nil {
		return fmt.Errorf("web/dist の削除に失敗しました: %w", err)
	}
	if err := os.MkdirAll(distDir, 0755); err != nil {
		return fmt.Errorf("web/dist の作成に失敗しました: %w", err)
	}

	wasmPath := filepath.Join(distDir, "mistsign.wasm")
	buildCmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", wasmPath, "./cmd/mistsign-wasm")
	buildCmd.Dir = root
	buildCmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	buildCmd.Stdout = os.Stdout
	buildCmd.Stderr = os.Stderr
	if err := buildCmd.Run(); err != nil {
		return fmt.Errorf("mistsign.wasm のビルドに失敗しました: %w", err)
	}

	wasmExecSrc, err := findWasmExec()
	if err != nil {
		return err
	}

	index, err := os.ReadFile(filepath.Join(root, "web", "index.html"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(distDir, "index.html"), renderIndex(index, base), 0644); err != nil {
		return err
	}

	copies := []string{
		filepath.Join(root, "web", "app.js"),
		filepath.Join(root, "web", "worker.js"),
		filepath.Join(root, "web", "style.css"),
		wasmExecSrc,
		filepath.Join(root, "LICENSE"),
		filepath.Join(root, "THIRD_PARTY_NOTICES"),
	}
	for _, src := range copies {
		if err := copyFile(src, filepath.Join(distDir, filepath.Base(src))); err != nil {
			return err
		}
	}
	if err := writeChecksums(distDir); err != nil {
		return err
	}

	rawSize, gzSize, err := wasmSizes(wasmPath)
	if err != nil {
		return err
	}
	fmt.Printf("完了: %s\n", distDir)
	fmt.Printf("mistsign.wasm: %d bytes (%.2f MB) / gzip: %d bytes (%.2f MB)\n",
		rawSize, float64(rawSize)/(1024*1024), gzSize, float64(gzSize)/(1024*1024))
	return nil
}

func validateBase(base string) error {
	invalid := fmt.Errorf("-base は https:// または http://127.0.0.1:<port>/ で始まり、/ で終わるベース URL にしてください: %q", base)
	// 生の区切り文字で CSP の指示やソース式が分割される URL は受け付けない。
	if !strings.HasSuffix(base, "/") || strings.ContainsAny(base, "?#;,'\"<>\\*") ||
		strings.ContainsFunc(base, func(r rune) bool { return r <= ' ' || r >= 0x7f }) {
		return invalid
	}
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path == "" {
		return invalid
	}
	if port := u.Port(); port != "" {
		if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
			return invalid
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return invalid
	}
	if strings.HasPrefix(base, "https://") ||
		(strings.HasPrefix(base, "http://127.0.0.1:") && u.Hostname() == "127.0.0.1" && u.Port() != "") {
		return nil
	}
	return invalid
}

func renderIndex(index []byte, base string) []byte {
	_, label, _ := strings.Cut(base, "://")
	replacements := strings.NewReplacer(
		"__MISTSIGN_BASE__", html.EscapeString(base),
		"__MISTSIGN_BASE_LABEL__", html.EscapeString(label),
	)
	return []byte(replacements.Replace(string(index)))
}

func writeChecksums(distDir string) error {
	assets := []string{
		"index.html", "app.js", "worker.js", "style.css",
		"mistsign.wasm", "wasm_exec.js", "LICENSE", "THIRD_PARTY_NOTICES",
	}
	var sums strings.Builder
	for _, name := range assets {
		data, err := os.ReadFile(filepath.Join(distDir, name))
		if err != nil {
			return err
		}
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(data), name)
	}
	return os.WriteFile(filepath.Join(distDir, "web-SHA256SUMS"), []byte(sums.String()), 0644)
}

func findWasmExec() (string, error) {
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return "", fmt.Errorf("GOROOT を取得できません: %w", err)
	}
	goroot := string(bytes.TrimSpace(out))
	for _, rel := range []string{
		filepath.Join("lib", "wasm", "wasm_exec.js"),
		filepath.Join("misc", "wasm", "wasm_exec.js"),
	} {
		candidate := filepath.Join(goroot, rel)
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("GOROOT(%s) から wasm_exec.js が見つかりません", goroot)
}

func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("%s を読み込めません: %w", src, err)
	}
	if err := os.WriteFile(dst, data, 0644); err != nil {
		return fmt.Errorf("%s を書き込めません: %w", dst, err)
	}
	return nil
}

func wasmSizes(path string) (int64, int64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, err
	}
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return 0, 0, err
	}
	if _, err := zw.Write(data); err != nil {
		return 0, 0, err
	}
	if err := zw.Close(); err != nil {
		return 0, 0, err
	}
	return int64(len(data)), int64(buf.Len()), nil
}
