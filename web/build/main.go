package main

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "エラー: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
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

	wasmPath := filepath.Join(distDir, "tc-sign.wasm")
	buildCmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", wasmPath, "./cmd/tc-sign-wasm")
	buildCmd.Dir = root
	buildCmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	buildCmd.Stdout = os.Stdout
	buildCmd.Stderr = os.Stderr
	if err := buildCmd.Run(); err != nil {
		return fmt.Errorf("tc-sign.wasm のビルドに失敗しました: %w", err)
	}

	wasmExecSrc, err := findWasmExec()
	if err != nil {
		return err
	}

	copies := [][2]string{
		{filepath.Join(root, "web", "index.html"), filepath.Join(distDir, "index.html")},
		{filepath.Join(root, "web", "app.js"), filepath.Join(distDir, "app.js")},
		{filepath.Join(root, "web", "worker.js"), filepath.Join(distDir, "worker.js")},
		{filepath.Join(root, "web", "style.css"), filepath.Join(distDir, "style.css")},
		{wasmExecSrc, filepath.Join(distDir, "wasm_exec.js")},
		{filepath.Join(root, "LICENSE"), filepath.Join(distDir, "LICENSE")},
		{filepath.Join(root, "THIRD_PARTY_NOTICES"), filepath.Join(distDir, "THIRD_PARTY_NOTICES")},
	}
	for _, pair := range copies {
		if err := copyFile(pair[0], pair[1]); err != nil {
			return err
		}
	}

	rawSize, gzSize, err := wasmSizes(wasmPath)
	if err != nil {
		return err
	}
	fmt.Printf("完了: %s\n", distDir)
	fmt.Printf("tc-sign.wasm: %d bytes (%.2f MB) / gzip: %d bytes (%.2f MB)\n",
		rawSize, float64(rawSize)/(1024*1024), gzSize, float64(gzSize)/(1024*1024))
	return nil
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
