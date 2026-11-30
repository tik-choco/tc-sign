package timestamp

import (
	"bytes"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseRoots(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("testdata", "roots", "*.pem"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("ルート証明書のテストデータが見つかりません: %v", err)
	}
	var pems [][]byte
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		pems = append(pems, data)
	}
	want, err := LoadRoots(paths)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range [][][]byte{pems, {bytes.Join(pems, []byte("\n"))}} {
		got, err := ParseRoots(input)
		if err != nil || !got.Equal(want) || len(got.Subjects()) < 2 {
			t.Fatalf("ルート証明書の解析結果が異なります: %v", err)
		}
	}

	notACertificate := pem.EncodeToMemory(&pem.Block{Type: "OTHER", Bytes: []byte("証明書以外")})
	badCertificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("不正な DER")})
	for _, tc := range []struct {
		name string
		pems [][]byte
		want string
	}{
		{"空の一覧", nil, "ルート証明書が指定されていません"},
		{"証明書なし", [][]byte{pems[0], notACertificate}, "ルート証明書 2 番目 に CERTIFICATE ブロックがありません"},
		{"大きすぎる要素", [][]byte{make([]byte, MaxRootFileSize+1)}, "ルート証明書 1 番目は 1 MiB 以下にしてください"},
		{"壊れた証明書", [][]byte{bytes.Join([][]byte{pems[0], badCertificate}, []byte("\n"))}, "ルート証明書 1 番目 を解析できません:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, err := ParseRoots(tc.pems)
			if pool != nil || err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("解析エラーが異なります: %v", err)
			}
		})
	}
}

func TestLoadRootsReportsFirstInvalidFile(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "空.pem")
	if err := os.WriteFile(first, nil, 0600); err != nil {
		t.Fatal(err)
	}
	later := filepath.Join(dir, "存在しない.pem")
	pool, err := LoadRoots([]string{first, later})
	want := "ルート証明書 " + first + " に CERTIFICATE ブロックがありません"
	if pool != nil || err == nil || err.Error() != want {
		t.Fatalf("先頭の PEM のエラーが優先されませんでした: %v", err)
	}
}
