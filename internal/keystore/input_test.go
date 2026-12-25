package keystore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func documentWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestExternalDocumentsRejectInvalidCharacters(t *testing.T) {
	id := storeTestIdentity(43)
	defer clear(id.PrivateKey)
	plain, err := MarshalIdentity(id)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	dir := t.TempDir()
	for _, suffix := range []string{`"` + string(rune(92)) + `ud800"`, string([]byte{'"', 255, '"'})} {
		changed := append([]byte(`{"extra":`+suffix+`,`), plain[1:]...)
		if _, err := Import(changed, nil); err == nil {
			t.Fatal("不正な鍵文書を受理")
		}
		documentWrite(t, filepath.Join(dir, "grant-file-sign.json"), changed)
		if _, err := LoadGrant(dir, "file-sign"); err == nil {
			t.Fatal("不正な Grant を受理")
		}
	}
}

// 用途ごとに別のファイルへ保存し、Unlink は旧形式の委任もまとめて外す。
func TestGrantFilesAndUnlink(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadGrant(dir, "file-sign"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Grant がないときのエラー: %v", err)
	}
	for _, use := range []string{"file-sign", "agreement"} {
		if err := SaveGrant(dir, use, map[string]any{"use": use}); err != nil {
			t.Fatal(err)
		}
		if g, err := LoadGrant(dir, use); err != nil || g["use"] != use {
			t.Fatalf("保存した Grant を読めません: %v, %v", g, err)
		}
	}
	documentWrite(t, filepath.Join(dir, "delegation.json"), []byte("{}"))
	if legacy, err := HasLegacyDelegation(dir); err != nil || !legacy {
		t.Fatalf("旧形式の委任に気付けません: %v, %v", legacy, err)
	}
	if err := Unlink(dir); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("外した後のファイル: %v, %v", entries, err)
	}
}
