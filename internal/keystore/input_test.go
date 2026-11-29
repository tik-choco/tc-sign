package keystore

import (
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
		documentWrite(t, filepath.Join(dir, "delegation.json"), changed)
		if _, err := LoadDelegation(dir); err == nil {
			t.Fatal("不正な委任を受理")
		}
	}
}

func TestSaveDelegationDropsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	nested := any("x")
	for i := 0; i < 9000; i++ {
		nested = []any{nested}
	}
	d := map[string]any{"v": float64(1), "root": "r", "leaf": "l", "iat": "i", "exp": "e", "sig": "s", "extra": nested}
	if err := SaveDelegation(dir, d); err != nil {
		t.Fatal(err)
	}
	saved, err := LoadDelegation(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(saved) != 6 || saved["extra"] != nil {
		t.Fatalf("未知のフィールドを保存: %v", saved)
	}
}
