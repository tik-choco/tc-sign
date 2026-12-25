package keystore

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tik-choco/tc-sign/internal/didkey"
)

func storeTestIdentity(seed byte) didkey.Identity {
	raw := bytes.Repeat([]byte{seed}, ed25519.SeedSize)
	defer clear(raw)
	key := ed25519.NewKeyFromSeed(raw)
	return didkey.Identity{DID: didkey.FromPublicKey(key.Public().(ed25519.PublicKey)), CreatedAt: "2026-01-01T00:00:00.000Z", PrivateKey: key}
}

func TestEnvelopeRoundTripAndValidation(t *testing.T) {
	pass := []byte("書き出し用パスフレーズ")
	plain := []byte(`{"name":"日本語","value":42}`)
	encrypted, err := EncryptEnvelope(plain, pass)
	if err != nil {
		t.Fatal(err)
	}
	if encrypted.Iterations != 210000 {
		t.Fatalf("反復回数 = %d", encrypted.Iterations)
	}
	recovered, err := DecryptEnvelope(encrypted, pass)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(recovered)
	if !bytes.Equal(plain, recovered) {
		t.Fatal("復号結果が一致しません")
	}
	if _, err := DecryptEnvelope(encrypted, []byte("異なるパスフレーズ")); err == nil {
		t.Fatal("誤パスフレーズを受理しました")
	}
	cases := []struct {
		name   string
		change func(*EncryptedPayload)
	}{
		{"iterations-low", func(p *EncryptedPayload) { p.Iterations = 99999 }},
		{"iterations-high", func(p *EncryptedPayload) { p.Iterations = 1000001 }},
		{"salt", func(p *EncryptedPayload) { p.Salt = base64.StdEncoding.EncodeToString(make([]byte, 15)) }},
		{"iv", func(p *EncryptedPayload) { p.IV = base64.StdEncoding.EncodeToString(make([]byte, 11)) }},
		{"version", func(p *EncryptedPayload) { p.Version = 2 }},
		{"algorithm", func(p *EncryptedPayload) { p.Algorithm = "AES-CBC" }},
		{"kdf", func(p *EncryptedPayload) { p.KDF = "PBKDF2-SHA1" }},
		{"ciphertext", func(p *EncryptedPayload) { p.CipherText = "!" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := encrypted
			tc.change(&p)
			if _, err := DecryptEnvelope(p, pass); err == nil {
				t.Fatal("不正なエンベロープを受理しました")
			}
		})
	}
	if _, err := EncryptEnvelope(plain, nil); err == nil {
		t.Fatal("空のパスフレーズを受理しました")
	}
	if _, err := DecryptEnvelope(encrypted, nil); err == nil {
		t.Fatal("空のパスフレーズを受理しました")
	}
}

func TestIdentityImportExport(t *testing.T) {
	original := storeTestIdentity(42)
	defer clear(original.PrivateKey)
	pass := []byte("dummy-passphrase")
	encoded, err := Export(original, pass)
	if err != nil {
		t.Fatal(err)
	}
	if !IsEnvelope(encoded) {
		t.Fatal("暗号化形式を認識できません")
	}
	imported, err := Import(encoded, pass)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(imported.PrivateKey)
	if original.DID != imported.DID || original.CreatedAt != imported.CreatedAt || !bytes.Equal(original.PrivateKey, imported.PrivateKey) {
		t.Fatal("書き出し・取り込みで鍵が変わりました")
	}
	if _, err := Export(original, []byte("短い文字列")); err == nil {
		t.Fatal("短いパスフレーズを受理しました")
	}
	plain, err := MarshalIdentity(original)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	var document map[string]json.RawMessage
	defer func() {
		for _, raw := range document {
			clear(raw)
		}
	}()
	if err := json.Unmarshal(plain, &document); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"did", "method", "keyType", "publicKeyMultibase", "privateKeyPkcs8"} {
		t.Run(field, func(t *testing.T) {
			bad := make(map[string]json.RawMessage)
			for k, v := range document {
				bad[k] = v
			}
			bad[field] = json.RawMessage(`"不正"`)
			data, _ := json.Marshal(bad)
			defer clear(data)
			if id, err := Import(data, nil); err == nil {
				clear(id.PrivateKey)
				t.Fatal("不一致の鍵文書を受理しました")
			}
		})
	}
	raw := encodePKCS8(original.PrivateKey)
	defer clear(raw)
	importedRaw, err := Import(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(importedRaw.PrivateKey)
	if importedRaw.DID != original.DID {
		t.Fatal("PKCS#8 の取り込みで DID が変わりました")
	}
	var payload EncryptedPayload
	if err := json.Unmarshal(encoded, &payload); err != nil {
		t.Fatal(err)
	}
	wrapper := map[string]any{"did": original.DID, "envelope": payload}
	wrapped, _ := json.Marshal(wrapper)
	if id, err := Import(wrapped, pass); err != nil {
		t.Fatal(err)
	} else {
		clear(id.PrivateKey)
	}
	other := storeTestIdentity(43)
	defer clear(other.PrivateKey)
	wrapper["did"] = other.DID
	mismatch, _ := json.Marshal(wrapper)
	if id, err := Import(mismatch, pass); err == nil {
		clear(id.PrivateKey)
		t.Fatal("外側の DID 不一致を受理しました")
	}
}

func TestKeyStoreProtectionAndForce(t *testing.T) {
	previous := ScryptWorkFactor
	ScryptWorkFactor = 1
	t.Cleanup(func() { ScryptWorkFactor = previous })
	dir := t.TempDir()
	t.Setenv("MISTSIGN_HOME", dir)
	original := storeTestIdentity(1)
	defer clear(original.PrivateKey)
	replacement := storeTestIdentity(2)
	defer clear(replacement.PrivateKey)
	pass := []byte("鍵ストア用パスワード")
	if err := SaveIdentity(dir, original, pass, false); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(filepath.Join(dir, "identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadIdentity(dir, pass)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(loaded.PrivateKey)
	if loaded.DID != original.DID {
		t.Fatal("鍵ストアの DID が一致しません")
	}
	if _, err := LoadIdentity(dir, []byte("誤ったパスワード")); err == nil {
		t.Fatal("誤パスワードを受理しました")
	}
	if err := SaveIdentity(dir, replacement, pass, false); err == nil {
		t.Fatal("既存の鍵を置換しました")
	}
	current, _ := os.ReadFile(filepath.Join(dir, "identity.json"))
	if !bytes.Equal(old, current) {
		t.Fatal("既存の鍵が変わりました")
	}
	var metadata Document
	if err := json.Unmarshal(old, &metadata); err != nil {
		t.Fatal(err)
	}
	metadata.DID = replacement.DID
	changed, _ := json.Marshal(metadata)
	if err := os.WriteFile(filepath.Join(dir, "identity.json"), changed, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIdentity(dir, pass); err == nil {
		t.Fatal("平文 DID の不一致を受理しました")
	}
	if err := os.WriteFile(filepath.Join(dir, "identity.json"), old, 0600); err != nil {
		t.Fatal(err)
	}
	metadata.DID = original.DID
	metadata.CreatedAt = "changed"
	changed, _ = json.Marshal(metadata)
	if err := os.WriteFile(filepath.Join(dir, "identity.json"), changed, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIdentity(dir, pass); err == nil {
		t.Fatal("作成日時の不一致を受理しました")
	}
	if err := os.WriteFile(filepath.Join(dir, "identity.json"), old, 0600); err != nil {
		t.Fatal(err)
	}
	linked := []string{"grant-file-sign.json", "grant-agreement.json", "delegation.json"}
	for _, name := range linked {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("old "+name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := SaveIdentity(dir, replacement, pass, true); err != nil {
		t.Fatal(err)
	}
	backups, err := filepath.Glob(filepath.Join(dir, "identity.json.bak-*"))
	if err != nil || len(backups) != 1 {
		t.Fatalf("バックアップ数 = %d, %v", len(backups), err)
	}
	backup, _ := os.ReadFile(backups[0])
	if !bytes.Equal(old, backup) {
		t.Fatal("元の暗号化鍵を退避できませんでした")
	}
	for _, name := range linked {
		backups, _ := filepath.Glob(filepath.Join(dir, name+".bak-*"))
		if len(backups) != 1 {
			t.Fatalf("%s の退避数 = %d", name, len(backups))
		}
		if saved, _ := os.ReadFile(backups[0]); string(saved) != "old "+name {
			t.Fatalf("%s を退避できません", name)
		}
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s が残っています", name)
		}
	}
	loadedNew, err := LoadIdentity(dir, pass)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(loadedNew.PrivateKey)
	if loadedNew.DID != replacement.DID {
		t.Fatal("鍵の作り直しが反映されません")
	}
	path, err := Path("")
	if err != nil || path != dir {
		t.Fatal("MISTSIGN_HOME が使われません")
	}
	path, err = Path("explicit")
	if err != nil || path != "explicit" {
		t.Fatal("--keystore の優先順位が不正です")
	}
	if _, err := os.Stat(filepath.Join(dir, "meta.json")); !os.IsNotExist(err) {
		t.Fatal("meta.json が作成されました")
	}
}

func TestPasswordFiles(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name, input, want string
		valid             bool
	}{
		{"lf", "秘密\n", "秘密", true},
		{"crlf", "秘密\r\n", "秘密", true},
		{"one-newline", "秘密\n\n", "秘密\n", true},
		{"no-newline", "秘密", "秘密", true},
		{"empty", "", "", false},
		{"empty-lf", "\n", "", false},
		{"limit", strings.Repeat("x", 4096), strings.Repeat("x", 4096), true},
		{"too-large", strings.Repeat("x", 4097), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name)
			if err := os.WriteFile(path, []byte(tc.input), 0600); err != nil {
				t.Fatal(err)
			}
			password, err := ReadPassword(strings.NewReader(""), io.Discard, path, "パスワード", false)
			defer clear(password)
			if tc.valid && (err != nil || string(password) != tc.want) {
				t.Fatalf("パスワード読込失敗: %v", err)
			}
			for _, value := range password[len(password):cap(password)] {
				if value != 0 {
					t.Fatal("除去した改行がゼロクリアされていません")
				}
			}
			if !tc.valid && err == nil {
				t.Fatal("不正なパスワードファイルを受理しました")
			}
		})
	}
	if _, err := ReadPassword(strings.NewReader(""), io.Discard, "", "パスワード", false); err == nil {
		t.Fatal("非端末から対話入力しました")
	}
}

func TestEncryptedIdentityRequiresDocument(t *testing.T) {
	original := storeTestIdentity(44)
	defer clear(original.PrivateKey)
	pass := []byte("dummy-passphrase")
	raw := encodePKCS8(original.PrivateKey)
	defer clear(raw)
	p, err := EncryptEnvelope(raw, pass)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := json.Marshal(struct {
		DID      string           `json:"did"`
		Envelope EncryptedPayload `json:"envelope"`
	}{original.DID, p})
	if err != nil {
		t.Fatal(err)
	}
	if id, err := Import(wrapped, pass); err == nil {
		clear(id.PrivateKey)
		t.Fatal("暗号化された PKCS#8 を鍵文書として受理しました")
	}
	if id, err := ParseIdentityDocument(raw); err == nil {
		clear(id.PrivateKey)
		t.Fatal("PKCS#8 を鍵文書として受理しました")
	}
}
