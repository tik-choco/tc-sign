package main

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
)

func storeTestIdentity(seed byte) identity {
	raw := bytes.Repeat([]byte{seed}, ed25519.SeedSize)
	defer clear(raw)
	key := ed25519.NewKeyFromSeed(raw)
	return identity{DID: didFromPublicKey(key.Public().(ed25519.PublicKey)), CreatedAt: "2026-01-01T00:00:00.000Z", PrivateKey: key}
}

func TestEnvelopeRoundTripAndValidation(t *testing.T) {
	pass := []byte("書き出し用パスフレーズ")
	plain := []byte(`{"name":"日本語","value":42}`)
	encrypted, err := encryptEnvelope(plain, pass)
	if err != nil {
		t.Fatal(err)
	}
	if encrypted.Iterations != 210000 {
		t.Fatalf("反復回数 = %d", encrypted.Iterations)
	}
	recovered, err := decryptEnvelope(encrypted, pass)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(recovered)
	if !bytes.Equal(plain, recovered) {
		t.Fatal("復号結果が一致しません")
	}
	if _, err := decryptEnvelope(encrypted, []byte("異なるパスフレーズ")); err == nil {
		t.Fatal("誤パスフレーズを受理しました")
	}
	cases := []struct {
		name   string
		change func(*encryptedPayload)
	}{
		{"iterations-low", func(p *encryptedPayload) { p.Iterations = 99999 }},
		{"iterations-high", func(p *encryptedPayload) { p.Iterations = 1000001 }},
		{"salt", func(p *encryptedPayload) { p.Salt = base64.StdEncoding.EncodeToString(make([]byte, 15)) }},
		{"iv", func(p *encryptedPayload) { p.IV = base64.StdEncoding.EncodeToString(make([]byte, 11)) }},
		{"version", func(p *encryptedPayload) { p.Version = 2 }},
		{"algorithm", func(p *encryptedPayload) { p.Algorithm = "AES-CBC" }},
		{"kdf", func(p *encryptedPayload) { p.KDF = "PBKDF2-SHA1" }},
		{"ciphertext", func(p *encryptedPayload) { p.CipherText = "!" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := encrypted
			tc.change(&p)
			if _, err := decryptEnvelope(p, pass); err == nil {
				t.Fatal("不正なエンベロープを受理しました")
			}
		})
	}
	if _, err := encryptEnvelope(plain, nil); err == nil {
		t.Fatal("空のパスフレーズを受理しました")
	}
	if _, err := decryptEnvelope(encrypted, nil); err == nil {
		t.Fatal("空のパスフレーズを受理しました")
	}
}

func TestIdentityImportExport(t *testing.T) {
	original := storeTestIdentity(42)
	defer clear(original.PrivateKey)
	pass := []byte("dummy-passphrase")
	encoded, err := exportIdentity(original, pass)
	if err != nil {
		t.Fatal(err)
	}
	if !isIdentityEnvelope(encoded) {
		t.Fatal("暗号化形式を認識できません")
	}
	imported, err := importIdentity(encoded, pass)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(imported.PrivateKey)
	if original.DID != imported.DID || original.CreatedAt != imported.CreatedAt || !bytes.Equal(original.PrivateKey, imported.PrivateKey) {
		t.Fatal("書き出し・取り込みで鍵が変わりました")
	}
	if _, err := exportIdentity(original, []byte("短い文字列")); err == nil {
		t.Fatal("短いパスフレーズを受理しました")
	}
	plain, err := marshalIdentity(original)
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
			if id, err := importIdentity(data, nil); err == nil {
				clear(id.PrivateKey)
				t.Fatal("不一致の鍵文書を受理しました")
			}
		})
	}
	raw := encodePKCS8(original.PrivateKey)
	defer clear(raw)
	importedRaw, err := importIdentity(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(importedRaw.PrivateKey)
	if importedRaw.DID != original.DID {
		t.Fatal("PKCS#8 の取り込みで DID が変わりました")
	}
	var payload encryptedPayload
	if err := json.Unmarshal(encoded, &payload); err != nil {
		t.Fatal(err)
	}
	wrapper := map[string]any{"did": original.DID, "envelope": payload}
	wrapped, _ := json.Marshal(wrapper)
	if id, err := importIdentity(wrapped, pass); err != nil {
		t.Fatal(err)
	} else {
		clear(id.PrivateKey)
	}
	other := storeTestIdentity(43)
	defer clear(other.PrivateKey)
	wrapper["did"] = other.DID
	mismatch, _ := json.Marshal(wrapper)
	if id, err := importIdentity(mismatch, pass); err == nil {
		clear(id.PrivateKey)
		t.Fatal("外側の DID 不一致を受理しました")
	}
}

func TestKeyStoreProtectionAndForce(t *testing.T) {
	previous := scryptWorkFactor
	scryptWorkFactor = 1
	t.Cleanup(func() { scryptWorkFactor = previous })
	dir := t.TempDir()
	t.Setenv("TC_SIGN_HOME", dir)
	original := storeTestIdentity(1)
	defer clear(original.PrivateKey)
	replacement := storeTestIdentity(2)
	defer clear(replacement.PrivateKey)
	pass := []byte("鍵ストア用パスワード")
	if err := saveIdentity(dir, original, pass, false); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(filepath.Join(dir, "identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := loadIdentity(dir, pass)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(loaded.PrivateKey)
	if loaded.DID != original.DID {
		t.Fatal("鍵ストアの DID が一致しません")
	}
	if _, err := loadIdentity(dir, []byte("誤ったパスワード")); err == nil {
		t.Fatal("誤パスワードを受理しました")
	}
	if err := saveIdentity(dir, replacement, pass, false); err == nil {
		t.Fatal("既存の鍵を置換しました")
	}
	current, _ := os.ReadFile(filepath.Join(dir, "identity.json"))
	if !bytes.Equal(old, current) {
		t.Fatal("既存の鍵が変わりました")
	}
	var metadata keyStoreDocument
	if err := json.Unmarshal(old, &metadata); err != nil {
		t.Fatal(err)
	}
	metadata.DID = replacement.DID
	changed, _ := json.Marshal(metadata)
	if err := os.WriteFile(filepath.Join(dir, "identity.json"), changed, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadIdentity(dir, pass); err == nil {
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
	if _, err := loadIdentity(dir, pass); err == nil {
		t.Fatal("作成日時の不一致を受理しました")
	}
	if err := os.WriteFile(filepath.Join(dir, "identity.json"), old, 0600); err != nil {
		t.Fatal(err)
	}
	oldDelegation := []byte("old delegation")
	if err := os.WriteFile(filepath.Join(dir, "delegation.json"), oldDelegation, 0600); err != nil {
		t.Fatal(err)
	}
	if err := saveIdentity(dir, replacement, pass, true); err != nil {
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
	delegationBackups, _ := filepath.Glob(filepath.Join(dir, "delegation.json.bak-*"))
	if len(delegationBackups) != 1 {
		t.Fatalf("委任退避数 = %d", len(delegationBackups))
	}
	savedDelegation, _ := os.ReadFile(delegationBackups[0])
	if !bytes.Equal(savedDelegation, oldDelegation) {
		t.Fatal("旧委任を退避できません")
	}
	if _, err := os.Stat(filepath.Join(dir, "delegation.json")); !os.IsNotExist(err) {
		t.Fatal("旧委任が残っています")
	}
	loadedNew, err := loadIdentity(dir, pass)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(loadedNew.PrivateKey)
	if loadedNew.DID != replacement.DID {
		t.Fatal("鍵の作り直しが反映されません")
	}
	path, err := keyStorePath("")
	if err != nil || path != dir {
		t.Fatal("TC_SIGN_HOME が使われません")
	}
	path, err = keyStorePath("explicit")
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
			password, err := readPassword(strings.NewReader(""), io.Discard, path, "パスワード", false)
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
	if _, err := readPassword(strings.NewReader(""), io.Discard, "", "パスワード", false); err == nil {
		t.Fatal("非端末から対話入力しました")
	}
}

func TestExclusiveOutput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "output")
	if err := writeExclusive(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeExclusive(path, []byte("changed"), 0600); err == nil {
		t.Fatal("既存の出力を上書きしました")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "original" {
		t.Fatal("既存の出力が変わりました")
	}
}

func TestEncryptedIdentityRequiresDocument(t *testing.T) {
	original := storeTestIdentity(44)
	defer clear(original.PrivateKey)
	pass := []byte("dummy-passphrase")
	raw := encodePKCS8(original.PrivateKey)
	defer clear(raw)
	p, err := encryptEnvelope(raw, pass)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := json.Marshal(struct {
		DID      string           `json:"did"`
		Envelope encryptedPayload `json:"envelope"`
	}{original.DID, p})
	if err != nil {
		t.Fatal(err)
	}
	if id, err := importIdentity(wrapped, pass); err == nil {
		clear(id.PrivateKey)
		t.Fatal("暗号化された PKCS#8 を鍵文書として受理しました")
	}
	if id, err := parseIdentityDocument(raw); err == nil {
		clear(id.PrivateKey)
		t.Fatal("PKCS#8 を鍵文書として受理しました")
	}
}
