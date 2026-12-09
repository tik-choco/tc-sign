package keystore

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"
)

func mockStorage(t *testing.T) {
	t.Helper()
	keyring.MockInit()
	previous := ScryptWorkFactor
	ScryptWorkFactor = 1
	t.Cleanup(func() {
		keyring.MockInit()
		ScryptWorkFactor = previous
	})
}

func TestStorageBackwardCompatibility(t *testing.T) {
	mockStorage(t)
	dir := t.TempDir()
	id := storeTestIdentity(51)
	defer clear(id.PrivateKey)
	pass := []byte("dummy-password")
	if err := SaveIdentity(dir, id, pass, false); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "identity.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "storage")
	legacy, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	documentWrite(t, path, legacy)
	doc, err := Read(dir)
	if err != nil || doc.Storage != StoragePassword {
		t.Fatalf("旧形式を読めません: %v", err)
	}
	loaded, err := LoadIdentity(dir, pass)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(loaded.PrivateKey)
	if loaded.DID != id.DID || loaded.CreatedAt != id.CreatedAt || !bytes.Equal(loaded.PrivateKey, id.PrivateKey) {
		t.Fatal("旧形式の鍵が一致しません")
	}
	for _, value := range []string{`"unknown"`, `"auto"`, `""`, `null`, `1`, `"keychain"`} {
		t.Run(value, func(t *testing.T) {
			fields["storage"] = json.RawMessage(value)
			changed, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			documentWrite(t, path, changed)
			if _, err := Read(dir); err == nil {
				t.Fatal("不正な storage または key フィールドを受理しました")
			}
		})
	}
	// 重複した storage の最後の値が null の場合も省略とはみなしません。
	data = append(append([]byte(nil), legacy[:len(legacy)-1]...), []byte(`,"storage":"password","storage":null}`)...)
	documentWrite(t, path, data)
	if _, err := Read(dir); err == nil {
		t.Fatal("不正な storage を受理しました")
	}
	documentWrite(t, path, legacy)
	if changed, err := ChangeStorage(dir, StorageKeychain, func(confirm bool) ([]byte, error) {
		if confirm {
			t.Fatal("旧形式の復号時に確認入力を要求しました")
		}
		return bytes.Clone(pass), nil
	}); err != nil || !changed {
		t.Fatalf("旧形式からキーチェーンへ移行できません: %v", err)
	}
}

func TestKeychainMetadataValidation(t *testing.T) {
	mockStorage(t)
	dir := t.TempDir()
	id, other := storeTestIdentity(52), storeTestIdentity(53)
	defer clear(id.PrivateKey)
	defer clear(other.PrivateKey)
	if err := SaveKeychainIdentity(dir, id, false); err != nil {
		t.Fatal(err)
	}
	doc, err := Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	account, err := keychainAccount(dir, id.DID)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := keyring.Get(keychainService, account)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "identity.json")
	// DID を書き換えて、その DID のアカウントにも元の鍵を置いた場合でも拒否します。
	otherAccount, err := keychainAccount(dir, other.DID)
	if err != nil {
		t.Fatal(err)
	}
	if err := keyring.Set(keychainService, otherAccount, secret); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"did", "createdAt"} {
		t.Run(field, func(t *testing.T) {
			changed := doc
			if field == "did" {
				changed.DID = other.DID
			} else {
				changed.CreatedAt = "changed"
			}
			data, err := json.Marshal(changed)
			if err != nil {
				t.Fatal(err)
			}
			documentWrite(t, path, data)
			if loaded, err := LoadIdentity(dir, nil); err == nil || !strings.Contains(err.Error(), "一致しません") {
				clear(loaded.PrivateKey)
				t.Fatalf("不一致を拒否できません: %v", err)
			}
		})
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	documentWrite(t, path, data)
	if err := keyring.Delete(keychainService, account); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIdentity(dir, nil); err == nil || !strings.Contains(err.Error(), "キーチェーンに鍵が見つかりません") {
		t.Fatalf("欠落したエントリの案内がありません: %v", err)
	}
	keyring.MockInitWithError(errors.New("backend failure"))
	if _, err := LoadIdentity(dir, nil); err == nil || !strings.Contains(err.Error(), "キーチェーンから鍵を読み込めません") || !strings.Contains(err.Error(), "backend failure") {
		t.Fatalf("読み込み失敗の案内がありません: %v", err)
	}
}

func TestKeychainAccountAndForce(t *testing.T) {
	mockStorage(t)
	dir := t.TempDir()
	id, next := storeTestIdentity(54), storeTestIdentity(55)
	defer clear(id.PrivateKey)
	defer clear(next.PrivateKey)
	account, err := keychainAccount(dir, id.DID)
	if err != nil {
		t.Fatal(err)
	}
	path, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		path = strings.ToLower(path)
	}
	hash := sha256.Sum256([]byte(path))
	if keychainService != "tc-sign" || account != fmt.Sprintf("%s@%x", id.DID, hash[:8]) {
		t.Fatal("キーチェーンアカウントの形式が不正です")
	}
	if alias, err := keychainAccount(dir+string(os.PathSeparator)+".", id.DID); err != nil || alias != account {
		t.Fatalf("同じディレクトリが異なるアカウントになりました: %v", err)
	}
	if runtime.GOOS == "windows" {
		if alias, err := keychainAccount(strings.ToUpper(dir), id.DID); err != nil || alias != account {
			t.Fatalf("パスの大文字小文字が正規化されません: %v", err)
		}
	}
	otherDir := t.TempDir()
	if alias, err := keychainAccount(otherDir, id.DID); err != nil || alias == account {
		t.Fatalf("別の鍵ストアとアカウントが衝突しました: %v", err)
	}
	if err := SaveKeychainIdentity(dir, id, false); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(dir, "identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	oldEntry, err := keyring.Get("tc-sign", account)
	if err != nil {
		t.Fatal(err)
	}
	// 同じ DID、異なる createdAt の再取り込みで旧エントリを上書きしません。
	conflict := id
	conflict.CreatedAt = "changed"
	if err := SaveKeychainIdentity(dir, conflict, true); err == nil {
		t.Fatal("既存エントリを上書きしました")
	}
	if err := SaveKeychainIdentity(dir, next, false); err == nil {
		t.Fatal("--force なしで鍵を置き換えました")
	}
	if err := SaveKeychainIdentity(dir, next, true); err != nil {
		t.Fatal(err)
	}
	backups, err := filepath.Glob(filepath.Join(dir, "identity.json.bak-*"))
	if err != nil || len(backups) != 1 {
		t.Fatalf("退避ファイル数が不正です: %v %v", backups, err)
	}
	saved, err := os.ReadFile(backups[0])
	if err != nil || !bytes.Equal(before, saved) {
		t.Fatal("元の identity.json が退避されていません")
	}
	if current, err := keyring.Get("tc-sign", account); err != nil || current != oldEntry {
		t.Fatal("退避ファイルが参照する旧エントリを失いました")
	}
	loaded, err := LoadIdentity(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(loaded.PrivateKey)
	if loaded.DID != next.DID {
		t.Fatal("置き換えた鍵が使われません")
	}
	var old Document
	if err := json.Unmarshal(saved, &old); err != nil {
		t.Fatal(err)
	}
	restored, err := loadKeychainIdentity(dir, old)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(restored.PrivateKey)
	if !bytes.Equal(restored.PrivateKey, id.PrivateKey) {
		t.Fatal("退避済みの鍵を読み込めません")
	}
}

func TestChangeStorageDeletesEntryAfterWrite(t *testing.T) {
	mockStorage(t)
	dir := t.TempDir()
	id := storeTestIdentity(56)
	defer clear(id.PrivateKey)
	path := filepath.Join(dir, "identity.json")
	if err := SaveIdentity(dir, id, []byte("old-password"), false); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	oldPassword := func(confirm bool) ([]byte, error) {
		if confirm {
			t.Fatal("復号時に確認入力を要求しました")
		}
		return []byte("old-password"), nil
	}
	lock := filepath.Join(dir, ".lock")
	documentWrite(t, lock, []byte("lock"))
	if changed, err := ChangeStorage(dir, StorageKeychain, func(bool) ([]byte, error) {
		t.Fatal("ロック中にパスワードを要求しました")
		return nil, nil
	}); err == nil || changed || !strings.Contains(err.Error(), "他の mistsign が動いていなければ") {
		t.Fatalf("既存のロックを確認できません: %v", err)
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	keyring.MockInitWithError(errors.New("利用不可"))
	if changed, err := ChangeStorage(dir, StorageKeychain, oldPassword); err == nil || changed {
		t.Fatal("利用できないキーチェーンに移行しました")
	}
	if current, err := os.ReadFile(path); err != nil || !bytes.Equal(current, before) {
		t.Fatal("移行失敗時に元の鍵を変更しました")
	}
	keyring.MockInit()
	if changed, err := ChangeStorage(dir, StorageKeychain, oldPassword); err != nil || !changed {
		t.Fatalf("キーチェーンへの移行に失敗: %v", err)
	}
	account, err := keychainAccount(dir, id.DID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keyring.Get(keychainService, account); err != nil {
		t.Fatal(err)
	}
	if changed, err := ChangeStorage(dir, StorageKeychain, func(bool) ([]byte, error) {
		t.Fatal("既に指定方式なのにパスワードを要求しました")
		return nil, nil
	}); err != nil || changed {
		t.Fatalf("同じ保存方式への変更: %v", err)
	}
	if changed, err := ChangeStorage(dir, StoragePassword, func(confirm bool) ([]byte, error) {
		if !confirm {
			t.Fatal("新しいパスワードの確認入力を要求しませんでした")
		}
		return nil, errors.New("入力中止")
	}); err == nil || changed {
		t.Fatal("入力中止しても移行しました")
	}
	if _, err := keyring.Get(keychainService, account); err != nil {
		t.Fatal("移行前に鍵を削除しました")
	}
	if changed, err := ChangeStorage(dir, StoragePassword, func(confirm bool) ([]byte, error) {
		if !confirm {
			t.Fatal("新しいパスワードの確認入力を要求しませんでした")
		}
		return []byte("new-password"), nil
	}); err != nil || !changed {
		t.Fatalf("パスワード方式への移行に失敗: %v", err)
	}
	if _, err := keyring.Get(keychainService, account); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("移行後にキーチェーンの鍵が残っています: %v", err)
	}
	loaded, err := LoadIdentity(dir, []byte("new-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(loaded.PrivateKey)
	if !bytes.Equal(loaded.PrivateKey, id.PrivateKey) {
		t.Fatal("移行によって鍵が変わりました")
	}
}
