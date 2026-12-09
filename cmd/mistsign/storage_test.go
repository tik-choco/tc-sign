package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/keystore"
	"github.com/tik-choco/tc-sign/internal/sign"
	"github.com/zalando/go-keyring"
)

func mockKeyStorage(t *testing.T) {
	t.Helper()
	keyring.MockInit()
	previous := keystore.ScryptWorkFactor
	keystore.ScryptWorkFactor = 1
	t.Cleanup(func() {
		keyring.MockInit()
		keystore.ScryptWorkFactor = previous
	})
}

func requireStorage(t *testing.T, dir, want string) keystore.Document {
	t.Helper()
	doc, err := keystore.Read(dir)
	if err != nil || doc.Storage != want {
		t.Fatalf("保存方式 = %s、期待値 %s: %v", doc.Storage, want, err)
	}
	return doc
}

func TestCLIKeychainRoundTrip(t *testing.T) {
	mockKeyStorage(t)
	dir := t.TempDir()
	store := filepath.Join(dir, "keys")
	t.Setenv("MISTSIGN_HOME", store)
	// パスワードファイルも対話端末も不要です。
	commandResult(t, 0, nil, "key", "generate")
	doc := requireStorage(t, store, keystore.StorageKeychain)
	raw, err := os.ReadFile(filepath.Join(store, "identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields["key"] != nil || fields["privateKeyPkcs8"] != nil {
		t.Fatal("identity.json に秘密鍵が含まれています")
	}
	show, _ := commandResult(t, 0, nil, "key", "show")
	if !strings.Contains(show, "保存方式: キーチェーン") {
		t.Fatal(show)
	}
	show, _ = commandResult(t, 0, nil, "key", "show", "--json")
	if !strings.Contains(show, `"storage":"keychain"`) {
		t.Fatal(show)
	}
	target := filepath.Join(dir, "report.txt")
	putCommandFixture(t, target, "サンプル")
	commandResult(t, 0, nil, "sign", target)
	commandResult(t, 0, nil, "verify", "--expect", doc.DID, target)
	commandResult(t, 0, nil, "sign", "--password-file", filepath.Join(dir, "存在しない"), "-o", filepath.Join(dir, "ignored.tcsig"), target)
	leaf := documentIdentity(t, 61)
	delegation, _ := commandResult(t, 0, nil, "key", "delegate", "--leaf", leaf.DID)
	var d map[string]any
	if err := json.Unmarshal([]byte(delegation), &d); err != nil || sign.VerifyDelegation(d, time.Now(), leaf.DID) != nil || d["root"] != doc.DID {
		t.Fatal("キーチェーンの鍵で委任を発行できませんでした")
	}
	passphrase := filepath.Join(dir, "passphrase.txt")
	putCommandFixture(t, passphrase, "dummy-export-passphrase\n")
	exported, _ := commandResult(t, 0, nil, "key", "export", "--export-passphrase-file", passphrase)
	importedStore := filepath.Join(dir, "imported")
	commandResult(t, 0, strings.NewReader(exported), "key", "import", "--storage", "keychain", "--keystore", importedStore, "--import-passphrase-file", passphrase, "-")
	imported := requireStorage(t, importedStore, keystore.StorageKeychain)
	if imported.DID != doc.DID || imported.CreatedAt != doc.CreatedAt {
		t.Fatal("取り込みで鍵の情報が変わりました")
	}
	commandResult(t, 0, nil, "sign", "--keystore", importedStore, "-o", filepath.Join(dir, "imported.tcsig"), target)
}

func TestCLIAutoStorageFallback(t *testing.T) {
	mockKeyStorage(t)
	keyring.MockInitWithError(errors.New("Secret Service が利用できません"))
	store := t.TempDir()
	t.Setenv("MISTSIGN_HOME", store)
	previous := readKeyPassword
	defer func() { readKeyPassword = previous }()
	prompts := 0
	readKeyPassword = func(_ io.Reader, _ io.Writer, file, prompt string, confirm bool) ([]byte, error) {
		prompts++
		if file != "" || prompt != "パスワード" || !confirm {
			t.Fatal("新規保存用パスワードの確認入力ではありません")
		}
		return []byte("dummy-fallback-password"), nil
	}
	_, stderr := commandResult(t, 0, nil, "key", "generate", "--storage", "auto")
	if prompts != 1 || !strings.Contains(stderr, "キーチェーンが使えないためパスワードで暗号化して保存します") {
		t.Fatalf("フォールバックが確認できません: %d %s", prompts, stderr)
	}
	requireStorage(t, store, keystore.StoragePassword)
	id, err := keystore.LoadIdentity(store, []byte("dummy-fallback-password"))
	if err != nil {
		t.Fatal(err)
	}
	clear(id.PrivateKey)
	other := filepath.Join(t.TempDir(), "keys")
	_, stderr = commandResult(t, 1, nil, "key", "generate", "--storage", "keychain", "--keystore", other)
	if prompts != 1 || !strings.Contains(stderr, "キーチェーンに保存できません") || !strings.Contains(stderr, "Secret Service") {
		t.Fatalf("明示指定でフォールバックしました: %s", stderr)
	}
	if _, err := os.Stat(filepath.Join(other, "identity.json")); !os.IsNotExist(err) {
		t.Fatalf("保存に失敗した鍵が残っています: %v", err)
	}
}

func TestCLIPasswordFileSelectsPasswordStorage(t *testing.T) {
	mockKeyStorage(t)
	keyring.MockInitWithError(errors.New("キーチェーンを使わないこと"))
	dir := t.TempDir()
	password := filepath.Join(dir, "password.txt")
	putCommandFixture(t, password, "dummy-password\n")
	for _, storage := range []string{"auto", "password"} {
		store := filepath.Join(dir, storage)
		_, stderr := commandResult(t, 0, nil, "key", "generate", "--storage", storage, "--keystore", store, "--password-file", password)
		if stderr != "" {
			t.Fatalf("キーチェーンにアクセスしました: %s", stderr)
		}
		requireStorage(t, store, keystore.StoragePassword)
	}
	// generate と同様、取り込みでも --password-file は auto より優先されます。
	id := documentIdentity(t, 63)
	plain, err := keystore.MarshalIdentity(id)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	importedStore := filepath.Join(dir, "imported")
	_, stderr := commandResult(t, 0, bytes.NewReader(plain), "key", "import", "--password-file", password, "--keystore", importedStore, "-")
	if stderr != "" {
		t.Fatal(stderr)
	}
	requireStorage(t, importedStore, keystore.StoragePassword)
	commandResult(t, 1, nil, "key", "generate", "--storage", "unknown", "--keystore", filepath.Join(dir, "invalid"))
}

func TestCLIKeychainForce(t *testing.T) {
	mockKeyStorage(t)
	store := t.TempDir()
	t.Setenv("MISTSIGN_HOME", store)
	commandResult(t, 0, nil, "key", "generate", "--storage", "keychain")
	old := requireStorage(t, store, keystore.StorageKeychain)
	commandResult(t, 0, nil, "key", "generate", "--storage", "keychain", "--force")
	next := requireStorage(t, store, keystore.StorageKeychain)
	if next.DID == old.DID {
		t.Fatal("新しい鍵が生成されていません")
	}
	backups, err := filepath.Glob(filepath.Join(store, "identity.json.bak-*"))
	if err != nil || len(backups) != 1 {
		t.Fatalf("退避ファイルがありません: %v %v", backups, err)
	}
	backup, err := os.ReadFile(backups[0])
	if err != nil {
		t.Fatal(err)
	}
	// 退避した identity.json を同じ場所に戻して旧鍵を読み込めます。
	documentWrite(t, filepath.Join(store, "identity.json"), backup)
	restored, err := keystore.LoadIdentity(store, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(restored.PrivateKey)
	if restored.DID != old.DID {
		t.Fatal("退避した旧鍵と一致しません")
	}
}

func TestCLIStorageMigration(t *testing.T) {
	mockKeyStorage(t)
	dir := t.TempDir()
	store := filepath.Join(dir, "keys")
	t.Setenv("MISTSIGN_HOME", store)
	oldPassword, newPassword := filepath.Join(dir, "old.txt"), filepath.Join(dir, "new.txt")
	putCommandFixture(t, oldPassword, "dummy-old-password\n")
	putCommandFixture(t, newPassword, "dummy-new-password\n")
	commandResult(t, 0, nil, "key", "generate", "--password-file", oldPassword)
	doc := requireStorage(t, store, keystore.StoragePassword)
	root := documentIdentity(t, 62)
	delegation, err := sign.IssueDelegation(root.PrivateKey, doc.DID, time.Now(), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(delegation)
	if err != nil {
		t.Fatal(err)
	}
	commandResult(t, 0, bytes.NewReader(raw), "key", "link", "-")
	delegationPath := filepath.Join(store, "delegation.json")
	before, err := os.ReadFile(delegationPath)
	if err != nil {
		t.Fatal(err)
	}
	show, _ := commandResult(t, 0, nil, "key", "storage", "password")
	if !strings.Contains(show, "既にパスワード方式") {
		t.Fatal(show)
	}
	commandResult(t, 1, nil, "key", "storage", "keychain", "--password-file", newPassword)
	requireStorage(t, store, keystore.StoragePassword)
	commandResult(t, 0, nil, "key", "storage", "keychain", "--password-file", oldPassword)
	keychain := requireStorage(t, store, keystore.StorageKeychain)
	if keychain.DID != doc.DID || keychain.CreatedAt != doc.CreatedAt {
		t.Fatal("移行によって鍵の情報が変わりました")
	}
	show, _ = commandResult(t, 0, nil, "key", "storage", "keychain")
	if !strings.Contains(show, "既にキーチェーン方式") {
		t.Fatal(show)
	}
	target := filepath.Join(dir, "sample.txt")
	putCommandFixture(t, target, "sample")
	commandResult(t, 0, nil, target)
	commandResult(t, 0, nil, "verify", "--expect", root.DID, target)
	commandResult(t, 0, nil, "key", "storage", "--keystore", store, "password", "--password-file", newPassword)
	password := requireStorage(t, store, keystore.StoragePassword)
	if password.DID != doc.DID || password.CreatedAt != doc.CreatedAt {
		t.Fatal("移行によって鍵の情報が変わりました")
	}
	after, err := os.ReadFile(delegationPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("移行によって委任が変わりました")
	}
	commandResult(t, 1, nil, "sign", "--password-file", oldPassword, "-o", filepath.Join(dir, "old.tcsig"), target)
	commandResult(t, 0, nil, "sign", "--password-file", newPassword, "-o", filepath.Join(dir, "new.tcsig"), target)
	commandResult(t, 0, nil, "verify", "--sig", filepath.Join(dir, "new.tcsig"), "--expect", root.DID, target)
}
