package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/grant/granttest"
	"github.com/tik-choco/tc-sign/internal/keystore"
	"github.com/tik-choco/tc-sign/internal/sign"
)

func commandResult(t *testing.T, expected int, input io.Reader, args ...string) (string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := run(args, input, &stdout, &stderr); code != expected {
		t.Fatalf("%v: 終了コード %d、期待値 %d\n%s%s", args, code, expected, stdout.String(), stderr.String())
	}
	return stdout.String(), stderr.String()
}

func putCommandFixture(t *testing.T, path string, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestCLIKeyExportImport(t *testing.T) {
	previous := keystore.ScryptWorkFactor
	keystore.ScryptWorkFactor = 10
	t.Cleanup(func() { keystore.ScryptWorkFactor = previous })

	dir := t.TempDir()
	rootStore, importedStore := filepath.Join(dir, "root"), filepath.Join(dir, "imported")
	t.Setenv("MISTSIGN_HOME", rootStore)
	password, passphrase := filepath.Join(dir, "password.txt"), filepath.Join(dir, "passphrase.txt")
	putCommandFixture(t, password, "dummy-key-password\r\n")
	putCommandFixture(t, passphrase, "dummy-export-passphrase\n")
	commandResult(t, 0, nil, "key", "generate", "--password-file", password)

	did, _ := commandResult(t, 0, nil, "key", "did")
	originalAge, err := os.ReadFile(filepath.Join(rootStore, "identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	commandResult(t, 1, nil, "key", "generate", "--password-file", password)
	afterAge, err := os.ReadFile(filepath.Join(rootStore, "identity.json"))
	if err != nil || !bytes.Equal(originalAge, afterAge) {
		t.Fatalf("既存鍵が変化しました: %v", err)
	}

	exported, _ := commandResult(t, 0, nil, "key", "export", "--password-file", password, "--export-passphrase-file", passphrase)
	var payload map[string]any
	if err := json.Unmarshal([]byte(exported), &payload); err != nil || payload["cipherText"] == nil || payload["envelope"] != nil || payload["did"] != nil {
		t.Fatalf("裸の EncryptedPayload ではありません: %v", err)
	}
	show, _ := commandResult(t, 0, nil, "key", "show", "--json")
	var shown map[string]any
	if err := json.Unmarshal([]byte(show), &shown); err != nil || shown["createdAt"] == nil {
		t.Fatal("作成日時がありません")
	}

	commandResult(t, 0, strings.NewReader(exported), "key", "import", "--keystore", importedStore, "--password-file", password, "--import-passphrase-file", passphrase, "-")
	imported, _ := commandResult(t, 0, nil, "key", "did", "--keystore", importedStore)
	if imported != did {
		t.Fatalf("取り込んだ DID が一致しません: %q", imported)
	}
	target := filepath.Join(dir, "roundtrip.txt")
	putCommandFixture(t, target, "roundtrip")
	commandResult(t, 0, nil, "sign", "--keystore", importedStore, "--password-file", password, target)
	commandResult(t, 0, nil, "verify", "--expect", strings.TrimSpace(did), target)

}

func TestCLIGrantLifecycle(t *testing.T) {
	previous := keystore.ScryptWorkFactor
	keystore.ScryptWorkFactor = 10
	t.Cleanup(func() { keystore.ScryptWorkFactor = previous })

	dir := t.TempDir()
	rootStore, leafStore := filepath.Join(dir, "root"), filepath.Join(dir, "leaf")
	t.Setenv("MISTSIGN_HOME", rootStore)
	password, target := filepath.Join(dir, "password.txt"), filepath.Join(dir, "report.txt")
	putCommandFixture(t, password, "dummy-key-password\n")
	putCommandFixture(t, target, "サンプル")
	commandResult(t, 0, nil, "key", "generate", "--password-file", password)
	commandResult(t, 0, nil, "key", "generate", "--keystore", leafStore, "--password-file", password)
	rootText, _ := commandResult(t, 0, nil, "key", "did")
	leafText, _ := commandResult(t, 0, nil, "key", "did", "--keystore", leafStore)
	root, leaf := strings.TrimSpace(rootText), strings.TrimSpace(leafText)
	issued, _ := commandResult(t, 0, nil, "key", "delegate", "--leaf", leaf, "--ttl", "1d", "--password-file", password)
	commandResult(t, 1, strings.NewReader(issued), "key", "link", "-")
	commandResult(t, 0, strings.NewReader(issued), "key", "link", "--keystore", leafStore, "-")
	show, _ := commandResult(t, 0, nil, "key", "show", "--keystore", leafStore, "--json")
	if !strings.Contains(show, root) || !strings.Contains(show, leaf) {
		t.Fatalf("鍵情報に root と leaf がありません: %s", show)
	}

	_, stderr := commandResult(t, 0, nil, "sign", "--keystore", leafStore, "--password-file", password, target)
	if !strings.Contains(stderr, "24時間未満") {
		t.Fatalf("期限が近い Grantの注意がありません: %s", stderr)
	}
	out, _ := commandResult(t, 0, nil, "verify", "--expect", root, "--json", target)
	var result sign.Result
	if err := json.Unmarshal([]byte(out), &result); err != nil || !result.Valid || !result.Signer.Delegated || result.Signer.Root != root || result.Signer.Leaf != leaf {
		t.Fatalf("Grant 付きの検証結果が不正です: %s (%v)", out, err)
	}

	signature := filepath.Join(dir, "no-delegation.tcsig")
	putCommandFixture(t, filepath.Join(leafStore, "grant-file-sign.json"), "{}")
	commandResult(t, 1, nil, "sign", "--keystore", leafStore, "--password-file", password, "-o", signature, target)
	commandResult(t, 0, nil, "sign", "--keystore", leafStore, "--password-file", password, "--no-delegation", "-o", signature, target)
	commandResult(t, 2, nil, "verify", "--sig", signature, "--expect", root, target)
	commandResult(t, 0, nil, "verify", "--sig", signature, "--expect", leaf, target)
	commandResult(t, 0, nil, "key", "unlink", "--keystore", leafStore)
	if _, err := os.Stat(filepath.Join(leafStore, "grant-file-sign.json")); !os.IsNotExist(err) {
		t.Fatalf("Grant のファイルが残っています: %v", err)
	}
}

func TestCLIRefusesExistingOutput(t *testing.T) {
	previous := keystore.ScryptWorkFactor
	keystore.ScryptWorkFactor = 10
	t.Cleanup(func() { keystore.ScryptWorkFactor = previous })

	dir := t.TempDir()
	t.Setenv("MISTSIGN_HOME", filepath.Join(dir, "keys"))
	password, target := filepath.Join(dir, "password.txt"), filepath.Join(dir, "report.txt")
	putCommandFixture(t, password, "dummy-key-password\n")
	putCommandFixture(t, target, "sample")
	putCommandFixture(t, target+".tcsig", "既存")
	commandResult(t, 0, nil, "key", "generate", "--password-file", password)
	commandResult(t, 1, nil, "sign", "--password-file", password, target)
	if got, err := os.ReadFile(target + ".tcsig"); err != nil || string(got) != "既存" {
		t.Fatalf("既存の出力が変化しました: %q (%v)", got, err)
	}
}

func TestExpiredGrantFailsSigningGate(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	root, leaf := documentIdentity(t, 7), documentIdentity(t, 8)
	expired := granttest.Grant(root.PrivateKey, leaf.DID, "file-sign", now.Add(-48*time.Hour), now.Add(-48*time.Hour).Add(24*time.Hour))
	if err := keystore.SaveGrant(dir, "file-sign", expired); err != nil {
		t.Fatal(err)
	}
	_, err := activeGrant(dir, leaf.DID, "file-sign", now, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--no-delegation") {
		t.Fatalf("無効な Grant の案内がありません: %v", err)
	}
}
