package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/jsoninput"
	"github.com/tik-choco/tc-sign/internal/keystore"
	"github.com/tik-choco/tc-sign/internal/sign"
	"github.com/tik-choco/tc-sign/internal/stablejson"
)

func TestSignatureRejectsNormalizedInvalidCharacters(t *testing.T) {
	id := documentIdentity(t, 40)
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	documentWrite(t, target, []byte("payload"))
	comment := "�"
	data, err := sign.File(target, id, &comment, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sig := target + ".tcsig"
	for _, replacement := range [][]byte{
		[]byte(string(rune(92)) + "ud800"),
		[]byte(string(rune(92)) + "udfff"),
		{255},
	} {
		changed := bytes.Replace(data, []byte(comment), replacement, 1)
		documentWrite(t, sig, changed)
		commandResult(t, 2, nil, "verify", target)
	}
}

func TestSignatureRejectsNonIntegerNumbers(t *testing.T) {
	id := documentIdentity(t, 41)
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	documentWrite(t, target, []byte("payload"))
	original, err := sign.File(target, id, nil, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, number := range []string{"1.0", "0.5", "1e0", "1E+0", "9007199254740992", "-9007199254740992", "9223372036854775808"} {
		t.Run(number, func(t *testing.T) {
			var wire map[string]any
			if err := json.Unmarshal(original, &wire); err != nil {
				t.Fatal(err)
			}
			// 署名が数学的には検証できても、元の数値表記で拒否する必要があります。
			var value any
			if err := json.Unmarshal([]byte(number), &value); err != nil {
				t.Fatal(err)
			}
			wire["unknown"] = map[string]any{"nested": []any{value}}
			if err := sign.Wire(wire, id.PrivateKey); err != nil {
				t.Fatal(err)
			}
			// 正規化後の表記を入力時の表記に戻します。
			normalized, _ := stablejson.Marshal(value)
			needle := append([]byte("["), normalized...)
			compact, _ := stablejson.Marshal(wire)
			changed := bytes.Replace(compact, needle, []byte("["+number), 1)
			documentWrite(t, target+".tcsig", changed)
			commandResult(t, 2, nil, "verify", target)
		})
	}
	for _, number := range []string{"9007199254740991", "-9007199254740991", "-0"} {
		if err := jsoninput.ValidateSignature([]byte(`{"nested":[` + number + `]}`)); err != nil {
			t.Fatalf("境界を拒否: %s %v", number, err)
		}
	}
	if err := jsoninput.ValidateSignature([]byte(`{"x":1e0,"x":1}`)); err == nil {
		t.Fatal("重複キーの不正数値を受理")
	}
}

type countingInput struct{ read int }

func (input *countingInput) Read(data []byte) (int, error) {
	for i := range data {
		data[i] = ' '
	}
	input.read += len(data)
	return len(data), nil
}

func TestKeyInputLimits(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "keys")
	previous := keystore.ScryptWorkFactor
	keystore.ScryptWorkFactor = 1
	t.Cleanup(func() { keystore.ScryptWorkFactor = previous })
	id := storeTestIdentity(42)
	defer clear(id.PrivateKey)
	if err := keystore.SaveIdentity(store, id, []byte("password"), false); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "oversized")
	putCommandFixture(t, path, strings.Repeat(" ", jsoninput.MaxKeySize+1))
	for _, command := range []string{"import", "link"} {
		args := []string{"key", command, "--keystore", store}
		if command == "import" {
			args = append(args, "--force")
		}
		_, fileError := commandResult(t, 1, nil, append(args, path)...)
		if !strings.Contains(fileError, "64 KiB") {
			t.Fatalf("ファイル上限エラーがありません: %s", fileError)
		}
		input := &countingInput{}
		_, stderr := commandResult(t, 1, input, append(args, "-")...)
		if input.read != jsoninput.MaxKeySize+1 || !strings.Contains(stderr, "64 KiB") {
			t.Fatalf("上限より読込みました: %d %s", input.read, stderr)
		}
	}
	input := &countingInput{}
	if _, err := jsoninput.ReadLimited(input); err == nil || input.read != jsoninput.MaxKeySize+1 {
		t.Fatal("読込み上限が不正")
	}
	plain, err := keystore.MarshalIdentity(id)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	boundary := append(plain, bytes.Repeat([]byte{' '}, jsoninput.MaxKeySize-len(plain))...)
	if imported, err := keystore.Import(boundary, nil); err != nil {
		t.Fatal(err)
	} else {
		clear(imported.PrivateKey)
	}
	if _, err := keystore.ParseIdentityDocument(append(boundary, ' ')); err == nil {
		t.Fatal("復号文上限を超過")
	}
	encrypted, err := keystore.EncryptEnvelope(append(boundary, ' '), []byte("password"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keystore.DecryptEnvelope(encrypted, []byte("password")); err == nil {
		t.Fatal("復号した文書の上限を超過")
	}
}

func TestStaleLockMessageAndPreservation(t *testing.T) {
	dir := t.TempDir()
	previous := keystore.ScryptWorkFactor
	keystore.ScryptWorkFactor = 1
	t.Cleanup(func() { keystore.ScryptWorkFactor = previous })
	id := storeTestIdentity(44)
	defer clear(id.PrivateKey)
	lock := filepath.Join(dir, ".lock")
	putCommandFixture(t, lock, "lock")
	want := "他の mistsign が動いていなければ " + lock + " を削除してください"
	if err := keystore.SaveIdentity(dir, id, []byte("password"), false); err == nil || err.Error() != want {
		t.Fatalf("ロック案内 = %v", err)
	}
	if err := linkKey(dir, "-", strings.NewReader("{}")); err == nil || err.Error() != want {
		t.Fatalf("リンクのロック案内 = %v", err)
	}
	if _, err := os.Stat(lock); err != nil {
		t.Fatal("他の操作のロックを削除")
	}
}

func TestDetectSignatureWithOverflowingNumber(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "signature.json")
	documentWrite(t, path, []byte(`{"type":"tc-sign:signature","extra":1e999}`))
	detected, err := sign.DetectSignature(path)
	if err != nil || !detected {
		t.Fatalf("数値超過の署名を検出できません: %v", err)
	}
	commandResult(t, 2, nil, path)
	if _, err := os.Stat(path + ".tcsig"); !os.IsNotExist(err) {
		t.Fatal("不正署名が再署名されました")
	}
}

func storeTestIdentity(seed byte) didkey.Identity {
	raw := bytes.Repeat([]byte{seed}, ed25519.SeedSize)
	defer clear(raw)
	key := ed25519.NewKeyFromSeed(raw)
	return didkey.Identity{DID: didkey.FromPublicKey(key.Public().(ed25519.PublicKey)), CreatedAt: "2026-01-01T00:00:00.000Z", PrivateKey: key}
}
