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
)

func TestJSONCharacters(t *testing.T) {
	slash := string(rune(92))
	for _, text := range []string{
		`{"x":"` + slash + `ud800"}`,
		`{"x":"` + slash + `udfff"}`,
		`{"x":"` + slash + `ud800` + slash + `u0041"}`,
		`{"x":"` + slash + `ud800x` + slash + `udc00"}`,
		string([]byte{'"', 255, '"'}),
	} {
		if err := validateJSONCharacters([]byte(text)); err == nil {
			t.Fatalf("不正文字を受理: %q", text)
		}
	}
	for _, text := range []string{
		`{"x":"` + slash + `ud83d` + slash + `ude00"}`,
		`{"x":"` + slash + slash + `ud800"}`,
		`{"x":"😀�"}`,
	} {
		if err := validateJSONCharacters([]byte(text)); err != nil {
			t.Fatalf("有効な文字を拒否: %q %v", text, err)
		}
	}
}

func TestSignatureRejectsNormalizedInvalidCharacters(t *testing.T) {
	id := documentIdentity(t, 40)
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	documentWrite(t, target, []byte("payload"))
	comment := "�"
	data, err := signFile(target, id, &comment, nil, time.Now())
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
	original, err := signFile(target, id, nil, nil, time.Now())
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
			if err := signWire(wire, id.PrivateKey); err != nil {
				t.Fatal(err)
			}
			// 正規化後の表記を入力時の表記に戻します。
			normalized, _ := stableJSON(value)
			needle := append([]byte("["), normalized...)
			compact, _ := stableJSON(wire)
			changed := bytes.Replace(compact, needle, []byte("["+number), 1)
			documentWrite(t, target+".tcsig", changed)
			commandResult(t, 2, nil, "verify", target)
		})
	}
	for _, number := range []string{"9007199254740991", "-9007199254740991", "-0"} {
		if err := validateSignatureJSON([]byte(`{"nested":[` + number + `]}`)); err != nil {
			t.Fatalf("境界を拒否: %s %v", number, err)
		}
	}
	if err := validateSignatureJSON([]byte(`{"x":1e0,"x":1}`)); err == nil {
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
	previous := scryptWorkFactor
	scryptWorkFactor = 1
	t.Cleanup(func() { scryptWorkFactor = previous })
	id := storeTestIdentity(42)
	defer clear(id.PrivateKey)
	if err := saveIdentity(store, id, []byte("password"), false); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "oversized")
	putCommandFixture(t, path, strings.Repeat(" ", maxKeyInputSize+1))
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
		if input.read != maxKeyInputSize+1 || !strings.Contains(stderr, "64 KiB") {
			t.Fatalf("上限より読込みました: %d %s", input.read, stderr)
		}
	}
	input := &countingInput{}
	if _, err := readLimitedInput(input); err == nil || input.read != maxKeyInputSize+1 {
		t.Fatal("読込み上限が不正")
	}
	plain, err := marshalIdentity(id)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	boundary := append(plain, bytes.Repeat([]byte{' '}, maxKeyInputSize-len(plain))...)
	if imported, err := importIdentity(boundary, nil); err != nil {
		t.Fatal(err)
	} else {
		clear(imported.PrivateKey)
	}
	if _, err := parseIdentityDocument(append(boundary, ' ')); err == nil {
		t.Fatal("復号文上限を超過")
	}
	encrypted, err := encryptEnvelope(append(boundary, ' '), []byte("password"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decryptEnvelope(encrypted, []byte("password")); err == nil {
		t.Fatal("復号した文書の上限を超過")
	}
}

func TestExternalDocumentsRejectInvalidCharacters(t *testing.T) {
	id := storeTestIdentity(43)
	defer clear(id.PrivateKey)
	plain, err := marshalIdentity(id)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	dir := t.TempDir()
	for _, suffix := range []string{`"` + string(rune(92)) + `ud800"`, string([]byte{'"', 255, '"'})} {
		changed := append([]byte(`{"extra":`+suffix+`,`), plain[1:]...)
		if _, err := importIdentity(changed, nil); err == nil {
			t.Fatal("不正な鍵文書を受理")
		}
		documentWrite(t, filepath.Join(dir, "delegation.json"), changed)
		if _, err := loadDelegation(dir); err == nil {
			t.Fatal("不正な委任を受理")
		}
	}
}

func TestStaleLockMessageAndPreservation(t *testing.T) {
	dir := t.TempDir()
	previous := scryptWorkFactor
	scryptWorkFactor = 1
	t.Cleanup(func() { scryptWorkFactor = previous })
	id := storeTestIdentity(44)
	defer clear(id.PrivateKey)
	lock := filepath.Join(dir, ".lock")
	putCommandFixture(t, lock, "lock")
	want := "他の tc-sign が動いていなければ " + lock + " を削除してください"
	if err := saveIdentity(dir, id, []byte("password"), false); err == nil || err.Error() != want {
		t.Fatalf("ロック案内 = %v", err)
	}
	if err := linkKey(dir, "-", strings.NewReader("{}")); err == nil || err.Error() != want {
		t.Fatalf("リンクのロック案内 = %v", err)
	}
	if _, err := os.Stat(lock); err != nil {
		t.Fatal("他の操作のロックを削除")
	}
}

func TestReadLimitedInputPropagatesError(t *testing.T) {
	if _, err := readLimitedInput(io.MultiReader(strings.NewReader("x"), errorInput{})); err == nil {
		t.Fatal("読込みエラーを無視")
	}
}

type errorInput struct{}

func (errorInput) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestDetectSignatureWithOverflowingNumber(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "signature.json")
	documentWrite(t, path, []byte(`{"type":"tc-sign:signature","extra":1e999}`))
	detected, err := detectSignature(path)
	if err != nil || !detected {
		t.Fatalf("数値超過の署名を検出できません: %v", err)
	}
	commandResult(t, 2, nil, path)
	if _, err := os.Stat(path + ".tcsig"); !os.IsNotExist(err) {
		t.Fatal("不正署名が再署名されました")
	}
}

func TestSaveDelegationDropsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	nested := any("x")
	for i := 0; i < 9000; i++ {
		nested = []any{nested}
	}
	d := map[string]any{"v": float64(1), "root": "r", "leaf": "l", "iat": "i", "exp": "e", "sig": "s", "extra": nested}
	if err := saveDelegation(dir, d); err != nil {
		t.Fatal(err)
	}
	saved, err := loadDelegation(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(saved) != 6 || saved["extra"] != nil {
		t.Fatalf("未知のフィールドを保存: %v", saved)
	}
}
