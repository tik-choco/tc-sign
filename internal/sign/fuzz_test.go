package sign

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/tik-choco/tc-sign/internal/didkey"
)

// fuzzIdentity は全バイトが value の seed から作るダミー鍵です(秘密の値ではありません)。
func fuzzIdentity(value byte) didkey.Identity {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{value}, ed25519.SeedSize))
	return didkey.Identity{DID: didkey.FromPublicKey(key.Public().(ed25519.PublicKey)), PrivateKey: key}
}

// FuzzParseSigners は、他人から受け取る署名者の一覧をどんなバイト列で渡しても、
// panic や無限ループを起こさずにエラーとして返ることを確かめます。
// 解析できた一覧は照合にも通します。
func FuzzParseSigners(f *testing.F) {
	root := fuzzIdentity(0x01)
	leaf := fuzzIdentity(0x02)
	for _, seed := range []string{
		"",
		"# コメント\n\n",
		"株式会社サンプル root " + root.DID + "\n",
		`"山田 太郎" valid-after=2026-01-01,valid-before="2026-12-31T23:59:59Z" ` + leaf.DID + "\n",
		`"引用\"と\\" types="tc-sign:signature,tc-sign:revocation" ` + leaf.DID + "\r\n",
		"name root,root " + root.DID,
		"name valid-after= " + root.DID,
		`"閉じない ` + root.DID,
		"name types=\"a,b " + root.DID,
		"a b c d e",
		"\xff\xfe",
		strings.Repeat("x", 300) + " " + root.DID,
	} {
		f.Add([]byte(seed))
	}
	at := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	f.Fuzz(func(t *testing.T, data []byte) {
		entries, err := parseSigners(data)
		if err != nil {
			return
		}
		for _, entry := range entries {
			if entry.name == "" || !utf8.ValidString(entry.name) || utf8.RuneCountInString(entry.name) > 200 {
				t.Fatalf("不正な名前を受け付けました: %q", entry.name)
			}
		}
		_, _, _ = matchSigner(entries, leaf.DID, root.DID, "tc-sign:signature", "", at)
		_, _, _ = matchSigner(entries, leaf.DID, "", "tc-sign:signature", "株式会社サンプル", at)
	})
}

// FuzzParseRevocation は、他人から受け取る失効文書をどんなバイト列で渡しても、
// panic や無限ループを起こさずにエラーとして返ることを確かめます。
// 署名が合わない入力は署名の検証で止まるため、署名を検証した後の項目の解析
// (revocationEntries)にも、同じ入力を JSON として直接渡します。
func FuzzParseRevocation(f *testing.F) {
	root := fuzzIdentity(0x01)
	leaf := fuzzIdentity(0x02)
	other := fuzzIdentity(0x03)
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	reason := "鍵の漏えい"
	first, err := IssueRevocation(root.PrivateKey, leaf.DID, now.Add(-time.Hour), &reason, nil, now)
	if err != nil {
		f.Fatal(err)
	}
	second, err := IssueRevocation(root.PrivateKey, other.DID, now, nil, first, now)
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{
		string(first),
		string(second),
		"",
		"{}",
		"null",
		"[]",
		`{"type":"tc-sign:revocation","v":1}`,
		`{"type":"tc-sign:revocation","v":1,"fromId":1,"signature":"x"}`,
		`{"issuedAt":"2026-11-30T00:00:00.000Z","revoked":[{"leaf":"` + leaf.DID + `","revokedAt":"2026-11-30T00:00:00.000Z","reason":1}]}`,
		`{"issuedAt":"2026-11-30T00:00:00.000Z","revoked":[{}]}`,
		`{"a":{"a":{"a":{"a":[[[[[[[[[[]]]]]]]]]]}}}}`,
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := parseRevocation(data)
		if err == nil {
			if doc.issuer == "" || len(doc.revoked) == 0 {
				t.Fatal("エラーなしで失効文書の内容が空のまま返りました")
			}
			result := Result{}
			applyRevocations(&result, []revocationDocument{doc}, root.DID, leaf.DID, now)
		}
		var wire map[string]any
		if json.Unmarshal(data, &wire) == nil && wire != nil {
			_, _ = revocationEntries(wire, root.DID)
		}
	})
}
