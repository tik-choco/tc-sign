package timestamp

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/timestamp/timestamptest"
)

// FuzzVerify は、他人から受け取る時刻証明のトークン(CMS と ASN.1)をどんなバイト列で
// 渡しても、panic や無限ループを起こさずにエラーとして返ることを確かめます。
// 種には実在の TSA のトークンとテスト用 TSA のトークンを使い、対象ハッシュと信頼する
// ルートは種のトークンに合うものを渡して、署名の検査より先の処理まで届くようにします。
func FuzzVerify(f *testing.F) {
	digest := fuzzFixtureDigest(f)
	paths, err := filepath.Glob(filepath.Join("testdata", "*.tst"))
	if err != nil {
		f.Fatal(err)
	}
	for _, path := range paths {
		token, err := os.ReadFile(path)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(token)
	}
	tsa, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyECDSAP256})
	if err != nil {
		f.Fatal(err)
	}
	genTime := time.Date(2026, 11, 29, 23, 57, 30, 0, time.UTC)
	token, err := tsa.Issue(digest, timestamptest.IssueOptions{GenTime: genTime})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(token)
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x80})
	f.Add(bytes.Repeat([]byte{0x30, 0x84, 0xff, 0xff, 0xff, 0xff}, 8))

	roots, err := LoadRoots(mustGlob(f, filepath.Join("testdata", "roots", "*.pem")))
	if err != nil {
		f.Fatal(err)
	}
	roots.AddCert(tsa.RootCert)
	now := genTime.Add(time.Hour)
	// 種が署名の検査より先まで届くこと(実在の TSA とテスト用 TSA のトークンが通ること)
	for _, name := range []string{"freetsa.tst", "digicert.tst", "globalsign.tst", "sslcom.tst"} {
		seed, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		if _, err := Verify(seed, digest, roots, now); err != nil {
			f.Fatalf("%s: 種のトークンが検証できません: %v", name, err)
		}
	}
	if _, err := Verify(token, digest, roots, now); err != nil {
		f.Fatalf("テスト用 TSA の種のトークンが検証できません: %v", err)
	}

	f.Fuzz(func(t *testing.T, token []byte) {
		info, err := Verify(token, digest, roots, now)
		if err == nil && info.GenTime.IsZero() {
			t.Fatal("エラーなしで genTime が空のまま返りました")
		}
		// ルートを渡さない場合(状態「未確認」)の経路も通す
		_, _ = Verify(token, digest, nil, now)
		_, _ = signedAttrsForVerify(token)
	})
}

func fuzzFixtureDigest(f *testing.F) [32]byte {
	f.Helper()
	raw, err := hex.DecodeString(timestamptest.FixtureDigest)
	if err != nil || len(raw) != 32 {
		f.Fatal("FixtureDigest が不正です")
	}
	var digest [32]byte
	copy(digest[:], raw)
	return digest
}

func mustGlob(f *testing.F, pattern string) []string {
	f.Helper()
	paths, err := filepath.Glob(pattern)
	if err != nil {
		f.Fatal(err)
	}
	return paths
}
