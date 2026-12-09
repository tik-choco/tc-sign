package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/sign"
)

// testdata/mistl-interop は実際の mistl (mistl sign / mistl key delegate) と mistsign で作った公開データです。
// 作り方は testdata/mistl-interop/README.md にあります。
const (
	interopRoot = "did:key:z6MkmRskKSGyh2WRP311b39PDKuSKWVm8MRxq2hn96qobHxv" // mistl の root
	interopLeaf = "did:key:z6MkjzoFKYHseeYPLyzWhtiB1v6MdSnDRqfM34qCKyri8bER" // mistsign の leaf
)

// copyInteropData は検証データを一時ディレクトリに写し、そのディレクトリを返します。
func copyInteropData(t *testing.T) string {
	t.Helper()
	src := filepath.Join("..", "..", "testdata", "mistl-interop")
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(src, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		putCommandFixture(t, filepath.Join(dir, entry.Name()), string(data))
	}
	return dir
}

type interopVerification struct {
	Valid  bool `json:"valid"`
	Signer struct {
		ID        string `json:"id"`
		Leaf      string `json:"leaf"`
		Delegated bool   `json:"delegated"`
		Name      string `json:"name"`
	} `json:"signer"`
	Identity struct {
		Checked bool `json:"checked"`
	} `json:"identity"`
}

func TestMistlInteropSignatures(t *testing.T) {
	dir := copyInteropData(t)
	target := filepath.Join(dir, "sample.txt")
	signers := filepath.Join(dir, "signers.txt")
	putCommandFixture(t, signers, "mistl-user root "+interopRoot+"\n")

	cases := []struct {
		name, sig, leaf string
		delegated       bool
	}{
		{"mistl sign の署名", "mistl-root.tcsig", interopRoot, false},
		{"mistl の委任を添付した mistsign の署名", "mistsign-delegated.tcsig", interopLeaf, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sig := filepath.Join(dir, tc.sig)
			for _, args := range [][]string{
				{"verify", "--json", "--expect", interopRoot, "--sig", sig, target},
				{"verify", "--json", "--signers", signers, "--sig", sig, target},
			} {
				out, _ := commandResult(t, 0, nil, args...)
				var got interopVerification
				if err := json.Unmarshal([]byte(out), &got); err != nil {
					t.Fatal(err)
				}
				if !got.Valid || got.Signer.ID != interopRoot || got.Signer.Leaf != tc.leaf || got.Signer.Delegated != tc.delegated || !got.Identity.Checked {
					t.Fatalf("%v: 想定外の結果: %s", args, out)
				}
			}
			commandResult(t, 0, nil, "inspect", sig)
		})
	}

	// 対象を書き換えると、どちらの署名も無効になる。
	putCommandFixture(t, target, "tampered\n")
	for _, tc := range cases {
		commandResult(t, 2, nil, "verify", "--sig", filepath.Join(dir, tc.sig), target)
	}
}

func TestMistlInteropAgreement(t *testing.T) {
	dir := copyInteropData(t)
	signers := filepath.Join(dir, "signers.txt")
	putCommandFixture(t, signers, `mistl-user root,types="mistsign:agreement-decision" `+interopRoot+"\n")

	for _, args := range [][]string{
		{"verify", "--json", "--require-content", filepath.Join(dir, "sample.txt.msbundle")},
		{"verify", "--json", "--require-content", "--signers", signers, "--decision", filepath.Join(dir, "sample.txt.msdecision"), filepath.Join(dir, "sample.txt.msagreement")},
	} {
		out, _ := commandResult(t, 0, nil, args...)
		var got struct {
			Status string `json:"status"`
		}
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status != "formed" {
			t.Fatalf("%v: 合意が成立していません: %s", args, out)
		}
	}
}

// TestMistlInteropRevocationIssuer は、mistl の委任を添付した署名に対して、
// 委任の root 以外が発行した失効文書は注意の表示だけで判定を変えないことを確かめます。
func TestMistlInteropRevocationIssuer(t *testing.T) {
	dir := copyInteropData(t)
	t.Setenv("MISTSIGN_TSA_ROOTS", "")
	other := documentIdentity(t, 41)
	now := time.Now()
	data, err := sign.IssueRevocation(other.PrivateKey, interopLeaf, now, nil, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	revocations := filepath.Join(dir, "foreign-revocations.json")
	documentWrite(t, revocations, data)
	out, _ := commandResult(t, 0, nil, "verify", "--json", "--expect", interopRoot, "--revocations", revocations,
		"--sig", filepath.Join(dir, "mistsign-delegated.tcsig"), filepath.Join(dir, "sample.txt"))
	var got sign.Result
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Valid || got.Revocation != nil || len(got.RevocationNotices) != 1 || got.RevocationNotices[0].Issuer != other.DID {
		t.Fatalf("root 以外の失効が判定に使われました: %s", out)
	}
}

// mistl key revoke の検証データ (mistl-revocation*.json の発行者と、失効させた leaf)。
const (
	revokeRoot = "did:key:z6MkmSmF89gEvVNRMo8G6skHMQbpTyw4aHZaikZyg6umf8dp" // mistl の root
	revokeLeaf = "did:key:z6MkgAkTfxYZttmJ1Yon2sbMfV6Vy79uH6RDirxsxSUMRBCv" // 失効させた mistsign の leaf
)

// TestMistlInteropRevocation は、mistl のデーモンがルート鍵で署名した失効文書 (mistl key revoke の出力) を
// mistsign が同じ tc-sign:revocation v1 として読めること、改ざんを検出すること、
// 別の root の委任を持つ署名には適用しないことを確かめます。
func TestMistlInteropRevocation(t *testing.T) {
	dir := copyInteropData(t)
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	first, second := read("mistl-revocation.json"), read("mistl-revocation-2.json")
	revokedAt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	// 形式と署名は mistsign の検証に通り、2 通目は 1 通目の項目を引き継いでいる。
	for name, tc := range map[string]struct {
		data  []byte
		count int
	}{"mistl-revocation.json": {first, 1}, "mistl-revocation-2.json": {second, 2}} {
		parsed, err := sign.ParseRevocation(tc.data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if parsed.Issuer != revokeRoot || len(parsed.Revoked) != tc.count || parsed.Revoked[0].Leaf != revokeLeaf || !parsed.Revoked[0].RevokedAt.Equal(revokedAt) {
			t.Fatalf("%s: 想定外の内容: %+v", name, parsed)
		}
	}

	// 署名した内容を書き換えると、失効文書として受け付けない。
	tampered := strings.Replace(string(first), "dummy leak test", "dummy leak test!", 1)
	if tampered == string(first) {
		t.Fatal("書き換える箇所が見つかりません")
	}
	if _, err := sign.ParseRevocation([]byte(tampered)); err == nil {
		t.Fatal("改ざんした失効文書が受け付けられました")
	}

	// 別の root (interopRoot) の委任を持つ署名には適用しない。
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	got, err := sign.VerifyFile(filepath.Join(dir, "sample.txt"), filepath.Join(dir, "mistsign-delegated.tcsig"),
		sign.VerifyOptions{Expect: interopRoot, Now: now, Revocations: [][]byte{first, second}})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Valid || got.Revocation != nil || len(got.RevocationNotices) != 0 {
		t.Fatalf("別の root の失効が適用されました: %+v", got)
	}
}
