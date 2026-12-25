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
// 委任は用途の指定がない旧形式なので、--allow-legacy-delegation を付けたときだけ以前と同じ結果になります。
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
				{"verify", "--json", "--allow-legacy-delegation", "--expect", interopRoot, "--sig", sig, target},
				{"verify", "--json", "--allow-legacy-delegation", "--signers", signers, "--sig", sig, target},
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
			// 既定では、旧形式の委任が付いた署名は本人の署名としても、署名した鍵の署名としても認めない。
			want := 0
			if tc.delegated {
				want = 2
			}
			for _, expect := range []string{interopRoot, tc.leaf} {
				commandResult(t, want, nil, "verify", "--expect", expect, "--sig", sig, target)
			}
			commandResult(t, 0, nil, "inspect", sig)
		})
	}

	// 対象を書き換えると、どちらの署名も無効になる。
	putCommandFixture(t, target, "tampered\n")
	for _, tc := range cases {
		commandResult(t, 2, nil, "verify", "--allow-legacy-delegation", "--sig", filepath.Join(dir, tc.sig), target)
	}
}

// --direct-only は、委任された鍵の署名を root のものとしても leaf のものとしても認めない。
func TestMistlInteropDirectOnly(t *testing.T) {
	dir := copyInteropData(t)
	target := filepath.Join(dir, "sample.txt")
	direct, delegated := filepath.Join(dir, "mistl-root.tcsig"), filepath.Join(dir, "mistsign-delegated.tcsig")
	commandResult(t, 0, nil, "verify", "--direct-only", "--expect", interopRoot, "--sig", direct, target)
	for _, expect := range []string{interopRoot, interopLeaf} {
		out, _ := commandResult(t, 2, nil, "verify", "--allow-legacy-delegation", "--direct-only", "--expect", expect, "--sig", delegated, target)
		if !strings.Contains(out, "委任による署名は認めない設定です") {
			t.Fatalf("委任の署名を認めない理由の表示がありません: %s", out)
		}
	}
	// 自動判定の検証でも使え、署名では使えない。
	commandResult(t, 1, nil, "--direct-only", target)
	copyFile(t, delegated, target+".tcsig")
	commandResult(t, 0, nil, "--allow-legacy-delegation", target+".tcsig")
	commandResult(t, 1, nil, "--allow-legacy-delegation", target)
	commandResult(t, 2, nil, "--allow-legacy-delegation", "--direct-only", target+".tcsig")
}

// 旧形式の委任による同意は、以前は成立していた合意でも数えない。
func TestMistlInteropAgreement(t *testing.T) {
	dir := copyInteropData(t)
	signers := filepath.Join(dir, "signers.txt")
	putCommandFixture(t, signers, `mistl-user root,types="mistsign:agreement-decision" `+interopRoot+"\n")

	for _, args := range [][]string{
		{"verify", "--json", "--require-content", filepath.Join(dir, "sample.txt.msbundle")},
		{"verify", "--json", "--require-content", "--signers", signers, "--decision", filepath.Join(dir, "sample.txt.msdecision"), filepath.Join(dir, "sample.txt.msagreement")},
	} {
		out, _ := commandResult(t, 2, nil, args...)
		var got struct {
			Status string `json:"status"`
		}
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal(err)
		}
		if got.Status != "pending" || !strings.Contains(out, `"legacy-delegation"`) {
			t.Fatalf("%v: 旧形式の委任による同意を数えています: %s", args, out)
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
	out, _ := commandResult(t, 0, nil, "verify", "--json", "--allow-legacy-delegation", "--expect", interopRoot, "--revocations", revocations,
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
		sign.VerifyOptions{Expect: interopRoot, Now: now, AllowLegacyDelegation: true, Revocations: [][]byte{first, second}})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Valid || got.Revocation != nil || len(got.RevocationNotices) != 0 {
		t.Fatalf("別の root の失効が適用されました: %+v", got)
	}
}

// mistl key link-mistsign → mistl sign → mistl key revoke を通しで行った検証データ (revoked*)。
const (
	revokedRoot = "did:key:z6MkvAf9RMMPN7J9UBZe3GnU5A1ycYvHpnZmnnLkguYVWdLM" // mistl の root
	revokedLeaf = "did:key:z6MknTNSpASv7iLU7gzA5TghUvx5U5neeofVvg3iq3vnr7ox" // link-mistsign で紐づけた mistsign の leaf
)

// TestMistlInteropRevokedSignature は、mistl の委任を添付した署名が、
// 同じ root が mistl key revoke で発行した失効文書を渡すと無効 (終了コード 2) になり、
// 渡さなければ有効のままであることを、実際の mistl の出力で確かめます。
func TestMistlInteropRevokedSignature(t *testing.T) {
	dir := copyInteropData(t)
	t.Setenv("MISTSIGN_TSA_ROOTS", "")
	t.Setenv("TC_SIGN_TSA_ROOTS", "")
	target := filepath.Join(dir, "revoked.txt")
	sig := filepath.Join(dir, "revoked.txt.tcsig")
	revocations := filepath.Join(dir, "revoked-revocations.json")

	decode := func(out string) sign.Result {
		t.Helper()
		var got sign.Result
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return got
	}

	out, _ := commandResult(t, 0, nil, "verify", "--json", "--allow-legacy-delegation", "--expect", revokedRoot, "--sig", sig, target)
	if got := decode(out); !got.Valid || got.Signer.ID != revokedRoot || got.Signer.Leaf != revokedLeaf || !got.Signer.Delegated || got.Revocation != nil {
		t.Fatalf("失効文書なしで想定外の結果: %s", out)
	}

	out, _ = commandResult(t, 2, nil, "verify", "--json", "--allow-legacy-delegation", "--expect", revokedRoot, "--revocations", revocations, "--sig", sig, target)
	got := decode(out)
	if got.Valid || got.Revocation == nil || got.Revocation.Issuer != revokedRoot {
		t.Fatalf("mistl の失効文書が適用されていません: %s", out)
	}

	// 別の root の失効文書 (mistl-revocation*.json) は、この署名の判定を変えない。
	commandResult(t, 0, nil, "verify", "--allow-legacy-delegation", "--expect", revokedRoot,
		"--revocations", filepath.Join(dir, "mistl-revocation-2.json"), "--sig", sig, target)
}
