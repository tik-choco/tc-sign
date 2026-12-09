package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/keystore"
	"github.com/tik-choco/tc-sign/internal/sign"
)

func generateTestKeys(t *testing.T) (dir, password string) {
	t.Helper()
	previous := keystore.ScryptWorkFactor
	keystore.ScryptWorkFactor = 10
	t.Cleanup(func() { keystore.ScryptWorkFactor = previous })
	dir = t.TempDir()
	t.Setenv("MISTSIGN_HOME", filepath.Join(dir, "keys"))
	t.Setenv("MISTSIGN_TSA_ROOTS", "")
	password = filepath.Join(dir, "password.txt")
	putCommandFixture(t, password, "dummy-key-password\n")
	commandResult(t, 0, nil, "key", "generate", "--password-file", password)
	return dir, password
}

func TestCLIIdentity(t *testing.T) {
	generateTestKeys(t)
	did, _ := commandResult(t, 0, nil, "key", "did")
	out, _ := commandResult(t, 0, nil, "identity")
	if !strings.Contains(out, "DID: "+strings.TrimSpace(did)) {
		t.Fatalf("DID が表示されません: %s", out)
	}
	out, _ = commandResult(t, 0, nil, "identity", "--json")
	var info struct{ DID string }
	if err := json.Unmarshal([]byte(out), &info); err != nil || info.DID != strings.TrimSpace(did) {
		t.Fatalf("JSON の DID が不正です: %s (%v)", out, err)
	}
	commandResult(t, 1, nil, "identity", "extra")
}

func TestCLIInspect(t *testing.T) {
	dir, password := generateTestKeys(t)
	did, _ := commandResult(t, 0, nil, "key", "did")
	target := filepath.Join(dir, "document.pdf")
	putCommandFixture(t, target, "%PDF-sample")
	commandResult(t, 0, nil, "--password-file", password, "--comment", "確認済み", target)
	signature := target + ".tcsig"

	// 対象ファイルがなくても署名ファイルだけで表示できる。
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	out, _ := commandResult(t, 0, nil, "inspect", signature)
	digest := sha256.Sum256([]byte("%PDF-sample"))
	for _, want := range []string{"形式と電子署名は正しい", strings.TrimSpace(did), "document.pdf", "11 バイト", hex.EncodeToString(digest[:]), "コメント: 確認済み", "mistsign verify"} {
		if !strings.Contains(out, want) {
			t.Errorf("表示に %q がありません:\n%s", want, out)
		}
	}
	out, _ = commandResult(t, 0, nil, "inspect", "--json", signature)
	var inspection sign.Inspection
	if err := json.Unmarshal([]byte(out), &inspection); err != nil || !inspection.Intact || inspection.Signer != strings.TrimSpace(did) || inspection.File == nil || inspection.File.Name != "document.pdf" {
		t.Fatalf("JSON が不正です: %s (%v)", out, err)
	}

	// 署名ファイルの内容を書き換えると、電子署名が一致しない。
	data, err := os.ReadFile(signature)
	if err != nil {
		t.Fatal(err)
	}
	tampered := filepath.Join(dir, "tampered.tcsig")
	putCommandFixture(t, tampered, strings.Replace(string(data), "確認済み", "未確認", 1))
	out, _ = commandResult(t, 2, nil, "inspect", tampered)
	if !strings.Contains(out, "壊れています") || !strings.Contains(out, "電子署名が一致しません") {
		t.Fatalf("改ざんが表示されません: %s", out)
	}
	putCommandFixture(t, tampered, "{}")
	commandResult(t, 2, nil, "inspect", tampered)
	commandResult(t, 1, nil, "inspect", filepath.Join(dir, "missing.tcsig"))
}

func TestCLIVerifySignatureFileArgument(t *testing.T) {
	dir, password := generateTestKeys(t)
	target := filepath.Join(dir, "document.pdf")
	putCommandFixture(t, target, "%PDF-sample")
	commandResult(t, 0, nil, "--password-file", password, target)
	commandResult(t, 0, nil, "verify", target+".tcsig")
	putCommandFixture(t, target, "%PDF-changed")
	commandResult(t, 2, nil, "verify", target+".tcsig")
}

func TestCLIRequest(t *testing.T) {
	dir, _ := generateTestKeys(t)
	did, _ := commandResult(t, 0, nil, "key", "did")
	requester := strings.TrimSpace(did)
	other := "did:key:z6MkomQfNpdiDe4CJNDKZ5aHqbexP4rqtb2TzohYkxkAzsXT"

	previousNow, previousNonce := requestNow, requestNonce
	requestNow = func() time.Time { return time.Date(2026, 12, 9, 1, 2, 3, 4000000, time.UTC) }
	requestNonce = "00112233445566778899aabbccddeeff"
	t.Cleanup(func() { requestNow, requestNonce = previousNow, previousNonce })

	target := filepath.Join(dir, "document.pdf")
	putCommandFixture(t, target, "%PDF-sample")
	_, stderr := commandResult(t, 1, nil, "request", target)
	if !strings.Contains(stderr, "--to") {
		t.Fatalf("--to の案内がありません: %s", stderr)
	}
	out, _ := commandResult(t, 0, nil, "request", "--to", other, "--ttl", "14d", target)
	output := target + ".msagreement"
	if !strings.Contains(out, "完了: "+output) || !strings.Contains(out, "合意 ID: sha256:") {
		t.Fatalf("出力が不正です: %s", out)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var proposal struct {
		Type      string `json:"type"`
		V         int    `json:"v"`
		Nonce     string `json:"nonce"`
		CreatedAt string `json:"createdAt"`
		ExpiresAt string `json:"expiresAt"`
		Proposer  string `json:"proposer"`
		Subjects  []struct {
			ID, Name, SHA256, MediaType string
			Size                        int64
		} `json:"subjects"`
		Parties []struct{ DID, Role string } `json:"parties"`
	}
	if err := json.Unmarshal(data, &proposal); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("%PDF-sample"))
	if proposal.Type != "mistsign:agreement" || proposal.V != 1 || proposal.Nonce != requestNonce ||
		proposal.CreatedAt != "2026-12-09T01:02:03.004Z" || proposal.ExpiresAt != "2026-12-23T01:02:03.004Z" ||
		proposal.Proposer != requester || len(proposal.Subjects) != 1 || proposal.Subjects[0].Name != "document.pdf" ||
		proposal.Subjects[0].MediaType != "application/pdf" || proposal.Subjects[0].Size != 11 ||
		proposal.Subjects[0].SHA256 != hex.EncodeToString(digest[:]) || len(proposal.Parties) != 2 ||
		proposal.Parties[0].DID != requester || proposal.Parties[0].Role != "requester" ||
		proposal.Parties[1].DID != other || proposal.Parties[1].Role != "signer" {
		t.Fatalf("提案が不正です:\n%s", data)
	}

	// 既存の出力は上書きしない。
	commandResult(t, 1, nil, "request", "--to", other, target)
	commandResult(t, 1, nil, "request", "--to", requester, "-o", filepath.Join(dir, "self.msagreement"), target)
	commandResult(t, 1, nil, "request", "--to", other, "--ttl", "1h", "-o", filepath.Join(dir, "short.msagreement"), target)
	commandResult(t, 1, nil, "request", "--to", other, "--terms", "", "-o", filepath.Join(dir, "empty.msagreement"), target)
	commandResult(t, 0, nil, "request", "--to", other, "--terms", "署名をお願いします", "--purpose", "com.example:approval", "-o", filepath.Join(dir, "inline.msagreement"), target)
}
