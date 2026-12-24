package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 依頼 → 相手の回答 → 束にまとめる → 検証、の流れを 2 人の鍵で確かめます。
func TestCLIAgreementFlow(t *testing.T) {
	dir, password := generateTestKeys(t)
	aliceDID, _ := commandResult(t, 0, nil, "key", "did")
	bobStore := filepath.Join(dir, "bob-keys")
	commandResult(t, 0, nil, "key", "generate", "--keystore", bobStore, "--password-file", password)
	bobText, _ := commandResult(t, 0, nil, "key", "did", "--keystore", bobStore)
	bob := strings.TrimSpace(bobText)

	aliceDir, bobDir := filepath.Join(dir, "alice"), filepath.Join(dir, "bob")
	for _, d := range []string{aliceDir, bobDir} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	document := filepath.Join(aliceDir, "document.pdf")
	putCommandFixture(t, document, "%PDF-sample")
	commandResult(t, 0, nil, "request", "--to", bob, document)
	proposal := document + ".msagreement"

	// 回答がまだないので、成立していない(終了コード 2)。
	out, _ := commandResult(t, 2, nil, "verify", proposal)
	if !strings.Contains(out, "回答待ち") || !strings.Contains(out, "signer 1 人") {
		t.Fatalf("回答待ちの表示がありません: %s", out)
	}

	// Bob は受け取った提案と対象ファイルを確かめて同意する。
	bobDocument, bobProposal := filepath.Join(bobDir, "document.pdf"), filepath.Join(bobDir, "document.pdf.msagreement")
	copyFile(t, document, bobDocument)
	copyFile(t, proposal, bobProposal)
	out, stderr := commandResult(t, 0, nil, "accept", "--keystore", bobStore, "--password-file", password, "--comment", "確認しました", bobProposal)
	if !strings.Contains(out, "意思表示: 同意") || !strings.Contains(stderr, "内容が依頼と一致しました") {
		t.Fatalf("同意の出力が不正です: %s%s", out, stderr)
	}
	decision := filepath.Join(bobDir, "document.pdf.msdecision")
	// 既存の出力は上書きしない。
	commandResult(t, 1, nil, "accept", "--keystore", bobStore, "--password-file", password, bobProposal)

	// 当事者でない鍵では回答できない。
	carolStore := filepath.Join(dir, "carol-keys")
	commandResult(t, 0, nil, "key", "generate", "--keystore", carolStore, "--password-file", password)
	_, stderr = commandResult(t, 1, nil, "accept", "--keystore", carolStore, "--password-file", password, "-o", filepath.Join(dir, "carol.msdecision"), bobProposal)
	if !strings.Contains(stderr, "当事者ではありません") {
		t.Fatalf("当事者でない案内がありません: %s", stderr)
	}

	// 対象ファイルが依頼と違えば、回答を作らない。
	putCommandFixture(t, bobDocument, "%PDF-changed")
	commandResult(t, 1, nil, "reject", "--keystore", bobStore, "--password-file", password, "-o", filepath.Join(bobDir, "reject.msdecision"), bobProposal)
	copyFile(t, document, bobDocument)

	// Alice は提案と回答で検証し、束にまとめる。
	out, _ = commandResult(t, 0, nil, "verify", "--decision", decision, proposal)
	if !strings.Contains(out, "成立しています") || !strings.Contains(out, "依頼と一致") {
		t.Fatalf("成立の表示がありません: %s", out)
	}
	commandResult(t, 0, nil, "bundle", proposal, decision)
	bundle := filepath.Join(aliceDir, "document.pdf.msbundle")
	out, _ = commandResult(t, 0, nil, bundle)
	if !strings.Contains(out, "成立しています") {
		t.Fatalf("束の自動検証で成立しません: %s", out)
	}
	out, _ = commandResult(t, 0, nil, "verify", "--json", bundle)
	var result struct {
		Status      string `json:"status"`
		AgreementID string `json:"agreementId"`
		Parties     []struct {
			DID, Vote string
		} `json:"parties"`
		ContentStatus string `json:"contentStatus"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil || result.Status != "formed" || len(result.Parties) != 2 ||
		result.Parties[0].DID != strings.TrimSpace(aliceDID) || result.Parties[1].Vote != "accepted" || result.ContentStatus != "verified" {
		t.Fatalf("JSON の結果が不正です: %s (%v)", out, err)
	}

	// Bob が取り下げると、成立しなくなる。
	withdraw := filepath.Join(bobDir, "withdraw.msdecision")
	commandResult(t, 0, nil, "withdraw", "--keystore", bobStore, "--password-file", password, "-o", withdraw, bobProposal)
	out, _ = commandResult(t, 2, nil, "verify", "--decision", withdraw, bundle)
	if !strings.Contains(out, "成立しません") {
		t.Fatalf("取り下げ後の表示が不正です: %s", out)
	}

	// 対象ファイルが変わると無効になる。
	putCommandFixture(t, document, "%PDF-changed")
	out, _ = commandResult(t, 2, nil, "verify", bundle)
	if !strings.Contains(out, "content-mismatch") {
		t.Fatalf("内容の不一致が表示されません: %s", out)
	}

	// 意思表示だけでは検証できない。
	commandResult(t, 1, nil, "verify", decision)
}

// 委任された鍵の同意は既定では root の同意として数え、--direct-only では数えない。
func TestCLIAgreementDirectOnly(t *testing.T) {
	dir, password := generateTestKeys(t)
	rootStore, leafStore := filepath.Join(dir, "root-keys"), filepath.Join(dir, "leaf-keys")
	dids := map[string]string{}
	for _, store := range []string{rootStore, leafStore} {
		commandResult(t, 0, nil, "key", "generate", "--keystore", store, "--password-file", password)
		out, _ := commandResult(t, 0, nil, "key", "did", "--keystore", store)
		dids[store] = strings.TrimSpace(out)
	}
	delegation, _ := commandResult(t, 0, nil, "key", "delegate", "--keystore", rootStore, "--password-file", password, "--leaf", dids[leafStore])
	delegationFile := filepath.Join(dir, "delegation.json")
	putCommandFixture(t, delegationFile, delegation)
	commandResult(t, 0, nil, "key", "link", "--keystore", leafStore, delegationFile)

	document := filepath.Join(dir, "document.pdf")
	putCommandFixture(t, document, "%PDF-sample")
	commandResult(t, 0, nil, "request", "--to", dids[rootStore], document)
	proposal := document + ".msagreement"

	delegated, direct := filepath.Join(dir, "delegated.msdecision"), filepath.Join(dir, "direct.msdecision")
	commandResult(t, 0, nil, "accept", "--keystore", leafStore, "--password-file", password, "-o", delegated, proposal)
	commandResult(t, 0, nil, "accept", "--keystore", rootStore, "--password-file", password, "-o", direct, proposal)

	commandResult(t, 0, nil, "verify", "--decision", delegated, proposal)
	out, _ := commandResult(t, 2, nil, "verify", "--direct-only", "--decision", delegated, proposal)
	if !strings.Contains(out, "回答待ち") || !strings.Contains(out, "委任による意思表示は認めない設定です") {
		t.Fatalf("委任の同意を数えない理由の表示がありません: %s", out)
	}
	commandResult(t, 0, nil, "verify", "--direct-only", "--decision", direct, proposal)
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	data, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, data, 0600); err != nil {
		t.Fatal(err)
	}
}
