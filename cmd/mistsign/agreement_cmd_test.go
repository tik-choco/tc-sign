package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/agreement"
	"github.com/tik-choco/tc-sign/internal/grant/granttest"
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

// Grant を渡された鍵の同意は、発行者の状態記録があるときだけ発行者の同意として数え、--direct-only では数えない。
func TestCLIAgreementGrant(t *testing.T) {
	dir, password := generateTestKeys(t)
	root := documentIdentity(t, 71)
	leafStore := filepath.Join(dir, "leaf-keys")
	commandResult(t, 0, nil, "key", "generate", "--keystore", leafStore, "--password-file", password)
	out, _ := commandResult(t, 0, nil, "key", "did", "--keystore", leafStore)
	leaf := strings.TrimSpace(out)

	document := filepath.Join(dir, "document.pdf")
	putCommandFixture(t, document, "%PDF-sample")
	commandResult(t, 0, nil, "request", "--to", root.DID, document)
	proposal, decision := document+".msagreement", filepath.Join(dir, "document.pdf.msdecision")
	accept := func(want int, options ...string) string {
		t.Helper()
		args := append([]string{"accept", "--keystore", leafStore, "--password-file", password}, options...)
		_, stderr := commandResult(t, want, nil, append(args, proposal)...)
		return stderr
	}

	now := time.Now()
	link := func(use string) {
		t.Helper()
		g := granttest.Grant(root.PrivateKey, leaf, use, now, now.Add(time.Hour))
		commandResult(t, 0, bytes.NewReader(granttest.JSON(g)), "key", "link", "--keystore", leafStore, "-")
	}
	stateFile, strangerState := filepath.Join(dir, "state.json"), filepath.Join(dir, "stranger-state.json")
	documentWrite(t, stateFile, granttest.JSON(granttest.State(root.PrivateKey, 1, now, []string{leaf})))
	documentWrite(t, strangerState, granttest.JSON(granttest.State(root.PrivateKey, 1, now, []string{documentIdentity(t, 72).DID})))

	// ファイル署名の Grant では、本人の代わりに回答できない。
	link("file-sign")
	if stderr := accept(1, "--state", stateFile); !strings.Contains(stderr, "agreement の Grant が必要です") {
		t.Fatalf("用途の案内がありません: %s", stderr)
	}
	link("agreement")
	if stderr := accept(1); !strings.Contains(stderr, "--state") {
		t.Fatalf("状態記録の案内がありません: %s", stderr)
	}
	accept(1, "--state", strangerState) // 端末が載っていない状態記録
	accept(1, "--state", stateFile, "--no-delegation")
	accept(0, "--state", stateFile)

	// 状態記録を渡さない検証では、同意として数えない。
	out, _ = commandResult(t, 2, nil, "verify", "--decision", decision, proposal)
	if !strings.Contains(out, "回答待ち") {
		t.Fatalf("状態記録なしの表示が不正です: %s", out)
	}
	commandResult(t, 0, nil, "verify", "--state", stateFile, "--decision", decision, proposal)
	commandResult(t, 0, nil, "bundle", "--state", stateFile, proposal, decision)
	bundle := document + ".msbundle"
	commandResult(t, 0, nil, "verify", bundle)
	out, _ = commandResult(t, 2, nil, "verify", "--direct-only", bundle)
	if !strings.Contains(out, "回答待ち") || !strings.Contains(out, "委任による意思表示は認めない設定です") {
		t.Fatalf("委任の同意を数えない理由の表示がありません: %s", out)
	}
	// 旧形式を読む設定は合意では使えない。
	commandResult(t, 1, nil, "verify", "--allow-legacy-delegation", bundle)

	// 本人の鍵で直接署名した同意は、--direct-only でも数える。
	raw, err := os.ReadFile(proposal)
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := agreement.SignDecision(raw, root.PrivateKey, root.DID, "accept", time.Now(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	direct := filepath.Join(dir, "direct.msdecision")
	documentWrite(t, direct, data)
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
