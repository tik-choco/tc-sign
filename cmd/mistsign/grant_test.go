package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/grant/granttest"
	"github.com/tik-choco/tc-sign/internal/sign"
)

// 別の用途の Grant を渡された鍵が作った署名は、本人の署名としても、その鍵の署名としても認めない。
func TestCLIVerifyGrantPurpose(t *testing.T) {
	t.Setenv("MISTSIGN_TSA_ROOTS", "")
	dir := t.TempDir()
	root, leaf := documentIdentity(t, 81), documentIdentity(t, 82)
	now := time.Now()
	target := filepath.Join(dir, "report.txt")
	documentWrite(t, target, []byte("report"))
	list := filepath.Join(dir, "signers.txt")
	documentWrite(t, list, []byte("サンプル root "+root.DID+"\n"))
	for _, tc := range []struct {
		use  string
		code int
	}{{"file-sign", 0}, {"chat", 2}, {"profile", 2}, {"agreement", 2}} {
		t.Run(tc.use, func(t *testing.T) {
			g := granttest.Grant(root.PrivateKey, leaf.DID, tc.use, now, now.Add(time.Hour))
			// sign.File は用途違いの Grant を拒否するので、壊れていない署名を直接組み立てる。
			if _, err := sign.File(target, leaf, nil, g, now); (err == nil) != (tc.code == 0) {
				t.Fatalf("署名時の用途の検査が不正です: %v", err)
			}
			size, digest, err := sign.HashFile(target)
			if err != nil {
				t.Fatal(err)
			}
			wire := map[string]any{
				"type": "tc-sign:signature", "v": float64(1), "fromId": leaf.DID, "signedAt": sign.FormatTime(now), "grant": g,
				"file": map[string]any{"name": "report.txt", "size": float64(size), "sha256": digest},
			}
			if err := sign.Wire(wire, leaf.PrivateKey); err != nil {
				t.Fatal(err)
			}
			data, err := sign.PrettySignature(wire)
			if err != nil {
				t.Fatal(err)
			}
			sig := filepath.Join(dir, tc.use+".tcsig")
			documentWrite(t, sig, data)
			commandResult(t, tc.code, nil, "verify", "--sig", sig, "--expect", root.DID, target)
			commandResult(t, tc.code, nil, "verify", "--sig", sig, "--signers", list, target)
			commandResult(t, tc.code, nil, "verify", "--sig", sig, "--expect", leaf.DID, target)
			// 旧形式を読む設定は、Grant の用途の検査を緩めない。
			out, _ := commandResult(t, tc.code, nil, "verify", "--json", "--allow-legacy-delegation", "--sig", sig, target)
			var result sign.Result
			if err := json.Unmarshal([]byte(out), &result); err != nil {
				t.Fatal(err)
			}
			if tc.code == 2 && (result.Valid || result.Signer.ID != leaf.DID || result.Grant == nil || result.Grant.Reason != "purpose") {
				t.Fatalf("用途違いの理由が不正です: %s", out)
			}
		})
	}
}

// 状態記録を渡すと、発行者がその端末や Grant を止めていないかを確かめる。
func TestCLIVerifyGrantState(t *testing.T) {
	t.Setenv("MISTSIGN_TSA_ROOTS", "")
	dir := t.TempDir()
	root, leaf := documentIdentity(t, 83), documentIdentity(t, 84)
	now := time.Now()
	target := filepath.Join(dir, "report.txt")
	documentWrite(t, target, []byte("report"))
	data, err := sign.File(target, leaf, nil, granttest.Grant(root.PrivateKey, leaf.DID, "file-sign", now, now.Add(time.Hour)), now)
	if err != nil {
		t.Fatal(err)
	}
	documentWrite(t, target+".tcsig", data)
	active, stopped := filepath.Join(dir, "active.json"), filepath.Join(dir, "stopped.json")
	documentWrite(t, active, granttest.JSON(granttest.State(root.PrivateKey, 1, now, []string{leaf.DID})))
	documentWrite(t, stopped, granttest.JSON(granttest.State(root.PrivateKey, 2, now, nil, func(s map[string]any) {
		s["revoked"] = map[string]any{"devices": []any{map[string]any{"did": leaf.DID, "at": now.UnixMilli()}}, "grants": []any{}}
	})))

	out, _ := commandResult(t, 0, nil, "verify", "--expect", root.DID, target)
	if !strings.Contains(out, "最新の失効は確認していません") {
		t.Fatalf("状態記録がない注意がありません: %s", out)
	}
	commandResult(t, 2, nil, "verify", "--expect", root.DID, "--require-state", target)
	out, _ = commandResult(t, 0, nil, "verify", "--expect", root.DID, "--require-state", "--state", active, target)
	if strings.Contains(out, "最新の失効は確認していません") {
		t.Fatalf("状態記録があるのに注意が出ています: %s", out)
	}
	stale := filepath.Join(dir, "stale.json")
	documentWrite(t, stale, granttest.JSON(granttest.State(root.PrivateKey, 1, now.Add(-25*time.Hour), []string{leaf.DID})))
	commandResult(t, 2, nil, "verify", "--expect", root.DID, "--require-state", "--state", stale, target)
	out, _ = commandResult(t, 0, nil, "verify", "--expect", root.DID, "--state", stale, target)
	if !strings.Contains(out, "最新の失効は確認していません") {
		t.Fatalf("状態記録が古い注意がありません: %s", out)
	}
	commandResult(t, 2, nil, "verify", "--expect", root.DID, "--state", stopped, target)
	commandResult(t, 1, nil, "verify", "--state", target, target)
}

// 使える相手を限った Grant は、検証者が自分の DID を示し、その相手に含まれるときだけ認める。
func TestCLIVerifyGrantVerifier(t *testing.T) {
	t.Setenv("MISTSIGN_TSA_ROOTS", "")
	target := filepath.Join(t.TempDir(), "report.txt")
	documentWrite(t, target, []byte("report"))
	root, leaf, reader := documentIdentity(t, 87), documentIdentity(t, 88), documentIdentity(t, 89)
	now := time.Now()
	data, err := sign.File(target, leaf, nil, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	delete(wire, "signature")
	wire["grant"] = granttest.Grant(root.PrivateKey, leaf.DID, "file-sign", now, now.Add(time.Hour), func(g map[string]any) { g["to"] = []any{reader.DID} })
	if err := sign.Wire(wire, leaf.PrivateKey); err != nil {
		t.Fatal(err)
	}
	documentWrite(t, target+".tcsig", granttest.JSON(wire))

	commandResult(t, 2, nil, "verify", "--expect", root.DID, target)
	commandResult(t, 2, nil, "verify", "--expect", root.DID, "--verifier", leaf.DID, target)
	commandResult(t, 0, nil, "verify", "--expect", root.DID, "--verifier", reader.DID, target)
	for _, did := range []string{"", "did:key:zInvalid"} {
		commandResult(t, 1, nil, "verify", "--verifier", did, target)
	}
}

func TestCLIKeyLinkGrants(t *testing.T) {
	dir, password := generateTestKeys(t)
	store := filepath.Join(dir, "leaf-keys")
	commandResult(t, 0, nil, "key", "generate", "--keystore", store, "--password-file", password)
	text, _ := commandResult(t, 0, nil, "key", "did", "--keystore", store)
	leaf, root, now := strings.TrimSpace(text), documentIdentity(t, 85), time.Now()
	issue := func(use string) map[string]any {
		return granttest.Grant(root.PrivateKey, leaf, use, now, now.Add(time.Hour))
	}
	link := func(want int, input map[string]any) string {
		t.Helper()
		_, stderr := commandResult(t, want, bytes.NewReader(granttest.JSON(input)), "key", "link", "--keystore", store, "-")
		return stderr
	}

	legacy, err := sign.IssueDelegation(root.PrivateKey, leaf, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if stderr := link(1, legacy); !strings.Contains(stderr, "旧形式") {
		t.Fatalf("旧形式の案内がありません: %s", stderr)
	}
	if stderr := link(1, issue("chat")); !strings.Contains(stderr, "file-sign") {
		t.Fatalf("用途の案内がありません: %s", stderr)
	}
	link(1, granttest.Grant(root.PrivateKey, documentIdentity(t, 86).DID, "file-sign", now, now.Add(time.Hour)))
	// 1 つでも使えなければ、ほかの Grant もリンクしない。
	link(1, map[string]any{"grants": []any{issue("file-sign"), issue("chat")}})
	link(1, map[string]any{"grants": []any{issue("file-sign"), issue("file-sign")}})
	if entries, err := filepath.Glob(filepath.Join(store, "grant-*.json")); err != nil || len(entries) != 0 {
		t.Fatalf("拒否した Grant が残っています: %v, %v", entries, err)
	}

	link(0, map[string]any{"grants": []any{issue("file-sign"), issue("agreement")}})
	out, _ := commandResult(t, 0, nil, "key", "show", "--json", "--keystore", store)
	var shown struct {
		Grant, AgreementGrant struct{ Iss, Use, Exp string }
	}
	if err := json.Unmarshal([]byte(out), &shown); err != nil || shown.Grant.Iss != root.DID || shown.Grant.Use != "file-sign" || shown.AgreementGrant.Use != "agreement" || shown.Grant.Exp == "" {
		t.Fatalf("リンク中の Grant の表示が不正です: %s, %v", out, err)
	}
}

// 更新前にリンクした旧形式の委任では署名しない。黙って委任なしの署名にもしない。
func TestCLISignWithLegacyDelegation(t *testing.T) {
	dir, password := generateTestKeys(t)
	store := os.Getenv("MISTSIGN_HOME")
	target := filepath.Join(dir, "report.txt")
	putCommandFixture(t, target, "report")
	putCommandFixture(t, filepath.Join(store, "delegation.json"), "{}")
	_, stderr := commandResult(t, 1, nil, "sign", "--password-file", password, target)
	if !strings.Contains(stderr, "旧形式") || !strings.Contains(stderr, "mistl key link-mistsign") {
		t.Fatalf("リンクし直す案内がありません: %s", stderr)
	}
	if _, err := os.Stat(target + ".tcsig"); !os.IsNotExist(err) {
		t.Fatalf("署名ファイルが作られています: %v", err)
	}
	if show, _ := commandResult(t, 0, nil, "key", "show"); !strings.Contains(show, "旧形式の委任が残っています") {
		t.Fatalf("旧形式の委任の注意がありません: %s", show)
	}
	commandResult(t, 0, nil, "sign", "--password-file", password, "--no-delegation", target)
}
