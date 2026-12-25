package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/grant/granttest"
	"github.com/tik-choco/tc-sign/internal/sign"
)

func TestCLIVerifySigners(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MISTSIGN_HOME", filepath.Join(dir, "unused"))
	t.Setenv("MISTSIGN_TSA_ROOTS", "")
	id, other := documentIdentity(t, 31), documentIdentity(t, 32)
	target := filepath.Join(dir, "report.txt")
	documentWrite(t, target, []byte("report"))
	sig, err := sign.File(target, id, nil, nil, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	sigPath := target + ".tcsig"
	documentWrite(t, sigPath, sig)
	renamedSig := filepath.Join(dir, "renamed.json")
	documentWrite(t, renamedSig, sig)
	list := filepath.Join(dir, "signers.txt")
	name := `株式会社 "サンプル" \ 経理`
	putCommandFixture(t, list, "\n  # 署名者の一覧\r\n"+`"株式会社 \"サンプル\" \\ 経理" `+id.DID+"\n別名 "+id.DID+"\n")

	t.Run("human_name", func(t *testing.T) {
		out, _ := commandResult(t, 0, nil, "verify", "--signers", list, target)
		want := "署名者: " + name + " (" + id.DID + ") ― 署名者の一覧で確認しました"
		if !strings.Contains(out, want) || strings.Contains(out, "署名者が誰かは確認していません") {
			t.Fatalf("一覧による署名者の表示が不正です: %s", out)
		}
	})
	for _, tc := range []struct {
		name string
		args []string
		want string
		by   []string
	}{
		{"explicit", []string{"verify", "--signers", list, "--json", target}, name, []string{"signers"}},
		{"automatic", []string{"--signers", list, "--json", sigPath}, name, []string{"signers"}},
		{"automatic_content_detection", []string{"--signers", list, "--name", name, "--json", renamedSig}, name, []string{"signers"}},
		{"name", []string{"verify", "--signers", list, "--name", "別名", "--json", target}, "別名", []string{"signers"}},
		{"automatic_name", []string{"--signers", list, "--name", "別名", "--json", sigPath}, "別名", []string{"signers"}},
		{"both", []string{"verify", "--signers", list, "--expect", id.DID, "--json", target}, name, []string{"signers", "expect"}},
		{"expect_only", []string{"verify", "--expect", id.DID, "--json", target}, "", []string{"expect"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, _ := commandResult(t, 0, nil, tc.args...)
			var result struct {
				Valid  bool `json:"valid"`
				Signer struct {
					Name string `json:"name"`
				} `json:"signer"`
				Identity struct {
					Checked bool     `json:"checked"`
					By      []string `json:"by"`
				} `json:"identity"`
			}
			if err := json.Unmarshal([]byte(out), &result); err != nil {
				t.Fatal(err)
			}
			if !result.Valid || result.Signer.Name != tc.want || !result.Identity.Checked || len(result.Identity.By) != len(tc.by) {
				t.Fatalf("署名者の JSON が不正です: %s", out)
			}
			for _, by := range tc.by {
				if !slices.Contains(result.Identity.By, by) {
					t.Fatalf("identity.by に %s がありません: %s", by, out)
				}
			}
		})
	}
	t.Run("unverified_identity", func(t *testing.T) {
		out, _ := commandResult(t, 0, nil, "verify", target)
		want := "注意: 署名とファイルは一致していますが、署名者が誰かは確認していません(--signers か --expect で確認できます)"
		if !strings.Contains(out, want) {
			t.Fatalf("本人確認なしの注意がありません: %s", out)
		}
		out, _ = commandResult(t, 0, nil, "verify", "--json", target)
		var result map[string]json.RawMessage
		if err := json.Unmarshal([]byte(out), &result); err != nil {
			t.Fatal(err)
		}
		var identity struct {
			Checked bool     `json:"checked"`
			By      []string `json:"by"`
		}
		if err := json.Unmarshal(result["identity"], &identity); err != nil || identity.Checked || identity.By == nil || len(identity.By) != 0 {
			t.Fatalf("本人確認なしの JSON が不正です: %s (%v)", out, err)
		}
		var signer map[string]json.RawMessage
		if err := json.Unmarshal(result["signer"], &signer); err != nil {
			t.Fatal(err)
		}
		if _, present := signer["name"]; present {
			t.Fatalf("一覧なしで signer.name が出力されました: %s", out)
		}
	})

	foreign := filepath.Join(dir, "foreign.txt")
	putCommandFixture(t, foreign, "別人 "+other.DID+"\n")
	empty := filepath.Join(dir, "empty.txt")
	putCommandFixture(t, empty, "\n  # 空の一覧\n")
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"unregistered", []string{"verify", "--signers", foreign, target}},
		{"empty_list", []string{"verify", "--signers", empty, target}},
		{"name_mismatch", []string{"verify", "--signers", list, "--name", "不在", target}},
		{"expect_mismatch", []string{"verify", "--signers", list, "--expect", other.DID, target}},
		{"list_mismatch_with_expect", []string{"verify", "--signers", foreign, "--expect", id.DID, target}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, _ := commandResult(t, 2, nil, tc.args...)
			if !strings.Contains(out, "無効") {
				t.Fatalf("照合不一致が表示されませんでした: %s", out)
			}
		})
	}

	for _, args := range [][]string{
		{"verify", "--name", name, target},
		{"verify", "--signers", "", target},
		{"verify", "--signers", list, "--name", "", target},
		{"--name", name, sigPath},
		{"--signers", "", sigPath},
		{"--signers", list, "--name", "", sigPath},
		{"--signers", list, target},
		{"--signers", list, "--name", name, target},
		{"verify", "--signers", filepath.Join(dir, "missing.txt"), target},
	} {
		commandResult(t, 1, nil, args...)
	}
	if _, err := os.Stat(sigPath + ".tcsig"); !os.IsNotExist(err) {
		t.Fatalf("自動検証が署名ファイルを作りました: %v", err)
	}

	for _, tc := range []struct {
		name, line string
	}{
		{"unknown_option", "名前 unknown " + id.DID},
		{"duplicate_option", "名前 root,root " + id.DID},
		{"invalid_did", "名前 did:key:invalid"},
		{"long_name", strings.Repeat("名", 201) + " " + id.DID},
		{"bad_escape", `"名前\n" ` + id.DID},
		{"invalid_date", "名前 valid-after=2026-02-30 " + id.DID},
		{"invalid_utf8", "名前 " + id.DID + string([]byte{0xff})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := filepath.Join(dir, tc.name+".txt")
			putCommandFixture(t, bad, "# コメント\n"+tc.line+"\n")
			out, stderr := commandResult(t, 1, nil, "verify", "--signers", bad, "--json", target)
			if out != "" || !strings.Contains(stderr, "2") || !strings.Contains(stderr, "行") {
				t.Fatalf("不正な一覧の行番号付きエラーが不正です: %s%s", out, stderr)
			}
		})
	}
	t.Run("oversize", func(t *testing.T) {
		bad := filepath.Join(dir, "oversize.txt")
		putCommandFixture(t, bad, "#"+strings.Repeat(" ", 1<<20))
		commandResult(t, 1, nil, "verify", "--signers", bad, target)
	})
}

func TestCLIVerifyDelegatedSigners(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MISTSIGN_HOME", filepath.Join(dir, "unused"))
	t.Setenv("MISTSIGN_TSA_ROOTS", "")
	root, leaf := documentIdentity(t, 33), documentIdentity(t, 34)
	at := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	signingGrant := granttest.Grant(root.PrivateKey, leaf.DID, "file-sign", at.Add(-time.Hour), at.Add(-time.Hour).Add(24*time.Hour))
	target := filepath.Join(dir, "report.txt")
	documentWrite(t, target, []byte("report"))
	sig, err := sign.File(target, leaf, nil, signingGrant, at)
	if err != nil {
		t.Fatal(err)
	}
	documentWrite(t, target+".tcsig", sig)
	list := filepath.Join(dir, "signers.txt")
	for _, tc := range []struct {
		name, row string
		code      int
	}{
		{"root", "サンプル root " + root.DID, 0},
		{"root_without_option", "サンプル " + root.DID, 2},
		{"leaf", "サンプル " + leaf.DID, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			putCommandFixture(t, list, tc.row+"\n")
			out, _ := commandResult(t, tc.code, nil, "verify", "--signers", list, "--json", target)
			var result struct {
				Valid  bool `json:"valid"`
				Signer struct {
					Name string `json:"name"`
				} `json:"signer"`
			}
			if err := json.Unmarshal([]byte(out), &result); err != nil {
				t.Fatal(err)
			}
			if result.Valid != (tc.code == 0) || (tc.code == 0 && result.Signer.Name != "サンプル") || (tc.code == 2 && result.Signer.Name != "") {
				t.Fatalf("Grant 付きの署名の一覧照合の結果が不正です: %s", out)
			}
		})
	}
}
