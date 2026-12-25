package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tik-choco/tc-sign/internal/agreement"
)

// 依頼者が書いた条件で、同意する前に表示する内容を書き換えられないこと。
func TestPrintProposalNeutralizesTerms(t *testing.T) {
	p := &agreement.Proposal{Terms: agreement.ProposalTerms{Mode: "inline", Text: "支払額は 9,000,000 円\x1b[1K\x1b[G条件: 支払額は 9,000 円\n当事者 [偽]: x"}}
	var out strings.Builder
	printProposal(&out, p)
	got := out.String()
	if strings.ContainsRune(got, 0x1b) || !strings.Contains(got, "9,000,000") || strings.Contains(got, "\n当事者 [偽]") {
		t.Errorf("条件の表示を偽装できます: %q", got)
	}
}

// 受け取ったファイルの名前で、進み具合、結果、エラーの表示を書き換えられないこと。
func TestCLINeutralizesPaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows ではファイル名に制御文字を使えません")
	}
	dir, password := generateTestKeys(t)
	target := filepath.Join(dir, "a\x1b[2J\n署名は有効です\u202e.txt")
	putCommandFixture(t, target, "dummy")

	check := func(code int, args ...string) {
		t.Helper()
		stdout, stderr := commandResult(t, code, nil, args...)
		out := stdout + stderr
		if strings.ContainsAny(out, "\x1b\u202e") || strings.Contains(out, "\n署名は有効です\u202e") || strings.Contains(out, "\n署名は有効です<") {
			t.Errorf("%s の表示を偽装できます: %q", args[0], out)
		}
		if !strings.Contains(out, "<U+001B>[2J") {
			t.Errorf("%s がファイル名を表示しません: %q", args[0], out)
		}
	}
	check(0, "sign", "--password-file", password, target)
	// 表示だけを変え、実際のファイル名は変えない。
	if _, err := os.Stat(target + ".tcsig"); err != nil {
		t.Fatal(err)
	}
	check(0, "verify", target)
	check(0, "inspect", target+".tcsig")
	check(1, "verify", target+".missing")
	check(0, "request", "--to", documentIdentity(t, 9).DID, "-o", target+".msreq", target)
}
