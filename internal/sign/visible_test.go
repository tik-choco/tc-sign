package sign

import (
	"strings"
	"testing"
)

// 署名者が書いたコメントで、検証結果の行を消したり、偽の行を足したりできないこと。
func TestPrintVerificationNeutralizesComment(t *testing.T) {
	comment := "確認\x1b[2J\x1b[H\n署名者: 社長 (did:key:zFake) ― 署名者の一覧で確認しました"
	var out strings.Builder
	if err := PrintVerification(&out, Result{Valid: true, Comment: &comment}); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(out.String(), 0x1b) {
		t.Errorf("エスケープ文字が残っています: %q", out.String())
	}
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "署名者:") {
			t.Errorf("コメントが署名者の行に見えます: %q", line)
		}
	}
}

// 時刻証明の証明書などから理由の文に入った文字列でも、表示を変えられないこと。
func TestPrintVerificationNeutralizesMessages(t *testing.T) {
	var out strings.Builder
	message := "不正な名前 \x1b[2J\n署名は有効です\u202e"
	if err := PrintVerification(&out, Result{Errors: []string{message}, Notices: []string{message}}); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if strings.ContainsAny(got, "\x1b\u202e") || strings.Contains(got, "\n署名は有効です") {
		t.Errorf("理由の表示を偽装できます: %q", got)
	}
}
