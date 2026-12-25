package sign

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/timestamp"
)

// TypeScript 版の結果はコードで、この実装の結果は文章で表す。対応する文章の一部で照合する。
var fileSignMessages = map[string]string{
	"invalid-grant":                 "添付された Grant では、本人のファイル署名と認められません",
	"legacy-delegation-not-allowed": "--allow-legacy-delegation",
	"delegation-not-allowed":        "委任による署名は認めない設定です",
	"revoked-without-timestamp":     "失効しています",
	"state-conflict":                "番号の衝突",
	"root-retired":                  "失効しています",
	"revocation-unchecked":          "最新の失効は確認していません",
	"legacy-delegation":             "旧形式の委任",
	"invalid-state":                 "状態記録",
}

// testdata/file-sign.json は TypeScript 版 mistsign の共通ベクタ(出どころは testdata/SOURCE.md)です。
func TestFileSignVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/file-sign.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []struct {
			ID    string `json:"id"`
			Input struct {
				Signature string `json:"signature"`
				File      struct {
					Name string `json:"name"`
					Data []byte `json:"dataBase64"`
				} `json:"file"`
				NowMs                 int64    `json:"nowMs"`
				Expect                string   `json:"expect"`
				Verifier              string   `json:"verifier"`
				States                []string `json:"states"`
				RequireState          bool     `json:"requireState"`
				DirectOnly            bool     `json:"directOnly"`
				AllowLegacyDelegation bool     `json:"allowLegacyDelegation"`
				Timestamp             []byte   `json:"timestampBase64"`
				Roots                 [][]byte `json:"rootsBase64"`
			} `json:"input"`
			Expected struct {
				Status     string          `json:"status"`
				Errors     []string        `json:"errors"`
				Notices    []string        `json:"notices"`
				Signer     json.RawMessage `json:"signer"`
				Grant      json.RawMessage `json:"grant"`
				Delegation json.RawMessage `json:"delegation"`
				Diagnostic string          `json:"diagnostic"`
			} `json:"expected"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) == 0 {
		t.Fatal("ケースがありません")
	}
	for _, c := range file.Cases {
		t.Run(c.ID, func(t *testing.T) {
			in, want := c.Input, c.Expected
			opts := VerifyOptions{
				Now: time.UnixMilli(in.NowMs), Expect: in.Expect, Verifier: in.Verifier, RequireState: in.RequireState,
				DirectOnly: in.DirectOnly, AllowLegacyDelegation: in.AllowLegacyDelegation, Timestamp: in.Timestamp,
			}
			for _, state := range in.States {
				opts.States = append(opts.States, []byte(state))
			}
			if in.Roots != nil {
				pool, err := timestamp.ParseRoots(in.Roots)
				if err != nil {
					t.Fatal(err)
				}
				opts.TSARoots = pool
			}
			got, err := Verify(Input{Signature: []byte(in.Signature), ContentName: in.File.Name, Content: verificationContent(in.File.Data, in.File.Name), Options: opts})
			if want.Status == "error" {
				if err == nil || !strings.Contains(err.Error(), fileSignMessage(t, want.Diagnostic)) {
					t.Fatalf("エラー %s を期待しましたが、得られたのは %v です", want.Diagnostic, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Valid != (want.Status == "verified") {
				t.Fatalf("判定が違います: 期待 %s、実際 %+v", want.Status, got)
			}
			matchMessages(t, "errors", want.Errors, got.Errors)
			matchMessages(t, "notices", want.Notices, got.Notices)
			matchJSON(t, "signer", want.Signer, got.Signer)
			if (want.Grant != nil) != (got.Grant != nil) || (want.Delegation != nil) != (got.Delegation != nil) {
				t.Fatalf("grant・delegation の有無が違います: %+v", got)
			}
			if want.Grant != nil {
				matchJSON(t, "grant", want.Grant, got.Grant)
			}
			if want.Delegation != nil {
				matchJSON(t, "delegation", want.Delegation, got.Delegation)
			}
		})
	}
}

func fileSignMessage(t *testing.T, code string) string {
	t.Helper()
	text, ok := fileSignMessages[code]
	if !ok {
		t.Fatalf("コード %q に対応する文章がありません", code)
	}
	return text
}

func matchMessages(t *testing.T, label string, codes, messages []string) {
	t.Helper()
	if len(codes) != len(messages) {
		t.Fatalf("%s の数が違います: 期待 %v、実際 %v", label, codes, messages)
	}
	for i, code := range codes {
		if !strings.Contains(messages[i], fileSignMessage(t, code)) {
			t.Errorf("%s が違います: 期待 %s、実際 %s", label, code, messages[i])
		}
	}
}

func matchJSON(t *testing.T, label string, want json.RawMessage, got any) {
	t.Helper()
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var a, b any
	if err := json.Unmarshal(want, &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encoded, &b); err != nil {
		t.Fatal(err)
	}
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	if string(x) != string(y) {
		t.Errorf("%s が違います\n期待: %s\n実際: %s", label, x, y)
	}
}
