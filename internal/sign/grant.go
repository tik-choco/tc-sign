package sign

import (
	"fmt"
	"time"

	"github.com/tik-choco/tc-sign/internal/grant"
)

// CheckGrant は、leaf が now の時点で本人の代わりにファイルへ署名できる Grant かを調べます。
func CheckGrant(raw []byte, leaf string, now time.Time) error {
	if _, reason := grant.Verify(raw, grant.Request{At: now, Holder: leaf, Use: grant.FileSign, Resource: "*"}, nil); reason != "" {
		return fmt.Errorf("ファイル署名に使えない Grant です: %s", GrantReason(reason))
	}
	return nil
}

// ReadState は状態記録(mist-state)のファイルを読み込みます。
func ReadState(path string) ([]byte, error) {
	return readSignedDocument(path, "状態記録", grant.MaxStateSize)
}

func resultGrant(info grant.Info) *ResultGrant {
	return &ResultGrant{Issuer: info.Issuer, Use: info.Use, NotBefore: FormatTime(info.NotBefore), Expires: FormatTime(info.Expires)}
}

func grantRefusal(reason string) string {
	return fmt.Sprintf("添付された Grant では、本人のファイル署名と認められません: %s", GrantReason(reason))
}

func stoppedRefusal(reason string) string {
	return fmt.Sprintf("署名者の状態記録により、この署名は認められません: %s", GrantReason(reason))
}

// GrantReason は Grant を認めない理由のコードに、説明を付けて返します。
func GrantReason(code string) string {
	text := map[string]string{
		"purpose":           "用途が違います",
		"action":            "必要な操作が含まれていません",
		"resource":          "対象が違います",
		"time":              "期間外です",
		"audience":          "署名した鍵に出されたものではありません",
		"verifier":          "使える相手が限られています",
		"revoked":           "失効しています",
		"limit":             "使用量の上限が付いた Grant は署名に使えません",
		"lifetime":          "期間が用途の上限を超えています",
		"rel":               "本人の端末に出されたものではありません",
		"signature":         "Grant の署名が一致しません",
		"state-unavailable": "発行者の状態記録がありません",
		"state-stale":       "発行者の状態記録が 24 時間より古いものです",
		"state-conflict":    "発行者の状態記録に、番号の衝突があります",
		"device-unlisted":   "署名した鍵が、発行者の端末の一覧にありません",
	}[code]
	if text == "" {
		text = "形式が正しくありません"
	}
	return fmt.Sprintf("%s (%s)", text, code)
}
