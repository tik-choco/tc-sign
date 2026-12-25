package sign

import (
	"fmt"
	"time"

	"github.com/tik-choco/tc-sign/internal/timestamp"
)

// ExplainStatus は検証ページの総合結果の種類です。
type ExplainStatus string

const (
	ExplainVerified          ExplainStatus = "verified"
	ExplainSignerUnconfirmed ExplainStatus = "signer-unconfirmed"
	ExplainInvalid           ExplainStatus = "invalid"
	ExplainError             ExplainStatus = "error"
)

// ExplainItem は検証ページの詳細の 1 項目です。
type ExplainItem struct {
	Kind    string   `json:"kind"`              // "normal" | "warn" | "error"
	Text    string   `json:"text"`              // 最初に表示する文
	Details []string `json:"details,omitempty"` // 補足(UTC 時刻、DID、理由など)
}

// Explanation は検証ページで表示する総合結果と詳細文言です。
type Explanation struct {
	Status     ExplainStatus `json:"status"`
	Mark       string        `json:"mark"`
	Headline   string        `json:"headline"`
	Detail     string        `json:"detail,omitempty"`
	SignerKey  *ExplainItem  `json:"signerKey,omitempty"`
	Time       *ExplainItem  `json:"time,omitempty"`
	Revocation []ExplainItem `json:"revocation,omitempty"`
	Comment    *string       `json:"comment,omitempty"`
	FileName   string        `json:"fileName,omitempty"`
	Notices    []string      `json:"notices,omitempty"`
	Reasons    []string      `json:"reasons,omitempty"`
}

const signerUnconfirmedDetail = "ファイルは、署名が付けられたときから変更されていません。署名した人を確かめるには、相手から(メールや契約書など、このファイルとは別の方法で)知らされた DID を、下の『相手から知らされた DID』の欄に貼り付けてください。"

// Explain は検証結果から検証ページの総合結果と表示文言を組み立てます。
func Explain(result Result, err error, zone DisplayZone) Explanation {
	if err != nil {
		return Explanation{
			Status:   ExplainError,
			Mark:     "?",
			Headline: "? 確認を始められませんでした",
			Detail:   err.Error(),
		}
	}
	if zone == nil {
		zone = LocationZone(time.UTC)
	}

	exp := Explanation{
		Comment:  result.Comment,
		FileName: result.File.Name,
	}

	switch {
	case !result.Valid:
		exp.Status = ExplainInvalid
		exp.Mark = "✖"
		exp.Headline = "✖ 無効: この署名は確認できませんでした"
	case result.Identity.Checked:
		who := result.Signer.Name
		if who == "" {
			who = "あなたが入力した DID の持ち主"
		}
		exp.Status = ExplainVerified
		exp.Mark = "✔"
		exp.Headline = fmt.Sprintf("✔ 確認済み: 署名は正しく、署名者は%sです", who)
	default:
		exp.Status = ExplainSignerUnconfirmed
		exp.Mark = "⚠"
		exp.Headline = "⚠ 署名者が未確認: このファイルに署名を付けた人が誰かは、まだ分かりません。誰でも自分の鍵で署名を作れます"
		exp.Detail = signerUnconfirmedDetail
	}

	if result.Signer.ID != "" || result.Signer.Leaf != "" {
		exp.SignerKey = explainSignerKey(result, zone)
	}
	if result.SignedAt != "" || result.Time.Timestamp.Status == timestamp.StatusVerified {
		exp.Time = explainTime(result, zone)
	}
	exp.Revocation = explainRevocations(result, zone)

	if result.File.Name != "" && !result.File.NameMatches {
		exp.Notices = append(exp.Notices, fmt.Sprintf("署名時のファイル名「%s」と異なります", result.File.Name))
	}
	if len(result.Notices) > 0 {
		exp.Notices = append(exp.Notices, result.Notices...)
	}
	if len(result.Errors) > 0 {
		exp.Reasons = append([]string(nil), result.Errors...)
	}

	return exp
}

func explainSignerKey(result Result, zone DisplayZone) *ExplainItem {
	leaf := result.Signer.Leaf
	if leaf == "" {
		leaf = result.Signer.ID
	}
	if result.Signer.Delegated && result.Grant != nil {
		localIat, utcIat := formatExplainTime(result.Grant.NotBefore, zone)
		localExp, utcExp := formatExplainTime(result.Grant.Expires, zone)
		details := []string{
			fmt.Sprintf("署名した鍵 (leaf): %s", leaf),
			fmt.Sprintf("認めた期間 (UTC): %s 〜 %s", utcIat, utcExp),
		}
		if result.Signer.Name != "" {
			details = append([]string{fmt.Sprintf("署名者名: %s", result.Signer.Name)}, details...)
		}
		return &ExplainItem{
			Kind: "normal",
			Text: fmt.Sprintf("署名した鍵: 署名者本人(DID %s)が、自分の代わりにファイルへ署名することを認めた別の鍵です(自動処理用の鍵など)。認めた期間: %s から %s まで。署名者としては本人として扱います",
				result.Signer.Root, localIat, localExp),
			Details: details,
		}
	}
	if result.Grant != nil || result.Delegation != nil {
		details := []string{
			fmt.Sprintf("署名した鍵 (DID): %s", leaf),
		}
		if result.Signer.Name != "" {
			details = append([]string{fmt.Sprintf("署名者名: %s", result.Signer.Name)}, details...)
		}
		return &ExplainItem{
			Kind:    "warn",
			Text:    fmt.Sprintf("⚠ 本人が別の鍵に署名を任せたと書かれていますが、ファイル署名を認めたものとは確認できませんでした。本人の署名としては扱いません(署名した鍵: DID %s)", leaf),
			Details: details,
		}
	}
	details := []string{
		fmt.Sprintf("DID: %s", leaf),
	}
	if result.Signer.Name != "" {
		details = append([]string{fmt.Sprintf("署名者名: %s", result.Signer.Name)}, details...)
	}
	return &ExplainItem{
		Kind:    "normal",
		Text:    "署名した鍵: 署名者本人の鍵です",
		Details: details,
	}
}

func explainTime(result Result, zone DisplayZone) *ExplainItem {
	localSigned, utcSigned := formatExplainTime(result.SignedAt, zone)
	switch result.Time.Timestamp.Status {
	case timestamp.StatusVerified:
		localGen, utcGen := formatExplainTime(result.Time.Timestamp.GenTime, zone)
		details := []string{
			fmt.Sprintf("時刻証明 (UTC): %s", utcGen),
		}
		if result.SignedAt != "" {
			details = append(details, fmt.Sprintf("署名日時(自己申告): %s / UTC: %s", localSigned, utcSigned))
		}
		return &ExplainItem{
			Kind: "normal",
			Text: fmt.Sprintf("時刻証明: 確認済み。このファイルの署名が遅くとも %sには存在していたことを、時刻証明の発行元「%s」が証明しています",
				localGen, result.Time.Timestamp.TSA),
			Details: details,
		}
	case timestamp.StatusUnverified:
		details := []string{}
		if result.SignedAt != "" {
			details = append(details, fmt.Sprintf("署名日時(自己申告): %s / UTC: %s", localSigned, utcSigned))
		}
		if result.timestampRootsProvided {
			return &ExplainItem{
				Kind:    "error",
				Text:    "時刻証明: 確認できませんでした(指定されたルート証明書では検証できませんでした)",
				Details: details,
			}
		}
		return &ExplainItem{
			Kind:    "warn",
			Text:    "時刻証明が付いていますが、まだ確認していません(この確認は任意です)。それまでは、署名日時は署名した人が自分で記録したものとして扱います。確認したい場合は、時刻証明の発行元(TSA)のルート証明書を、署名した人から受け取るのではなく、発行元の公式サイトなど別の経路で入手して「詳しい設定」で追加してください",
			Details: details,
		}
	default:
		return &ExplainItem{
			Kind:    "normal",
			Text:    fmt.Sprintf("署名日時: %s。これは署名した人が自分で記録した日時で、第三者による証明はありません", localSigned),
			Details: []string{fmt.Sprintf("署名日時 (UTC): %s", utcSigned)},
		}
	}
}

func explainRevocations(result Result, zone DisplayZone) []ExplainItem {
	var items []ExplainItem
	if rev := result.Revocation; rev != nil {
		localRev, utcRev := formatExplainTime(rev.RevokedAt, zone)
		details := []string{
			fmt.Sprintf("失効日時 (UTC): %s", utcRev),
			fmt.Sprintf("発行元 (root): %s", rev.Issuer),
		}
		if rev.Reason != nil && *rev.Reason != "" {
			details = append(details, fmt.Sprintf("理由: %s", *rev.Reason))
		}
		if rev.BeforeRevocation {
			items = append(items, ExplainItem{
				Kind:    "normal",
				Text:    fmt.Sprintf("失効: この鍵は %s に、本人(root)によって使用停止(失効)にされています。この署名は、時刻証明により失効より前に作られたと確認できたため有効です", localRev),
				Details: details,
			})
		} else {
			items = append(items, ExplainItem{
				Kind:    "error",
				Text:    fmt.Sprintf("✖ この鍵は %s に、本人(root)によって使用停止(失効)にされています。この署名が失効より前に作られたことを確認できません", localRev),
				Details: details,
			})
		}
	}
	for _, notice := range result.RevocationNotices {
		localRev, utcRev := formatExplainTime(notice.RevokedAt, zone)
		details := []string{
			fmt.Sprintf("失効日時 (UTC): %s", utcRev),
		}
		if notice.Reason != nil && *notice.Reason != "" {
			details = append(details, fmt.Sprintf("理由: %s", *notice.Reason))
		}
		items = append(items, ExplainItem{
			Kind:    "warn",
			Text:    fmt.Sprintf("⚠ この鍵は、root %s から %s 以降の使用停止(失効)が申告されています", notice.Issuer, localRev),
			Details: details,
		})
	}
	return items
}

func formatExplainTime(raw string, zone DisplayZone) (localStr, utcStr string) {
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return raw, raw
	}
	offset := zone.OffsetAt(parsed)
	lt := parsed.In(time.FixedZone("", offset))
	label := displayZoneLabel(zone.Name(), offset)
	localStr = fmt.Sprintf("%d年%d月%d日 %d:%02d(%s)", lt.Year(), lt.Month(), lt.Day(), lt.Hour(), lt.Minute(), label)
	utcStr = parsed.UTC().Format("2006-01-02 15:04:05 UTC")
	return localStr, utcStr
}

func displayZoneLabel(name string, offset int) string {
	if offset == 0 && (name == "" || name == "UTC" || name == "Etc/UTC") {
		return "UTC"
	}
	direction := "+"
	if offset < 0 {
		direction = "-"
		offset = -offset
	}
	hours := offset / 3600
	mins := (offset % 3600) / 60
	label := fmt.Sprintf("UTC%s%02d:%02d", direction, hours, mins)
	if name != "" {
		label += "、" + name
	}
	return label
}
