package sign

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	_ "time/tzdata"

	"github.com/tik-choco/tc-sign/internal/timestamp"
)

func TestExplainTable(t *testing.T) {
	tokyo := LocationZone(time.FixedZone("Asia/Tokyo", 9*60*60))
	const (
		rootDID  = "did:key:z6MkRootTest000000000000000000000000000000000001"
		leafDID  = "did:key:z6MkLeafTest000000000000000000000000000000000002"
		otherDID = "did:key:z6MkOtherTest00000000000000000000000000000000003"
		tsaName  = "CN=Test TSA,O=Test Org"
		signedAt = "2026-11-30T00:00:00.000Z"
		genTime  = "2026-11-30T00:05:00.000Z"
		delIat   = "2026-11-01T00:00:00.000Z"
		delExp   = "2026-12-31T00:00:00.000Z"
		revAt    = "2026-11-30T03:00:00.000Z"
	)

	type overallKind struct {
		name         string
		status       ExplainStatus
		mark         string
		wantHeadline string
		wantDetail   string
	}
	overalls := []overallKind{
		{
			name:         "確認済み(一覧)",
			status:       ExplainVerified,
			mark:         "✔",
			wantHeadline: "✔ 確認済み: 署名は正しく、署名者は山田デザイン事務所です",
		},
		{
			name:         "確認済み(照合欄)",
			status:       ExplainVerified,
			mark:         "✔",
			wantHeadline: "✔ 確認済み: 署名は正しく、署名者はあなたが入力した DID の持ち主です",
		},
		{
			name:         "署名者が未確認",
			status:       ExplainSignerUnconfirmed,
			mark:         "⚠",
			wantHeadline: "⚠ 署名者が未確認: このファイルに署名を付けた人が誰かは、まだ分かりません。誰でも自分の鍵で署名を作れます",
			wantDetail:   signerUnconfirmedDetail,
		},
		{
			name:         "無効",
			status:       ExplainInvalid,
			mark:         "✖",
			wantHeadline: "✖ 無効: この署名は確認できませんでした",
		},
		{
			name:         "確認を始められなかった",
			status:       ExplainError,
			mark:         "?",
			wantHeadline: "? 確認を始められませんでした",
			wantDetail:   "対象ファイルが指定されていません",
		},
	}

	tsKinds := []struct {
		name     string
		status   string
		wantText string
	}{
		{
			name:     "なし",
			status:   timestamp.StatusNone,
			wantText: "署名日時: 2026年11月30日 9:00(UTC+09:00、Asia/Tokyo)。これは署名した人が自分で記録した日時で、第三者による証明はありません",
		},
		{
			name:     "未確認",
			status:   timestamp.StatusUnverified,
			wantText: "時刻証明が付いていますが、まだ確認していません(この確認は任意です)。それまでは、署名日時は署名した人が自分で記録したものとして扱います。確認したい場合は、時刻証明の発行元(TSA)のルート証明書を、署名した人から受け取るのではなく、発行元の公式サイトなど別の経路で入手して「詳しい設定」で追加してください",
		},
		{
			name:     "確認済み",
			status:   timestamp.StatusVerified,
			wantText: "時刻証明: 確認済み。このファイルの署名が遅くとも 2026年11月30日 9:05(UTC+09:00、Asia/Tokyo)には存在していたことを、時刻証明の発行元「" + tsaName + "」が証明しています",
		},
	}

	delKinds := []struct {
		name     string
		wantText string
	}{
		{
			name:     "なし",
			wantText: "署名した鍵: 署名者本人の鍵です",
		},
		{
			name:     "有効",
			wantText: "署名した鍵: 署名者本人(DID " + rootDID + ")が、自分の代わりにファイルへ署名することを認めた別の鍵です(自動処理用の鍵など)。認めた期間: 2026年11月1日 9:00(UTC+09:00、Asia/Tokyo) から 2026年12月31日 9:00(UTC+09:00、Asia/Tokyo) まで。署名者としては本人として扱います",
		},
		{
			name:     "無効",
			wantText: "⚠ 本人が別の鍵に署名を任せたと書かれていますが、ファイル署名を認めたものとは確認できませんでした。本人の署名としては扱いません(署名した鍵: DID " + leafDID + ")",
		},
	}

	revKinds := []struct {
		name     string
		wantText string
	}{
		{
			name:     "なし",
			wantText: "",
		},
		{
			name:     "失効前と確認",
			wantText: "失効: この鍵は 2026年11月30日 12:00(UTC+09:00、Asia/Tokyo) に、本人(root)によって使用停止(失効)にされています。この署名は、時刻証明により失効より前に作られたと確認できたため有効です",
		},
		{
			name:     "失効後",
			wantText: "✖ この鍵は 2026年11月30日 12:00(UTC+09:00、Asia/Tokyo) に、本人(root)によって使用停止(失効)にされています。この署名が失効より前に作られたことを確認できません",
		},
		{
			name:     "別rootの申告",
			wantText: "⚠ この鍵は、root " + otherDID + " から 2026年11月30日 12:00(UTC+09:00、Asia/Tokyo) 以降の使用停止(失効)が申告されています",
		},
	}

	var table strings.Builder
	table.WriteString("\n| 総合結果 | 時刻証明 | Grant | 失効 | 最初の文 | 署名した鍵 | 時刻 | 失効 |\n")
	table.WriteString("|---|---|---|---|---|---|---|---|\n")

	tested := 0
	for _, ov := range overalls {
		if ov.status == ExplainError {
			exp := Explain(Result{}, errors.New("対象ファイルが指定されていません"), tokyo)
			if exp.Status != ov.status || exp.Mark != ov.mark || exp.Headline != ov.wantHeadline || exp.Detail != ov.wantDetail {
				t.Fatalf("エラー時の文言が異なります: %+v", exp)
			}
			if exp.SignerKey != nil || exp.Time != nil || len(exp.Revocation) != 0 {
				t.Fatalf("エラー時は詳細が空であるべきです: %+v", exp)
			}
			fmt.Fprintf(&table, "| %s | - | - | - | %s | - | - | - |\n", ov.name, exp.Headline)
			tested++
			continue
		}

		for _, ts := range tsKinds {
			for _, del := range delKinds {
				for _, rev := range revKinds {
					// 到達不可能な組み合わせを除外する:
					// - 失効前と確認は時刻証明が確認済みかつ Grant ありのときのみ成立する
					if rev.name == "失効前と確認" && (ts.status != timestamp.StatusVerified || del.name == "なし") {
						continue
					}
					// - 失効後は Grant ありかつ総合結果が無効のときのみ成立する
					if rev.name == "失効後" && (del.name == "なし" || ov.status != ExplainInvalid) {
						continue
					}
					// - 無効な Grant が付いた署名は、総合結果も必ず無効になる
					if del.name == "無効" && ov.status != ExplainInvalid {
						continue
					}
					// 確認済み(照合欄)は代表的な組み合わせで確認し、表の重複を抑える
					if ov.name == "確認済み(照合欄)" && (del.name != "なし" || rev.name != "なし") {
						continue
					}

					res := Result{
						Valid:    ov.status == ExplainVerified || ov.status == ExplainSignerUnconfirmed,
						SignedAt: signedAt,
						Signer:   verificationSigner{ID: leafDID, Leaf: leafDID},
						File:     verificationFile{Name: "report.pdf", NameMatches: true},
						Time: ResultTime{
							Source: "self-declared",
							At:     signedAt,
							Timestamp: ResultTimestamp{
								Status: ts.status,
							},
						},
					}
					if ov.name == "確認済み(一覧)" {
						res.Identity = ResultIdentity{Checked: true, By: []string{"signers"}}
						res.Signer.Name = "山田デザイン事務所"
					} else if ov.name == "確認済み(照合欄)" {
						res.Identity = ResultIdentity{Checked: true, By: []string{"expect"}}
					} else if ov.status == ExplainInvalid {
						res.Errors = []string{"検証に失敗しました"}
					}

					if ts.status == timestamp.StatusVerified {
						res.Time.Source = "timestamp"
						res.Time.At = genTime
						res.Time.Timestamp.GenTime = genTime
						res.Time.Timestamp.TSA = tsaName
					}

					switch del.name {
					case "有効":
						res.Signer.ID = rootDID
						res.Signer.Root = rootDID
						res.Signer.Delegated = true
						res.Grant = &ResultGrant{Valid: true, NotBefore: delIat, Expires: delExp}
					case "無効":
						res.Grant = &ResultGrant{Reason: "purpose", NotBefore: delIat, Expires: delExp}
					}

					switch rev.name {
					case "失効前と確認":
						res.Revocation = &ResultRevocation{Issuer: rootDID, RevokedAt: revAt, BeforeRevocation: true}
					case "失効後":
						res.Revocation = &ResultRevocation{Issuer: rootDID, RevokedAt: revAt, BeforeRevocation: false}
					case "別rootの申告":
						res.RevocationNotices = []ResultRevocationNotice{{Issuer: otherDID, RevokedAt: revAt}}
					}

					caseName := fmt.Sprintf("%s/時刻:%s/Grant:%s/失効:%s", ov.name, ts.name, del.name, rev.name)
					t.Run(caseName, func(t *testing.T) {
						exp := Explain(res, nil, tokyo)
						if exp.Status != ov.status || exp.Mark != ov.mark || exp.Headline != ov.wantHeadline || exp.Detail != ov.wantDetail {
							t.Fatalf("総合結果が異なります:\ngot:  status=%q mark=%q headline=%q detail=%q\nwant: status=%q mark=%q headline=%q detail=%q",
								exp.Status, exp.Mark, exp.Headline, exp.Detail, ov.status, ov.mark, ov.wantHeadline, ov.wantDetail)
						}
						if exp.SignerKey == nil || exp.SignerKey.Text != del.wantText {
							t.Fatalf("署名した鍵の文言が異なります:\ngot:  %v\nwant: %q", exp.SignerKey, del.wantText)
						}
						if exp.Time == nil || exp.Time.Text != ts.wantText {
							t.Fatalf("時刻の文言が異なります:\ngot:  %v\nwant: %q", exp.Time, ts.wantText)
						}
						// UTC 時刻も含まれることを確認
						if !strings.Contains(strings.Join(exp.Time.Details, "\n"), "UTC") {
							t.Fatalf("時刻の補足に UTC が含まれていません: %v", exp.Time.Details)
						}
						if rev.wantText == "" {
							if len(exp.Revocation) != 0 {
								t.Fatalf("失効なしなのに項目があります: %+v", exp.Revocation)
							}
						} else {
							if len(exp.Revocation) != 1 || exp.Revocation[0].Text != rev.wantText {
								t.Fatalf("失効の文言が異なります:\ngot:  %+v\nwant: %q", exp.Revocation, rev.wantText)
							}
							if !strings.Contains(strings.Join(exp.Revocation[0].Details, "\n"), "UTC") {
								t.Fatalf("失効の補足に UTC が含まれていません: %v", exp.Revocation[0].Details)
							}
						}
					})

					revText := "-"
					if rev.wantText != "" {
						revText = rev.wantText
					}
					fmt.Fprintf(&table, "| %s | %s | %s | %s | %s | %s | %s | %s |\n",
						ov.name, ts.name, del.name, rev.name, ov.wantHeadline, del.wantText, ts.wantText, revText)
					tested++
				}
			}
		}
	}

	if tested < 50 {
		t.Fatalf("組み合わせ件数が少なすぎます: %d", tested)
	}
	t.Log(table.String())
}

func TestExplainNoticesReasonsAndEdgeCases(t *testing.T) {
	tokyo := LocationZone(time.FixedZone("Asia/Tokyo", 9*60*60))
	comment := "検収用"
	reason := "鍵の漏えい"
	res := Result{
		Valid:    false,
		SignedAt: "2026-11-30T00:00:00.000Z",
		Signer:   verificationSigner{ID: "did:key:z6MkLeaf", Leaf: "did:key:z6MkLeaf"},
		Comment:  &comment,
		File:     verificationFile{Name: "original.pdf", NameMatches: false},
		Time: ResultTime{
			Source: "self-declared",
			At:     "2026-11-30T00:00:00.000Z",
			Timestamp: ResultTimestamp{
				Status: timestamp.StatusUnverified,
			},
		},
		timestampRootsProvided: true,
		Revocation: &ResultRevocation{
			Issuer:           "did:key:z6MkRoot",
			RevokedAt:        "2026-11-30T01:00:00.000Z",
			Reason:           &reason,
			BeforeRevocation: false,
		},
		Notices: []string{"署名日時が時刻証明の時刻より 1 時間以上前です"},
		Errors:  []string{"時刻証明の検証に失敗しました: 不正なトークン"},
	}

	exp := Explain(res, nil, tokyo)
	if exp.Status != ExplainInvalid || exp.Mark != "✖" {
		t.Fatalf("総合結果が異なります: %+v", exp)
	}
	if exp.Time == nil || exp.Time.Kind != "error" || !strings.Contains(exp.Time.Text, "指定されたルート証明書では検証できませんでした") {
		t.Fatalf("ルート証明書指定時の未確認時刻証明の表示が異なります: %+v", exp.Time)
	}
	wantNotices := []string{
		"署名時のファイル名「original.pdf」と異なります",
		"署名日時が時刻証明の時刻より 1 時間以上前です",
	}
	if !slices.Equal(exp.Notices, wantNotices) {
		t.Fatalf("注意が異なります: got=%v want=%v", exp.Notices, wantNotices)
	}
	if !slices.Equal(exp.Reasons, res.Errors) {
		t.Fatalf("無効の理由が異なります: got=%v want=%v", exp.Reasons, res.Errors)
	}
	if exp.Comment == nil || *exp.Comment != comment {
		t.Fatalf("コメントが異なります: %v", exp.Comment)
	}
	if len(exp.Revocation) != 1 || !slices.Contains(exp.Revocation[0].Details, "理由: 鍵の漏えい") {
		t.Fatalf("失効理由が含まれていません: %+v", exp.Revocation)
	}

	// nil のタイムゾーンは UTC として扱う。
	utcExp := Explain(Result{
		Valid:    true,
		SignedAt: "2026-11-30T00:00:00.000Z",
		Signer:   verificationSigner{ID: "did:key:z6MkLeaf", Leaf: "did:key:z6MkLeaf"},
		Time:     ResultTime{Timestamp: ResultTimestamp{Status: timestamp.StatusNone}},
	}, nil, nil)
	if utcExp.Time == nil || !strings.Contains(utcExp.Time.Text, "2026年11月30日 0:00(UTC)") {
		t.Fatalf("UTC フォールバックが異なります: %+v", utcExp.Time)
	}
}

func TestExplainDaylightSavingTime(t *testing.T) {
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	result := Result{
		Valid:    true,
		SignedAt: "2026-03-10T15:00:00Z",
		Signer:   verificationSigner{ID: "root", Root: "root", Leaf: "leaf", Delegated: true},
		Grant: &ResultGrant{
			Valid:     true,
			NotBefore: "2026-03-01T12:00:00Z",
			Expires:   "2026-03-31T12:00:00Z",
		},
		Time: ResultTime{
			Timestamp: ResultTimestamp{
				Status:  timestamp.StatusVerified,
				GenTime: "2026-03-10T15:01:00Z",
				TSA:     "時刻証明の発行元",
			},
		},
		Revocation: &ResultRevocation{
			Issuer:           "root",
			RevokedAt:        "2026-11-02T12:00:00Z",
			BeforeRevocation: true,
		},
	}
	exp := Explain(result, nil, LocationZone(loc))
	if exp.SignerKey == nil || exp.Time == nil || len(exp.Revocation) != 1 {
		t.Fatalf("Grant・時刻・失効の詳細がそろっていません: %+v", exp)
	}
	for _, tc := range []struct {
		name string
		got  string
		want string
	}{
		{
			name: "Grant の期間",
			got:  exp.SignerKey.Text,
			want: "2026年3月1日 7:00(UTC-05:00、America/New_York) から 2026年3月31日 8:00(UTC-04:00、America/New_York) まで",
		},
		{
			name: "署名日時",
			got:  strings.Join(exp.Time.Details, "\n"),
			want: "署名日時(自己申告): 2026年3月10日 11:00(UTC-04:00、America/New_York) / UTC: 2026-03-10 15:00:00 UTC",
		},
		{
			name: "時刻証明",
			got:  exp.Time.Text,
			want: "2026年3月10日 11:01(UTC-04:00、America/New_York)",
		},
		{
			name: "失効日時",
			got:  exp.Revocation[0].Text,
			want: "2026年11月2日 7:00(UTC-05:00、America/New_York)",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(tc.got, tc.want) {
				t.Errorf("日時の表示に %q が含まれていません: %q", tc.want, tc.got)
			}
		})
	}
}

func TestTableZone(t *testing.T) {
	start := time.Date(2026, 3, 8, 7, 0, 0, 0, time.UTC)
	end := time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC)
	zone := TableZone("America/New_York", []zoneChange{
		{FromUnixMs: 0, OffsetMinutes: -300},
		{FromUnixMs: start.UnixMilli(), OffsetMinutes: -240},
		{FromUnixMs: end.UnixMilli(), OffsetMinutes: -300},
	})
	if zone.Name() != "America/New_York" {
		t.Errorf("時間帯の名前が異なります: %q", zone.Name())
	}
	for _, tc := range []struct {
		at   time.Time
		want int
	}{
		{time.UnixMilli(-1), -5 * 3600},
		{start.Add(-time.Millisecond), -5 * 3600},
		{start, -4 * 3600},
		{end.Add(-time.Millisecond), -4 * 3600},
		{end, -5 * 3600},
		{end.Add(time.Millisecond), -5 * 3600},
	} {
		if got := zone.OffsetAt(tc.at); got != tc.want {
			t.Errorf("%s の時差が異なります: %d 秒。期待値は %d 秒です", tc.at.UTC(), got, tc.want)
		}
	}
	if got := TableZone("", nil).OffsetAt(start); got != 0 {
		t.Errorf("空の表の時差が異なります: %d 秒。期待値は 0 秒です", got)
	}
}

func TestExplainZoneLabels(t *testing.T) {
	for _, tc := range []struct {
		name    string
		minutes int
		want    string
	}{
		{"", 345, "2026年11月30日 5:45(UTC+05:45)"},
		{"", 0, "2026年11月30日 0:00(UTC)"},
		{"UTC", 0, "2026年11月30日 0:00(UTC)"},
		{"Etc/UTC", 0, "2026年11月30日 0:00(UTC)"},
		{"Europe/London", 0, "2026年11月30日 0:00(UTC+00:00、Europe/London)"},
	} {
		zone := TableZone(tc.name, []zoneChange{{OffsetMinutes: tc.minutes}})
		got, utc := formatExplainTime("2026-11-30T00:00:00Z", zone)
		if got != tc.want || utc != "2026-11-30 00:00:00 UTC" {
			t.Errorf("日時の表示が異なります: %q / %q。現地日時の期待値は %q です", got, utc, tc.want)
		}
	}
}
