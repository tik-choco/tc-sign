package sign

import (
	"bytes"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/grant/granttest"
	"github.com/tik-choco/tc-sign/internal/timestamp/timestamptest"
)

func TestParseSigners(t *testing.T) {
	id := documentIdentity(t, 40)
	data := " \t# コメント\r\n\r\n山田デザイン事務所\t" + id.DID + "\r\n" +
		`"経理 \"第一\" \\ 東" root,valid-after="2026-01-01",valid-before=2026-01-02T09:00:00+09:00,types="tc-sign:signature,another kind"` + "\u3000" + id.DID
	entries, err := parseSigners([]byte(data))
	if err != nil || len(entries) != 2 {
		t.Fatalf("parseSigners = %+v, %v", entries, err)
	}
	first, second := entries[0], entries[1]
	if first.name != "山田デザイン事務所" || first.did != id.DID || first.root ||
		!first.allowsType(signatureType) || first.allowsType("another kind") {
		t.Fatalf("既定の行 = %+v", first)
	}
	if second.name != `経理 "第一" \ 東` || second.did != id.DID || !second.root ||
		!second.allowsType(signatureType) || !second.allowsType("another kind") || second.allowsType("another") {
		t.Fatalf("オプション付きの行 = %+v", second)
	}
	for i, bound := range []*time.Time{second.validAfter, second.validBefore} {
		want := time.Date(2026, 1, i+1, 0, 0, 0, 0, time.UTC)
		if bound == nil || *bound != want {
			t.Fatalf("境界 %d = %v, want %v", i, bound, want)
		}
	}
	if _, err := parseSigners([]byte(strings.Repeat("名", 200) + " " + id.DID)); err != nil {
		t.Fatalf("200 文字の名前が拒否されました: %v", err)
	}
	for _, tc := range []struct{ name, line, reason string }{
		{"unknown", "name unknown " + id.DID, "不明なオプション"},
		{"duplicate", "name root,root " + id.DID, "重複"},
		{"duplicate_value", `name types="a",types="b" ` + id.DID, "重複"},
		{"root_value", "name root=false " + id.DID, "値は指定できません"},
		{"missing_time", "name valid-after " + id.DID, "RFC 3339"},
		{"invalid_date", "name valid-before=2026-02-30 " + id.DID, "RFC 3339"},
		{"invalid_offset", "name valid-before=2026-02-01T01:24:00+09:60 " + id.DID, "RFC 3339"},
		{"unquoted_types", "name types=tc-sign:signature " + id.DID, "引用符"},
		{"empty_type", `name types="tc-sign:signature," ` + id.DID, "空でない"},
		{"unclosed_value", `name types="tc-sign:signature ` + id.DID, "引用符"},
		{"extra_field", "name root extra " + id.DID, "不明なオプション"},
		{"trailing_comma", "name root, " + id.DID, "カンマ"},
		{"bad_did", "name did:key:zBad", "Ed25519 did:key"},
		{"long_name", strings.Repeat("名", 201) + " " + id.DID, "1〜200 文字"},
		{"empty_name", `"" ` + id.DID, "1〜200 文字"},
		{"control", "\"name\t\" " + id.DID, "制御文字"},
		{"bad_escape", `"name\n" ` + id.DID, "エスケープ"},
		{"bad_name_separator", `"name"` + id.DID, "区切りの空白"},
		{"bad_utf8", "#\xff", "UTF-8"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseSigners([]byte("# コメント\n\n" + tc.line))
			if err == nil || !strings.Contains(err.Error(), "3 行目") || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("parseSigners = %v, want 3 行目 と %q", err, tc.reason)
			}
		})
	}
}

func TestParseSignersLimits(t *testing.T) {
	id := documentIdentity(t, 40)
	line := "署名者 " + id.DID + "\n"
	within := strings.Repeat(line, maxSigners)
	entries, err := parseSigners([]byte("# コメント\n\n" + within))
	if err != nil || len(entries) != maxSigners {
		t.Fatalf("上限ちょうどの一覧: %d 件, %v", len(entries), err)
	}
	if _, err := parseSigners([]byte(within + line)); err == nil || !strings.Contains(err.Error(), "10001 行目") {
		t.Fatalf("件数上限を超えた一覧: %v", err)
	}
	comment := append([]byte{'#'}, bytes.Repeat([]byte{'x'}, maxSignersSize-1)...)
	path := filepath.Join(t.TempDir(), "signers")
	documentWrite(t, path, comment)
	data, err := ReadSigners(path)
	if err != nil || len(data) != maxSignersSize {
		t.Fatalf("1 MiB ちょうどの読み込み: %d バイト, %v", len(data), err)
	}
	if _, err := parseSigners(data); err != nil {
		t.Fatal(err)
	}
	tooBig := append(comment, '\n')
	if _, err := parseSigners(tooBig); err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Fatalf("1 MiB を超えた一覧の解析: %v", err)
	}
	documentWrite(t, path, tooBig)
	if _, err := ReadSigners(path); err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Fatalf("1 MiB を超えた一覧の読み込み: %v", err)
	}
}

func TestVerifySignersGrantAndTypes(t *testing.T) {
	root, leaf := documentIdentity(t, 41), documentIdentity(t, 42)
	at := time.Date(2026, 6, 5, 12, 0, 0, 0, time.UTC)
	signingGrant := granttest.Grant(root.PrivateKey, leaf.DID, "file-sign", at.Add(-time.Hour), at.Add(-time.Hour).Add(2*time.Hour))
	target := filepath.Join(t.TempDir(), "doc.txt")
	documentWrite(t, target, []byte("report"))
	sigPath := target + ".tcsig"
	data, err := File(target, leaf, nil, signingGrant, at)
	if err != nil {
		t.Fatal(err)
	}
	documentWrite(t, sigPath, data)
	for _, tc := range []struct{ name, list, filter, want, reason string }{
		{"first_root", "組織 root " + root.DID + "\n鍵 " + leaf.DID, "", "組織", ""},
		{"first_leaf", "鍵 " + leaf.DID + "\n組織 root " + root.DID, "", "鍵", ""},
		{"name", "鍵 " + leaf.DID + "\n組織 root " + root.DID, "組織", "組織", ""},
		{"missing_root_option", "組織 " + root.DID, "", "", "root がなく"},
		{"name_filter_before_root_option", "組織 " + root.DID, "別名", "", "名前と一致しません"},
		{"unaccepted_type", `組織 root,types="tc-sign:acceptance" ` + root.DID, "", "", "types"},
		{"accepted_type", `組織 root,types="tc-sign:acceptance,tc-sign:signature" ` + root.DID, "", "組織", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := VerifyFile(target, sigPath, VerifyOptions{Now: at, Signers: []byte(tc.list), SignerName: tc.filter})
			if err != nil || res.Valid != (tc.want != "") || res.Signer.Name != tc.want || res.Signer.ID != root.DID {
				t.Fatalf("照合結果: %+v, %v", res, err)
			}
			if tc.reason != "" && !strings.Contains(strings.Join(res.Errors, "\n"), tc.reason) {
				t.Fatalf("エラー = %v, want %q", res.Errors, tc.reason)
			}
		})
	}
	// 同じ root 行で root 自身の署名も認める。
	data, err = File(target, root, nil, nil, at)
	if err != nil {
		t.Fatal(err)
	}
	documentWrite(t, sigPath, data)
	opts := VerifyOptions{Now: at, Signers: []byte("組織 root " + root.DID)}
	if res, err := VerifyFile(target, sigPath, opts); err != nil || !res.Valid || res.Signer.Name != "組織" {
		t.Fatalf("root 自身の署名: %+v, %v", res, err)
	}
}

func TestVerifySignersJudgmentTime(t *testing.T) {
	root, leaf := documentIdentity(t, 43), documentIdentity(t, 44)
	start := time.Date(2026, 6, 5, 0, 0, 0, 0, time.UTC)
	end := start.Add(2 * time.Hour)
	now := end.Add(3 * time.Hour)
	tsa, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyECDSAP256})
	if err != nil {
		t.Fatal(err)
	}
	signingGrant := granttest.Grant(root.PrivateKey, leaf.DID, "file-sign", start.Add(-3*time.Hour), start.Add(-3*time.Hour).Add(6*time.Hour))
	target := filepath.Join(t.TempDir(), "doc.txt")
	documentWrite(t, target, []byte("report"))
	sigPath := target + ".tcsig"
	list := []byte(fmt.Sprintf("組織 root,valid-after=2026-06-05,valid-before=2026-06-05T11:00:00+09:00 %s", root.DID))
	for _, tc := range []struct {
		name      string
		at        time.Time
		mode      string
		valid     bool
		delegated bool
	}{
		{"self_before_start", start.Add(-time.Millisecond), "none", false, true},
		{"self_exact_start", start, "none", true, true},
		{"self_exact_end", end, "none", true, true},
		{"self_after_end", end.Add(time.Millisecond), "none", false, true},
		{"unverified_exact_end", end, "unverified", true, true},
		{"verified_before_start", start.Add(-time.Millisecond), "verified", false, true},
		{"verified_exact_start", start, "verified", true, true},
		{"verified_exact_end", end, "verified", true, true},
		{"verified_after_end", end.Add(time.Millisecond), "verified", false, true},
		{"verified_expired_grant", end.Add(2 * time.Hour), "verified", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signed := tc.at
			if tc.mode == "verified" {
				// signedAt と genTime が違っても、一覧と Grant は後者で判定する。
				signed = start.Add(-2 * time.Hour)
			}
			data, err := File(target, leaf, nil, signingGrant, signed)
			if err != nil {
				t.Fatal(err)
			}
			documentWrite(t, sigPath, data)
			opts := VerifyOptions{Now: now, Signers: list}
			source := "self-declared"
			switch tc.mode {
			case "unverified":
				opts.Timestamp = []byte("ルート証明書を指定しないときは解析しない")
			case "verified":
				digest, err := TimestampDigest(data)
				if err != nil {
					t.Fatal(err)
				}
				opts.TSARoots = tsa.Roots
				opts.Timestamp, err = tsa.Issue(digest, timestamptest.IssueOptions{GenTime: tc.at})
				if err != nil {
					t.Fatal(err)
				}
				source = "timestamp"
			}
			res, err := VerifyFile(target, sigPath, opts)
			if err != nil || res.Valid != tc.valid || res.Time.At != FormatTime(tc.at) ||
				res.Time.Source != source || res.Time.Timestamp.Status != tc.mode || res.Signer.Delegated != tc.delegated {
				t.Fatalf("判定時刻または照合結果が不正です: %+v, %v", res, err)
			}
			if !tc.valid && tc.delegated && !strings.Contains(strings.Join(res.Errors, "\n"), "有効期間外") {
				t.Fatalf("期間外の理由がありません: %v", res.Errors)
			}
			if tc.valid && (res.Signer.Name != "組織" || !res.Identity.Checked || !slices.Equal(res.Identity.By, []string{"signers"})) {
				t.Fatalf("署名者の確認結果が不正です: %+v", res)
			}
			var out bytes.Buffer
			if err := PrintVerification(&out, res); err != nil {
				t.Fatal(err)
			}
			if has := strings.Contains(out.String(), "注意: 署名者の一覧の有効期間は、署名者が自己申告した署名日時で判定しました"); has != (source == "self-declared") {
				t.Fatalf("期間判定の注意が不正です:\n%s", &out)
			}
		})
	}

	for _, delay := range []time.Duration{5 * time.Minute, 5*time.Minute + time.Millisecond} {
		t.Run("signed_after_timestamp_"+delay.String(), func(t *testing.T) {
			data, err := File(target, leaf, nil, signingGrant, start.Add(delay))
			if err != nil {
				t.Fatal(err)
			}
			documentWrite(t, sigPath, data)
			digest, err := TimestampDigest(data)
			if err != nil {
				t.Fatal(err)
			}
			token, err := tsa.Issue(digest, timestamptest.IssueOptions{GenTime: start})
			if err != nil {
				t.Fatal(err)
			}
			res, err := VerifyFile(target, sigPath, VerifyOptions{
				Now: now, Signers: list, Timestamp: token, TSARoots: tsa.Roots,
			})
			wantValid := delay == 5*time.Minute
			if err != nil || res.Valid != wantValid || res.Identity.Checked != wantValid {
				t.Fatalf("判定結果が不正です: %+v, %v", res, err)
			}
			if !wantValid && (res.Signer.Name != "" || !strings.Contains(strings.Join(res.Errors, "\n"), "5 分")) {
				t.Fatalf("時刻の矛盾が一覧の照合に先立って拒否されませんでした: %+v", res)
			}
		})
	}
}
