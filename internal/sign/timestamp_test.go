package sign

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/grant/granttest"
	"github.com/tik-choco/tc-sign/internal/timestamp"
	"github.com/tik-choco/tc-sign/internal/timestamp/timestamptest"
)

func TestTimestampDigestFixtureAndFormatting(t *testing.T) {
	raw := timestamptest.FixtureSignature()
	const want = timestamptest.FixtureDigest
	got, err := TimestampDigest(raw)
	if err != nil {
		t.Fatalf("TimestampDigest 失敗: %v", err)
	}
	if hex.EncodeToString(got[:]) != want {
		t.Fatalf("digest=%s want %s", hex.EncodeToString(got[:]), want)
	}

	// CRLF に変換しても同じ対象ハッシュになること
	crlf := bytes.ReplaceAll(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
	gotCRLF, err := TimestampDigest(crlf)
	if err != nil || gotCRLF != got {
		t.Fatalf("CRLF 変換で digest が変わりました: %x %v", gotCRLF, err)
	}

	// インデントを変えても同じ対象ハッシュになること
	var obj any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	reindented, err := json.MarshalIndent(obj, "", "\t")
	if err != nil {
		t.Fatal(err)
	}
	gotIndent, err := TimestampDigest(reindented)
	if err != nil || gotIndent != got {
		t.Fatalf("インデント変更で digest が変わりました: %x %v", gotIndent, err)
	}

	// 改ざんされた署名ファイルはエラー
	tampered := bytes.Replace(raw, []byte("fixture.txt"), []byte("other.txt"), 1)
	if _, err := TimestampDigest(tampered); err == nil {
		t.Fatal("改ざんされた署名ファイルが通りました")
	}
}

func TestVerifyRealWorldDigiCertFixture(t *testing.T) {
	testdataDir := filepath.Join("..", "timestamp", "testdata")
	target := filepath.Join(testdataDir, "fixture.txt")
	sigPath := filepath.Join(t.TempDir(), "fixture.txt.tcsig")
	if err := os.WriteFile(sigPath, timestamptest.FixtureSignature(), 0600); err != nil {
		t.Fatal(err)
	}
	tok, err := os.ReadFile(filepath.Join(testdataDir, "digicert.tst"))
	if err != nil {
		t.Fatal(err)
	}
	roots, err := timestamp.LoadRoots([]string{filepath.Join(testdataDir, "roots", "digicert.pem")})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	res, err := VerifyFile(target, sigPath, VerifyOptions{
		Now:              now,
		Timestamp:        tok,
		TSARoots:         roots,
		RequireTimestamp: true,
	})
	if err != nil || !res.Valid {
		t.Fatalf("実在 DigiCert トークンの検証に失敗: %+v %v", res, err)
	}
	if res.Time.Source != "timestamp" || res.Time.Timestamp.Status != timestamp.StatusVerified {
		t.Fatalf("時刻証明の状態が想定外: %+v", res.Time)
	}
	if res.Time.Timestamp.Digest != "9689fe51eb39a4284ddbc38297cebed783b07fdd1d25d1d655d10fc9b0721ad9" {
		t.Fatalf("digest が想定外: %s", res.Time.Timestamp.Digest)
	}
}

func TestVerifyJudgmentTimeCasesAndStates(t *testing.T) {
	root := documentIdentity(t, 11)
	leaf := documentIdentity(t, 12)
	tsa, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyECDSAP256})
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	target := filepath.Join(dir, "doc.txt")
	documentWrite(t, target, []byte("judgment time test"))

	// Grant の期間: 2026-06-01 00:00Z ~ 2026-06-10 00:00Z
	iat := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	del := granttest.Grant(root.PrivateKey, leaf.DID, "file-sign", iat, iat.Add(9*24*time.Hour))

	signAt := time.Date(2026, 6, 5, 12, 0, 0, 0, time.UTC)
	sigData, err := File(target, leaf, nil, del, signAt)
	if err != nil {
		t.Fatal(err)
	}
	sigPath := target + ".tcsig"
	documentWrite(t, sigPath, sigData)
	digest, err := TimestampDigest(sigData)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 6, 6, 0, 0, 0, 0, time.UTC)

	// 場合 A: verified -> 判定時刻は genTime
	t.Run("case_A_verified", func(t *testing.T) {
		genTime := signAt.Add(10 * time.Second)
		state := granttest.JSON(granttest.State(root.PrivateKey, 1, genTime, []string{leaf.DID}))
		tok, err := tsa.Issue(digest, timestamptest.IssueOptions{GenTime: genTime})
		if err != nil {
			t.Fatal(err)
		}
		res, err := VerifyFile(target, sigPath, VerifyOptions{Expect: root.DID, Now: now, Timestamp: tok, TSARoots: tsa.Roots, States: [][]byte{state}})
		if err != nil || !res.Valid {
			t.Fatalf("場合 A 失敗: %+v %v", res, err)
		}
		if res.Time.Source != "timestamp" || res.Time.At != FormatTime(genTime) || res.Time.Timestamp.Status != timestamp.StatusVerified {
			t.Fatalf("時刻情報が不正: %+v", res.Time)
		}
		if len(res.Notices) != 0 {
			t.Fatalf("不要な注意が出ています: %v", res.Notices)
		}
		var out bytes.Buffer
		if err := PrintVerification(&out, res); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "時刻証明: 確認済み "+FormatTime(genTime)+"(TSA: ") {
			t.Fatalf("表示が期待と異なります:\n%s", out.String())
		}
	})

	// 場合 B: none / unverified -> 判定時刻は signedAt
	t.Run("case_B_none_and_unverified", func(t *testing.T) {
		resNone, err := VerifyFile(target, sigPath, VerifyOptions{Expect: root.DID, Now: now})
		if err != nil || !resNone.Valid {
			t.Fatalf("none 失敗: %+v %v", resNone, err)
		}
		if resNone.Time.Source != "self-declared" || resNone.Time.At != FormatTime(signAt) || resNone.Time.Timestamp.Status != timestamp.StatusNone {
			t.Fatalf("none の時刻情報が不正: %+v", resNone.Time)
		}
		var outNone bytes.Buffer
		_ = PrintVerification(&outNone, resNone)
		if !strings.Contains(outNone.String(), "時刻証明: なし(署名日時は署名者の自己申告です)") {
			t.Fatalf("none の表示が不正:\n%s", outNone.String())
		}

		// ルートなしで未確認 (トークンが壊れていても解析しないため有効になること)
		resUnv, err := VerifyFile(target, sigPath, VerifyOptions{Expect: root.DID, Now: now, Timestamp: []byte("not-asn1")})
		if err != nil || !resUnv.Valid {
			t.Fatalf("unverified 失敗: %+v %v", resUnv, err)
		}
		if resUnv.Time.Source != "self-declared" || resUnv.Time.Timestamp.Status != timestamp.StatusUnverified || resUnv.Time.Timestamp.GenTime != "" {
			t.Fatalf("unverified の時刻情報が不正: %+v", resUnv.Time)
		}
		var outUnv bytes.Buffer
		_ = PrintVerification(&outUnv, resUnv)
		if !strings.Contains(outUnv.String(), "時刻証明: 未確認(信頼するルート証明書が指定されていないため確認していません)") ||
			!strings.Contains(outUnv.String(), "確認するには --tsa-roots か環境変数 MISTSIGN_TSA_ROOTS にルート証明書の PEM ファイルを指定してください") {
			t.Fatalf("unverified の表示が不正:\n%s", outUnv.String())
		}

		// ルートがあるのに改ざんされたトークンなら無効
		tok, err := tsa.Issue(digest, timestamptest.IssueOptions{GenTime: signAt, TamperSignature: true})
		if err != nil {
			t.Fatal(err)
		}
		resBad, err := VerifyFile(target, sigPath, VerifyOptions{Expect: root.DID, Now: now, Timestamp: tok, TSARoots: tsa.Roots})
		if err != nil || resBad.Valid {
			t.Fatalf("改ざんトークンが通りました: %+v %v", resBad, err)
		}
	})

	// 場合 C: verified で signedAt が genTime + 5 分ちょうどは有効、5 分 + 1ms は無効
	t.Run("case_C_signedAt_after_genTime", func(t *testing.T) {
		genExact := signAt.Add(-5 * time.Minute)
		tokExact, err := tsa.Issue(digest, timestamptest.IssueOptions{GenTime: genExact})
		if err != nil {
			t.Fatal(err)
		}
		resExact, err := VerifyFile(target, sigPath, VerifyOptions{Expect: root.DID, Now: now, Timestamp: tokExact, TSARoots: tsa.Roots})
		if err != nil || !resExact.Valid {
			t.Fatalf("ちょうど 5 分差が拒否されました: %+v %v", resExact, err)
		}

		genTooEarly := signAt.Add(-5*time.Minute - time.Millisecond)
		tokBad, err := tsa.Issue(digest, timestamptest.IssueOptions{GenTime: genTooEarly})
		if err != nil {
			t.Fatal(err)
		}
		resBad, err := VerifyFile(target, sigPath, VerifyOptions{Expect: root.DID, Now: now, Timestamp: tokBad, TSARoots: tsa.Roots})
		if err != nil || resBad.Valid {
			t.Fatalf("5 分 + 1ms 差が通りました: %+v %v", resBad, err)
		}
	})

	// 場合 D: verified で signedAt が genTime より 1 時間以上前 -> 注意付きで有効、Grant は genTime で判定
	t.Run("case_D_signedAt_before_genTime", func(t *testing.T) {
		// 1 時間ちょうど前 (Grant の期間内の genTime)
		gen1h := signAt.Add(time.Hour)
		tok1h, err := tsa.Issue(digest, timestamptest.IssueOptions{GenTime: gen1h})
		if err != nil {
			t.Fatal(err)
		}
		res1h, err := VerifyFile(target, sigPath, VerifyOptions{Expect: root.DID, Now: now, Timestamp: tok1h, TSARoots: tsa.Roots})
		if err != nil || !res1h.Valid || len(res1h.Notices) == 0 {
			t.Fatalf("1 時間差の扱いが不正: %+v %v", res1h, err)
		}
		var out bytes.Buffer
		_ = PrintVerification(&out, res1h)
		if !strings.Contains(out.String(), "注意:") {
			t.Fatalf("注意が表示されていません:\n%s", out.String())
		}

		// Grant の期間開始より前の signedAt でも、genTime がGrant の期間内ならGrant が有効になる(判定時刻 t = genTime)
		earlySignAt := iat.Add(-2 * time.Hour)
		earlyWire := map[string]any{
			"type":     "tc-sign:signature",
			"v":        float64(1),
			"fromId":   leaf.DID,
			"file":     map[string]any{"name": "doc.txt", "size": float64(len("judgment time test")), "sha256": res1h.File.SHA256},
			"signedAt": FormatTime(earlySignAt),
			"grant":    del,
		}
		if err := Wire(earlyWire, leaf.PrivateKey); err != nil {
			t.Fatal(err)
		}
		earlySigData, err := PrettySignature(earlyWire)
		if err != nil {
			t.Fatal(err)
		}
		earlySigPath := filepath.Join(dir, "early.tcsig")
		documentWrite(t, earlySigPath, earlySigData)
		earlyDigest, err := TimestampDigest(earlySigData)
		if err != nil {
			t.Fatal(err)
		}
		tokInWindow, err := tsa.Issue(earlyDigest, timestamptest.IssueOptions{GenTime: iat.Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		resEarly, err := VerifyFile(target, earlySigPath, VerifyOptions{Expect: root.DID, Now: now, Timestamp: tokInWindow, TSARoots: tsa.Roots})
		if err != nil || !resEarly.Valid || !resEarly.Signer.Delegated || len(resEarly.Notices) == 0 {
			t.Fatalf("場合 D で判定時刻 T によるGrant の判定に失敗: %+v %v", resEarly, err)
		}
	})
}

func TestPostExpirationBackdatingAndFutureSignedAt(t *testing.T) {
	root := documentIdentity(t, 21)
	leaf := documentIdentity(t, 22)
	tsa, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyECDSAP256})
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	target := filepath.Join(dir, "invoice.txt")
	documentWrite(t, target, []byte("backdated"))

	// Grant: 2026-06-01 ~ 2026-06-02
	iat := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	exp := iat.Add(24 * time.Hour)
	del := granttest.Grant(root.PrivateKey, leaf.DID, "file-sign", iat, iat.Add(24*time.Hour))

	// 漏れた leaf 鍵で期限内の signedAt を偽って署名
	forgedSignAt := iat.Add(12 * time.Hour)
	sigData, err := File(target, leaf, nil, del, forgedSignAt)
	if err != nil {
		t.Fatal(err)
	}
	sigPath := target + ".tcsig"
	documentWrite(t, sigPath, sigData)
	digest, err := TimestampDigest(sigData)
	if err != nil {
		t.Fatal(err)
	}

	// 実際には期限ちょうど(猶予はない)に時刻証明を取得
	afterExpGenTime := exp
	now := exp.Add(10 * time.Minute)
	tok, err := tsa.Issue(digest, timestamptest.IssueOptions{GenTime: afterExpGenTime})
	if err != nil {
		t.Fatal(err)
	}

	// verified なら判定時刻 = afterExpGenTime なので Grant は無効 → root に帰属せず Expect: root は無効
	resWithTS, err := VerifyFile(target, sigPath, VerifyOptions{Expect: root.DID, Now: now, Timestamp: tok, TSARoots: tsa.Roots})
	if err != nil || resWithTS.Valid || resWithTS.Signer.Delegated || resWithTS.Signer.ID != leaf.DID {
		t.Fatalf("期限後偽装が時刻証明ありで root に帰属しました: %+v %v", resWithTS, err)
	}

	// 時刻証明なしなら self-declared で有効になるが、RequireTimestamp なら無効
	resNoTS, err := VerifyFile(target, sigPath, VerifyOptions{Expect: root.DID, Now: now})
	if err != nil || !resNoTS.Valid || resNoTS.Time.Source != "self-declared" {
		t.Fatalf("時刻証明なしの挙動が不正: %+v %v", resNoTS, err)
	}
	resReqTS, err := VerifyFile(target, sigPath, VerifyOptions{Expect: root.DID, Now: now, RequireTimestamp: true})
	if err != nil || resReqTS.Valid {
		t.Fatalf("RequireTimestamp で時刻証明なしが通りました: %+v %v", resReqTS, err)
	}
	// 未確認(ルートなし)でも RequireTimestamp なら無効
	resReqUnv, err := VerifyFile(target, sigPath, VerifyOptions{Expect: root.DID, Now: now, Timestamp: tok, RequireTimestamp: true})
	if err != nil || resReqUnv.Valid {
		t.Fatalf("RequireTimestamp で未確認が通りました: %+v %v", resReqUnv, err)
	}

	// 未来の signedAt: now + 5m ちょうどは有効、now + 5m + 1ms は無効
	exactNow := forgedSignAt.Add(-5 * time.Minute)
	resExactFuture, err := VerifyFile(target, sigPath, VerifyOptions{Now: exactNow})
	if err != nil || !resExactFuture.Valid {
		t.Fatalf("signedAt == now + 5m が拒否されました: %+v %v", resExactFuture, err)
	}
	tooEarlyNow := forgedSignAt.Add(-5*time.Minute - time.Millisecond)
	resTooFuture, err := VerifyFile(target, sigPath, VerifyOptions{Now: tooEarlyNow})
	if err != nil || resTooFuture.Valid {
		t.Fatalf("signedAt == now + 5m + 1ms が通りました: %+v %v", resTooFuture, err)
	}
}
