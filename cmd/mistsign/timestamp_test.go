package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/sign"
	"github.com/tik-choco/tc-sign/internal/timestamp"
	"github.com/tik-choco/tc-sign/internal/timestamp/timestamptest"
)

func TestCLISignWithTimestampAndVerifyStates(t *testing.T) {
	mockKeyStorage(t)
	dir := t.TempDir()
	store := filepath.Join(dir, "keys")
	t.Setenv("MISTSIGN_HOME", store)
	t.Setenv("MISTSIGN_TSA", "")
	t.Setenv("MISTSIGN_TSA_ROOTS", "")

	commandResult(t, 0, nil, "key", "generate", "--storage", "keychain")

	tsa, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyECDSAP256, SubjectCN: "CLI Test TSA"})
	if err != nil {
		t.Fatal(err)
	}
	rootPEM := filepath.Join(dir, "tsa-root.pem")
	documentWrite(t, rootPEM, tsa.RootPEM)

	srv := httptest.NewServer(tsa.Handler(func() time.Time { return time.Now().UTC() }))
	defer srv.Close()

	// URL なしは接続前にエラー(1)
	noURLTarget := filepath.Join(dir, "nourl.txt")
	putCommandFixture(t, noURLTarget, "no url")
	_, stderr := commandResult(t, 1, nil, "sign", "--timestamp", noURLTarget)
	if !strings.Contains(stderr, "MISTSIGN_TSA") {
		t.Fatalf("URL 不足の案内がありません: %s", stderr)
	}
	if _, err := os.Stat(noURLTarget + ".tcsig"); !os.IsNotExist(err) {
		t.Fatal("URL なしで .tcsig が作られました")
	}

	// sign --timestamp で .tcsig と .tst が両方作られること
	target := filepath.Join(dir, "report.txt")
	putCommandFixture(t, target, "important report")
	commandResult(t, 0, nil, "sign", "--timestamp", "--tsa", srv.URL, "--tsa-roots", rootPEM, target)

	sigPath := target + ".tcsig"
	tstPath := sigPath + ".tst"
	if _, err := os.Stat(sigPath); err != nil {
		t.Fatalf(".tcsig が作成されていません: %v", err)
	}
	if _, err := os.Stat(tstPath); err != nil {
		t.Fatalf(".tst が作成されていません: %v", err)
	}

	// 1) 未確認 (ルートなし、.tst を自動読み込み)
	outUnv, _ := commandResult(t, 0, nil, "verify", target)
	if !strings.Contains(outUnv, "時刻証明: 未確認(信頼するルート証明書が指定されていないため確認していません)") ||
		!strings.Contains(outUnv, "MISTSIGN_TSA_ROOTS") {
		t.Fatalf("未確認の表示が不正:\n%s", outUnv)
	}
	jsonUnv, _ := commandResult(t, 0, nil, "verify", "--json", target)
	var resUnv sign.Result
	if err := json.Unmarshal([]byte(jsonUnv), &resUnv); err != nil {
		t.Fatal(err)
	}
	if resUnv.Time.Source != "self-declared" || resUnv.Time.Timestamp.Status != timestamp.StatusUnverified {
		t.Fatalf("未確認の JSON が不正: %s", jsonUnv)
	}
	// --require-timestamp では未確認は終了コード 2
	commandResult(t, 2, nil, "verify", "--require-timestamp", target)

	// 2) 確認済み (--tsa-roots で .tst を自動読み込み)
	outVer, _ := commandResult(t, 0, nil, "verify", "--tsa-roots", rootPEM, "--require-timestamp", target)
	if !strings.Contains(outVer, "時刻証明: 確認済み ") || !strings.Contains(outVer, "CLI Test TSA") {
		t.Fatalf("確認済みの表示が不正:\n%s", outVer)
	}
	jsonVer, _ := commandResult(t, 0, nil, "verify", "--tsa-roots", rootPEM, "--json", target)
	var resVer sign.Result
	if err := json.Unmarshal([]byte(jsonVer), &resVer); err != nil {
		t.Fatal(err)
	}
	if resVer.Time.Source != "timestamp" || resVer.Time.Timestamp.Status != timestamp.StatusVerified || resVer.Time.Timestamp.TSA == "" {
		t.Fatalf("確認済みの JSON が不正: %s", jsonVer)
	}

	// MISTSIGN_TSA_ROOTS 環境変数で確認済みになること(複数パス連結もテスト)
	otherTSA, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyECDSAP256, SubjectCN: "Other TSA"})
	if err != nil {
		t.Fatal(err)
	}
	otherRootPEM := filepath.Join(dir, "other-root.pem")
	documentWrite(t, otherRootPEM, otherTSA.RootPEM)

	t.Setenv("MISTSIGN_TSA_ROOTS", otherRootPEM+string(os.PathListSeparator)+rootPEM)
	commandResult(t, 0, nil, "verify", "--require-timestamp", target)

	// --tsa-roots が MISTSIGN_TSA_ROOTS より優先されること(別ルート指定で失敗 -> 2)
	commandResult(t, 2, nil, "verify", "--tsa-roots", otherRootPEM, target)
	t.Setenv("MISTSIGN_TSA_ROOTS", "")

	// 3) 時刻証明なし (.tst のない別署名ファイル)
	noTSTTarget := filepath.Join(dir, "plain.txt")
	putCommandFixture(t, noTSTTarget, "plain")
	commandResult(t, 0, nil, "sign", noTSTTarget)
	outNone, _ := commandResult(t, 0, nil, "verify", noTSTTarget)
	if !strings.Contains(outNone, "時刻証明: なし(署名日時は署名者の自己申告です)") {
		t.Fatalf("なしの表示が不正:\n%s", outNone)
	}
	jsonNone, _ := commandResult(t, 0, nil, "verify", "--json", noTSTTarget)
	var resNone sign.Result
	if err := json.Unmarshal([]byte(jsonNone), &resNone); err != nil {
		t.Fatal(err)
	}
	if resNone.Time.Source != "self-declared" || resNone.Time.Timestamp.Status != timestamp.StatusNone || resNone.Notices == nil {
		t.Fatalf("なしの JSON が不正: %s", jsonNone)
	}
	commandResult(t, 2, nil, "verify", "--require-timestamp", noTSTTarget)

	// 明示的な --timestamp-file で別の場所の .tst を渡す
	movedTST := filepath.Join(dir, "moved.tst")
	tstBytes, err := os.ReadFile(tstPath)
	if err != nil {
		t.Fatal(err)
	}
	documentWrite(t, movedTST, tstBytes)
	commandResult(t, 0, nil, "verify", "--timestamp-file", movedTST, "--tsa-roots", rootPEM, "--require-timestamp", target)

	// 存在しない --timestamp-file はエラー(1)
	commandResult(t, 1, nil, "verify", "--timestamp-file", filepath.Join(dir, "missing.tst"), target)

	// 64 KiB 超の .tst はエラー(1)
	oversizedTST := filepath.Join(dir, "big.tst")
	documentWrite(t, oversizedTST, bytes.Repeat([]byte{0x30}, timestamp.MaxTokenSize+1))
	commandResult(t, 1, nil, "verify", "--timestamp-file", oversizedTST, target)
}

func TestCLITSAFailureWritesNothingAndExistingOutputProtected(t *testing.T) {
	mockKeyStorage(t)
	dir := t.TempDir()
	t.Setenv("MISTSIGN_HOME", filepath.Join(dir, "keys"))
	t.Setenv("MISTSIGN_TSA", "")
	t.Setenv("MISTSIGN_TSA_ROOTS", "")

	commandResult(t, 0, nil, "key", "generate", "--storage", "keychain")

	// TSA 失敗時に何も書き出されず案内文が出ること
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()

	target := filepath.Join(dir, "fail.txt")
	putCommandFixture(t, target, "fail test")
	_, stderr := commandResult(t, 1, nil, "sign", "--timestamp", "--tsa", failSrv.URL, target)
	if !strings.Contains(stderr, "mistsign timestamp") || !strings.Contains(stderr, "--timestamp") {
		t.Fatalf("失敗時の案内文がありません: %s", stderr)
	}
	if _, err := os.Stat(target + ".tcsig"); !os.IsNotExist(err) {
		t.Fatal("TSA 失敗時に .tcsig が書かれました")
	}
	if _, err := os.Stat(target + ".tcsig.tst"); !os.IsNotExist(err) {
		t.Fatal("TSA 失敗時に .tst が書かれました")
	}

	// 出力先 .tst が既にあれば TSA 要求前にエラー(1)となり上書きしないこと
	var hits atomic.Int32
	countingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))
	defer countingSrv.Close()

	existingTarget := filepath.Join(dir, "exists.txt")
	putCommandFixture(t, existingTarget, "exists")
	putCommandFixture(t, existingTarget+".tcsig.tst", "既存のtst")
	commandResult(t, 1, nil, "sign", "--timestamp", "--tsa", countingSrv.URL, existingTarget)
	if hits.Load() != 0 {
		t.Fatalf("既存 .tst があるのに TSA に接続しました: %d", hits.Load())
	}
	if got, err := os.ReadFile(existingTarget + ".tcsig.tst"); err != nil || string(got) != "既存のtst" {
		t.Fatalf("既存 .tst が変化しました: %q %v", got, err)
	}
	if _, err := os.Stat(existingTarget + ".tcsig"); !os.IsNotExist(err) {
		t.Fatal("既存 .tst があるのに .tcsig が書かれました")
	}
}

func TestCLITimestampSubcommandAndEnv(t *testing.T) {
	mockKeyStorage(t)
	dir := t.TempDir()
	t.Setenv("MISTSIGN_HOME", filepath.Join(dir, "keys"))
	t.Setenv("MISTSIGN_TSA_ROOTS", "")

	commandResult(t, 0, nil, "key", "generate", "--storage", "keychain")

	tsa, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyECDSAP256})
	if err != nil {
		t.Fatal(err)
	}
	rootPEM := filepath.Join(dir, "root.pem")
	documentWrite(t, rootPEM, tsa.RootPEM)

	srv := httptest.NewServer(tsa.Handler(func() time.Time { return time.Now().UTC() }))
	defer srv.Close()

	// timestamp --digest は実在テストデータで期待ハッシュを返し、ネットワークに接続しない
	t.Setenv("MISTSIGN_TSA", "")
	fixtureSig := filepath.Join(dir, "fixture.txt.tcsig")
	documentWrite(t, fixtureSig, timestamptest.FixtureSignature())
	digestOut, _ := commandResult(t, 0, nil, "timestamp", "--digest", fixtureSig)
	if strings.TrimSpace(digestOut) != timestamptest.FixtureDigest {
		t.Fatalf("digest 出力が不正: %q", digestOut)
	}

	// MISTSIGN_TSA を使って後から timestamp を取得
	target := filepath.Join(dir, "later.txt")
	putCommandFixture(t, target, "later content")
	commandResult(t, 0, nil, "sign", target)
	sigPath := target + ".tcsig"

	t.Setenv("MISTSIGN_TSA", srv.URL)
	commandResult(t, 0, nil, "timestamp", "--tsa-roots", rootPEM, sigPath)
	commandResult(t, 0, nil, "verify", "--tsa-roots", rootPEM, "--require-timestamp", target)

	// 既存 .tst は上書きしない
	commandResult(t, 1, nil, "timestamp", sigPath)

	// -o で別ファイルに書き出せる
	customTST := filepath.Join(dir, "custom.tst")
	commandResult(t, 0, nil, "timestamp", "-o", customTST, sigPath)
	commandResult(t, 0, nil, "verify", "--timestamp-file", customTST, "--tsa-roots", rootPEM, "--require-timestamp", target)
	// -o 既存も上書きしない
	commandResult(t, 1, nil, "timestamp", "-o", customTST, sigPath)
}

func TestCLIAutoDetectTimestampOptions(t *testing.T) {
	mockKeyStorage(t)
	dir := t.TempDir()
	t.Setenv("MISTSIGN_HOME", filepath.Join(dir, "keys"))
	t.Setenv("MISTSIGN_TSA", "")
	t.Setenv("MISTSIGN_TSA_ROOTS", "")

	commandResult(t, 0, nil, "key", "generate", "--storage", "keychain")

	tsa, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyECDSAP256})
	if err != nil {
		t.Fatal(err)
	}
	rootPEM := filepath.Join(dir, "root.pem")
	documentWrite(t, rootPEM, tsa.RootPEM)

	srv := httptest.NewServer(tsa.Handler(func() time.Time { return time.Now().UTC() }))
	defer srv.Close()

	target := filepath.Join(dir, "auto.txt")
	putCommandFixture(t, target, "auto content")

	// 自動判定(署名)で検証用オプションはエラー(1)
	commandResult(t, 1, nil, "--require-timestamp", target)
	commandResult(t, 1, nil, "--json", target)
	commandResult(t, 1, nil, "--expect", "did:key:z6Mk", target)
	commandResult(t, 1, nil, "--timestamp-file", filepath.Join(dir, "x.tst"), target)

	// 自動判定(署名)で --timestamp / --tsa / --tsa-roots を受け付けること
	commandResult(t, 0, nil, "--timestamp", "--tsa", srv.URL, "--tsa-roots", rootPEM, target)

	sigPath := target + ".tcsig"
	// 自動判定(検証)で署名用オプションはエラー(1)
	commandResult(t, 1, nil, "--timestamp", sigPath)
	commandResult(t, 1, nil, "--tsa", srv.URL, sigPath)
	commandResult(t, 1, nil, "-o", filepath.Join(dir, "out.tcsig"), sigPath)

	// 自動判定(検証)で検証用オプションを受け付けること
	out, _ := commandResult(t, 0, nil, "--tsa-roots", rootPEM, "--require-timestamp", "--json", sigPath)
	var res sign.Result
	if err := json.Unmarshal([]byte(out), &res); err != nil || !res.Valid || res.Time.Timestamp.Status != timestamp.StatusVerified {
		t.Fatalf("自動判定検証の結果が不正: %s %v", out, err)
	}
}
