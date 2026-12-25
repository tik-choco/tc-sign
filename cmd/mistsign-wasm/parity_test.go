//go:build !js

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/grant/granttest"
	"github.com/tik-choco/tc-sign/internal/sign"
	"github.com/tik-choco/tc-sign/internal/timestamp/timestamptest"
	"github.com/tik-choco/tc-sign/internal/webverify"
)

type parityContent struct {
	name string
	data []byte
	path string
}

func (c *parityContent) Name() string { return c.name }
func (c *parityContent) Size() int64 {
	if c.path != "" {
		info, err := os.Stat(c.path)
		if err != nil {
			return 0
		}
		return info.Size()
	}
	return int64(len(c.data))
}

func (c *parityContent) ReadAt(p []byte, off int64) (int, error) {
	if c.path != "" {
		f, err := os.Open(c.path)
		if err != nil {
			return 0, err
		}
		defer f.Close()
		return f.ReadAt(p, off)
	}
	if off >= int64(len(c.data)) {
		return 0, io.EOF
	}
	n := copy(p, c.data[off:])
	if off+int64(n) >= int64(len(c.data)) {
		return n, io.EOF
	}
	return n, nil
}

type jsCase struct {
	Name             string       `json:"name"`
	SignatureB64     *string      `json:"signatureB64,omitempty"`
	Content          *jsCaseFile  `json:"content,omitempty"`
	TimestampB64     *string      `json:"timestampB64,omitempty"`
	RootsB64         []string     `json:"rootsB64,omitempty"`
	RevocationsB64   []string     `json:"revocationsB64,omitempty"`
	SignersB64       *string      `json:"signersB64,omitempty"`
	SignerName       string       `json:"signerName,omitempty"`
	Expect           string       `json:"expect,omitempty"`
	RequireTimestamp bool         `json:"requireTimestamp,omitempty"`
	NowMs            int64        `json:"nowMs"`
	TZName           string       `json:"tzName"`
	TZChanges        []zoneChange `json:"tzChanges"`
}

type zoneChange = struct {
	FromUnixMs    int64
	OffsetMinutes int
}

type jsCaseFile struct {
	Name     string `json:"name"`
	DataB64  string `json:"dataB64,omitempty"`
	FilePath string `json:"filePath,omitempty"`
}

type jsCaseResult struct {
	Name         string `json:"name"`
	ResponseJSON string `json:"responseJSON"`
	ReadCalls    int    `json:"readCalls"`
	MaxChunk     int    `json:"maxChunk"`
	LastProgress int64  `json:"lastProgress"`
}

func parityDummyIdentity(b byte) didkey.Identity {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = b
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return didkey.Identity{
		DID:        didkey.FromPublicKey(pub),
		PrivateKey: priv,
	}
}

func paritySign(t *testing.T, id didkey.Identity, name string, data []byte, signedAt time.Time, comment *string, signingGrant map[string]any) []byte {
	t.Helper()
	sum := sha256.Sum256(data)
	wire := map[string]any{
		"type":     "tc-sign:signature",
		"v":        float64(1),
		"fromId":   id.DID,
		"file":     map[string]any{"name": name, "size": float64(len(data)), "sha256": hex.EncodeToString(sum[:])},
		"signedAt": sign.FormatTime(signedAt),
	}
	if comment != nil {
		wire["comment"] = *comment
	}
	if signingGrant != nil {
		wire["grant"] = signingGrant
	}
	if err := sign.Wire(wire, id.PrivateKey); err != nil {
		t.Fatal(err)
	}
	raw, err := sign.PrettySignature(wire)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func b64Ptr(data []byte) *string {
	if data == nil {
		return nil
	}
	s := base64.StdEncoding.EncodeToString(data)
	return &s
}

func findWasmExec(t *testing.T) string {
	t.Helper()
	goroot := runtime.GOROOT()
	if out, err := exec.Command("go", "env", "GOROOT").Output(); err == nil {
		if trimmed := string(bytes.TrimSpace(out)); trimmed != "" {
			goroot = trimmed
		}
	}
	for _, rel := range []string{
		filepath.Join("lib", "wasm", "wasm_exec.js"),
		filepath.Join("misc", "wasm", "wasm_exec.js"),
	} {
		candidate := filepath.Join(goroot, rel)
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	t.Fatalf("GOROOT(%s) から wasm_exec.js が見つかりません", goroot)
	return ""
}

func TestWasmParityWithNative(t *testing.T) {
	nodePath, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("CI 環境で node が見つかりません: %v", err)
		}
		t.Skip("node が見つからないため WASM 一致テストをスキップします")
	}

	tmpDir := t.TempDir()
	wasmPath := filepath.Join(tmpDir, "mistsign.wasm")
	buildCmd := exec.Command("go", "build", "-o", wasmPath, ".")
	buildCmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("mistsign.wasm のビルドに失敗しました: %v\n%s", err, out)
	}

	wasmExecPath := findWasmExec(t)

	// 固定時刻・ダミー鍵・ダミー TSA を準備する。
	tokyoChanges := []zoneChange{{FromUnixMs: 0, OffsetMinutes: 540}}
	newYorkChanges := []zoneChange{
		{FromUnixMs: 0, OffsetMinutes: -300},
		{FromUnixMs: time.Date(2026, 3, 8, 7, 0, 0, 0, time.UTC).UnixMilli(), OffsetMinutes: -240},
		{FromUnixMs: time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC).UnixMilli(), OffsetMinutes: -300},
	}
	baseTime := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	now := baseTime.Add(2 * time.Hour)

	root := parityDummyIdentity(0x11)
	leaf := parityDummyIdentity(0x22)
	other := parityDummyIdentity(0x33)

	validGrant := granttest.Grant(root.PrivateKey, leaf.DID, "file-sign", baseTime.Add(-24*time.Hour), baseTime.Add(-24*time.Hour).Add(14*24*time.Hour))
	expiredGrant := granttest.Grant(root.PrivateKey, leaf.DID, "file-sign", baseTime.Add(-48*time.Hour), baseTime.Add(-48*time.Hour).Add(24*time.Hour))

	body := []byte("請求書 2026年11月分\n金額: 100,000円\n")
	tamperedBody := []byte("請求書 2026年11月分\n金額: 900,000円\n")
	comment := "11月納品分"

	directSig := paritySign(t, leaf, "invoice.txt", body, baseTime, &comment, nil)
	delegatedSig := paritySign(t, leaf, "invoice.txt", body, baseTime, nil, validGrant)
	expiredGrantSig := paritySign(t, leaf, "invoice.txt", body, baseTime, nil, expiredGrant)
	// Grant期限内の過去時刻に偽装した署名
	backdatedExpiredSig := paritySign(t, leaf, "invoice.txt", body, baseTime.Add(-30*time.Hour), nil, expiredGrant)
	futureSig := paritySign(t, leaf, "invoice.txt", body, now.Add(10*time.Minute), nil, nil)
	tamperedSig := bytes.Replace(directSig, []byte("11月納品分"), []byte("改ざんコメント"), 1)

	tsa, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyECDSAP256, SubjectCN: "Parity Test TSA"})
	if err != nil {
		t.Fatal(err)
	}
	issueTS := func(sig []byte, genTime time.Time) []byte {
		imprint, err := sign.TimestampDigest(sig)
		if err != nil {
			t.Fatal(err)
		}
		tok, err := tsa.Issue(imprint, timestamptest.IssueOptions{GenTime: genTime})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	tsDelegatedBefore := issueTS(delegatedSig, baseTime.Add(time.Minute))
	tsDelegatedAfter := issueTS(delegatedSig, baseTime.Add(30*time.Minute))
	tsCaseCValid := issueTS(directSig, baseTime.Add(-5*time.Minute))               // signedAt == T + 5m (有効)
	tsCaseCInvalid := issueTS(directSig, baseTime.Add(-5*time.Minute-time.Second)) // signedAt > T + 5m (無効)
	tsCaseD := issueTS(directSig, baseTime.Add(90*time.Minute))                    // signedAt が T より 1時間以上前 (注意)
	tsBackdated := issueTS(backdatedExpiredSig, baseTime.Add(time.Minute))         // 実際の T はGrant期限後

	revReason := "端末の紛失"
	revByRoot, err := sign.IssueRevocation(root.PrivateKey, leaf.DID, baseTime.Add(10*time.Minute), &revReason, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	revByOther, err := sign.IssueRevocation(other.PrivateKey, leaf.DID, baseTime.Add(10*time.Minute), nil, nil, now)
	if err != nil {
		t.Fatal(err)
	}

	// Grantの開始・終了と署名・時刻証明・失効が、夏時間の前後にまたがる入力。
	dstStart := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	dstSignedAt := time.Date(2026, 3, 10, 15, 0, 0, 0, time.UTC)
	dstGrant := granttest.Grant(root.PrivateKey, leaf.DID, "file-sign", dstStart, dstStart.Add(14*24*time.Hour))
	dstSig := paritySign(t, leaf, "invoice.txt", body, dstSignedAt, nil, dstGrant)
	dstTS := issueTS(dstSig, dstSignedAt.Add(time.Minute))
	dstRev, err := sign.IssueRevocation(root.PrivateKey, leaf.DID, time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC), nil, nil, now)
	if err != nil {
		t.Fatal(err)
	}

	signersList := []byte("山田デザイン事務所 root " + root.DID + "\n" + "個人鍵 " + leaf.DID + "\n")

	// 4 MiB 超の大きなファイル(5 MiB + 17 バイト)を用意し、チャンク読み込みを確かめる。
	largeSize := 5*1024*1024 + 17
	largeData := make([]byte, largeSize)
	for i := range largeData {
		largeData[i] = byte((i * 31) % 251)
	}
	largePath := filepath.Join(tmpDir, "large.bin")
	if err := os.WriteFile(largePath, largeData, 0600); err != nil {
		t.Fatal(err)
	}
	largeSig := paritySign(t, leaf, "large.bin", largeData, baseTime, nil, nil)

	type parityCase struct {
		name      string
		req       webverify.Request
		file      *parityContent
		tzName    string
		tzChanges []zoneChange
	}

	makeFile := func(name string, data []byte) *parityContent {
		return &parityContent{name: name, data: data}
	}

	cases := []parityCase{
		{
			name:      "夏時間をまたぐ Grant と失効",
			file:      makeFile("invoice.txt", body),
			req:       webverify.Request{Signature: dstSig, Timestamp: dstTS, Roots: [][]byte{tsa.RootPEM}, Revocations: [][]byte{dstRev}, Expect: root.DID},
			tzName:    "America/New_York",
			tzChanges: newYorkChanges,
		},
		{
			name: "有効_照合欄で確認済み",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: directSig, Expect: leaf.DID},
		},
		{
			name: "有効_署名者が未確認",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: directSig},
		},
		{
			name: "照合欄の前後の空白と改行",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: directSig, Expect: " \t\r\n" + leaf.DID + "\n  "},
		},
		{
			name: "照合欄の不一致",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: directSig, Expect: other.DID},
		},
		{
			name: "対象ファイルの改ざん",
			file: makeFile("invoice.txt", tamperedBody),
			req:  webverify.Request{Signature: directSig, Expect: leaf.DID},
		},
		{
			name: "署名ファイルの改ざん",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: tamperedSig, Expect: leaf.DID},
		},
		{
			name: "ファイル名不一致",
			file: makeFile("renamed.txt", body),
			req:  webverify.Request{Signature: directSig, Expect: leaf.DID},
		},
		{
			name: "Grantあり_有効_root照合",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: delegatedSig, Expect: root.DID},
		},
		{
			name: "Grantあり_無効_leaf照合",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: expiredGrantSig, Expect: leaf.DID},
		},
		{
			name: "Grantあり_無効_root照合で失敗",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: expiredGrantSig, Expect: root.DID},
		},
		{
			name: "時刻証明_未確認_ルート証明書なし",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: delegatedSig, Timestamp: tsDelegatedBefore, Expect: root.DID},
		},
		{
			name: "時刻証明_確認済み_判定時刻A",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: delegatedSig, Timestamp: tsDelegatedBefore, Roots: [][]byte{tsa.RootPEM}, RequireTimestamp: true, Expect: root.DID},
		},
		{
			name: "時刻証明必須で欠落",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: delegatedSig, RequireTimestamp: true, Expect: root.DID},
		},
		{
			name: "判定時刻B_過去偽装signedAt_時刻証明なし",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: backdatedExpiredSig, Expect: root.DID},
		},
		{
			name: "判定時刻A_過去偽装signedAt_時刻証明でGrant無効",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: backdatedExpiredSig, Timestamp: tsBackdated, Roots: [][]byte{tsa.RootPEM}, Expect: root.DID},
		},
		{
			name: "判定時刻C_ちょうど5分は有効",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: directSig, Timestamp: tsCaseCValid, Roots: [][]byte{tsa.RootPEM}, Expect: leaf.DID},
		},
		{
			name: "判定時刻C_5分超過は無効",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: directSig, Timestamp: tsCaseCInvalid, Roots: [][]byte{tsa.RootPEM}, Expect: leaf.DID},
		},
		{
			name: "判定時刻D_1時間以上前で注意",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: directSig, Timestamp: tsCaseD, Roots: [][]byte{tsa.RootPEM}, Expect: leaf.DID},
		},
		{
			name: "失効前と確認",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: delegatedSig, Timestamp: tsDelegatedBefore, Roots: [][]byte{tsa.RootPEM}, Revocations: [][]byte{revByRoot}, Expect: root.DID},
		},
		{
			name: "失効後の時刻証明は無効",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: delegatedSig, Timestamp: tsDelegatedAfter, Roots: [][]byte{tsa.RootPEM}, Revocations: [][]byte{revByRoot}, Expect: root.DID},
		},
		{
			name: "失効あり_時刻証明なしは無効",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: delegatedSig, Revocations: [][]byte{revByRoot}, Expect: root.DID},
		},
		{
			name: "別rootからの失効申告_Grantなし",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: directSig, Revocations: [][]byte{revByOther}, Expect: leaf.DID},
		},
		{
			name: "署名者の一覧あり_一致",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: delegatedSig, Signers: signersList, SignerName: "山田デザイン事務所"},
		},
		{
			name: "署名者の一覧あり_未登録で無効",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: delegatedSig, Signers: []byte("別組織 " + other.DID + "\n")},
		},
		{
			name: "未来のsignedAt",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: futureSig, Expect: leaf.DID},
		},
		{
			name: "4MiB超ファイルの分割読み込み",
			file: &parityContent{name: "large.bin", path: largePath},
			req:  webverify.Request{Signature: largeSig, Expect: leaf.DID},
		},
		{
			name: "確認を始められない_対象ファイルなし",
			file: nil,
			req:  webverify.Request{Signature: directSig},
		},
		{
			name: "確認を始められない_壊れたルート証明書",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: directSig, Roots: [][]byte{[]byte("invalid pem")}},
		},
		{
			name: "確認を始められない_壊れた失効文書",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: directSig, Revocations: [][]byte{[]byte("{")}},
		},
		{
			name: "確認を始められない_一覧なしの名前指定",
			file: makeFile("invoice.txt", body),
			req:  webverify.Request{Signature: directSig, SignerName: "山田デザイン事務所"},
		},
	}

	var jsCases []jsCase
	nativeJSON := make(map[string]string, len(cases))

	for _, tc := range cases {
		req := tc.req
		req.Now = now
		if tc.tzName == "" {
			tc.tzName = "Asia/Tokyo"
			tc.tzChanges = tokyoChanges
		}
		req.Zone = sign.TableZone(tc.tzName, tc.tzChanges)
		if tc.file != nil {
			req.Content = tc.file
		}
		resp := webverify.Handle(req)
		if tc.name == "夏時間をまたぐ Grant と失効" {
			if resp.Exit != 0 || resp.Explanation.SignerKey == nil || resp.Explanation.Time == nil || len(resp.Explanation.Revocation) != 1 {
				t.Fatalf("夏時間の入力を検証できませんでした: %+v", resp)
			}
			for _, want := range []string{
				"2026年3月1日 7:00(UTC-05:00、America/New_York)",
				"2026年3月15日 8:00(UTC-04:00、America/New_York)",
			} {
				if !strings.Contains(resp.Explanation.SignerKey.Text, want) {
					t.Fatalf("Grantの日時に %q がありません: %s", want, resp.Explanation.SignerKey.Text)
				}
			}
			if !strings.Contains(resp.Explanation.Time.Text, "2026年3月10日 11:01(UTC-04:00、America/New_York)") ||
				!strings.Contains(strings.Join(resp.Explanation.Time.Details, "\n"), "2026年3月10日 11:00(UTC-04:00、America/New_York)") ||
				!strings.Contains(resp.Explanation.Revocation[0].Text, "2026年11月2日 7:00(UTC-05:00、America/New_York)") {
				t.Fatalf("署名・時刻証明・失効の日時が正しくありません: %+v", resp.Explanation)
			}
		}
		raw, err := json.Marshal(resp)
		if err != nil {
			t.Fatalf("%s: ネイティブ応答の JSON 化に失敗: %v", tc.name, err)
		}
		nativeJSON[tc.name] = string(raw)

		jc := jsCase{
			Name:             tc.name,
			SignatureB64:     b64Ptr(req.Signature),
			TimestampB64:     b64Ptr(req.Timestamp),
			SignersB64:       b64Ptr(req.Signers),
			SignerName:       req.SignerName,
			Expect:           req.Expect,
			RequireTimestamp: req.RequireTimestamp,
			NowMs:            now.UnixMilli(),
			TZName:           tc.tzName,
			TZChanges:        tc.tzChanges,
		}
		for _, r := range req.Roots {
			jc.RootsB64 = append(jc.RootsB64, base64.StdEncoding.EncodeToString(r))
		}
		for _, rev := range req.Revocations {
			jc.RevocationsB64 = append(jc.RevocationsB64, base64.StdEncoding.EncodeToString(rev))
		}
		if tc.file != nil {
			if tc.file.path != "" {
				jc.Content = &jsCaseFile{Name: tc.file.name, FilePath: tc.file.path}
			} else {
				jc.Content = &jsCaseFile{Name: tc.file.name, DataB64: base64.StdEncoding.EncodeToString(tc.file.data)}
			}
		}
		jsCases = append(jsCases, jc)
	}

	casesPath := filepath.Join(tmpDir, "cases.json")
	casesRaw, err := json.Marshal(jsCases)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(casesPath, casesRaw, 0600); err != nil {
		t.Fatal(err)
	}

	runScript := filepath.Join("testdata", "run.mjs")
	cmd := exec.Command(nodePath, runScript, wasmPath, wasmExecPath, casesPath)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("Node での WASM 実行に失敗しました: %v\nstderr: %s", err, stderr.String())
	}

	var wasmResults []jsCaseResult
	if err := json.Unmarshal(stdout.Bytes(), &wasmResults); err != nil {
		t.Fatalf("WASM 結果の JSON 解析に失敗しました: %v\noutput: %s", err, stdout.String())
	}
	if len(wasmResults) != len(cases) {
		t.Fatalf("WASM 結果件数が一致しません: got=%d want=%d", len(wasmResults), len(cases))
	}

	for _, res := range wasmResults {
		t.Run(res.Name, func(t *testing.T) {
			want := nativeJSON[res.Name]
			if res.ResponseJSON != want {
				t.Fatalf("ネイティブと WASM の結果が一致しません\nnative: %s\nwasm:   %s", want, res.ResponseJSON)
			}
			if res.Name == "4MiB超ファイルの分割読み込み" {
				if res.ReadCalls != 2 || res.MaxChunk != webverify.ChunkSize || res.LastProgress != int64(largeSize) {
					t.Fatalf("4 MiB 分割読み込みの統計が異なります: calls=%d maxChunk=%d progress=%d",
						res.ReadCalls, res.MaxChunk, res.LastProgress)
				}
			}
		})
	}
}

func TestPageUTCMatchesCLIJSON(t *testing.T) {
	tmpDir := t.TempDir()
	cliPath := filepath.Join(tmpDir, "mistsign")
	if runtime.GOOS == "windows" {
		cliPath += ".exe"
	}
	buildCmd := exec.Command("go", "build", "-o", cliPath, "../mistsign")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("CLI のビルドに失敗しました: %v\n%s", err, out)
	}

	id := parityDummyIdentity(0x44)
	body := []byte("UTC 表示の確認\n")
	signedAt := time.Date(2026, 3, 10, 15, 0, 0, 0, time.UTC)
	sig := paritySign(t, id, "report.txt", body, signedAt, nil, nil)
	filePath := filepath.Join(tmpDir, "report.txt")
	if err := os.WriteFile(filePath, body, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filePath+".tcsig", sig, 0600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(cliPath, "verify", "--json", "--expect", id.DID, filePath)
	cmd.Env = append(os.Environ(), "MISTSIGN_HOME="+tmpDir, "MISTSIGN_TSA_ROOTS=")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("CLI の検証に失敗しました: %v\n%s", err, stderr.String())
	}
	var cliResult sign.Result
	if err := json.Unmarshal(raw, &cliResult); err != nil {
		t.Fatalf("CLI の JSON を解析できません: %v\n%s", err, raw)
	}
	cliSignedAt, err := time.Parse(time.RFC3339Nano, cliResult.SignedAt)
	if err != nil || !cliSignedAt.Equal(signedAt) || !cliResult.Valid {
		t.Fatalf("CLI の署名日時が異なります: %+v (%v)", cliResult, err)
	}

	page := webverify.Handle(webverify.Request{
		Signature: sig,
		Content:   &parityContent{name: "report.txt", data: body},
		Expect:    id.DID,
		Now:       signedAt.Add(time.Hour),
		Zone: sign.TableZone("America/New_York", []zoneChange{
			{FromUnixMs: 0, OffsetMinutes: -300},
			{FromUnixMs: time.Date(2026, 3, 8, 7, 0, 0, 0, time.UTC).UnixMilli(), OffsetMinutes: -240},
		}),
	})
	if page.Exit != 0 || page.Result == nil || page.Explanation.Time == nil {
		t.Fatalf("ページの検証に失敗しました: %+v", page)
	}
	if page.Result.SignedAt != cliResult.SignedAt {
		t.Fatalf("ページと CLI の signedAt が異なります: page=%s cli=%s", page.Result.SignedAt, cliResult.SignedAt)
	}
	wantUTC := "署名日時 (UTC): " + cliSignedAt.UTC().Format("2006-01-02 15:04:05 UTC")
	if len(page.Explanation.Time.Details) != 1 || page.Explanation.Time.Details[0] != wantUTC {
		t.Fatalf("ページの UTC 行と CLI の署名日時が異なります: got=%v want=%s", page.Explanation.Time.Details, wantUTC)
	}
	if !strings.Contains(page.Explanation.Time.Text, "2026年3月10日 11:00(UTC-04:00、America/New_York)") {
		t.Fatalf("ページの現地時刻が異なります: %s", page.Explanation.Time.Text)
	}
}
