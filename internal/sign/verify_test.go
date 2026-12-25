package sign

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/grant/granttest"
	"github.com/tik-choco/tc-sign/internal/timestamp"
	"github.com/tik-choco/tc-sign/internal/timestamp/timestamptest"
)

const verifyTestName = "文書.bin"

var verifyTestTime = time.Date(2026, 6, 5, 12, 0, 0, 0, time.UTC)

func verificationSignature(t *testing.T, id didkey.Identity, size int64, digest []byte, signingGrant map[string]any) []byte {
	t.Helper()
	return attachedSignature(t, id, size, digest, "grant", signingGrant)
}

// legacySignature は、旧形式の委任を添付した署名です。
func legacySignature(t *testing.T, id didkey.Identity, size int64, digest []byte, delegation map[string]any) []byte {
	t.Helper()
	return attachedSignature(t, id, size, digest, "delegation", delegation)
}

func attachedSignature(t *testing.T, id didkey.Identity, size int64, digest []byte, field string, attached map[string]any) []byte {
	t.Helper()
	wire := map[string]any{
		"type": signatureType, "v": float64(1), "fromId": id.DID,
		"file":     map[string]any{"name": verifyTestName, "size": float64(size), "sha256": hex.EncodeToString(digest)},
		"signedAt": FormatTime(verifyTestTime),
		"comment":  "検証テスト",
	}
	if attached != nil {
		wire[field] = attached
	}
	if err := Wire(wire, id.PrivateKey); err != nil {
		t.Fatal(err)
	}
	data, err := PrettySignature(wire)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func verificationContent(data []byte, name string) OpenContent {
	return func(string) (io.ReadCloser, string, error) {
		return io.NopCloser(bytes.NewReader(data)), name, nil
	}
}

func TestVerifyMemoryRoundTrip(t *testing.T) {
	root, leaf := documentIdentity(t, 51), documentIdentity(t, 52)
	signingGrant := granttest.Grant(root.PrivateKey, leaf.DID, "file-sign", verifyTestTime.Add(-time.Hour), verifyTestTime.Add(-time.Hour).Add(24*time.Hour))
	data := []byte("本文")
	digest := sha256.Sum256(data)
	direct := verificationSignature(t, leaf, int64(len(data)), digest[:], nil)
	delegated := verificationSignature(t, leaf, int64(len(data)), digest[:], signingGrant)
	for _, tc := range []struct {
		name      string
		signature []byte
		content   []byte
		signer    string
		delegated bool
		wantError string
	}{
		{"有効", direct, data, leaf.DID, false, ""},
		{"改ざん", direct, []byte("本分"), leaf.DID, false, "ファイルのサイズまたは SHA-256 が一致しません"},
		{"Grant", delegated, data, root.DID, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opens := 0
			result, err := Verify(Input{
				Signature: tc.signature,
				Options:   VerifyOptions{Now: verifyTestTime, Expect: tc.signer},
				Content: func(recordedName string) (io.ReadCloser, string, error) {
					opens++
					if recordedName != verifyTestName {
						t.Errorf("署名時のファイル名が異なります: %q", recordedName)
					}
					return io.NopCloser(bytes.NewReader(tc.content)), verifyTestName, nil
				},
			})
			if err != nil || result.Valid != (tc.wantError == "") || result.Signer.ID != tc.signer ||
				result.Signer.Delegated != tc.delegated || !result.File.NameMatches || opens != 1 {
				t.Fatalf("検証結果が異なります: %+v, %v, オープン回数 %d", result, err, opens)
			}
			if strings.Join(result.Errors, "\n") != tc.wantError {
				t.Fatalf("判定理由が異なります: %v", result.Errors)
			}
		})
	}
}

func TestVerifyMatchesVerifyFile(t *testing.T) {
	root, leaf := documentIdentity(t, 53), documentIdentity(t, 54)
	signingGrant := granttest.Grant(root.PrivateKey, leaf.DID, "file-sign", verifyTestTime.Add(-time.Hour), verifyTestTime.Add(-time.Hour).Add(24*time.Hour))
	data := []byte{0, 255, 42}
	changed := []byte{0, 254, 42}
	digest := sha256.Sum256(data)
	sig := verificationSignature(t, leaf, int64(len(data)), digest[:], signingGrant)
	tampered := bytes.Replace(sig, []byte("検証テスト"), []byte("改ざんしたコメント"), 1)
	imprint, err := TimestampDigest(sig)
	if err != nil {
		t.Fatal(err)
	}
	tsa, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyECDSAP256})
	if err != nil {
		t.Fatal(err)
	}
	roots, err := timestamp.ParseRoots([][]byte{tsa.RootPEM})
	if err != nil {
		t.Fatal(err)
	}
	revokedAt := verifyTestTime.Add(time.Minute)
	now := revokedAt.Add(time.Hour)
	revocation, err := IssueRevocation(root.PrivateKey, leaf.DID, revokedAt, nil, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	before, err := tsa.Issue(imprint, timestamptest.IssueOptions{GenTime: revokedAt.Add(-time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	after, err := tsa.Issue(imprint, timestamptest.IssueOptions{GenTime: revokedAt.Add(time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name         string
		actualName   string
		explicitPath bool
		sig          []byte
		content      []byte
		options      VerifyOptions
		valid        bool
		status       string
		wantError    string
		wantFailure  string
	}{
		{name: "有効・一覧なし・時刻証明なし", valid: true, status: timestamp.StatusNone},
		{name: "対象ファイルの1バイト改ざん", content: changed, wantFailure: "ファイルのサイズまたは SHA-256 が一致しません"},
		{name: "署名ファイルの改ざん", sig: tampered, wantFailure: "電子署名が一致しません"},
		{name: "署名ファイルの改ざん・対象を指定", sig: tampered, explicitPath: true, wantFailure: "電子署名が一致しません"},
		{name: "期待するDIDの不一致", options: VerifyOptions{Expect: documentIdentity(t, 55).DID}, wantFailure: "期待する DID と署名者が一致しません"},
		{name: "時刻証明が未確認", options: VerifyOptions{Timestamp: before}, valid: true, status: timestamp.StatusUnverified},
		{name: "時刻証明が確認済み", options: VerifyOptions{Timestamp: before, TSARoots: roots, RequireTimestamp: true}, valid: true, status: timestamp.StatusVerified},
		{name: "失効前", options: VerifyOptions{Timestamp: before, TSARoots: roots, Revocations: [][]byte{revocation}}, valid: true, status: timestamp.StatusVerified},
		{name: "失効後", options: VerifyOptions{Timestamp: after, TSARoots: roots, Revocations: [][]byte{revocation}}, status: timestamp.StatusVerified, wantFailure: "時刻証明の時刻が失効時刻以降です"},
		{name: "署名者の一覧あり", options: VerifyOptions{Signers: []byte("組織 root " + root.DID), SignerName: "組織"}, valid: true},
		{name: "委任を認めない", options: VerifyOptions{DirectOnly: true, Expect: root.DID}, wantFailure: "委任による署名は認めない設定です"},
		{name: "委任を認めない・期待するDIDがleaf", options: VerifyOptions{DirectOnly: true, Expect: leaf.DID}, wantFailure: "委任による署名は認めない設定です"},
		{name: "委任を認めない・一覧のroot", options: VerifyOptions{DirectOnly: true, Signers: []byte("組織 root " + root.DID)}, wantFailure: "委任による署名は認めない設定です"},
		{name: "対象ファイル名の不一致", actualName: "別名.bin", valid: true},
		{name: "一覧オプションの組み合わせエラー", options: VerifyOptions{SignerName: "組織"}, wantError: "--name は --signers と併せて指定してください"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			sigPath := filepath.Join(dir, "署名.tcsig")
			path := ""
			actualName := tc.actualName
			if actualName == "" {
				actualName = verifyTestName
			}
			contentName := ""
			if tc.actualName != "" || tc.explicitPath {
				path = filepath.Join(dir, actualName)
				contentName = actualName
			}
			content := tc.content
			if content == nil {
				content = data
			}
			signature := tc.sig
			if signature == nil {
				signature = sig
				documentWrite(t, filepath.Join(dir, actualName), content)
			}
			documentWrite(t, sigPath, signature)
			opts := tc.options
			opts.Now = now
			memory, memoryErr := Verify(Input{Signature: signature, Content: verificationContent(content, actualName), ContentName: contentName, Options: opts})
			file, fileErr := VerifyFile(path, sigPath, opts)
			if tc.wantError == "" {
				if memoryErr != nil || fileErr != nil {
					t.Fatalf("予期しないエラー: Verify=%v, VerifyFile=%v", memoryErr, fileErr)
				}
			} else if memoryErr == nil || fileErr == nil || memoryErr.Error() != tc.wantError || fileErr.Error() != tc.wantError {
				t.Fatalf("エラーが異なります: Verify=%v, VerifyFile=%v", memoryErr, fileErr)
			}
			if got, want := verificationJSON(t, memory), verificationJSON(t, file); !bytes.Equal(got, want) {
				t.Fatalf("JSON の検証結果が異なります\nVerify: %s\nVerifyFile: %s", got, want)
			}
			if memory.Valid != tc.valid || strings.Join(memory.Errors, "\n") != tc.wantFailure ||
				(tc.status != "" && memory.Time.Timestamp.Status != tc.status) {
				t.Fatalf("検証結果が異なります: %+v", memory)
			}
			if tc.valid && memory.File.NameMatches != (tc.actualName == "") {
				t.Fatalf("ファイル名の判定が異なります: %+v", memory.File)
			}
			if tc.valid && opts.Signers != nil && (!memory.Identity.Checked || memory.Signer.Name != "組織") {
				t.Fatalf("署名者の一覧の照合結果が異なります: %+v", memory)
			}
			if len(opts.Revocations) != 0 && (memory.Revocation == nil || memory.Revocation.BeforeRevocation != tc.valid) {
				t.Fatalf("失効の判定が異なります: %+v", memory.Revocation)
			}
		})
	}
}

func verificationJSON(t *testing.T, result Result) []byte {
	t.Helper()
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestVerifyOpensContentAfterSignatureCheck(t *testing.T) {
	id := documentIdentity(t, 56)
	digest := sha256.Sum256(nil)
	sig := verificationSignature(t, id, 0, digest[:], nil)
	changed := bytes.Replace(sig, []byte("検証テスト"), []byte("改ざん"), 1)
	for _, tc := range []struct {
		name      string
		signature []byte
		want      string
	}{
		{"壊れたJSON", []byte("{"), "署名ファイルの JSON が不正です"},
		{"電子署名の不一致", changed, "電子署名が一致しません"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := Verify(Input{
				Signature: tc.signature,
				Content: func(string) (io.ReadCloser, string, error) {
					t.Fatal("署名が無効なのに対象を開きました")
					return nil, "", nil
				},
			})
			if err != nil || result.Valid || !slices.Equal(result.Errors, []string{tc.want}) {
				t.Fatalf("無効な署名の判定が異なります: %+v, %v", result, err)
			}
		})
	}
	// CLI は署名が無効でも、指定済みの対象名を結果に反映する。
	path := filepath.Join(t.TempDir(), verifyTestName)
	sigPath := path + ".tcsig"
	documentWrite(t, sigPath, changed)
	result, err := VerifyFile(path, sigPath, VerifyOptions{})
	if err != nil || result.Valid || !result.File.NameMatches || !slices.Equal(result.Errors, []string{"電子署名が一致しません"}) {
		t.Fatalf("CLI の署名エラー時の判定が異なります: %+v, %v", result, err)
	}
	// 自動解決した対象が開けなくても、対象名の一致は結果に残る。
	documentWrite(t, sigPath, sig)
	result, err = VerifyFile("", sigPath, VerifyOptions{})
	if err == nil || !strings.HasPrefix(err.Error(), "ファイルを確認できません:") || !result.File.NameMatches {
		t.Fatalf("CLI の対象ファイルエラー時の判定が異なります: %+v, %v", result, err)
	}
}

type generatedVerificationContent struct {
	remaining int64
	read      int64
	maxBuffer int
}

func (r *generatedVerificationContent) Read(p []byte) (int, error) {
	r.maxBuffer = max(r.maxBuffer, len(p))
	n := int(min(int64(len(p)), r.remaining))
	clear(p[:n])
	r.remaining -= int64(n)
	r.read += int64(n)
	if r.remaining == 0 {
		return n, io.EOF
	}
	return n, nil
}

type trackedVerificationContent struct {
	io.Reader
	closes int
}

func (r *trackedVerificationContent) Close() error {
	r.closes++
	return nil
}

func TestVerifyStreaming(t *testing.T) {
	const chunk = 1 << 20
	id := documentIdentity(t, 57)
	for _, tc := range []struct {
		name         string
		recordedSize int64
		actualSize   int64
	}{
		{"64MiBを検証", 64*chunk + 7, 64*chunk + 7},
		{"記録サイズを超過した時点で中断", chunk + 7, 64 * chunk},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// 署名するハッシュも固定長のバッファだけで計算する。
			h := sha256.New()
			zero := make([]byte, 32<<10)
			for remaining := tc.recordedSize; remaining > 0; {
				n := min(remaining, int64(len(zero)))
				h.Write(zero[:n])
				remaining -= n
			}
			sig := verificationSignature(t, id, tc.recordedSize, h.Sum(nil), nil)
			generated := &generatedVerificationContent{remaining: tc.actualSize}
			content := &trackedVerificationContent{Reader: generated}
			var last int64
			result, err := Verify(Input{
				Signature: sig,
				Options:   VerifyOptions{Now: verifyTestTime},
				Content:   func(string) (io.ReadCloser, string, error) { return content, verifyTestName, nil },
				Progress: func(total int64) {
					if total <= last || total != generated.read || total-last > chunk {
						t.Errorf("進捗が異なります: 前回 %d、今回 %d、読み取り済み %d", last, total, generated.read)
					}
					last = total
				},
			})
			if err != nil || result.Valid != (tc.recordedSize == tc.actualSize) {
				t.Fatalf("検証結果が異なります: %+v, %v", result, err)
			}
			if content.closes != 1 || generated.maxBuffer != chunk || last != generated.read {
				t.Fatalf("ストリームの処理が異なります: クローズ %d、バッファ %d、進捗 %d、読み取り済み %d",
					content.closes, generated.maxBuffer, last, generated.read)
			}
			if result.Valid {
				if last != tc.recordedSize {
					t.Fatalf("最後の進捗がファイルサイズと一致しません: %d", last)
				}
			} else if generated.read <= tc.recordedSize || generated.read > tc.recordedSize+chunk ||
				!slices.Equal(result.Errors, []string{"ファイルのサイズまたは SHA-256 が一致しません"}) {
				t.Fatalf("サイズ超過の判定が異なります: 読み取り済み %d、判定理由 %v", generated.read, result.Errors)
			}
		})
	}
}

func TestVerifyContentReadError(t *testing.T) {
	digest := sha256.Sum256(nil)
	sig := verificationSignature(t, documentIdentity(t, 58), 0, digest[:], nil)
	readErr := errors.New("読み込みテスト")
	content := &trackedVerificationContent{Reader: iotest.ErrReader(readErr)}
	result, err := Verify(Input{
		Signature: sig,
		Options:   VerifyOptions{Now: verifyTestTime},
		Content:   func(string) (io.ReadCloser, string, error) { return content, verifyTestName, nil },
	})
	if !errors.Is(err, readErr) || err.Error() != "ファイルを読み込めません: 読み込みテスト" ||
		result.Valid || len(result.Errors) != 0 || content.closes != 1 {
		t.Fatalf("読み込みエラーの扱いが異なります: %+v, %v, クローズ %d", result, err, content.closes)
	}
}

// Content がない、または nil の Reader を返す入力は panic せずエラーにする。
func TestVerifyMissingContent(t *testing.T) {
	digest := sha256.Sum256(nil)
	sig := verificationSignature(t, documentIdentity(t, 59), 0, digest[:], nil)
	for _, tc := range []struct {
		name    string
		content OpenContent
		want    string
	}{
		{"Content が nil", nil, "対象ファイルが指定されていません"},
		{"Reader が nil", func(string) (io.ReadCloser, string, error) { return nil, verifyTestName, nil }, "対象ファイルを開けません"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := Verify(Input{Signature: sig, Content: tc.content, Options: VerifyOptions{Now: verifyTestTime}})
			if err == nil || err.Error() != tc.want || result.Valid {
				t.Fatalf("エラーになりませんでした: %+v, %v", result, err)
			}
		})
	}
}

func TestVerifySignatureLimitAndErrorPrecedence(t *testing.T) {
	sig := make([]byte, MaxSignatureSize+1)
	path := filepath.Join(t.TempDir(), "署名.tcsig")
	for _, tc := range []struct {
		name    string
		options VerifyOptions
		want    string
	}{
		{"名前オプションが優先", VerifyOptions{SignerName: "組織", Revocations: [][]byte{[]byte("{")}}, "--name は --signers と併せて指定してください"},
		{"署名者の一覧が優先", VerifyOptions{Signers: []byte("不正"), Revocations: [][]byte{[]byte("{")}}, "署名者の一覧の 1 行目:"},
		{"失効文書が優先", VerifyOptions{Revocations: [][]byte{[]byte("{")}}, "失効文書 1:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, memoryErr := Verify(Input{Signature: sig, Options: tc.options})
			_, fileErr := VerifyFile("", path, tc.options)
			if memoryErr == nil || fileErr == nil || memoryErr.Error() != fileErr.Error() ||
				!strings.HasPrefix(memoryErr.Error(), tc.want) {
				t.Fatalf("エラーの優先順位が異なります: Verify=%v, VerifyFile=%v", memoryErr, fileErr)
			}
		})
	}
	documentWrite(t, path, sig)
	memory, memoryErr := Verify(Input{Signature: sig})
	file, fileErr := VerifyFile("", path, VerifyOptions{})
	const want = "署名ファイルは 1 MiB 以下にしてください"
	if memoryErr == nil || fileErr == nil || memoryErr.Error() != want || fileErr.Error() != want ||
		!bytes.Equal(verificationJSON(t, memory), verificationJSON(t, file)) {
		t.Fatalf("署名サイズエラーが異なります: Verify=%v, VerifyFile=%v", memoryErr, fileErr)
	}
}
