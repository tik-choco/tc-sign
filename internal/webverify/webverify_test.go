package webverify

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/sign"
	"github.com/tik-choco/tc-sign/internal/timestamp"
	"github.com/tik-choco/tc-sign/internal/timestamp/timestamptest"
)

type memContent struct {
	name      string
	data      []byte
	readCalls int
	maxRead   int
	readErr   error
}

func (m *memContent) Name() string { return m.name }
func (m *memContent) Size() int64  { return int64(len(m.data)) }
func (m *memContent) ReadAt(p []byte, off int64) (int, error) {
	m.readCalls++
	if len(p) > m.maxRead {
		m.maxRead = len(p)
	}
	if m.readErr != nil {
		return 0, m.readErr
	}
	if off >= int64(len(m.data)) {
		return 0, io.EOF
	}
	n := copy(p, m.data[off:])
	if off+int64(n) >= int64(len(m.data)) {
		return n, io.EOF
	}
	return n, nil
}

func dummyIdentity(b byte) didkey.Identity {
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

func makeSig(t *testing.T, id didkey.Identity, name string, data []byte, signedAt time.Time, del map[string]any) []byte {
	t.Helper()
	sum := sha256.Sum256(data)
	wire := map[string]any{
		"type":     "tc-sign:signature",
		"v":        float64(1),
		"fromId":   id.DID,
		"file":     map[string]any{"name": name, "size": float64(len(data)), "sha256": hex.EncodeToString(sum[:])},
		"signedAt": sign.FormatTime(signedAt),
	}
	if del != nil {
		wire["delegation"] = del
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

func TestHandleBasicAndExpectTrim(t *testing.T) {
	jst := time.FixedZone("JST", 9*60*60)
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	id := dummyIdentity(1)
	data := []byte("hello world")
	sig := makeSig(t, id, "invoice.pdf", data, now, nil)

	// 照合欄なし → 署名者が未確認
	resp := Handle(Request{
		Signature:     sig,
		Content:       &memContent{name: "invoice.pdf", data: data},
		Now:           now,
		Location:      jst,
		LocationLabel: "日本時間",
	})
	if resp.Exit != 0 || resp.Result == nil || !resp.Result.Valid || resp.Explanation.Status != sign.ExplainSignerUnconfirmed {
		t.Fatalf("未確認の応答が異なります: %+v", resp)
	}

	// 照合欄に前後の空白・改行あり → 確認済み
	resp = Handle(Request{
		Signature:     sig,
		Content:       &memContent{name: "invoice.pdf", data: data},
		Expect:        "  \r\n" + id.DID + "\n\t ",
		Now:           now,
		Location:      jst,
		LocationLabel: "日本時間",
	})
	if resp.Exit != 0 || resp.Result == nil || !resp.Result.Valid || resp.Explanation.Status != sign.ExplainVerified {
		t.Fatalf("照合欄トリムの応答が異なります: %+v", resp)
	}

	// 照合欄不一致 → 無効 (exit 2)
	other := dummyIdentity(2)
	resp = Handle(Request{
		Signature:     sig,
		Content:       &memContent{name: "invoice.pdf", data: data},
		Expect:        other.DID,
		Now:           now,
		Location:      jst,
		LocationLabel: "日本時間",
	})
	if resp.Exit != 2 || resp.Result == nil || resp.Result.Valid || resp.Explanation.Status != sign.ExplainInvalid {
		t.Fatalf("不一致の応答が異なります: %+v", resp)
	}
}

func TestHandleChunkedRead4MiB(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	id := dummyIdentity(3)
	data := make([]byte, 5*1024*1024+123) // 5 MiB + 123 byte
	for i := range data {
		data[i] = byte(i % 251)
	}
	sig := makeSig(t, id, "large.bin", data, now, nil)
	mc := &memContent{name: "large.bin", data: data}

	var lastProgress int64
	resp := Handle(Request{
		Signature: sig,
		Content:   mc,
		Expect:    id.DID,
		Now:       now,
		Progress:  func(n int64) { lastProgress = n },
	})
	if resp.Exit != 0 || resp.Explanation.Status != sign.ExplainVerified {
		t.Fatalf("5 MiB ファイルの検証に失敗しました: %+v", resp)
	}
	if mc.readCalls != 2 || mc.maxRead != ChunkSize {
		t.Fatalf("4 MiB チャンク読み込みが異なります: calls=%d maxRead=%d", mc.readCalls, mc.maxRead)
	}
	if lastProgress != int64(len(data)) {
		t.Fatalf("進捗がサイズと一致しません: got=%d want=%d", lastProgress, len(data))
	}
}

func TestHandleTimestampAndErrors(t *testing.T) {
	jst := time.FixedZone("JST", 9*60*60)
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	id := dummyIdentity(4)
	data := []byte("doc")
	sig := makeSig(t, id, "doc.txt", data, now, nil)
	imprint, err := sign.TimestampDigest(sig)
	if err != nil {
		t.Fatal(err)
	}
	tsa, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyECDSAP256})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := tsa.Issue(imprint, timestamptest.IssueOptions{GenTime: now})
	if err != nil {
		t.Fatal(err)
	}

	// Roots なし → 時刻証明は未確認
	resp := Handle(Request{
		Signature:     sig,
		Content:       &memContent{name: "doc.txt", data: data},
		Timestamp:     tok,
		Now:           now,
		Location:      jst,
		LocationLabel: "日本時間",
	})
	if resp.Exit != 0 || resp.Result.Time.Timestamp.Status != timestamp.StatusUnverified {
		t.Fatalf("Roots なしの時刻証明状態が異なります: %+v", resp)
	}

	// Roots あり → 時刻証明が確認済み
	resp = Handle(Request{
		Signature:        sig,
		Content:          &memContent{name: "doc.txt", data: data},
		Timestamp:        tok,
		Roots:            [][]byte{tsa.RootPEM},
		RequireTimestamp: true,
		Expect:           id.DID,
		Now:              now,
		Location:         jst,
		LocationLabel:    "日本時間",
	})
	if resp.Exit != 0 || resp.Result.Time.Timestamp.Status != timestamp.StatusVerified || resp.Explanation.Status != sign.ExplainVerified {
		t.Fatalf("Roots ありの検証が異なります: %+v", resp)
	}

	// 壊れた Roots → エラー (exit 1)
	resp = Handle(Request{
		Signature: sig,
		Content:   &memContent{name: "doc.txt", data: data},
		Roots:     [][]byte{[]byte("not pem")},
		Now:       now,
	})
	if resp.Exit != 1 || resp.Result != nil || resp.Explanation.Status != sign.ExplainError || resp.Error == "" {
		t.Fatalf("壊れたルート証明書がエラーになりませんでした: %+v", resp)
	}

	// Content なし → エラー (exit 1)
	resp = Handle(Request{
		Signature: sig,
		Now:       now,
	})
	if resp.Exit != 1 || resp.Result != nil || resp.Explanation.Status != sign.ExplainError {
		t.Fatalf("Content なしがエラーになりませんでした: %+v", resp)
	}

	// 署名ファイルなし → エラー (exit 1)
	resp = Handle(Request{
		Content: &memContent{name: "doc.txt", data: data},
		Now:     now,
	})
	if resp.Exit != 1 || resp.Result != nil || resp.Explanation.Status != sign.ExplainError {
		t.Fatalf("署名ファイルなしがエラーになりませんでした: %+v", resp)
	}

	// Content 読み込みエラー → エラー (exit 1)
	resp = Handle(Request{
		Signature: sig,
		Content:   &memContent{name: "doc.txt", data: data, readErr: errors.New("disk error")},
		Now:       now,
	})
	if resp.Exit != 1 || resp.Result != nil || resp.Explanation.Status != sign.ExplainError {
		t.Fatalf("読み込みエラーの扱いが異なります: %+v", resp)
	}

	// 署名ファイルが無効でも ContentName が File.NameMatches に反映される
	tampered := makeSig(t, dummyIdentity(99), "doc.txt", data, now, nil)
	// fromId と別鍵の署名を混ぜて電子署名不一致を作る
	tampered = []byte(string(tampered))
	idx := 0
	for i := 0; i < len(tampered)-12; i++ {
		if string(tampered[i:i+12]) == `"signature":` {
			idx = i + 15
			break
		}
	}
	if tampered[idx] == 'A' {
		tampered[idx] = 'B'
	} else {
		tampered[idx] = 'A'
	}
	resp = Handle(Request{
		Signature: tampered,
		Content:   &memContent{name: "doc.txt", data: data},
		Now:       now,
	})
	if resp.Exit != 2 || resp.Result == nil || !resp.Result.File.NameMatches {
		t.Fatalf("無効署名時の File.NameMatches が反映されていません: %+v", resp)
	}
}
