package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/grant/granttest"
	"github.com/tik-choco/tc-sign/internal/sign"
	"github.com/tik-choco/tc-sign/internal/timestamp/timestamptest"
)

type fixtureMeta struct {
	LeafDID      string `json:"leafDid"`
	RootDID      string `json:"rootDid"`
	OtherDID     string `json:"otherDid"`
	SignerName   string `json:"signerName"`
	LongFilename string `json:"longFilename"`
	LargeMB      int    `json:"largeMB"`
}

func main() {
	outDir := filepath.Join("web", "e2e", ".fixtures")
	if len(os.Args) > 1 && os.Args[1] != "" {
		outDir = os.Args[1]
	}
	if err := generate(outDir); err != nil {
		fmt.Fprintf(os.Stderr, "エラー: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("生成完了:", outDir)
}

func generate(outDir string) error {
	if err := os.RemoveAll(outDir); err != nil {
		return err
	}
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return err
	}

	largeMB := 32
	if env := os.Getenv("MISTSIGN_E2E_LARGE_MB"); env != "" {
		n, err := strconv.Atoi(env)
		if err != nil || n < 1 || n > 1024 {
			return fmt.Errorf("MISTSIGN_E2E_LARGE_MB は 1〜1024 の整数にしてください: %q", env)
		}
		largeMB = n
	}

	// ブラウザの現在時刻に対して常に過去になるよう、現在より 10 分前を基準にする。
	now := time.Now().UTC().Truncate(time.Second)
	signedAt := now.Add(-10 * time.Minute)
	genTime := now.Add(-9 * time.Minute)
	revokedAt := now.Add(-5 * time.Minute)

	root := dummyIdentity(0x41)
	leaf := dummyIdentity(0x42)
	other := dummyIdentity(0x43)

	// 1. 通常ファイルと直接署名
	reportBytes := []byte("納品物サンプル\n2026年11月分\n")
	if err := os.WriteFile(filepath.Join(outDir, "report.txt"), reportBytes, 0644); err != nil {
		return err
	}
	reportComment := "E2E テスト用署名"
	reportSig, err := signBytes(leaf, "report.txt", reportBytes, signedAt, &reportComment, nil)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "report.txt.tcsig"), reportSig, 0644); err != nil {
		return err
	}

	// 2. 改ざんファイル
	tamperedBytes := []byte("納品物サンプル\n2026年12月分\n")
	if err := os.WriteFile(filepath.Join(outDir, "report-tampered.txt"), tamperedBytes, 0644); err != nil {
		return err
	}

	// 3. Grant 付き署名 + 時刻証明 + ルート証明書 + 失効文書 + 署名者の一覧
	signingGrant := granttest.Grant(root.PrivateKey, leaf.DID, "file-sign", now.Add(-24*time.Hour), now.Add(-24*time.Hour).Add(14*24*time.Hour))
	delegatedBytes := []byte("委任付き納品書\n担当者エージェント発行\n")
	if err := os.WriteFile(filepath.Join(outDir, "delegated.txt"), delegatedBytes, 0644); err != nil {
		return err
	}
	delegatedSig, err := signBytes(leaf, "delegated.txt", delegatedBytes, signedAt, nil, signingGrant)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "delegated.txt.tcsig"), delegatedSig, 0644); err != nil {
		return err
	}

	tsa, err := timestamptest.NewTSA(timestamptest.TSAOptions{
		KeyType:     timestamptest.KeyECDSAP256,
		SubjectCN:   "E2E Test TSA",
		CANotBefore: now.Add(-365 * 24 * time.Hour),
		CANotAfter:  now.Add(365 * 24 * time.Hour),
		NotBefore:   now.Add(-30 * 24 * time.Hour),
		NotAfter:    now.Add(30 * 24 * time.Hour),
	})
	if err != nil {
		return err
	}
	imprint, err := sign.TimestampDigest(delegatedSig)
	if err != nil {
		return err
	}
	tst, err := tsa.Issue(imprint, timestamptest.IssueOptions{GenTime: genTime})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "delegated.txt.tcsig.tst"), tst, 0644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "tsa-root.pem"), tsa.RootPEM, 0644); err != nil {
		return err
	}

	reason := "鍵のローテーション"
	revocation, err := sign.IssueRevocation(root.PrivateKey, leaf.DID, revokedAt, &reason, nil, now)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "revocation.json"), revocation, 0644); err != nil {
		return err
	}

	signerName := "山田デザイン事務所"
	signersContent := fmt.Sprintf("%s root %s\n", signerName, root.DID)
	if err := os.WriteFile(filepath.Join(outDir, "allowed-signers.txt"), []byte(signersContent), 0644); err != nil {
		return err
	}

	// 夏時間の開始をまたぐ Grant の期間と、その期間内の過去の署名日時。
	dstStart := time.Date(2026, time.March, 1, 12, 0, 0, 0, time.UTC)
	dstSignedAt := time.Date(2026, time.March, 10, 15, 0, 0, 0, time.UTC)
	dstGrant := granttest.Grant(root.PrivateKey, leaf.DID, "file-sign", dstStart, dstStart.Add(14*24*time.Hour))
	dstBytes := []byte("夏時間をまたぐ Grant のテスト\n")
	if err := os.WriteFile(filepath.Join(outDir, "delegated-dst.txt"), dstBytes, 0644); err != nil {
		return err
	}
	dstSig, err := signBytes(leaf, "delegated-dst.txt", dstBytes, dstSignedAt, nil, dstGrant)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "delegated-dst.txt.tcsig"), dstSig, 0644); err != nil {
		return err
	}

	// 4. 壊れた署名ファイル
	if err := os.WriteFile(filepath.Join(outDir, "broken.tcsig"), []byte("{invalid json"), 0644); err != nil {
		return err
	}

	// 5. 長いファイル名(狭い画面・iPhone 表示テスト用)
	longFilename := "とても長い納品物ファイル名_2026年11月分_最終確認版_0123456789abcdefghijklmnopqrstuvwxyz_ABCDEFGHIJKLMNOPQRSTUVWXYZ.txt"
	longBytes := []byte("長いファイル名のテスト\n")
	if err := os.WriteFile(filepath.Join(outDir, longFilename), longBytes, 0644); err != nil {
		return err
	}
	longSig, err := signBytes(leaf, longFilename, longBytes, signedAt, nil, nil)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, longFilename+".tcsig"), longSig, 0644); err != nil {
		return err
	}

	// 6. 大きなファイル(largeMB MiB)をチャンク書き出ししつつ SHA-256 を計算
	largePath := filepath.Join(outDir, "large.bin")
	largeSize, largeDigest, err := writeLargeFile(largePath, largeMB)
	if err != nil {
		return err
	}
	largeSig, err := signDigest(leaf, "large.bin", largeSize, largeDigest, signedAt, nil, nil)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "large.bin.tcsig"), largeSig, 0644); err != nil {
		return err
	}

	meta := fixtureMeta{
		LeafDID:      leaf.DID,
		RootDID:      root.DID,
		OtherDID:     other.DID,
		SignerName:   signerName,
		LongFilename: longFilename,
		LargeMB:      largeMB,
	}
	metaJSON, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(outDir, "meta.json"), append(metaJSON, '\n'), 0644)
}

func writeLargeFile(path string, sizeMB int) (int64, string, error) {
	f, err := os.Create(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()

	chunk := make([]byte, 1<<20)
	for i := range chunk {
		chunk[i] = byte((i*17 + 13) & 0xff)
	}
	h := sha256.New()
	var total int64
	for i := range sizeMB {
		chunk[0] = byte(i & 0xff)
		n, err := f.Write(chunk)
		if err != nil {
			return 0, "", err
		}
		h.Write(chunk[:n])
		total += int64(n)
	}
	return total, hex.EncodeToString(h.Sum(nil)), nil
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

func signBytes(id didkey.Identity, name string, data []byte, signedAt time.Time, comment *string, signingGrant map[string]any) ([]byte, error) {
	sum := sha256.Sum256(data)
	return signDigest(id, name, int64(len(data)), hex.EncodeToString(sum[:]), signedAt, comment, signingGrant)
}

func signDigest(id didkey.Identity, name string, size int64, digest string, signedAt time.Time, comment *string, signingGrant map[string]any) ([]byte, error) {
	wire := map[string]any{
		"type":     "tc-sign:signature",
		"v":        float64(1),
		"fromId":   id.DID,
		"file":     map[string]any{"name": name, "size": float64(size), "sha256": digest},
		"signedAt": sign.FormatTime(signedAt),
	}
	if comment != nil {
		wire["comment"] = *comment
	}
	if signingGrant != nil {
		wire["grant"] = signingGrant
	}
	if err := sign.Wire(wire, id.PrivateKey); err != nil {
		return nil, err
	}
	return sign.PrettySignature(wire)
}
