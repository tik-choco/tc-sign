package sign

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/jsoninput"
	"github.com/tik-choco/tc-sign/internal/stablejson"
	"github.com/tik-choco/tc-sign/internal/timestamp"
	"github.com/tik-choco/tc-sign/internal/visible"
)

const MaxSignatureSize = 1 << 20
const signatureType = "tc-sign:signature"

// VerifyOptions は署名検証のオプションを保持します。
type VerifyOptions struct {
	Expect           string
	Now              time.Time
	Timestamp        []byte
	TSARoots         *x509.CertPool
	RequireTimestamp bool
	// DirectOnly が true なら、委任を添付した署名を(委任が有効でも無効でも)認めません。
	DirectOnly bool
	// AllowLegacyDelegation が true なら、用途の無い旧形式の委任(DelegationV1)を読みます。
	// 過去に署名したファイルを確かめるための指定で、結果には必ず旧形式であることを示します。
	AllowLegacyDelegation bool
	// States は検証者が持つ状態記録(mist-state)です。RequireState は、Grant の発行者の記録(検証の前 24 時間以内のもの)を必須にします。
	States       [][]byte
	RequireState bool
	// Verifier は検証者自身の DID です。使える相手を限った Grant を確かめるときに使います。
	Verifier    string
	Revocations [][]byte
	Signers     []byte // nil は一覧の指定なし。空の一覧は誰も認めない。
	SignerName  string
}

// 署名文書は公開情報だけを保持する。
type Result struct {
	Valid             bool                     `json:"valid"`
	Signer            verificationSigner       `json:"signer"`
	Identity          ResultIdentity           `json:"identity"`
	SignedAt          string                   `json:"signedAt"`
	Time              ResultTime               `json:"time"`
	Comment           *string                  `json:"comment,omitempty"`
	File              verificationFile         `json:"file"`
	Grant             *ResultGrant             `json:"grant,omitempty"`
	Delegation        *verificationDelegation  `json:"delegation,omitempty"`
	Notices           []string                 `json:"notices"`
	Errors            []string                 `json:"errors"`
	Revocation        *ResultRevocation        `json:"revocation,omitempty"`
	RevocationNotices []ResultRevocationNotice `json:"revocationNotices"`

	timestampRootsProvided bool
}
type ResultIdentity struct {
	Checked bool     `json:"checked"`
	By      []string `json:"by"`
}
type ResultTime struct {
	Source    string          `json:"source"`
	At        string          `json:"at"`
	Timestamp ResultTimestamp `json:"timestamp"`
}
type ResultTimestamp struct {
	Status     string `json:"status"`
	GenTime    string `json:"genTime,omitempty"`
	AccuracyMs *int64 `json:"accuracyMs,omitempty"`
	TSA        string `json:"tsa,omitempty"`
	Digest     string `json:"digest"`
}
type verificationSigner struct {
	ID        string `json:"id"`
	Leaf      string `json:"leaf"`
	Root      string `json:"root,omitempty"`
	Delegated bool   `json:"delegated"`
	Name      string `json:"name,omitempty"`

	nameDID string
}
type verificationFile struct {
	Name        string  `json:"name"`
	Size        float64 `json:"size"`
	SHA256      string  `json:"sha256"`
	NameMatches bool    `json:"nameMatches"`
}

// ResultGrant は添付された Grant の判定です。Reason は認めなかった理由のコードです。
// Issuer・Use・NotBefore・Expires は、Grant の形が正しいときだけ入ります。
type ResultGrant struct {
	Valid     bool   `json:"valid"`
	Reason    string `json:"reason,omitempty"`
	Issuer    string `json:"iss,omitempty"`
	Use       string `json:"use,omitempty"`
	NotBefore string `json:"nbf,omitempty"`
	Expires   string `json:"exp,omitempty"`
}

// verificationDelegation は旧形式の委任(DelegationV1)の判定です。Legacy は常に true です。
type verificationDelegation struct {
	Legacy bool   `json:"legacy"`
	Valid  bool   `json:"valid"`
	Iat    string `json:"iat"`
	Exp    string `json:"exp"`
}

func regularFile(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("ファイルを確認できません: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("通常ファイルを指定してください")
	}
	return info, nil
}

// 判定した通常ファイルと、開いた実体の一致を確認する。
func openRegularFile(path string) (*os.File, os.FileInfo, error) {
	expected, err := regularFile(path)
	if err != nil {
		return nil, nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("ファイルを開けません: %w", err)
	}
	actual, err := f.Stat()
	if err != nil || !actual.Mode().IsRegular() || !os.SameFile(expected, actual) {
		f.Close()
		return nil, nil, errors.New("判定した通常ファイルと読み込み対象が一致しません")
	}
	return f, actual, nil
}

func hashFile(path string) (int64, string, error) {
	f, _, err := openRegularFile(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return 0, "", fmt.Errorf("ファイルを読み込めません: %w", err)
	}
	return size, hex.EncodeToString(h.Sum(nil)), nil
}

func PrettySignature(value any) ([]byte, error) {
	raw, err := stablejson.Marshal(value)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := json.Indent(&out, raw, "", "  "); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}

func File(path string, id didkey.Identity, comment *string, signingGrant map[string]any, now time.Time) ([]byte, error) {
	size, digest, err := hashFile(path)
	if err != nil {
		return nil, err
	}
	wire := map[string]any{
		"type": signatureType, "v": float64(1), "fromId": id.DID,
		"file":     map[string]any{"name": filepath.Base(path), "size": float64(size), "sha256": digest},
		"signedAt": FormatTime(now),
	}
	if comment != nil {
		wire["comment"] = *comment
	}
	if signingGrant != nil {
		raw, err := stablejson.Marshal(signingGrant)
		if err != nil {
			return nil, err
		}
		if err := CheckGrant(raw, id.DID, now); err != nil {
			return nil, err
		}
		wire["grant"] = signingGrant
	}
	if err := Wire(wire, id.PrivateKey); err != nil {
		return nil, err
	}
	data, err := PrettySignature(wire)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxSignatureSize {
		return nil, errors.New("署名ファイルは 1 MiB 以下にしてください")
	}
	if err := jsoninput.ValidateSignature(data); err != nil {
		return nil, err
	}
	return data, nil
}

func ReadSignature(path string) ([]byte, error) {
	return readSignedDocument(path, "署名ファイル", MaxSignatureSize)
}

func readSignedDocument(path, label string, limit int64) ([]byte, error) {
	info, err := regularFile(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("%sは %s 以下にしてください", label, sizeLabel(limit))
	}
	f, opened, err := openRegularFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if opened.Size() > limit {
		return nil, fmt.Errorf("%sは %s 以下にしてください", label, sizeLabel(limit))
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%sを読み込めません: %w", label, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%sは %s 以下にしてください", label, sizeLabel(limit))
	}
	return data, nil
}

func sizeLabel(limit int64) string {
	if limit%(1<<20) == 0 {
		return fmt.Sprintf("%d MiB", limit>>20)
	}
	return fmt.Sprintf("%d KiB", limit>>10)
}

func DetectSignature(path string) (bool, error) {
	info, err := regularFile(path)
	if err != nil {
		return false, err
	}
	if strings.EqualFold(filepath.Ext(path), ".tcsig") {
		return true, nil
	}
	if info.Size() > MaxSignatureSize {
		return false, nil
	}
	data, err := ReadSignature(path)
	if err != nil {
		return false, err
	}
	var value map[string]json.RawMessage
	if jsoninput.ValidateCharacters(data) != nil || json.Unmarshal(data, &value) != nil {
		return false, nil
	}
	var kind string
	if json.Unmarshal(value["type"], &kind) != nil {
		return false, nil
	}
	return kind == signatureType, nil
}

func SignatureTarget(path, name string) (string, error) {
	if !filepath.IsLocal(name) || name == "." || strings.ContainsAny(name, `/\:`) || strings.ContainsRune(name, 0) {
		return "", errors.New("署名ファイルの対象名が不正です")
	}
	return filepath.Join(filepath.Dir(path), name), nil
}

// TimestampDigest は署名ファイルを §2 の規則で検査し、signature を含む全体を安定文字列化した UTF-8 の SHA-256 を返します。
func TimestampDigest(sigData []byte) ([32]byte, error) {
	if len(sigData) > MaxSignatureSize {
		return [32]byte{}, errors.New("署名ファイルは 1 MiB 以下にしてください")
	}
	var wire map[string]any
	if jsoninput.ValidateSignature(sigData) != nil || json.Unmarshal(sigData, &wire) != nil || wire == nil {
		return [32]byte{}, errors.New("署名ファイルの JSON が不正です")
	}
	if wire["type"] != signatureType || wire["v"] != float64(1) {
		return [32]byte{}, errors.New("署名ファイルの形式またはバージョンが不正です")
	}
	leaf, ok := wire["fromId"].(string)
	if !ok {
		return [32]byte{}, errors.New("署名者の DID が不正です")
	}
	if _, err := didkey.ToPublicKey(leaf); err != nil {
		return [32]byte{}, errors.New("署名者の DID が不正です")
	}
	if _, ok := wire["signature"].(string); !ok {
		return [32]byte{}, errors.New("署名がありません")
	}
	file, ok := wire["file"].(map[string]any)
	if !ok {
		return [32]byte{}, errors.New("ファイル情報が不正です")
	}
	size, ok := file["size"].(float64)
	if !ok || size < 0 || math.Trunc(size) != size {
		return [32]byte{}, errors.New("ファイルサイズが不正です")
	}
	digest, ok := file["sha256"].(string)
	if !ok || len(digest) != 64 {
		return [32]byte{}, errors.New("SHA-256 が不正です")
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return [32]byte{}, errors.New("SHA-256 が不正です")
	}
	signedAt, ok := wire["signedAt"].(string)
	if !ok {
		return [32]byte{}, errors.New("署名日時が不正です")
	}
	if _, err := time.Parse(time.RFC3339Nano, signedAt); err != nil {
		return [32]byte{}, errors.New("署名日時が不正です")
	}
	if err := verifyWire(wire); err != nil {
		return [32]byte{}, errors.New("電子署名が一致しません")
	}
	canonical, err := stablejson.Marshal(wire)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(canonical), nil
}

func VerifyFile(path, sigPath string, opts VerifyOptions) (Result, error) {
	// 署名ファイルが無効でも、指定済みの対象名は結果に反映する。
	initialName := filepath.Base(path)
	open := func(recordedName string) (io.ReadCloser, string, error) {
		target, actualName := path, initialName
		if target == "" {
			var err error
			target, err = SignatureTarget(sigPath, recordedName)
			if err != nil {
				return nil, "", err
			}
			actualName = recordedName
		}
		f, _, err := openRegularFile(target)
		return f, actualName, err
	}
	return verify(Input{Content: open, Options: opts}, func() ([]byte, error) {
		return ReadSignature(sigPath)
	}, initialName)
}

func PrintVerification(out io.Writer, result Result) error {
	var text strings.Builder
	if result.Valid {
		fmt.Fprintln(&text, "署名は有効です")
	} else {
		fmt.Fprintln(&text, "署名は無効です")
	}
	if result.Signer.Name != "" {
		fmt.Fprintf(&text, "署名者: %s (%s) ― 署名者の一覧で確認しました\n", visible.Text(result.Signer.Name), result.Signer.nameDID)
	} else if result.Signer.ID != "" {
		fmt.Fprintf(&text, "署名者: %s\n", result.Signer.ID)
	}
	if result.Signer.Delegated {
		fmt.Fprintf(&text, "署名した鍵: %s\n", result.Signer.Leaf)
		if g := result.Grant; g != nil {
			fmt.Fprintf(&text, "Grant: %s が %s の用途で発行(%s ～ %s)\n", g.Issuer, g.Use, g.NotBefore, g.Expires)
		} else {
			fmt.Fprintf(&text, "旧形式の委任: %s が発行、用途の指定なし(%s ～ %s)\n", visible.Text(result.Signer.Root), visible.Text(result.Delegation.Iat), visible.Text(result.Delegation.Exp))
		}
	} else if result.Delegation != nil && result.Valid {
		fmt.Fprintln(&text, "注意: 旧形式の委任は無効です(署名者は、署名した鍵として扱います)")
	}
	if result.SignedAt != "" {
		fmt.Fprintf(&text, "署名日時: %s\n", result.SignedAt)
	}
	switch result.Time.Timestamp.Status {
	case timestamp.StatusVerified:
		fmt.Fprintf(&text, "時刻証明: 確認済み %s(TSA: %s)\n", result.Time.Timestamp.GenTime, visible.Text(result.Time.Timestamp.TSA))
	case timestamp.StatusUnverified:
		if result.timestampRootsProvided {
			fmt.Fprintln(&text, "時刻証明: 未確認")
		} else {
			fmt.Fprintln(&text, "時刻証明: 未確認(信頼するルート証明書が指定されていないため確認していません)")
			fmt.Fprintln(&text, "確認するには --tsa-roots か環境変数 MISTSIGN_TSA_ROOTS にルート証明書の PEM ファイルを指定してください")
		}
	case timestamp.StatusNone:
		if result.SignedAt != "" {
			fmt.Fprintln(&text, "時刻証明: なし(署名日時は署名者の自己申告です)")
		}
	}
	if result.Comment != nil {
		fmt.Fprintf(&text, "コメント: %s\n", visible.Text(*result.Comment))
	}
	if revocation := result.Revocation; revocation != nil {
		fmt.Fprintf(&text, "失効: root %s により %s に失効", revocation.Issuer, revocation.RevokedAt)
		if revocation.BeforeRevocation {
			fmt.Fprint(&text, "(時刻証明で失効前と確認できたため有効)")
		}
		fmt.Fprintln(&text)
	}
	for _, notice := range result.RevocationNotices {
		fmt.Fprintf(&text, "注意: この鍵は root %s から %s 以降の失効が申告されています\n", notice.Issuer, notice.RevokedAt)
	}
	if result.File.Name != "" && !result.File.NameMatches {
		fmt.Fprintf(&text, "注意: 署名時のファイル名 %q と異なります\n", result.File.Name)
	}
	for _, notice := range result.Notices {
		fmt.Fprintf(&text, "注意: %s\n", visible.Text(notice))
	}
	if result.Valid && !result.Identity.Checked {
		fmt.Fprintln(&text, "注意: 署名とファイルは一致していますが、署名者が誰かは確認していません(--signers か --expect で確認できます)")
	}
	for _, message := range result.Errors {
		fmt.Fprintf(&text, "エラー: %s\n", visible.Text(message))
	}
	_, err := io.WriteString(out, text.String())
	return err
}
