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
	Revocations      [][]byte
	Signers          []byte // nil は一覧の指定なし。空の一覧は誰も認めない。
	SignerName       string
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
type verificationDelegation struct {
	Valid bool   `json:"valid"`
	Iat   string `json:"iat"`
	Exp   string `json:"exp"`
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

func File(path string, id didkey.Identity, comment *string, delegation map[string]any, now time.Time) ([]byte, error) {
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
	if delegation != nil {
		if err := VerifyDelegation(delegation, now, id.DID); err != nil {
			return nil, fmt.Errorf("委任が無効です: %w", err)
		}
		wire["delegation"] = DelegationFields(delegation)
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
		return nil, fmt.Errorf("%sは 1 MiB 以下にしてください", label)
	}
	f, opened, err := openRegularFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if opened.Size() > limit {
		return nil, fmt.Errorf("%sは 1 MiB 以下にしてください", label)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%sを読み込めません: %w", label, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%sは 1 MiB 以下にしてください", label)
	}
	return data, nil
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
	initialStatus := timestamp.StatusNone
	if opts.Timestamp != nil {
		initialStatus = timestamp.StatusUnverified
	}
	result := Result{
		Identity: ResultIdentity{By: []string{}},
		Time: ResultTime{
			Source:    "self-declared",
			Timestamp: ResultTimestamp{Status: initialStatus},
		},
		Notices:                []string{},
		Errors:                 []string{},
		RevocationNotices:      []ResultRevocationNotice{},
		timestampRootsProvided: opts.TSARoots != nil,
	}
	if opts.SignerName != "" && opts.Signers == nil {
		return result, errors.New("--name は --signers と併せて指定してください")
	}
	signers, err := parseSigners(opts.Signers)
	if err != nil {
		return result, err
	}
	var revocations []revocationDocument
	for i, data := range opts.Revocations {
		document, err := parseRevocation(data)
		if err != nil {
			return result, fmt.Errorf("失効文書 %d: %w", i+1, err)
		}
		revocations = append(revocations, document)
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	invalid := func(message string) (Result, error) {
		result.Errors = append(result.Errors, message)
		return result, nil
	}
	data, err := ReadSignature(sigPath)
	if err != nil {
		return result, err
	}
	var wire map[string]any
	if jsoninput.ValidateSignature(data) != nil || json.Unmarshal(data, &wire) != nil || wire == nil {
		return invalid("署名ファイルの JSON が不正です")
	}
	kind, _ := wire["type"].(string)
	if kind != signatureType || wire["v"] != float64(1) {
		return invalid("署名ファイルの形式またはバージョンが不正です")
	}
	leaf, ok := wire["fromId"].(string)
	if !ok {
		return invalid("署名者の DID が不正です")
	}
	if _, err := didkey.ToPublicKey(leaf); err != nil {
		return invalid("署名者の DID が不正です")
	}
	result.Signer = verificationSigner{ID: leaf, Leaf: leaf}
	if _, ok := wire["signature"].(string); !ok {
		return invalid("署名がありません")
	}
	file, ok := wire["file"].(map[string]any)
	if !ok {
		return invalid("ファイル情報が不正です")
	}
	size, ok := file["size"].(float64)
	if !ok || size < 0 || math.Trunc(size) != size {
		return invalid("ファイルサイズが不正です")
	}
	digest, ok := file["sha256"].(string)
	if !ok || len(digest) != 64 {
		return invalid("SHA-256 が不正です")
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return invalid("SHA-256 が不正です")
	}
	name, _ := file["name"].(string)
	result.File = verificationFile{Name: name, Size: size, SHA256: digest, NameMatches: name == filepath.Base(path)}
	signedAt, ok := wire["signedAt"].(string)
	if !ok {
		return invalid("署名日時が不正です")
	}
	signedTime, err := time.Parse(time.RFC3339Nano, signedAt)
	if err != nil {
		return invalid("署名日時が不正です")
	}
	result.SignedAt = signedAt
	result.Time.At = FormatTime(signedTime)
	if comment, ok := wire["comment"].(string); ok {
		result.Comment = &comment
	}
	if err := verifyWire(wire); err != nil {
		return invalid("電子署名が一致しません")
	}
	canonical, err := stablejson.Marshal(wire)
	if err != nil {
		return result, err
	}
	sigDigest := sha256.Sum256(canonical)
	result.Time.Timestamp.Digest = hex.EncodeToString(sigDigest[:])

	if path == "" {
		path, err = SignatureTarget(sigPath, name)
		if err != nil {
			return result, err
		}
		result.File.NameMatches = true
	}
	actualSize, actualDigest, err := hashFile(path)
	if err != nil {
		return result, err
	}
	if float64(actualSize) != size || !strings.EqualFold(actualDigest, digest) {
		return invalid("ファイルのサイズまたは SHA-256 が一致しません")
	}

	// 手順 5: 未来の signedAt は拒否(時刻証明の有無によらない)
	if signedTime.After(now.Add(timestamp.ClockSkew)) {
		return invalid("署名日時が現在時刻より 5 分を超えて未来です")
	}

	// 手順 6: 時刻証明の状態と判定時刻 t の決定
	judgeTime := signedTime
	switch {
	case opts.Timestamp == nil:
		result.Time.Timestamp.Status = timestamp.StatusNone
		result.Time.Source = "self-declared"
		result.Time.At = FormatTime(signedTime)
	case opts.TSARoots == nil:
		// 未確認のときはトークンを解析しない
		result.Time.Timestamp.Status = timestamp.StatusUnverified
		result.Time.Source = "self-declared"
		result.Time.At = FormatTime(signedTime)
	default:
		tsInfo, err := timestamp.Verify(opts.Timestamp, sigDigest, opts.TSARoots, now)
		if err != nil {
			result.Time.Timestamp.Status = timestamp.StatusUnverified
			return invalid(fmt.Sprintf("時刻証明の検証に失敗しました: %v", err))
		}
		result.Time.Timestamp.Status = timestamp.StatusVerified
		result.Time.Timestamp.GenTime = FormatTime(tsInfo.GenTime)
		if tsInfo.HasAccuracy {
			ms := tsInfo.Accuracy.Milliseconds()
			result.Time.Timestamp.AccuracyMs = &ms
		}
		result.Time.Timestamp.TSA = tsInfo.TSA
		result.Time.Source = "timestamp"
		judgeTime = tsInfo.GenTime
		result.Time.At = FormatTime(judgeTime)

		// 場合 C: signedAt が genTime + 5 分より後なら無効
		if signedTime.After(tsInfo.GenTime.Add(timestamp.ClockSkew)) {
			return invalid("署名日時が時刻証明の時刻より 5 分を超えて後です")
		}
		// 場合 D: signedAt が genTime より 1 時間以上前なら注意(無効にしない)
		if tsInfo.GenTime.Sub(signedTime) >= time.Hour {
			result.Notices = append(result.Notices, "署名日時が時刻証明の時刻より 1 時間以上前です(後から取得された時刻証明の可能性があります)")
		}
	}
	if opts.RequireTimestamp && result.Time.Timestamp.Status != timestamp.StatusVerified {
		return invalid("確認済みの時刻証明が必要です")
	}

	// 手順 7: 委任の検証は判定時刻 t を使う
	var delegationRoot string
	if delegation, exists := wire["delegation"]; exists {
		result.Delegation = &verificationDelegation{}
		if object, ok := delegation.(map[string]any); ok {
			delegationRoot, _ = object["root"].(string)
			result.Delegation.Iat, _ = object["iat"].(string)
			result.Delegation.Exp, _ = object["exp"].(string)
			if VerifyDelegation(delegation, judgeTime, leaf) == nil {
				result.Delegation.Valid = true
				result.Signer = verificationSigner{ID: delegationRoot, Root: delegationRoot, Leaf: leaf, Delegated: true}
			}
		}
	}
	// 手順 8: 委任が無効でも署名ファイルに記載された root の失効を適用する。
	applyRevocations(&result, revocations, delegationRoot, leaf, judgeTime)
	if result.Revocation != nil && !result.Revocation.BeforeRevocation {
		if result.Time.Timestamp.Status != timestamp.StatusVerified {
			return invalid("確認済みの時刻証明がなく、失効前の署名であることを確認できません")
		}
		return invalid("時刻証明の時刻が失効時刻以降です")
	}

	// 手順 9: --expect
	if opts.Expect != "" && opts.Expect != result.Signer.ID && opts.Expect != leaf {
		return invalid("期待する DID と署名者が一致しません")
	}

	// 手順 10: 一覧を判定時刻 t で照合する。
	if opts.Signers != nil {
		matched, periodChecked, reasons := matchSigner(signers, leaf, result.Signer.Root, kind, opts.SignerName, judgeTime)
		if periodChecked && result.Time.Source == "self-declared" {
			result.Notices = append(result.Notices, "署名者の一覧の有効期間は、署名者が自己申告した署名日時で判定しました")
		}
		if matched == nil {
			result.Errors = append(result.Errors, reasons...)
			return result, nil
		}
		result.Signer.Name = matched.name
		result.Signer.nameDID = matched.did
		result.Identity.By = append(result.Identity.By, "signers")
	}
	if opts.Expect != "" {
		result.Identity.By = append(result.Identity.By, "expect")
	}
	result.Identity.Checked = len(result.Identity.By) != 0
	result.Valid = true
	return result, nil
}

func PrintVerification(out io.Writer, result Result) error {
	var text strings.Builder
	if result.Valid {
		fmt.Fprintln(&text, "署名は有効です")
	} else {
		fmt.Fprintln(&text, "署名は無効です")
	}
	if result.Signer.Name != "" {
		fmt.Fprintf(&text, "署名者: %s (%s) ― 署名者の一覧で確認しました\n", result.Signer.Name, result.Signer.nameDID)
	} else if result.Signer.ID != "" {
		fmt.Fprintf(&text, "署名者: %s\n", result.Signer.ID)
	}
	if result.Signer.Delegated {
		fmt.Fprintf(&text, "leaf: %s\n委任の root: %s\n委任期間: %s ～ %s\n", result.Signer.Leaf, result.Signer.Root, result.Delegation.Iat, result.Delegation.Exp)
	} else if result.Delegation != nil {
		fmt.Fprintln(&text, "注意: 委任は無効です(署名者は leaf 鍵として扱います)")
	}
	if result.SignedAt != "" {
		fmt.Fprintf(&text, "署名日時: %s\n", result.SignedAt)
	}
	switch result.Time.Timestamp.Status {
	case timestamp.StatusVerified:
		fmt.Fprintf(&text, "時刻証明: 確認済み %s(TSA: %s)\n", result.Time.Timestamp.GenTime, result.Time.Timestamp.TSA)
	case timestamp.StatusUnverified:
		if result.timestampRootsProvided {
			fmt.Fprintln(&text, "時刻証明: 未確認")
		} else {
			fmt.Fprintln(&text, "時刻証明: 未確認(信頼するルート証明書が指定されていないため確認していません)")
			fmt.Fprintln(&text, "確認するには --tsa-roots か環境変数 TC_SIGN_TSA_ROOTS にルート証明書の PEM ファイルを指定してください")
		}
	case timestamp.StatusNone:
		if result.SignedAt != "" {
			fmt.Fprintln(&text, "時刻証明: なし(署名日時は署名者の自己申告です)")
		}
	}
	if result.Comment != nil {
		fmt.Fprintf(&text, "コメント: %s\n", *result.Comment)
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
		fmt.Fprintf(&text, "注意: %s\n", notice)
	}
	if result.Valid && !result.Identity.Checked {
		fmt.Fprintln(&text, "注意: 署名とファイルは一致していますが、署名者が誰かは確認していません(--signers か --expect で確認できます)")
	}
	for _, message := range result.Errors {
		fmt.Fprintf(&text, "エラー: %s\n", message)
	}
	_, err := io.WriteString(out, text.String())
	return err
}
