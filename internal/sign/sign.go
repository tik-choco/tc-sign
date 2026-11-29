package sign

import (
	"bytes"
	"crypto/sha256"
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
)

const MaxSignatureSize = 1 << 20

// 署名文書は公開情報だけを保持する。
type Result struct {
	Valid      bool                    `json:"valid"`
	Signer     verificationSigner      `json:"signer"`
	SignedAt   string                  `json:"signedAt"`
	Comment    *string                 `json:"comment,omitempty"`
	File       verificationFile        `json:"file"`
	Delegation *verificationDelegation `json:"delegation,omitempty"`
	Errors     []string                `json:"errors"`
}
type verificationSigner struct {
	ID        string `json:"id"`
	Leaf      string `json:"leaf"`
	Root      string `json:"root,omitempty"`
	Delegated bool   `json:"delegated"`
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
		"type": "tc-sign:signature", "v": float64(1), "fromId": id.DID,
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
	info, err := regularFile(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > MaxSignatureSize {
		return nil, errors.New("署名ファイルは 1 MiB 以下にしてください")
	}
	f, opened, err := openRegularFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if opened.Size() > MaxSignatureSize {
		return nil, errors.New("署名ファイルは 1 MiB 以下にしてください")
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxSignatureSize+1))
	if err != nil {
		return nil, fmt.Errorf("署名ファイルを読み込めません: %w", err)
	}
	if len(data) > MaxSignatureSize {
		return nil, errors.New("署名ファイルは 1 MiB 以下にしてください")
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
	return kind == "tc-sign:signature", nil
}

func SignatureTarget(path, name string) (string, error) {
	if !filepath.IsLocal(name) || name == "." || strings.ContainsAny(name, `/\:`) || strings.ContainsRune(name, 0) {
		return "", errors.New("署名ファイルの対象名が不正です")
	}
	return filepath.Join(filepath.Dir(path), name), nil
}

func VerifyFile(path, sigPath, expect string) (Result, error) {
	result := Result{Errors: []string{}}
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
	if wire["type"] != "tc-sign:signature" || wire["v"] != float64(1) {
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
	if comment, ok := wire["comment"].(string); ok {
		result.Comment = &comment
	}
	if err := verifyWire(wire); err != nil {
		return invalid("電子署名が一致しません")
	}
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
	if delegation, exists := wire["delegation"]; exists {
		result.Delegation = &verificationDelegation{}
		if object, ok := delegation.(map[string]any); ok {
			result.Delegation.Iat, _ = object["iat"].(string)
			result.Delegation.Exp, _ = object["exp"].(string)
			if VerifyDelegation(delegation, signedTime, leaf) == nil {
				root, _ := object["root"].(string)
				result.Delegation.Valid = true
				result.Signer = verificationSigner{ID: root, Root: root, Leaf: leaf, Delegated: true}
			}
		}
	}
	if expect != "" && expect != result.Signer.ID && expect != leaf {
		return invalid("期待する DID と署名者が一致しません")
	}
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
	if result.Signer.ID != "" {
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
	if result.Comment != nil {
		fmt.Fprintf(&text, "コメント: %s\n", *result.Comment)
	}
	if result.File.Name != "" && !result.File.NameMatches {
		fmt.Fprintf(&text, "注意: 署名時のファイル名 %q と異なります\n", result.File.Name)
	}
	for _, message := range result.Errors {
		fmt.Fprintf(&text, "エラー: %s\n", message)
	}
	_, err := io.WriteString(out, text.String())
	return err
}
