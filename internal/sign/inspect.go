package sign

import (
	"encoding/json"
	"errors"
	"io"
	"time"
)

var errInspectOnly = errors.New("対象ファイルを読まずに署名ファイルだけを確認します")

// InspectDelegation は署名ファイルに添付された委任の内容です。
type InspectDelegation struct {
	Root string `json:"root"`
	Iat  string `json:"iat"`
	Exp  string `json:"exp"`
	// ValidAtSignedAt は、署名者が申告した署名日時の時点で委任が正しく有効かどうかです。
	ValidAtSignedAt bool `json:"validAtSignedAt"`
}

// Inspection は対象ファイルを読まずに署名ファイルから読み取った情報です。
type Inspection struct {
	// Intact は、署名ファイルの形式が正しく、電子署名が署名ファイルの内容と一致することを表します。
	// 対象ファイルとの一致、時刻証明、失効、署名者の本人確認は含みません。
	Intact     bool               `json:"intact"`
	Signer     string             `json:"signer"`
	SignedAt   string             `json:"signedAt,omitempty"`
	Comment    *string            `json:"comment,omitempty"`
	File       *InspectFile       `json:"file,omitempty"`
	Delegation *InspectDelegation `json:"delegation,omitempty"`
	// TimestampDigest は時刻証明の対象(署名ファイル全体の正規化 JSON の SHA-256)です。
	TimestampDigest string   `json:"timestampDigest,omitempty"`
	Errors          []string `json:"errors"`
}

// InspectFile は署名の対象として記録されたファイルの情報です。
type InspectFile struct {
	Name   string  `json:"name"`
	Size   float64 `json:"size"`
	SHA256 string  `json:"sha256"`
}

// Inspect は署名ファイルの中身を、対象ファイルを読まずに確認します。
func Inspect(data []byte) (Inspection, error) {
	result, err := verify(Input{Content: func(string) (io.ReadCloser, string, error) {
		return nil, "", errInspectOnly
	}}, func() ([]byte, error) {
		if len(data) > MaxSignatureSize {
			return nil, errors.New("署名ファイルは 1 MiB 以下にしてください")
		}
		return data, nil
	}, "")
	inspection := Inspection{Signer: result.Signer.Leaf, SignedAt: result.SignedAt, Comment: result.Comment, Errors: result.Errors}
	if inspection.Errors == nil {
		inspection.Errors = []string{}
	}
	if result.File.SHA256 != "" {
		inspection.File = &InspectFile{Name: result.File.Name, Size: result.File.Size, SHA256: result.File.SHA256}
	}
	switch {
	case errors.Is(err, errInspectOnly):
		inspection.Intact = true
		inspection.TimestampDigest = result.Time.Timestamp.Digest
	case err != nil:
		return inspection, err
	}
	if !inspection.Intact {
		return inspection, nil
	}
	var wire map[string]any
	if err := json.Unmarshal(data, &wire); err != nil {
		return inspection, err
	}
	if delegation, ok := wire["delegation"].(map[string]any); ok {
		d := &InspectDelegation{}
		d.Root, _ = delegation["root"].(string)
		d.Iat, _ = delegation["iat"].(string)
		d.Exp, _ = delegation["exp"].(string)
		if signedTime, err := time.Parse(time.RFC3339Nano, inspection.SignedAt); err == nil {
			d.ValidAtSignedAt = VerifyDelegation(delegation, signedTime, inspection.Signer) == nil
		}
		inspection.Delegation = d
	} else if _, exists := wire["delegation"]; exists {
		inspection.Delegation = &InspectDelegation{}
	}
	return inspection, nil
}

// HashFile は通常のファイルの大きさと SHA-256(小文字 16 進)を返します。
func HashFile(path string) (int64, string, error) { return hashFile(path) }
