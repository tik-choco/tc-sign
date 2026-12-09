package sign

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/jsoninput"
	"github.com/tik-choco/tc-sign/internal/timestamp"
)

const revocationType = "tc-sign:revocation"
const maxRevocationSize = 1 << 20

type ResultRevocationNotice struct {
	Issuer    string  `json:"issuer"`
	RevokedAt string  `json:"revokedAt"`
	Reason    *string `json:"reason,omitempty"`
}

type ResultRevocation struct {
	Issuer           string  `json:"issuer"`
	RevokedAt        string  `json:"revokedAt"`
	Reason           *string `json:"reason,omitempty"`
	BeforeRevocation bool    `json:"beforeRevocation"`
}

type revokedKey struct {
	leaf   string
	at     time.Time
	reason *string
	wire   map[string]any
}

type revocationDocument struct {
	issuer   string
	issuedAt string
	revoked  []revokedKey
}

// ReadRevocation は失効文書を 1 MiB まで読み込みます。
func ReadRevocation(path string) ([]byte, error) {
	return readSignedDocument(path, "失効文書", maxRevocationSize)
}

func revocationTime(value any) (time.Time, error) {
	text, _ := value.(string)
	parsed, err := time.Parse(time.RFC3339, text)
	if err != nil || FormatTime(parsed) != text {
		return time.Time{}, errors.New("時刻は RFC 3339 のミリ秒・Z 形式で指定してください")
	}
	return parsed, nil
}

func revocationEntries(wire map[string]any, issuer string) ([]revokedKey, error) {
	issuedAt, err := revocationTime(wire["issuedAt"])
	if err != nil {
		return nil, fmt.Errorf("issuedAt: %w", err)
	}
	items, ok := wire["revoked"].([]any)
	if !ok || len(items) < 1 || len(items) > 10000 {
		return nil, errors.New("revoked は 1〜10000 件の配列にしてください")
	}
	entries := make([]revokedKey, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		fields, ok := item.(map[string]any)
		if !ok {
			return nil, errors.New("revoked の項目はオブジェクトにしてください")
		}
		leaf, _ := fields["leaf"].(string)
		if _, err := didkey.ToPublicKey(leaf); err != nil {
			return nil, fmt.Errorf("leaf: %w", err)
		}
		if leaf == issuer || seen[leaf] {
			return nil, errors.New("leaf は fromId と異なり、重複しない DID にしてください")
		}
		seen[leaf] = true
		at, err := revocationTime(fields["revokedAt"])
		if err != nil {
			return nil, fmt.Errorf("revokedAt: %w", err)
		}
		if at.After(issuedAt.Add(5 * time.Minute)) {
			return nil, errors.New("revokedAt は issuedAt より 5 分を超えて未来にできません")
		}
		entry := revokedKey{leaf: leaf, at: at, wire: fields}
		if value, exists := fields["reason"]; exists {
			reason, ok := value.(string)
			if !ok || !utf8.ValidString(reason) || utf8.RuneCountInString(reason) > 1000 {
				return nil, errors.New("reason は 1000 文字以下の UTF-8 文字列にしてください")
			}
			entry.reason = &reason
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func parseRevocation(data []byte) (revocationDocument, error) {
	if len(data) > maxRevocationSize {
		return revocationDocument{}, errors.New("失効文書は 1 MiB 以下にしてください")
	}
	var wire map[string]any
	if jsoninput.ValidateSignature(data) != nil || json.Unmarshal(data, &wire) != nil || wire == nil {
		return revocationDocument{}, errors.New("失効文書の JSON が不正です")
	}
	if wire["type"] != revocationType || wire["v"] != float64(1) {
		return revocationDocument{}, errors.New("失効文書の形式またはバージョンが不正です")
	}
	if err := verifyWire(wire); err != nil {
		return revocationDocument{}, fmt.Errorf("失効文書の署名を検証できません: %w", err)
	}
	issuer := wire["fromId"].(string)
	entries, err := revocationEntries(wire, issuer)
	if err != nil {
		return revocationDocument{}, err
	}
	issuedAt, _ := wire["issuedAt"].(string)
	return revocationDocument{issuer: issuer, issuedAt: issuedAt, revoked: entries}, nil
}

// VerifyRevocation は単体の失効文書の形式と署名を検証します。
func VerifyRevocation(data []byte) error {
	_, err := parseRevocation(data)
	return err
}

// IssueRevocation は root の鍵で失効文書を発行します。
func IssueRevocation(key ed25519.PrivateKey, leaf string, at time.Time, reason *string, previous []byte, now time.Time) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("署名鍵の長さが正しくありません")
	}
	if at.After(now.Add(5 * time.Minute)) {
		return nil, errors.New("revokedAt は issuedAt より 5 分を超えて未来にできません")
	}
	issuer := didkey.FromPublicKey(key.Public().(ed25519.PublicKey))
	entry := map[string]any{"leaf": leaf, "revokedAt": FormatTime(at)}
	if reason != nil {
		entry["reason"] = *reason
	}
	items := []any{entry}
	wire := map[string]any{
		"type": revocationType, "v": float64(1), "fromId": issuer,
		"issuedAt": FormatTime(now), "revoked": items,
	}
	if _, err := revocationEntries(wire, issuer); err != nil {
		return nil, err
	}
	if previous != nil {
		document, err := parseRevocation(previous)
		if err != nil {
			return nil, fmt.Errorf("引き継ぐ失効文書が不正です: %w", err)
		}
		if document.issuer != issuer {
			return nil, errors.New("自分が署名した失効文書だけ引き継げます")
		}
		items = items[:0]
		found := false
		for _, earlier := range document.revoked {
			fields := earlier.wire
			if earlier.leaf == leaf {
				found = true
				if at.Truncate(time.Millisecond).Before(earlier.at) {
					fields = entry
				}
			}
			items = append(items, fields)
		}
		if !found {
			items = append(items, entry)
		}
		wire["revoked"] = items
		if _, err := revocationEntries(wire, issuer); err != nil {
			return nil, err
		}
	}
	if err := Wire(wire, key); err != nil {
		return nil, err
	}
	data, err := PrettySignature(wire)
	if err != nil {
		return nil, err
	}
	if len(data) > maxRevocationSize {
		return nil, errors.New("失効文書は 1 MiB 以下にしてください")
	}
	return data, nil
}

func applyRevocations(result *Result, documents []revocationDocument, root, leaf string, judgeTime time.Time) {
	var earliest time.Time
	for _, document := range documents {
		for _, entry := range document.revoked {
			if entry.leaf != leaf {
				continue
			}
			notice := ResultRevocationNotice{Issuer: document.issuer, RevokedAt: FormatTime(entry.at), Reason: entry.reason}
			if document.issuer != root {
				result.RevocationNotices = append(result.RevocationNotices, notice)
			} else if result.Revocation == nil || entry.at.Before(earliest) {
				earliest = entry.at
				result.Revocation = &ResultRevocation{
					Issuer:           notice.Issuer,
					RevokedAt:        notice.RevokedAt,
					Reason:           notice.Reason,
					BeforeRevocation: result.Time.Timestamp.Status == timestamp.StatusVerified && judgeTime.Before(entry.at),
				}
			}
			break
		}
	}
}
