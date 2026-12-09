package sign

import "time"

// RevocationEntry は検証済みの失効文書の 1 件(root が使用停止にした leaf)です。
type RevocationEntry struct {
	Leaf      string
	RevokedAt time.Time
	Reason    *string
}

// ParsedRevocation は形式と署名を検証済みの失効文書です。
type ParsedRevocation struct {
	Issuer   string
	IssuedAt string
	Revoked  []RevocationEntry
}

// ParseRevocation は単体の失効文書の形式と署名を検証し、内容を返します。
// agreement の束に収めた失効文書も、正規化したバイト列をこの関数で検証します。
func ParseRevocation(data []byte) (ParsedRevocation, error) {
	document, err := parseRevocation(data)
	if err != nil {
		return ParsedRevocation{}, err
	}
	parsed := ParsedRevocation{Issuer: document.issuer, IssuedAt: document.issuedAt, Revoked: make([]RevocationEntry, 0, len(document.revoked))}
	for _, entry := range document.revoked {
		parsed.Revoked = append(parsed.Revoked, RevocationEntry{Leaf: entry.leaf, RevokedAt: entry.at, Reason: entry.reason})
	}
	return parsed, nil
}

// AllowedSigner は署名者の一覧の 1 行です。
type AllowedSigner struct {
	Name        string
	DID         string
	Root        bool
	ValidAfter  *time.Time
	ValidBefore *time.Time
	// Types が nil の行は従来どおり tc-sign:signature だけを認めます。
	Types []string
}

// ParseAllowedSigners は署名者の一覧を解析します。
func ParseAllowedSigners(data []byte) ([]AllowedSigner, error) {
	entries, err := parseSigners(data)
	if err != nil {
		return nil, err
	}
	signers := make([]AllowedSigner, 0, len(entries))
	for _, entry := range entries {
		signers = append(signers, AllowedSigner{Name: entry.name, DID: entry.did, Root: entry.root,
			ValidAfter: entry.validAfter, ValidBefore: entry.validBefore, Types: entry.types})
	}
	return signers, nil
}
