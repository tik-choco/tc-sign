// Package agreement は mistsign:agreement v1 の提案(署名依頼)を作ります。
//
// 形式は @tik-choco/mistsign の docs/AGREEMENT.md(Draft 0.2)§2・§3 に従います。
// 提案自体は署名しません。合意 ID は正規化(tc-sign stablejson)した提案の SHA-256 です。
package agreement

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/stablejson"
)

const (
	Type = "mistsign:agreement"
	// Extension は提案ファイルの拡張子です(表示上の便宜。判定は type と v で行います)。
	Extension = ".msagreement"

	RoleRequester = "requester"
	RoleSigner    = "signer"
	SubjectID     = "document"

	DefaultPurpose = "mistsign:contract"

	maxProposalSize = 1 << 20
	maxTermsText    = 256 << 10
	maxParties      = 256
	maxSafeInteger  = 1<<53 - 1
)

var (
	labelPattern     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	segmentPattern   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)
	mediaPartPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$`)
)

// Subject は合意の対象(ファイル)です。
type Subject struct {
	Name      string // 表示用の名前。空なら省略します
	Size      int64
	SHA256    string
	MediaType string
}

// Request は署名依頼の内容です。
type Request struct {
	Requester string   // 依頼する人の DID(proposer)
	Signers   []string // 署名を依頼する相手の DID
	Subject   Subject
	Terms     string // 空なら対象ファイルそのものを条件とします
	Purpose   string
	CreatedAt time.Time
	ExpiresAt time.Time // ゼロ値なら期限なし
	Nonce     string    // 空なら乱数で作ります(テスト用に指定できます)
}

// Proposal は提案の JSON 値を返します。
func (r Request) Proposal() (map[string]any, error) {
	if _, err := didkey.ToPublicKey(r.Requester); err != nil {
		return nil, errors.New("依頼する人の DID が正しくありません")
	}
	if len(r.Signers) == 0 {
		return nil, errors.New("署名を依頼する相手の DID を --to で 1 つ以上指定してください")
	}
	if len(r.Signers)+1 > maxParties {
		return nil, fmt.Errorf("署名を依頼する相手は %d 人までです", maxParties-1)
	}
	seen := map[string]bool{r.Requester: true}
	parties := []any{map[string]any{"did": r.Requester, "role": RoleRequester}}
	for _, did := range r.Signers {
		if _, err := didkey.ToPublicKey(did); err != nil {
			return nil, fmt.Errorf("--to に正しい Ed25519 did:key を指定してください: %s", did)
		}
		if did == r.Requester {
			return nil, errors.New("--to に自分の DID は指定できません")
		}
		if seen[did] {
			return nil, fmt.Errorf("--to に同じ DID が重複しています: %s", did)
		}
		seen[did] = true
		parties = append(parties, map[string]any{"did": did, "role": RoleSigner})
	}

	purpose := r.Purpose
	if purpose == "" {
		purpose = DefaultPurpose
	}
	if !ValidPurpose(purpose) {
		return nil, errors.New("用途は mistsign:contract のように <名前空間>:<ラベル> の形で指定してください")
	}

	s := r.Subject
	if s.Size < 0 || s.Size > maxSafeInteger {
		return nil, errors.New("対象ファイルの大きさが扱える範囲を超えています")
	}
	if len(s.SHA256) != 64 || strings.ToLower(s.SHA256) != s.SHA256 {
		return nil, errors.New("対象ファイルの SHA-256 が正しくありません")
	}
	if _, err := hex.DecodeString(s.SHA256); err != nil {
		return nil, errors.New("対象ファイルの SHA-256 が正しくありません")
	}
	if !ValidMediaType(s.MediaType) {
		return nil, fmt.Errorf("メディアタイプが正しくありません: %s", s.MediaType)
	}
	subject := map[string]any{"id": SubjectID, "size": s.Size, "sha256": s.SHA256, "mediaType": s.MediaType}
	if s.Name != "" {
		if !ValidName(s.Name) {
			return nil, errors.New("対象ファイルの名前に使えない文字が含まれています")
		}
		subject["name"] = s.Name
	}

	var terms map[string]any
	if r.Terms == "" {
		terms = map[string]any{"mode": "subject", "subjectId": SubjectID}
	} else {
		if !utf8.ValidString(r.Terms) || len(r.Terms) > maxTermsText {
			return nil, errors.New("条件の文は 256 KiB 以下の UTF-8 にしてください")
		}
		terms = map[string]any{"mode": "inline", "mediaType": "text/plain", "text": r.Terms}
	}

	nonce := r.Nonce
	if nonce == "" {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		nonce = hex.EncodeToString(b[:])
	}
	if len(nonce) != 32 || strings.ToLower(nonce) != nonce {
		return nil, errors.New("nonce は小文字 16 進 32 桁にしてください")
	}
	if _, err := hex.DecodeString(nonce); err != nil {
		return nil, errors.New("nonce は小文字 16 進 32 桁にしてください")
	}

	createdAt := r.CreatedAt.UTC().Truncate(time.Millisecond)
	if y := createdAt.Year(); y < 1 || y > 9999 {
		return nil, errors.New("作成日時が範囲外です")
	}
	proposal := map[string]any{
		"type":       Type,
		"v":          1,
		"nonce":      nonce,
		"purpose":    purpose,
		"createdAt":  formatTime(createdAt),
		"proposer":   r.Requester,
		"subjects":   []any{subject},
		"terms":      terms,
		"parties":    parties,
		"formation":  map[string]any{"mode": "roles", "required": map[string]any{RoleSigner: len(r.Signers)}},
		"timePolicy": "self-declared-ok",
	}
	if !r.ExpiresAt.IsZero() {
		expiresAt := r.ExpiresAt.UTC().Truncate(time.Millisecond)
		if !expiresAt.After(createdAt) || expiresAt.Year() > 9999 {
			return nil, errors.New("期限は作成日時より後にしてください")
		}
		proposal["expiresAt"] = formatTime(expiresAt)
	}
	return proposal, nil
}

// Encode は提案を整形した JSON と合意 ID を返します。
func Encode(proposal map[string]any) (data []byte, agreementID string, err error) {
	canonical, err := stablejson.Marshal(proposal)
	if err != nil {
		return nil, "", err
	}
	if len(canonical) > maxProposalSize {
		return nil, "", errors.New("提案は 1 MiB 以下にしてください")
	}
	// 作る側も、検証側と同じ厳格な検査(§2・§3)を通ったものだけを書き出す。
	if _, err := ParseProposal(canonical); err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(canonical)
	var out bytes.Buffer
	if err := json.Indent(&out, canonical, "", "  "); err != nil {
		return nil, "", err
	}
	out.WriteByte('\n')
	return out.Bytes(), "sha256:" + hex.EncodeToString(sum[:]), nil
}

// ID は提案の合意 ID(sha256: + 正規化した提案の SHA-256)を返します。
func ID(proposal map[string]any) (string, error) {
	_, id, err := Encode(proposal)
	return id, err
}

func formatTime(t time.Time) string { return t.Format("2006-01-02T15:04:05.000Z") }

// ValidPurpose は §3.5 の用途識別子かどうかを返します。
func ValidPurpose(purpose string) bool {
	namespace, label, ok := strings.Cut(purpose, ":")
	if !ok || !labelPattern.MatchString(label) || len(namespace) > 255 {
		return false
	}
	if namespace == "mistsign" {
		return true
	}
	segments := strings.Split(namespace, ".")
	if len(segments) < 2 {
		return false
	}
	for _, segment := range segments {
		if !segmentPattern.MatchString(segment) {
			return false
		}
	}
	return true
}

// ValidMediaType は §2.1 の MediaType(パラメータなしの小文字 type/subtype)かどうかを返します。
func ValidMediaType(value string) bool {
	main, sub, ok := strings.Cut(value, "/")
	return ok && mediaPartPattern.MatchString(main) && mediaPartPattern.MatchString(sub)
}

// ValidName は Subject の name に使える表示名(255 byte 以下、制御文字・パス区切りなし)かどうかを返します。
func ValidName(name string) bool {
	if name == "" || len(name) > 255 || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == '/' || r == '\\' {
			return false
		}
	}
	return true
}

var mediaTypes = map[string]string{
	".pdf":  "application/pdf",
	".txt":  "text/plain",
	".md":   "text/markdown",
	".json": "application/json",
	".xml":  "application/xml",
	".csv":  "text/csv",
	".html": "text/html",
	".htm":  "text/html",
	".png":  "image/png",
	".jpg":  "image/jpeg",
	".jpeg": "image/jpeg",
	".gif":  "image/gif",
	".webp": "image/webp",
	".svg":  "image/svg+xml",
	".zip":  "application/zip",
	".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
}

// MediaTypeFor は拡張子からメディアタイプを推定します。OS の設定に依存しないよう、表は固定です。
func MediaTypeFor(name string) string {
	dot := strings.LastIndexByte(name, '.')
	if dot >= 0 {
		if mediaType, ok := mediaTypes[strings.ToLower(name[dot:])]; ok {
			return mediaType
		}
	}
	return "application/octet-stream"
}
