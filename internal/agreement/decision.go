package agreement

import (
	"crypto/ed25519"
	"encoding/base64"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/sign"
)

// 意思表示の値。
const (
	Accept   = "accept"
	Reject   = "reject"
	Withdraw = "withdraw"
)

// Decision は厳格な検査を通った意思表示です(署名の暗号検証は別)。
type Decision struct {
	Doc map[string]any

	// ID は decisionId です(署名を含む文書全体の C の SHA-256)。
	ID string

	AgreementID string
	Party       string
	FromID      string
	Decision    string
	SignedAt    time.Time
	Comment     *string

	// Delegation は委任の 6 フィールドです。直接署名なら nil です。
	Delegation map[string]any
	Extensions map[string]any
}

// ParseDecision は意思表示の生バイト列を厳格に検査します(署名の暗号検証はしません)。
func ParseDecision(raw []byte) (decision *Decision, err error) {
	defer recoverError(&err)
	return parseDecisionDoc(readDocument(raw, DecisionLimit)), nil
}

func parseDecisionValue(doc map[string]any) *Decision {
	check(len(canonical(doc)) <= DecisionLimit, "document-too-large")
	return parseDecisionDoc(doc)
}

func parseDecisionDoc(doc map[string]any) *Decision {
	header(doc, DecisionType)
	_, signed := doc["signature"]
	check(signed, "missing-signature")
	fields(doc, "type v agreementId party fromId decision signedAt signature", "comment delegation extensions criticalExtensions")
	choice, _ := str(doc["decision"])
	check(isContentID(doc["agreementId"]) && (choice == Accept || choice == Reject || choice == Withdraw))
	d := &Decision{Doc: doc, AgreementID: doc["agreementId"].(string), Decision: choice}
	d.Party = checkDID(doc["party"])
	d.FromID = checkDID(doc["fromId"])
	d.SignedAt = checkTime(doc["signedAt"])
	_, ok := decodeSignature(doc["signature"])
	check(ok, "signature-mismatch")
	if raw, has := doc["comment"]; has {
		comment, ok := str(raw)
		check(ok)
		check(len(comment) <= 4096, "resource-limit")
		d.Comment = &comment
	}
	if raw, has := doc["delegation"]; has {
		g := fields(raw, "v root leaf iat exp sig", "")
		version, _ := integer(g["v"])
		check(version == 1)
		checkDID(g["root"])
		checkDID(g["leaf"])
		checkTime(g["iat"])
		checkTime(g["exp"])
		_, ok := decodeSignature(g["sig"])
		check(ok)
		d.Delegation = g
	}
	d.Extensions = checkExtensions(doc)
	d.ID = contentID(doc)
	return d
}

// bindDecision は意思表示が提案・当事者・署名者に束縛されていることを検査します(§4.2・§6.5)。
func bindDecision(p *Proposal, d *Decision) {
	check(d.AgreementID == p.ID, "decision-agreement-mismatch")
	_, listed := p.Party(d.Party)
	check(listed, "party-unlisted")
	if d.Delegation != nil {
		check(d.Party == d.Delegation["root"] && d.FromID == d.Delegation["leaf"], "party-mismatch")
	} else {
		check(d.Party == d.FromID, "party-mismatch")
	}
}

// verifySignature は署名(fromId の鍵で C(署名を除く全項目))を暗号検証します。
func verifySignature(d *Decision) {
	public, err := didkey.ToPublicKey(d.FromID)
	signature, ok := decodeSignature(d.Doc["signature"])
	if err == nil && ok {
		unsigned := make(map[string]any, len(d.Doc))
		for key, value := range d.Doc {
			if key != "signature" {
				unsigned[key] = value
			}
		}
		if ed25519.Verify(public, canonical(unsigned), signature) {
			return
		}
	}
	e := newError("signature-mismatch")
	e.DecisionID = d.ID
	failWith(e)
}

// DecisionID は意思表示の生バイト列から decisionId を計算します(署名の検証はしません)。
func DecisionID(raw []byte) (string, error) {
	d, err := ParseDecision(raw)
	if err != nil {
		return "", err
	}
	return d.ID, nil
}

// Signer は意思表示に署名する主体です。外部の署名器を差し込めるよう、鍵そのものではなく署名関数で表します。
type Signer interface {
	DID() string
	Sign(payload []byte) ([]byte, error)
}

type keySigner struct{ key ed25519.PrivateKey }

func (s keySigner) DID() string {
	return didkey.FromPublicKey(s.key.Public().(ed25519.PublicKey))
}

func (s keySigner) Sign(payload []byte) ([]byte, error) {
	return ed25519.Sign(s.key, payload), nil
}

// KeySigner は Ed25519 の秘密鍵で署名する Signer を返します。
func KeySigner(key ed25519.PrivateKey) Signer { return keySigner{key} }

// DecisionOptions は意思表示の任意項目です。
type DecisionOptions struct {
	// Party が空なら、委任があれば委任の root、なければ署名者自身になります。
	Party string

	// SignedAt がゼロ値なら現在時刻です。ミリ秒に切り捨てます。
	SignedAt time.Time

	// Comment は説明に留まり、条件の追加・変更や条件付き同意を表せません(最大 4 KiB)。
	Comment *string

	// Delegation は sign.IssueDelegation の結果などの委任です。
	Delegation map[string]any

	// Extensions と CriticalExtensions は §3.5 の拡張です。必須の拡張は v1 のコアでは理解できないので署名できません。
	Extensions         map[string]any
	CriticalExtensions []string
}

// SignDecision は提案に対する意思表示(accept / reject / withdraw)に key で署名し、
// 整形した JSON(.msdecision)と decisionId を返します。
// 委任(sign.IssueDelegation の結果)を渡すと、party はその root になります。
func SignDecision(proposal []byte, key ed25519.PrivateKey, party, decision string, signedAt time.Time, comment *string, delegation map[string]any) (document []byte, decisionID string, err error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, "", newError("crypto-error")
	}
	return SignDecisionWith(proposal, KeySigner(key), decision, DecisionOptions{Party: party, SignedAt: signedAt, Comment: comment, Delegation: delegation})
}

// SignDecisionWith は任意の Signer で意思表示に署名します。
// 署名直前に提案の厳格な検査、期限、委任の有効性を確認し、署名を fromId の鍵で自己検証します(§4.1)。
func SignDecisionWith(proposalRaw []byte, signer Signer, decision string, options DecisionOptions) (document []byte, decisionID string, err error) {
	defer recoverError(&err)
	p := parseProposalDoc(readDocument(proposalRaw, ProposalLimit))
	fromID := signer.DID()
	signedAt := options.SignedAt
	if signedAt.IsZero() {
		signedAt = time.Now()
	}
	at := signedAt.UTC().Truncate(time.Millisecond)
	check(at.Year() >= 1 && at.Year() <= 9999, "invalid-time")

	party := options.Party
	if party == "" {
		if root, ok := options.Delegation["root"].(string); ok {
			party = root
		} else {
			party = fromID
		}
	}
	doc := map[string]any{}
	doc["type"] = DecisionType
	doc["v"] = int64(1)
	doc["agreementId"] = p.ID
	doc["decision"] = decision
	doc["fromId"] = fromID
	doc["party"] = party
	doc["signedAt"] = formatInstant(at)
	doc["signature"] = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if options.Comment != nil {
		doc["comment"] = *options.Comment
	}
	if options.Delegation != nil {
		doc["delegation"] = options.Delegation
	}
	if options.Extensions != nil {
		doc["extensions"] = options.Extensions
	}
	if options.CriticalExtensions != nil {
		keys := make([]any, len(options.CriticalExtensions))
		for i, k := range options.CriticalExtensions {
			keys[i] = k
		}
		doc["criticalExtensions"] = keys
	}
	// 呼び出し側の値(float64 など)を、検証と同じ厳格な入力規則で読み直します。
	d := parseDecisionDoc(readDocument(canonical(doc), DecisionLimit))
	bindDecision(p, d)
	if p.ExpiresAt != nil {
		check(!at.After(*p.ExpiresAt), "decision-after-deadline")
	}
	if d.Delegation != nil {
		check(sign.VerifyDelegation(d.Delegation, at, fromID) == nil, "invalid-delegation")
	}
	unsigned := make(map[string]any, len(d.Doc))
	for key, value := range d.Doc {
		if key != "signature" {
			unsigned[key] = value
		}
	}
	signature, signErr := signer.Sign(canonical(unsigned))
	if signErr != nil {
		fail("crypto-error")
	}
	public, _ := didkey.ToPublicKey(fromID)
	check(len(signature) == ed25519.SignatureSize && ed25519.Verify(public, canonical(unsigned), signature), "signature-mismatch")
	d.Doc["signature"] = base64.RawURLEncoding.EncodeToString(signature)
	out := parseDecisionDoc(d.Doc)
	return pretty(out.Doc), out.ID, nil
}
