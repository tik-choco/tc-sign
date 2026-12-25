package agreement

import (
	"bytes"
	"encoding/base64"
	"sort"

	"github.com/tik-choco/tc-sign/internal/grant"
	"github.com/tik-choco/tc-sign/internal/sign"
)

// 束の件数・大きさの上限(§2.2)。
const (
	maxDecisions   = 2048
	maxTimestamps  = 2048
	maxContents    = 256
	maxProofs      = 256
	maxRevocations = 256
	maxStates      = 256
	maxTokenBytes  = 64 << 10
	maxRevoked     = 10000
)

var bundleArrays = []string{"decisions", "timestamps", "contents", "proofs", "revocations", "states"}

var bundleLimits = map[string]int{"decisions": maxDecisions, "timestamps": maxTimestamps, "contents": maxContents, "proofs": maxProofs, "revocations": maxRevocations, "states": maxStates}

// timestampItem は束に添付された時刻証明(§5.1 TimestampAttachment)です。
// TokenDigest は SHA-256(token DER) の 16 進です。
type timestampItem struct {
	Doc         map[string]any
	DecisionID  string
	Token       []byte
	TokenDigest string
}

// evidenceSet は束が持つ証拠の集合です。キーは重複排除の識別子(§5.2)です。
// timestamps は decisionId + "/" + tokenDigest、contents は subjectId、proofs・revocations・states は C(文書)の SHA-256 です。
type evidenceSet struct {
	decisions   map[string]*Decision
	timestamps  map[string]*timestampItem
	contents    map[string]map[string]any
	proofs      map[string]map[string]any
	revocations map[string]map[string]any
	states      map[string]map[string]any
}

func newEvidenceSet() *evidenceSet {
	return &evidenceSet{
		decisions:   map[string]*Decision{},
		timestamps:  map[string]*timestampItem{},
		contents:    map[string]map[string]any{},
		proofs:      map[string]map[string]any{},
		revocations: map[string]map[string]any{},
		states:      map[string]map[string]any{},
	}
}

// addDoc は同じキーで内容が異なる証拠(ハッシュ衝突)を拒否しながら追加します。
func addDoc(m map[string]map[string]any, key string, doc map[string]any) {
	if old, exists := m[key]; exists {
		check(bytes.Equal(canonical(old), canonical(doc)), "digest-collision")
		return
	}
	m[key] = doc
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// inspected は構造・参照・署名を検査済みの束です。
// mismatches は添付の内容が提案の size・sha256 と合わない subjectId です。
type inspected struct {
	proposal    *Proposal
	evidence    *evidenceSet
	mismatches  map[string]bool
	revocations []sign.ParsedRevocation
}

func inspectBundle(raw []byte) *inspected {
	wire := readDocument(raw, BundleLimit)
	header(wire, BundleType)
	fields(wire, "type v agreementId proposal decisions", "contents timestamps revocations proofs states")
	proposal := parseProposalValue(asObject(wire["proposal"]))
	check(wire["agreementId"] == proposal.ID, "agreement-id-mismatch")
	for _, key := range bundleArrays {
		if value, has := wire[key]; has {
			asArray(value, bundleLimits[key])
		}
	}
	list := func(key string) []any {
		items, _ := wire[key].([]any)
		return items
	}
	b := &inspected{proposal: proposal, evidence: newEvidenceSet(), mismatches: map[string]bool{}}
	e := b.evidence
	for _, item := range list("decisions") {
		d := parseDecisionValue(asObject(item))
		bindDecision(proposal, d)
		e.decisions[d.ID] = d
	}
	for _, item := range list("contents") {
		c := fields(item, "subjectId dataBase64", "")
		id, _ := str(c["subjectId"])
		subject, found := proposal.Subject(id)
		check(found, "attachment-target-mismatch")
		_, duplicate := e.contents[id]
		check(!duplicate)
		data := decodeBase64(c["dataBase64"], -1)
		if int64(len(data)) != subject.Size || digestOf(data) != subject.SHA256 {
			b.mismatches[id] = true
		}
		e.contents[id] = c
	}
	for _, item := range list("timestamps") {
		t := fields(item, "decisionId tokenBase64", "")
		id, _ := t["decisionId"].(string)
		_, known := e.decisions[id]
		check(known, "attachment-target-mismatch")
		token := decodeBase64(t["tokenBase64"], maxTokenBytes)
		ts := &timestampItem{Doc: t, DecisionID: id, Token: token, TokenDigest: digestOf(token)}
		key := id + "/" + ts.TokenDigest
		if old, exists := e.timestamps[key]; exists {
			check(bytes.Equal(canonical(old.Doc), canonical(t)), "digest-collision")
			continue
		}
		e.timestamps[key] = ts
	}
	for _, item := range list("proofs") {
		p := fields(item, "type v target mediaType sha256 dataBase64", "")
		version, isInt := integer(p["v"])
		check(isNamespaced(p["type"]) && isInt && version > 0 && isMediaType(p["mediaType"]) && isDigest(p["sha256"]))
		target := fields(p["target"], "kind id", "")
		targetID, _ := target["id"].(string)
		switch target["kind"] {
		case "proposal":
			check(targetID == proposal.ID, "attachment-target-mismatch")
		case "decision":
			_, known := e.decisions[targetID]
			check(known, "attachment-target-mismatch")
		default:
			fail("attachment-target-mismatch")
		}
		check(digestOf(decodeBase64(p["dataBase64"], -1)) == p["sha256"], "content-mismatch")
		addDoc(e.proofs, digestOf(canonical(p)), p)
	}
	for _, item := range list("revocations") {
		r := asObject(item)
		check(len(canonical(r)) <= ProposalLimit, "document-too-large")
		if revoked, isList := r["revoked"].([]any); isList {
			asArray(revoked, maxRevoked)
		}
		addDoc(e.revocations, digestOf(canonical(r)), r)
	}
	for _, key := range sortedKeys(e.revocations) {
		parsed, err := sign.ParseRevocation(canonical(e.revocations[key]))
		check(err == nil, "invalid-revocation")
		b.revocations = append(b.revocations, parsed)
	}
	for _, item := range list("states") {
		state := asObject(item)
		raw := canonical(state)
		check(len(raw) <= grant.MaxStateSize, "document-too-large")
		root, digest, err := grant.InspectState(raw)
		check(err == nil, "invalid-state")
		// 当事者と関係のない人の端末の一覧を、束に載せて広めさせない。
		_, listed := proposal.Party(root)
		check(listed, "attachment-target-mismatch")
		addDoc(e.states, digest, state)
	}
	for _, key := range sortedKeys(e.decisions) {
		verifySignature(e.decisions[key])
	}
	return b
}

// Bundle は検査済みの証拠束(mistsign:agreement-bundle)です。
type Bundle struct {
	AgreementID string
	Proposal    *Proposal
	Doc         map[string]any
}

// Encode は束を整形した JSON(キー順・2 スペース・末尾 LF)にします。
func (b *Bundle) Encode() []byte { return pretty(b.Doc) }

// Attachments は束に添付する補助証拠です。Revocations は tc-sign:revocation の生の JSON です。
type Attachments struct {
	Contents    []ContentAttachment
	Timestamps  []TimestampAttachment
	Revocations [][]byte
	Proofs      []ProofAttachment
	// States は、Grant を使った当事者の状態記録(mist-state)の生の JSON です。
	States [][]byte
}

// ContentAttachment は対象の生バイト列の添付です。
type ContentAttachment struct {
	SubjectID string
	Data      []byte
}

// TimestampAttachment は意思表示(decisionId)に対する RFC 3161 TimeStampToken(DER)の添付です。
type TimestampAttachment struct {
	DecisionID string
	Token      []byte
}

// ProofAttachment は将来の型付き補助証拠です。v1 のコアは安全条件の充足に使いません。
// TargetKind は proposal か decision です。
type ProofAttachment struct {
	Type       string
	Version    int64
	TargetKind string
	TargetID   string
	MediaType  string
	Data       []byte
}

// CreateBundle は提案と意思表示(生の JSON)から証拠束を作ります。
// 内部で束の検査(署名・参照・上限)を通し、決定や添付を識別子の順に並べます。
func CreateBundle(proposal []byte, decisions [][]byte, attachments Attachments) (bundle *Bundle, err error) {
	defer recoverError(&err)
	return mergeBundles([][]byte{canonical(buildBundleDoc(proposal, decisions, attachments))}), nil
}

// buildBundleDoc は提案・意思表示・添付から、検査前の束の JSON の値を作ります。
func buildBundleDoc(proposal []byte, decisions [][]byte, attachments Attachments) map[string]any {
	p := parseProposalDoc(readDocument(proposal, ProposalLimit))
	check(len(decisions) <= maxDecisions, "resource-limit")
	doc := map[string]any{}
	doc["type"] = BundleType
	doc["v"] = int64(1)
	doc["agreementId"] = p.ID
	doc["proposal"] = p.Doc
	list := []any{}
	for _, raw := range decisions {
		list = append(list, parseDecisionDoc(readDocument(raw, DecisionLimit)).Doc)
	}
	doc["decisions"] = list
	contents := []any{}
	for _, c := range attachments.Contents {
		contents = append(contents, map[string]any{"subjectId": c.SubjectID, "dataBase64": base64.StdEncoding.EncodeToString(c.Data)})
	}
	doc["contents"] = contents
	timestamps := []any{}
	for _, t := range attachments.Timestamps {
		timestamps = append(timestamps, map[string]any{"decisionId": t.DecisionID, "tokenBase64": base64.StdEncoding.EncodeToString(t.Token)})
	}
	doc["timestamps"] = timestamps
	revocations := []any{}
	for _, raw := range attachments.Revocations {
		revocations = append(revocations, readDocument(raw, ProposalLimit))
	}
	doc["revocations"] = revocations
	proofs := []any{}
	for _, f := range attachments.Proofs {
		proof := map[string]any{}
		proof["type"] = f.Type
		proof["v"] = f.Version
		proof["target"] = map[string]any{"kind": f.TargetKind, "id": f.TargetID}
		proof["mediaType"] = f.MediaType
		proof["sha256"] = digestOf(f.Data)
		proof["dataBase64"] = base64.StdEncoding.EncodeToString(f.Data)
		proofs = append(proofs, proof)
	}
	doc["proofs"] = proofs
	if len(attachments.States) > 0 {
		states := []any{}
		for _, raw := range attachments.States {
			states = append(states, readDocument(raw, grant.MaxStateSize))
		}
		doc["states"] = states
	}
	return doc
}

// MergeBundles は同じ合意 ID の束を和集合にします(§5.2)。
// 合成の前に、各束の署名・参照・上限を検査します。
func MergeBundles(inputs [][]byte) (bundle *Bundle, err error) {
	defer recoverError(&err)
	return mergeBundles(inputs), nil
}

func mergeBundles(inputs [][]byte) *Bundle {
	check(len(inputs) > 0)
	union := newEvidenceSet()
	var proposal *Proposal
	size := 0
	// charge は新しく加わる証拠の件数と、束全体の大きさの上限を検査します。
	charge := func(doc map[string]any, exists bool, count, limit int) {
		if !exists {
			check(count < limit, "resource-limit")
			size += len(canonical(doc))
			check(size <= BundleLimit, "document-too-large")
		}
	}
	mergeDocs := func(target, source map[string]map[string]any, limit int) {
		for _, key := range sortedKeys(source) {
			_, exists := target[key]
			charge(source[key], exists, len(target), limit)
			addDoc(target, key, source[key])
		}
	}
	for _, input := range inputs {
		b := inspectBundle(input)
		check(len(b.mismatches) == 0, "content-mismatch")
		if proposal == nil {
			proposal = b.proposal
			size = len(proposal.Canonical)
		} else {
			check(proposal.ID == b.proposal.ID, "agreement-id-mismatch")
			check(bytes.Equal(proposal.Canonical, b.proposal.Canonical), "digest-collision")
		}
		for _, key := range sortedKeys(b.evidence.decisions) {
			_, exists := union.decisions[key]
			d := b.evidence.decisions[key]
			charge(d.Doc, exists, len(union.decisions), maxDecisions)
			union.decisions[key] = d
		}
		for _, key := range sortedKeys(b.evidence.timestamps) {
			_, exists := union.timestamps[key]
			t := b.evidence.timestamps[key]
			charge(t.Doc, exists, len(union.timestamps), maxTimestamps)
			union.timestamps[key] = t
		}
		mergeDocs(union.revocations, b.evidence.revocations, maxRevocations)
		mergeDocs(union.states, b.evidence.states, maxStates)
		mergeDocs(union.contents, b.evidence.contents, maxContents)
		mergeDocs(union.proofs, b.evidence.proofs, maxProofs)
	}
	docs := func(m map[string]map[string]any) []any {
		list := make([]any, 0, len(m))
		for _, key := range sortedKeys(m) {
			list = append(list, m[key])
		}
		return list
	}
	decisions := make([]any, 0, len(union.decisions))
	for _, key := range sortedKeys(union.decisions) {
		decisions = append(decisions, union.decisions[key].Doc)
	}
	timestamps := make([]any, 0, len(union.timestamps))
	for _, key := range sortedKeys(union.timestamps) {
		timestamps = append(timestamps, union.timestamps[key].Doc)
	}
	doc := map[string]any{}
	doc["type"] = BundleType
	doc["v"] = int64(1)
	doc["agreementId"] = proposal.ID
	doc["proposal"] = proposal.Doc
	doc["decisions"] = decisions
	doc["contents"] = docs(union.contents)
	doc["proofs"] = docs(union.proofs)
	doc["timestamps"] = timestamps
	doc["revocations"] = docs(union.revocations)
	// 状態記録を使わない束は、これまでと同じバイト列にする。
	if len(union.states) > 0 {
		doc["states"] = docs(union.states)
	}
	check(len(canonical(doc)) <= BundleLimit, "document-too-large")
	return &Bundle{AgreementID: proposal.ID, Proposal: proposal, Doc: doc}
}
