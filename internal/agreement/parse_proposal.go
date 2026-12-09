package agreement

import (
	"time"
	"unicode"
)

// ProposalSubject は検証済みの提案の対象(§3.2 Subject)です。
type ProposalSubject struct {
	ID        string
	SHA256    string
	Size      int64
	MediaType string

	// Name は表示用の名前です。省略時は空です。
	Name string

	// Inline は inlineBase64 を復号したバイト列です。
	Inline    []byte
	HasInline bool
}

// ProposalTerms は条件(§3.2 Terms)です。Mode が inline なら MediaType と Text、subject なら SubjectID を使います。
type ProposalTerms struct {
	Mode      string
	MediaType string
	Text      string
	SubjectID string
}

// ProposalParty は当事者(§3.2 Party)です。
type ProposalParty struct {
	DID  string
	Role string

	// DisplayName は提案に署名で固定された自己申告の名前です。省略時は空です。
	DisplayName string
}

// ProposalFormation は成立条件(§3.4)です。Mode は all / threshold / roles のいずれかです。
type ProposalFormation struct {
	Mode      string
	MinAccept int
	Required  map[string]int
}

// Proposal は厳格な検査を通った提案です。Doc が署名・ID の元になる JSON の値です。
type Proposal struct {
	Doc map[string]any

	// Canonical は C(提案)、ID は合意 ID(sha256:...)です。
	Canonical []byte
	ID        string

	Nonce      string
	Purpose    string
	CreatedAt  time.Time
	ExpiresAt  *time.Time
	Proposer   string
	Subjects   []ProposalSubject
	Terms      ProposalTerms
	Parties    []ProposalParty
	Formation  ProposalFormation
	TimePolicy string
	Supersedes string
	Extensions map[string]any
}

// Party は提案の当事者を DID で探します。
func (p *Proposal) Party(did string) (ProposalParty, bool) {
	for _, party := range p.Parties {
		if party.DID == did {
			return party, true
		}
	}
	return ProposalParty{}, false
}

// Subject は提案の対象を id で探します。
func (p *Proposal) Subject(id string) (ProposalSubject, bool) {
	for _, subject := range p.Subjects {
		if subject.ID == id {
			return subject, true
		}
	}
	return ProposalSubject{}, false
}

// ParseProposal は提案の生バイト列を厳格に検査し、提案と合意 ID を返します。
// 誤りは仕様 §6.6 のコードを持つ *Error です。
func ParseProposal(raw []byte) (proposal *Proposal, err error) {
	defer recoverError(&err)
	return parseProposalDoc(readDocument(raw, ProposalLimit)), nil
}

// parseProposalValue は束に収められた提案など、解析済みの値から提案を作ります。
// 単体の上限は C(x) のバイト数で検査します。
func parseProposalValue(doc map[string]any) *Proposal {
	check(len(canonical(doc)) <= ProposalLimit, "document-too-large")
	return parseProposalDoc(doc)
}

func parseProposalDoc(doc map[string]any) *Proposal {
	header(doc, Type)
	fields(doc, "type v nonce purpose createdAt subjects terms parties formation timePolicy",
		"expiresAt proposer supersedes extensions criticalExtensions")
	nonce, _ := str(doc["nonce"])
	check(nonceRe.MatchString(nonce) && isNamespaced(doc["purpose"]))
	p := &Proposal{Doc: doc, Nonce: nonce, Purpose: doc["purpose"].(string)}
	p.CreatedAt = checkTime(doc["createdAt"])
	if raw, has := doc["expiresAt"]; has {
		expires := checkTime(raw)
		check(expires.After(p.CreatedAt), "invalid-time")
		p.ExpiresAt = &expires
	}
	timePolicy, _ := str(doc["timePolicy"])
	check(timePolicy == "self-declared-ok" || timePolicy == "timestamp-required")
	p.TimePolicy = timePolicy

	p.Subjects = validateSubjects(doc)
	p.Terms = validateTerms(doc, p.Subjects)
	p.Parties, p.Formation, p.Proposer = validateParties(doc)
	p.Extensions = checkExtensions(doc)
	p.Canonical = canonical(doc)
	p.ID = "sha256:" + digestOf(p.Canonical)
	if raw, has := doc["supersedes"]; has {
		check(isContentID(raw) && raw.(string) != p.ID, "invalid-reference")
		p.Supersedes = raw.(string)
	}
	return p
}

func validateSubjects(doc map[string]any) []ProposalSubject {
	list := asArray(doc["subjects"], 256)
	ids := map[string]bool{}
	subjects := make([]ProposalSubject, 0, len(list))
	for _, item := range list {
		s := fields(item, "id sha256 size mediaType", "name inlineBase64")
		size, isInt := integer(s["size"])
		check(isLabel(s["id"]) && isDigest(s["sha256"]) && isInt && size >= 0 && isMediaType(s["mediaType"]))
		subject := ProposalSubject{ID: s["id"].(string), SHA256: s["sha256"].(string), Size: size, MediaType: s["mediaType"].(string)}
		check(!ids[subject.ID], "duplicate-subject")
		ids[subject.ID] = true
		if raw, has := s["name"]; has {
			name, ok := str(raw)
			check(ok)
			for _, r := range name {
				check(!unicode.IsControl(r) && r != '/' && r != '\\')
			}
			check(len(name) <= 255, "resource-limit")
			subject.Name = name
		}
		if raw, has := s["inlineBase64"]; has {
			data := decodeBase64(raw, -1)
			check(int64(len(data)) == size && digestOf(data) == subject.SHA256, "content-mismatch")
			subject.Inline, subject.HasInline = data, true
		}
		subjects = append(subjects, subject)
	}
	return subjects
}

func validateTerms(doc map[string]any, subjects []ProposalSubject) ProposalTerms {
	t := asObject(doc["terms"])
	if t["mode"] == "inline" {
		fields(t, "mode mediaType text", "")
		mediaType, _ := str(t["mediaType"])
		text, isText := str(t["text"])
		check((mediaType == "text/plain" || mediaType == "text/markdown") && isText && len(text) > 0)
		check(len(text) <= 256*1024, "resource-limit")
		return ProposalTerms{Mode: "inline", MediaType: mediaType, Text: text}
	}
	fields(t, "mode subjectId", "")
	check(t["mode"] == "subject")
	id, _ := str(t["subjectId"])
	found := false
	for _, s := range subjects {
		found = found || s.ID == id
	}
	check(isLabel(t["subjectId"]) && found, "invalid-reference")
	return ProposalTerms{Mode: "subject", SubjectID: id}
}

func validateParties(doc map[string]any) ([]ProposalParty, ProposalFormation, string) {
	list := asArray(doc["parties"], 256)
	check(len(list) >= 2)
	seen := map[string]bool{}
	roles := map[string]int{}
	parties := make([]ProposalParty, 0, len(list))
	for _, item := range list {
		m := fields(item, "did role", "displayName")
		party := ProposalParty{DID: checkDID(m["did"])}
		check(!seen[party.DID], "duplicate-party")
		seen[party.DID] = true
		check(isLabel(m["role"]))
		party.Role = m["role"].(string)
		roles[party.Role]++
		if raw, has := m["displayName"]; has {
			name, ok := str(raw)
			check(ok && len(name) > 0 && !hasControl(name))
			check(runeLen(name) <= 200, "resource-limit")
			party.DisplayName = name
		}
		parties = append(parties, party)
	}
	proposer := ""
	if raw, has := doc["proposer"]; has {
		proposer = checkDID(raw)
		check(seen[proposer], "party-unlisted")
	}
	f := asObject(doc["formation"])
	formation := ProposalFormation{}
	mode, _ := f["mode"].(string)
	switch mode {
	case "all":
		fields(f, "mode", "")
		formation.Mode = mode
	case "threshold":
		fields(f, "mode minAccept", "")
		n, ok := integer(f["minAccept"])
		check(ok && n >= 1 && n <= int64(len(parties)), "invalid-formation")
		formation.Mode, formation.MinAccept = mode, int(n)
	case "roles":
		fields(f, "mode required", "")
		required := asObject(f["required"])
		check(len(required) > 0, "invalid-formation")
		formation.Mode, formation.Required = mode, map[string]int{}
		for role, raw := range required {
			n, ok := integer(raw)
			check(ok && n >= 1 && n <= int64(roles[role]), "invalid-formation")
			formation.Required[role] = int(n)
		}
	default:
		fail("invalid-formation")
	}
	return parties, formation, proposer
}
