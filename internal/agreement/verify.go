package agreement

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"os"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/grant"
	"github.com/tik-choco/tc-sign/internal/sign"
	"github.com/tik-choco/tc-sign/internal/timestamp"
)

const clockSkew = 5 * time.Minute

// ContentOpener は対象の実データを読み込むための関数です。呼び出しごとに先頭から読める新しい Reader を返します。
type ContentOpener func() (io.ReadCloser, error)

// ContentBytes はメモリ上のバイト列を対象の実データとして渡します。
func ContentBytes(data []byte) ContentOpener {
	return func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	}
}

// ContentFile はファイルを対象の実データとして渡します。ファイルはストリームで読み、全体を保持しません。
func ContentFile(path string) ContentOpener {
	return func() (io.ReadCloser, error) {
		return os.Open(path)
	}
}

// TimestampVerifier は RFC 3161 TimeStampToken をオフラインで検証し、genTime を返します。
// 不合格のトークンは error で表します。
type TimestampVerifier func(token []byte, digest [32]byte, roots *x509.CertPool, now time.Time) (time.Time, error)

func builtinTimestampVerifier(token []byte, digest [32]byte, roots *x509.CertPool, now time.Time) (time.Time, error) {
	info, err := timestamp.Verify(token, digest, roots, now)
	return info.GenTime, err
}

// PartyRef は期待する当事者(DID と役割)です。表示名は照合に使いません。
type PartyRef struct {
	DID  string
	Role string
}

// Options は検証者自身が選ぶ trust policy と評価時刻です(§6.1)。束が宣言・緩和することはできません。
// ゼロ値は「指定なし」を表します。スライス・マップは nil なら未指定、空でも nil でなければ指定ありです。
type Options struct {
	// Now は評価時刻です。ゼロ値なら現在時刻です。ミリ秒に切り捨てます。
	Now time.Time

	// ExpectedAgreementID は信頼できる別経路で得た合意 ID です。
	ExpectedAgreementID string

	// PreviousProposals は手元にある旧提案(合意 ID → 提案の生 JSON)です。
	PreviousProposals map[string][]byte

	// ExpectedParties は期待する当事者の完全な集合です。指定すると提案と完全に一致することを要求します。
	ExpectedParties []PartyRef

	// AllowedPurposes は許可する用途のリストです。
	AllowedPurposes []string

	// RequireTimestamp は全意思表示に確認済みの時刻証明を要求します。提案の timePolicy を強化できますが緩和はできません。
	RequireTimestamp bool

	// TimestampVerifier が nil なら内蔵の RFC 3161 検証器を使います。
	TimestampVerifier TimestampVerifier

	// NoTimestampVerifier を true にすると、時刻証明の検証能力がないものとして扱います(timestamp-unsupported)。
	NoTimestampVerifier bool

	// TSARoots は独立に入手した TSA ルート証明書(PEM、または DER)です。
	TSARoots [][]byte

	// Signers は署名者の一覧の内容です。nil なら本人照合をしません。
	Signers []byte

	// Revocations は検証者が知っている失効文書の生の JSON です。束の中のものと和集合にします。
	Revocations [][]byte

	// States は検証者が知っている状態記録(mist-state)の生の JSON です。束の中のものと和集合にします。
	States [][]byte

	// Verifier は検証者自身の DID です。使える相手を限った Grant を確かめるときに使います。
	Verifier string

	// DirectOnly が true なら、Grant を使った意思表示を算入しません。
	DirectOnly bool

	// RequireContent が true なら全対象の実データの確認が必要です。
	RequireContent bool

	// Contents は subjectId ごとの対象の実データです。
	Contents map[string]ContentOpener
}

type policy struct {
	Options
	now       time.Time
	roots     *x509.CertPool
	rootCount int
	verifier  TimestampVerifier
	signers   []sign.AllowedSigner
	previous  map[string]*Proposal
}

func parseRoots(inputs [][]byte) *x509.CertPool {
	check(len(inputs) <= 1024, "invalid-policy")
	pool := x509.NewCertPool()
	count := 0
	total := 0
	for _, input := range inputs {
		check(len(input) > 0 && len(input) <= timestamp.MaxRootFileSize, "invalid-policy")
		total += len(input)
		check(total <= 16*timestamp.MaxRootFileSize, "invalid-policy")
		if input[0] == 0x30 {
			cert, err := x509.ParseCertificate(input)
			check(err == nil, "invalid-policy")
			pool.AddCert(cert)
			count++
			continue
		}
		found := 0
		rest := input
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			check(err == nil, "invalid-policy")
			pool.AddCert(cert)
			found++
		}
		check(found > 0, "invalid-policy")
		count += found
		check(count <= 4096, "invalid-policy")
	}
	return pool
}

// preparePolicy はローカルの入力を検査します。束から来た値は使いません。
func preparePolicy(o Options) *policy {
	p := &policy{Options: o}
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	p.now = now.UTC().Truncate(time.Millisecond)
	check(p.now.Year() >= 1 && p.now.Year() <= 9999, "invalid-policy")
	check(o.ExpectedAgreementID == "" || isContentID(o.ExpectedAgreementID), "invalid-policy")
	if o.ExpectedParties != nil {
		seen := map[string]bool{}
		for _, party := range o.ExpectedParties {
			_, err := didkey.ToPublicKey(party.DID)
			check(err == nil && isLabel(party.Role) && !seen[party.DID], "invalid-policy")
			seen[party.DID] = true
		}
	}
	for _, purpose := range o.AllowedPurposes {
		check(isNamespaced(purpose), "invalid-policy")
	}
	switch {
	case o.NoTimestampVerifier:
	case o.TimestampVerifier != nil:
		p.verifier = o.TimestampVerifier
	default:
		p.verifier = builtinTimestampVerifier
	}
	// 設定した信頼の起点が壊れているのは、署名が正しい意思表示への不利な証拠ではなく入力の誤りです。
	// 検証能力がない場合も、ルートが渡されたこと自体は rootCount に残し、timestamp-unsupported の判定に使う。
	p.rootCount = len(o.TSARoots)
	if p.verifier != nil && p.rootCount > 0 {
		p.roots = parseRoots(o.TSARoots)
	}
	if o.Signers != nil {
		signers, err := sign.ParseAllowedSigners(o.Signers)
		check(err == nil, "invalid-signers")
		p.signers = signers
	}
	p.previous = map[string]*Proposal{}
	for key, raw := range o.PreviousProposals {
		doc, err := ParseProposal(raw)
		check(err == nil && doc.ID == key, "invalid-policy")
		p.previous[key] = doc
	}
	return p
}

// checkedHistory は supersedes の鎖を手元の旧提案でたどれたかを返します(§3.3)。
func checkedHistory(p *Proposal, previous map[string]*Proposal) bool {
	seen := map[string]bool{p.ID: true}
	id := p.Supersedes
	for id != "" {
		check(!seen[id], "invalid-reference")
		seen[id] = true
		parent, ok := previous[id]
		if !ok {
			return false
		}
		id = parent.Supersedes
	}
	return true
}

func (p *policy) checkExpectations(proposal *Proposal) {
	check(p.ExpectedAgreementID == "" || p.ExpectedAgreementID == proposal.ID, "expect-mismatch")
	if p.ExpectedParties != nil {
		ok := len(p.ExpectedParties) == len(proposal.Parties)
		for _, expected := range p.ExpectedParties {
			party, found := proposal.Party(expected.DID)
			ok = ok && found && party.Role == expected.Role
		}
		check(ok, "expect-mismatch")
	}
	if p.AllowedPurposes != nil {
		allowed := false
		for _, purpose := range p.AllowedPurposes {
			allowed = allowed || purpose == proposal.Purpose
		}
		check(allowed, "purpose-not-allowed")
	}
	for id := range p.Contents {
		_, found := proposal.Subject(id)
		check(found, "invalid-policy")
	}
}

// revocationRow は 1 件の失効(leaf ごと)です。
type revocationRow struct {
	issuer    string
	revokedAt time.Time
	reason    *string
}

// indexRevocations は失効文書を leaf で引けるようにします。同じ文書が束とローカルの両方から来ても 1 件にまとめ、
// 走査順を固定して、同時刻の失効の表示理由を決めます。
func indexRevocations(docs []sign.ParsedRevocation) map[string][]revocationRow {
	byKey := map[string]sign.ParsedRevocation{}
	for _, doc := range docs {
		entries := make([]any, 0, len(doc.Revoked))
		for _, entry := range doc.Revoked {
			item := map[string]any{"leaf": entry.Leaf, "revokedAt": formatInstant(entry.RevokedAt)}
			if entry.Reason != nil {
				item["reason"] = *entry.Reason
			}
			entries = append(entries, item)
		}
		derived := map[string]any{"issuer": doc.Issuer, "issuedAt": doc.IssuedAt, "revoked": entries}
		byKey[string(canonical(derived))] = doc
	}
	index := map[string][]revocationRow{}
	for _, key := range sortedKeys(byKey) {
		doc := byKey[key]
		for _, entry := range doc.Revoked {
			row := revocationRow{issuer: doc.Issuer, revokedAt: entry.RevokedAt, reason: entry.Reason}
			index[entry.Leaf] = append(index[entry.Leaf], row)
		}
	}
	return index
}

func localRevocations(p *policy) []sign.ParsedRevocation {
	docs := make([]sign.ParsedRevocation, 0, len(p.Revocations))
	for _, raw := range p.Revocations {
		doc, err := sign.ParseRevocation(raw)
		if err != nil {
			// ローカル入力の誤りなので、束の不整合(invalid)ではなく error です。
			failWith(&Error{Code: "invalid-revocation", Message: "失効文書が正しくありません", Status: StatusError})
		}
		docs = append(docs, doc)
	}
	return docs
}

// collectStates は束と検証者の状態記録を合わせます。検証者の記録で見た失効や衝突は、束に無くても適用します。
func collectStates(p *policy, b *inspected) *grant.States {
	states := &grant.States{}
	for _, raw := range p.States {
		if _, _, err := states.Add(raw, p.now); err != nil {
			failWith(&Error{Code: "invalid-state", Message: newError("invalid-state").Message, Status: StatusError})
		}
	}
	for _, key := range sortedKeys(b.evidence.states) {
		_, _, err := states.Add(canonical(b.evidence.states[key]), p.now)
		check(err == nil, "invalid-state")
	}
	return states
}

func (p *policy) inspectContents(b *inspected) []ContentResult {
	results := make([]ContentResult, 0, len(b.proposal.Subjects))
	for _, s := range b.proposal.Subjects {
		_, attached := b.evidence.contents[s.ID]
		present := s.HasInline || attached
		mismatch := b.mismatches[s.ID]
		if open, ok := p.Contents[s.ID]; ok {
			present = true
			size, sum, err := hashContent(open, s.Size)
			if err != nil {
				fail("content-read-error")
			}
			mismatch = mismatch || size != s.Size || sum != s.SHA256
		}
		status := "verified"
		if mismatch {
			status = "mismatch"
		} else if !present {
			status = "missing"
		}
		results = append(results, ContentResult{SubjectID: s.ID, Status: status})
	}
	return results
}

// hashContent は対象の実データを size を超えない範囲でストリームから読み、バイト数と SHA-256 を返します。
// size を超える場合は不一致になるよう、size+1 バイトまでで読むのをやめます。
func hashContent(open ContentOpener, size int64) (int64, string, error) {
	reader, err := open()
	if err != nil {
		return 0, "", err
	}
	defer reader.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(reader, size+1))
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(hash.Sum(nil)), nil
}

// Verify は証拠束(生の JSON)をオフラインで検証し、判定を返します。
// 検証を完了できなかった場合も panic や error ではなく、Status が invalid / error の Result で返します(§6.5)。
func Verify(bundle []byte, options Options) (result *Result) {
	defer func() {
		if r := recover(); r != nil {
			a, ok := r.(abort)
			if !ok {
				panic(r)
			}
			result = &Result{Status: a.err.Status, Errors: []string{a.err.Code}, DecisionID: a.err.DecisionID}
		}
	}()
	return verify(bundle, options)
}

func verify(bundle []byte, options Options) *Result {
	p := preparePolicy(options)
	b := inspectBundle(bundle)
	proposal, e := b.proposal, b.evidence
	known := append([]sign.ParsedRevocation{}, b.revocations...)
	byLeaf := indexRevocations(append(known, localRevocations(p)...))
	states := collectStates(p, b)
	p.checkExpectations(proposal)
	if proposal.TimePolicy == "timestamp-required" || p.RequireTimestamp || (p.rootCount > 0 && len(e.timestamps) > 0) {
		check(p.verifier != nil, "timestamp-unsupported")
	}
	contents := p.inspectContents(b)
	contentStatus := "verified"
	for _, c := range contents {
		if c.Status == "mismatch" {
			return &Result{Status: StatusInvalid, Errors: []string{"content-mismatch"}, ContentStatus: "mismatch", Contents: contents}
		}
	}
	for _, c := range contents {
		if c.Status == "missing" {
			contentStatus = "missing"
		}
	}
	if contentStatus == "missing" && p.RequireContent {
		return &Result{Status: StatusError, Errors: []string{"missing-content"}, ContentStatus: contentStatus, Contents: contents}
	}

	tokens := map[string][]*timestampItem{}
	for _, key := range sortedKeys(e.timestamps) {
		t := e.timestamps[key]
		tokens[t.DecisionID] = append(tokens[t.DecisionID], t)
	}
	decisions := make([]DecisionResult, 0, len(e.decisions))
	notices := map[string]bool{}
	for _, id := range sortedKeys(e.decisions) {
		d := e.decisions[id]
		root := ""
		if d.Grant != nil || d.Delegation != nil {
			root = d.Party
		}
		result := p.evaluateDecision(proposal, d, tokens[id], byLeaf[d.FromID], root, states)
		decisions = append(decisions, result)
		for _, n := range result.Notices {
			notices[n] = true
		}
	}
	tallied := tally(proposal, decisions)
	deadlinePassed := proposal.ExpiresAt != nil && p.now.After(*proposal.ExpiresAt)
	if !checkedHistory(proposal, p.previous) {
		notices["supersedes-unchecked"] = true
	}
	if len(proposal.Extensions) > 0 {
		notices["unknown-noncritical-extension"] = true
	}
	if len(e.proofs) > 0 {
		notices["unverified-proof"] = true
	}
	for _, party := range tallied.Parties {
		if party.Conflict {
			notices["conflicting-decisions"] = true
		}
	}
	status := StatusPending
	switch {
	case tallied.satisfied:
		status = StatusFormed
	case !tallied.possible:
		status = StatusRejected
	case deadlinePassed:
		status = StatusExpired
	}
	var timeSources, identities []bool
	for _, d := range decisions {
		if d.Eligible {
			timeSources = append(timeSources, d.Time.Source == "timestamp")
			identities = append(identities, d.Identity.Checked)
		}
	}
	evaluation := tallied.Evaluation
	evaluation.AgreementID = proposal.ID
	evaluation.EvaluatedAt = formatInstant(p.now)
	evaluation.DeadlinePassed = deadlinePassed
	evaluation.Decisions = decisions
	evaluation.TimeAssurance = assurance(timeSources, "timestamp", "self-declared")
	evaluation.IdentityAssurance = assurance(identities, "checked", "unchecked")
	evaluation.Notices = sortedKeys(notices)
	return &Result{Status: status, Errors: []string{}, Contents: contents, ContentStatus: contentStatus, Evaluation: &evaluation}
}

func assurance(values []bool, yes, no string) string {
	if len(values) == 0 {
		return "none"
	}
	some, every := false, true
	for _, v := range values {
		some = some || v
		every = every && v
	}
	switch {
	case every:
		return yes
	case some:
		return "mixed"
	}
	return no
}

type votes struct {
	Evaluation
	satisfied, possible bool
}

// tally は適格な意思表示から当事者ごとの有効票(§4.3)と成立条件の充足を計算します。
func tally(p *Proposal, decisions []DecisionResult) votes {
	v := votes{satisfied: true, possible: true}
	v.RoleCounts = map[string]Counts{}
	v.Parties = make([]PartyResult, 0, len(p.Parties))
	for _, party := range p.Parties {
		choices := map[string]bool{}
		ids := []string{}
		for _, d := range decisions {
			if d.Party == party.DID && d.Eligible {
				choices[d.Decision] = true
				ids = append(ids, d.DecisionID)
			}
		}
		negatives := []string{}
		for _, choice := range []string{Reject, Withdraw} {
			if choices[choice] {
				negatives = append(negatives, choice)
			}
		}
		vote := "unanswered"
		switch {
		case len(negatives) > 0:
			vote = "negative"
		case choices[Accept]:
			vote = "accepted"
		}
		bump := func(c *Counts) {
			c.Total++
			switch vote {
			case "negative":
				c.Negative++
			case "accepted":
				c.Accepted++
			default:
				c.Unanswered++
			}
		}
		roleCount := v.RoleCounts[party.Role]
		bump(&roleCount)
		v.RoleCounts[party.Role] = roleCount
		bump(&v.Counts)
		result := PartyResult{DID: party.DID, Role: party.Role, Vote: vote, DecisionIDs: ids, Negatives: negatives}
		result.Conflict = choices[Accept] && len(negatives) > 0
		v.Parties = append(v.Parties, result)
	}
	shortfall := func(minimum int, c Counts) int {
		v.satisfied = v.satisfied && c.Accepted >= minimum
		v.possible = v.possible && c.Accepted+c.Unanswered >= minimum
		return max(0, minimum-c.Accepted)
	}
	switch p.Formation.Mode {
	case "roles":
		missing := map[string]int{}
		for role, n := range p.Formation.Required {
			missing[role] = shortfall(n, v.RoleCounts[role])
		}
		v.MissingRequirements = missing
	case "all":
		v.MissingRequirements = shortfall(v.Counts.Total, v.Counts)
	default:
		v.MissingRequirements = shortfall(p.Formation.MinAccept, v.Counts)
	}
	return v
}

// timeInfo は意思表示の判定時刻 t の出どころです。hasAt が false なら t は決まっていません。
type timeInfo struct {
	source      string
	status      string
	at          time.Time
	hasAt       bool
	atText      string
	tokenDigest string
	rejected    []string
}

func (t timeInfo) report() TimeReport {
	return TimeReport{Source: t.source, Status: t.status, At: t.atText, TokenDigest: t.tokenDigest, RejectedTokens: t.rejected}
}

// evaluateTime は意思表示の判定時刻 t を決めます(§6.2)。
func (p *policy) evaluateTime(d *Decision, tokens []*timestampItem) timeInfo {
	rejected := []string{}
	if len(tokens) == 0 || p.rootCount == 0 {
		info := timeInfo{source: "self-declared", status: "none", at: d.SignedAt, hasAt: true, rejected: rejected}
		info.atText, _ = d.Doc["signedAt"].(string)
		if len(tokens) > 0 {
			info.status = "unverified"
		}
		return info
	}
	check(p.verifier != nil, "timestamp-unsupported")
	var digest [32]byte
	raw, _ := hex.DecodeString(d.ID[len("sha256:"):])
	copy(digest[:], raw)
	var best *timeInfo
	for _, token := range tokens {
		genTime, err := p.verifier(token.Token, digest, p.roots, p.now)
		if err == nil && !genTime.After(p.now.Add(clockSkew)) {
			genTime = genTime.UTC()
			// 確認済みのもののうち最も早い genTime を採用する。同時刻なら走査順(トークンの SHA-256 順)で先のもの。
			if best == nil || genTime.Before(best.at) {
				best = &timeInfo{source: "timestamp", status: "verified", at: genTime, hasAt: true, tokenDigest: token.TokenDigest}
				best.atText = genTime.Format("2006-01-02T15:04:05.999999999") + "Z"
			}
			continue
		}
		rejected = append(rejected, token.TokenDigest)
	}
	if best != nil {
		best.rejected = rejected
		return *best
	}
	return timeInfo{source: "none", status: "invalid", rejected: rejected}
}

// matchSigner は署名者の一覧から当事者の行を探します(§6.4)。
// 委任された署名は leaf を空にして、leaf だけの行が root の本人性を証明しないようにします。
func matchSigner(entries []sign.AllowedSigner, leaf, root string, at time.Time) (matched *sign.AllowedSigner, periodChecked bool, reasons []string) {
	add := func(code string) {
		for _, r := range reasons {
			if r == code {
				return
			}
		}
		reasons = append(reasons, code)
	}
	for i, entry := range entries {
		if entry.DID != leaf && entry.DID != root {
			continue
		}
		if entry.DID != leaf && !entry.Root {
			add("signer-root-required")
			continue
		}
		// types を省略した行は従来どおり tc-sign:signature だけを認める(合意には新しい type の明示が必要)。
		allowed := false
		for _, t := range entry.Types {
			allowed = allowed || t == DecisionType
		}
		if !allowed {
			add("signer-type-mismatch")
			continue
		}
		periodChecked = periodChecked || entry.ValidAfter != nil || entry.ValidBefore != nil
		if (entry.ValidAfter != nil && at.Before(*entry.ValidAfter)) || (entry.ValidBefore != nil && at.After(*entry.ValidBefore)) {
			add("signer-outside-period")
			continue
		}
		return &entries[i], periodChecked, nil
	}
	if len(reasons) == 0 {
		add("signer-unlisted")
	}
	return nil, periodChecked, reasons
}

func (p *policy) evaluateDecision(proposal *Proposal, d *Decision, tokens []*timestampItem, rows []revocationRow, root string, states *grant.States) DecisionResult {
	t := p.evaluateTime(d, tokens)
	reasons := map[string]bool{}
	notices := map[string]bool{}
	if len(t.rejected) > 0 {
		notices["timestamp-token-rejected"] = true
	}
	if t.source == "self-declared" {
		notices["self-declared-time"] = true
	}
	if d.SignedAt.After(p.now.Add(clockSkew)) {
		reasons["future-signed-at"] = true
	}
	if t.status == "invalid" {
		reasons["timestamp-invalid"] = true
	}
	if t.source == "timestamp" && t.hasAt {
		if d.SignedAt.After(t.at.Add(clockSkew)) {
			reasons["timestamp-time-conflict"] = true
		}
		if t.at.Sub(d.SignedAt) >= time.Hour {
			notices["timestamp-late"] = true
		}
	} else if proposal.TimePolicy == "timestamp-required" || p.RequireTimestamp {
		reasons["timestamp-required"] = true
	}

	timeProven := t.source == "timestamp"
	var grantReport *GrantReport
	var delegation *DelegationReport
	switch {
	case d.Grant != nil:
		grantReport = &GrantReport{Issuer: d.Party}
		if t.hasAt {
			grantReport.Reason = verifyGrant(d, t.at, timeProven, p.Verifier, states)
			valid := grantReport.Reason == ""
			grantReport.Valid = &valid
			if !valid {
				reasons["invalid-grant"] = true
			}
		}
	case d.Delegation != nil:
		// 旧形式の委任は用途を示さないので、期間や署名が正しくても票に数えない。読む設定も置かない。
		valid := false
		delegation = &DelegationReport{Root: root, Valid: &valid}
		reasons["legacy-delegation"] = true
	case t.hasAt && states.Stopped(d.Party, "", t.at, timeProven) != "":
		reasons["signer-stopped"] = true
	}
	if p.DirectOnly && (d.Grant != nil || d.Delegation != nil) {
		reasons["delegation-not-allowed"] = true
	}

	// 失効は主張された当事者と fromId の組に適用する(Grant や委任が無効でも確認する)。別の root が出したものは注意だけ。
	var revocation *RevocationReport
	var earliest time.Time
	revocationNotices := []RevocationNotice{}
	for _, row := range rows {
		if row.issuer != root {
			revocationNotices = append(revocationNotices, RevocationNotice{Issuer: row.issuer, RevokedAt: formatInstant(row.revokedAt), Reason: row.reason})
		} else if revocation == nil || row.revokedAt.Before(earliest) {
			earliest = row.revokedAt
			revocation = &RevocationReport{Issuer: row.issuer, RevokedAt: formatInstant(row.revokedAt), Reason: row.reason}
		}
	}
	if revocation != nil {
		revocation.BeforeRevocation = t.source == "timestamp" && t.hasAt && t.at.Before(earliest)
		if !revocation.BeforeRevocation {
			if t.source == "timestamp" {
				reasons["revoked-at-or-after"] = true
			} else {
				reasons["revoked-without-timestamp"] = true
			}
		}
	}
	if len(revocationNotices) > 0 {
		notices["revocation-reported-by-other-root"] = true
	}
	if proposal.ExpiresAt != nil {
		end := *proposal.ExpiresAt
		if d.SignedAt.After(end) || (t.hasAt && t.at.After(end)) {
			reasons["decision-after-deadline"] = true
		}
	}

	identity := IdentityReport{}
	if p.signers != nil && t.hasAt && d.Delegation == nil && (grantReport == nil || *grantReport.Valid) {
		leaf := d.Party
		if d.Grant != nil {
			leaf = ""
		}
		matched, periodChecked, codes := matchSigner(p.signers, leaf, d.Party, t.at)
		if matched != nil {
			identity = IdentityReport{Checked: true, Name: matched.Name}
			if periodChecked && t.source == "self-declared" {
				notices["signer-period-self-declared"] = true
			}
		} else {
			for _, code := range codes {
				reasons[code] = true
			}
		}
	}
	if !identity.Checked {
		notices["identity-unchecked"] = true
	}
	if len(d.Extensions) > 0 {
		notices["unknown-noncritical-extension"] = true
	}

	var result DecisionResult
	result.DecisionID = d.ID
	result.Decision = d.Decision
	result.Party = d.Party
	result.FromID = d.FromID
	result.SignatureValid = true
	result.Eligible = len(reasons) == 0
	result.Time = t.report()
	result.Grant = grantReport
	result.Delegation = delegation
	result.Identity = identity
	result.Revocation = revocation
	result.RevocationNotices = revocationNotices
	result.Exclusions = sortedKeys(reasons)
	result.Notices = sortedKeys(notices)
	return result
}

// VerifyDecision は意思表示 1 件の適格性を、提案と添付だけで検証します。
// 束・提案・意思表示が検査を通らないときは *Error を返します。
func VerifyDecision(proposal, decision []byte, options Options, attachments Attachments) (result *DecisionResult, err error) {
	defer recoverError(&err)
	doc := buildBundleDoc(proposal, [][]byte{decision}, attachments)
	verified := Verify(canonical(doc), options)
	if verified.Evaluation == nil {
		code := verified.Errors[0]
		failWith(&Error{Code: code, Message: newError(code).Message, Status: verified.Status, DecisionID: verified.DecisionID})
	}
	return &verified.Decisions[0], nil
}
