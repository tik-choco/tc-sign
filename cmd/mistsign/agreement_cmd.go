package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tik-choco/tc-sign/internal/agreement"
	"github.com/tik-choco/tc-sign/internal/envvar"
	"github.com/tik-choco/tc-sign/internal/fileio"
	"github.com/tik-choco/tc-sign/internal/grant"
	"github.com/tik-choco/tc-sign/internal/keystore"
	"github.com/tik-choco/tc-sign/internal/sign"
	"github.com/tik-choco/tc-sign/internal/visible"
)

const (
	decisionExtension = ".msdecision"
	bundleExtension   = ".msbundle"
)

// errAgreementNotFormed は合意を検証できたが成立していない(pending / rejected / expired / invalid)ことを表します。
var errAgreementNotFormed = errors.New("合意は成立していません")

// readAgreementFile は合意の文書を上限まで読み込みます。
func readAgreementFile(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("通常のファイルではありません: %s", path)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("ファイルが大きすぎます(上限 %d バイト): %s", limit, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("ファイルが大きすぎます(上限 %d バイト): %s", limit, path)
	}
	return data, nil
}

// agreementKind は、ファイルが合意の提案・意思表示・束なら、その type を返します。それ以外は空です。
func agreementKind(path string) string {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case agreement.Extension:
		return agreement.Type
	case bundleExtension:
		return agreement.BundleType
	case decisionExtension:
		return agreement.DecisionType
	case ".tcsig":
		return ""
	}
	if info.Size() > agreement.BundleLimit {
		return ""
	}
	// JSON のオブジェクトで始まらないファイル(署名する通常のファイルなど)は全体を読みません。
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	var first [64]byte
	n, _ := io.ReadFull(f, first[:])
	if !strings.HasPrefix(strings.TrimLeft(string(first[:n]), " \t\r\n"), "{") {
		return ""
	}
	rest, err := io.ReadAll(io.LimitReader(f, agreement.BundleLimit))
	if err != nil {
		return ""
	}
	data := append(first[:n:n], rest...)
	var head struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(data, &head) != nil {
		return ""
	}
	switch head.Type {
	case agreement.Type, agreement.BundleType, agreement.DecisionType:
		return head.Type
	}
	return ""
}

func agreementError(err error) error {
	if e, ok := agreement.AsError(err); ok {
		return fmt.Errorf("%s (%s)", e.Message, e.Code)
	}
	return err
}

// subjectPath は、提案ファイルと同じディレクトリにある対象ファイルのパスを返します。見つからなければ空です。
func subjectPath(dir string, subject agreement.ProposalSubject) string {
	if subject.Name == "" {
		return ""
	}
	path, err := sign.SignatureTarget(filepath.Join(dir, "x"), subject.Name)
	if err != nil {
		return ""
	}
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return ""
	}
	return path
}

func printProposal(w io.Writer, p *agreement.Proposal) {
	fmt.Fprintln(w, "合意 ID:", p.ID)
	fmt.Fprintln(w, "用途:", p.Purpose)
	if p.Proposer != "" {
		fmt.Fprintln(w, "依頼者:", p.Proposer)
	}
	fmt.Fprintln(w, "作成日時(依頼者の申告):", p.CreatedAt.UTC().Format("2006-01-02T15:04:05.000Z"))
	if p.ExpiresAt != nil {
		fmt.Fprintln(w, "回答の期限:", p.ExpiresAt.UTC().Format("2006-01-02T15:04:05.000Z"))
	}
	for _, s := range p.Subjects {
		name := s.Name
		if name == "" {
			name = "(名前なし)"
		}
		fmt.Fprintf(w, "対象 %s: %s(%d バイト、%s、SHA-256 %s)\n", s.ID, visible.Text(name), s.Size, s.MediaType, s.SHA256)
	}
	if p.Terms.Mode == "inline" {
		fmt.Fprintln(w, "条件:", visible.Text(p.Terms.Text))
	} else {
		fmt.Fprintln(w, "条件: 対象", p.Terms.SubjectID, "の内容")
	}
	for _, party := range p.Parties {
		label := party.DID
		if party.DisplayName != "" {
			label += " (" + visible.Text(party.DisplayName) + "、自己申告)"
		}
		fmt.Fprintf(w, "当事者 [%s]: %s\n", party.Role, label)
	}
}

// runDecide は提案への意思表示(accept / reject / withdraw)を自分の鍵で署名します。
func runDecide(decision string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flags(stderr)
	var output, comment, passwordFile, store, statePath string
	var noDelegation bool
	fs.StringVar(&output, "o", "", "出力先")
	fs.StringVar(&comment, "comment", "", "コメント")
	fs.StringVar(&passwordFile, "password-file", "", "パスワードファイル")
	fs.StringVar(&store, "keystore", "", "鍵ストア")
	fs.BoolVar(&noDelegation, "no-delegation", false, "Grant を使わない")
	fs.StringVar(&statePath, "state", "", "Grant の発行者の状態記録")
	if err := parseFlags(fs, args, 1); err != nil {
		return err
	}
	commentSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "comment" {
			commentSet = true
		}
	})
	input := fs.Arg(0)
	raw, err := readAgreementFile(input, agreement.ProposalLimit)
	if err != nil {
		return err
	}
	p, err := agreement.ParseProposal(raw)
	if err != nil {
		return agreementError(err)
	}
	if output == "" {
		output = strings.TrimSuffix(input, agreement.Extension) + decisionExtension
	}
	if err := ensureNotExists(output); err != nil {
		return err
	}
	now := time.Now()
	if p.ExpiresAt != nil && now.After(*p.ExpiresAt) {
		return errors.New("回答の期限を過ぎています")
	}

	fmt.Fprintln(stderr, "依頼の内容:")
	printProposal(stderr, p)
	// 対象ファイルが手元にあれば、提案に記録された大きさと SHA-256 と一致することを確かめます。
	for _, s := range p.Subjects {
		path := subjectPath(filepath.Dir(input), s)
		if path == "" {
			if !s.HasInline {
				fmt.Fprintf(stderr, "注意: 対象 %s のファイルが提案ファイルと同じ場所に見つからないため、中身を確認していません\n", s.ID)
			}
			continue
		}
		size, digest, err := sign.HashFile(path)
		if err != nil {
			return err
		}
		if size != s.Size || digest != s.SHA256 {
			return fmt.Errorf("対象ファイル %s の内容が依頼と一致しません(依頼の後に変更されたか、別のファイルです)", path)
		}
		fmt.Fprintf(stderr, "対象 %s: %s の内容が依頼と一致しました\n", s.ID, visible.Text(path))
	}

	dir, err := keystore.Path(store)
	if err != nil {
		return err
	}
	did, err := keystore.ReadDID(dir)
	if err != nil {
		return err
	}
	// 自分の DID が当事者なら直接署名します。そうでなく、agreement の Grant の発行者が当事者なら Grant を添付します。
	var signingGrant map[string]any
	var state []byte
	party := did
	if _, ok := p.Party(did); !ok {
		if !noDelegation {
			signingGrant, err = activeGrant(dir, did, grant.Agreement, now, stderr)
			if err != nil {
				return err
			}
		}
		issuer, _ := signingGrant["iss"].(string)
		if _, ok := p.Party(issuer); !ok || issuer == "" {
			return fmt.Errorf("あなたの DID(%s)は、この依頼の当事者ではありません。当事者の代わりに回答するには、用途が agreement の Grant が必要です(mistl key link-mistsign --agreement)", did)
		}
		if statePath == "" {
			return errors.New("Grant で回答するには、発行者の状態記録を --state で指定してください")
		}
		if state, err = sign.ReadState(statePath); err != nil {
			return err
		}
		party = issuer
	}

	id, err := unlockKey(dir, passwordFile, stdin, stderr)
	if err != nil {
		return err
	}
	defer clear(id.PrivateKey)
	var includedComment *string
	if commentSet {
		includedComment = &comment
	}
	document, decisionID, err := agreement.SignDecision(raw, id.PrivateKey, party, decision, now, includedComment, signingGrant, state)
	if err != nil {
		return agreementError(err)
	}
	if err := fileio.WriteExclusive(output, document, 0644); err != nil {
		return err
	}
	if signingGrant != nil {
		fmt.Fprintln(stderr, "注意: 検証には状態記録も必要です。意思表示と一緒に渡し、mistsign bundle --state で束に入れてください")
	}
	_, err = fmt.Fprintf(stdout, "完了: %s\n意思表示: %s\n意思表示 ID: %s\n", visible.Text(output), decisionLabel(decision), decisionID)
	return err
}

func decisionLabel(decision string) string {
	switch decision {
	case "accept":
		return "同意"
	case "reject":
		return "拒否"
	case "withdraw":
		return "取り下げ"
	}
	return decision
}

// runBundle は提案と意思表示を 1 つの証拠束(.msbundle)にまとめます。入力に束を含めると合成します。
func runBundle(args []string, stdout, stderr io.Writer) error {
	fs := flags(stderr)
	var output string
	var revocations, states revocationPaths
	fs.StringVar(&output, "o", "", "出力先")
	fs.Var(&revocations, "revocations", "添付する失効文書(複数回指定可)")
	fs.Var(&states, "state", "添付する状態記録(複数回指定可)")
	if err := parseOptions(fs, args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("提案ファイル(または束)と意思表示のファイルを指定してください")
	}
	var proposal []byte
	var proposalPath string
	var decisions, bundles [][]byte
	for _, path := range fs.Args() {
		kind := agreementKind(path)
		var limit int64 = agreement.ProposalLimit
		switch kind {
		case agreement.BundleType:
			limit = agreement.BundleLimit
		case agreement.DecisionType:
			limit = agreement.DecisionLimit
		case agreement.Type:
		default:
			return fmt.Errorf("合意の提案・意思表示・束のファイルではありません: %s", path)
		}
		data, err := readAgreementFile(path, limit)
		if err != nil {
			return err
		}
		switch kind {
		case agreement.BundleType:
			bundles = append(bundles, data)
		case agreement.DecisionType:
			decisions = append(decisions, data)
		default:
			if proposal != nil {
				return errors.New("提案ファイルは 1 つだけ指定してください")
			}
			proposal, proposalPath = data, path
		}
	}
	var attachments agreement.Attachments
	for _, path := range revocations {
		data, err := sign.ReadRevocation(path)
		if err != nil {
			return err
		}
		attachments.Revocations = append(attachments.Revocations, data)
	}
	var err error
	if attachments.States, err = readStates(states); err != nil {
		return err
	}
	if proposal == nil {
		if len(bundles) == 0 {
			return errors.New("提案ファイルか束を指定してください")
		}
		if len(decisions) > 0 || len(attachments.Revocations) > 0 || len(attachments.States) > 0 {
			return errors.New("意思表示・失効文書・状態記録を加えるときは、提案ファイルも指定してください")
		}
	}
	var parts [][]byte
	if proposal != nil {
		created, err := agreement.CreateBundle(proposal, decisions, attachments)
		if err != nil {
			return agreementError(err)
		}
		parts = append(parts, created.Encode())
	}
	parts = append(parts, bundles...)
	merged, err := agreement.MergeBundles(parts)
	if err != nil {
		return agreementError(err)
	}
	if output == "" {
		if proposalPath == "" {
			return errors.New("束だけを合成するときは -o で出力先を指定してください")
		}
		output = strings.TrimSuffix(proposalPath, agreement.Extension) + bundleExtension
	}
	if err := fileio.WriteExclusive(output, merged.Encode(), 0644); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "完了: %s\n合意 ID: %s\n", visible.Text(output), merged.AgreementID)
	return err
}

// runAgreementVerify は合意(束、または提案と意思表示)を検証します。ネットワークには接続しません。
func runAgreementVerify(args []string, stdout, stderr io.Writer) error {
	fs := flags(stderr)
	var decisionPaths, revocationFiles, states revocationPaths
	var signersFile, tsaRoots, expect string
	var asJSON, requireTimestamp, requireContent, directOnly bool
	var verifier string
	fs.Var(&decisionPaths, "decision", "意思表示のファイル(複数回指定可)")
	fs.Var(&revocationFiles, "revocations", "失効文書(複数回指定可)")
	fs.Var(&states, "state", "状態記録(複数回指定可)")
	fs.StringVar(&signersFile, "signers", "", "署名者の一覧のファイル")
	fs.StringVar(&tsaRoots, "tsa-roots", "", "信頼する TSA ルート証明書の PEM ファイル")
	fs.StringVar(&expect, "expect", "", "期待する合意 ID")
	fs.BoolVar(&asJSON, "json", false, "検証結果を JSON で出力")
	fs.BoolVar(&requireTimestamp, "require-timestamp", false, "確認済みの時刻証明を必須にする")
	fs.BoolVar(&requireContent, "require-content", false, "全対象の実データの確認を必須にする")
	fs.StringVar(&verifier, "verifier", "", "検証者自身の DID(使える相手を限った Grant の確認用)")
	fs.BoolVar(&directOnly, "direct-only", false, "Grant を使った意思表示を数えない(当事者本人の鍵の署名だけを認める)")
	if err := parseFlags(fs, args, 1); err != nil {
		return err
	}
	tsaRootsSet, verifierSet := false, false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "tsa-roots":
			tsaRootsSet = true
		case "verifier":
			verifierSet = true
		}
	})
	if err := checkVerifier(verifier, verifierSet); err != nil {
		return err
	}
	input := fs.Arg(0)
	kind := agreementKind(input)
	var bundle []byte
	switch kind {
	case agreement.BundleType:
		data, err := readAgreementFile(input, agreement.BundleLimit)
		if err != nil {
			return err
		}
		if len(decisionPaths) > 0 {
			merged, err := mergeDecisions(data, decisionPaths)
			if err != nil {
				return err
			}
			data = merged
		}
		bundle = data
	case agreement.Type:
		proposal, err := readAgreementFile(input, agreement.ProposalLimit)
		if err != nil {
			return err
		}
		var decisions [][]byte
		for _, path := range decisionPaths {
			data, err := readAgreementFile(path, agreement.DecisionLimit)
			if err != nil {
				return err
			}
			decisions = append(decisions, data)
		}
		created, err := agreement.CreateBundle(proposal, decisions, agreement.Attachments{})
		if err != nil {
			return agreementError(err)
		}
		bundle = created.Encode()
	case agreement.DecisionType:
		return errors.New("意思表示のファイルは、提案ファイルと一緒に mistsign verify --decision 意思表示 提案 のように指定してください")
	default:
		return fmt.Errorf("合意の提案・束のファイルではありません: %s", input)
	}

	fmt.Fprintln(stderr, "検証:", visible.Text(input))
	opts := agreement.Options{ExpectedAgreementID: expect, RequireTimestamp: requireTimestamp, RequireContent: requireContent, DirectOnly: directOnly, Verifier: verifier}
	stateData, err := readStates(states)
	if err != nil {
		return err
	}
	opts.States = stateData
	for _, path := range revocationFiles {
		data, err := sign.ReadRevocation(path)
		if err != nil {
			return err
		}
		opts.Revocations = append(opts.Revocations, data)
	}
	if signersFile != "" {
		data, err := sign.ReadSigners(signersFile)
		if err != nil {
			return err
		}
		opts.Signers = data
	}
	roots, err := tsaRootFiles(tsaRoots, tsaRootsSet)
	if err != nil {
		return err
	}
	opts.TSARoots = roots
	// 束に内容が添付されていない対象は、束と同じ場所にあるファイルと照合します。
	if p, err := bundleProposal(bundle); err == nil {
		for _, s := range p.Subjects {
			if path := subjectPath(filepath.Dir(input), s); path != "" {
				if opts.Contents == nil {
					opts.Contents = map[string]agreement.ContentOpener{}
				}
				opts.Contents[s.ID] = agreement.ContentFile(path)
			}
		}
	}
	result := agreement.Verify(bundle, opts)
	if asJSON {
		if err := json.NewEncoder(stdout).Encode(result); err != nil {
			return err
		}
	} else if err := printAgreementResult(stdout, result); err != nil {
		return err
	}
	switch result.Status {
	case agreement.StatusFormed:
		return nil
	case agreement.StatusError:
		return errors.New("合意を検証できませんでした")
	default:
		return errAgreementNotFormed
	}
}

func mergeDecisions(bundle []byte, decisionPaths []string) ([]byte, error) {
	p, err := bundleProposal(bundle)
	if err != nil {
		return nil, agreementError(err)
	}
	var decisions [][]byte
	for _, path := range decisionPaths {
		data, err := readAgreementFile(path, agreement.DecisionLimit)
		if err != nil {
			return nil, err
		}
		decisions = append(decisions, data)
	}
	extra, err := agreement.CreateBundle(p.Canonical, decisions, agreement.Attachments{})
	if err != nil {
		return nil, agreementError(err)
	}
	merged, err := agreement.MergeBundles([][]byte{bundle, extra.Encode()})
	if err != nil {
		return nil, agreementError(err)
	}
	return merged.Encode(), nil
}

// bundleProposal は束から提案を取り出します(束全体の検査は Verify が行います)。
func bundleProposal(bundle []byte) (*agreement.Proposal, error) {
	var head struct {
		Proposal json.RawMessage `json:"proposal"`
	}
	if err := json.Unmarshal(bundle, &head); err != nil || head.Proposal == nil {
		return nil, errors.New("束に提案がありません")
	}
	return agreement.ParseProposal(head.Proposal)
}

// tsaRootFiles は --tsa-roots か環境変数 MISTSIGN_TSA_ROOTS のルート証明書ファイルを読み込みます。
func tsaRootFiles(flagVal string, flagSet bool) ([][]byte, error) {
	if _, err := loadTSARoots(flagVal, flagSet); err != nil {
		return nil, err
	}
	raw := flagVal
	if !flagSet {
		raw = tsaRootsEnv()
	}
	if raw == "" {
		return nil, nil
	}
	var roots [][]byte
	for _, path := range filepath.SplitList(raw) {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		roots = append(roots, data)
	}
	return roots, nil
}

func statusLabel(status string) string {
	switch status {
	case agreement.StatusFormed:
		return "成立しています"
	case agreement.StatusPending:
		return "まだ成立していません(回答待ち)"
	case agreement.StatusRejected:
		return "成立しません(拒否・取り下げにより、成立条件を満たせません)"
	case agreement.StatusExpired:
		return "成立しません(回答の期限切れ)"
	case agreement.StatusInvalid:
		return "無効です(文書が壊れているか、改ざんされています)"
	}
	return "検証を完了できませんでした"
}

func voteLabel(vote string) string {
	switch vote {
	case "accepted":
		return "同意"
	case "negative":
		return "拒否・取り下げ"
	}
	return "未回答"
}

func printAgreementResult(w io.Writer, r *agreement.Result) error {
	var b strings.Builder
	fmt.Fprintln(&b, "合意は"+statusLabel(r.Status))
	for _, code := range r.Errors {
		fmt.Fprintf(&b, "理由: %s (%s)\n", agreement.Message(code), code)
	}
	if r.DecisionID != "" {
		fmt.Fprintln(&b, "対象の意思表示:", r.DecisionID)
	}
	if e := r.Evaluation; e != nil {
		fmt.Fprintln(&b, "合意 ID:", e.AgreementID)
		fmt.Fprintf(&b, "票: 同意 %d / 拒否・取り下げ %d / 未回答 %d(全 %d)\n", e.Counts.Accepted, e.Counts.Negative, e.Counts.Unanswered, e.Counts.Total)
		for _, party := range e.Parties {
			fmt.Fprintf(&b, "  [%s] %s: %s", party.Role, party.DID, voteLabel(party.Vote))
			if party.Conflict {
				b.WriteString("(同意と拒否・取り下げの両方があります)")
			}
			b.WriteByte('\n')
		}
		if r.Status == agreement.StatusPending {
			if missing := missingLabel(e.MissingRequirements); missing != "" {
				fmt.Fprintln(&b, "成立までに足りない同意:", missing)
			}
		}
		for _, d := range e.Decisions {
			for _, code := range d.Exclusions {
				fmt.Fprintf(&b, "算入しなかった意思表示 %s: %s (%s)\n", d.DecisionID, agreement.Message(code), code)
				if code == "invalid-grant" {
					fmt.Fprintln(&b, "  Grant の判定:", sign.GrantReason(d.Grant.Reason))
				}
			}
		}
		fmt.Fprintln(&b, "時刻の根拠:", timeAssuranceLabel(e.TimeAssurance))
		fmt.Fprintln(&b, "署名者の本人確認:", identityAssuranceLabel(e.IdentityAssurance))
		for _, notice := range e.Notices {
			fmt.Fprintf(&b, "注意: %s (%s)\n", agreement.Message(notice), notice)
		}
	}
	for _, c := range r.Contents {
		fmt.Fprintf(&b, "対象 %s の内容: %s\n", c.SubjectID, contentLabel(c.Status))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func timeAssuranceLabel(value string) string {
	switch value {
	case "timestamp":
		return "時刻証明で確認済み"
	case "self-declared":
		return "署名者の自己申告"
	case "mixed":
		return "時刻証明と自己申告が混在"
	}
	return "なし"
}

func identityAssuranceLabel(value string) string {
	switch value {
	case "checked":
		return "署名者の一覧で確認済み"
	case "unchecked":
		return "未確認(--signers で確認できます)"
	case "mixed":
		return "一部だけ確認済み"
	}
	return "なし"
}

func contentLabel(status string) string {
	switch status {
	case "verified":
		return "依頼と一致"
	case "missing":
		return "未確認(ファイルがありません)"
	case "mismatch":
		return "依頼と一致しません"
	}
	return status
}

func tsaRootsEnv() string { return envvar.Get("TSA_ROOTS") }

// isAgreementInput は、引数の最後(入力パス)が合意の文書かどうかを返します。
func isAgreementInput(args []string) bool {
	return len(args) > 0 && agreementKind(args[len(args)-1]) != ""
}

// missingLabel は成立までに足りない同意の数を表示用にします(all / threshold は人数、roles は役割ごと)。
func missingLabel(value any) string {
	switch v := value.(type) {
	case int:
		if v > 0 {
			return fmt.Sprintf("%d 人", v)
		}
	case map[string]int:
		var parts []string
		for _, role := range sortedRoles(v) {
			if v[role] > 0 {
				parts = append(parts, fmt.Sprintf("%s %d 人", role, v[role]))
			}
		}
		return strings.Join(parts, "、")
	}
	return ""
}

func sortedRoles(m map[string]int) []string {
	roles := make([]string, 0, len(m))
	for role := range m {
		roles = append(roles, role)
	}
	sort.Strings(roles)
	return roles
}
