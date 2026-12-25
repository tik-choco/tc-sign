package agreement

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/sign"
)

// testdata/agreement.json は TypeScript 版 mistsign の共通テストベクタ(出どころは testdata/SOURCE.md)で、
// この Go 実装とは独立に作られています。TS 側の再生用ハーネス(src/agreement/vectors.test.ts)と同じ範囲を比較します。

type vectorFile struct {
	Version int `json:"version"`

	Category string `json:"category"`

	Cases []vectorCase `json:"cases"`
}

type vectorCase struct {
	ID string `json:"id"`

	Input vectorInput `json:"input"`

	Expected map[string]any `json:"expected"`
}

type vectorContent struct {
	SubjectID string `json:"subjectId"`

	DataBase64 string `json:"dataBase64"`

	ChunkBase64 string `json:"chunkBase64"`

	Repeat int `json:"repeat"`
}

type vectorParty struct {
	DID string `json:"did"`

	Role string `json:"role"`
}

type vectorInput struct {
	Mode string `json:"mode"`

	Proposal *string `json:"proposal"`

	ProposalBase64 *string `json:"proposalBase64"`

	Bundle *string `json:"bundle"`

	BundleBase64 *string `json:"bundleBase64"`

	Bundles []string `json:"bundles"`

	DecisionDocument *string `json:"decisionDocument"`

	DecisionDocumentBase64 *string `json:"decisionDocumentBase64"`

	Decision string `json:"decision"`

	SeedLabel string `json:"seedLabel"`

	SignerSeedLabel string `json:"signerSeedLabel"`

	SignedAtMs *int64 `json:"signedAtMs"`

	NowMs *int64 `json:"nowMs"`

	Party string `json:"party"`

	Comment *string `json:"comment"`

	Grant map[string]any `json:"grant"`

	State *string `json:"state"`

	Extensions map[string]any `json:"extensions"`

	CriticalExtensions []string `json:"criticalExtensions"`

	Contents []vectorContent `json:"contents"`

	RootsBase64 []string `json:"rootsBase64"`

	TimestampCapability string `json:"timestampCapability"`

	AllowedPurposes []string `json:"allowedPurposes"`

	ExpectedAgreementID string `json:"expectedAgreementId"`

	ExpectedParties []vectorParty `json:"expectedParties"`

	PreviousProposals map[string]string `json:"previousProposals"`

	RequireContent bool `json:"requireContent"`

	RequireTimestamp bool `json:"requireTimestamp"`

	DirectOnly bool `json:"directOnly"`

	Revocations []string `json:"revocations"`

	Signers *string `json:"signers"`

	States []string `json:"states"`

	Verifier string `json:"verifier"`

	AllowLegacyDelegation bool `json:"allowLegacyDelegation"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	data, err := os.ReadFile("testdata/agreement.json")
	if err != nil {
		t.Fatal(err)
	}
	var file vectorFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	return file
}

func decodeBase64Test(t *testing.T, s string) []byte {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("Base64 を復号できません: %v", err)
	}
	return data
}

// inputBytes は文字列か Base64 のどちらかで与えられた入力のバイト列です。
func inputBytes(t *testing.T, text, encoded *string) []byte {
	t.Helper()
	if text != nil {
		return []byte(*text)
	}
	return decodeBase64Test(t, *encoded)
}

// seedKey はベクタのテスト鍵です(Ed25519 seed = SHA-256(UTF-8(seedLabel)))。
func seedKey(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(seed[:])
}

// otherKeySigner は DID と署名鍵が一致しない署名器です(外部の署名器が別の鍵で署名してしまう場合)。
type otherKeySigner struct {
	did string
	key ed25519.PrivateKey
}

func (s otherKeySigner) DID() string {
	return s.did
}

func (s otherKeySigner) Sign(payload []byte) ([]byte, error) {
	return ed25519.Sign(s.key, payload), nil
}

type repeatReader struct {
	chunk []byte
	left  int
	pos   int
}

func (r *repeatReader) Read(p []byte) (int, error) {
	if r.left <= 0 || len(r.chunk) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.chunk[r.pos:])
	r.pos += n
	if r.pos == len(r.chunk) {
		r.pos = 0
		r.left--
	}
	return n, nil
}

func (c vectorContent) opener(t *testing.T) ContentOpener {
	if c.ChunkBase64 == "" && c.Repeat == 0 {
		return ContentBytes(decodeBase64Test(t, c.DataBase64))
	}
	chunk := decodeBase64Test(t, c.ChunkBase64)
	return func() (io.ReadCloser, error) {
		return io.NopCloser(&repeatReader{chunk: chunk, left: c.Repeat}), nil
	}
}

func (in vectorInput) options(t *testing.T) Options {
	var opts Options
	opts.ExpectedAgreementID = in.ExpectedAgreementID
	opts.AllowedPurposes = in.AllowedPurposes
	opts.RequireContent = in.RequireContent
	opts.RequireTimestamp = in.RequireTimestamp
	opts.DirectOnly = in.DirectOnly
	opts.Verifier = in.Verifier
	for _, state := range in.States {
		opts.States = append(opts.States, []byte(state))
	}
	opts.NoTimestampVerifier = in.TimestampCapability == "unsupported"
	if in.NowMs != nil {
		opts.Now = time.UnixMilli(*in.NowMs)
	}
	if in.ExpectedParties != nil {
		opts.ExpectedParties = []PartyRef{}
		for _, p := range in.ExpectedParties {
			opts.ExpectedParties = append(opts.ExpectedParties, PartyRef{DID: p.DID, Role: p.Role})
		}
	}
	if in.PreviousProposals != nil {
		opts.PreviousProposals = map[string][]byte{}
		for id, doc := range in.PreviousProposals {
			opts.PreviousProposals[id] = []byte(doc)
		}
	}
	if in.Signers != nil {
		opts.Signers = append([]byte{}, *in.Signers...)
	}
	for _, r := range in.Revocations {
		opts.Revocations = append(opts.Revocations, []byte(r))
	}
	for _, r := range in.RootsBase64 {
		opts.TSARoots = append(opts.TSARoots, decodeBase64Test(t, r))
	}
	if in.Contents != nil {
		opts.Contents = map[string]ContentOpener{}
		for _, c := range in.Contents {
			opts.Contents[c.SubjectID] = c.opener(t)
		}
	}
	return opts
}

// matches は Jest の toMatchObject と同じ部分一致です。オブジェクトは期待したキーだけを比べ、配列は長さと各要素を比べます。
func matches(expected, actual any) bool {
	switch e := expected.(type) {
	case map[string]any:
		a, ok := actual.(map[string]any)
		if !ok {
			return false
		}
		for key, value := range e {
			got, exists := a[key]
			if !exists || !matches(value, got) {
				return false
			}
		}
		return true
	case []any:
		a, ok := actual.([]any)
		if !ok || len(a) != len(e) {
			return false
		}
		for i := range e {
			if !matches(e[i], a[i]) {
				return false
			}
		}
		return true
	}
	return reflect.DeepEqual(expected, actual)
}

// toJSONValue は値を JSON を経由して、期待値と同じ表現(map[string]any など)にします。
func toJSONValue(t *testing.T, v any) any {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func show(v any) string {
	data, _ := json.MarshalIndent(v, "", "  ")
	return string(data)
}

func expectError(t *testing.T, err error, code any) {
	t.Helper()
	e, ok := AsError(err)
	if !ok {
		t.Fatalf("エラー %v を期待しましたが、得られたのは %v です", code, err)
	}
	if e.Code != code {
		t.Fatalf("エラーコードが違います: 期待 %v、実際 %s(%v)", code, e.Code, e)
	}
}

func TestVectorsIdentity(t *testing.T) {
	file := loadVectors(t)
	if file.Version != 1 || file.Category != "agreement" {
		t.Fatalf("ベクタの version / category が想定と違います: %d %s", file.Version, file.Category)
	}
	seen := map[string]bool{}
	modes := map[string]int{}
	for _, c := range file.Cases {
		if seen[c.ID] {
			t.Fatalf("ケースの id が重複しています: %s", c.ID)
		}
		seen[c.ID] = true
		modes[c.Input.Mode]++
	}
	want := map[string]int{"proposal": 45, "decision": 22, "verify": 123, "merge": 4}
	if !reflect.DeepEqual(modes, want) || len(file.Cases) != 194 {
		t.Fatalf("ケース数が想定と違います: %v(全 %d 件)", modes, len(file.Cases))
	}
}

func TestVectors(t *testing.T) {
	file := loadVectors(t)
	for _, c := range file.Cases {
		t.Run(c.ID, func(t *testing.T) {
			invalid := c.Expected["valid"] == false
			switch c.Input.Mode {
			case "proposal":
				replayProposal(t, c, invalid)
			case "decision":
				replayDecision(t, c, invalid)
			case "merge":
				replayMerge(t, c, invalid)
			case "verify":
				replayVerify(t, c)
			default:
				t.Fatalf("未知の mode です: %s", c.Input.Mode)
			}
		})
	}
}

func replayProposal(t *testing.T, c vectorCase, invalid bool) {
	p, err := ParseProposal(inputBytes(t, c.Input.Proposal, c.Input.ProposalBase64))
	if invalid {
		expectError(t, err, c.Expected["errorCode"])
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	actual := map[string]any{"valid": true, "canonical": string(p.Canonical), "agreementId": p.ID}
	if !reflect.DeepEqual(actual, c.Expected) {
		t.Fatalf("提案の結果が一致しません\n実際: %s\n期待: %s", show(actual), show(c.Expected))
	}
}

func replayDecision(t *testing.T, c vectorCase, invalid bool) {
	in := c.Input
	proposal := inputBytes(t, in.Proposal, nil)
	if in.DecisionDocument != nil || in.DecisionDocumentBase64 != nil {
		document := inputBytes(t, in.DecisionDocument, in.DecisionDocumentBase64)
		_, err := VerifyDecision(proposal, document, in.options(t), Attachments{})
		if !invalid {
			t.Fatalf("検証する意思表示のケースは失敗が期待値です: %v", err)
		}
		expectError(t, err, c.Expected["errorCode"])
		return
	}
	key := seedKey(in.SeedLabel)
	var signer Signer = KeySigner(key)
	if in.SignerSeedLabel != "" {
		signer = otherKeySigner{did: didkey.FromPublicKey(key.Public().(ed25519.PublicKey)), key: seedKey(in.SignerSeedLabel)}
	}
	var options DecisionOptions
	options.Party = in.Party
	options.Comment = in.Comment
	options.Grant = in.Grant
	if in.State != nil {
		options.State = []byte(*in.State)
	}
	options.Extensions = in.Extensions
	options.CriticalExtensions = in.CriticalExtensions
	if in.SignedAtMs != nil {
		options.SignedAt = time.UnixMilli(*in.SignedAtMs)
	}
	document, id, err := SignDecisionWith(proposal, signer, in.Decision, options)
	if invalid {
		expectError(t, err, c.Expected["errorCode"])
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseDecision(document)
	if err != nil {
		t.Fatal(err)
	}
	// 署名対象は既存の tc-sign の wire と同じ「トップレベルの signature だけを除く全項目」の正規化です。
	payload, err := sign.SigningPayload(parsed.Doc)
	if err != nil {
		t.Fatal(err)
	}
	actual := map[string]any{"valid": true, "payload": string(payload), "signatureDocument": string(document), "decisionId": id}
	actual["timestampDigestHex"] = id[len("sha256:"):]
	actual["party"] = parsed.Party
	actual["leaf"] = parsed.FromID
	if !reflect.DeepEqual(actual, c.Expected) {
		t.Fatalf("意思表示の結果が一致しません\n実際: %s\n期待: %s", show(actual), show(c.Expected))
	}
}

func replayMerge(t *testing.T, c vectorCase, invalid bool) {
	inputs := make([][]byte, 0, len(c.Input.Bundles))
	for _, b := range c.Input.Bundles {
		inputs = append(inputs, []byte(b))
	}
	merged, err := MergeBundles(inputs)
	if invalid {
		expectError(t, err, c.Expected["errorCode"])
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	encoded := merged.Encode()
	actual := map[string]any{"valid": true, "mergedBundle": string(encoded), "status": Verify(encoded, c.Input.options(t)).Status}
	if !reflect.DeepEqual(actual, c.Expected) {
		t.Fatalf("合成の結果が一致しません\n実際: %s\n期待: %s", show(actual), show(c.Expected))
	}
}

func replayVerify(t *testing.T, c vectorCase) {
	restoreTokenDigests(t, c)
	if c.Input.AllowLegacyDelegation {
		// 合意には旧形式の委任を読む設定がない。CLI が指定を拒否することは cmd/mistsign のテストで確かめる。
		if c.Expected["status"] != StatusError {
			t.Fatal("旧形式の委任を読む設定は、合意では使えないはずです")
		}
		return
	}
	in := c.Input
	result := Verify(inputBytes(t, in.Bundle, in.BundleBase64), in.options(t))
	actual := map[string]any{"status": result.Status, "result": toJSONValue(t, result)}
	// 完全に規定された参照ケースは、公開する結果全体を比べます。それ以外は期待した項目だけ(部分一致)です。
	if c.ID == "all-formed" {
		if !reflect.DeepEqual(actual, c.Expected) {
			t.Fatalf("結果全体が一致しません\n実際: %s\n期待: %s", show(actual), show(c.Expected))
		}
	} else if !matches(c.Expected, actual) {
		t.Fatalf("結果が期待と一致しません\n実際: %s\n期待: %s", show(actual), show(c.Expected))
	}
	if result.Status != c.Expected["status"] {
		t.Fatalf("status が違います: %s(期待 %v)", result.Status, c.Expected["status"])
	}
	switch result.Status {
	case StatusFormed, StatusPending, StatusRejected, StatusExpired:
		if len(result.Errors) != 0 {
			t.Fatalf("判定を完了したのに errors があります: %v", result.Errors)
		}
	}
	// 時刻証明のケースは時刻の報告全体(信頼できない時刻を持たないことも含む)を、部分一致ではなく完全一致で比べます。
	want, _ := c.Expected["result"].(map[string]any)
	wantDecisions, _ := want["decisions"].([]any)
	if wantDecisions == nil {
		return
	}
	if result.Evaluation == nil {
		t.Fatal("意思表示ごとの報告がありません")
	}
	for i, wanted := range wantDecisions {
		wantTime, _ := wanted.(map[string]any)["time"].(map[string]any)
		if _, exact := wantTime["rejectedTokens"]; !exact {
			continue
		}
		gotTime := toJSONValue(t, result.Decisions[i].Time)
		if !reflect.DeepEqual(gotTime, any(wantTime)) {
			t.Fatalf("decisions[%d].time が一致しません\n実際: %s\n期待: %s", i, show(gotTime), show(wantTime))
		}
	}
}

// 内蔵の RFC 3161 検証は VerifyDecision の添付に対しても使われます(TS 版の追加テストに対応)。
func TestVerifyDecisionUsesBuiltInTimestampVerification(t *testing.T) {
	var found *vectorCase
	file := loadVectors(t)
	for i := range file.Cases {
		if file.Cases[i].ID == "proposal-requires-verified-time" {
			found = &file.Cases[i]
		}
	}
	if found == nil {
		t.Fatal("ケース proposal-requires-verified-time がありません")
	}
	var bundle struct {
		Proposal json.RawMessage `json:"proposal"`

		Decisions []json.RawMessage `json:"decisions"`

		Timestamps []struct {
			DecisionID string `json:"decisionId"`

			TokenBase64 string `json:"tokenBase64"`
		} `json:"timestamps"`
	}
	if err := json.Unmarshal([]byte(*found.Input.Bundle), &bundle); err != nil {
		t.Fatal(err)
	}
	var attachments Attachments
	for _, ts := range bundle.Timestamps {
		attachments.Timestamps = append(attachments.Timestamps, TimestampAttachment{DecisionID: ts.DecisionID, Token: decodeBase64Test(t, ts.TokenBase64)})
	}
	result, err := VerifyDecision(bundle.Proposal, bundle.Decisions[0], found.Input.options(t), attachments)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Eligible || len(result.Exclusions) != 0 || result.Time.Source != "timestamp" ||
		result.Time.Status != "verified" || result.Time.At != "2026-12-02T00:01:00Z" {
		t.Fatalf("時刻証明つきの意思表示が適格になっていません: %s", show(result))
	}
}

// removedTokenDigests は、取り込み時に agreement.json から外した期待値 time.tokenDigest の一覧です(testdata/SOURCE.md)。
// tokenDigest は束に添付した時刻証明トークン(DER)の SHA-256 なので、採用されるべきトークンの位置(Token)から計算し直します。
// Line は取り込み元のファイルでの行番号(1 始まり)です。
var removedTokenDigests = []struct {
	Line     int
	CaseID   string
	Decision int
	Token    int
}{
	{3315, "tsa-at-deadline", 0, 0},
	{3350, "tsa-subms-after-deadline", 0, 0},
	{3383, "tsa-at-future-skew", 0, 0},
	{3451, "tsa-signed-at-skew", 0, 0},
	{3486, "tsa-signed-at-conflict", 0, 0},
	{3519, "tsa-hour-late", 0, 0},
	{3626, "tsa-select-earliest-good", 0, 2},
	{3667, "revoked-at-tsa-equal", 0, 0},
	{3704, "revoked-at-tsa-before", 0, 0},
	{3741, "grant-proven-before-revocation", 0, 0},
	{3780, "grant-proven-at-revocation", 0, 0},
	{3974, "proposal-requires-verified-time", 0, 0},
}

// adoptedTokenDigest は、ケースの束の timestamps[index] のトークンの SHA-256(小文字 16 進)です。
func adoptedTokenDigest(t *testing.T, c vectorCase, index int) string {
	t.Helper()
	if c.Input.Bundle == nil {
		t.Fatalf("%s: 束がありません", c.ID)
	}
	var bundle struct {
		Timestamps []struct {
			TokenBase64 string `json:"tokenBase64"`
		} `json:"timestamps"`
	}
	if err := json.Unmarshal([]byte(*c.Input.Bundle), &bundle); err != nil || index >= len(bundle.Timestamps) {
		t.Fatalf("%s: 時刻証明 %d を読めません: %v", c.ID, index, err)
	}
	sum := sha256.Sum256(decodeBase64Test(t, bundle.Timestamps[index].TokenBase64))
	return hex.EncodeToString(sum[:])
}

// restoreTokenDigests は外した期待値 tokenDigest を、ケースの期待値に戻します。
func restoreTokenDigests(t *testing.T, c vectorCase) {
	t.Helper()
	for _, r := range removedTokenDigests {
		if r.CaseID != c.ID {
			continue
		}
		decisions := c.Expected["result"].(map[string]any)["decisions"].([]any)
		timeReport := decisions[r.Decision].(map[string]any)["time"].(map[string]any)
		if _, exists := timeReport["tokenDigest"]; exists {
			t.Fatalf("%s: tokenDigest がすでにあります", c.ID)
		}
		timeReport["tokenDigest"] = adoptedTokenDigest(t, c, r.Token)
	}
}

// 外した行を戻すと、取り込み元のファイルとバイト単位で一致することを確かめます。
func TestVectorFileIsPinned(t *testing.T) {
	data, err := os.ReadFile("testdata/agreement.json")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("\r")) {
		t.Fatal("agreement.json に CR が含まれています(改行変換されている可能性があります)")
	}
	cases := map[string]vectorCase{}
	for _, c := range loadVectors(t).Cases {
		cases[c.ID] = c
	}
	lines := strings.SplitAfter(string(data), "\n")
	var restored []string
	for _, r := range removedTokenDigests {
		c, ok := cases[r.CaseID]
		if !ok {
			t.Fatalf("ケース %s がありません", r.CaseID)
		}
		at := r.Line - 1 - len(restored)
		lines = append(lines[:at+len(restored)], append([]string{"                \"tokenDigest\": \"" + adoptedTokenDigest(t, c, r.Token) + "\",\n"}, lines[at+len(restored):]...)...)
		restored = append(restored, r.CaseID)
	}
	sum := sha256.Sum256([]byte(strings.Join(lines, "")))
	const upstream = "fbf8630989ae6612ee282432de7f346936349c39a54f2c72ae979836cb08d231"
	if got := hex.EncodeToString(sum[:]); got != upstream {
		t.Fatalf("外した行を戻した agreement.json が取り込み元(testdata/SOURCE.md)と一致しません: %s", got)
	}
}
