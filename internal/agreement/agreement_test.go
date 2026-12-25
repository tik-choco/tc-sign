package agreement

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
)

// strictCode は readDocument が返すエラーコードです。受理されたら空文字列です。
func strictCode(data string) (code string) {
	defer func() {
		if r := recover(); r != nil {
			code = r.(abort).err.Code
		}
	}()
	readDocument([]byte(data), 1<<20)
	return ""
}

func TestStrictInput(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"ok", `{"a":[1,-1,0,9007199254740991,-9007199254740991],"b":"éA😀"}`, ""},
		{"duplicate", `{"a":1,"a":2}`, "duplicate-key"},
		{"duplicate_escaped", `{"a":1,"a":2}`, "duplicate-key"},
		{"duplicate_nested", `{"a":{"b":1,"b":2}}`, "duplicate-key"},
		{"negative_zero", `{"a":-0}`, "invalid-number"},
		{"decimal", `{"a":1.0}`, "invalid-number"},
		{"exponent", `{"a":1e0}`, "invalid-number"},
		{"overflow", `{"a":9007199254740992}`, "invalid-number"},
		{"huge", `{"a":123456789012345678901234567890}`, "invalid-number"},
		{"leading_zero", `{"a":01}`, "invalid-json"},
		{"trailing_comma", `{"a":1,}`, "invalid-json"},
		{"trailing_garbage", `{"a":1} x`, "invalid-json"},
		{"empty", ``, "invalid-json"},
		{"bom", "\xef\xbb\xbf{}", "invalid-json"},
		{"invalid_utf8", "{\"a\":\"\xff\"}", "invalid-utf8"},
		{"lone_high", `{"a":"\ud800"}`, "invalid-surrogate"},
		{"lone_low", `{"a":"\udc00x"}`, "invalid-surrogate"},
		{"raw_control", "{\"a\":\"\n\"}", "invalid-json"},
		{"bad_escape", `{"a":"\q"}`, "invalid-json"},
		{"not_object", `[]`, "invalid-format"},
		{"too_deep", `{"a":` + strings.Repeat("[", 130), "resource-limit"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := strictCode(tc.input); got != tc.want {
				t.Fatalf("コード = %q, want %q", got, tc.want)
			}
		})
	}
	if got := strictCode(`{"a":` + strings.Repeat("[", 127) + strings.Repeat("]", 127) + `}`); got != "" {
		t.Fatalf("深さ 128 は受理されるはずです: %q", got)
	}
}

type roundTrip struct {
	proposal []byte
	keyB     ed25519.PrivateKey
	file     []byte
	at       time.Time
}

// newRoundTrip は requester(A)が signer(B)1 人に署名を依頼する提案を作ります。成立には B の accept が必要です。
func newRoundTrip(t *testing.T) roundTrip {
	t.Helper()
	keyA, keyB := seedKey("agreement-test/a"), seedKey("agreement-test/b")
	file := []byte("hello")
	sum := sha256.Sum256(file)
	at := time.Date(2026, 12, 2, 0, 1, 0, 0, time.UTC)
	request := Request{
		Requester: didkey.FromPublicKey(keyA.Public().(ed25519.PublicKey)),
		Signers:   []string{didkey.FromPublicKey(keyB.Public().(ed25519.PublicKey))},
		Subject:   Subject{Name: "hello.txt", Size: 5, SHA256: hex.EncodeToString(sum[:]), MediaType: "text/plain"},
		CreatedAt: at.Add(-time.Hour),
		Nonce:     "00112233445566778899aabbccddeeff",
	}
	proposal, err := request.Proposal()
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := Encode(proposal)
	if err != nil {
		t.Fatal(err)
	}
	return roundTrip{proposal: data, keyB: keyB, file: file, at: at}
}

func (r roundTrip) verify(t *testing.T, choices ...string) *Result {
	t.Helper()
	var documents [][]byte
	for _, choice := range choices {
		document, _, err := SignDecision(r.proposal, r.keyB, "", choice, r.at, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		documents = append(documents, document)
	}
	bundle, err := CreateBundle(r.proposal, documents, Attachments{})
	if err != nil {
		t.Fatal(err)
	}
	options := Options{Now: r.at.Add(time.Hour), Contents: map[string]ContentOpener{SubjectID: ContentBytes(r.file)}}
	return Verify(bundle.Encode(), options)
}

func TestSignAndVerify(t *testing.T) {
	r := newRoundTrip(t)

	accepted := r.verify(t, Accept)
	if accepted.Status != StatusFormed || accepted.ContentStatus != "verified" || len(accepted.Errors) != 0 {
		t.Fatalf("accept で成立しません: %+v", accepted)
	}
	if accepted.IdentityAssurance != "unchecked" || accepted.TimeAssurance != "self-declared" {
		t.Fatalf("保証の種類が違います: %s / %s", accepted.IdentityAssurance, accepted.TimeAssurance)
	}

	rejected := r.verify(t, Reject)
	if rejected.Status != StatusRejected {
		t.Fatalf("reject で rejected になりません: %s", rejected.Status)
	}

	// 取り下げは同じ当事者の accept に優先し、衝突の注意を付ける(§4.3)。
	conflict := r.verify(t, Accept, Withdraw)
	if conflict.Status != StatusRejected || !strings.Contains(strings.Join(conflict.Notices, ","), "conflicting-decisions") {
		t.Fatalf("accept と withdraw の衝突の扱いが違います: %s %v", conflict.Status, conflict.Notices)
	}

	pending := r.verify(t)
	if pending.Status != StatusPending {
		t.Fatalf("意思表示がなければ pending のはずです: %s", pending.Status)
	}
}

func TestMergeIsOrderIndependent(t *testing.T) {
	r := newRoundTrip(t)
	accept, _, err := SignDecision(r.proposal, r.keyB, "", Accept, r.at, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	withAccept, err := CreateBundle(r.proposal, [][]byte{accept}, Attachments{})
	if err != nil {
		t.Fatal(err)
	}
	empty, err := CreateBundle(r.proposal, nil, Attachments{})
	if err != nil {
		t.Fatal(err)
	}
	ab, err := MergeBundles([][]byte{withAccept.Encode(), empty.Encode()})
	if err != nil {
		t.Fatal(err)
	}
	ba, err := MergeBundles([][]byte{empty.Encode(), withAccept.Encode(), withAccept.Encode()})
	if err != nil {
		t.Fatal(err)
	}
	if string(ab.Encode()) != string(ba.Encode()) || string(ab.Encode()) != string(withAccept.Encode()) {
		t.Fatal("合成の結果が束の順序や重複で変わります")
	}
}

func TestResultJSONShape(t *testing.T) {
	failure, err := json.Marshal(Verify([]byte("not json"), Options{}))
	if err != nil {
		t.Fatal(err)
	}
	if string(failure) != `{"status":"invalid","errors":["invalid-json"]}` {
		t.Fatalf("失敗の JSON が違います: %s", failure)
	}

	r := newRoundTrip(t)
	evaluated, err := json.Marshal(r.verify(t))
	if err != nil {
		t.Fatal(err)
	}
	var shape map[string]any
	if err := json.Unmarshal(evaluated, &shape); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"status", "agreementId", "evaluatedAt", "deadlinePassed", "counts", "roleCounts", "parties",
		"decisions", "contents", "contentStatus", "missingRequirements", "timeAssurance", "identityAssurance", "errors", "notices"} {
		if _, ok := shape[key]; !ok {
			t.Errorf("結果の JSON に %s がありません: %s", key, evaluated)
		}
	}
	if shape["missingRequirements"].(map[string]any)["signer"] != float64(1) {
		t.Errorf("roles の不足人数が違います: %v", shape["missingRequirements"])
	}
}

func TestSignDecisionRejectsAfterDeadline(t *testing.T) {
	r := newRoundTrip(t)
	// 期限なしの提案なので署名できる。期限つきの提案では期限後の署名を作らない。
	proposal, err := ParseProposal(r.proposal)
	if err != nil {
		t.Fatal(err)
	}
	doc := proposal.Doc
	doc["expiresAt"] = formatInstant(r.at.Add(-time.Minute))
	data := canonical(doc)
	_, _, err = SignDecision(data, r.keyB, "", Accept, r.at, nil, nil, nil)
	e, ok := AsError(err)
	if !ok || e.Code != "decision-after-deadline" {
		t.Fatalf("期限後の署名を拒否しません: %v", err)
	}
}
