package agreement

import (
	"strings"
	"testing"
	"time"
)

const (
	alice = "did:key:z6MkncsjaAQjrNLFjqnbAPAEk3Eqy1BH54T1hxCrn3DTwKYH"
	bob   = "did:key:z6MkomQfNpdiDe4CJNDKZ5aHqbexP4rqtb2TzohYkxkAzsXT"
)

// mistsign の docs/AGREEMENT.md §3.1 の例と、§3.3 に載っている合意 ID が一致すること。
func TestSpecExampleAgreementID(t *testing.T) {
	proposal := map[string]any{
		"type":      "mistsign:agreement",
		"v":         1,
		"nonce":     "00112233445566778899aabbccddeeff",
		"purpose":   "mistsign:collaboration-approval",
		"createdAt": "2026-12-02T00:00:00.000Z",
		"expiresAt": "2026-12-10T00:00:00.000Z",
		"proposer":  alice,
		"subjects": []any{map[string]any{
			"id": "report", "name": "report.txt", "size": 5,
			"sha256":       "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
			"mediaType":    "text/plain",
			"inlineBase64": "aGVsbG8=",
		}},
		"terms": map[string]any{"mode": "inline", "mediaType": "text/plain", "text": "Approve publication of the report."},
		"parties": []any{
			map[string]any{"did": alice, "role": "author", "displayName": "Alice"},
			map[string]any{"did": bob, "role": "reviewer", "displayName": "Bob"},
		},
		"formation":  map[string]any{"mode": "all"},
		"timePolicy": "self-declared-ok",
	}
	id, err := ID(proposal)
	if err != nil {
		t.Fatal(err)
	}
	if want := "sha256:f688a6777253853b9908469aa403a749cf4cbeaf1b093c1f9b73acc17ab1aad6"; id != want {
		t.Fatalf("合意 ID = %s, want %s", id, want)
	}
}

func baseRequest() Request {
	return Request{
		Requester: alice,
		Signers:   []string{bob},
		Subject:   Subject{Name: "report.txt", Size: 5, SHA256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", MediaType: "text/plain"},
		CreatedAt: time.Date(2026, 12, 2, 0, 0, 0, 123456789, time.UTC),
		Nonce:     "00112233445566778899aabbccddeeff",
	}
}

func TestRequestProposal(t *testing.T) {
	r := baseRequest()
	r.ExpiresAt = r.CreatedAt.Add(14 * 24 * time.Hour)
	proposal, err := r.Proposal()
	if err != nil {
		t.Fatal(err)
	}
	data, id, err := Encode(proposal)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		`"type": "mistsign:agreement"`, `"v": 1`, `"purpose": "mistsign:contract"`,
		`"createdAt": "2026-12-02T00:00:00.123Z"`, `"expiresAt": "2026-12-16T00:00:00.123Z"`,
		`"proposer": "` + alice + `"`, `"role": "requester"`, `"role": "signer"`,
		`"mode": "subject"`, `"subjectId": "document"`, `"signer": 1`, `"timePolicy": "self-declared-ok"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("提案に %s がありません:\n%s", want, text)
		}
	}
	if !strings.HasPrefix(id, "sha256:") || len(id) != 71 {
		t.Fatalf("合意 ID が不正です: %s", id)
	}
	// 同じ入力からは同じ ID、nonce が違えば別の ID になる。
	again, _ := r.Proposal()
	if id2, _ := ID(again); id2 != id {
		t.Fatal("同じ入力で合意 ID が変わりました")
	}
	r.Nonce = ""
	random, _ := r.Proposal()
	if id3, _ := ID(random); id3 == id {
		t.Fatal("nonce を乱数にしても合意 ID が同じです")
	}
}

func TestRequestInlineTerms(t *testing.T) {
	r := baseRequest()
	r.Terms = "この契約書に同意します。"
	proposal, err := r.Proposal()
	if err != nil {
		t.Fatal(err)
	}
	terms := proposal["terms"].(map[string]any)
	if terms["mode"] != "inline" || terms["mediaType"] != "text/plain" || terms["text"] != r.Terms {
		t.Fatalf("terms = %v", terms)
	}
}

func TestRequestRejects(t *testing.T) {
	cases := []struct {
		name   string
		modify func(*Request)
	}{
		{"no_signers", func(r *Request) { r.Signers = nil }},
		{"self", func(r *Request) { r.Signers = []string{alice} }},
		{"duplicate", func(r *Request) { r.Signers = []string{bob, bob} }},
		{"bad_did", func(r *Request) { r.Signers = []string{"did:key:zzz"} }},
		{"bad_purpose", func(r *Request) { r.Purpose = "contract" }},
		{"bad_media_type", func(r *Request) { r.Subject.MediaType = "Text/Plain" }},
		{"bad_name", func(r *Request) { r.Subject.Name = "a/b.txt" }},
		{"expires_before", func(r *Request) { r.ExpiresAt = r.CreatedAt }},
		{"bad_nonce", func(r *Request) { r.Nonce = "XYZ" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := baseRequest()
			tc.modify(&r)
			if _, err := r.Proposal(); err == nil {
				t.Fatal("エラーになりません")
			}
		})
	}
}

func TestValidPurpose(t *testing.T) {
	for _, ok := range []string{"mistsign:contract", "com.example:order-approval"} {
		if !ValidPurpose(ok) {
			t.Errorf("%s を拒否しました", ok)
		}
	}
	for _, ng := range []string{"mistsign", "example:x", "com.example:Upper", "com.-x:y", "a:b:c"} {
		if ValidPurpose(ng) {
			t.Errorf("%s を受理しました", ng)
		}
	}
}

func TestMediaTypeFor(t *testing.T) {
	if got := MediaTypeFor("document.PDF"); got != "application/pdf" {
		t.Fatal(got)
	}
	if got := MediaTypeFor("noext"); got != "application/octet-stream" {
		t.Fatal(got)
	}
	for _, mediaType := range mediaTypes {
		if !ValidMediaType(mediaType) {
			t.Errorf("表のメディアタイプが不正です: %s", mediaType)
		}
	}
}
