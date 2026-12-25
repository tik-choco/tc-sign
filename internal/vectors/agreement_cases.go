package vectors

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/tik-choco/tc-sign/internal/agreement"
	"github.com/tik-choco/tc-sign/internal/grant"
	"github.com/tik-choco/tc-sign/internal/grant/granttest"
	"github.com/tik-choco/tc-sign/internal/stablejson"
	"github.com/tik-choco/tc-sign/internal/timestamp/timestamptest"
)

type agreementInput struct {
	Bundle     string   `json:"bundle"`
	NowMs      int64    `json:"nowMs"`
	States     []string `json:"states,omitempty"` // 検証者が持つ状態記録
	DirectOnly bool     `json:"directOnly,omitempty"`
	Verifier   string   `json:"verifier,omitempty"`
	Signers    *string  `json:"signers,omitempty"`
	TSARoots   [][]byte `json:"tsaRootsBase64,omitempty"`
}

// agreementOutput は、実装の間で一致させる項目だけです。Grant は、票ごとの理由のコード(問題がなければ "ok")です。
type agreementOutput struct {
	Status     string     `json:"status"`
	Errors     []string   `json:"errors"`
	Exclusions [][]string `json:"exclusions,omitempty"`
	Grants     []string   `json:"grants,omitempty"`
}

func evalAgreement(in agreementInput) agreementOutput {
	opts := agreement.Options{Now: at(in.NowMs), DirectOnly: in.DirectOnly, Verifier: in.Verifier, TSARoots: in.TSARoots}
	for _, s := range in.States {
		opts.States = append(opts.States, []byte(s))
	}
	if in.Signers != nil {
		opts.Signers = []byte(*in.Signers)
	}
	r := agreement.Verify([]byte(in.Bundle), opts)
	out := agreementOutput{Status: r.Status, Errors: r.Errors}
	if r.Evaluation == nil {
		return out
	}
	for _, d := range r.Decisions {
		out.Exclusions = append(out.Exclusions, d.Exclusions)
		verdict := ""
		if d.Grant != nil {
			verdict = d.Grant.Reason
			if d.Grant.Valid != nil && *d.Grant.Valid {
				verdict = "ok"
			}
		}
		out.Grants = append(out.Grants, verdict)
	}
	return out
}

// agreementGrantCases は、当事者 1 人の合意に、本人(root)の端末(leaf)が回答したときの判定です。
func (f *fixtures) agreementGrantCases() []testCase[agreementInput, agreementOutput] {
	var cases []testCase[agreementInput, agreementOutput]
	proposal := must(agreement.Request{
		Requester: f.other, Signers: []string{f.root},
		Subject: agreement.Subject{Name: f.file.Name, Size: int64(len(f.file.Data)), SHA256: strings.Repeat("ab", 32), MediaType: "application/octet-stream"},
		Terms:   "I approve this file.", CreatedAt: f.iat, Nonce: strings.Repeat("0", 32),
	}.Proposal())
	rawProposal, id, err := agreement.Encode(proposal)
	check(err)
	nbf, exp := f.signedAt.Add(-time.Hour), f.signedAt.Add(23*time.Hour)
	good := granttest.Grant(f.rootKey, f.leaf, grant.Agreement, nbf, exp)
	state := func(seq int, ts time.Time, devices []string, edits ...func(map[string]any)) map[string]any {
		return granttest.State(f.rootKey, seq, ts, devices, edits...)
	}
	current := state(1, f.signedAt.Add(-time.Hour), []string{f.leaf})
	sum := func(v map[string]any) [32]byte { return sha256.Sum256(must(stablejson.Marshal(v))) }
	digest := func(v map[string]any) string { d := sum(v); return hex.EncodeToString(d[:]) }
	// 発行側の検査を通さずに署名し、認められない意思表示も作る。
	decide := func(choice string, edit func(map[string]any)) map[string]any {
		d := map[string]any{
			"type": agreement.DecisionType, "v": 1, "agreementId": id, "party": f.root, "fromId": f.leaf,
			"decision": choice, "signedAt": f.signedAt.Format("2006-01-02T15:04:05.000Z"),
			"grant": good, "stateDigest": digest(current),
		}
		if edit != nil {
			edit(d)
		}
		return object(signed(d, f.leafKey))
	}
	bundle := func(states []map[string]any, extra map[string]any, decisions ...map[string]any) agreementInput {
		b := map[string]any{"type": agreement.BundleType, "v": 1, "agreementId": id, "proposal": object(string(rawProposal)), "decisions": decisions}
		if states != nil {
			b["states"] = states
		}
		for key, value := range extra {
			b[key] = value
		}
		return agreementInput{Bundle: pretty(object(string(jsonBytes(b)))), NowMs: f.now.UnixMilli()}
	}
	a := func(id, desc string, in agreementInput, status, verdict string, exclusions ...string) {
		add(&cases, id, desc, in, evalAgreement, func(o agreementOutput) bool {
			if o.Status == agreement.StatusInvalid || o.Status == agreement.StatusError {
				return o.Status == status && slices.Equal(o.Errors, exclusions)
			}
			return o.Status == status && len(o.Grants) > 0 && o.Grants[0] == verdict && slices.Equal(o.Exclusions[0], exclusions)
		})
	}
	only := []map[string]any{current}
	accept := decide(agreement.Accept, nil)
	withGrant := func(g map[string]any) map[string]any {
		return decide(agreement.Accept, func(d map[string]any) { d["grant"] = g })
	}
	a("accepted", "agreement Grant with the root's current state record", bundle(only, nil, accept), agreement.StatusFormed, "ok")
	a("rejected", "The accept action also covers a refusal", bundle(only, nil, decide(agreement.Reject, nil)), agreement.StatusRejected, "ok")
	in := bundle(nil, nil, accept)
	a("no-state", "The issuer's state record is missing", in, agreement.StatusPending, "state-unavailable", "invalid-grant")
	in.States = []string{string(granttest.JSON(current))}
	a("local-state", "The verifier supplies the state record", in, agreement.StatusFormed, "ok")
	for _, c := range []struct{ id, desc, use string }{
		{"chat-grant", "A Grant for chat cannot accept an agreement", "chat"},
		{"file-sign-grant", "A Grant for file signatures cannot accept an agreement", "file-sign"},
	} {
		a(c.id, c.desc, bundle(only, nil, withGrant(granttest.Grant(f.rootKey, f.leaf, c.use, nbf, exp))), agreement.StatusPending, "purpose", "invalid-grant")
	}
	a("chat-grant-reject", "A device allowed only to chat cannot block the agreement", bundle(only, nil, decide(agreement.Reject, func(d map[string]any) {
		d["grant"] = granttest.Grant(f.rootKey, f.leaf, "chat", nbf, exp)
	})), agreement.StatusPending, "purpose", "invalid-grant")
	a("expired-grant", "The Grant expires exactly at signedAt", bundle(only, nil, withGrant(granttest.Grant(f.rootKey, f.leaf, grant.Agreement, nbf, f.signedAt))), agreement.StatusPending, "time", "invalid-grant")
	resource := func(value string) map[string]any {
		return granttest.Grant(f.rootKey, f.leaf, grant.Agreement, nbf, exp, func(g map[string]any) { g["res"] = value })
	}
	a("this-agreement-only", "The Grant names this agreement ID", bundle(only, nil, withGrant(resource(id))), agreement.StatusFormed, "ok")
	a("other-agreement", "The Grant names another agreement ID", bundle(only, nil, withGrant(resource("sha256:"+strings.Repeat("0", 64)))), agreement.StatusPending, "resource", "invalid-grant")
	in = bundle(only, nil, withGrant(granttest.Grant(f.rootKey, f.leaf, grant.Agreement, nbf, exp, func(g map[string]any) { g["to"] = []any{f.other} })))
	a("grant-verifier", "A Grant restricted to some verifiers", in, agreement.StatusPending, "verifier", "invalid-grant")
	in.Verifier = f.other
	a("grant-named-verifier", "The verifier is one of those named by the Grant", in, agreement.StatusFormed, "ok")
	in = bundle(only, nil, accept)
	in.DirectOnly = true
	a("direct-only", "DirectOnly excludes a valid Grant", in, agreement.StatusPending, "ok", "delegation-not-allowed")
	in = bundle(only, nil, accept)
	in.Signers = str("Alice root,types=\"mistsign:agreement-decision\" " + f.root)
	a("signers-root", "The root row identifies the party", in, agreement.StatusFormed, "ok")
	in.Signers = str("Device types=\"mistsign:agreement-decision\" " + f.leaf)
	a("signers-leaf", "A row for the device does not identify the party", in, agreement.StatusPending, "ok", "signer-unlisted")

	// 状態記録。
	unlisted := state(1, f.signedAt.Add(-time.Hour), nil)
	withState := func(s map[string]any) map[string]any {
		return decide(agreement.Accept, func(d map[string]any) { d["stateDigest"] = digest(s) })
	}
	a("unlisted-device", "The state record does not list the device", bundle([]map[string]any{unlisted}, nil, withState(unlisted)), agreement.StatusPending, "device-unlisted", "invalid-grant")
	oldest := state(1, f.signedAt.Add(-24*time.Hour), []string{f.leaf})
	a("state-24-hours", "The state record is exactly 24 hours old", bundle([]map[string]any{oldest}, nil, withState(oldest)), agreement.StatusFormed, "ok")
	stale := state(1, f.signedAt.Add(-24*time.Hour-time.Millisecond), []string{f.leaf})
	a("state-stale", "The state record is more than 24 hours old", bundle([]map[string]any{stale}, nil, withState(stale)), agreement.StatusPending, "state-stale", "invalid-grant")
	a("state-not-the-signed-one", "A state record other than the one bound by the decision", bundle(only, nil, withState(oldest)), agreement.StatusPending, "state-unavailable", "invalid-grant")
	// 検証者が後の記録をいくつ持っていても、署名した時点の記録を使って判定できる。
	in = bundle(only, nil, accept)
	in.NowMs = f.signedAt.Add(10 * 24 * time.Hour).UnixMilli()
	for seq, prev := 2, current; seq <= 40; seq++ {
		next := state(seq, f.signedAt.Add(time.Duration(seq-1)*6*time.Hour), []string{f.leaf}, func(s map[string]any) { s["prev"] = digest(prev) })
		in.States = append(in.States, string(granttest.JSON(next)))
		prev = next
	}
	a("many-later-states", "The record from the time of signing is kept among many later ones", in, agreement.StatusFormed, "ok")
	conflict := state(1, f.signedAt.Add(-time.Minute), []string{f.leaf})
	in = bundle(only, nil, accept)
	in.States = []string{string(granttest.JSON(conflict))}
	a("state-conflict", "The verifier knows another record with the same number", in, agreement.StatusPending, "state-conflict", "invalid-grant")
	revoked := func(at time.Time) map[string]any {
		return state(2, f.now, nil, func(s map[string]any) {
			s["prev"] = digest(current)
			s["revoked"] = map[string]any{"devices": []any{map[string]any{"did": f.leaf, "at": at.UnixMilli()}}, "grants": []any{}}
		})
	}
	revokedAt := f.signedAt.Add(10 * time.Minute)
	in = bundle(only, nil, accept)
	in.States = []string{string(granttest.JSON(revoked(revokedAt)))}
	a("revoked-later", "Without a timestamp, a later revocation invalidates the decision", in, agreement.StatusPending, "revoked", "invalid-grant")
	timed := func(genTime time.Time) agreementInput {
		token := must(f.tsa.Issue(sum(accept), timestamptest.IssueOptions{GenTime: genTime}))
		in := bundle(only, map[string]any{"timestamps": []any{map[string]any{"decisionId": "sha256:" + digest(accept), "tokenBase64": token}}}, accept)
		in.TSARoots = [][]byte{f.tsa.RootPEM}
		in.States = []string{string(granttest.JSON(revoked(revokedAt)))}
		return in
	}
	a("revoked-after-timestamp", "A trusted timestamp proves the decision predates the revocation", timed(revokedAt.Add(-time.Millisecond)), agreement.StatusFormed, "ok")
	a("revoked-at-timestamp", "The timestamp is not strictly before the revocation", timed(revokedAt), agreement.StatusPending, "revoked", "invalid-grant")
	a("state-of-stranger", "A state record of somebody who is not a party", bundle([]map[string]any{current, granttest.State(f.leafKey, 1, f.signedAt, nil)}, nil, accept), agreement.StatusInvalid, "", "attachment-target-mismatch")
	forged := clone(current)
	forged["ts"] = f.signedAt.UnixMilli()
	a("state-forged", "The state record has an invalid signature", bundle([]map[string]any{forged}, nil, accept), agreement.StatusInvalid, "", "invalid-state")

	// 形。
	a("missing-state-digest", "A Grant without stateDigest", bundle(only, nil, decide(agreement.Accept, func(d map[string]any) { delete(d, "stateDigest") })), agreement.StatusInvalid, "", "invalid-format")
	a("state-digest-only", "stateDigest without a Grant", bundle(only, nil, decide(agreement.Accept, func(d map[string]any) { delete(d, "grant") })), agreement.StatusInvalid, "", "invalid-format")
	a("grant-for-other-party", "The Grant's issuer is not the party", bundle(only, nil, decide(agreement.Accept, func(d map[string]any) { d["party"] = f.other })), agreement.StatusInvalid, "", "party-mismatch")
	legacy := func(d map[string]any) {
		delete(d, "grant")
		delete(d, "stateDigest")
		d["delegation"] = f.delegation
	}
	a("legacy-delegation", "A valid DelegationV1 is never counted", bundle(only, nil, decide(agreement.Accept, legacy)), agreement.StatusPending, "", "legacy-delegation")
	a("grant-and-delegation", "A Grant and a DelegationV1 cannot be combined", bundle(only, nil, decide(agreement.Accept, func(d map[string]any) { d["delegation"] = f.delegation })), agreement.StatusInvalid, "", "invalid-format")
	return cases
}
