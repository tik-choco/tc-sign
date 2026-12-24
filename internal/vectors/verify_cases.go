package vectors

import (
	"strings"
	"time"

	"github.com/tik-choco/tc-sign/internal/sign"
	"github.com/tik-choco/tc-sign/internal/timestamp/timestamptest"
)

func (f *fixtures) verifyCases() []testCase[verifyInput, verifyOutput] {
	var cases []testCase[verifyInput, verifyOutput]
	const (
		verified    = sign.ExplainVerified
		unconfirmed = sign.ExplainSignerUnconfirmed
		invalid     = sign.ExplainInvalid
		inputError  = sign.ExplainError
	)
	a := func(id, desc string, in verifyInput, status sign.ExplainStatus, assertions ...func(*sign.Result) bool) {
		add(&cases, id, desc, in, evalVerify, func(o verifyOutput) bool {
			if o.Status != status {
				return false
			}
			for _, assert := range assertions {
				if o.Result == nil || !assert(o.Result) {
					return false
				}
			}
			return true
		})
	}
	base := verifyInput{Signature: f.direct, File: f.file, NowMs: f.now.UnixMilli(), Expect: f.leaf}
	delegated := base
	delegated.Signature = f.delegated
	delegated.Expect = f.root
	leafOnly := func(r *sign.Result) bool {
		return r.Signer.ID == f.leaf && !r.Signer.Delegated && r.Delegation != nil && !r.Delegation.Valid
	}
	rootSigner := func(r *sign.Result) bool {
		return r.Signer.ID == f.root && r.Signer.Delegated && r.Delegation != nil && r.Delegation.Valid
	}
	withWire := func(in verifyInput, edit func(map[string]any), resign bool) verifyInput {
		wire := object(in.Signature)
		edit(wire)
		if resign {
			in.Signature = signed(wire, f.leafKey)
		} else {
			in.Signature = pretty(wire)
		}
		return in
	}
	withDelegation := func(d map[string]any, signedAt time.Time) verifyInput {
		return withWire(delegated, func(w map[string]any) { w["delegation"] = d; w["signedAt"] = sign.FormatTime(signedAt) }, true)
	}
	withTimestamp := func(in verifyInput, genTime time.Time) verifyInput {
		digest := must(sign.TimestampDigest([]byte(in.Signature)))
		in.Timestamp = must(f.tsa.Issue(digest, timestamptest.IssueOptions{GenTime: genTime, HasAccuracy: true, Accuracy: 123*time.Millisecond + 45*time.Microsecond}))
		in.Roots = [][]byte{f.tsa.RootPEM}
		return in
	}
	a("direct", "Valid direct signature confirmed by expected DID", base, verified)
	in := base
	in.Expect = ""
	a("unconfirmed", "Valid signature without identity confirmation", in, unconfirmed)
	in = base
	in.Expect = f.other
	a("expect-mismatch", "Expected DID does not match", in, invalid)
	in = base
	in.File.Data = append([]byte(nil), f.file.Data...)
	in.File.Data[0] ^= 1
	a("tampered-file", "Same size but different SHA-256", in, invalid)
	in = base
	in.File.Data = append(append([]byte(nil), f.file.Data...), 0)
	a("larger-file", "Actual file exceeds signed size", in, invalid)
	in = base
	in.File.Data = f.file.Data[:len(f.file.Data)-1]
	a("smaller-file", "Actual file is shorter", in, invalid)
	in = base
	in.File.Name = "renamed.bin"
	a("renamed-file", "Filename mismatch is only a warning", in, verified, func(r *sign.Result) bool { return !r.File.NameMatches })
	a("tampered-signature", "Changed signed comment", withWire(base, func(w map[string]any) { w["comment"] = "changed" }, false), invalid)
	a("malformed-signature", "Invalid base64url signature", withWire(base, func(w map[string]any) { w["signature"] = "bad" }, false), invalid)
	a("padded-signature", "Signature must be unpadded base64url", withWire(base, func(w map[string]any) { w["signature"] = w["signature"].(string) + "==" }, false), invalid)
	a("key-mismatch", "fromId was replaced with another valid DID", withWire(base, func(w map[string]any) { w["fromId"] = f.other }, false), invalid)
	in = withWire(base, func(w map[string]any) {
		w["fromId"] = weakDID(identityKeyHex)
		w["signature"] = constantSignature()
	}, false)
	in.Expect = ""
	a("small-order-signer", "A small-order fromId is rejected even though a lax Ed25519 verifier accepts the constant signature", in, invalid)
	in = base
	in.Signature = "{"
	a("malformed-json", "Invalid signature JSON", in, invalid)
	for _, c := range []struct{ id, number string }{{"fraction", "1.0"}, {"exponent", "1e0"}, {"unsafe-integer", "9007199254740992"}, {"hidden-fraction", "1.5,\"v\": 1"}} {
		in = base
		in.Signature = strings.Replace(base.Signature, `"v": 1`, `"v": `+c.number, 1)
		a(c.id, "Raw numeric tokens are validated before canonicalization", in, invalid)
	}
	in = base
	in.Signature = strings.Replace(base.Signature, `"comment": "`, `"comment": "\ud800`, 1)
	a("surrogate", "Unpaired surrogate is rejected before JSON parsing", in, invalid)
	in = base
	in.SignatureBase64 = []byte(strings.Replace(base.Signature, `"comment": "`, "\"comment\": \"\xff", 1))
	in.Signature = ""
	a("invalid-utf8", "Invalid UTF-8 signature document is rejected", in, invalid)
	// Add a real extension with difficult keys and safe integers, then alter it.
	ext := withWire(base, func(w map[string]any) {
		w["extra"] = map[string]any{"\ue000": 1, "\U00010000": 2, "2": 3, "10": 4, "1": 5, "array": []any{true, nil, 9007199254740991}}
	}, true)
	a("unknown-field", "Unknown fields are included in the signed canonical payload", ext, verified)
	a("unknown-field-tampered", "Changing an unknown field breaks the signature", withWire(ext, func(w map[string]any) { w["extra"].(map[string]any)["2"] = 4 }, false), invalid)
	a("unknown-field-removed", "Removing an unknown signed field breaks the signature", withWire(ext, func(w map[string]any) { delete(w, "extra") }, false), invalid)
	in = base
	in.Signature = " \n" + string(jsonBytes(object(base.Signature))) + "\r\n"
	a("reformatted", "Whitespace and key ordering do not change the signature or timestamp digest", in, verified)
	a("delegated-root", "Root DID confirms a valid delegated signature", delegated, verified, rootSigner)
	in = delegated
	in.Expect = f.leaf
	a("delegated-leaf", "Leaf DID can also confirm a delegated signature", in, verified, rootSigner)
	expired := withDelegation(f.delegation, f.exp.Add(5*time.Minute+time.Millisecond))
	expired.NowMs = f.exp.Add(time.Hour).UnixMilli()
	a("expired-root", "Expired delegation no longer confirms the root", expired, invalid, leafOnly)
	in = expired
	in.Expect = f.leaf
	a("expired-leaf", "Expired delegation falls back to leaf", in, verified, leafOnly)
	for _, c := range []struct {
		id, desc string
		d        map[string]any
	}{
		{"over-400-days", "Delegation duration exceeds 400 days", f.alteredDelegation(func(d map[string]any) { d["exp"] = sign.FormatTime(f.iat.Add(400*24*time.Hour + time.Millisecond)) })},
		{"leaf-mismatch", "Delegation was issued to another leaf", f.alteredDelegation(func(d map[string]any) { d["leaf"] = f.other })},
		{"root-equals-leaf", "Self-delegation is invalid", f.alteredDelegation(func(d map[string]any) { d["leaf"] = f.root })},
	} {
		in = withDelegation(c.d, f.signedAt)
		a(c.id, c.desc, in, invalid, leafOnly)
	}
	weakRoot := clone(f.delegation)
	weakRoot["root"], weakRoot["sig"] = weakDID(identityKeyHex), constantSignature()
	in = withDelegation(weakRoot, f.signedAt)
	in.Expect = weakDID(identityKeyHex)
	a("small-order-root", "A delegation from a small-order root is invalid", in, invalid, leafOnly)
	self := clone(f.delegation)
	self["root"], self["leaf"] = f.leaf, f.leaf
	in = withDelegation(resignDelegation(self, f.leafKey), f.signedAt)
	in.Expect = f.leaf
	a("self-delegation-fallback", "Even a correctly signed self-delegation is invalid; the outer signature still belongs to its leaf", in, verified, leafOnly)
	for _, c := range []struct {
		id, desc string
		t        time.Time
		status   sign.ExplainStatus
	}{
		{"iat-skew-boundary", "Delegated signature exactly iat minus 5 minutes", f.iat.Add(-5 * time.Minute), verified},
		{"iat-skew-outside", "Delegated signature 1 ms too early", f.iat.Add(-5*time.Minute - time.Millisecond), invalid},
		{"exp-skew-boundary", "Delegated signature exactly exp plus 5 minutes", f.exp.Add(5 * time.Minute), verified},
	} {
		in = withDelegation(f.delegation, c.t)
		in.NowMs = f.exp.Add(time.Hour).UnixMilli()
		a(c.id, c.desc, in, c.status)
	}
	a("delegation-removed", "Removing embedded delegation breaks the outer signature", withWire(delegated, func(w map[string]any) { delete(w, "delegation") }, false), invalid)
	for _, c := range []struct {
		id     string
		offset time.Duration
		status sign.ExplainStatus
	}{
		{"future-boundary", 5 * time.Minute, verified}, {"future-outside", 5*time.Minute + time.Millisecond, invalid},
	} {
		a(c.id, "signedAt compared with now + 5 minutes", withWire(base, func(w map[string]any) { w["signedAt"] = sign.FormatTime(f.now.Add(c.offset)) }, true), c.status)
	}
	in = base
	in.RequireTimestamp = true
	a("timestamp-required", "RequireTimestamp does not allow a missing token", in, invalid)
	trusted := withTimestamp(delegated, f.signedAt.Add(time.Minute))
	trusted.RequireTimestamp = true
	a("timestamp-verified", "Confirmed timestamp supplies judgment time", trusted, verified, func(r *sign.Result) bool {
		return r.Time.Source == "timestamp" && r.Time.Timestamp.Status == "verified"
	})
	in = trusted
	in.Roots = nil
	in.RequireTimestamp = false
	a("timestamp-no-roots", "No trusted roots: token is not parsed", in, verified, func(r *sign.Result) bool { return r.Time.Timestamp.Status == "unverified" })
	in.RequireTimestamp = true
	a("timestamp-unverified-required", "Unconfirmed timestamp cannot satisfy requirement", in, invalid)
	in = base
	in.Timestamp = []byte{0xff}
	a("malformed-timestamp-no-roots", "Without roots an attached malformed token remains unverified and is not parsed", in, verified, func(r *sign.Result) bool { return r.Time.Timestamp.Status == "unverified" })
	in.Roots = [][]byte{f.tsa.RootPEM}
	a("malformed-timestamp-with-roots", "With explicit trusted roots a malformed token invalidates verification", in, invalid)
	in = trusted
	in.Roots = [][]byte{f.readFixture("roots/digicert.pem")}
	a("timestamp-wrong-root", "Trusted root does not match token", in, invalid)
	in = trusted
	in.Signature = base.Signature
	in.Expect = f.leaf
	a("timestamp-wrong-imprint", "Token belongs to a different signature", in, invalid)
	in = withTimestamp(base, f.signedAt.Add(-5*time.Minute))
	a("timestamp-signed-at-boundary", "signedAt exactly genTime plus 5 minutes", in, verified)
	in = withTimestamp(base, f.signedAt.Add(-5*time.Minute-time.Millisecond))
	a("timestamp-signed-at-outside", "signedAt exceeds genTime plus 5 minutes", in, invalid)
	in = withTimestamp(base, f.signedAt.Add(time.Hour))
	a("timestamp-late", "Timestamp issued an hour after signedAt (warning)", in, verified, func(r *sign.Result) bool { return len(r.Notices) == 1 })
	in = withTimestamp(base, f.now.Add(5*time.Minute))
	a("timestamp-future-boundary", "genTime exactly now plus 5 minutes", in, verified)
	in = withTimestamp(base, f.now.Add(5*time.Minute+time.Millisecond))
	a("timestamp-future-outside", "genTime exceeds now plus 5 minutes", in, invalid)
	in = withTimestamp(delegated, f.exp.Add(5*time.Minute+time.Millisecond))
	in.NowMs = f.exp.Add(time.Hour).UnixMilli()
	a("timestamp-expired-delegation", "Confirmed timestamp, not backdated signedAt, determines delegation validity", in, invalid, leafOnly)
	// Real TSA integration uses the existing .tcsig and public fixture bytes.
	real := verifyInput{Signature: string(timestamptest.FixtureSignature()), File: fileInput{"fixture.txt", f.readFixture("fixture.txt")}, NowMs: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixMilli(), Expect: timestamptest.FixtureSignerDID, RequireTimestamp: true, Timestamp: f.readFixture("digicert.tst"), Roots: [][]byte{f.readFixture("roots/digicert.pem")}}
	a("real-timestamp", "Existing real-world DigiCert token for its original signature", real, verified)
	in = real
	in.Timestamp = f.readFixture("apple.tst")
	in.Roots = [][]byte{f.readFixture("roots/apple-in-token.pem")}
	a("real-sha1", "Existing SHA-1 token is rejected", in, invalid)
	revAt := f.signedAt.Add(10 * time.Minute)
	rev := f.revoke(f.rootKey, revAt)
	in = delegated
	in.Revocations = []string{rev}
	a("revoked-no-timestamp", "Self-declared signedAt cannot prove signing before revocation", in, invalid)
	for _, c := range []struct {
		id      string
		instant time.Time
		status  sign.ExplainStatus
		before  bool
	}{
		{"revoked-before", revAt.Add(-time.Millisecond), verified, true},
		{"revoked-equal", revAt, invalid, false},
		{"revoked-after", revAt.Add(time.Millisecond), invalid, false},
	} {
		in = withTimestamp(delegated, c.instant)
		in.Revocations = []string{rev}
		a(c.id, "Compare trusted genTime with revokedAt (strictly before)", in, c.status, func(r *sign.Result) bool { return r.Revocation != nil && r.Revocation.BeforeRevocation == c.before })
	}
	in = trusted
	in.Revocations = []string{rev, f.revoke(f.rootKey, f.signedAt)}
	a("revocation-earliest", "Earliest applicable revocation wins", in, invalid, func(r *sign.Result) bool {
		return r.Revocation != nil && r.Revocation.RevokedAt == sign.FormatTime(f.signedAt)
	})
	in = base
	in.Revocations = []string{rev}
	a("revocation-no-delegation", "Revocation of direct signer is a notice only", in, verified, func(r *sign.Result) bool { return r.Revocation == nil && len(r.RevocationNotices) == 1 })
	in = delegated
	in.Revocations = []string{f.revoke(f.otherKey, revAt)}
	a("revocation-other-root", "Other issuer can only produce a notice", in, verified, func(r *sign.Result) bool { return r.Revocation == nil && len(r.RevocationNotices) == 1 })
	in = expired
	in.Expect = f.leaf
	in.Revocations = []string{rev}
	a("revocation-invalid-delegation", "Revocation applies to the recorded root even if delegation is expired", in, invalid, leafOnly)
	in = base
	in.Revocations = []string{"{"}
	a("revocation-input-error", "Invalid revocation document aborts verification (exit 1)", in, inputError)
	// Allowed signers: check both inclusive boundaries, type, name, root and
	// that the first matching line is chosen. Compare t, not verification now.
	list := func(opts, did string) *string {
		if opts != "" {
			opts += " "
		}
		return str("# Allowed signers\n\"Alice Example\" " + opts + did + "\n")
	}
	in = delegated
	in.Expect = ""
	in.Signers = list("root", f.root)
	a("signers-root", "root option permits a delegated signature", in, verified)
	in.Expect = f.root
	a("signers-and-expect", "Both identity checks succeed in signers then expect order", in, verified, func(r *sign.Result) bool { return strings.Join(r.Identity.By, ",") == "signers,expect" })
	in.Expect = f.other
	a("signers-expect-mismatch", "A matching signer list is not enough when expect fails", in, invalid)
	in.Expect = ""
	in.Signers = list("", f.root)
	a("signers-no-root", "Root row without root option cannot confirm leaf", in, invalid)
	in = base
	in.Expect = ""
	in.Signers = list("", f.leaf)
	a("signers-leaf", "Direct signer appears in list", in, verified)
	in.SignerName = "Alice Example"
	a("signers-name", "Quoted name matches requested name", in, verified, func(r *sign.Result) bool { return r.Signer.Name == "Alice Example" })
	in.SignerName = "Other"
	a("signers-wrong-name", "Name assertion does not match", in, invalid)
	in.SignerName = ""
	in.Signers = list(`types="other,tc-sign:signature"`, f.leaf)
	a("signers-types", "Type appears in comma-separated allowlist", in, verified)
	in.Signers = list(`types="other"`, f.leaf)
	a("signers-wrong-type", "Type absent from allowlist", in, invalid)
	in.Signers = list("valid-after="+sign.FormatTime(f.signedAt)+",valid-before="+sign.FormatTime(f.signedAt), f.leaf)
	a("signers-period-boundaries", "Both valid-after and valid-before are inclusive", in, verified, func(r *sign.Result) bool { return len(r.Notices) == 1 })
	in.Signers = list("valid-after="+sign.FormatTime(f.signedAt.Add(time.Millisecond)), f.leaf)
	a("signers-too-early", "Judgment time precedes valid-after", in, invalid)
	in.Signers = list("valid-before="+sign.FormatTime(f.signedAt.Add(-time.Millisecond)), f.leaf)
	a("signers-too-late", "Judgment time exceeds valid-before", in, invalid)
	in.Signers = list("valid-after=2026-11-30,valid-before=2026-12-01", f.leaf)
	a("signers-date-only", "Date-only boundaries are UTC midnight", in, verified)
	in.Signers = str("First " + f.leaf + "\nSecond " + f.leaf + "\n")
	a("signers-first-match", "First matching signer row wins", in, verified, func(r *sign.Result) bool { return r.Signer.Name == "First" })
	in.Signers = str("")
	a("signers-empty", "Explicitly empty list recognizes nobody", in, invalid)
	in.Signers = list("", f.other)
	a("signers-unlisted", "Signer is not in the list", in, invalid)
	in.Signers = list("unknown", f.leaf)
	a("signers-input-error", "Unknown options abort verification", in, inputError)
	in = base
	in.SignerName = "Alice Example"
	a("name-without-signers", "A requested name requires a signer list", in, inputError)
	in = trusted
	in.Signers = list("root,valid-after="+sign.FormatTime(f.signedAt.Add(time.Minute)), f.root)
	a("signers-timestamp", "Allowed signers period is checked using trusted genTime", in, verified, func(r *sign.Result) bool { return len(r.Notices) == 0 })
	return cases
}
