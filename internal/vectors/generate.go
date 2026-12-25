package vectors

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/grant/granttest"
	"github.com/tik-choco/tc-sign/internal/sign"
	"github.com/tik-choco/tc-sign/internal/stablejson"
	"github.com/tik-choco/tc-sign/internal/timestamp/timestamptest"
)

// Generate returns the complete collection. root is the repository root, used
// solely to read the existing public TSA fixtures. No network or keystore is used.
func Generate(root string) (files map[string][]byte, err error) {
	// All must/check failures are defects in the fixture definitions, not input
	// errors. Surface them with a nonzero generator exit instead of partial output.
	defer func() {
		if p := recover(); p != nil {
			files, err = nil, fmt.Errorf("vector generation: %v", p)
		}
	}()
	files = make(map[string][]byte)
	f := newFixtures(root)
	files["stablejson.json"] = encode("stablejson", stableCases())
	files["didkey.json"] = encode("didkey", didCases())
	files["signature.json"] = encode("signature", f.signatureCases())
	files["delegation.json"] = encode("delegation", f.delegationCases())
	files["revocation.json"] = encode("revocation", f.revocationCases())
	files["verify.json"] = encode("verify", f.verifyCases())
	files["agreement-grant.json"] = encode("agreement-grant", f.agreementGrantCases())
	files["timestamp.json"] = encode("timestamp", f.timestampCases())
	return files, nil
}

func stableCases() []testCase[stableInput, stableOutput] {
	var cases []testCase[stableInput, stableOutput]
	addJSON := func(id, desc, mode, input string, valid bool) {
		add(&cases, id, desc, stableInput{Mode: mode, JSON: str(input)}, evalStable, func(o stableOutput) bool { return o.Valid == valid })
	}
	addJSON("nested", "Nested objects, arrays, null and booleans", "canonical", ` { "z": [null,true,false, {"b":2,"a":1}], "a":{} } `, true)
	addJSON("utf8-order", "UTF-8 byte order differs from UTF-16 order", "canonical", `{"\ud800\udc00":1,"\ue000":2,"\uffff":3,"a":4,"\ud83d\ude00":5}`, true)
	addJSON("integer-keys", "Lexicographic order, not JavaScript property enumeration", "canonical", `{"2":"two","10":"ten","1":"one","01":"leading"}`, true)
	addJSON("number-boundaries", "Binary64 and JS decimal/exponent thresholds", "canonical", `[1e-7,1e-6,0.0000010000000000000002,1e20,1e21,-1e-7,-1e21,9007199254740991,9007199254740992,9007199254740993,5e-324,1.7976931348623157e308,3.141592653589793]`, true)
	addJSON("negative-zero", "Negative zero normalizes to zero", "canonical", `[-0,-0.0,-0e0,0,2.0]`, true)
	addJSON("escapes", "Control characters, quote, slash, backslash and unescaped HTML/line separators", "canonical", `{"s":"\u0000\u0001\b\t\n\f\r\u001f\"\\\/ <>& \u2028\u2029 \u65e5\ud83d\ude00"}`, true)
	addJSON("no-unicode-normalization", "Composed and decomposed strings are distinct", "canonical", `{"\u00e9":"\u00e9","e\u0301":"e\u0301"}`, true)
	addJSON("duplicate-key", "Last scalar value wins when a duplicate object key is parsed", "canonical", `{"a":1,"a":2}`, true)
	addJSON("nonfinite", "Overflowing binary64 value is rejected", "canonical", `1e309`, false)
	addJSON("syntax", "Trailing comma is rejected", "canonical", `{"a":1,}`, false)
	addJSON("lone-high-surrogate", "Unpaired high surrogate is rejected before parsing", "canonical", `{"x":"\ud800"}`, false)
	addJSON("lone-low-surrogate", "Unpaired low surrogate in a key", "canonical", `{"\udfff":0}`, false)
	add(&cases, "invalid-utf8", "Invalid UTF-8 cannot be represented as a JSON string", stableInput{Mode: "canonical", JSONBase64: []byte{'"', 0xff, '"'}}, evalStable, func(o stableOutput) bool { return !o.Valid })
	addJSON("signature-safe-integers", "Signed JSON accepts safe integer endpoints and -0", "signature", `{"a":9007199254740991,"b":-9007199254740991,"c":-0}`, true)
	addJSON("signature-fraction", "Signed JSON rejects fractions even when integral in binary64", "signature", `{"extra":1.0}`, false)
	addJSON("signature-exponent", "Signed JSON rejects exponent notation", "signature", `{"extra":1e0}`, false)
	addJSON("signature-unsafe-integer", "Signed JSON rejects 2^53", "signature", `{"extra":9007199254740992}`, false)
	addJSON("signature-unsafe-negative", "Signed JSON rejects integers below -(2^53-1)", "signature", `{"extra":-9007199254740992}`, false)
	addJSON("signature-hidden-number", "Invalid numeric token in overwritten duplicate key is rejected", "signature", `{"extra":1.5,"extra":1}`, false)
	return cases
}

func didCases() []testCase[didInput, didOutput] {
	var cases []testCase[didInput, didOutput]
	for _, name := range []string{"alice", "bob", "carol"} {
		add(&cases, name, "Derive an Ed25519 public key and DID from a public label", didInput{SeedLabel: "mistsign-vector/" + name}, evalDID, func(o didOutput) bool { return o.Valid })
	}
	for _, c := range []struct{ id, desc, did string }{
		{"short", "Too short", "did:key:zbad"},
		{"method", "Wrong DID method", "did:web:example.org"},
		{"alphabet", "Wrong base58 alphabet", "did:key:z" + strings.Repeat("1", 46) + "0"},
		{"codec", "Wrong decoded multicodec and length", "did:key:z" + strings.Repeat("1", 47)},
		{"trailing", "Trailing characters", "did:key:z" + strings.Repeat("1", 48)},
	} {
		add(&cases, c.id, c.desc, didInput{DID: c.did}, evalDID, func(o didOutput) bool { return !o.Valid })
	}
	for _, c := range weakKeys {
		add(&cases, c.id, c.desc, didInput{DID: weakDID(c.keyHex)}, evalDID, func(o didOutput) bool { return !o.Valid })
	}
	return cases
}

// 拒否すべき公開鍵。前半は位数の小さい点の正規の符号化すべて、後半は正規でない符号化
// (y が p = 2^255-19 以上、または x = 0 で符号ビットが立つもの)。
var weakKeys = []struct{ id, desc, keyHex string }{
	{"small-order-1", "Small-order public key: identity (order 1)", identityKeyHex},
	{"small-order-2", "Small-order public key: y = p-1 (order 2)", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
	{"small-order-4", "Small-order public key: y = 0 (order 4)", strings.Repeat("00", 32)},
	{"small-order-4-sign", "Small-order public key: y = 0 with the sign bit (order 4)", strings.Repeat("00", 31) + "80"},
	{"small-order-8a", "Small-order public key (order 8)", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"},
	{"small-order-8a-sign", "Small-order public key with the sign bit (order 8)", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"},
	{"small-order-8b", "Small-order public key (order 8)", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"},
	{"small-order-8b-sign", "Small-order public key with the sign bit (order 8)", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"},
	{"non-canonical-identity-sign", "Non-canonical encoding: identity with the sign bit", "01" + strings.Repeat("00", 30) + "80"},
	{"non-canonical-order-2-sign", "Non-canonical encoding: y = p-1 with the sign bit", "ec" + strings.Repeat("ff", 31)},
	{"non-canonical-p", "Non-canonical encoding: y = p", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
	{"non-canonical-p-sign", "Non-canonical encoding: y = p with the sign bit", "ed" + strings.Repeat("ff", 31)},
	{"non-canonical-p-plus-1", "Non-canonical encoding: y = p+1", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
	{"non-canonical-p-plus-3", "Non-canonical encoding of an ordinary-order y: y = p+3", "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
	{"non-canonical-max", "Non-canonical encoding: y = 2^255-1", strings.Repeat("ff", 31) + "7f"},
	{"non-canonical-max-sign", "Non-canonical encoding: y = 2^255-1 with the sign bit", strings.Repeat("ff", 32)},
}

var identityKeyHex = "01" + strings.Repeat("00", 31)

func weakDID(keyHex string) string { return didkey.FromPublicKey(must(hex.DecodeString(keyHex))) }

// 単位元の公開鍵では、緩い検証器がどの内容にも有効とみなす固定の署名(R = 単位元、S = 0)。
func constantSignature() string {
	return base64.RawURLEncoding.EncodeToString(append([]byte{1}, make([]byte, ed25519.SignatureSize-1)...))
}

type fixtures struct {
	rootDir                    string
	now, signedAt, iat, exp    time.Time
	file                       fileInput
	root, leaf, other          string
	rootKey, leafKey, otherKey ed25519.PrivateKey
	grant, delegation          map[string]any // delegation は旧形式(DelegationV1)
	direct, delegated, legacy  string
	tsa                        *timestamptest.TSA
}

func newFixtures(rootDir string) *fixtures {
	a, b, c := derive(aliceLabel), derive(bobLabel), derive(carolLabel)
	t := time.Date(2026, 11, 30, 12, 0, 0, 123000000, time.UTC)
	f := &fixtures{rootDir: rootDir, now: t.Add(2 * time.Hour), signedAt: t, iat: t.Add(-24 * time.Hour), exp: t.Add(24 * time.Hour),
		file: fileInput{"report.bin", []byte{0, 1, 2, 0xff, 0x0a, 0x0d, 0x80, 0x42}},
		root: a.DID, leaf: b.DID, other: c.DID, rootKey: a.PrivateKey, leafKey: b.PrivateKey, otherKey: c.PrivateKey,
		tsa: must(timestamptest.NewVectorTSA(tsaLabel)),
	}
	f.grant = granttest.Grant(f.rootKey, f.leaf, "file-sign", f.iat, f.exp)
	f.delegation = must(sign.IssueDelegation(f.rootKey, f.leaf, f.iat, f.exp.Sub(f.iat)))
	f.direct = *evalSignature(signatureInput{SeedLabel: bobLabel, File: f.file, SignedAtMs: t.UnixMilli(), Comment: str("Mistsign <>& 日本語\n\u2028\u2029")}).Signature
	f.delegated = *evalSignature(signatureInput{SeedLabel: bobLabel, File: f.file, SignedAtMs: t.UnixMilli(), Grant: f.grant}).Signature
	// 旧形式の署名は新しく作れないので、公開済みの署名と同じ形を組み立てて署名する。
	wire := object(f.delegated)
	delete(wire, "grant")
	wire["delegation"] = f.delegation
	f.legacy = signed(wire, f.leafKey)
	return f
}

func (f *fixtures) signatureCases() []testCase[signatureInput, signatureOutput] {
	var cases []testCase[signatureInput, signatureOutput]
	base := signatureInput{SeedLabel: bobLabel, File: f.file, SignedAtMs: f.signedAt.UnixMilli()}
	a := func(id, desc string, in signatureInput, valid bool) {
		add(&cases, id, desc, in, evalSignature, func(o signatureOutput) bool { return o.Valid == valid })
	}
	a("binary", "Binary content without optional fields", base, true)
	in := base
	in.Comment = str("Mistsign <>& 日本語\n\u2028\u2029")
	a("comment", "Unicode and escapes in a comment", in, true)
	in = base
	in.Comment = str("")
	in.File = fileInput{"empty.txt", []byte{}}
	a("empty", "Empty file and explicitly empty comment", in, true)
	in = base
	in.Grant = f.grant
	a("grant", "Valid file-sign Grant attached", in, true)
	in.Grant = granttest.Grant(f.rootKey, f.leaf, "chat", f.iat, f.exp)
	a("grant-chat", "Cannot sign a file with a Grant for another purpose", in, false)
	in.Grant = granttest.Grant(f.rootKey, f.other, "file-sign", f.iat, f.exp)
	a("grant-other-audience", "Cannot sign a file with a Grant issued to another key", in, false)
	in.Grant = f.delegation
	a("grant-is-delegation-v1", "A DelegationV1 is not a Grant", in, false)
	in = base
	in.FromID = f.other
	a("wrong-from-id", "Cannot sign using a key that does not match fromId", in, false)
	in = base
	in.Grant = f.grant
	in.SignedAtMs = f.exp.UnixMilli()
	a("expired-grant", "Cannot issue a file signature at the expiry of the Grant", in, false)
	return cases
}

// Create a genuinely signed but semantically malformed delegation, so these
// negative cases exercise the rules rather than failing only on a bad signature.
func (f *fixtures) alteredDelegation(change func(map[string]any)) map[string]any {
	d := clone(f.delegation)
	change(d)
	return resignDelegation(d, f.rootKey)
}

func resignDelegation(d map[string]any, key ed25519.PrivateKey) map[string]any {
	payload := map[string]any{}
	for _, k := range []string{"v", "root", "leaf", "iat", "exp"} {
		payload[k] = d[k]
	}
	d["sig"] = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, must(stablejson.Marshal(payload))))
	return d
}

func (f *fixtures) delegationCases() []testCase[delegationInput, validity] {
	var cases []testCase[delegationInput, validity]
	a := func(id, desc string, d map[string]any, t time.Time, leaf string, valid bool) {
		add(&cases, id, desc, delegationInput{d, t.UnixMilli(), leaf}, evalDelegation, func(o validity) bool { return o.Valid == valid })
	}
	a("valid", "Valid root authorization of leaf", f.delegation, f.signedAt, f.leaf, true)
	a("no-expected-leaf", "Expected leaf may be omitted", f.delegation, f.signedAt, "", true)
	a("wrong-leaf", "Expected leaf does not match", f.delegation, f.signedAt, f.other, false)
	a("iat-minus-skew", "Exactly five minutes before iat", f.delegation, f.iat.Add(-5*time.Minute), f.leaf, true)
	a("iat-outside", "One millisecond before allowed skew", f.delegation, f.iat.Add(-5*time.Minute-time.Millisecond), f.leaf, false)
	a("exp-plus-skew", "Exactly five minutes after exp", f.delegation, f.exp.Add(5*time.Minute), f.leaf, true)
	a("exp-outside", "One millisecond after allowed skew", f.delegation, f.exp.Add(5*time.Minute+time.Millisecond), f.leaf, false)
	max := f.alteredDelegation(func(d map[string]any) { d["exp"] = sign.FormatTime(f.iat.Add(400 * 24 * time.Hour)) })
	a("400-days", "Exactly 400 days is accepted", max, f.signedAt, f.leaf, true)
	tooLong := f.alteredDelegation(func(d map[string]any) { d["exp"] = sign.FormatTime(f.iat.Add(400*24*time.Hour + time.Millisecond)) })
	a("over-400-days", "400 days plus one millisecond is rejected", tooLong, f.signedAt, f.leaf, false)
	a("same-root-leaf", "Root cannot delegate to itself", f.alteredDelegation(func(d map[string]any) { d["leaf"] = f.root }), f.signedAt, f.root, false)
	a("reversed-period", "iat must precede exp", f.alteredDelegation(func(d map[string]any) { d["exp"] = d["iat"] }), f.signedAt, f.leaf, false)
	a("version", "Unsupported delegation version", f.alteredDelegation(func(d map[string]any) { d["v"] = 2 }), f.signedAt, f.leaf, false)
	d := clone(f.delegation)
	d["sig"] = "bad"
	a("bad-sig", "Malformed signature", d, f.signedAt, f.leaf, false)
	d = clone(f.delegation)
	d["extra"] = "unsigned"
	a("unknown-field", "Unknown delegation fields are not in its own signing payload", d, f.signedAt, f.leaf, true)
	return cases
}

func (f *fixtures) revoke(key ed25519.PrivateKey, instant time.Time) string {
	return string(must(sign.IssueRevocation(key, f.leaf, instant, str("test revocation"), nil, f.now)))
}

func (f *fixtures) revocationCases() []testCase[revocationInput, validity] {
	var cases []testCase[revocationInput, validity]
	a := func(id, desc, doc string, valid bool) {
		add(&cases, id, desc, revocationInput{doc}, evalRevocation, func(o validity) bool { return o.Valid == valid })
	}
	valid := f.revoke(f.rootKey, f.signedAt.Add(10*time.Minute))
	a("valid", "Valid signed revocation", valid, true)
	a("malformed", "Not valid JSON", "{", false)
	a("tampered", "A changed reason invalidates the signature", strings.Replace(valid, "test revocation", "tampered", 1), false)
	alter := func(change func(map[string]any)) string { d := object(valid); change(d); return signed(d, f.rootKey) }
	entry := func(d map[string]any) map[string]any { return d["revoked"].([]any)[0].(map[string]any) }
	a("duplicate-leaf", "Duplicate revoked leaves", alter(func(d map[string]any) { d["revoked"] = []any{entry(d), entry(d)} }), false)
	a("self-revocation", "Issuer cannot revoke itself", alter(func(d map[string]any) { entry(d)["leaf"] = f.root }), false)
	a("noncanonical-time", "Revocation times must have millisecond and Z format", alter(func(d map[string]any) { entry(d)["revokedAt"] = "2026-11-30T12:00:00Z" }), false)
	a("future-boundary", "revokedAt exactly issuedAt + 5 minutes", alter(func(d map[string]any) { entry(d)["revokedAt"] = sign.FormatTime(f.now.Add(5 * time.Minute)) }), true)
	a("future-outside", "revokedAt exceeds issuedAt + 5 minutes", alter(func(d map[string]any) {
		entry(d)["revokedAt"] = sign.FormatTime(f.now.Add(5*time.Minute + time.Millisecond))
	}), false)
	a("unknown-field", "Additional fields are covered by the wire signature", alter(func(d map[string]any) { d["extra"] = true }), true)
	a("unknown-tampered", "An unsigned additional field invalidates the wire signature", pretty(func() map[string]any { d := object(valid); d["extra"] = true; return d }()), false)
	return cases
}

func (f *fixtures) readFixture(name string) []byte {
	return must(os.ReadFile(filepath.Join(f.rootDir, "internal", "timestamp", "testdata", name)))
}

func (f *fixtures) timestampCases() []testCase[timestampInput, timestampOutput] {
	var cases []testCase[timestampInput, timestampOutput]
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	a := func(id, desc string, in timestampInput, valid bool) {
		add(&cases, id, desc, in, evalTimestamp, func(o timestampOutput) bool { return o.Valid == valid })
	}
	for _, name := range []string{"freetsa", "digicert", "globalsign", "sslcom", "apple"} {
		root := name
		if name == "apple" {
			root = "apple-in-token"
		}
		in := timestampInput{f.readFixture(name + ".tst"), [][]byte{f.readFixture("roots/" + root + ".pem")}, timestamptest.FixtureDigest, now}
		desc := "Existing public TSA token and corresponding root"
		if name == "apple" {
			desc = "Apple token with unsupported SHA-1 signerInfo digest"
		}
		a(name, desc, in, name != "apple")
	}
	base := timestampInput{f.readFixture("digicert.tst"), [][]byte{f.readFixture("roots/digicert.pem")}, timestamptest.FixtureDigest, now}
	in := base
	in.DigestHex = strings.Repeat("00", 32)
	a("imprint-mismatch", "Digest does not match messageImprint", in, false)
	in = base
	in.Roots = [][]byte{f.readFixture("roots/freetsa.pem")}
	a("wrong-root", "Token is not chained to the supplied root", in, false)
	in = base
	in.Roots = nil
	a("no-roots", "Standalone verification without chain validation", in, true)
	in = base
	in.Token = append([]byte(nil), base.Token[:len(base.Token)-1]...)
	a("truncated", "Truncated token", in, false)
	in = base
	in.NowMs = time.Date(2026, 11, 29, 23, 0, 0, 0, time.UTC).UnixMilli()
	a("future", "genTime more than five minutes in the future", in, false)
	return cases
}
