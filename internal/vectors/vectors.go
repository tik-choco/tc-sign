// Package vectors generates public, language-independent interoperability fixtures.
package vectors

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/jsoninput"
	"github.com/tik-choco/tc-sign/internal/sign"
	"github.com/tik-choco/tc-sign/internal/stablejson"
	"github.com/tik-choco/tc-sign/internal/timestamp"
)

const (
	version           = 1
	seedDerivation    = "Ed25519 seed = SHA-256(UTF-8(seedLabel)); test keys only"
	tsaSeedDerivation = "P-256 scalar = SHA-256(UTF-8(mistsign-vector/tsa/<role>)), big-endian; roles: root, intermediate, tsa; RFC 6979 signatures; test CA only"
	aliceLabel        = "mistsign-vector/alice"
	bobLabel          = "mistsign-vector/bob"
	carolLabel        = "mistsign-vector/carol"
	tsaLabel          = "mistsign-vector/tsa"
)

type testCase[I, O any] struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Input       I      `json:"input"`
	Expected    O      `json:"expected"`
}

type suite[I, O any] struct {
	Version           int              `json:"version"`
	Category          string           `json:"category"`
	SeedDerivation    string           `json:"seedDerivation"`
	TSASeedDerivation string           `json:"tsaSeedDerivation,omitempty"`
	Cases             []testCase[I, O] `json:"cases"`
}

type validity struct {
	Valid bool `json:"valid"`
}

// These helpers fail loudly on a broken fixture, rather than silently writing
// an incorrect oracle. Both the generator and tests run the real evaluators.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func derive(label string) didkey.Identity {
	seed := sha256.Sum256([]byte(label))
	key := ed25519.NewKeyFromSeed(seed[:])
	return didkey.Identity{DID: didkey.FromPublicKey(key.Public().(ed25519.PublicKey)), PrivateKey: key}
}

func at(ms int64) time.Time { return time.UnixMilli(ms).UTC() }

func jsonBytes(v any) []byte { return must(json.Marshal(v)) }

func object(raw string) map[string]any {
	var v map[string]any
	check(json.Unmarshal([]byte(raw), &v))
	return v
}

func clone(v map[string]any) map[string]any { return object(string(jsonBytes(v))) }

func pretty(v any) string { return string(must(sign.PrettySignature(v))) }

func signed(wire map[string]any, key ed25519.PrivateKey) string {
	check(sign.Wire(wire, key))
	return pretty(wire)
}

func str(s string) *string { return &s }

func add[I, O any](cases *[]testCase[I, O], id, description string, in I, eval func(I) O, assert func(O) bool) {
	out := eval(in)
	if !assert(out) {
		panic(fmt.Sprintf("vector %s: unexpected Go result: %s", id, jsonBytes(out)))
	}
	*cases = append(*cases, testCase[I, O]{id, description, in, out})
}

func encode[I, O any](category string, cases []testCase[I, O]) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetIndent("", "  ")
	e.SetEscapeHTML(false)
	s := suite[I, O]{Version: version, Category: category, SeedDerivation: seedDerivation, Cases: cases}
	if category == "verify" {
		s.TSASeedDerivation = tsaSeedDerivation
	}
	check(e.Encode(s))
	return b.Bytes()
}

type stableInput struct {
	Mode       string  `json:"mode"` // canonical or signature (integer lexical restrictions)
	JSON       *string `json:"json,omitempty"`
	JSONBase64 []byte  `json:"jsonBase64,omitempty"`
}
type stableOutput struct {
	Valid     bool    `json:"valid"`
	Canonical *string `json:"canonical,omitempty"`
}

func evalStable(in stableInput) stableOutput {
	raw := in.JSONBase64
	if in.JSON != nil {
		raw = []byte(*in.JSON)
	}
	var err error
	if in.Mode == "signature" {
		err = jsoninput.ValidateSignature(raw)
	} else {
		err = jsoninput.ValidateCharacters(raw)
	}
	var v any
	if err != nil || json.Unmarshal(raw, &v) != nil {
		return stableOutput{}
	}
	canonical, err := stablejson.Marshal(v)
	if err != nil {
		return stableOutput{}
	}
	return stableOutput{true, str(string(canonical))}
}

type didInput struct {
	SeedLabel string `json:"seedLabel,omitempty"`
	DID       string `json:"did,omitempty"`
}
type didOutput struct {
	Valid        bool   `json:"valid"`
	PublicKeyHex string `json:"publicKeyHex,omitempty"`
	DID          string `json:"did,omitempty"`
}

func evalDID(in didInput) didOutput {
	did := in.DID
	var derived ed25519.PublicKey
	if in.SeedLabel != "" {
		id := derive(in.SeedLabel)
		did = id.DID
		derived = id.PrivateKey.Public().(ed25519.PublicKey)
	}
	pub, err := didkey.ToPublicKey(did)
	if err != nil {
		return didOutput{}
	}
	if derived != nil && !bytes.Equal(derived, pub) {
		panic("DID did not round-trip to the derived public key")
	}
	return didOutput{true, hex.EncodeToString(pub), didkey.FromPublicKey(pub)}
}

type fileInput struct {
	Name string `json:"name"`
	Data []byte `json:"dataBase64"`
}
type signatureInput struct {
	SeedLabel  string         `json:"seedLabel"`
	File       fileInput      `json:"file"`
	SignedAtMs int64          `json:"signedAtMs"`
	Comment    *string        `json:"comment,omitempty"`
	Grant      map[string]any `json:"grant,omitempty"`
	FromID     string         `json:"fromId,omitempty"` // override only to exercise key mismatch rejection
}
type signatureOutput struct {
	Valid              bool    `json:"valid"`
	Payload            *string `json:"payload,omitempty"`
	Signature          *string `json:"signature,omitempty"` // full .tcsig file, exact UTF-8
	TimestampDigestHex string  `json:"timestampDigestHex,omitempty"`
}

func evalSignature(in signatureInput) signatureOutput {
	// Replay only writes a fixture basename inside a newly created temp dir.
	if !filepath.IsLocal(in.File.Name) || filepath.Base(in.File.Name) != in.File.Name || in.File.Name == "." {
		panic("signature fixture must use a local basename")
	}
	identity := derive(in.SeedLabel)
	if in.FromID != "" {
		identity.DID = in.FromID
	}
	dir := must(os.MkdirTemp("", "mistsign-vectors-"))
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, in.File.Name)
	check(os.WriteFile(path, in.File.Data, 0600))
	raw, err := sign.File(path, identity, in.Comment, in.Grant, at(in.SignedAtMs))
	if err != nil {
		return signatureOutput{}
	}
	payload := must(sign.SigningPayload(object(string(raw))))
	digest := must(sign.TimestampDigest(raw))
	return signatureOutput{true, str(string(payload)), str(string(raw)), hex.EncodeToString(digest[:])}
}

type delegationInput struct {
	Delegation   map[string]any `json:"delegation"`
	NowMs        int64          `json:"nowMs"`
	ExpectedLeaf string         `json:"expectedLeaf"`
}

func evalDelegation(in delegationInput) validity {
	return validity{sign.VerifyDelegation(in.Delegation, at(in.NowMs), in.ExpectedLeaf) == nil}
}

type revocationInput struct {
	Document string `json:"document"`
}

func evalRevocation(in revocationInput) validity {
	return validity{sign.VerifyRevocation([]byte(in.Document)) == nil}
}

type timestampInput struct {
	Token     []byte   `json:"tokenBase64"`
	Roots     [][]byte `json:"rootsBase64,omitempty"`
	DigestHex string   `json:"digestHex"`
	NowMs     int64    `json:"nowMs"`
}
type timestampOutput struct {
	Valid      bool   `json:"valid"`
	GenTime    string `json:"genTime,omitempty"`
	AccuracyNs *int64 `json:"accuracyNs,omitempty"`
	TSA        string `json:"tsa,omitempty"`
}

func roots(pems [][]byte) (*x509.CertPool, error) {
	if len(pems) == 0 {
		return nil, nil
	}
	return timestamp.ParseRoots(pems)
}
func evalTimestamp(in timestampInput) timestampOutput {
	pool, err := roots(in.Roots)
	if err != nil {
		return timestampOutput{}
	}
	digest := must(hex.DecodeString(in.DigestHex))
	if len(digest) != 32 {
		panic("timestamp digest must be 32 bytes")
	}
	info, err := timestamp.Verify(in.Token, [32]byte(digest), pool, at(in.NowMs))
	if err != nil {
		return timestampOutput{}
	}
	out := timestampOutput{Valid: true, GenTime: info.GenTime.Format(time.RFC3339Nano), TSA: info.TSA}
	if info.HasAccuracy {
		ns := info.Accuracy.Nanoseconds()
		out.AccuracyNs = &ns
	}
	return out
}

type verifyInput struct {
	Signature        string    `json:"signature,omitempty"`
	SignatureBase64  []byte    `json:"signatureBase64,omitempty"`
	File             fileInput `json:"file"`
	NowMs            int64     `json:"nowMs"`
	Expect           string    `json:"expect,omitempty"`
	RequireTimestamp bool      `json:"requireTimestamp"`
	DirectOnly       bool      `json:"directOnly,omitempty"`
	AllowLegacy      bool      `json:"allowLegacyDelegation,omitempty"`
	RequireState     bool      `json:"requireState,omitempty"`
	Verifier         string    `json:"verifier,omitempty"`
	States           []string  `json:"states,omitempty"`
	Timestamp        []byte    `json:"timestampBase64,omitempty"`
	Roots            [][]byte  `json:"rootsBase64,omitempty"`
	Revocations      []string  `json:"revocations,omitempty"`
	Signers          *string   `json:"signers,omitempty"`
	SignerName       string    `json:"signerName,omitempty"`
}
type verifyOutput struct {
	Status     sign.ExplainStatus `json:"status"`
	ExitCode   int                `json:"exitCode"`
	Result     *sign.Result       `json:"result,omitempty"`
	Diagnostic string             `json:"diagnostic,omitempty"`
}

func evalVerify(in verifyInput) verifyOutput {
	pool, err := roots(in.Roots)
	if err != nil {
		return verifyOutput{Status: sign.ExplainError, ExitCode: 1, Diagnostic: err.Error()}
	}
	opts := sign.VerifyOptions{Expect: in.Expect, Now: at(in.NowMs), Timestamp: in.Timestamp, TSARoots: pool, RequireTimestamp: in.RequireTimestamp, SignerName: in.SignerName,
		DirectOnly: in.DirectOnly, AllowLegacyDelegation: in.AllowLegacy, RequireState: in.RequireState, Verifier: in.Verifier}
	if in.Signers != nil {
		opts.Signers = []byte(*in.Signers)
	}
	for _, r := range in.Revocations {
		opts.Revocations = append(opts.Revocations, []byte(r))
	}
	for _, state := range in.States {
		opts.States = append(opts.States, []byte(state))
	}
	raw := []byte(in.Signature)
	if in.SignatureBase64 != nil {
		raw = in.SignatureBase64
	}
	result, err := sign.Verify(sign.Input{Signature: raw, ContentName: in.File.Name, Options: opts,
		Content: func(string) (io.ReadCloser, string, error) {
			return io.NopCloser(bytes.NewReader(in.File.Data)), in.File.Name, nil
		},
	})
	status := sign.Explain(result, err, nil).Status
	if err != nil {
		return verifyOutput{Status: status, ExitCode: 1, Diagnostic: err.Error()}
	}
	exit := 2
	if result.Valid {
		exit = 0
	}
	return verifyOutput{Status: status, ExitCode: exit, Result: &result}
}
