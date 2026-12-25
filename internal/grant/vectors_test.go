package grant

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

type vectorCase struct {
	ID, Kind                 string
	Input, Context, Expected json.RawMessage
	InputHex                 *string
	AnyOrder                 bool
}

type vectorSuite struct {
	Keys map[string]struct {
		DID           string
		DummySeedByte byte
	}
	Signing json.RawMessage
	Cases   []vectorCase
}

func loadVectors(t *testing.T, name string) vectorSuite {
	t.Helper()
	path := filepath.Join("testdata", name+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	suite := decode[vectorSuite](t, raw)
	if len(suite.Cases) == 0 {
		t.Fatal("empty vector suite")
	}
	return suite
}

func decode[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var result T
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&result); err != nil {
		t.Fatal(err)
	}
	return result
}

func compareJSON(t *testing.T, got any, want json.RawMessage) {
	t.Helper()
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decode[any](t, raw), decode[any](t, want)) {
		t.Errorf("got  %s\nwant %s", raw, want)
	}
}

func TestGrantVectors(t *testing.T) {
	suite := loadVectors(t, "auth-grant-v1")
	t.Run("signing", func(t *testing.T) { checkSigning(t, suite, "iss", grantPrefix) })
	known := make([]string, 0, len(suite.Keys))
	for _, key := range suite.Keys {
		known = append(known, key.DID)
	}
	for _, c := range suite.Cases {
		t.Run(c.ID, func(t *testing.T) {
			if c.Kind != "" {
				t.Fatalf("unknown grant case kind %q", c.Kind)
			}
			ctx := decode[struct {
				grantContext
				Now    int64
				States []string
			}](t, c.Context)
			states := stateStore{}
			for i, record := range ctx.States {
				if _, _, reason := states.ingest([]byte(record), known, ctx.Now); reason != "" {
					t.Fatalf("context record %d rejected: %s", i, reason)
				}
			}
			who, reason := verifyGrant([]byte(decode[string](t, c.Input)), ctx.grantContext, states)
			if reason != "" {
				compareJSON(t, rejected(reason), c.Expected)
				return
			}
			compareJSON(t, object{"accepted": true, "identity": who}, c.Expected)
		})
	}
}

type mergeInput struct {
	KnownRoots []string
	Now        int64
	Records    []string
}

func TestStateVectors(t *testing.T) {
	suite := loadVectors(t, "auth-state-v1")
	t.Run("signing", func(t *testing.T) { checkSigning(t, suite, "root", statePrefix) })
	for _, c := range suite.Cases {
		t.Run(c.ID, func(t *testing.T) {
			switch c.Kind {
			case "merge":
				input := decode[mergeInput](t, c.Input)
				result := merge(input)
				compareJSON(t, result, c.Expected)
				if c.AnyOrder {
					checkOrders(t, input, invariantStores(t, result))
				}
			case "mistsign-revocation":
				// 失効文書を作るのは root 鍵を持つ mistl で、mistsign は作らない。
			default:
				t.Fatalf("unknown state case kind %q", c.Kind)
			}
		})
	}
}

func rejected(reason string) object {
	return object{"accepted": false, "reason": reason}
}

func dummyKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

func checkSigning(t *testing.T, suite vectorSuite, issuerField, prefix string) {
	t.Helper()
	fixture := decode[map[string]json.RawMessage](t, suite.Signing)
	value, reason := parseJSON(fixture["input"])
	o, ok := value.(object)
	if reason != "" || !ok {
		t.Fatalf("invalid signing input: %s", reason)
	}
	var issuer ed25519.PrivateKey
	for name, key := range suite.Keys {
		private := dummyKey(key.DummySeedByte)
		if !private.Public().(ed25519.PublicKey).Equal(didKey(key.DID)) {
			t.Fatalf("dummy key %q does not match its DID", name)
		}
		if key.DID == o[issuerField] {
			issuer = private
		}
	}
	if issuer == nil {
		t.Fatal("missing signing key")
	}
	message := signingString(o, "sig", prefix)
	sig := sign(issuer, message)
	o["sig"] = sig
	got := object{"input": o, "signature": sig, "signingString": message}
	if prefix == statePrefix {
		got["digest"] = digest(canonical(o))
	}
	compareJSON(t, got, suite.Signing)
}

func merge(input mergeInput) object {
	states := stateStore{}
	outcomes := make([]object, 0, len(input.Records))
	for i, record := range input.Records {
		outcome, digest, reason := states.ingest([]byte(record), input.KnownRoots, input.Now)
		if reason != "" {
			result := rejected(reason)
			result["index"] = i
			return result
		}
		outcomes = append(outcomes, object{"outcome": outcome, "digest": digest})
	}
	return object{"accepted": true, "outcomes": outcomes, "stores": stateSnapshot(states)}
}

func stateSnapshot(states stateStore) map[string]object {
	list := func(r revocations, key string) []object {
		out := make([]object, 0, len(r))
		for _, id := range slices.Sorted(maps.Keys(r)) {
			out = append(out, object{key: id, "at": r[id]})
		}
		return out
	}
	result := make(map[string]object, len(states))
	for root, s := range states {
		successors, retiredAt := states.succession(root)
		result[root] = object{
			"latestSeq": s.latest.seq, "latestDigest": s.latest.digest, "conflict": s.evidence != nil,
			"successors": successors, "retiredAt": retiredAt,
			"revokedDevices": list(s.revokedDevice, "did"), "revokedGrants": list(s.revokedGrant, "id"),
		}
	}
	return result
}

func invariantStores(t *testing.T, result object) map[string]object {
	t.Helper()
	stores, ok := result["stores"].(map[string]object)
	if !ok {
		t.Fatalf("missing stores: %v", result)
	}
	for _, store := range stores {
		delete(store, "latestSeq")
		delete(store, "latestDigest")
	}
	return stores
}

func checkOrders(t *testing.T, input mergeInput, want map[string]object) {
	t.Helper()
	input.Records = slices.Clone(input.Records)
	count := 0
	var permute func(int)
	permute = func(i int) {
		if i == len(input.Records) {
			count++
			t.Run(fmt.Sprintf("order-%d", count), func(t *testing.T) {
				got := invariantStores(t, merge(input))
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("got %v, want %v", got, want)
				}
			})
			return
		}
		for j := i; j < len(input.Records); j++ {
			input.Records[i], input.Records[j] = input.Records[j], input.Records[i]
			permute(i + 1)
			input.Records[i], input.Records[j] = input.Records[j], input.Records[i]
		}
	}
	permute(0)
}
