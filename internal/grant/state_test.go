package grant

import (
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/tik-choco/tc-sign/internal/didkey"
)

func testDID(key ed25519.PrivateKey) string {
	return didkey.FromPublicKey(key.Public().(ed25519.PublicKey))
}

func TestRevocationOverflow(t *testing.T) {
	const at = int64(day)
	key := dummyKey(1)
	root, holder := testDID(key), testDID(dummyKey(2))
	g := object{
		"t": "mist-grant", "v": int64(1), "id": strings.Repeat("f", 32),
		"iss": root, "aud": holder, "rel": "device", "use": "file-sign",
		"act": []any{"sign"}, "res": "*", "nbf": at, "exp": at + day, "par": nil,
	}
	g["sig"] = sign(key, signingString(g, "sig", grantPrefix))
	raw := []byte(canonical(g))
	ctx := grantContext{At: at, TimeProven: true, Holder: holder, Use: "file-sign", Act: "sign", Res: "*"}

	for _, tc := range []struct {
		kind, field  string
		maxPerRecord int
	}{
		{"grants", "id", 128},
		{"devices", "did", 256},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			const limit = 1024
			ids := make([]string, limit+1)
			for i := range ids {
				if tc.field == "id" {
					ids[i] = fmt.Sprintf("%032x", i)
				} else {
					seed := make([]byte, ed25519.SeedSize)
					binary.BigEndian.PutUint16(seed, uint16(i))
					ids[i] = testDID(ed25519.NewKeyFromSeed(seed))
				}
			}
			slices.Sort(ids)
			// Put the smallest ID last to exercise retention in both arrival orders.
			ids = append(ids[1:], ids[0])
			states, reversed := stateStore{}, stateStore{}
			var records [][]byte
			var prev any
			for batch := range slices.Chunk(ids, tc.maxPerRecord) {
				items := make([]any, 0, len(batch))
				for _, id := range batch {
					items = append(items, object{tc.field: id, "at": at + minute})
				}
				revoked := object{"devices": []any{}, "grants": []any{}}
				revoked[tc.kind] = items
				r := object{
					"t": "mist-state", "v": int64(1), "root": root, "seq": int64(len(records) + 1), "ts": at,
					"prev": prev, "next": nil, "pred": nil, "devices": []any{}, "revoked": revoked,
				}
				r["sig"] = sign(key, signingString(r, "sig", statePrefix))
				record := []byte(canonical(r))
				outcome, digest, reason := states.ingest(record, []string{root}, at)
				if outcome != "updated" || reason != "" {
					t.Fatalf("record %d: outcome %q, reason %q", len(records)+1, outcome, reason)
				}
				records = append(records, record)
				prev = digest
				want := ""
				if len(batch) == 1 {
					want = "revoked"
				}
				if _, reason := verifyGrant(raw, ctx, states); reason != want {
					t.Fatalf("after record %d: reason %q, want %q", len(records), reason, want)
				}
			}
			slices.Reverse(records)
			for _, record := range records {
				if _, _, reason := reversed.ingest(record, []string{root}, at); reason != "" {
					t.Fatal(reason)
				}
			}
			if _, reason := verifyGrant(raw, ctx, reversed); reason != "revoked" {
				t.Fatalf("after reverse intake: reason %q, want revoked", reason)
			}
			if !reflect.DeepEqual(stateSnapshot(states), stateSnapshot(reversed)) {
				t.Fatal("intake order changed the retained revocations")
			}
			s := states[root]
			if got := len(s.revokedDevice) + len(s.revokedGrant); got != limit {
				t.Errorf("stored %d revocations, want %d", got, limit)
			}
		})
	}
}
