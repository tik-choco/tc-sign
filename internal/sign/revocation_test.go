package sign

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/grant/granttest"
	"github.com/tik-choco/tc-sign/internal/timestamp"
	"github.com/tik-choco/tc-sign/internal/timestamp/timestamptest"
)

func issueTestRevocation(t *testing.T, root, leaf didkey.Identity, at, now time.Time) []byte {
	t.Helper()
	data, err := IssueRevocation(root.PrivateKey, leaf.DID, at, nil, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestIssueRevocationWire(t *testing.T) {
	root, leaf := documentIdentity(t, 21), documentIdentity(t, 22)
	now := time.Date(2026, 6, 1, 12, 0, 0, 123456789, time.UTC)
	at := now.Add(5 * time.Minute)
	reason := strings.Repeat("鍵", 999) + "🔑"
	data, err := IssueRevocation(root.PrivateKey, leaf.DID, at, &reason, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	if err := verifyWire(wire); err != nil {
		t.Fatalf("Mist wire: %v", err)
	}
	if want, err := PrettySignature(wire); err != nil || !bytes.Equal(data, want) {
		t.Fatalf("失効文書の書式が不正です: %v", err)
	}
	document, err := parseRevocation(data)
	if err != nil || document.issuer != root.DID || len(document.revoked) != 1 {
		t.Fatalf("失効文書が不正です: %+v, %v", document, err)
	}
	entry := document.revoked[0]
	if entry.leaf != leaf.DID || FormatTime(entry.at) != FormatTime(at) || entry.reason == nil || *entry.reason != reason || wire["issuedAt"] != FormatTime(now) {
		t.Fatalf("失効文書の値が不正です: %+v", entry)
	}
	if _, err := IssueRevocation(root.PrivateKey, leaf.DID, at.Add(time.Nanosecond), nil, nil, now); err == nil {
		t.Fatal("5 分を超える未来の失効を発行できました")
	}
}

func TestVerifyFileRejectsInvalidRevocationDocuments(t *testing.T) {
	root, leaf, other := documentIdentity(t, 21), documentIdentity(t, 22), documentIdentity(t, 23)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	target := filepath.Join(t.TempDir(), "doc.txt")
	documentWrite(t, target, []byte("report"))
	sig, err := File(target, leaf, nil, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	sigPath := target + ".tcsig"
	documentWrite(t, sigPath, sig)
	valid := issueTestRevocation(t, root, leaf, now, now)
	replacement := "�"
	withReplacement, err := IssueRevocation(root.PrivateKey, leaf.DID, now, &replacement, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	exactLimit := append(bytes.Repeat([]byte(" "), maxRevocationSize-len(valid)), valid...)
	if _, err := parseRevocation(exactLimit); err != nil {
		t.Fatalf("ちょうど 1 MiB の失効文書が拒否されました: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(map[string]any, map[string]any)
	}{
		{"type", func(w, _ map[string]any) { w["type"] = "tc-sign:signature" }},
		{"version", func(w, _ map[string]any) { w["v"] = 2 }},
		{"missing_issuedAt", func(w, _ map[string]any) { delete(w, "issuedAt") }},
		{"issuedAt_without_millis", func(w, _ map[string]any) { w["issuedAt"] = now.Format(time.RFC3339) }},
		{"revoked_not_array", func(w, _ map[string]any) { w["revoked"] = "invalid" }},
		{"empty_revoked", func(w, _ map[string]any) { w["revoked"] = []any{} }},
		{"too_many_revoked", func(w, _ map[string]any) { w["revoked"] = make([]any, 10001) }},
		{"non_object", func(w, _ map[string]any) { w["revoked"] = []any{nil} }},
		{"duplicate_leaf", func(w, e map[string]any) { w["revoked"] = []any{e, e} }},
		{"self_revocation", func(_, e map[string]any) { e["leaf"] = root.DID }},
		{"invalid_leaf", func(_, e map[string]any) { e["leaf"] = "did:key:invalid" }},
		{"invalid_revokedAt", func(_, e map[string]any) { e["revokedAt"] = "2026-06-01T12:00:00.000+00:00" }},
		{"future_revokedAt", func(_, e map[string]any) { e["revokedAt"] = FormatTime(now.Add(5*time.Minute + time.Millisecond)) }},
		{"null_reason", func(_, e map[string]any) { e["reason"] = nil }},
		{"long_reason", func(_, e map[string]any) { e["reason"] = strings.Repeat("鍵", 1001) }},
		{"unsafe_integer", func(w, _ map[string]any) { w["unknown"] = float64(9007199254740992) }},
	}
	check := func(t *testing.T, data []byte) {
		t.Helper()
		_, err := VerifyFile(target, sigPath, VerifyOptions{Now: now, Revocations: [][]byte{valid, data}})
		if err == nil {
			t.Fatal("不正な失効文書が拒否されませんでした")
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var wire map[string]any
			if err := json.Unmarshal(valid, &wire); err != nil {
				t.Fatal(err)
			}
			tc.mutate(wire, wire["revoked"].([]any)[0].(map[string]any))
			if err := Wire(wire, root.PrivateKey); err != nil {
				t.Fatal(err)
			}
			data, err := PrettySignature(wire)
			if err != nil {
				t.Fatal(err)
			}
			check(t, data)
		})
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"tampered_entry", bytes.Replace(valid, []byte(`"revokedAt": "`+FormatTime(now)), []byte(`"revokedAt": "`+FormatTime(now.Add(-time.Hour))), 1)},
		{"signer_mismatch", bytes.Replace(valid, []byte(root.DID), []byte(other.DID), 1)},
		{"fraction", bytes.Replace(valid, []byte(`"v": 1`), []byte(`"v": 1.0`), 1)},
		{"exponent", bytes.Replace(valid, []byte(`"v": 1`), []byte(`"v": 1e0`), 1)},
		{"isolated_surrogate", bytes.Replace(withReplacement, []byte(replacement), []byte(`\ud800`), 1)},
		{"invalid_utf8", bytes.Replace(withReplacement, []byte(replacement), []byte{0xff}, 1)},
		{"too_large", append(bytes.Repeat([]byte(" "), maxRevocationSize-len(valid)+1), valid...)},
		{"not_object", []byte("null")},
		{"empty", nil},
	} {
		t.Run(tc.name, func(t *testing.T) { check(t, tc.data) })
	}
}

func TestVerifyRevocationJudgmentTime(t *testing.T) {
	root, leaf := documentIdentity(t, 21), documentIdentity(t, 22)
	at := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	now := at.Add(4 * time.Hour)
	early := issueTestRevocation(t, root, leaf, at, now)
	late := issueTestRevocation(t, root, leaf, at.Add(3*time.Hour), now)
	documents := [][]byte{late, early}
	tsa, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyECDSAP256})
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "doc.txt")
	documentWrite(t, target, []byte("report"))
	sigPath := target + ".tcsig"
	d := granttest.Grant(root.PrivateKey, leaf.DID, "file-sign", at.Add(-24*time.Hour), at.Add(-24*time.Hour).Add(48*time.Hour))
	for _, tc := range []struct {
		name   string
		signed time.Time
		token  time.Time
		status string
		valid  bool
	}{
		{"verified_before", at, at.Add(-time.Millisecond), timestamp.StatusVerified, true},
		{"verified_equal", at.Add(-time.Minute), at, timestamp.StatusVerified, false},
		{"verified_after_backdated", at.Add(-2 * time.Hour), at.Add(time.Millisecond), timestamp.StatusVerified, false},
		{"late_timestamp_still_before", at.Add(-2 * time.Hour), at.Add(-time.Minute), timestamp.StatusVerified, true},
		{"no_timestamp", at.Add(-time.Minute), time.Time{}, timestamp.StatusNone, false},
		{"unverified_timestamp", at.Add(-time.Minute), at.Add(-time.Minute), timestamp.StatusUnverified, false},
		{"signedAt_exactly_five_minutes_after_token", at.Add(4 * time.Minute), at.Add(-time.Minute), timestamp.StatusVerified, true},
		{"signedAt_more_than_five_minutes_after_token", at.Add(4*time.Minute + time.Millisecond), at.Add(-time.Minute), timestamp.StatusVerified, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sig, err := File(target, leaf, nil, d, tc.signed)
			if err != nil {
				t.Fatal(err)
			}
			documentWrite(t, sigPath, sig)
			opts := VerifyOptions{Now: now, Revocations: documents}
			judgment := tc.signed
			if !tc.token.IsZero() {
				digest, err := TimestampDigest(sig)
				if err != nil {
					t.Fatal(err)
				}
				opts.Timestamp, err = tsa.Issue(digest, timestamptest.IssueOptions{
					GenTime: tc.token, Accuracy: time.Second, HasAccuracy: true,
				})
				if err != nil {
					t.Fatal(err)
				}
				if tc.status == timestamp.StatusVerified {
					opts.TSARoots = tsa.Roots
					judgment = tc.token
				}
			}
			res, err := VerifyFile(target, sigPath, opts)
			if err != nil || res.Valid != tc.valid || res.Time.Timestamp.Status != tc.status || res.Time.At != FormatTime(judgment) {
				t.Fatalf("判定結果が不正です: %+v, %v", res, err)
			}
			if tc.signed.After(judgment.Add(5 * time.Minute)) {
				if res.Revocation != nil || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "5 分") {
					t.Fatalf("時刻の矛盾が失効判定に先立って拒否されませんでした: %+v", res)
				}
				return
			}
			if res.Revocation == nil || res.Revocation.Issuer != root.DID || res.Revocation.RevokedAt != FormatTime(at) ||
				res.Revocation.BeforeRevocation != tc.valid || len(res.RevocationNotices) != 0 {
				t.Fatalf("失効の結果が不正です: %+v", res.Revocation)
			}
		})
	}
}

func TestVerifyRevocationMatchesInvalidLegacyRoot(t *testing.T) {
	root, leaf := documentIdentity(t, 21), documentIdentity(t, 22)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	target := filepath.Join(t.TempDir(), "doc.txt")
	documentWrite(t, target, []byte("report"))
	sig, err := File(target, leaf, nil, nil, now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(sig, &wire); err != nil {
		t.Fatal(err)
	}
	wire["delegation"] = map[string]any{"root": root.DID}
	if err := Wire(wire, leaf.PrivateKey); err != nil {
		t.Fatal(err)
	}
	sig, err = PrettySignature(wire)
	if err != nil {
		t.Fatal(err)
	}
	sigPath := target + ".tcsig"
	documentWrite(t, sigPath, sig)
	res, err := VerifyFile(target, sigPath, VerifyOptions{
		Now: now, AllowLegacyDelegation: true, Revocations: [][]byte{issueTestRevocation(t, root, leaf, now, now)},
	})
	if err != nil || res.Valid || res.Delegation == nil || res.Delegation.Valid ||
		res.Revocation == nil || res.Signer.ID != leaf.DID || len(res.RevocationNotices) != 0 {
		t.Fatalf("無効な委任への失効適用が不正です: %+v, %v", res, err)
	}
}
