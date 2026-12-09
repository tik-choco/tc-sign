package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/sign"
	"github.com/tik-choco/tc-sign/internal/timestamp/timestamptest"
)

func TestCLIKeyRevoke(t *testing.T) {
	mockKeyStorage(t)
	dir := t.TempDir()
	t.Setenv("MISTSIGN_HOME", filepath.Join(dir, "unused"))
	store := filepath.Join(dir, "root")
	password := filepath.Join(dir, "password.txt")
	putCommandFixture(t, password, "dummy-key-password\n")
	commandResult(t, 0, nil, "key", "generate", "--keystore", store, "--password-file", password)
	root, _ := commandResult(t, 0, nil, "key", "did", "--keystore", store)
	leaf, other := documentIdentity(t, 21), documentIdentity(t, 22)
	type revoked struct {
		Leaf      string
		RevokedAt string
		Reason    *string
	}
	decode := func(data string) (string, []revoked) {
		t.Helper()
		var document struct {
			Type     string
			V        int
			FromID   string
			IssuedAt string
			Revoked  []revoked
		}
		if err := json.Unmarshal([]byte(data), &document); err != nil {
			t.Fatal(err)
		}
		if document.Type != "tc-sign:revocation" || document.V != 1 || document.FromID != strings.TrimSpace(root) {
			t.Fatalf("失効文書の形式が不正です: %s", data)
		}
		return document.IssuedAt, document.Revoked
	}
	revoke := func(code int, args ...string) string {
		t.Helper()
		base := []string{"key", "revoke", "--keystore", store, "--password-file", password}
		out, _ := commandResult(t, code, nil, append(base, args...)...)
		return out
	}
	defaultTime := revoke(0, "--leaf", leaf.DID)
	issued, entries := decode(defaultTime)
	if len(entries) != 1 || entries[0].Leaf != leaf.DID || entries[0].RevokedAt != issued || entries[0].Reason != nil {
		t.Fatalf("既定の失効時刻が不正です: %s", defaultTime)
	}

	first := "2026-01-01T09:00:00+09:00"
	firstUTC := "2026-01-01T00:00:00.000Z"
	original := filepath.Join(dir, "original.json")
	out := revoke(0, "--leaf", leaf.DID, "--at", first, "--reason", "初回", "-o", original)
	if out != "" {
		t.Fatalf("-o 指定時に標準出力が使われました: %s", out)
	}
	originalData, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	_, entries = decode(string(originalData))
	if len(entries) != 1 || entries[0].Leaf != leaf.DID || entries[0].RevokedAt != firstUTC ||
		entries[0].Reason == nil || *entries[0].Reason != "初回" {
		t.Fatalf("オフセット付きの時刻または理由が不正です: %s", originalData)
	}
	out = revoke(0, "--leaf", other.DID, "--at", first, "--from", original)
	_, entries = decode(out)
	if len(entries) != 2 || entries[0].Leaf != leaf.DID || entries[0].RevokedAt != firstUTC || entries[1].Leaf != other.DID {
		t.Fatalf("既存の項目を引き継げませんでした: %s", out)
	}
	for _, tc := range []struct {
		name, at, expectedAt, expectedReason string
	}{
		{"keep_earlier_existing", "2026-01-02T00:00:00Z", firstUTC, "初回"},
		{"use_earlier_new", "2025-12-31T00:00:00Z", "2025-12-31T00:00:00.000Z", "更新"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := revoke(0, "--leaf", leaf.DID, "--at", tc.at, "--reason", "更新", "--from", original)
			_, entries := decode(out)
			if len(entries) != 1 || entries[0].RevokedAt != tc.expectedAt ||
				entries[0].Reason == nil || *entries[0].Reason != tc.expectedReason {
				t.Fatalf("早いほうの失効が残りませんでした: %s", out)
			}
		})
	}
	foreign := filepath.Join(dir, "foreign.json")
	now := time.Now()
	foreignData, err := sign.IssueRevocation(other.PrivateKey, leaf.DID, now, nil, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	documentWrite(t, foreign, foreignData)
	revoke(1, "--leaf", leaf.DID, "--from", foreign)
	tampered := filepath.Join(dir, "tampered.json")
	putCommandFixture(t, tampered, strings.Replace(string(originalData), "初回", "改ざん", 1))
	revoke(1, "--leaf", other.DID, "--from", tampered)
	revoke(1, "--leaf", leaf.DID, "--at", now.Add(time.Hour).Format(time.RFC3339))
	revoke(1, "--leaf", leaf.DID, "--at", "invalid")
	revoke(1, "--leaf", leaf.DID, "--from", original, "-o", original)
	after, err := os.ReadFile(original)
	if err != nil || string(after) != string(originalData) {
		t.Fatalf("既存の出力先が変化しました: %v", err)
	}
}

func TestCLIVerifyRevocations(t *testing.T) {
	t.Setenv("MISTSIGN_TSA_ROOTS", "")
	dir := t.TempDir()
	t.Setenv("MISTSIGN_HOME", filepath.Join(dir, "unused"))
	root, leaf, other := documentIdentity(t, 21), documentIdentity(t, 22), documentIdentity(t, 23)
	at := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	signedAt := at.Add(-time.Hour)
	delegation, err := sign.IssueDelegation(root.PrivateKey, leaf.DID, signedAt, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "report.txt")
	documentWrite(t, target, []byte("report"))
	sig, err := sign.File(target, leaf, nil, delegation, signedAt)
	if err != nil {
		t.Fatal(err)
	}
	sigPath := target + ".tcsig"
	documentWrite(t, sigPath, sig)

	early := filepath.Join(dir, "early.json")
	late := filepath.Join(dir, "late.json")
	foreign := filepath.Join(dir, "foreign.json")
	reason := "鍵の漏えい"
	for _, doc := range []struct {
		path string
		at   time.Time
	}{
		{early, at}, {late, at.Add(time.Hour)}, {foreign, at},
	} {
		issuer := root
		if doc.path == foreign {
			issuer = other
		}
		data, err := sign.IssueRevocation(issuer.PrivateKey, leaf.DID, doc.at, &reason, nil, at.Add(2*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		documentWrite(t, doc.path, data)
	}

	plain, _ := commandResult(t, 0, nil, "verify", "--json", target)
	if !strings.Contains(plain, `"revocationNotices":[]`) || strings.Contains(plain, `"revocation":`) {
		t.Fatalf("失効なしの JSON が不正です: %s", plain)
	}
	t.Run("no_timestamp", func(t *testing.T) {
		out, _ := commandResult(t, 2, nil, "verify", "--revocations", early, target)
		if !strings.Contains(out, "確認済みの時刻証明がなく") {
			t.Fatalf("失効の理由が表示されませんでした: %s", out)
		}
	})
	wantNotice := "注意: この鍵は root " + other.DID + " から " + sign.FormatTime(at) + " 以降の失効が申告されています"
	t.Run("different_root", func(t *testing.T) {
		out, _ := commandResult(t, 0, nil, "verify", "--expect", root.DID, "--revocations", foreign, target)
		if !strings.Contains(out, wantNotice) || strings.Contains(out, "失効:") {
			t.Fatalf("別の root の失効の表示が不正です: %s", out)
		}
	})
	t.Run("no_delegation", func(t *testing.T) {
		data, err := sign.File(target, leaf, nil, nil, signedAt)
		if err != nil {
			t.Fatal(err)
		}
		noDelegation := filepath.Join(dir, "no-delegation.tcsig")
		documentWrite(t, noDelegation, data)
		out, _ := commandResult(t, 0, nil, "verify", "--sig", noDelegation, "--revocations", foreign, "--json", target)
		var result sign.Result
		if err := json.Unmarshal([]byte(out), &result); err != nil {
			t.Fatal(err)
		}
		if !result.Valid || result.Revocation != nil || len(result.RevocationNotices) != 1 {
			t.Fatalf("委任なしの失効の結果が不正です: %s", out)
		}
		notice := result.RevocationNotices[0]
		if notice.Issuer != other.DID || notice.RevokedAt != sign.FormatTime(at) || notice.Reason == nil || *notice.Reason != reason {
			t.Fatalf("失効の申告が不正です: %+v", notice)
		}
	})

	tsa, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyECDSAP256})
	if err != nil {
		t.Fatal(err)
	}
	roots := filepath.Join(dir, "tsa-root.pem")
	documentWrite(t, roots, tsa.RootPEM)
	digest, err := sign.TimestampDigest(sig)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		at   time.Time
		code int
	}{
		{"verified_before", at.Add(-time.Second), 0},
		{"verified_after", at.Add(time.Second), 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, err := tsa.Issue(digest, timestamptest.IssueOptions{GenTime: tc.at})
			if err != nil {
				t.Fatal(err)
			}
			documentWrite(t, sigPath+".tst", token)
			commandResult(t, 2, nil, "verify", "--revocations", early, target)
			out, _ := commandResult(t, tc.code, nil, "--revocations", late, "--revocations", early, "--tsa-roots", roots, "--json", sigPath)
			var result sign.Result
			if err := json.Unmarshal([]byte(out), &result); err != nil {
				t.Fatal(err)
			}
			valid := tc.code == 0
			if result.Valid != valid || result.Time.At != sign.FormatTime(tc.at) || result.Revocation == nil ||
				result.Revocation.Issuer != root.DID || result.Revocation.RevokedAt != sign.FormatTime(at) || result.Revocation.BeforeRevocation != valid ||
				result.Revocation.Reason == nil || *result.Revocation.Reason != reason {
				t.Fatalf("失効の結果が不正です: %s", out)
			}
			human, _ := commandResult(t, tc.code, nil, "verify", "--revocations", early, "--tsa-roots", roots, target)
			want := "時刻証明の時刻が失効時刻以降です"
			if valid {
				want = "失効: root " + root.DID + " により " + sign.FormatTime(at) + " に失効(時刻証明で失効前と確認できたため有効)"
			}
			if !strings.Contains(human, want) {
				t.Fatalf("失効の表示が不正です: %s", human)
			}
		})
	}

	validDoc, err := os.ReadFile(early)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, data string
	}{
		{"format", `{"type":"tc-sign:revocation","v":1}`},
		{"tampered", strings.Replace(string(validDoc), reason, "改ざん", 1)},
		{"issuer_mismatch", strings.Replace(string(validDoc), root.DID, other.DID, 1)},
		{"oversize", strings.Repeat(" ", 1<<20) + string(validDoc)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := filepath.Join(dir, tc.name+".json")
			putCommandFixture(t, bad, tc.data)
			out, _ := commandResult(t, 1, nil, "verify", "--revocations", early, "--revocations", bad, "--json", target)
			if out != "" {
				t.Fatalf("不正な失効文書に検証結果が返りました: %s", out)
			}
		})
	}
	_, stderr := commandResult(t, 1, nil, "--revocations", early, target)
	if !strings.Contains(stderr, "署名では --revocations オプションは指定できません") {
		t.Fatalf("署名の自動判定で --revocations が拒否されませんでした: %s", stderr)
	}
}

// TestCLIKeyRevokeWithRootKey は、鍵ストアにない root (MISTL のルート DID など) の鍵を
// mistl key export と同じ暗号化 JSON で受け取り、失効文書を発行できることを確かめます。
func TestCLIKeyRevokeWithRootKey(t *testing.T) {
	mockKeyStorage(t)
	t.Setenv("MISTSIGN_TSA_ROOTS", "")
	dir := t.TempDir()
	unused := filepath.Join(dir, "unused")
	t.Setenv("MISTSIGN_HOME", unused)
	rootStore, leafStore := filepath.Join(dir, "root"), filepath.Join(dir, "leaf")
	password, passphrase := filepath.Join(dir, "password.txt"), filepath.Join(dir, "passphrase.txt")
	putCommandFixture(t, password, "dummy-key-password\n")
	putCommandFixture(t, passphrase, "dummy-transfer-passphrase\n")
	commandResult(t, 0, nil, "key", "generate", "--keystore", rootStore, "--password-file", password)
	commandResult(t, 0, nil, "key", "generate", "--keystore", leafStore, "--password-file", password)
	rootText, _ := commandResult(t, 0, nil, "key", "did", "--keystore", rootStore)
	leafText, _ := commandResult(t, 0, nil, "key", "did", "--keystore", leafStore)
	root, leaf := strings.TrimSpace(rootText), strings.TrimSpace(leafText)
	delegation, _ := commandResult(t, 0, nil, "key", "delegate", "--keystore", rootStore, "--leaf", leaf, "--password-file", password)
	commandResult(t, 0, strings.NewReader(delegation), "key", "link", "--keystore", leafStore, "-")
	target := filepath.Join(dir, "report.txt")
	putCommandFixture(t, target, "report")
	commandResult(t, 0, nil, "sign", "--keystore", leafStore, "--password-file", password, target)
	commandResult(t, 0, nil, "verify", "--expect", root, target+".tcsig")

	// mistl key export と同じ形式 (トップレベルに cipherText を持つ EncryptedPayload)。
	exported, _ := commandResult(t, 0, nil, "key", "export", "--keystore", rootStore, "--password-file", password, "--export-passphrase-file", passphrase)
	exportFile := filepath.Join(dir, "root-export.json")
	putCommandFixture(t, exportFile, exported)

	revocations := filepath.Join(dir, "revocations.json")
	commandResult(t, 0, strings.NewReader(exported), "key", "revoke", "--root-key", "-", "--import-passphrase-file", passphrase, "--leaf", leaf, "-o", revocations)
	data, err := os.ReadFile(revocations)
	if err != nil {
		t.Fatal(err)
	}
	var document struct{ FromID string }
	if err := json.Unmarshal(data, &document); err != nil || document.FromID != root {
		t.Fatalf("root の失効文書になっていません: %s (%v)", data, err)
	}
	commandResult(t, 2, nil, "verify", "--expect", root, "--revocations", revocations, target+".tcsig")

	// ファイルからも読め、--from で引き継げる。
	other := documentIdentity(t, 31)
	out, _ := commandResult(t, 0, nil, "key", "revoke", "--root-key", exportFile, "--import-passphrase-file", passphrase, "--leaf", other.DID, "--from", revocations)
	if !strings.Contains(out, leaf) || !strings.Contains(out, other.DID) {
		t.Fatalf("既存の失効を引き継げませんでした: %s", out)
	}

	// root の鍵は鍵ストアに保存しない。
	if _, err := os.Stat(unused); !os.IsNotExist(err) {
		t.Fatalf("既定の鍵ストアが作られました: %v", err)
	}
	for _, args := range [][]string{
		{"--root-key", exportFile, "--import-passphrase-file", passphrase, "--keystore", rootStore, "--leaf", leaf},
		{"--root-key", exportFile, "--import-passphrase-file", passphrase, "--password-file", password, "--leaf", leaf},
		{"--import-passphrase-file", passphrase, "--keystore", rootStore, "--password-file", password, "--leaf", leaf},
		{"--root-key", exportFile, "--import-passphrase-file", password, "--leaf", leaf},
	} {
		commandResult(t, 1, nil, append([]string{"key", "revoke"}, args...)...)
	}
}
