package sign

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
)

func documentIdentity(t *testing.T, value byte) didkey.Identity {
	t.Helper()
	seed := bytes.Repeat([]byte{value}, ed25519.SeedSize)
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	t.Cleanup(func() { clear(key) })
	return didkey.Identity{DID: didkey.FromPublicKey(key.Public().(ed25519.PublicKey)), PrivateKey: key}
}

func documentWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestFileRoundTrip(t *testing.T) {
	id := documentIdentity(t, 1)
	now := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"日本語のファイル.txt", []byte("日本語の本文\n")},
		{"binary", []byte{0, 1, 2, 255}},
		{"large", bytes.Repeat([]byte{0, 255, 42}, 1<<20)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, tc.name)
			documentWrite(t, path, tc.data)
			comment := "確認用 <>&\u2028"
			data, err := File(path, id, &comment, nil, now)
			if err != nil {
				t.Fatal(err)
			}
			sig := path + ".tcsig"
			documentWrite(t, sig, data)
			result, err := VerifyFile(path, sig, VerifyOptions{Expect: id.DID, Now: now})
			if err != nil || !result.Valid {
				t.Fatalf("検証失敗: %+v %v", result, err)
			}
			if result.Comment == nil || *result.Comment != comment || !result.File.NameMatches {
				t.Fatalf("情報が一致しません: %+v", result)
			}
			if !bytes.HasSuffix(data, []byte("\n")) || !bytes.Contains(data, []byte("\n  \"")) {
				t.Fatal("書式が一致しません")
			}
			other := documentIdentity(t, 9)
			result, err = VerifyFile(path, sig, VerifyOptions{Expect: other.DID, Now: now})
			if err != nil || result.Valid {
				t.Fatalf("別 DID が通りました: %+v %v", result, err)
			}
			renamed := filepath.Join(dir, "renamed")
			documentWrite(t, renamed, tc.data)
			result, err = VerifyFile(renamed, sig, VerifyOptions{Now: now})
			if err != nil || !result.Valid || result.File.NameMatches {
				t.Fatalf("名前違いの扱いが不正: %+v %v", result, err)
			}
		})
	}
}

func TestFileDelegation(t *testing.T) {
	root := documentIdentity(t, 2)
	leaf := documentIdentity(t, 3)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d, err := IssueDelegation(root.PrivateKey, leaf.DID, now, 60*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	documentWrite(t, path, []byte("payload"))
	sig := path + ".tcsig"
	data, err := File(path, leaf, nil, d, now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	documentWrite(t, sig, data)
	for _, expect := range []string{"", root.DID, leaf.DID} {
		result, err := VerifyFile(path, sig, VerifyOptions{Expect: expect, Now: now.Add(48 * time.Hour)})
		if err != nil || !result.Valid || !result.Signer.Delegated || result.Signer.ID != root.DID {
			t.Fatalf("委任の検証失敗: %+v %v", result, err)
		}
	}
	var wire map[string]any
	if err := json.Unmarshal(data, &wire); err != nil {
		t.Fatal(err)
	}
	// 委任だけが無効でも、leaf が正しく署名した wire は検証できる。
	wire["delegation"].(map[string]any)["sig"] = "bad"
	if err := Wire(wire, leaf.PrivateKey); err != nil {
		t.Fatal(err)
	}
	data, err = PrettySignature(wire)
	if err != nil {
		t.Fatal(err)
	}
	documentWrite(t, sig, data)
	result, err := VerifyFile(path, sig, VerifyOptions{Expect: leaf.DID, Now: now.Add(48 * time.Hour)})
	if err != nil || !result.Valid || result.Signer.Delegated || result.Delegation.Valid {
		t.Fatalf("無効委任の扱いが不正: %+v %v", result, err)
	}
	var output bytes.Buffer
	if err := PrintVerification(&output, result); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "委任は無効") {
		t.Fatal(output.String())
	}
	result, err = VerifyFile(path, sig, VerifyOptions{Expect: root.DID, Now: now.Add(48 * time.Hour)})
	if err != nil || result.Valid {
		t.Fatalf("無効委任の root が通りました: %+v %v", result, err)
	}
	if _, err := File(path, leaf, nil, d, now.Add(90*24*time.Hour)); err == nil {
		t.Fatal("期限切れ委任で署名できました")
	}
}
