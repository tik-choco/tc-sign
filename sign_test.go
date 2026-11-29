package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func documentIdentity(t *testing.T, value byte) identity {
	t.Helper()
	seed := bytes.Repeat([]byte{value}, ed25519.SeedSize)
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	t.Cleanup(func() { clear(key) })
	return identity{DID: didFromPublicKey(key.Public().(ed25519.PublicKey)), PrivateKey: key}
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
			data, err := signFile(path, id, &comment, nil, now)
			if err != nil {
				t.Fatal(err)
			}
			sig := path + ".tcsig"
			documentWrite(t, sig, data)
			result, err := verifyFile(path, sig, id.DID)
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
			result, err = verifyFile(path, sig, other.DID)
			if err != nil || result.Valid {
				t.Fatalf("別 DID が通りました: %+v %v", result, err)
			}
			renamed := filepath.Join(dir, "renamed")
			documentWrite(t, renamed, tc.data)
			result, err = verifyFile(renamed, sig, "")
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
	d, err := issueDelegation(root.PrivateKey, leaf.DID, now, 60*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	documentWrite(t, path, []byte("payload"))
	sig := path + ".tcsig"
	data, err := signFile(path, leaf, nil, d, now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	documentWrite(t, sig, data)
	for _, expect := range []string{"", root.DID, leaf.DID} {
		result, err := verifyFile(path, sig, expect)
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
	if err := signWire(wire, leaf.PrivateKey); err != nil {
		t.Fatal(err)
	}
	data, err = prettySignature(wire)
	if err != nil {
		t.Fatal(err)
	}
	documentWrite(t, sig, data)
	result, err := verifyFile(path, sig, leaf.DID)
	if err != nil || !result.Valid || result.Signer.Delegated || result.Delegation.Valid {
		t.Fatalf("無効委任の扱いが不正: %+v %v", result, err)
	}
	var output bytes.Buffer
	if err := printVerification(&output, result); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "委任は無効") {
		t.Fatal(output.String())
	}
	result, err = verifyFile(path, sig, root.DID)
	if err != nil || result.Valid {
		t.Fatalf("無効委任の root が通りました: %+v %v", result, err)
	}
	if _, err := signFile(path, leaf, nil, d, now.Add(90*24*time.Hour)); err == nil {
		t.Fatal("期限切れ委任で署名できました")
	}
}

func TestFileTampering(t *testing.T) {
	root := documentIdentity(t, 4)
	leaf := documentIdentity(t, 5)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	delegation, err := issueDelegation(root.PrivateKey, leaf.DID, now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	documentWrite(t, path, []byte("original"))
	comment := "コメント"
	original, err := signFile(path, leaf, &comment, delegation, now)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"type", func(w map[string]any) { w["type"] = "other" }},
		{"version", func(w map[string]any) { w["v"] = float64(2) }},
		{"fromId", func(w map[string]any) { w["fromId"] = root.DID }},
		{"file.name", func(w map[string]any) { w["file"].(map[string]any)["name"] = "other" }},
		{"file.size", func(w map[string]any) { w["file"].(map[string]any)["size"] = float64(4) }},
		{"file.sha256", func(w map[string]any) { w["file"].(map[string]any)["sha256"] = strings.Repeat("0", 64) }},
		{"signedAt", func(w map[string]any) { w["signedAt"] = "2026-01-02T00:00:00.000Z" }},
		{"comment", func(w map[string]any) { w["comment"] = "変更" }},
		{"delegation.removed", func(w map[string]any) { delete(w, "delegation") }},
		{"delegation.replaced", func(w map[string]any) { w["delegation"] = map[string]any{"v": float64(1)} }},
		{"signature", func(w map[string]any) { w["signature"] = w["signature"].(string)[:20] }},
		{"unknown", func(w map[string]any) { w["extra"] = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var wire map[string]any
			if err := json.Unmarshal(original, &wire); err != nil {
				t.Fatal(err)
			}
			tc.mutate(wire)
			data, err := prettySignature(wire)
			if err != nil {
				t.Fatal(err)
			}
			sig := filepath.Join(dir, "changed.tcsig")
			documentWrite(t, sig, data)
			result, err := verifyFile(path, sig, "")
			if err != nil || result.Valid || len(result.Errors) == 0 {
				t.Fatalf("改ざんが通りました: %+v %v", result, err)
			}
			commandResult(t, 2, nil, "verify", "--sig", sig, path)
		})
	}
	documentWrite(t, path+".tcsig", original)
	documentWrite(t, path, []byte("Original"))
	result, err := verifyFile(path, path+".tcsig", "")
	if err != nil || result.Valid {
		t.Fatalf("1 byte の改ざんが通りました: %+v %v", result, err)
	}
	commandResult(t, 2, nil, "verify", path)
}

func TestSignatureDetection(t *testing.T) {
	id := documentIdentity(t, 6)
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	documentWrite(t, path, []byte("content"))
	data, err := signFile(path, id, nil, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"file.tcsig", "file.TCSIG", "renamed.json"} {
		sig := filepath.Join(dir, name)
		documentWrite(t, sig, data)
		detected, err := detectSignature(sig)
		if err != nil || !detected {
			t.Fatalf("署名を検出できません: %s %v", name, err)
		}
		commandResult(t, 0, nil, sig)
	}
	broken := filepath.Join(dir, "broken.tcsig")
	documentWrite(t, broken, []byte("broken"))
	detected, err := detectSignature(broken)
	if err != nil || !detected {
		t.Fatalf("壊れた署名を再署名してしまいます: %v", err)
	}
	result, err := verifyFile(path, broken, "")
	if err != nil || result.Valid {
		t.Fatalf("壊れた署名が通りました: %+v %v", result, err)
	}
	commandResult(t, 2, nil, broken)
	if _, err := os.Lstat(broken + ".tcsig"); !os.IsNotExist(err) {
		t.Fatalf("壊れた署名が再署名されました: %v", err)
	}
	detected, err = detectSignature(path)
	if err != nil || detected {
		t.Fatalf("通常ファイルの判定が不正: %v", err)
	}
	if _, err := detectSignature(dir); err == nil {
		t.Fatal("ディレクトリが通りました")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err == nil {
		if _, err := detectSignature(link); err == nil {
			t.Fatal("シンボリックリンクが通りました")
		}
	}
	oversized := filepath.Join(dir, "large.tcsig")
	documentWrite(t, oversized, bytes.Repeat([]byte{' '}, maxSignatureSize+1))
	if _, err := readSignature(oversized); err == nil {
		t.Fatal("1 MiB 超の署名を読めました")
	}
	for _, name := range []string{"../outside", `..\outside`, "file:stream", ""} {
		if _, err := signatureTarget(filepath.Join(dir, "unsafe.json"), name); err == nil {
			t.Fatalf("署名の対象名が通りました: %q", name)
		}
	}
}
