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

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/grant/granttest"
	"github.com/tik-choco/tc-sign/internal/sign"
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

func TestFileTampering(t *testing.T) {
	root := documentIdentity(t, 4)
	leaf := documentIdentity(t, 5)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	signingGrant := granttest.Grant(root.PrivateKey, leaf.DID, "file-sign", now, now.Add(24*time.Hour))
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	documentWrite(t, path, []byte("original"))
	comment := "コメント"
	original, err := sign.File(path, leaf, &comment, signingGrant, now)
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
		{"grant.removed", func(w map[string]any) { delete(w, "grant") }},
		{"grant.replaced", func(w map[string]any) { w["grant"] = map[string]any{"v": float64(1)} }},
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
			data, err := sign.PrettySignature(wire)
			if err != nil {
				t.Fatal(err)
			}
			sig := filepath.Join(dir, "changed.tcsig")
			documentWrite(t, sig, data)
			result, err := sign.VerifyFile(path, sig, sign.VerifyOptions{Now: now})
			if err != nil || result.Valid || len(result.Errors) == 0 {
				t.Fatalf("改ざんが通りました: %+v %v", result, err)
			}
			commandResult(t, 2, nil, "verify", "--sig", sig, path)
		})
	}
	documentWrite(t, path+".tcsig", original)
	documentWrite(t, path, []byte("Original"))
	result, err := sign.VerifyFile(path, path+".tcsig", sign.VerifyOptions{Now: now})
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
	data, err := sign.File(path, id, nil, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"file.tcsig", "file.TCSIG", "renamed.json"} {
		sig := filepath.Join(dir, name)
		documentWrite(t, sig, data)
		detected, err := sign.DetectSignature(sig)
		if err != nil || !detected {
			t.Fatalf("署名を検出できません: %s %v", name, err)
		}
		commandResult(t, 0, nil, sig)
	}
	broken := filepath.Join(dir, "broken.tcsig")
	documentWrite(t, broken, []byte("broken"))
	detected, err := sign.DetectSignature(broken)
	if err != nil || !detected {
		t.Fatalf("壊れた署名を再署名してしまいます: %v", err)
	}
	result, err := sign.VerifyFile(path, broken, sign.VerifyOptions{})
	if err != nil || result.Valid {
		t.Fatalf("壊れた署名が通りました: %+v %v", result, err)
	}
	commandResult(t, 2, nil, broken)
	if _, err := os.Lstat(broken + ".tcsig"); !os.IsNotExist(err) {
		t.Fatalf("壊れた署名が再署名されました: %v", err)
	}
	detected, err = sign.DetectSignature(path)
	if err != nil || detected {
		t.Fatalf("通常ファイルの判定が不正: %v", err)
	}
	if _, err := sign.DetectSignature(dir); err == nil {
		t.Fatal("ディレクトリが通りました")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err == nil {
		if _, err := sign.DetectSignature(link); err == nil {
			t.Fatal("シンボリックリンクが通りました")
		}
	}
	oversized := filepath.Join(dir, "large.tcsig")
	documentWrite(t, oversized, bytes.Repeat([]byte{' '}, sign.MaxSignatureSize+1))
	if _, err := sign.ReadSignature(oversized); err == nil {
		t.Fatal("1 MiB 超の署名を読めました")
	}
	for _, name := range []string{"../outside", `..\outside`, "file:stream", ""} {
		if _, err := sign.SignatureTarget(filepath.Join(dir, "unsafe.json"), name); err == nil {
			t.Fatalf("署名の対象名が通りました: %q", name)
		}
	}
}
