package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// go.mod の依存(間接依存を含む)が、モジュールと版の組で THIRD_PARTY_NOTICES に
// 載っていることを確かめる。依存を更新したら THIRD_PARTY_NOTICES も更新すること。
func TestThirdPartyNoticesListsEveryModule(t *testing.T) {
	root := filepath.Join("..", "..")
	gomod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	notices, err := os.ReadFile(filepath.Join(root, "THIRD_PARTY_NOTICES"))
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, line := range strings.Split(string(notices), "\n") {
		listed[strings.TrimSpace(line)] = true
	}
	inBlock := false
	count := 0
	for _, raw := range strings.Split(string(gomod), "\n") {
		line := strings.TrimSpace(raw)
		if i := strings.Index(line, "//"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		switch {
		case line == "require (":
			inBlock = true
			continue
		case inBlock && line == ")":
			inBlock = false
			continue
		case strings.HasPrefix(line, "require "):
			line = strings.TrimSpace(strings.TrimPrefix(line, "require "))
		case !inBlock:
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		count++
		if entry := fields[0] + " " + fields[1]; !listed[entry] {
			t.Errorf("THIRD_PARTY_NOTICES に %q がありません", entry)
		}
	}
	if count == 0 {
		t.Fatal("go.mod から依存を読み取れませんでした")
	}
}
