package fileio

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExclusiveOutput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "output")
	if err := WriteExclusive(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteExclusive(path, []byte("changed"), 0600); err == nil {
		t.Fatal("既存の出力を上書きしました")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "original" {
		t.Fatal("既存の出力が変わりました")
	}
}
