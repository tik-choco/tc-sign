// Command vectorgen regenerates the public interoperability test vectors.
package main

import (
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/tik-choco/tc-sign/internal/vectors"
)

func main() {
	// Run from the repository root (also the working directory of just vectors).
	files, err := vectors.Generate(".")
	if err != nil {
		log.Fatal(err)
	}
	out := filepath.Join("testdata", "vectors")
	if err := os.MkdirAll(out, 0755); err != nil {
		log.Fatal(err)
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if err := os.WriteFile(filepath.Join(out, name), files[name], 0644); err != nil {
			log.Fatal(err)
		}
		fmt.Println(filepath.Join(out, name))
	}
}
