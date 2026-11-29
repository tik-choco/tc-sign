package jsoninput

import (
	"io"
	"strings"
	"testing"
)

func TestJSONCharacters(t *testing.T) {
	slash := string(rune(92))
	for _, text := range []string{
		`{"x":"` + slash + `ud800"}`,
		`{"x":"` + slash + `udfff"}`,
		`{"x":"` + slash + `ud800` + slash + `u0041"}`,
		`{"x":"` + slash + `ud800x` + slash + `udc00"}`,
		string([]byte{'"', 255, '"'}),
	} {
		if err := ValidateCharacters([]byte(text)); err == nil {
			t.Fatalf("不正文字を受理: %q", text)
		}
	}
	for _, text := range []string{
		`{"x":"` + slash + `ud83d` + slash + `ude00"}`,
		`{"x":"` + slash + slash + `ud800"}`,
		`{"x":"😀�"}`,
	} {
		if err := ValidateCharacters([]byte(text)); err != nil {
			t.Fatalf("有効な文字を拒否: %q %v", text, err)
		}
	}
}

func TestReadLimitedInputPropagatesError(t *testing.T) {
	if _, err := ReadLimited(io.MultiReader(strings.NewReader("x"), errorInput{})); err == nil {
		t.Fatal("読込みエラーを無視")
	}
}

type errorInput struct{}

func (errorInput) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
