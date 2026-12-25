package visible

import "testing"

func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"ふつうの文 A\tB":            "ふつうの文 A\tB",
		"900万円\x1b[1K\x1b[G9千円": "900万円<U+001B>[1K<U+001B>[G9千円",
		"a\rb":                  "a<U+000D>b",
		"a\r\nb\n署名者: 偽":        "a\n  | b\n  | 署名者: 偽",
		"\u009b2J":              "<U+009B>2J",
		"x\u202egnp.exe":        "x<U+202E>gnp.exe",
		"a\u2028b":              "a<U+2028>b",
		"👩\u200d💻":              "👩\u200d💻",
	} {
		if got := Text(in); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
}
