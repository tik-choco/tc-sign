// Package visible は、他人が書いた文字列を端末に安全に表示するための処理です。
package visible

import (
	"fmt"
	"strings"
	"unicode"
)

// Text は、端末の表示を変えられる文字(制御文字、双方向制御などの書式文字、行区切り)を見える形に置き換えます。
// 2 行目以降には字下げと「| 」を付け、mistsign 自身が出力した行と見分けられるようにします。
func Text(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteString("\n  | ")
		case r == '\t':
			b.WriteRune(r)
		// ZWJ と ZWNJ は、絵文字や一部の言語の正しい表記に必要で、並び順を変えません。
		case r == '\u200c' || r == '\u200d':
			b.WriteRune(r)
		case unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp):
			fmt.Fprintf(&b, "<U+%04X>", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
