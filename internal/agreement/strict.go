package agreement

import (
	"bytes"
	"encoding/json"
	"strconv"
	"unicode/utf8"

	"github.com/tik-choco/tc-sign/internal/stablejson"
)

// 仕様 §2.2 のサイズ上限(1 MiB = 2^20 byte)。
const (
	ProposalLimit = 1 << 20
	DecisionLimit = 64 << 10
	BundleLimit   = 16 << 20
	maxDepth      = 128
	maxSafeInt    = 1<<53 - 1
)

// readDocument は agreement v1 の厳格な入力検査(§2.1)をして、JSON オブジェクトを返します。
// 値は map[string]any / []any / string / int64 / bool / nil だけで構成されます。
// 既存の .tcsig の入力検査(internal/jsoninput)とは独立で、重複キー・整数だけの数値・深さ 128 を
// 文字列のデコード後に左から 1 回の走査で検査します。
func readDocument(data []byte, limit int) map[string]any {
	if len(data) > limit {
		fail("document-too-large")
	}
	if !utf8.Valid(data) {
		fail("invalid-utf8")
	}
	p := &strictParser{src: data}
	value := p.value(1)
	p.whitespace()
	check(p.pos == len(p.src), "invalid-json")
	object, ok := value.(map[string]any)
	check(ok)
	return object
}

type strictParser struct {
	src []byte
	pos int
}

func (p *strictParser) peek() int {
	if p.pos < len(p.src) {
		return int(p.src[p.pos])
	}
	return -1
}

func (p *strictParser) whitespace() {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func hexValue(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// unicodeEscape は p.pos の "\uXXXX" を読み、コードを返します。形式が不正なら -1 です。
func (p *strictParser) unicodeEscape(at int) int {
	if at+6 > len(p.src) || p.src[at] != '\\' || p.src[at+1] != 'u' {
		return -1
	}
	code := 0
	for _, c := range p.src[at+2 : at+6] {
		v := hexValue(c)
		if v < 0 {
			return -1
		}
		code = code<<4 | v
	}
	return code
}

func (p *strictParser) string() string {
	check(p.peek() == '"', "invalid-json")
	p.pos++
	var out []byte
	lone := false
	for {
		if p.pos >= len(p.src) {
			fail("invalid-json")
		}
		c := p.src[p.pos]
		switch {
		case c == '"':
			p.pos++
			// 構文の誤りは JSON.parse と同じく先に報告し、サロゲートはそのあとで報告します。
			if lone {
				fail("invalid-surrogate")
			}
			return string(out)
		case c < 0x20:
			fail("invalid-json")
		case c == '\\':
			if p.pos+1 >= len(p.src) {
				fail("invalid-json")
			}
			e := p.src[p.pos+1]
			p.pos += 2
			switch e {
			case '"', '\\', '/':
				out = append(out, e)
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				code := p.unicodeEscape(p.pos - 2)
				if code < 0 {
					fail("invalid-json")
				}
				p.pos += 4
				switch {
				case code >= 0xdc00 && code <= 0xdfff:
					lone = true
				case code >= 0xd800 && code <= 0xdbff:
					if low := p.unicodeEscape(p.pos); low >= 0xdc00 && low <= 0xdfff {
						p.pos += 6
						out = utf8.AppendRune(out, rune(0x10000+(code-0xd800)<<10+(low-0xdc00)))
					} else {
						lone = true
					}
				default:
					out = utf8.AppendRune(out, rune(code))
				}
			default:
				fail("invalid-json")
			}
		default:
			out = append(out, c)
			p.pos++
		}
	}
}

func isDigit(c int) bool { return c >= '0' && c <= '9' }

func (p *strictParser) number() int64 {
	start := p.pos
	if p.peek() == '-' {
		p.pos++
	}
	switch c := p.peek(); {
	case c == '0':
		p.pos++
	case c >= '1' && c <= '9':
		for isDigit(p.peek()) {
			p.pos++
		}
	default:
		fail("invalid-json")
	}
	integer := p.src[start:p.pos]
	// 小数部・指数部は正規表現と同じく、続く数字があるときだけトークンに含めます。
	fraction := false
	if p.peek() == '.' && p.pos+1 < len(p.src) && isDigit(int(p.src[p.pos+1])) {
		fraction = true
		p.pos++
		for isDigit(p.peek()) {
			p.pos++
		}
	}
	if c := p.peek(); c == 'e' || c == 'E' {
		at := p.pos + 1
		if at < len(p.src) && (p.src[at] == '+' || p.src[at] == '-') {
			at++
		}
		if at < len(p.src) && isDigit(int(p.src[at])) {
			fraction = true
			p.pos = at
			for isDigit(p.peek()) {
				p.pos++
			}
		}
	}
	if fraction || bytes.Equal(integer, []byte("-0")) {
		fail("invalid-number")
	}
	n, err := strconv.ParseInt(string(integer), 10, 64)
	if err != nil || n > maxSafeInt || n < -maxSafeInt {
		fail("invalid-number")
	}
	return n
}

func (p *strictParser) value(depth int) any {
	p.whitespace()
	c := p.peek()
	switch c {
	case '"':
		return p.string()
	case '[', '{':
		check(depth <= maxDepth, "resource-limit")
		p.pos++
		if c == '[' {
			list := []any{}
			p.whitespace()
			if p.peek() != ']' {
				for {
					list = append(list, p.value(depth+1))
					p.whitespace()
					if p.peek() != ',' {
						break
					}
					p.pos++
					p.whitespace()
				}
			}
			check(p.peek() == ']', "invalid-json")
			p.pos++
			return list
		}
		object := map[string]any{}
		p.whitespace()
		if p.peek() != '}' {
			for {
				key := p.string()
				_, exists := object[key]
				check(!exists, "duplicate-key")
				p.whitespace()
				check(p.peek() == ':', "invalid-json")
				p.pos++
				object[key] = p.value(depth + 1)
				p.whitespace()
				if p.peek() != ',' {
					break
				}
				p.pos++
				p.whitespace()
			}
		}
		check(p.peek() == '}', "invalid-json")
		p.pos++
		return object
	}
	for _, literal := range []string{"true", "false", "null"} {
		if bytes.HasPrefix(p.src[p.pos:], []byte(literal)) {
			p.pos += len(literal)
			switch literal {
			case "true":
				return true
			case "false":
				return false
			}
			return nil
		}
	}
	return p.number()
}

// canonical は C(x)(tc-sign stablejson)のバイト列を返します。
func canonical(value any) []byte {
	data, err := stablejson.Marshal(value)
	if err != nil {
		fail("invalid-format")
	}
	return data
}

// pretty は仕様 §5.2 の推奨の書き出し(キー順・2 スペース・末尾 LF)です。
func pretty(value any) []byte {
	var out bytes.Buffer
	if err := json.Indent(&out, canonical(value), "", "  "); err != nil {
		fail("invalid-format")
	}
	out.WriteByte('\n')
	return out.Bytes()
}
