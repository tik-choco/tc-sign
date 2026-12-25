package grant

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/tik-choco/tc-sign/internal/stablejson"
)

type object = map[string]any

const maxSafe = 1<<53 - 1

type parser struct {
	left   []byte
	reason string
}

func parseJSON(raw []byte) (any, string) {
	if bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) {
		return nil, "bom"
	}
	if !utf8.Valid(raw) {
		return nil, "utf8"
	}
	p := parser{left: raw}
	v := p.value(1)
	p.space()
	if p.reason == "" && len(p.left) != 0 {
		p.reason = "syntax"
	}
	return v, p.reason
}

func (p *parser) peek() byte {
	if len(p.left) == 0 {
		return 0
	}
	return p.left[0]
}

func (p *parser) take(c byte) bool {
	if len(p.left) == 0 || p.left[0] != c {
		return false
	}
	p.left = p.left[1:]
	return true
}

func (p *parser) space() {
	for strings.IndexByte(" \t\n\r", p.peek()) >= 0 {
		p.left = p.left[1:]
	}
}

func (p *parser) value(depth int) any {
	p.space()
	c := p.peek()
	switch c {
	case '{', '[':
		if depth > 128 {
			p.reason = "depth"
			return nil
		}
		p.take(c)
		if c == '{' {
			return p.object(depth)
		}
		return p.array(depth)
	case '"':
		return p.quoted()
	case 't', 'f', 'n':
		token := "null"
		var v any
		if c == 't' {
			token, v = "true", true
		} else if c == 'f' {
			token, v = "false", false
		}
		if bytes.HasPrefix(p.left, []byte(token)) {
			p.left = p.left[len(token):]
			return v
		}
	default:
		if c == '-' || digit(c) {
			return p.number()
		}
	}
	p.reason = "syntax"
	return nil
}

func (p *parser) object(depth int) object {
	out := object{}
	p.space()
	if p.take('}') {
		return out
	}
	for {
		p.space()
		key := p.quoted()
		if p.reason != "" {
			return nil
		}
		p.space()
		if !p.take(':') {
			break
		}
		if _, exists := out[key]; exists {
			p.reason = "duplicate-key"
			return nil
		}
		out[key] = p.value(depth + 1)
		if p.reason != "" {
			return nil
		}
		p.space()
		if p.take('}') {
			return out
		}
		if !p.take(',') {
			break
		}
	}
	p.reason = "syntax"
	return nil
}

func (p *parser) array(depth int) []any {
	out := []any{}
	p.space()
	if p.take(']') {
		return out
	}
	for {
		out = append(out, p.value(depth+1))
		if p.reason != "" {
			return nil
		}
		p.space()
		if p.take(']') {
			return out
		}
		if !p.take(',') {
			p.reason = "syntax"
			return nil
		}
	}
}

func (p *parser) quoted() string {
	if !p.take('"') {
		p.reason = "syntax"
		return ""
	}
	var out strings.Builder
	for len(p.left) > 0 {
		c := p.left[0]
		p.left = p.left[1:]
		switch {
		case c == '"':
			return out.String()
		case c < 0x20:
			p.reason = "syntax"
			return ""
		case c != '\\':
			out.WriteByte(c)
		default:
			escape := p.peek()
			if !p.take(escape) {
				p.reason = "syntax"
				return ""
			}
			switch escape {
			case 'u':
				r := p.codeUnit()
				if p.reason == "" && r >= 0xd800 && r <= 0xdbff {
					if !bytes.HasPrefix(p.left, []byte(`\u`)) {
						p.reason = "surrogate"
						return ""
					}
					p.left = p.left[2:]
					low := p.codeUnit()
					if p.reason == "" {
						r = utf16.DecodeRune(r, low)
						if r == utf8.RuneError {
							p.reason = "surrogate"
						}
					}
				} else if utf16.IsSurrogate(r) {
					p.reason = "surrogate"
				}
				if p.reason != "" {
					return ""
				}
				out.WriteRune(r)
			default:
				i := strings.IndexByte(`"\/bfnrt`, escape)
				if i < 0 {
					p.reason = "syntax"
					return ""
				}
				out.WriteByte("\"\\/\b\f\n\r\t"[i])
			}
		}
	}
	p.reason = "syntax"
	return ""
}

func (p *parser) codeUnit() rune {
	var r rune
	for range 4 {
		d := strings.IndexByte("0123456789abcdefABCDEF", p.peek())
		if d < 0 {
			p.reason = "syntax"
			return 0
		}
		if d >= 16 {
			d -= 6
		}
		r = r*16 + rune(d)
		p.left = p.left[1:]
	}
	return r
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

func (p *parser) digits() bool {
	before := len(p.left)
	for digit(p.peek()) {
		p.left = p.left[1:]
	}
	return len(p.left) != before
}

func (p *parser) number() any {
	start := p.left
	p.take('-')
	if p.take('0') {
		if digit(p.peek()) {
			p.reason = "syntax"
			return nil
		}
	} else if !p.digits() {
		p.reason = "syntax"
		return nil
	}
	nonInteger := p.take('.')
	if nonInteger && !p.digits() {
		p.reason = "syntax"
		return nil
	}
	if p.take('e') || p.take('E') {
		nonInteger = true
		if !p.take('+') {
			p.take('-')
		}
		if !p.digits() {
			p.reason = "syntax"
			return nil
		}
	}
	token := string(start[:len(start)-len(p.left)])
	n, err := strconv.ParseInt(token, 10, 64)
	if nonInteger || token == "-0" || err != nil || n < -maxSafe || n > maxSafe {
		p.reason = "number"
		return nil
	}
	return n
}

func utf16Compare(a, b string) int {
	return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
}

// canonical は正規 JSON です。値は parseJSON の結果か、このパッケージで組み立てたものなので失敗しません。
func canonical(v any) string {
	data, err := stablejson.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(data)
}
