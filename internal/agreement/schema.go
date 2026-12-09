package agreement

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tik-choco/tc-sign/internal/didkey"
)

// 種別の識別子。
const (
	DecisionType = "mistsign:agreement-decision"
	BundleType   = "mistsign:agreement-bundle"
)

var (
	labelRe     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	digestRe    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	idRe        = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	mediaTypeRe = regexp.MustCompile(`^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$`)
	dnsRe       = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)
	nonceRe     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	timeRe      = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$`)
)

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// contentID は "sha256:" + SHA-256(C(x)) です。
func contentID(value any) string { return "sha256:" + digestOf(canonical(value)) }

func str(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func integer(v any) (int64, bool) {
	n, ok := v.(int64)
	return n, ok
}

func matchesString(re *regexp.Regexp, v any) bool {
	s, ok := v.(string)
	return ok && re.MatchString(s)
}

func isLabel(v any) bool { return matchesString(labelRe, v) }

func isDigest(v any) bool { return matchesString(digestRe, v) }

func isContentID(v any) bool { return matchesString(idRe, v) }

func isMediaType(v any) bool { return matchesString(mediaTypeRe, v) }

// isNamespaced は §3.5 の <namespace>:<label>(namespace は mistsign または逆 DNS 名)かどうかを返します。
func isNamespaced(v any) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	parts := strings.Split(s, ":")
	if len(parts) != 2 || len(parts[0]) > 255 {
		return false
	}
	return (parts[0] == "mistsign" || dnsRe.MatchString(parts[0])) && labelRe.MatchString(parts[1])
}

func asObject(v any) map[string]any {
	m, ok := v.(map[string]any)
	check(ok)
	return m
}

// fields はオブジェクトが必須項目をすべて持ち、許可した項目だけを持つことを検査します。
func fields(v any, required string, optional string) map[string]any {
	m := asObject(v)
	allowed := map[string]bool{}
	for _, k := range strings.Fields(required) {
		_, has := m[k]
		check(has)
		allowed[k] = true
	}
	for _, k := range strings.Fields(optional) {
		allowed[k] = true
	}
	for k := range m {
		check(allowed[k])
	}
	return m
}

// header は type と v を検査します。既知だが位置に合わない type は invalid-format です。
func header(m map[string]any, expected string) {
	typ, ok := str(m["type"])
	check(ok)
	if typ != expected {
		switch typ {
		case Type, DecisionType, BundleType, "tc-sign:signature", "tc-sign:revocation":
			fail("invalid-format")
		}
		fail("unsupported-type")
	}
	v, ok := integer(m["v"])
	check(ok)
	check(v == 1, "unsupported-version")
}

func asArray(v any, limit int) []any {
	list, ok := v.([]any)
	check(ok)
	check(len(list) <= limit, "resource-limit")
	return list
}

func checkDID(v any) string {
	s, ok := str(v)
	if ok {
		if _, err := didkey.ToPublicKey(s); err == nil {
			return s
		}
	}
	fail("invalid-did")
	return ""
}

const timeLayout = "2006-01-02T15:04:05.000Z"

// checkTime は §2.1 の Timestamp(UTC・ミリ秒 3 桁・実在する暦日・年 0001〜9999)を検査します。
func checkTime(v any) time.Time {
	s, ok := str(v)
	check(ok && !strings.HasPrefix(s, "0000") && timeRe.MatchString(s), "invalid-time")
	t, err := time.Parse(timeLayout, s)
	check(err == nil, "invalid-time")
	return t.UTC()
}

func formatInstant(t time.Time) string { return t.UTC().Format(timeLayout) }

// decodeSignature は Ed25519 署名(パディングなし Base64URL 86 文字・非正規表記は不可)を復号します。
func decodeSignature(v any) ([]byte, bool) {
	s, ok := str(v)
	if !ok || len(s) != 86 {
		return nil, false
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(data) != 64 {
		return nil, false
	}
	return data, true
}

// decodeBase64 は標準 Base64(パディングあり・非正規表記と余分な空白は不可)を復号します。
// maxBytes が 0 以上なら、復号前後の大きさを上限と照合します。
func decodeBase64(v any, maxBytes int) []byte {
	s, ok := str(v)
	check(ok)
	if maxBytes >= 0 {
		check(len(s) <= (maxBytes+2)/3*4, "resource-limit")
	}
	data, err := base64.StdEncoding.Strict().DecodeString(s)
	check(err == nil && base64.StdEncoding.EncodeToString(data) == s)
	if maxBytes >= 0 {
		check(len(data) <= maxBytes, "resource-limit")
	}
	return data
}

func hasControl(s string) bool { return strings.IndexFunc(s, unicode.IsControl) >= 0 }

func runeLen(s string) int { return utf8.RuneCountInString(s) }

func checkExtensions(m map[string]any) map[string]any {
	var extensions map[string]any
	if raw, has := m["extensions"]; has {
		extensions = asObject(raw)
		for key, ext := range extensions {
			dot := strings.LastIndexByte(key, '.')
			check(len(key) <= 255 && dot > 0 && (key[:dot] == "mistsign" || dnsRe.MatchString(key[:dot])) && labelRe.MatchString(key[dot+1:]))
			e := fields(ext, "v data", "")
			version, isInt := integer(e["v"])
			check(isInt && version >= 1)
		}
	}
	if raw, has := m["criticalExtensions"]; has {
		keys, ok := raw.([]any)
		check(ok)
		seen := map[string]bool{}
		for _, k := range keys {
			name, isString := str(k)
			_, defined := extensions[name]
			check(isString && defined)
			check(!seen[name])
			seen[name] = true
		}
		// v1 のコアは拡張ハンドラを持たないので、必須の拡張はすべて理解できないものとして扱う。
		check(len(keys) == 0, "unsupported-critical-extension")
	}
	return extensions
}
