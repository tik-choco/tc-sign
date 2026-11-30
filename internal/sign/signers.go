package sign

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tik-choco/tc-sign/internal/didkey"
)

const (
	maxSignersSize = 1 << 20
	maxSigners     = 10000
)

type signerEntry struct {
	name, did               string
	root                    bool
	validAfter, validBefore *time.Time
	types                   []string
}

// ReadSigners は署名者の一覧を 1 MiB まで読み込みます。
func ReadSigners(path string) ([]byte, error) {
	return readSignedDocument(path, "署名者の一覧", maxSignersSize)
}

func parseSigners(data []byte) ([]signerEntry, error) {
	if len(data) > maxSignersSize {
		return nil, errors.New("署名者の一覧は 1 MiB 以下にしてください")
	}
	var entries []signerEntry
	lineNumber := 0
	for raw := range strings.SplitSeq(string(data), "\n") {
		lineNumber++
		if !utf8.ValidString(raw) {
			return nil, fmt.Errorf("署名者の一覧の %d 行目: UTF-8 が不正です", lineNumber)
		}
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(entries) == maxSigners {
			return nil, fmt.Errorf("署名者の一覧の %d 行目: 一覧は 10000 件以下にしてください", lineNumber)
		}
		entry, err := parseSignerEntry(line)
		if err != nil {
			return nil, fmt.Errorf("署名者の一覧の %d 行目: %w", lineNumber, err)
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

func parseSignerEntry(line string) (signerEntry, error) {
	name, rest, err := cutSignerName(line)
	if err != nil {
		return signerEntry{}, err
	}
	if name == "" || utf8.RuneCountInString(name) > 200 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return signerEntry{}, errors.New("名前は制御文字を含まない 1〜200 文字にしてください")
	}
	// DID は空白を含まないので、末尾のフィールドより前をオプションとして読む。
	options, did := "", rest
	if split := strings.LastIndexFunc(rest, unicode.IsSpace); split >= 0 {
		options, did = strings.TrimRightFunc(rest[:split], unicode.IsSpace), strings.TrimSpace(rest[split:])
	}
	if _, err := didkey.ToPublicKey(did); err != nil {
		return signerEntry{}, errors.New("署名者の DID は Ed25519 did:key にしてください")
	}
	entry := signerEntry{name: name, did: did}
	if err := parseSignerOptions(options, &entry); err != nil {
		return signerEntry{}, err
	}
	return entry, nil
}

func cutSignerName(line string) (name, rest string, err error) {
	if line[0] != '"' {
		split := strings.IndexFunc(line, unicode.IsSpace)
		if split < 0 {
			split = len(line)
		}
		name = line[:split]
		if strings.ContainsRune(name, '"') {
			return "", "", errors.New("名前の引用符の使い方が不正です")
		}
		return name, strings.TrimLeftFunc(line[split:], unicode.IsSpace), nil
	}

	var quoted strings.Builder
	for i := 1; i < len(line); i++ {
		switch line[i] {
		case '"':
			rest = strings.TrimLeftFunc(line[i+1:], unicode.IsSpace)
			if rest != "" && len(rest) == len(line[i+1:]) {
				return "", "", errors.New("名前の後には区切りの空白が必要です")
			}
			return quoted.String(), rest, nil
		case '\\':
			i++
			if i == len(line) || (line[i] != '"' && line[i] != '\\') {
				return "", "", errors.New("名前のエスケープが不正です")
			}
		}
		quoted.WriteByte(line[i])
	}
	return "", "", errors.New("名前の引用符が閉じていません")
}

func parseSignerOptions(options string, entry *signerEntry) error {
	seen := make(map[string]bool)
	for options != "" {
		split := strings.IndexAny(options, "=,")
		if split < 0 {
			split = len(options)
		}
		key, tail := options[:split], options[split:]
		hasValue := strings.HasPrefix(tail, "=")
		var value string
		var quoted bool
		if hasValue {
			var err error
			value, tail, quoted, err = cutSignerValue(tail[1:])
			if err != nil {
				return fmt.Errorf("オプション %q: %w", key, err)
			}
		}
		if seen[key] {
			return fmt.Errorf("オプション %q が重複しています", key)
		}
		seen[key] = true
		switch key {
		case "root":
			if hasValue {
				return errors.New("オプション root に値は指定できません")
			}
			entry.root = true
		case "valid-after", "valid-before":
			bound, err := parseSignerTime(value)
			if err != nil {
				return fmt.Errorf("オプション %s: %w", key, err)
			}
			if key == "valid-after" {
				entry.validAfter = &bound
			} else {
				entry.validBefore = &bound
			}
		case "types":
			types := strings.Split(value, ",")
			if !quoted || slices.Contains(types, "") {
				return errors.New("オプション types は空でない種類をカンマで区切り、引用符で囲んでください")
			}
			entry.types = types
		default:
			return fmt.Errorf("不明なオプション %q です", key)
		}
		if tail == "" {
			return nil
		}
		if tail == "," {
			return errors.New("オプションの末尾にカンマは指定できません")
		}
		options = tail[1:] // tail の先頭はカンマ
	}
	return nil
}

func cutSignerValue(input string) (value, tail string, quoted bool, err error) {
	if strings.HasPrefix(input, `"`) {
		value, tail, closed := strings.Cut(input[1:], `"`)
		if !closed || (tail != "" && !strings.HasPrefix(tail, ",")) {
			return "", "", false, errors.New("値の引用符の使い方が不正です")
		}
		return value, tail, true, nil
	}
	split := strings.IndexByte(input, ',')
	if split < 0 {
		split = len(input)
	}
	value = input[:split]
	if strings.ContainsRune(value, '"') || strings.IndexFunc(value, unicode.IsSpace) >= 0 {
		return "", "", false, errors.New("値に空白を含む場合は引用符で囲んでください")
	}
	return value, input[split:], false, nil
}

var signerRFC3339 = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?([Zz]|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)

func parseSignerTime(value string) (time.Time, error) {
	switch {
	case len(value) == len(time.DateOnly):
		if at, err := time.Parse(time.DateOnly, value); err == nil {
			return at, nil
		}
	case signerRFC3339.MatchString(value):
		if at, err := time.Parse(time.RFC3339, strings.ToUpper(value)); err == nil {
			return at.UTC(), nil
		}
	}
	return time.Time{}, errors.New("時刻は YYYY-MM-DD または RFC 3339 で指定してください")
}

func (entry signerEntry) allowsType(kind string) bool {
	if entry.types == nil {
		return kind == signatureType
	}
	return slices.Contains(entry.types, kind)
}

// root は検証済みの委任の root だけを受け取る。
func matchSigner(entries []signerEntry, leaf, root, kind, name string, at time.Time) (matched *signerEntry, periodChecked bool, reasons []string) {
	addReason := func(reason string) {
		if !slices.Contains(reasons, reason) {
			reasons = append(reasons, reason)
		}
	}
	for i, entry := range entries {
		if entry.did != leaf && entry.did != root {
			continue
		}
		if name != "" && entry.name != name {
			addReason("署名者の一覧で指定した名前と一致しません")
			continue
		}
		if entry.did != leaf && !entry.root {
			addReason("署名者の一覧の委任元の行に root がなく、委任された署名を認めていません")
			continue
		}
		if !entry.allowsType(kind) {
			addReason("署名者の一覧の types が署名ファイルの type と一致しません")
			continue
		}
		periodChecked = periodChecked || entry.validAfter != nil || entry.validBefore != nil
		if (entry.validAfter != nil && at.Before(*entry.validAfter)) ||
			(entry.validBefore != nil && at.After(*entry.validBefore)) {
			addReason("署名者の一覧の有効期間外です")
			continue
		}
		return &entries[i], periodChecked, nil
	}
	if len(reasons) == 0 {
		addReason("署名者は署名者の一覧に未登録です")
	}
	return nil, periodChecked, reasons
}
