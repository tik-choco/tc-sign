package stablejson

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

func Marshal(value any) ([]byte, error) {
	var output bytes.Buffer
	if err := appendStableJSON(&output, value); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func appendJSONString(output *bytes.Buffer, value string) error {
	if !utf8.ValidString(value) {
		return errors.New("JSON の文字列が UTF-8 ではありません")
	}
	output.WriteByte('"')
	const hex = "0123456789abcdef"
	for _, c := range value {
		switch c {
		case '"', 92:
			output.WriteByte(92)
			output.WriteRune(c)
		case '\b':
			output.WriteString(`\b`)
		case '\f':
			output.WriteString(`\f`)
		case '\n':
			output.WriteString(`\n`)
		case '\r':
			output.WriteString(`\r`)
		case '\t':
			output.WriteString(`\t`)
		default:
			if c < 0x20 {
				output.WriteString(`\u00`)
				output.WriteByte(hex[c>>4])
				output.WriteByte(hex[c&15])
			} else {
				output.WriteRune(c)
			}
		}
	}
	output.WriteByte('"')
	return nil
}

func appendStableJSON(output *bytes.Buffer, value any) error {
	switch value := value.(type) {
	case nil:
		output.WriteString("null")
	case bool:
		output.WriteString(strconv.FormatBool(value))
	case string:
		return appendJSONString(output, value)
	case float64:
		if math.IsNaN(value) || math.IsInf(value, 0) {
			return errors.New("JSON の数値が有限値ではありません")
		}
		if value == 0 {
			output.WriteByte('0')
			return nil
		}
		format := byte('f')
		if math.Abs(value) < 1e-6 || math.Abs(value) >= 1e21 {
			format = 'e'
		}
		text := strconv.FormatFloat(value, format, -1, 64)
		if format == 'e' {
			text = strings.Replace(text, "e-0", "e-", 1)
			text = strings.Replace(text, "e+0", "e+", 1)
		}
		output.WriteString(text)
	case int:
		return appendStableJSON(output, float64(value))
	case int64:
		return appendStableJSON(output, float64(value))
	case json.Number:
		number, err := value.Float64()
		if err != nil {
			return errors.New("JSON の数値が正しくありません")
		}
		return appendStableJSON(output, number)
	case []any:
		output.WriteByte('[')
		for i, item := range value {
			if i > 0 {
				output.WriteByte(',')
			}
			if err := appendStableJSON(output, item); err != nil {
				return err
			}
		}
		output.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		output.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				output.WriteByte(',')
			}
			if err := appendJSONString(output, key); err != nil {
				return err
			}
			output.WriteByte(':')
			if err := appendStableJSON(output, value[key]); err != nil {
				return err
			}
		}
		output.WriteByte('}')
	default:
		return errors.New("JSON の値の種類が正しくありません")
	}
	return nil
}
