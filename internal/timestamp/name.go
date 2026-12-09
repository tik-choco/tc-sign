package timestamp

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"strings"
)

// nameAttributeTypes は TSA の名前を文字列にするときに略称で表す属性です。
var nameAttributeTypes = map[string]string{
	"2.5.4.6":  "C",
	"2.5.4.10": "O",
	"2.5.4.11": "OU",
	"2.5.4.3":  "CN",
	"2.5.4.5":  "SERIALNUMBER",
	"2.5.4.7":  "L",
	"2.5.4.8":  "ST",
	"2.5.4.9":  "STREET",
	"2.5.4.17": "POSTALCODE",
}

// formatName は証明書の名前を RFC 2253 の形の文字列にします。
//
// pkix.Name.String は Go のバージョンによって、略称のない属性の値を
// 文字列で表すか DER の 16 進数(#…)で表すかが変わります(Go 1.27 から文字列)。
// 検証結果の tsa はテストベクタで固定した仕様なので、Go 1.26 までと同じく
// 略称のない属性は常に DER の 16 進数で表します。
func formatName(n pkix.Name) string {
	var rdns pkix.RDNSequence
	if n.ExtraNames == nil {
		for _, atv := range n.Names {
			t := atv.Type
			if len(t) == 4 && t[0] == 2 && t[1] == 5 && t[2] == 4 {
				switch t[3] {
				case 3, 5, 6, 7, 8, 9, 10, 11, 17:
					continue
				}
			}
			// 略称のない属性は文字列の末尾に置く(pkix.Name.String と同じ順序)。
			rdns = append(rdns, []pkix.AttributeTypeAndValue{atv})
		}
	}
	rdns = append(rdns, n.ToRDNSequence()...)
	return formatRDNSequence(rdns)
}

func formatRDNSequence(r pkix.RDNSequence) string {
	var buf strings.Builder
	for i := range r {
		rdn := r[len(r)-1-i]
		if i > 0 {
			buf.WriteByte(',')
		}
		for j, tv := range rdn {
			if j > 0 {
				buf.WriteByte('+')
			}
			oidString := tv.Type.String()
			typeName, ok := nameAttributeTypes[oidString]
			if !ok {
				if der, err := asn1.Marshal(tv.Value); err == nil {
					buf.WriteString(oidString)
					buf.WriteString("=#")
					buf.WriteString(hex.EncodeToString(der))
					continue
				}
				typeName = oidString
			}
			buf.WriteString(typeName)
			buf.WriteByte('=')
			buf.WriteString(escapeNameValue(fmt.Sprint(tv.Value)))
		}
	}
	return buf.String()
}

func escapeNameValue(s string) string {
	var buf strings.Builder
	for k, c := range s {
		escape := false
		switch c {
		case ',', '+', '"', '\\', '<', '>', ';':
			escape = true
		case ' ':
			escape = k == 0 || k == len(s)-1
		case '#':
			escape = k == 0
		}
		if escape {
			buf.WriteByte('\\')
		}
		buf.WriteRune(c)
	}
	return buf.String()
}
