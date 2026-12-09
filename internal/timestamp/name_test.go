package timestamp

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

// Go のバージョンによらず、略称のない属性を DER の 16 進数で表すこと。
func TestFormatNameHexForUnknownAttributes(t *testing.T) {
	var rdns pkix.RDNSequence
	rdns = append(rdns,
		[]pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{2, 5, 4, 6}, Value: "JP"}},
		[]pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "Example, TSA "}},
		[]pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}, Value: "tsa@example.invalid"}},
	)
	var name pkix.Name
	name.FillFromRDNSequence(&rdns)

	got := formatName(name)
	want := "CN=Example\\, TSA\\ ,C=JP,1.2.840.113549.1.9.1=#0c13747361406578616d706c652e696e76616c6964"
	if got != want {
		t.Errorf("formatName\n got: %s\nwant: %s", got, want)
	}
}
