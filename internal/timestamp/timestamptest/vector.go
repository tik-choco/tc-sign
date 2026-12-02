package timestamptest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"math/big"
	"time"
)

// vectorSigner uses RFC 6979 even when x509.CreateCertificate supplies a
// random reader. It is exclusively for public test fixtures.
type vectorSigner struct{ *ecdsa.PrivateKey }

func (s vectorSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.PrivateKey.Sign(nil, digest, opts)
}

// NewVectorTSA creates a reproducible P-256 test chain. All keys are public
// knowledge (SHA-256 of label + "/root", "/intermediate", "/tsa", respectively).
// Never use this CA outside tests. The labels must yield valid P-256 scalars.
func NewVectorTSA(label string) (*TSA, error) {
	key := func(role string) (*ecdsa.PrivateKey, error) {
		seed := sha256.Sum256([]byte(label + "/" + role))
		return ecdsa.ParseRawPrivateKey(elliptic.P256(), seed[:])
	}
	rootKey, err := key("root")
	if err != nil {
		return nil, err
	}
	interKey, err := key("intermediate")
	if err != nil {
		return nil, err
	}
	tsaKey, err := key("tsa")
	if err != nil {
		return nil, err
	}
	template := func(serial int64, cn string, ca bool) *x509.Certificate {
		c := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore:             time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:              time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC),
			BasicConstraintsValid: true, IsCA: ca, SubjectKeyId: []byte{byte(serial)},
			KeyUsage:           x509.KeyUsageDigitalSignature,
			SignatureAlgorithm: x509.ECDSAWithSHA256,
		}
		if ca {
			c.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		}
		return c
	}
	cert := func(tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) (*x509.Certificate, error) {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, vectorSigner{signer})
		if err != nil {
			return nil, err
		}
		return x509.ParseCertificate(der)
	}
	rootTmpl := template(1, "Vector Test Root", true)
	root, err := cert(rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	inter, err := cert(template(2, "Vector Test Intermediate", true), root, &interKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	tsaTmpl := template(3, "Vector Test TSA", false)
	eku, err := asn1.Marshal([]asn1.ObjectIdentifier{OIDKPTimeStamping})
	if err != nil {
		return nil, err
	}
	tsaTmpl.ExtraExtensions = []pkix.Extension{{Id: OIDExtKeyUsage, Critical: true, Value: eku}}
	tsa, err := cert(tsaTmpl, inter, &tsaKey.PublicKey, interKey)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return &TSA{
		RootCert: root, RootPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}),
		Roots: roots, IntermediateCert: inter, TSACert: tsa, tsaKey: tsaKey, keyType: KeyECDSAP256,
		deterministic: true,
	}, nil
}
