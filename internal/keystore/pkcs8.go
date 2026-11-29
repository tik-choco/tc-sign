package keystore

import (
	"bytes"
	"crypto/ed25519"
	"encoding/asn1"
	"encoding/base64"
	"errors"
)

var pkcs8Prefix = []byte{0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20}

func encodePKCS8(key ed25519.PrivateKey) []byte {
	der := make([]byte, len(pkcs8Prefix)+ed25519.SeedSize)
	defer clear(der)
	copy(der, pkcs8Prefix)
	copy(der[len(pkcs8Prefix):], key[:ed25519.SeedSize])
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(der)))
	base64.StdEncoding.Encode(encoded, der)
	return encoded
}

func parsePKCS8(encoded []byte) (ed25519.PrivateKey, error) {
	der := make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
	defer clear(der)
	count, err := base64.StdEncoding.Strict().Decode(der, encoded)
	if err != nil {
		return nil, errors.New("Ed25519 PKCS#8 秘密鍵の形式が正しくありません")
	}
	return parsePKCS8DER(der[:count])
}

func parsePKCS8DER(der []byte) (ed25519.PrivateKey, error) {
	invalid := errors.New("Ed25519 PKCS#8 秘密鍵の形式が正しくありません")
	var sequence asn1.RawValue
	rest, err := asn1.Unmarshal(der, &sequence)
	if err != nil || len(rest) != 0 || sequence.Class != 0 || sequence.Tag != 16 || !sequence.IsCompound {
		return nil, invalid
	}
	var version int
	rest, err = asn1.Unmarshal(sequence.Bytes, &version)
	if err != nil || (version != 0 && version != 1) {
		return nil, invalid
	}
	var algorithm asn1.RawValue
	rest, err = asn1.Unmarshal(rest, &algorithm)
	if err != nil || !bytes.Equal(algorithm.FullBytes, []byte{0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70}) {
		return nil, invalid
	}
	var private []byte
	rest, err = asn1.Unmarshal(rest, &private)
	defer clear(private)
	if err != nil {
		return nil, invalid
	}
	var seed []byte
	tail, err := asn1.Unmarshal(private, &seed)
	defer clear(seed)
	if err != nil || len(tail) != 0 || len(seed) != ed25519.SeedSize {
		return nil, invalid
	}
	key := ed25519.NewKeyFromSeed(seed)
	if version == 0 && len(rest) == 0 {
		return key, nil
	}
	if version != 1 || len(rest) == 0 {
		clear(key)
		return nil, invalid
	}
	var public asn1.RawValue
	tail, err = asn1.Unmarshal(rest, &public)
	if err != nil || len(tail) != 0 || public.Class != 2 || public.Tag != 1 {
		clear(key)
		return nil, invalid
	}
	publicBits := public.Bytes
	if public.IsCompound {
		var bits asn1.BitString
		tail, err = asn1.Unmarshal(public.Bytes, &bits)
		if err != nil || len(tail) != 0 || bits.BitLength != 256 {
			clear(key)
			return nil, invalid
		}
		publicBits = append([]byte{0}, bits.Bytes...)
	}
	if len(publicBits) != 33 || publicBits[0] != 0 || !bytes.Equal(publicBits[1:], key[32:]) {
		clear(key)
		return nil, invalid
	}
	return key, nil
}
