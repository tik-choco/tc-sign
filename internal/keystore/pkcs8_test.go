package keystore

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"testing"

	"github.com/tik-choco/tc-sign/internal/didkey"
)

// dummyKey は署名・委任の発行を確かめるためだけのダミー鍵 (seed は全バイト 0x01)。
// TS ベクタの検証は公開鍵 (DID) だけで行うので、ベクタ側の秘密鍵は持たない。
func dummyKey(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x01}, ed25519.SeedSize))
	t.Cleanup(func() { clear(key) })
	return key, didkey.FromPublicKey(key.Public().(ed25519.PublicKey))
}

func TestPKCS8Versions(t *testing.T) {
	key, _ := dummyKey(t)
	encoded := encodePKCS8(key)
	defer clear(encoded)
	decoded, err := parsePKCS8(encoded)
	if err != nil || !bytes.Equal(key, decoded) {
		t.Fatalf("v1 %v", err)
	}
	clear(decoded)
	der := make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
	defer clear(der)
	count, err := base64.StdEncoding.Decode(der, encoded)
	if err != nil {
		t.Fatal(err)
	}
	der = der[:count]
	original := append([]byte(nil), der...)
	defer clear(original)
	decoded, err = parsePKCS8DER(der)
	if err != nil || !bytes.Equal(key, decoded) || !bytes.Equal(der, original) {
		t.Fatalf("DER 入力の所有権 %v", err)
	}
	clear(decoded)
	for _, explicit := range []bool{false, true} {
		v2 := make([]byte, len(der), len(der)+37)
		copy(v2, der)
		v2[4] = 1
		if explicit {
			v2 = append(v2, 0xa1, 0x23, 0x03, 0x21, 0)
		} else {
			v2 = append(v2, 0x81, 0x21, 0)
		}
		v2 = append(v2, key[32:]...)
		v2[1] = byte(len(v2) - 2)
		decoded, err = parsePKCS8DER(v2)
		if err != nil || !bytes.Equal(key, decoded) {
			t.Fatalf("v2 %v", err)
		}
		clear(decoded)
		v2[len(v2)-1] ^= 1
		if decoded, err := parsePKCS8DER(v2); err == nil {
			clear(decoded)
			t.Fatal("不一致の公開鍵を受理")
		}
		clear(v2)
	}
	for _, bad := range [][]byte{nil, []byte("invalid!"), make([]byte, 64), append(append(make([]byte, 0, len(encoded)+4), encoded...), []byte("AAAA")...)} {
		decoded, err := parsePKCS8(bad)
		clear(bad)
		if err == nil {
			clear(decoded)
			t.Fatal("不正な PKCS#8 を受理")
		}
	}
	for _, length := range []int{0, 1, 16, 47} {
		malformed := append([]byte(nil), der[:length]...)
		decoded, err := parsePKCS8DER(malformed)
		clear(malformed)
		if err == nil {
			clear(decoded)
			t.Fatal("途中で切れた DER を受理")
		}
	}
}
