package didkey

import (
	"crypto/ed25519"
	"errors"
	"math/big"
	"strings"
)

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

func FromPublicKey(public ed25519.PublicKey) string {
	data := append([]byte{0xed, 0x01}, public...)
	n := new(big.Int).SetBytes(data)
	base := big.NewInt(58)
	remainder := new(big.Int)
	var encoded []byte
	for n.Sign() > 0 {
		n.QuoRem(n, base, remainder)
		encoded = append(encoded, base58Alphabet[remainder.Int64()])
	}
	for _, b := range data {
		if b != 0 {
			break
		}
		encoded = append(encoded, '1')
	}
	for i, j := 0, len(encoded)-1; i < j; i, j = i+1, j-1 {
		encoded[i], encoded[j] = encoded[j], encoded[i]
	}
	return "did:key:z" + string(encoded)
}

func ToPublicKey(did string) (ed25519.PublicKey, error) {
	if len(did) != 56 || !strings.HasPrefix(did, "did:key:z") {
		return nil, errors.New("Ed25519 did:key の形式が正しくありません")
	}
	n := new(big.Int)
	base := big.NewInt(58)
	for _, c := range did[9:] {
		index := strings.IndexRune(base58Alphabet, c)
		if index < 0 {
			return nil, errors.New("did:key の base58 が正しくありません")
		}
		n.Mul(n, base)
		n.Add(n, big.NewInt(int64(index)))
	}
	data := n.Bytes()
	if len(data) != 34 || data[0] != 0xed || data[1] != 0x01 {
		return nil, errors.New("Ed25519 did:key の鍵形式が正しくありません")
	}
	public := ed25519.PublicKey(data[2:])
	if FromPublicKey(public) != did {
		return nil, errors.New("did:key の表記が正しくありません")
	}
	return public, nil
}

type Identity struct {
	DID        string
	CreatedAt  string
	PrivateKey ed25519.PrivateKey
}
