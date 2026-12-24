package didkey

import (
	"crypto/ed25519"
	"errors"
	"math/big"
	"slices"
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
	if weakPublicKey(public) {
		return nil, errors.New("did:key の公開鍵が安全ではありません(位数の小さい点、または正規でない符号化)")
	}
	return public, nil
}

// 位数の小さい点(位数 1・2・4・8)の y 座標。x の符号はどちらでも位数が小さい。
// リトルエンディアンで、最上位の符号ビットは 0 にしてある。
var smallOrderY = [...][32]byte{
	{},  // y = 0(位数 4)
	{1}, // y = 1(単位元)
	// y = p - 1(位数 2)
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	// 位数 8 の 2 種類
	{0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
	{0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
		0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
}

// weakPublicKey は、位数の小さい点か、正規でない符号化(y が p = 2^255 - 19 以上)なら true を返す。
// 位数の小さい公開鍵では、1 つの署名が別々の内容で有効になる。x = 0 で符号ビットが立つ
// 正規でない符号化は y = ±1 に限られるので、位数の小さい点として拒否される。
// 曲線上にない値はここでは調べない(どの署名の検証も通らない)。
func weakPublicKey(public ed25519.PublicKey) bool {
	y := [32]byte(public)
	y[31] &= 0x7f
	if slices.Contains(smallOrderY[:], y) {
		return true
	}
	if y[0] < 0xed || y[31] != 0x7f {
		return false
	}
	for _, b := range y[1:31] {
		if b != 0xff {
			return false
		}
	}
	return true
}

type Identity struct {
	DID        string
	CreatedAt  string
	PrivateKey ed25519.PrivateKey
}
