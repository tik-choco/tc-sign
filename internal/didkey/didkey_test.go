package didkey

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"slices"
	"testing"
)

// 本体の定数とは独立に、曲線の演算(アフィン座標)で確かめるための最小限の実装。
var (
	testP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	testD = func() *big.Int {
		d := new(big.Int).ModInverse(big.NewInt(121666), testP)
		return d.Mod(d.Mul(d, big.NewInt(-121665)), testP)
	}()
)

type point struct{ x, y *big.Int }

func mul(a, b *big.Int) *big.Int { r := new(big.Int).Mul(a, b); return r.Mod(r, testP) }

func addPoints(a, b point) point {
	xx, yy := mul(a.x, b.x), mul(a.y, b.y)
	k := mul(testD, mul(xx, yy))
	one := big.NewInt(1)
	x := new(big.Int).Add(mul(a.x, b.y), mul(a.y, b.x))
	y := new(big.Int).Add(yy, xx)
	x = mul(x, new(big.Int).ModInverse(new(big.Int).Mod(new(big.Int).Add(one, k), testP), testP))
	y = mul(y, new(big.Int).ModInverse(new(big.Int).Mod(new(big.Int).Sub(one, k), testP), testP))
	return point{x, y}
}

// 緩いデコード(y は p で割った余り、x = 0 の符号も許す)。曲線上になければ false。
func decode(encoded []byte) (point, bool) {
	b := slices.Clone(encoded)
	sign := uint(b[31] >> 7)
	b[31] &= 0x7f
	slices.Reverse(b)
	y := new(big.Int).SetBytes(b)
	y.Mod(y, testP)
	one := big.NewInt(1)
	u := new(big.Int).Sub(mul(y, y), one)
	v := new(big.Int).Add(mul(testD, mul(y, y)), one)
	xx := mul(u.Mod(u, testP), new(big.Int).ModInverse(v.Mod(v, testP), testP))
	x := new(big.Int).ModSqrt(xx, testP)
	if x == nil {
		return point{}, false
	}
	if x.Bit(0) != sign && x.Sign() != 0 {
		x.Sub(testP, x)
	}
	return point{x, y}, true
}

func smallOrder(p point) bool {
	for range 3 {
		p = addPoints(p, p)
	}
	return p.x.Sign() == 0 && p.y.Cmp(big.NewInt(1)) == 0
}

func littleEndian(y *big.Int, sign byte) []byte {
	b := y.FillBytes(make([]byte, 32))
	slices.Reverse(b)
	b[31] |= sign << 7
	return b
}

// 位数の小さい点の y 座標を、本体の一覧を使わずに曲線の式から数え上げる。
func computeSmallOrderY(t *testing.T) []*big.Int {
	t.Helper()
	// 任意の点に素数位数 L を掛けると、位数 8 以下の点だけが残る。
	l, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	var found []*big.Int
	for i := int64(2); i < 80; i++ {
		p, ok := decode(littleEndian(big.NewInt(i), 0))
		if !ok {
			continue
		}
		q := point{big.NewInt(0), big.NewInt(1)}
		for bit := l.BitLen() - 1; bit >= 0; bit-- {
			q = addPoints(q, q)
			if l.Bit(bit) == 1 {
				q = addPoints(q, p)
			}
		}
		if !smallOrder(q) {
			t.Fatal("テスト用の曲線演算が正しくない")
		}
		if !slices.ContainsFunc(found, func(y *big.Int) bool { return y.Cmp(q.y) == 0 }) {
			found = append(found, q.y)
		}
	}
	if len(found) != 5 {
		t.Fatalf("位数の小さい点の y は 5 種類のはず: %d", len(found))
	}
	return found
}

func TestToPublicKeyRejectsSmallOrder(t *testing.T) {
	for _, y := range computeSmallOrderY(t) {
		for _, sign := range []byte{0, 1} {
			key := littleEndian(y, sign)
			if _, err := ToPublicKey(FromPublicKey(key)); err == nil {
				t.Errorf("位数の小さい公開鍵を受け入れた: %s", hex.EncodeToString(key))
			}
		}
	}
}

func TestToPublicKeyRejectsNonCanonical(t *testing.T) {
	// y が p 以上 2^255 未満になる符号化は 19 通り × 符号 2 通りしかない。
	for i := int64(0); i < 19; i++ {
		for _, sign := range []byte{0, 1} {
			key := littleEndian(new(big.Int).Add(testP, big.NewInt(i)), sign)
			if _, err := ToPublicKey(FromPublicKey(key)); err == nil {
				t.Errorf("正規でない公開鍵を受け入れた: %s", hex.EncodeToString(key))
			}
		}
	}
}

func TestToPublicKeyAcceptsOrdinaryKeys(t *testing.T) {
	for i := range 500 {
		seed := sha256.Sum256([]byte{byte(i), byte(i >> 8)})
		public := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
		got, err := ToPublicKey(FromPublicKey(public))
		if err != nil || !got.Equal(public) {
			t.Fatalf("通常の公開鍵を拒否した: %x: %v", public, err)
		}
	}
	// 拒否する範囲のすぐ外側(y = p - 2、y = 2)は、この検査では拒否しない。
	for _, y := range []*big.Int{new(big.Int).Sub(testP, big.NewInt(2)), big.NewInt(2)} {
		if _, err := ToPublicKey(FromPublicKey(littleEndian(y, 0))); err != nil {
			t.Errorf("範囲外の y を拒否した: %v", y)
		}
	}
}

// 単位元の公開鍵では、R = 単位元、S = 0 の固定の署名が Go の標準の検証ではどの内容でも通る。
// 鍵を読む段階で拒否しなければならない理由を固定しておく。
func TestIdentityKeyVerifiesAnyMessageInStandardLibrary(t *testing.T) {
	key := littleEndian(big.NewInt(1), 0)
	signature := make([]byte, ed25519.SignatureSize)
	signature[0] = 1
	if !ed25519.Verify(key, []byte("a"), signature) || !ed25519.Verify(key, []byte("b"), signature) {
		t.Skip("標準ライブラリが単位元の公開鍵を拒否するようになった")
	}
	if _, err := ToPublicKey(FromPublicKey(key)); err == nil {
		t.Error("単位元の公開鍵を受け入れた")
	}
}
