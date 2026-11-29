package sign

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
)

// 以下の互換ベクタ (DID・署名) は公開されている mistl のテストにある固定値。
// TypeScript 実装との一致を確かめるため、値は変えずに転記する (秘密鍵は含まない)。
// 以下の 6 組は mistl の wiresign.rs の ALL_CASES をそのまま転記したものです。
const WIRE_SIMPLE_TEXT_WIRE = `{"v":1,"type":"tc-chat:post","surface":"chat","id":"msg-0001","parentId":null,"fromId":"` + vectorDID + `","fromName":"テストBot","timestamp":1700000000000,"kind":"text","cid":"bafybeigdyrzt5example"}`
const PAYLOAD_SIMPLE_TEXT_WIRE = `{"cid":"bafybeigdyrzt5example","fromId":"` + vectorDID + `","fromName":"テストBot","id":"msg-0001","kind":"text","parentId":null,"surface":"chat","timestamp":1700000000000,"type":"tc-chat:post","v":1}`
const SIGNATURE_SIMPLE_TEXT_WIRE = `TvwjJVPBov7jjqHeQ2EwZi1PkAk5mtzGxeiP9kIrvFDd_uLVZ3F5GhxuFlFBOd8GWkEtdb8dB0juhkMJx_UGAw`
const WIRE_MEDIA_WIRE_WITH_OPTIONALS = `{"type":"tc-chat:post","surface":"chat","id":"msg-0002","parentId":"msg-0001","fromId":"` + vectorDID + `","fromName":"mistl-bot","timestamp":1700000123456,"kind":"media","cid":"bafybeih2audioexample","mimeType":"audio/mpeg","fileName":"朝のニュース.mp3","fileSize":234567}`
const PAYLOAD_MEDIA_WIRE_WITH_OPTIONALS = `{"cid":"bafybeih2audioexample","fileName":"朝のニュース.mp3","fileSize":234567,"fromId":"` + vectorDID + `","fromName":"mistl-bot","id":"msg-0002","kind":"media","mimeType":"audio/mpeg","parentId":"msg-0001","surface":"chat","timestamp":1700000123456,"type":"tc-chat:post"}`
const SIGNATURE_MEDIA_WIRE_WITH_OPTIONALS = `jG1CXv8b8T0Dz1Bhvp3sSUv30n0KoSMq_FOCfYojI9hC1eKNeLzG80uH2_JTZOR9nn4_fSKmBV5l2OZ3oe4oDg`
const WIRE_NESTED_AND_ARRAY_FIELDS = `{"type":"tc-news:article","fromId":"` + vectorDID + `","id":"article-42","timestamp":1700500000000,"meta":{"langs":["ja","en"],"sourceLinks":["https://example.com/a","https://example.com/b"],"nested":{"a":1,"b":{"c":2,"d":[1,2,3]}}},"tags":[],"score":0}`
const PAYLOAD_NESTED_AND_ARRAY_FIELDS = `{"fromId":"` + vectorDID + `","id":"article-42","meta":{"langs":["ja","en"],"nested":{"a":1,"b":{"c":2,"d":[1,2,3]}},"sourceLinks":["https://example.com/a","https://example.com/b"]},"score":0,"tags":[],"timestamp":1700500000000,"type":"tc-news:article"}`
const SIGNATURE_NESTED_AND_ARRAY_FIELDS = `lcj4JU5vz0Xa8-ETIOTCMg4Xu5hYOvdOmG96zZ6Eq7wi1uwGo1LEZs1COGYJe-ebN2QCK41_3bOcztWkGv2zCQ`
const WIRE_NUMERIC_EDGE_CASES = `{"type":"tc-bot:test-numbers","fromId":"` + vectorDID + `","intVal":42,"negIntVal":-17,"floatVal":3.14159,"wholeFloatVal":2,"zeroVal":0,"negZeroVal":0,"smallFloat":0.0001,"bigInt":1700000000000,"negFloat":-2.5}`
const PAYLOAD_NUMERIC_EDGE_CASES = `{"bigInt":1700000000000,"floatVal":3.14159,"fromId":"` + vectorDID + `","intVal":42,"negFloat":-2.5,"negIntVal":-17,"negZeroVal":0,"smallFloat":0.0001,"type":"tc-bot:test-numbers","wholeFloatVal":2,"zeroVal":0}`
const SIGNATURE_NUMERIC_EDGE_CASES = `dNpnqeHNHe3gBjgSYvm1NuogNOM128ROcQuEZNJwRKadXAvYML3HFgLR7G1NCVLeKI6Vjkw729Z22npgZfGPDQ`
const WIRE_NULL_AND_JAPANESE_STRINGS = `{"type":"tc-bot:test-strings","fromId":"` + vectorDID + `","nullable":null,"japanese":"日本語のテスト文字列です。「引用」と\\バックスラッシュ、改行\nタブ\t。","emoji":"絵文字🎉テスト","empty":"","withQuotes":"he said \"hello\""}`
const PAYLOAD_NULL_AND_JAPANESE_STRINGS = `{"emoji":"絵文字🎉テスト","empty":"","fromId":"` + vectorDID + `","japanese":"日本語のテスト文字列です。「引用」と\\バックスラッシュ、改行\nタブ\t。","nullable":null,"type":"tc-bot:test-strings","withQuotes":"he said \"hello\""}`
const SIGNATURE_NULL_AND_JAPANESE_STRINGS = `kI5qt0RuzIuynUsyRrl8P6qbucMKGD_6CPD6nKEHi2g5cckkeyqmPij2PDpANXUuZLIK8eRfG-4HCJ1j0VwdDg`
const WIRE_WEBHOOK_DELIVERY_WIRE = `{"v":1,"type":"tc-bot:delivery","fromId":"` + vectorDID + `","pipeline":"news-audio","item":{"articleId":"a-1","title":"記事タイトル","excerpt":"記事の抜粋テキスト","sourceLinks":["https://example.com/src1"],"publishedAt":"2026-07-12T00:00:00.000Z","audio":{"mime":"audio/mpeg","size":12345}}}`
const PAYLOAD_WEBHOOK_DELIVERY_WIRE = `{"fromId":"` + vectorDID + `","item":{"articleId":"a-1","audio":{"mime":"audio/mpeg","size":12345},"excerpt":"記事の抜粋テキスト","publishedAt":"2026-07-12T00:00:00.000Z","sourceLinks":["https://example.com/src1"],"title":"記事タイトル"},"pipeline":"news-audio","type":"tc-bot:delivery","v":1}`
const SIGNATURE_WEBHOOK_DELIVERY_WIRE = `b_dBkQh7e7UOJaE92s1DksvlZPD6M57Hg8UY0P60Mbw2MRC7znJhCpyTOLzWuw80lwuO_UXXx_VXY0-Yll0vBA`

const vectorRootMultibase = "z6MkrNaiFHW7PvxfTPbQJKg74twJH4v7BgcPJxQxoN6cCaQ4"
const vectorLeafMultibase = "z6MkoTHsgNNrby9J7Yaso8QUn2Aza4A5A8zk4B7EudJRDoLU"
const vectorDID = "did:key:" + vectorRootMultibase
const vectorLeaf = "did:key:" + vectorLeafMultibase
const VECTOR_TS_SIGNED_SIG = "hHTdbP1RnTGJuo9n6ksuWnnO_maEGUGvsL3d2pnKW9gxRZ6AWcTL09CxHQvdR8bgPO2schhNsvfKWUSdAcgFAA"

// dummyKey は署名・委任の発行を確かめるためだけのダミー鍵 (seed は全バイト 0x01)。
// TS ベクタの検証は公開鍵 (DID) だけで行うので、ベクタ側の秘密鍵は持たない。
func dummyKey(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x01}, ed25519.SeedSize))
	t.Cleanup(func() { clear(key) })
	return key, didkey.FromPublicKey(key.Public().(ed25519.PublicKey))
}

func TestTSWireVectors(t *testing.T) {
	public, err := didkey.ToPublicKey(vectorDID)
	if err != nil || didkey.FromPublicKey(public) != vectorDID {
		t.Fatal("DID の往復が一致しません", err)
	}
	cases := [][3]string{
		{WIRE_SIMPLE_TEXT_WIRE, PAYLOAD_SIMPLE_TEXT_WIRE, SIGNATURE_SIMPLE_TEXT_WIRE},
		{WIRE_MEDIA_WIRE_WITH_OPTIONALS, PAYLOAD_MEDIA_WIRE_WITH_OPTIONALS, SIGNATURE_MEDIA_WIRE_WITH_OPTIONALS},
		{WIRE_NESTED_AND_ARRAY_FIELDS, PAYLOAD_NESTED_AND_ARRAY_FIELDS, SIGNATURE_NESTED_AND_ARRAY_FIELDS},
		{WIRE_NUMERIC_EDGE_CASES, PAYLOAD_NUMERIC_EDGE_CASES, SIGNATURE_NUMERIC_EDGE_CASES},
		{WIRE_NULL_AND_JAPANESE_STRINGS, PAYLOAD_NULL_AND_JAPANESE_STRINGS, SIGNATURE_NULL_AND_JAPANESE_STRINGS},
		{WIRE_WEBHOOK_DELIVERY_WIRE, PAYLOAD_WEBHOOK_DELIVERY_WIRE, SIGNATURE_WEBHOOK_DELIVERY_WIRE},
	}
	for i, test := range cases {
		t.Run(string(rune('1'+i)), func(t *testing.T) {
			var wire map[string]any
			if err := json.Unmarshal([]byte(test[0]), &wire); err != nil {
				t.Fatal(err)
			}
			payload, err := signingPayload(wire)
			if err != nil || string(payload) != test[1] {
				t.Fatalf("payload %s, %v", payload, err)
			}
			wire["signature"] = test[2]
			if err := verifyWire(wire); err != nil {
				t.Fatal(err)
			}
			wire["extra"] = true
			if verifyWire(wire) == nil {
				t.Fatal("追加フィールドの改ざんを受理")
			}
		})
	}
}

func TestTSDelegationVector(t *testing.T) {
	d := map[string]any{"v": float64(1), "root": vectorDID, "leaf": vectorLeaf, "iat": "2026-01-01T00:00:00.000Z", "exp": "2026-03-01T00:00:00.000Z", "sig": VECTOR_TS_SIGNED_SIG}
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	if err := VerifyDelegation(d, now, vectorLeaf); err != nil {
		t.Fatal(err)
	}
	key, keyDID := dummyKey(t)
	issued, err := IssueDelegation(key, vectorLeaf, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), 59*24*time.Hour)
	if err != nil || issued["root"] != keyDID || VerifyDelegation(issued, now, vectorLeaf) != nil {
		t.Fatalf("発行した委任を検証できません %v", err)
	}
	for _, instant := range []time.Time{now.Add(-100 * 24 * time.Hour), now.Add(100 * 24 * time.Hour)} {
		if VerifyDelegation(d, instant, "") == nil {
			t.Fatal("期間外の委任を受理")
		}
	}
	if VerifyDelegation(d, now, vectorDID) == nil {
		t.Fatal("別 leaf の委任を受理")
	}
	for field, value := range map[string]any{"v": float64(2), "root": vectorLeaf, "leaf": vectorDID, "iat": "bad", "exp": "2027-03-01T00:00:00.000Z", "sig": "bad"} {
		original := d[field]
		d[field] = value
		if VerifyDelegation(d, now, vectorLeaf) == nil {
			t.Fatalf("%s の改ざんを受理", field)
		}
		d[field] = original
	}
}

func TestDIDAndWireRejection(t *testing.T) {
	for _, did := range []string{"", "did:key:zbad", vectorDID + "1", vectorDID[:55] + "0", "did:key:z" + string(bytes.Repeat([]byte{'1'}, 47))} {
		if _, err := didkey.ToPublicKey(did); err == nil {
			t.Fatal("不正な DID を受理")
		}
	}
	key, keyDID := dummyKey(t)
	wire := map[string]any{"fromId": keyDID, "extra": map[string]any{"null": nil, "array": []any{true, float64(1)}}}
	if err := Wire(wire, key); err != nil {
		t.Fatal(err)
	}
	if err := verifyWire(wire); err != nil {
		t.Fatal(err)
	}
	wire["signature"] = wire["signature"].(string)[:85]
	if verifyWire(wire) == nil {
		t.Fatal("切り詰めた署名を受理")
	}
	wire["fromId"] = vectorLeaf
	if Wire(wire, key) == nil {
		t.Fatal("異なる fromId に署名")
	}
}

func TestDelegationRulesAndTTL(t *testing.T) {
	for input, expected := range map[string]time.Duration{"60": 60 * 24 * time.Hour, "60d": 60 * 24 * time.Hour, "365d": 365 * 24 * time.Hour, "86400s": 24 * time.Hour, "1440m": 24 * time.Hour, "24h": 24 * time.Hour} {
		got, err := ParseTTL(input)
		if err != nil || got != expected {
			t.Fatalf("%s %v %v", input, got, err)
		}
	}
	for _, input := range []string{"", "0d", "366d", "400d", "30m", "abc", "-5d", "5x", "1.5d", "9999999999999999999999d"} {
		if _, err := ParseTTL(input); err == nil {
			t.Fatalf("不正な ttl %s を受理", input)
		}
	}
	key, keyDID := dummyKey(t)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, ttl := range []time.Duration{0, -time.Hour, 401 * 24 * time.Hour} {
		if _, err := IssueDelegation(key, vectorLeaf, now, ttl); err == nil {
			t.Fatal("不正な期間を発行")
		}
	}
	if _, err := IssueDelegation(key, keyDID, now, time.Hour); err == nil {
		t.Fatal("自己委任を発行")
	}
	d, err := IssueDelegation(key, vectorLeaf, now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, instant := range []time.Time{now.Add(-5 * time.Minute), now.Add(24*time.Hour + 5*time.Minute)} {
		if err := VerifyDelegation(d, instant, vectorLeaf); err != nil {
			t.Fatal("許容時差の境界を拒否", err)
		}
	}
	for _, instant := range []time.Time{now.Add(-5*time.Minute - time.Nanosecond), now.Add(24*time.Hour + 5*time.Minute + time.Nanosecond)} {
		if VerifyDelegation(d, instant, vectorLeaf) == nil {
			t.Fatal("許容時差の外側を受理")
		}
	}
	if VerifyDelegation("bad", now, "") == nil {
		t.Fatal("オブジェクト以外を受理")
	}
}
