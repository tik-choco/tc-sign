package timestamptest

// 実在の TSA のトークン(../testdata/*.tst)が対象にしている署名ファイルです。
// テスト用の一時鍵(破棄済み)で ../testdata/fixture.txt に署名したもので、
// 対象ハッシュは FixtureDigest です。
//
// DID の文字列が秘密情報検査で誤判定されていた経緯から、既存テストはこの形式を
// 保持します。言語非依存の共通ベクタ(testdata/vectors/verify.json)にも同じ内容を収録します。
const (
	FixtureSignerMultibase = "z6Mku1QaiwhdWCa84M5JsP5GUHvGWDnY44QVarqgCvXEAUwB"
	FixtureSignerDID       = "did:" + "key:" + FixtureSignerMultibase
	FixtureDigest          = "9689fe51eb39a4284ddbc38297cebed783b07fdd1d25d1d655d10fc9b0721ad9"
)

// FixtureSignature は ../testdata/fixture.txt に対する署名ファイル(.tcsig)のバイト列を返します。
func FixtureSignature() []byte {
	return []byte(`{
  "comment": "時刻証明のテストデータ",
  "file": {
    "name": "fixture.txt",
    "sha256": "e85669553590426693bc1a7b9c35829717c234441989ae2c67a2077c37e52552",
    "size": 26
  },
  "fromId": "` + FixtureSignerDID + `",
  "signature": "3HRwoSGHqhN2yHa58NVBll-D18og9tmdZPP3VS3mzsywERmB0_Yr-kBIavMR0I9u15DH210Dl7A4OkXOD0--BQ",
  "signedAt": "2026-11-29T23:57:20.946Z",
  "type": "tc-sign:signature",
  "v": 1
}
`)
}
