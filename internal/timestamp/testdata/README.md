# 時刻証明のテストデータ

実在の公開タイムスタンプ局(TSA)が発行した RFC 3161 のトークンです。テストはこのファイルだけを使い、ネットワークに接続しません。

- `fixture.txt`: テスト用の一時鍵(破棄済み)で署名したファイル。署名ファイルは従来どおり `timestamptest.FixtureSignature()` が返す(DID の誤検知を避けるためコードに保持していた)。共通ベクタの [`verify.json`](../../../testdata/vectors/verify.json) の `real-timestamp` にも同じ内容を収録している
- 対象ハッシュ(署名ファイルを安定文字列化した UTF-8 の SHA-256): `9689fe51eb39a4284ddbc38297cebed783b07fdd1d25d1d655d10fc9b0721ad9`
- `*.tst`: 上の対象ハッシュに対するトークン(TimeStampToken の DER)。取得日 2026-11-30(genTime は 2026-11-29T23:57Z 前後)

| ファイル | TSA | 要求先 | 署名方式 | ESS 属性 | 期待する結果 |
|---|---|---|---|---|---|
| `freetsa.tst` | FreeTSA | `https://freetsa.org/tsr` | ECDSA + SHA-512 | signingCertificate | 確認済み |
| `digicert.tst` | DigiCert | `http://timestamp.digicert.com` | RSA + SHA-256 | signingCertificate / V2 | 確認済み |
| `globalsign.tst` | GlobalSign | `http://timestamp.globalsign.com/tsa/r6advanced1` | RSA (sha384WithRSAEncryption) | signingCertificateV2 | 確認済み |
| `sslcom.tst` | SSL.com | `http://ts.ssl.com` | ECDSA + SHA-256 | signingCertificateV2 | 確認済み |
| `apple.tst` | Apple | `http://timestamp.apple.com/ts01` | RSA + SHA-1 | signingCertificate | 対応外(SHA-1)として拒否 |

`roots/` は各 CA の公式の配布元(FreeTSA・DigiCert・GlobalSign は各社のサイト、SSL.com は Windows の信頼されたルート証明書ストア)から取得したルート証明書です。`roots/apple-in-token.pem` だけはトークン内の証明書を取り出したもので、SHA-1 の拒否を確かめるためにだけ使います。

openssl での確認(すべて `Verification: OK`):

```sh
openssl ts -verify -digest 9689fe51eb39a4284ddbc38297cebed783b07fdd1d25d1d655d10fc9b0721ad9 -in digicert.tst -token_in -CAfile roots/digicert.pem
```
