# file-sign.json の出どころ

TypeScript 版 mistsign の、Grant を使ったファイル署名の共通テストベクタ(47 ケース)を、バイト列を変えずに取り込んだものです。この Go 実装とは独立に作られているので、手で書き換えず、再生成もしません。

| 項目 | 値 |
| --- | --- |
| リポジトリ | tik-choco-lab/mistsign |
| パス | `test/auth/file-sign.json` |
| 版 | `3fddebf` に Grant 対応を加えた作業中の版(取り込んだ 2026-12-25 の時点では未公開。公開されたらコミットに書き換える) |
| SHA-256 | `fb1a59601a1ea923986176f9f8f39ef32c6de943d8c3c6741e86460a59e6bf10` |

`file_sign_vectors_test.go` が全ケースを実行し、判定・署名者・`grant`・`delegation` の一致と、`errors`・`notices` のコードに対応する文言を確かめます。鍵はすべて公開のテスト用です。
