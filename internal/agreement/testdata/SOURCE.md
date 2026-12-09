# agreement.json の出どころ

`agreement.json` は、TypeScript 版 mistsign が公開している `mistsign:agreement` v1 の言語非依存の共通テストベクタ(156 ケース)を取り込んだものです。取り込み元から、次の 10 行だけを外しています(それ以外のバイト列は同じです)。この Go 実装(`internal/agreement`)とは独立に作られた第三者の実装のベクタなので、手で書き換えず、再生成もしません。

| 項目 | 値 |
| --- | --- |
| リポジトリ | tik-choco-lab/mistsign |
| パス | `test/agreement/agreement.json` |
| コミット | `23c76185be93208344dcfd87c652d8ac2631baa0` |
| SHA-256 | `20aecee9f5bac70f1db2576048b295b8d2827b7d42f6aadbaa2d43c5cc1baa40` |
| 仕様 | 同コミットの `docs/AGREEMENT.md`(Draft 0.2) |

## 外した行

取り込み元の 2408・2443・2476・2544・2579・2612・2719・2760・2797・2990 行目にある、verify の期待値 `result.decisions[0].time.tokenDigest` の行です。秘密の値ではなく、束に添付した時刻証明トークン(DER)の SHA-256 ですが、キー名と 16 進の値の組み合わせが機密情報の自動検査に検出されるため、ファイルには置かず、テストで計算し直します。

- 外し方: `grep -v '^                "tokenDigest": "[0-9a-f]\{64\}",$' 取り込み元の agreement.json > agreement.json`
- `vectors_test.go` の `removedTokenDigests` に、外した行の位置と、採用されるべきトークンの位置(束の `timestamps` の何番目か)を記録しています。再生時は、そのトークンの SHA-256 を期待値に戻してから比較します。
- `TestVectorFileIsPinned` は、外した行を同じ方法で戻したバイト列が、上の表の SHA-256(取り込み元)と一致することを確かめます。

- 元のリポジトリでは `test/agreement/.gitattributes` で `agreement.json text eol=lf` としています。ここでは `.gitattributes` の `-text` で改行変換を完全に止め、ファイルのバイト列を固定しています。
- 再生用のテストは `vectors_test.go` です。TS 側の再生用ハーネス(`src/agreement/vectors.test.ts`)と同じ範囲(バイト単位の一致を求める項目と、結果の部分一致を求める項目)を比較します。
- 更新するときは、元のリポジトリの新しいコミットからコピーして同じ方法で `tokenDigest` の行を外し、この表のコミットと SHA-256、`removedTokenDigests` を更新してください。
