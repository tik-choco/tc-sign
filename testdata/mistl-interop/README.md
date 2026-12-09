# mistl との相互運用データ

`cmd/mistsign/mistl_interop_test.go` が使う、実際の mistl と mistsign で作った公開データです。秘密鍵は含みません(作成に使った鍵は使い捨てで、保存していません)。

| ファイル | 作り方 |
| --- | --- |
| `sample.txt` | 署名の対象 |
| `mistl-delegation.json` | `mistl key delegate --leaf <mistsign の DID>` の出力(mistl の root → mistsign の leaf) |
| `mistl-root.tcsig` | `mistl sign --comment … -o mistl-root.tcsig sample.txt`(mistl の root で直接署名) |
| `mistsign-delegated.tcsig` | 上の委任を `mistsign key link` した鍵で `mistsign sign` したもの(委任を添付) |
| `sample.txt.msagreement` | 別の鍵で `mistsign request --to <mistl の root DID> sample.txt` |
| `sample.txt.msdecision` | 委任を link した鍵で `mistsign accept`(mistl の root の代わりに同意) |
| `sample.txt.msbundle` | `mistsign bundle` で提案と意思表示をまとめたもの |

mistl は 0b8bc35(`mistl sign` / `mistl verify` を追加したコミット)のビルドを、`--state-dir` で隔離したインスタンスで使いました。逆方向(mistsign の署名を `mistl verify` で検証)も同じデータで確かめています。

その後の mistl(3a82990 以降)では `mistl sign` / `mistl verify` は mistsign を呼び出すだけになり、mistl 自身は署名しません。`mistl-root.tcsig` は、mistl の root 鍵で直接作った署名(委任なし)を検証できることの互換データとして残しています。

3a82990 以降の mistl(develop のビルド)では、`--state-dir` で隔離したインスタンスで次の流れも確かめました(データは保存していません)。`mistl key link-mistsign` → `mistl sign`(mistsign で署名)→ `mistl verify --expect <root>` が有効 → `mistl key export | mistsign key revoke --root-key - …` で root が leaf を失効 → `mistsign verify --revocations` が無効(終了コード 2)。
