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
| `mistl-revocation.json` | `mistl key revoke --leaf <上の leaf> --at 2026-01-01T00:00:00Z --reason "dummy leak test"` の出力(mistl のデーモンが root 鍵で署名。leaf は使い捨ての mistsign の鍵) |
| `mistl-revocation-2.json` | 続けて `mistl key revoke --leaf <別の使い捨ての DID> --reason second` を実行した出力(1 通目の項目を引き継いでいる) |

mistl は 0b8bc35(`mistl sign` / `mistl verify` を追加したコミット)のビルドを、`--state-dir` で隔離したインスタンスで使いました。逆方向(mistsign の署名を `mistl verify` で検証)も同じデータで確かめています。

その後の mistl(3a82990 以降)では `mistl sign` / `mistl verify` は mistsign を呼び出すだけになり、mistl 自身は署名しません。`mistl-root.tcsig` は、mistl の root 鍵で直接作った署名(委任なし)を検証できることの互換データとして残しています。

`mistl-revocation*.json` は、2026-12-09 に mistl の develop(3a82990)に `mistl key revoke` を加えた未コミットの試作をビルドし、`--state-dir` と `--instance` で隔離したインスタンスで作りました。ルート鍵は書き出していません。そのときは `mistl key link-mistsign` → `mistsign sign` → `mistsign verify --expect <root>` が有効 → `mistl key revoke` → `mistsign verify --revocations` と `mistl verify --revocations` が無効(終了コード 2)になることも確かめましたが、署名ファイルは保存していません(試作はその後 mistl の作業ツリーから外れたため、作り直せません)。テストは失効文書の形式・署名・引き継ぎと改ざんの検出を確かめます。
