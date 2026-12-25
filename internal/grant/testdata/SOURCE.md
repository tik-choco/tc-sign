# Grant と状態記録の共通ベクタの出どころ

tik-choco-lab/protocol の共通テストベクタを、バイト列を変えずに取り込んだものです。手で書き換えず、再生成もしません。

| 項目 | 値 |
| --- | --- |
| リポジトリ | tik-choco-lab/protocol(develop) |
| コミット | `2544bfa` |
| 仕様 | 同コミットの `docs/plans/auth/grant.md`・`docs/plans/auth/state.md` |

| ファイル | SHA-256 |
| --- | --- |
| `auth-grant-v1.json` | `8bd18259befc1541a9e9008034df23c0e2dcf2dff5489884b8089b644293de7a` |
| `auth-state-v1.json` | `b40b9124d234f9243883d5efb36f406c890a0711187b339a86c3098864bdeb51` |

状態記録のベクタのうち `mistsign-revocation` の 3 件は、mistsign が作らないデータなので、テストでは確かめていません。
