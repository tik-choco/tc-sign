# tc-sign 設計

tc-sign は Go 製のファイル電子署名 CLI です。署名鍵は mistl / mistseed と同じ `did:key`(Ed25519)で、mistl のルート DID と紐づけられます。CLI の作法(自動判定、既存ファイルを上書きしない、パスワードは対話入力か `--password-file`、日本語メッセージ)は [tik-choco/sera](https://github.com/tik-choco/sera) に合わせます。

## 1. 互換の前提(仕様の正本)

| 項目 | 内容 | 出典 |
|---|---|---|
| DID | `did:key:z` + base58btc(`0xed 0x01` + Ed25519 公開鍵 32 byte)。常に 56 文字 | mistl `src/identity/mod.rs`、mistseed `identity/didKey` |
| 秘密鍵 | PKCS#8 DER を標準 base64(パディングあり)。書き出しは RFC 8410 の seed のみ v1 形式(`302e020100300506032b657004220420` + seed 32 byte)。読み込みは v1 と、公開鍵付き v2(version=1、`[1]` publicKey)の両方を受け付け、v2 の公開鍵が seed から導いた鍵と一致することを確認する | mistl `identity/backup.rs` |
| 鍵文書 (DidIdentity) | `{"did","method":"did:key","keyType":"Ed25519","publicKeyMultibase","privateKeyPkcs8","createdAt"}`。`did` と鍵が一致しない、`method`/`keyType`/`publicKeyMultibase` があって値が違う場合は拒否 | mistseed `DidIdentity`、mistl `validate_document` |
| mistl の鍵の書き出し | `mistl key export` の出力は EncryptedPayload そのもの(IPC の `key.export` 応答 `{did, envelope}` から `envelope` だけを書き出す。mistl の import はトップレベルに `cipherText` があれば暗号化とみなす)。EncryptedPayload は `{"version":1,"algorithm":"AES-GCM","kdf":"PBKDF2-SHA256","iterations":210000,"salt","iv","cipherText"}`(base64 標準、salt 16 byte、iv 12 byte、cipherText は暗号文+GCM タグ)。平文は DidIdentity の JSON。読み込み時は iterations を 100000〜1000000 に制限 | mistl `src/storage/crypto.rs`、`src/cli.rs` `key_export`、`identity/backup.rs` `decode_import` |
| 安定文字列化 | オブジェクトのキーを UTF-16 コード単位順ではなく **バイト順**(Rust の `String` 比較と同じ。BMP 外を含まないキーでは同じ結果)で並べ、空白なし。文字列は JS の `JSON.stringify` と同じ規則で引用(`"` `\\` `\b` `\f` `\n` `\r` `\t`、その他 U+0000〜U+001F は `\u00xx` 小文字 16 進、それ以外は生の UTF-8。`<>&` や U+2028/2029 はエスケープしない)。数値は JS の Number 表記(整数は整数、`-0` は `0`、1e-6 ≤ |x| < 1e21 は最短の小数表記、範囲外は `1e+21` / `1e-7` 形式)。`null` / `true` / `false` はそのまま | mistl `src/wiresign.rs` `stable_stringify` |
| 署名付き wire | `signature` 以外の全フィールドを安定文字列化し、その UTF-8 を Ed25519 で署名、署名は base64url パディングなし。`fromId` は署名者の DID。フィールドの許可リストはない | mistl `wiresign.rs`、mistseed `identity/wire` |
| 委任 DelegationV1 | `{"v":1,"root","leaf","iat","exp","sig"}`。署名対象は `sig` を除いた安定文字列化(常に `{"exp":…,"iat":…,"leaf":…,"root":…,"v":1}`)。時刻は RFC 3339 のミリ秒・`Z`(`2026-01-01T00:00:00.000Z`)。検証規則 1〜8 は下記 | mistl `identity/delegation.rs`、mistseed `identity/delegation` |

### 委任の検証規則(mistl と同一)

1. `v` が 1 で、root/leaf/iat/exp/sig が文字列
2. root と leaf が正しい Ed25519 did:key
3. root ≠ leaf
4. iat と exp が RFC 3339 として解釈でき、iat < exp
5. exp − iat ≤ 400 日
6. 基準時刻 t について iat − 5 分 ≤ t ≤ exp + 5 分
7. sig が root の鍵で検証できる
8. 期待する leaf の指定があれば一致する

## 2. 署名ファイル `.tcsig`

分離署名(detached)を JSON 1 個で表します。mistseed の `signWireWithDelegation` が作る wire と同じ形なので、ブラウザ側は mistseed の `verifyWire` / `resolveWireSender` でそのまま検証できます。

```json
{
  "type": "tc-sign:signature",
  "v": 1,
  "fromId": "did:key:z6Mk…",
  "file": { "name": "report.pdf", "size": 12345, "sha256": "<小文字16進64桁>" },
  "signedAt": "2026-11-28T03:04:05.678Z",
  "comment": "任意。省略時はフィールド自体を出さない",
  "delegation": { "v": 1, "root": "…", "leaf": "<fromId と同じ>", "iat": "…", "exp": "…", "sig": "…" },
  "signature": "<base64url パディングなし>"
}
```

- `delegation` はリンク済み(§4)のときだけ付けます。`delegation` も署名対象に含むため、差し替え・削除すると署名が無効になります。
- `file.name` は入力のベース名だけ(ディレクトリは含めない)。検証時に名前が違っても失敗にはせず、注意として表示します。
- 書き出しは安定文字列化と同じキー順で、2 スペースインデント + 末尾改行(読みやすさのため。検証は再文字列化するので書式は問わない)。
- 署名ファイルは最大 1 MiB。超える入力は読まずにエラー。
- 外部から読む JSON(署名ファイル・鍵文書・委任)は、解析前に生のバイト列が正しい UTF-8 で、文字列中の `\u` エスケープに孤立サロゲートがないことを確認し、違反は拒否する(Go の `encoding/json` は不正な文字を U+FFFD に置き換えるため、別の文字列が同じ署名対象になるのを防ぐ)。
- 署名ファイル中の数値は、絶対値 2^53−1 以下の整数だけを受け付ける(tc-sign が書くのは `v` と `file.size` だけ。小数・指数表記・大きな整数は mistl(Rust)と mistseed(JS)で文字列化が異なるため、どちらとも食い違わないよう拒否する)。

### 検証手順

1. JSON として解析(数値は JS と同じく float64 として扱う)。トップレベルがオブジェクトでなければ失敗
2. `type` = `tc-sign:signature`、`v` = 1、`fromId` が Ed25519 did:key、`signature` が文字列、`file.size` が 0 以上の整数、`file.sha256` が 64 桁の 16 進、`signedAt` が RFC 3339
3. `signature` 以外の全フィールドを安定文字列化し、`fromId` の鍵で署名を検証
4. 対象ファイルを先頭から読み、サイズと SHA-256 が一致すること
5. `delegation` があれば検証規則 1〜8 を **基準時刻 = signedAt**、期待 leaf = `fromId` で適用。通れば署名者を root に帰属。通らなければ署名自体は有効のまま「委任は無効(署名者は leaf 鍵として扱う)」と表示(mistseed の `resolveWireSender` と同じく、悪い委任は leaf に格下げ)
6. `--expect <DID>` があれば、帰属先(委任が有効なら root、なければ leaf)か leaf のどちらかが一致すること。一致しなければ失敗

注意: `signedAt` は署名者の自己申告で、タイムスタンプ局の証明ではありません。委任の期限内であることは「署名者がそう申告した」以上を意味しない旨を README に書きます。

## 3. 鍵ストア

- 場所: `--keystore <dir>` > 環境変数 `TC_SIGN_HOME` > `os.UserConfigDir()/tc-sign`。ディレクトリは Unix で 0700
- `identity.json`: 鍵ストアの本体。保存方式を `storage` で区別する。ファイルは一時ファイルに書いて fsync してから rename する 1 回の操作で置き換える。0600、最大 64 KiB

  パスワード方式:

  ```json
  { "type": "tc-sign:keystore", "v": 1, "did": "did:key:z6Mk…", "createdAt": "…", "storage": "password", "key": "<age の ASCII armor>" }
  ```

  `key` は DidIdentity JSON を age の scrypt(パスワード)で暗号化したもの。復号時の work factor 上限は 20(sera と同じ)。`storage` がない従来のファイルも `password` として読む

  キーチェーン方式:

  ```json
  { "type": "tc-sign:keystore", "v": 1, "did": "did:key:z6Mk…", "createdAt": "…", "storage": "keychain" }
  ```

  `key` は持たず、DidIdentity JSON を OS のキーチェーンに保存する(`github.com/zalando/go-keyring` を使用)。service は `tc-sign`、account は `<DID>@<鍵ストアディレクトリの絶対パスの SHA-256 先頭 16 桁の小文字16進>`。パスは `filepath.Abs` で正規化し、Windows では小文字に揃える。保存先のディレクトリや OS のユーザーを変えた場合は、移行または鍵の書き出し・取り込みが必要

  どちらの方式でも `did` と `createdAt` はパスワードなしで表示するための平文の写しで、読み出した鍵文書と一致しなければエラー。不明な `storage` は拒否する
- `delegation.json`: リンク済みの DelegationV1(公開情報なので平文)
- `--force` で鍵を置き換えるときは、旧 `identity.json` を `identity.json.bak-<UTC時刻>`、旧 `delegation.json` を `delegation.json.bak-<UTC時刻>` に退避する(旧委任は旧 DID 向けなので新しい鍵では使えない)。キーチェーンの旧エントリは削除しない。同じ DID で異なる `createdAt` の鍵文書を再取り込みするときも、退避ファイルから参照されるエントリを上書きしない
- 同時更新の排他には `.lock` を `O_EXCL` で作る。強制終了で残った場合は、エラー文で「他の tc-sign が動いていなければ <パス> を削除してください」と案内する
- 保存方式を移行するときも `.lock` を保持する。キーチェーンへの移行は既存の鍵を復号し、キーチェーンへ保存してから `identity.json` を置き換える。パスワード方式への移行はキーチェーンから読み出して新しいパスワードで暗号化し、`identity.json` の置き換えを完了してから旧エントリを削除する。DID・作成日時・`delegation.json` は保持する。置き換え後にエントリの削除が失敗した場合は、移行済みで旧エントリが残ったことをエラーとして案内する。同じ DID の鍵を再取り込みしてキーチェーンエントリを共有していた場合は、その DID の退避ファイルもエントリ削除後は参照できなくなる(鍵自体は移行後の `identity.json` に保存されている)
- 鍵文書・委任・mistl の書き出しファイルなど、取り込む入力はファイル・標準入力とも 64 KiB までしか読まない(超えたらエラー)

## 4. コマンド

オプションは入力パスより前に置きます(sera と同じ `flag` の挙動)。`key storage` のオプションは保存方式の前後どちらにも指定できます。`-` で始まる入力名には `--` を付けます。`sign` `verify` `key` `help` `version` という名前のファイルは `./sign` のようにパスで指定します。

| コマンド | 動作 |
|---|---|
| `tc-sign [-o 出力] [--comment 文] [--password-file F] 入力` | 自動判定。入力が署名ファイルなら検証、それ以外は署名 |
| `tc-sign sign [-o 出力.tcsig] [--comment 文] [--no-delegation] [--password-file F] 入力` | 署名。既定の出力は `<入力>.tcsig`。既存の出力先は上書きしない |
| `tc-sign verify [--sig 署名ファイル] [--expect DID] [--json] 入力` | 検証。入力が `.tcsig` なら対象は末尾の `.tcsig` を除いたパス。入力が通常ファイルなら署名は `--sig` か `<入力>.tcsig` |
| `tc-sign key generate [--force] [--storage auto\|keychain\|password] [--password-file F]` | 新しい鍵を作成。既に鍵があればエラー(`--force` で既存を退避して作り直す(§3)) |
| `tc-sign key show [--json]` | DID、作成日時(不明なら省略)、保存方式、リンク中の root と有効期限を表示。パスワード不要。JSON では `storage` に `keychain` または `password` を出力 |
| `tc-sign key did` | DID だけを 1 行で出力(`mistl key delegate --leaf "$(tc-sign key did)"` 用) |
| `tc-sign key import [--force] [--storage auto\|keychain\|password] [--password-file F] [--import-passphrase-file F] ファイル\|-` | 鍵の取り込み。形式は自動判定: (a) DidIdentity JSON(mistseed / tc-storage)、(b) `mistl key export` の EncryptedPayload(トップレベルに `cipherText`。互換のため `{did, envelope}` の形も受け付け、その場合は `did` と鍵の一致を確認。パスフレーズは対話入力か `--import-passphrase-file`)、(c) mistl の `key.pkcs8.b64`(base64 の PKCS#8 1 行)。取り込み後は指定された保存方式で保存 |
| `tc-sign key export [-o 出力] [--password-file F] [--export-passphrase-file F]` | `mistl key import` で読める EncryptedPayload(平文は seed のみ v1 の PKCS#8 を持つ DidIdentity)を書き出す。パスフレーズは 8 文字以上、対話時は 2 回入力。`-o` 省略時は標準出力 |
| `tc-sign key storage keychain\|password [--password-file F]` | 保存方式を移行(§3)。`keychain` へは既存のパスワード、`password` へは新しいパスワードを指定する。既にその方式なら案内を表示して終了 |
| `tc-sign key link ファイル\|-` | `mistl key delegate --leaf <自分のDID>` の出力(DelegationV1)を `delegation.json` に保存。leaf が自分の DID であり、現在時刻で規則 1〜8 を満たすことを確認 |
| `tc-sign key unlink` | `delegation.json` を削除 |
| `tc-sign key delegate --leaf DID [--ttl 60d] [--password-file F]` | 自分の鍵を root として、ブラウザアプリなどの leaf に委任を発行し JSON を標準出力へ(mistseed の `saveDelegation` に渡せる形)。ttl は mistl と同じく数値(日)または s/m/h/d 接尾辞、範囲 1〜365 日 |
| `tc-sign version` / `help` | |

### 自動判定

1. 名前の末尾が `.tcsig`(大文字小文字を区別しない)の通常ファイル → 検証(壊れていてもエラーにし、再署名しない。sera の `.sera` と同じ考え方)
2. 先頭 1 MiB 以内で JSON として読め、`type` が `tc-sign:signature` → 検証
3. それ以外の通常ファイル → 署名
4. ディレクトリ・シンボリックリンク・特殊ファイルはエラー(署名対象は通常ファイルのみ)

実行前に判定した操作(`署名:` / `検証:` とパス)を標準エラーに出します。

### 署名時の委任

- `delegation.json` があり、現在時刻で有効なら自動で付ける。`--no-delegation` で付けない
- 期限切れなど無効な委任があるときは署名せずエラーにし、`mistl key delegate --leaf <DID>` で再発行するか `--no-delegation` を使うよう案内する
- 残り 7 日未満なら警告を出して署名する

### 保存方式とパスワード

`key generate` / `key import` では `--storage` の既定値を `auto` とする。`--password-file` が指定されていれば `password`、なければ OS のキーチェーンへの保存を試す。Secret Service がないなど保存できない場合は標準エラーに案内を出して `password` に切り替える。`keychain` を明示した場合は保存できなければエラー、`password` を明示した場合は従来方式で保存する。

署名、委任の発行、鍵の書き出しでは、`storage=keychain` なら鍵ストア用パスワードは要求しない(`--password-file` の指定も無視する)。エントリの欠落や読み込みエラーは原因を案内し、パスワードへの切り替えはしない。インポート元・エクスポート先の暗号化用パスフレーズは鍵ストアの保存方式とは別に必要となる。

パスワード方式は sera の規則に揃えます: 対話端末では表示せずに入力(新規作成・パスワード方式への移行時は 2 回)。端末がなければ `--password-file` が必須。ファイルは最大 4096 バイト、末尾の改行 1 個(LF / CRLF)だけ除去、空は不可。パスワードをコマンド引数で受け取る機能は作らない。インポート / エクスポートのパスフレーズも同じ規則(`--import-passphrase-file` / `--export-passphrase-file`)。

### 出力と終了コード

- `0`: 成功(検証では署名が有効)
- `1`: 使い方・入出力・鍵の誤りなどのエラー
- `2`: 検証の結果、署名が無効(改ざん・ファイル不一致・`--expect` 不一致)
- 検証結果は人向けの表示(署名者、委任の root と期間、署名日時、コメント、ファイル名の差異の注意)。`--json` で `{"valid":bool,"signer":{"id","leaf","root"?,"delegated"},"signedAt","comment"?,"file":{"name","size","sha256","nameMatches"},"delegation":{"valid":bool,"iat","exp"}?,"errors":[...]}`

## 5. ソース構成

モジュール名は `github.com/tik-choco/tc-sign`。CLI を `cmd/tc-sign` に置き、ロジックを `internal` 以下に責務ごとに分けます。

| パッケージ / ファイル | 内容 |
|---|---|
| `cmd/tc-sign/main.go` | 引数解析とコマンド振り分け、usage、version、入出力 |
| `internal/didkey/didkey.go` | base58btc(依存なしで実装。デコード前に長さ 56 を確認)、did:key ⇔ 公開鍵、共有する鍵の型 |
| `internal/stablejson/stablejson.go` | 安定文字列化(JS 互換の文字列・数値表記) |
| `internal/sign/wire.go` | wire の署名・検証 |
| `internal/sign/delegation.go` | DelegationV1 の発行・検証、ttl 解析 |
| `internal/sign/sign.go` | 署名ファイルの作成・検証、ファイルのハッシュ |
| `internal/keystore/pkcs8.go` | PKCS#8 v1/v2 の読み込み、v1 の書き出し |
| `internal/keystore/envelope.go` | tc-storage / mistl の EncryptedPayload(PBKDF2-SHA256 + AES-256-GCM)。標準ライブラリの `crypto/pbkdf2` を使う |
| `internal/keystore/keystore.go` | 鍵ストアの読み書き(保存方式の判定、age scrypt)、委任の保存 |
| `internal/keystore/keychain.go` | OS のキーチェーンの読み書き(go-keyring)、アカウント名の生成 |
| `internal/keystore/storage.go` | 鍵ストアの保存方式の移行 |
| `internal/keystore/password.go` | パスワード入力(sera の `readPassword` を移植) |
| `internal/jsoninput/jsoninput.go` | 入力サイズの制限、JSON の文字・数値の検査 |
| `internal/fileio/fileio.go` | 排他的・アトミックなファイル書き出し |
| 各パッケージの `*_test.go` | ロジックのテスト。CLI の動作を含むテストは `cmd/tc-sign` に置く |

署名処理は鍵ストアに依存せず、鍵の型は `didkey.Identity` で共有します。鍵ストアは委任の保存時に署名パッケージの委任フィールド抽出を利用します。

CLI のビルド・インストールはリポジトリのルートディレクトリで実行します。

```powershell
go build -o tc-sign.exe ./cmd/tc-sign
go install ./cmd/tc-sign
```

直接依存は `filippo.io/age`、`golang.org/x/term`、`github.com/zalando/go-keyring` とします。

## 6. テスト

- **互換ベクタ**(mistl のテストからそのまま転記。TypeScript 実装が生成した値)
  - mistl `src/wiresign.rs` の固定 DID: DID と公開鍵の往復が一致すること(値は `internal/sign/compat_test.go` に転記)
  - 署名・委任の発行の確認には、テスト内で作るダミー鍵を使う
  - mistl `src/wiresign.rs` の 6 件の wire / 期待ペイロード / 署名: 安定文字列化が期待ペイロードと一致し、署名が検証できること(数値・日本語・エスケープ・入れ子・null を含む)
  - mistl `src/identity/delegation.rs` の TS 署名済み委任(root は上記の DID。leaf・iat・exp・sig の値は `internal/sign/compat_test.go` に転記)が 2026-02-01 で有効、期間外・改ざん・leaf 不一致で無効
- PKCS#8: v1(seed のみ)と v2(公開鍵付き)の両方を読めること、v2 の公開鍵が違えば拒否
- エンベロープ: 暗号化→復号の往復、誤パスフレーズ、iterations 範囲外、salt/iv 長の誤りを拒否
- 署名→検証の往復(空ファイル、日本語名、バイナリ、複数 MiB)、委任付き・なし、`--expect`(root / leaf / 他人)
- 改ざん: ファイル 1 byte 変更、署名ファイルの各フィールド変更、`delegation` の削除・差し替え、署名の切り詰め → 終了コード 2
- 自動判定: `.tcsig` の検証、拡張子を変えた署名ファイルの検出、壊れた `.tcsig` がエラーになり署名されないこと
- 既存出力を上書きしないこと、`key generate` が既存鍵を壊さないこと
- 鍵ストア: 誤パスワード、平文の DID・作成日時と鍵の不一致、旧形式の読み込み、不明な保存方式の拒否
- キーチェーン: パスワード入力なしでの鍵の生成・署名・検証、`auto` のフォールバック、`--password-file` 指定時の保存方式、エントリ欠落・読み込み失敗、両方向の移行と DID・委任の保持、`--force` で旧エントリが残ること
- `key export` → `key import` の往復(DID が保たれる)
- テストは `t.TempDir()` と `TC_SIGN_HOME` / `--keystore` を使い、利用者の実際の設定ディレクトリに触れない。キーチェーンは `keyring.MockInit()` / `keyring.MockInitWithError()` を使い、実際の OS キーチェーンには触れない。scrypt はテストでは時間がかかるので、テスト用に work factor を下げる仕組み(パッケージ変数)を用意してよい
