# mistsign

Go製のファイル電子署名CLIです。ファイルのSHA-256とサイズをEd25519で署名し、分離署名を `.tcsig` に保存します。鍵はmistl / mistseedと同じ `did:key` を使います。mistlのルートDIDからGrant(用途と期限を決めた許可証)を受け取ると、mistlのDIDの代わりに署名できます。

## MISTL との役割分担

| | MISTL (`mistl`) | mistsign |
| --- | --- | --- |
| 受け持つこと | 本人の DID(ルート)の保管、Grant の発行(`mistl key link-mistsign`)と失効文書の発行(`mistl key revoke`)、鍵の書き出し・取り込み | ファイル署名・検証、時刻証明、失効の適用(と mistsign の鍵を root にした失効文書の発行)、署名者の一覧、合意(依頼・同意・まとめ・検証) |
| 署名 | `mistl sign` / `mistl verify` は PATH 上の `mistsign sign` / `mistsign verify` を同じ引数で実行するだけ(mistl 自身は署名しない) | 署名に関する機能はここに置く |

署名に関する機能は mistsign に集め、MISTL には重ねて作りません。MISTL の DID で署名するときは、MISTL のルート DID から mistsign の鍵に Grant を発行して紐づけます([MISTL と使う](#mistl-と使う))。許可した鍵を失効させる文書は、ルート鍵を持つ mistl が `mistl key revoke` で同じ形式で発行し、mistsign はそれを検証に使います。ルート鍵を mistl の外に書き出す必要はありません([MISTL のルート DID で失効させる](#mistl-のルート-did-で失効させる))。

`mistl sign` / `mistl verify` / `mistl key link-mistsign` は mistl の開発版(develop)にあり、公開済みの mistl 0.4.0-beta.1 にはありません。0.4.0-beta.1 が発行する委任は用途の指定がない旧形式で、mistsign では使えません。MISTL の DID で署名するには、Grant を発行できる開発版の mistl が必要です。mistl の開発途中には mistl 自身が `.tcsig` に署名する版(0b8bc35)もあり、その出力と mistsign の署名を互いに検証できることを確かめたデータが [testdata/mistl-interop](testdata/mistl-interop) にあります。

## 名前

旧名は tc-sign です。CLI の名前は `mistsign` に統一しました。

同じ名前の Web アプリ向け TypeScript ライブラリ [tik-choco-lab/mistsign](https://github.com/tik-choco-lab/mistsign)(npm `@tik-choco/mistsign`)とは別の実装です。このリポジトリは CLI と検証ページ(Go)で、ライブラリは Web アプリに組み込む署名・検証・合意の部品です。両者は `.tcsig` v1 と合意仕様(`docs/AGREEMENT.md`)の同じ形式を読み書きします。別実装との互換確認用に [共通テストベクタ](testdata/vectors/README.md) を用意しています。

名前の変更では、次のものを互換のため変えていません。

- 署名ファイルの形式(`type` の `tc-sign:signature`・`tc-sign:revocation` など)と拡張子 `.tcsig`。tc-sign で作った署名はそのまま検証でき、mistsign で作った署名も tc-sign で検証できます。
- 鍵ストアの既定の場所(OSのユーザー設定ディレクトリ内の `tc-sign`)とキーチェーンのサービス名(`tc-sign`)。tc-sign で作った鍵をそのまま使えます。
- 環境変数 `TC_SIGN_HOME`・`TC_SIGN_TSA`・`TC_SIGN_TSA_ROOTS`。引き続き使えますが、`MISTSIGN_HOME`・`MISTSIGN_TSA`・`MISTSIGN_TSA_ROOTS` が設定されていればそちらを優先します。
- リポジトリ・Goモジュールのパス(`github.com/tik-choco/tc-sign`)と検証ページのURL。

## ビルド

Go 1.26以上を使用します。初回は依存ライブラリのダウンロードにインターネット接続が必要です。

```powershell
go build -o mistsign.exe ./cmd/mistsign
.\mistsign.exe --help
```

Linux / macOS

```sh
go build -o mistsign ./cmd/mistsign
./mistsign --help
```

## インストール

Go 1.26以上を使用します。Goが入っていない場合は [go.dev/dl](https://go.dev/dl/) から入手してください。リポジトリを取得せずにインストールするには、次のコマンドを実行します。

```sh
go install github.com/tik-choco/tc-sign/cmd/mistsign@latest
```

ソースからインストールする場合は、リポジトリのルートディレクトリで実行します。`just install` でも同じ操作ができます。

```sh
go install ./cmd/mistsign
```

インストール先は `go env GOBIN` で確認できます。GOBINが空の場合は、GOPATH（`go env GOPATH`）の最初のディレクトリの `bin` が使われます。このディレクトリをPATHに登録すると、どのディレクトリからでも `mistsign` を実行できます。以下は現在のPowerShellでPATHに追加する例です。

```powershell
$goBin = go env GOBIN
if (-not $goBin) {
    $goBin = Join-Path ((go env GOPATH) -split [IO.Path]::PathSeparator)[0] "bin"
}
$env:Path = "$goBin;$env:Path"
mistsign --help
```

次回以降も有効にするには、OSの環境変数の設定でインストール先をPATHに追加してください。

## MISTL と使う

MISTL を導入済みなら、次の手順でインストールから DID の紐づけ・署名・検証までを行えます(PowerShell の例。Grant を発行できる開発版の mistl が必要です。`mistl key link-mistsign` は mistl のデーモンを使い、動いていなければ起動します)。

```powershell
# 1. インストール
go install github.com/tik-choco/tc-sign/cmd/mistsign@latest

# 2. mistsign の鍵を作り、MISTL のルート DID からファイル署名用の Grant を受け取る
mistsign key generate
mistl key link-mistsign
mistsign key show            # 「Grant (file-sign)」に MISTL の DID と有効期限が表示される

# 3. 署名する(Grant を添付し、MISTL の DID の署名として扱われる)
mistsign .\report.pdf

# 4. 検証する。--expect には MISTL の DID(mistl key did の did)を指定する
mistsign verify --expect did:key:z6Mk... .\report.pdf.tcsig
mistl verify --expect did:key:z6Mk... .\report.pdf.tcsig   # mistl の開発版では mistsign verify を呼び出す
```

Grant の期限は既定で 7 日、最長 14 日です。残り 24 時間を切ると署名時に注意を表示し、期限が切れると署名を止めます。`mistl key link-mistsign` をもう一度実行すると更新されます。

ファイル署名用の Grant では、合意への同意(`mistsign accept`)はできません。合意に使うときは `mistl key link-mistsign --agreement` で合意用の Grant(24 時間)も受け取ります。詳しくは [mistlとの紐づけ手順](#mistlとの紐づけ手順) を参照してください。

## 使い方

以下はPowerShellの例です。

```powershell
# 署名鍵を作成
mistsign key generate
mistsign key show

# 署名を作成 → report.pdf.tcsig
mistsign .\report.pdf
mistsign sign -o .\review.tcsig --comment "レビュー済み" .\report.pdf

# 署名を検証
mistsign .\report.pdf.tcsig
mistsign verify .\report.pdf.tcsig
mistsign verify --sig .\review.tcsig --json .\report.pdf

# 署名ファイルの中身を表示(対象ファイルは読まない)
mistsign inspect .\report.pdf.tcsig

# 署名を依頼 → report.pdf.msagreement
mistsign request --to did:key:z6Mk... .\report.pdf

# 自分の DID を表示
mistsign identity

mistsign version
mistsign --help
```

通常ファイルは署名します。末尾が `.tcsig` のファイルは大文字小文字を区別せず検証し、壊れた署名も検証エラーにします。拡張子を変えた署名は、1 MiB以内のJSONにある `type` で検出し、自動検証では署名時のファイル名を使って同じディレクトリを探します。別の場所にある対象は `mistsign verify --sig 署名ファイル 対象ファイル` で指定します。実行する操作は標準エラーに表示します。

オプションは入力パスより前に指定します。`-` で始まる入力名には `--` を付けます。`sign`、`verify`、`inspect`、`request`、`accept`、`reject`、`withdraw`、`bundle`、`identity`、`timestamp`、`key`、`help`、`version` という名前の入力は `.\sign` のようにパスで指定します。既存の出力先は上書きしません。

鍵ストアは `--keystore ディレクトリ`、環境変数 `MISTSIGN_HOME`(未設定なら旧名の `TC_SIGN_HOME`)、OSのユーザー設定ディレクトリ内の `tc-sign`(旧名のまま)の順に選びます。例えば `mistsign key show --keystore .\keys` で別の鍵を表示できます。

### 署名ファイルの表示

`mistsign inspect 署名ファイル` は、対象ファイルを読まずに署名ファイルの中身(署名者のDID、Grantの発行者・用途・期間、署名日時、コメント、対象ファイルの名前・大きさ・SHA-256)を表示します。署名ファイルの形式と電子署名が署名ファイルの内容と一致するかも確かめ、壊れていれば終了コード2になります。対象ファイルとの一致、時刻証明、失効、署名者の本人確認は確かめないので、署名が有効かどうかは `mistsign verify` で確かめてください。`--json` で機械可読の形で出力します。

端末に表示するとき、コメント、合意の条件、ファイル名などに含まれる制御文字や文字の並び順を変える文字は `<U+001B>` のように置き換えます。改行の後の行には `  | ` を付け、mistsign 自身の表示と区別します。変わるのは表示だけで、署名の対象、検証の結果、`--json` の出力、実際のファイル名は変わりません。

### 署名の依頼

`mistsign request --to 相手のDID 入力` は、相手に署名(同意)を依頼するファイル `<入力>.msagreement` を作ります。形式は [mistsign](https://github.com/tik-choco-lab/mistsign) の合意仕様(`docs/AGREEMENT.md`、Draft 0.2)の提案 `mistsign:agreement` v1 です。自分の鍵は読みますが、パスワードは不要です(提案は署名しません)。作成後、標準出力に合意 ID(`sha256:` + 正規化した提案の SHA-256)を表示します。

- 当事者は自分(`requester`)と `--to` で指定した相手(`signer`。`--to` を繰り返すと複数人)です。成立条件は `signer` 全員の同意です。
- 条件は既定で対象ファイルそのものです。`--terms 文` を指定すると、その文を条件にします。
- 用途は既定で `mistsign:contract` です。`--purpose com.example:approval` のように変えられます。
- `--ttl 14d` で回答の期限を付けられます(1〜365日)。省略すると期限なしです。
- 対象ファイルのメディアタイプは拡張子から推定します(不明なら `application/octet-stream`)。`--media-type` で指定できます。

依頼を相手に届ける方法(`mistsign:agreement-request`)は未定です。今は提案ファイルと対象ファイルを相手に渡してください。

### 依頼への回答

依頼を受け取った人は、提案ファイルを指定して同意・拒否・取り下げの意思表示(`mistsign:agreement-decision`)に署名します。

```powershell
mistsign accept .\report.pdf.msagreement          # 同意 → report.pdf.msdecision
mistsign reject .\report.pdf.msagreement          # 拒否
mistsign withdraw .\report.pdf.msagreement        # 同意の取り下げ
mistsign accept --comment "確認しました" .\report.pdf.msagreement
```

- 署名する前に、依頼の内容(合意 ID、用途、対象、条件、当事者、期限)を標準エラーに表示します。
- 提案ファイルと同じ場所に対象ファイルがあれば、依頼に記録された大きさとSHA-256と一致するかを確かめ、違えば署名しません。
- 自分のDIDが当事者ならそのまま署名します。そうでなく、`key link` した合意用の Grant の発行者が当事者なら、Grant を添付して発行者の代わりに署名します(`--no-delegation` で使わない)。このときは、発行者の状態記録(使っている端末と失効を本人が署名した一覧)を `--state ファイル` で渡します。署名時刻の前 24 時間以内の記録に、自分の鍵が載っている必要があります。
- 期限を過ぎた依頼には回答できません。既存の出力先は上書きしません。

取り下げると、同じ当事者の同意はすべて数えられなくなります。もう一度同意したい場合は、新しい依頼を作ってください。

### 合意の検証とまとめ

```powershell
# 提案と回答から検証する
mistsign verify --decision .\bob.msdecision --decision .\carol.msdecision .\report.pdf.msagreement

# 提案と回答を 1 つの束にまとめる → report.pdf.msbundle
mistsign bundle .\report.pdf.msagreement .\bob.msdecision .\carol.msdecision

# 束を検証する(mistsign .\report.pdf.msbundle でも同じ)
mistsign verify .\report.pdf.msbundle
mistsign verify --json .\report.pdf.msbundle
```

- 結果は「成立」「回答待ち」「拒否・取り下げにより不成立」「期限切れ」「無効」のいずれかです。成立なら終了コード0、それ以外は2(検証を完了できなかった場合は1)です。
- 束や提案ファイルと同じ場所にある対象ファイルを照合します。`--require-content` で、全対象の照合を必須にできます。
- `--signers` で署名者の一覧と照合します。合意の意思表示に使うには、行に `types="mistsign:agreement-decision"` が必要です(`types` を省略した行は従来の署名ファイルだけに使います)。
- `--direct-only` で、Grant を使った意思表示を数えず、当事者本人の鍵の署名だけを認めます。本人の鍵による署名を必須にしたい合意で指定してください。
- Grant を使った意思表示の検証には、発行者の状態記録も必要です。`mistsign bundle --state ファイル` で束に入れておくか、検証時に `--state` で渡します。なければ同意として数えません。
- 用途の指定がない旧形式の委任による意思表示は、以前の版で成立していた合意でも数えません。これを変える設定はありません。
- `--revocations`、`--tsa-roots`、`--require-timestamp`、`--expect 合意ID` も使えます。ネットワークには接続しません。
- `bundle` に束を複数指定すると、和集合にまとめます(`-o` が必要)。`--revocations` で失効文書を添付できます。
- 判定は TypeScript 版 `@tik-choco/mistsign/agreement` と同じです(共通テストベクタ194件で確かめています)。

### 鍵の保存方式

`key generate` と `key import` は `--storage auto|keychain|password` で保存方式を選べます。`key show` で現在の保存方式を確認できます（`--json` では `storage` が `keychain` または `password` になります）。

- `auto`（既定）: `--password-file` の指定があればパスワード方式、なければOSのキーチェーンに保存します。キーチェーンが使えない場合は標準エラーに案内を表示し、パスワード方式に切り替えます。
- `keychain`: Windowsの資格情報マネージャー、macOSのキーチェーン、LinuxのSecret Serviceを使います。利用できなければエラーになります。署名、Grantの発行、鍵の書き出しで鍵ストア用パスワードは不要です。
- `password`: 従来どおりageで暗号化して保存します。対話で新しいパスワードを設定するときは2回入力します。以前作成した鍵もこの方式として読み込みます。

既存の鍵はDIDとGrantを変えずに保存方式を移行できます。

```powershell
# 既存のパスワードを入力してキーチェーンに移行
mistsign key storage keychain
# 新しいパスワードを2回入力してパスワード方式に戻す
mistsign key storage password
```

移行時も `--password-file` を指定できます（キーチェーンへ移すときは既存のパスワード、パスワード方式へ移すときは新しいパスワード）。既に指定した方式なら何も変更しません。パスワード方式に戻した後はキーチェーンから鍵を削除します。

キーチェーンの鍵はOSのログインで保護されます。ルート鍵ではなく期限付きのGrantを受け取ったleaf鍵を使うと、できることをファイル署名に、期間をGrantの有効期限までに限定できます。ただし時刻証明がない場合、署名日時は自己申告なので、実際の署名時刻が期限内である証明にはなりません。CIなどの自動実行ではパスワード方式を使ってください。

既存の鍵を置き換える場合は `--force` を指定すると、古い `identity.json` とリンク済みのGrantをそれぞれ `.bak-<UTC時刻>` に退避します。新しい鍵では旧Grantを引き継ぎません。キーチェーンにある旧鍵は退避ファイルから参照できるように残します。キーチェーン方式の鍵はOSのユーザーと鍵ストアの絶対パスに結び付くので、ディレクトリを移動したり別の端末へ移す場合は、事前にパスワード方式へ移行するか `key export` で鍵を取り出してください。

### 自動実行

CIなどで対話端末がない場合は、鍵の作成・取り込みに `--storage password`（または `--password-file` を指定した `auto`）を使います。パスワード方式では `--password-file` でパスワードファイルを指定します。ファイルは最大4096バイトです。末尾の改行1個（LF / CRLF）を除去し、ほかの空白はそのまま使います。BOMなしUTF-8で作成し、読み取り権限を制限してください。

```powershell
mistsign key generate --storage password --password-file C:\path\to\password.txt
mistsign sign --password-file C:\path\to\password.txt .\report.pdf
mistsign verify --json .\report.pdf
```

## 署名者の一覧

検証する人が「この DID は誰か」を管理する UTF-8 のテキストファイルです。`verify --signers ファイル` で渡すと、一覧の上から順に調べ、最初に条件が合う行の名前を表示します。自動判定の検証でも `--signers` と `--name` を使えます。

```text
# 名前 [オプション] DID
山田デザイン事務所 did:key:z6MkAAAA…
"株式会社サンプル 経理" root,valid-after=2026-01-01 did:key:z6MkBBBB…
sample-agent valid-before=2026-12-31T00:00:00Z,types="tc-sign:signature" did:key:z6MkCCCC…
```

例の DID は省略表記なので、確認した相手の Ed25519 `did:key` 全体に置き換えてください。1 行に 1 件を記載し、最大 1 MiB、10000 件まで使えます。空行と、先頭の空白を除いて `#` で始まる行は無視します。

フィールドは空白区切りで、名前、任意のオプション、DID の順に書きます。名前は制御文字を含まない 1〜200 文字です。空白を含む名前は `"` で囲み、名前の中の引用符とバックスラッシュは `\"` と `\\` で表します。オプションはカンマ区切りで、値にカンマや空白を含めるときは `"` で囲みます。

- `root` がある行は、その DID 自身の署名に加えて、その DID が発行した有効な Grant を持つ leaf の署名も同じ名前で認めます。許可したエージェントの署名も、root の DID を 1 行登録すれば確認できます。`root` がない行は、署名した鍵(`fromId`)の DID と一致するときに使います。
- `valid-after` と `valid-before` は、その行を使える期間を指定します。日付 `YYYY-MM-DD` は UTC の 0 時として扱い、RFC 3339 の日時も使えます。両端の時刻を含みます。判定には確認済みの時刻証明の時刻を使い、時刻証明がないか未確認の場合は自己申告の `signedAt` を使って、その旨を表示します。
- `types="種類,…"` は、その行で認める署名ファイルの `type` を指定します。省略時は `tc-sign:signature` だけを認めます。現在の `verify` が扱う署名ファイルも `tc-sign:signature` です。

```powershell
mistsign verify --signers .\allowed-signers .\report.pdf.tcsig
mistsign verify --signers .\allowed-signers --name "株式会社サンプル 経理" .\report.pdf.tcsig
mistsign --signers .\allowed-signers --json .\report.pdf.tcsig
```

`--name` を付けると、その名前の行だけを照合します。`--name` には `--signers` が必要です。`--expect DID` と併用すると、一覧と期待 DID の両方を満たす必要があります。一覧を渡しても合う行がなければ検証失敗(終了コード `2`)になり、不正な書式やオプションはエラー(終了コード `1`)になります。

一覧で確認できた場合は `署名者: <名前> (<DID>) ― 署名者の一覧で確認しました` と表示します。`--json` では名前が `signer.name` に入り、`identity` に確認の有無(`checked`)と確認方法(`by` の `signers` / `expect`)を出力します。

一覧も `--expect` もない検証では、次の注意を表示し、`identity.checked` は `false` になります。

```text
注意: 署名とファイルは一致していますが、署名者が誰かは確認していません(--signers か --expect で確認できます)
```

この注意は、署名とファイルの一致が確認できても、署名者の本人確認は行っていないことを表します。一覧は検証する人自身の信頼の設定なので、相手の DID を確認して登録します。

### 本人の鍵の署名だけを認める

本人(root)がファイル署名用の Grant を渡した鍵の署名は、既定では本人の署名として扱います。重要なファイルで本人の鍵による署名を必須にしたいときは `--direct-only` を付けます。この指定があると、Grant や旧形式の委任が付いた署名は、有効でも無効でも検証失敗(終了コード `2`)になります。

```powershell
mistsign verify --direct-only --expect did:key:z6Mk... .\report.pdf.tcsig
```

mistsign の鍵を mistl のルート DID に紐づけて作った署名も Grant を使った署名なので、`--direct-only` では認めません。

### 使えない Grant と旧形式の委任

ほかの用途(チャットなど)の Grant や期限切れの Grant が付いた署名は、検証失敗(終了コード `2`)になります。署名した鍵の名義の署名としても扱いません。

用途の指定がない旧形式の委任が付いた署名も、既定では検証失敗です。以前の版で署名したファイルを確かめるときだけ、`--allow-legacy-delegation` を付けます。結果には旧形式であることが表示されます。旧形式の委任では、ファイル署名のために渡された鍵かどうかを確かめられません。

```powershell
mistsign verify --allow-legacy-delegation --expect did:key:z6Mk... .\old-report.pdf.tcsig
```

### 最新の失効を状態記録で確かめる

Grant の発行者から状態記録を受け取っていれば、`--state` で渡すと、端末や Grant が失効していないかも確かめます。渡さないとき、または記録が 24 時間より古いときは「最新の失効は確認していません」と注意を表示します。`--require-state` を付けると、24 時間以内の状態記録がない Grant 付きの署名は検証失敗になります。

```powershell
mistsign verify --state .\state.json --require-state --expect did:key:z6Mk... .\report.pdf.tcsig
```

使える相手を限った Grant の署名は、`--verifier` に自分の DID を指定し、その相手に含まれているときだけ認めます。

## 時刻証明

漏れた鍵で `signedAt` を過去に偽る攻撃を防ぐため、RFC 3161 タイムスタンプ局(TSA)による時刻証明を、署名ファイル `.tcsig` とは別のファイル `.tst` (既定 `<署名ファイル>.tst`)として取得・検証できます。

### 時刻証明の取得

`sign --timestamp` で署名と同時に時刻証明を取得し、`<出力>.tcsig` と `<出力>.tcsig.tst` を両方書き出します。既存の署名ファイルに対して後から `mistsign timestamp` で取得することもできます。証明される時刻は TSA に要求した時点になるため、署名直後に取得してください。

TSA の URL は `--tsa URL` または環境変数 `MISTSIGN_TSA` で指定します(`--tsa` を優先)。**既定の TSA は組み込んでいません**。どちらも指定されていない場合は接続せずエラーになります。

```powershell
# 設定例(公開 TSA の可用性や利用条件は保証されません)
$env:MISTSIGN_TSA = "https://freetsa.org/tsr"
# または $env:MISTSIGN_TSA = "http://timestamp.digicert.com"

# 署名と同時に時刻証明を取得 → report.pdf.tcsig と report.pdf.tcsig.tst
mistsign sign --timestamp .\report.pdf

# 既存の署名ファイルに後から時刻証明を取得 → report.pdf.tcsig.tst
mistsign timestamp .\report.pdf.tcsig
```

**TSA に送るのは署名ファイル全体を安定文字列化した対象ハッシュ(SHA-256)だけで、対象ファイルの内容・ファイル名・コメントは送りません。** 取得や応答の確認に失敗した場合は何も書き出さず終了コード `1` で終了します。`--timestamp` なしの署名や `verify` はネットワークに接続しません。

### 時刻証明の検証

検証時に信頼する TSA のルート証明書(PEM)を `--tsa-roots ファイル` または環境変数 `MISTSIGN_TSA_ROOTS` で指定します(OS のパス区切り文字 `;` / `:` で複数指定可、`--tsa-roots` が優先)。`MISTSIGN_TSA_ROOTS` を一度設定しておけば、以後の検証では `.tst` があるときに常に時刻証明が確認されます。

```powershell
$env:MISTSIGN_TSA_ROOTS = "C:\path\to\tsa-root.pem"

# 同じ場所の report.pdf.tcsig.tst を自動で読み込み検証
mistsign verify .\report.pdf.tcsig

# 確認済みの時刻証明を必須にする(なければ終了コード 2)
mistsign verify --require-timestamp .\report.pdf.tcsig

# 別の場所にある .tst を指定
mistsign verify --timestamp-file .\custom.tst --tsa-roots .\tsa-root.pem .\report.pdf
```

検証結果では時刻証明の状態を次の 3 つに区別し、人向けの表示と `--json` (`time.timestamp.status`) の両方に出力します。

- `verified` (確認済み): 信頼するルート証明書で検証でき、時刻証明の発行時刻(`genTime`)を判定時刻に使います。
- `unverified` (未確認): `.tst` はあるがルート証明書が指定されていない状態です。トークンの中身は解析せず、`signedAt`(自己申告)で判定します。
- `none` (なし): `.tst` がない状態です。`signedAt`(自己申告)で判定します。

**信頼するルート証明書を渡さなければ、署名日時の偽装は防げません。** また、検証はオフラインで行うため、TSA 証明書の失効(CRL / OCSP)は確認しません。

### OpenSSL での確認

`mistsign timestamp --digest` で対象ハッシュを表示し(ネットワークには接続しません)、`openssl ts -verify` で独立して検証できます。

```powershell
$digest = mistsign timestamp --digest .\report.pdf.tcsig
openssl ts -verify -digest $digest -in .\report.pdf.tcsig.tst -token_in -CAfile .\tsa-root.pem
```

## 失効

Grant を渡した leaf 鍵が漏れたときは、root の鍵ストアで失効文書を発行します。`--at` には RFC 3339 の失効開始時刻を指定します。省略すると現在時刻になります。`--from` には同じ root が発行した文書を指定でき、既存の失効を引き継ぎます。同じ leaf がすでに載っている場合は早い失効時刻が残ります。

```powershell
mistsign key revoke --keystore root-store --leaf $leaf --at 2026-11-30T12:00:00Z --reason "鍵の漏えい" -o revocations.json
mistsign verify --revocations revocations.json --tsa-roots tsa-root.pem report.pdf
```

失効文書の root と署名に記載されたGrant の発行者 が一致し、署名した leaf が文書に載っていれば失効を適用します。確認済みの時刻証明で失効時刻より前に存在したと示せる署名だけが有効です。Grant なしで署名された失効済みの鍵には注意を表示し、失効の申告自体では署名の有効・無効は変わりません。

失効の開始時刻は root の自己申告で、過去の日時も指定できます。root が後から失効を発行し、自分に不利な署名を無効にすることもできます。どの失効文書を適用するかは検証する人が選び、`--revocations` は複数回指定できます。

### 失効文書の配布・取得・適用

mistsign は失効文書を自動で取りに行かず、ネットワークにも接続しません。次の分担で扱います。

| 段階 | 誰が | どうするか |
| --- | --- | --- |
| 発行 | Grant の発行者(root) | root の鍵を持つ側が発行します。mistsign の鍵が root なら `mistsign key revoke`、MISTL のルート DID なら `mistl key revoke` です。どちらも同じ `tc-sign:revocation` v1 を出力します。 |
| 配布 | Grant の発行者(root) | 最新の失効文書を、署名ファイルを渡す相手が見られる場所に置きます(自分のサイト、署名ファイルと同じ配布先、メールなど)。失効文書は追加だけで、新しい文書は以前の項目をすべて含むので、最新の 1 つを配れば足ります。合意の束には `mistsign bundle --revocations` で添付できます。 |
| 取得 | 検証する人 | 信頼する root の最新の失効文書を、上の配布先から自分で取得します。古い文書を渡されても失効が消えることはありません。 |
| 適用 | 検証する人 | `mistsign verify --revocations ファイル`(`mistl verify` も同じ)で渡します。文書の署名と、文書の root が署名の Grant の発行者 と一致することを確かめてから適用します。 |

失効文書は Grant の期限を待たずに leaf を止めるためのもので、Grant の期限(既定 7 日、最長 14 日)はこれと別に効きます。

### MISTL のルート DID で失効させる

MISTL のルート DID の鍵は mistl にあります。失効文書は mistl のデーモンがその鍵で署名して作るので、ルート鍵を書き出したり mistsign に渡したりする必要はありません。`mistl key revoke` は mistl の開発版(develop)にあり、公開済みの 0.4.0-beta.1 にはありません。`mistl key link-mistsign` → `mistl sign` → `mistl key revoke` → `mistsign verify --revocations` / `mistl verify --revocations` が無効(終了コード 2)になることを旧形式の委任で確かめたデータは [testdata/mistl-interop](testdata/mistl-interop) にあります。

```sh
mistl key revoke --leaf "$(mistsign key did)" --reason "鍵の漏えい" -o revocations.json
mistsign verify --expect did:key:z6Mk...(MISTL の DID) --revocations revocations.json report.pdf.tcsig
```

mistl は発行した失効を覚えていて、次の `mistl key revoke` の出力には以前の項目も含めます。別の端末で作った失効文書は `--from` で引き継げます。`mistl key delegations` で、発行した Grant と失効の状態を確認できます。

失効した leaf の代わりに、`mistsign key generate --force` で新しい鍵を作り、もう一度紐づけてください。

## mistlとの紐づけ手順

### mistlのルートDIDからGrantを受け取る

```powershell
mistsign key generate
mistl key link-mistsign
mistsign key show
mistsign sign .\report.pdf
mistsign verify --expect <ルートDID> .\report.pdf.tcsig
```

`<ルートDID>` は実際のDID(`mistl key did` が表示する `did`)に置き換えます。`--expect` には、有効なGrantの発行者(root)か署名鍵(leaf)を指定できます。残り24時間未満になると、署名時に注意を表示します。更新するには `mistl key link-mistsign` をもう一度実行します。Grantの添付を省くには `sign --no-delegation`、リンクを解除するには `key unlink` を使います。

Grantをファイルや標準入力で受け取ったときは `mistsign key link ファイル|-` でリンクします。用途が `file-sign` か `agreement` のGrantだけを受け付けます。

以前の版でリンクした旧形式の委任は使えません。残っていると署名が止まるので、`mistl key link-mistsign` でGrantをリンクし直してください。

### mistsignの鍵をルートにしてGrantを発行する

```powershell
mistsign key delegate --leaf <署名を任せる鍵のDID> --ttl 7d
```

ファイル署名用のGrantを標準出力に書き出します。`--ttl` は既定で7日、最長14日です。日数の整数か `s`、`m`、`h`、`d` を付けた整数を使います。合意用のGrantはmistlだけが発行できます。

### 鍵の取り込みと書き出し

```powershell
# mistl側で MISTL_KEY_PASSPHRASE を設定して実行
mistl key export --out .\mistl-key.json
mistsign key import .\mistl-key.json
mistsign key export -o .\mistl-backup.json
mistl key import .\mistl-backup.json
```

取り込める形式は、mistseedのDidIdentity JSON、`mistl key export` の暗号化JSON、mistlの `key.pkcs8.b64` です。書き出しはトップレベルに `cipherText` を持つ EncryptedPayload です。取り込みは互換用の `{did, envelope}` も受け付け、外側の DID を照合します。入力はファイル・標準入力とも64 KiBまでです。`key import -` は標準入力から読み込みます。`key export` は `-o` を省略すると標準出力に書き出します。暗号化された鍵の取り込み・書き出しには、鍵ストア用とは別のパスフレーズを指定できます。書き出し用は8文字以上必要です。自動実行では `--import-passphrase-file` と `--export-passphrase-file` を使います。mistl側は同じ転送用パスフレーズを `MISTL_KEY_PASSPHRASE` に設定します。mistlから取り込むときはmistlの書き出し用とmistsignの取り込み用、mistlへ渡すときはmistsignの書き出し用とmistlの取り込み用を一致させてください。

## 形式と動作

- `.tcsig` はJSONです。`signature` を除く全フィールドを安定文字列化し、Ed25519で署名します。Grantの削除や差し替えでも署名は無効になります。
- 対象の内容を先頭から読み、ファイルサイズとSHA-256を検証します。ファイル名の差異は注意として表示します。対象には通常ファイルを指定してください。
- 帰属先は、Grantがなければ署名鍵、有効なGrantがあれば発行者(root)です。使えないGrantが付いた署名は無効です。有効期間の判定には、時刻証明が確認できた場合は時刻証明の発行時刻(`genTime`)、時刻証明がないか未確認の場合は署名に含まれる `signedAt` を使います。時刻証明がない場合の `signedAt` は署名者の自己申告であり、Grantの期限内に実際に署名したことを証明するものではありません。また、`signedAt` が検証時の現在時刻より5分を超えて未来の署名は無効になります。
- 鍵ストアは `identity.json` に公開DID・作成日時と保存方式を記録し、リンク時は `grant-file-sign.json`・`grant-agreement.json` に公開のGrantを保存します。キーチェーン方式では秘密鍵はキーチェーンだけに置き、パスワード方式では `identity.json` にageのASCII armorで暗号化した鍵を保存します。`key show` はパスワードなしで作成日時と保存方式を表示します。暗号化のscryptコストはageの既定値で、復号時のwork factorは20を上限にします。mistl形式の書き出しはPBKDF2-SHA256とAES-256-GCMを使います。
- 終了コードは成功が `0`、使い方や入出力などのエラーが `1`、署名・ファイル内容・期待DIDの不一致、署名者の一覧に合う行がない場合、未来の署名日時、時刻証明の検証失敗や欠落(`--require-timestamp`)などによる検証失敗が `2` です。

## 検証ページ

何もインストールせずにブラウザだけで `.tcsig` を検証できる静的ページを用意しています。Go の検証コード(`sign.Verify`)をそのまま WebAssembly(`mistsign.wasm`)にビルドしてブラウザ内の Web Worker で動かします。公開先は [GitHub Pages の検証ページ](https://tik-choco.github.io/tc-sign/) です。

### 使い方

1. 検証ページを開き、受け取ったファイルと署名ファイル(`.tcsig`)をドラッグするか「ファイルを選ぶ」ボタンから選びます(まとめて選ぶことも、1 つずつ追加することもできます)。
2. 署名した本人を確かめるため、相手からメールや契約書など別の経路で知らされた DID を「相手から知らされた DID」の欄に貼り付けます。
3. 「検証する」を押すと、ページのいちばん上に総合結果が表示されます。時刻証明(`.tst`)・ルート証明書・失効文書・署名者の一覧は「詳しい設定」から渡せます。

総合結果の 3 つの意味(入力の誤りなどで確認を始められない場合は `? 確認を始められませんでした` を表示します):

- **✔ 確認済み**: 署名が正しく、対象ファイルは変更されておらず、署名者が「相手から知らされた DID」または署名者の一覧と一致しました。
- **⚠ 署名者が未確認**: ファイルは署名が付けられたときから変更されていませんが、照合欄が空で署名者の一覧も指定されていないため、誰が署名したかはまだ確認していません。
- **✖ 無効**: 署名・ファイル内容・照合欄・署名者の一覧・失効・時刻証明のいずれかが合いませんでした(CLI の終了コード `2` と同じ判定です)。

### ファイルを外部に送信しない仕組みとオフライン検証

- 選んだファイルは外部に送信しません。HTML の `<meta http-equiv="Content-Security-Policy">` で読み込みと接続の許可先を `https://tik-choco.github.io/tc-sign/` の下に絞ります。検証用の Worker は `blob:` URL から起動してページの CSP を引き継ぎます。
- ページ本体と Worker の両方から外部への接続(`fetch`・`XMLHttpRequest`・WebSocket)が遮断されることは、Chromium(Chrome・Edge)・Firefox・WebKit(Safari)で自動テスト(Playwright)により確かめています。
- 同じオリジンの別パスに対する `fetch` と `XMLHttpRequest` も、ページと Worker の両方で遮断されることを自動テストで確かめています。
- ページの読み込みが終わった後は、インターネットの接続を切ってもそのまま検証できます。

### 手元でのビルドと確認

```sh
go run ./web/build -base http://127.0.0.1:4173/tc-sign/
node web/e2e/serve.mjs
```

ブラウザで `http://127.0.0.1:4173/tc-sign/` を開きます。ポートを変える場合は、サーバーの `PORT` とビルドの `-base` のポートをそろえてください。`-base` を省略した `go run ./web/build` と `just web` は、GitHub Pages 向けにビルドします。出力先は `web/dist/` です。

### 配信ファイルの照合

8 ファイルの SHA-256 は [配信中の web-SHA256SUMS](https://tik-choco.github.io/tc-sign/web-SHA256SUMS) で確認できます。まとめて照合するには、`curl` で配信ファイルを取得し、`sha256sum -c` を実行します。

```sh
(
  set -e
  cd "$(mktemp -d)"
  base=https://tik-choco.github.io/tc-sign/
  for file in index.html app.js worker.js style.css mistsign.wasm wasm_exec.js LICENSE THIRD_PARTY_NOTICES web-SHA256SUMS; do
    curl --fail --silent --show-error --remote-name "$base$file"
  done
  sha256sum -c web-SHA256SUMS
)
```

GitHub Actions の成果物 `web-SHA256SUMS` でも同じ方法で照合できます。公開後にブラウザで遮断と検証の動作を確かめる手順は [E2E テストの手順](web/e2e/README.md) にあります。

## 開発時の検証

他言語での互換実装向けに、Go の実装から生成する [共通テストベクタ (JSON)](testdata/vectors/README.md) を用意しています。`just vectors` (または `go run ./tools/vectorgen`) で再生成でき、`go test ./...` にはベクタの一致・再実行のテストも含まれます。

テストは一時ディレクトリに鍵ストアとファイルを作成し、キーチェーンはモックを使います。手動で鍵や署名を試す場合も `MISTSIGN_HOME` を一時ディレクトリに設定してください。実際のキーチェーンにエントリを作成したくない場合は、パスワード方式を指定してください。

```sh
go build ./...
go vet ./...
go test ./...
gofmt -l .
```

`just check` でも整形の確認、静的解析、テスト、ビルドを実行できます。`just fuzz` は、時刻証明のトークン・署名者の一覧・失効文書の解析のファジングを各30秒実行します(`just fuzz 5m` のように時間を指定できます)。GitHub Actions では、push と pull request のたびに同じ検査を Windows / macOS / Linux で実行します。mistlの互換ベクタ、鍵の取り込みと書き出し、ファイル署名、Grantの用途と期限の検証、改ざん、操作の自動判定、出力先と既存鍵の保護、キーチェーンへの保存と保存方式の移行、RFC 3161 時刻証明の取得・検証、署名者の一覧による照合をテストします。

## ライセンス

[Mozilla Public License 2.0](LICENSE)(mistl / mistseed と同じ)です。

依存ライブラリ(age、go-keyring、golang.org/x の各パッケージなど)は BSD / MIT のライセンスで、mistsign のライセンスと両立します。ビルド済みのバイナリと検証ページに含まれるソフトウェアの著作権表示とライセンス文は [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) にまとめています。
