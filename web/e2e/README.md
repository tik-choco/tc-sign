# 検証ページの E2E テスト(Playwright)

検証ページ(`web/dist/`)をローカルの静的サーバー(`127.0.0.1`)で配信し、Chromium・Firefox・WebKit・WebKit(iPhone 15)で動作と CSP による外部接続遮断を確かめます。テスト自体はネットワークに接続しません。

## 実行手順

リポジトリのルートディレクトリで順に実行します。

```sh
# 1. 検証ページと tc-sign.wasm をビルドする
go run ./web/build

# 2. テスト用の入力ファイルを生成する(既定の大きなファイルは 32 MiB)
#    大きいサイズを試す場合は TC_SIGN_E2E_LARGE_MB=256 のように指定します
go run ./web/e2e/fixtures

# 3. E2E テストの依存とブラウザを取得する(ネットワーク接続はこの手順だけ)
cd web/e2e
npm ci
npx playwright install chromium firefox webkit

# 4. テストを実行する(ネットワークに接続しない)
npx playwright test
```

Linux(CI など)でシステムライブラリも合わせて入れる場合は、`npx playwright install --with-deps chromium firefox webkit` を使います。
