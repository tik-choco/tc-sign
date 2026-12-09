set windows-shell := ["powershell.exe", "-NoLogo", "-NoProfile", "-Command"]

# レシピの一覧を表示します。
default:
    just --list

# CLI をビルドします。
build:
    go build ./cmd/mistsign

# テストを実行します。
test:
    go test ./...

# 言語非依存の共通テストベクタを再生成します。
vectors:
    go run ./tools/vectorgen

# Go の静的解析を実行します。
vet:
    go vet ./...

# gofmt で整形されていないファイルがあれば一覧を表示して失敗します。
[unix]
fmt-check:
    @out="$(gofmt -l .)"; if [ -n "$out" ]; then echo "$out"; echo "gofmt で整形されていないファイルがあります" >&2; exit 1; fi

# gofmt で整形されていないファイルがあれば一覧を表示して失敗します。
[windows]
fmt-check:
    @$out = gofmt -l .; if ($out) { $out; exit 1 }

# ファジングを短時間ずつ実行します(既定は各 30 秒)。
fuzz time="30s":
    go test ./internal/timestamp -run '^$' -fuzz '^FuzzVerify$' -fuzztime {{time}}
    go test ./internal/sign -run '^$' -fuzz '^FuzzParseSigners$' -fuzztime {{time}}
    go test ./internal/sign -run '^$' -fuzz '^FuzzParseRevocation$' -fuzztime {{time}}

# 整形の確認、静的解析、テスト、ビルドを順に実行します。
check: fmt-check vet test build

# CLI を Go の bin ディレクトリにインストールします。
install:
    go install ./cmd/mistsign

# 検証ページと mistsign.wasm を web/dist/ にビルドします。
web:
    go run ./web/build
