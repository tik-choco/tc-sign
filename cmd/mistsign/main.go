package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/envvar"
	"github.com/tik-choco/tc-sign/internal/fileio"
	"github.com/tik-choco/tc-sign/internal/grant"
	"github.com/tik-choco/tc-sign/internal/jsoninput"
	"github.com/tik-choco/tc-sign/internal/keystore"
	"github.com/tik-choco/tc-sign/internal/sign"
	"github.com/tik-choco/tc-sign/internal/stablejson"
	"github.com/tik-choco/tc-sign/internal/timestamp"
	"github.com/tik-choco/tc-sign/internal/visible"
)

const version = "0.1.0"

const usage = `mistsign - ファイル電子署名 CLI

使い方:
  mistsign [-o 出力] [--comment 文] [--timestamp] [--tsa URL] [--tsa-roots ファイル] [--password-file ファイル] [--revocations ファイル ...] [--state ファイル ...] [--signers ファイル [--name 名前]] 入力
  mistsign sign [-o 出力] [--comment 文] [--no-delegation] [--timestamp] [--tsa URL] [--tsa-roots ファイル] [--password-file ファイル] 入力
  mistsign verify [--sig 署名ファイル] [--expect DID] [--signers ファイル [--name 名前]] [--timestamp-file ファイル] [--require-timestamp] [--direct-only] [--tsa-roots ファイル] [--revocations ファイル ...] [--state ファイル ...] [--require-state] [--verifier DID] [--allow-legacy-delegation] [--json] 入力
  mistsign inspect [--json] 署名ファイル
  mistsign request --to DID [--to DID ...] [--terms 文] [--purpose 用途] [--ttl 14d] [--media-type 種類] [-o 出力] 入力
  mistsign identity [--json]
  mistsign accept|reject|withdraw [--comment 文] [--no-delegation] [--state ファイル] [--password-file ファイル] [-o 出力] 提案ファイル
  mistsign bundle [--revocations ファイル ...] [--state ファイル ...] [-o 出力] 提案ファイル|束 [意思表示 ...] [束 ...]
  mistsign verify [--decision 意思表示 ...] [--signers ファイル] [--revocations ファイル ...] [--state ファイル ...] [--tsa-roots ファイル] [--expect 合意ID] [--require-timestamp] [--require-content] [--direct-only] [--verifier DID] [--json] 提案ファイル|束
  mistsign timestamp [--tsa URL] [--tsa-roots ファイル] [-o 出力] [--digest] 署名ファイル
  mistsign key generate [--force] [--storage auto|keychain|password] [--password-file ファイル]
  mistsign key show [--json]
  mistsign key did
  mistsign key import [--force] [--storage auto|keychain|password] [--password-file ファイル] [--import-passphrase-file ファイル] 入力|-
  mistsign key export [-o 出力] [--password-file ファイル] [--export-passphrase-file ファイル]
  mistsign key storage keychain|password [--password-file ファイル]
  mistsign key link 入力|-
  mistsign key unlink
  mistsign key delegate --leaf DID [--ttl 7d] [--password-file ファイル]
  mistsign key revoke --leaf DID [--at 時刻] [--reason 文] [--from 既存の失効文書] [-o 出力] [--password-file ファイル] [--keystore ディレクトリ]
  mistsign version
  mistsign help

オプションは入力パスより前に指定します。- で始まる入力名には -- を付けます。
鍵ストアは --keystore ディレクトリ または環境変数 MISTSIGN_HOME で指定できます。
鍵の保存方式は既定で auto です（--password-file 指定時は password、それ以外はキーチェーンを優先）。
時刻証明の TSA URL は --tsa または環境変数 MISTSIGN_TSA、信頼するルート証明書は --tsa-roots または環境変数 MISTSIGN_TSA_ROOTS で指定できます。
旧名 tc-sign の環境変数 (TC_SIGN_HOME、TC_SIGN_TSA、TC_SIGN_TSA_ROOTS) も使えます。MISTSIGN_ で始まる同じ名前の変数があれば、そちらを優先します。
既存の出力先は上書きしません。

MISTL と使う場合:
  mistsign の鍵に、MISTL のルート DID からファイル署名用の Grant(用途と期限を決めた許可証)を渡すと、
  署名は MISTL の DID のものとして検証されます。Grant の期限は最長 14 日なので、切れる前に同じコマンドで更新します。
    mistl key link-mistsign
  用途の指定がない旧形式の委任(公開済みの mistl 0.4.0-beta.1 が発行するもの)は使えません。
  旧形式の委任で過去に署名したファイルは、verify に --allow-legacy-delegation を付けたときだけ確かめられます。
  MISTL のルート DID が許可した鍵を失効させる文書は、ルート鍵を持つ mistl が発行します。
    mistl key revoke --leaf DID -o revocations.json
    mistsign verify --revocations revocations.json 署名ファイル
  時刻証明・失効の適用・署名者の一覧・合意は mistsign だけが扱います。
`

var errInvalidSignature = errors.New("署名が無効です")

// テストでは対話端末を使わずに、鍵ストア用パスワードの入力を確認します。
var readKeyPassword = keystore.ReadPassword

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	err := runCommand(args, stdin, stdout, stderr)
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, errInvalidSignature), errors.Is(err, errAgreementNotFormed):
		return 2
	default:
		fmt.Fprintln(stderr, "エラー:", visible.Text(err.Error()))
		return 1
	}
}

func runCommand(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return errors.New("入力パスかコマンドを指定してください")
	}
	switch args[0] {
	case "help", "-h", "--help":
		_, err := fmt.Fprint(stdout, usage)
		return err
	case "version", "--version":
		_, err := fmt.Fprintln(stdout, "mistsign", version)
		return err
	case "key":
		return runKey(args[1:], stdin, stdout, stderr)
	case "timestamp":
		return runTimestamp(args[1:], stdout, stderr)
	case "identity":
		return runIdentity(args[1:], stdout, stderr)
	case "inspect":
		return runInspect(args[1:], stdout, stderr)
	case "request":
		return runRequest(args[1:], stdout, stderr)
	case "accept", "reject", "withdraw":
		return runDecide(args[0], args[1:], stdin, stdout, stderr)
	case "bundle":
		return runBundle(args[1:], stdout, stderr)
	case "verify":
		if isAgreementInput(args[1:]) {
			return runAgreementVerify(args[1:], stdout, stderr)
		}
		return runFile(args[0], args[1:], stdin, stdout, stderr)
	case "sign":
		return runFile(args[0], args[1:], stdin, stdout, stderr)
	default:
		if isAgreementInput(args) {
			return runAgreementVerify(args, stdout, stderr)
		}
		return runFile("", args, stdin, stdout, stderr)
	}
}

func flags(stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("mistsign", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	return fs
}

func parseOptions(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errors.New("オプションの指定が正しくありません。使い方は mistsign help を参照してください")
	}
	return nil
}

func parseFlags(fs *flag.FlagSet, args []string, count int) error {
	if err := parseOptions(fs, args); err != nil {
		return err
	}
	if fs.NArg() != count {
		if count == 1 {
			return errors.New("入力パスを1つ指定してください。オプションは入力パスより前に指定します")
		}
		return errors.New("このコマンドに入力パスは指定できません")
	}
	return nil
}

type revocationPaths []string

func (paths *revocationPaths) String() string { return strings.Join(*paths, ", ") }

func (paths *revocationPaths) Set(path string) error {
	*paths = append(*paths, path)
	return nil
}

func runFile(command string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flags(stderr)
	var output, comment, passwordFile, store, sigPath, expect string
	var tsaURL, tsaRoots, timestampFile, signersFile, signerName, verifier string
	var revocations, states revocationPaths
	var noDelegation, asJSON, withTimestamp, requireTimestamp, requireState, directOnly, allowLegacy bool
	if command != "verify" {
		fs.StringVar(&output, "o", "", "出力先")
		fs.StringVar(&comment, "comment", "", "署名に含めるコメント")
		fs.StringVar(&passwordFile, "password-file", "", "パスワードファイル")
		fs.StringVar(&store, "keystore", "", "鍵ストア")
		fs.BoolVar(&noDelegation, "no-delegation", false, "Grant を添付しない")
		fs.BoolVar(&withTimestamp, "timestamp", false, "時刻証明を取得する")
		fs.StringVar(&tsaURL, "tsa", "", "タイムスタンプ局の URL")
	}
	if command != "sign" {
		fs.StringVar(&sigPath, "sig", "", "署名ファイル")
		fs.StringVar(&expect, "expect", "", "期待する署名者の DID")
		fs.StringVar(&signersFile, "signers", "", "署名者の一覧のファイル")
		fs.StringVar(&signerName, "name", "", "署名者の一覧で照合する名前")
		fs.BoolVar(&asJSON, "json", false, "検証結果を JSON で出力")
		fs.StringVar(&timestampFile, "timestamp-file", "", "時刻証明ファイル")
		fs.BoolVar(&requireTimestamp, "require-timestamp", false, "確認済みの時刻証明を必須にする")
		fs.BoolVar(&directOnly, "direct-only", false, "Grant や委任を使った署名を認めない(本人の鍵の署名だけを認める)")
		fs.BoolVar(&allowLegacy, "allow-legacy-delegation", false, "用途の指定がない旧形式の委任を読む(過去に署名したファイルの確認用)")
		fs.Var(&revocations, "revocations", "失効文書のファイル(複数回指定可)")
		fs.Var(&states, "state", "状態記録のファイル(複数回指定可)")
		fs.BoolVar(&requireState, "require-state", false, "Grant の発行者の 24 時間以内の状態記録を必須にする")
		fs.StringVar(&verifier, "verifier", "", "検証者自身の DID(使える相手を限った Grant の確認用)")
	}
	fs.StringVar(&tsaRoots, "tsa-roots", "", "信頼する TSA ルート証明書の PEM ファイル")
	if err := parseFlags(fs, args, 1); err != nil {
		return err
	}
	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	input := fs.Arg(0)
	autoVerify := false
	if command == "" {
		var err error
		autoVerify, err = sign.DetectSignature(input)
		if err != nil {
			return err
		}
		if autoVerify {
			for _, name := range []string{"o", "comment", "password-file", "keystore", "no-delegation", "timestamp", "tsa"} {
				if setFlags[name] {
					if name == "o" {
						return errors.New("検証では -o オプションは指定できません")
					}
					return fmt.Errorf("検証では --%s オプションは指定できません", name)
				}
			}
		} else {
			for _, name := range []string{"sig", "expect", "signers", "name", "json", "timestamp-file", "require-timestamp", "direct-only", "allow-legacy-delegation", "revocations", "state", "require-state", "verifier"} {
				if setFlags[name] {
					return fmt.Errorf("署名では --%s オプションは指定できません", name)
				}
			}
		}
	}
	if command == "verify" || autoVerify {
		var err error
		if setFlags["name"] && !setFlags["signers"] {
			return errors.New("--name は --signers と併せて指定してください")
		}
		if setFlags["signers"] && signersFile == "" {
			return errors.New("--signers には署名者の一覧のファイルを指定してください")
		}
		if setFlags["name"] && signerName == "" {
			return errors.New("--name には空でない名前を指定してください")
		}
		fmt.Fprintln(stderr, "検証:", visible.Text(input))
		inputIsSignature := autoVerify || strings.HasSuffix(strings.ToLower(input), ".tcsig")
		opts := sign.VerifyOptions{Expect: expect, SignerName: signerName, RequireTimestamp: requireTimestamp, RequireState: requireState, DirectOnly: directOnly, AllowLegacyDelegation: allowLegacy, Verifier: verifier}
		if err := checkVerifier(verifier, setFlags["verifier"]); err != nil {
			return err
		}
		if opts.States, err = readStates(states); err != nil {
			return err
		}
		return runVerification(input, sigPath, signersFile, timestampFile, setFlags["timestamp-file"], tsaRoots, setFlags["tsa-roots"], inputIsSignature, asJSON, revocations, opts, stdout)
	}
	var includedComment *string
	if setFlags["comment"] {
		includedComment = &comment
	}
	fmt.Fprintln(stderr, "署名:", visible.Text(input))
	return runSigning(input, output, store, passwordFile, includedComment, noDelegation, withTimestamp, tsaURL, tsaRoots, setFlags["tsa-roots"], stdin, stdout, stderr)
}

func checkVerifier(did string, set bool) error {
	if !set {
		return nil
	}
	if _, err := didkey.ToPublicKey(did); err != nil {
		return fmt.Errorf("--verifier の DID が正しくありません: %w", err)
	}
	return nil
}

func runVerification(input, sigPath, signersFile, timestampFile string, timestampFileSet bool, tsaRoots string, tsaRootsSet, inputIsSignature, asJSON bool, revocationFiles []string, opts sign.VerifyOptions, stdout io.Writer) error {
	target := input
	if inputIsSignature {
		target = ""
		if strings.HasSuffix(strings.ToLower(input), ".tcsig") {
			target = input[:len(input)-len(".tcsig")]
			if target == "" {
				return errors.New("対象ファイルを指定してください")
			}
		}
		sigPath = input
	} else if sigPath == "" {
		sigPath = input + ".tcsig"
	}
	var err error
	if signersFile != "" {
		opts.Signers, err = sign.ReadSigners(signersFile)
		if err != nil {
			return fmt.Errorf("署名者の一覧 %q: %w", signersFile, err)
		}
	}
	opts.TSARoots, err = loadTSARoots(tsaRoots, tsaRootsSet)
	if err != nil {
		return err
	}
	if timestampFileSet {
		opts.Timestamp, err = readTimestampFile(timestampFile, true)
	} else {
		opts.Timestamp, err = readTimestampFile(sigPath+".tst", false)
	}
	if err != nil {
		return err
	}
	for _, path := range revocationFiles {
		data, err := sign.ReadRevocation(path)
		if err != nil {
			return fmt.Errorf("失効文書 %q: %w", path, err)
		}
		opts.Revocations = append(opts.Revocations, data)
	}
	opts.Now = time.Now()
	result, err := sign.VerifyFile(target, sigPath, opts)
	if err != nil {
		return err
	}
	if asJSON {
		err = json.NewEncoder(stdout).Encode(result)
	} else {
		err = sign.PrintVerification(stdout, result)
	}
	if err != nil {
		return err
	}
	if !result.Valid {
		return errInvalidSignature
	}
	return nil
}

func runSigning(input, output, store, passwordFile string, comment *string, noDelegation, withTimestamp bool, tsaURL, tsaRoots string, tsaRootsSet bool, stdin io.Reader, stdout, stderr io.Writer) error {
	var resolvedURL string
	var roots *x509.CertPool
	if withTimestamp {
		var err error
		resolvedURL, err = resolveTSAURL(tsaURL)
		if err != nil {
			return err
		}
		roots, err = loadTSARoots(tsaRoots, tsaRootsSet)
		if err != nil {
			return err
		}
	}

	dir, err := keystore.Path(store)
	if err != nil {
		return err
	}
	id, err := unlockKey(dir, passwordFile, stdin, stderr)
	if err != nil {
		return err
	}
	defer clear(id.PrivateKey)

	now := time.Now()
	var signingGrant map[string]any
	if !noDelegation {
		signingGrant, err = activeGrant(dir, id.DID, grant.FileSign, now, stderr)
		if err != nil {
			return err
		}
	}
	data, err := sign.File(input, id, comment, signingGrant, now)
	if err != nil {
		return err
	}
	if output == "" {
		output = input + ".tcsig"
	}
	if !withTimestamp {
		if err := fileio.WriteExclusive(output, data, 0600); err != nil {
			return fmt.Errorf("署名ファイルの書き出し: %w", err)
		}
		_, err = fmt.Fprintln(stdout, "完了:", visible.Text(output))
		return err
	}

	tstOutput := output + ".tst"
	if err := ensureNotExists(output); err != nil {
		return err
	}
	if err := ensureNotExists(tstOutput); err != nil {
		return err
	}
	digest, err := sign.TimestampDigest(data)
	if err != nil {
		return err
	}
	token, err := timestamp.Request(context.Background(), nil, resolvedURL, digest)
	if err != nil {
		return fmt.Errorf("時刻証明の取得に失敗しました: %w。時間をおいて再実行するか、--timestamp を外して署名し、後で mistsign timestamp を使ってください(証明される時刻は遅くなります)", err)
	}
	if _, err := timestamp.Verify(token, digest, roots, time.Now()); err != nil {
		return fmt.Errorf("取得した時刻証明の検証に失敗しました: %w。時間をおいて再実行するか、--timestamp を外して署名し、後で mistsign timestamp を使ってください(証明される時刻は遅くなります)", err)
	}
	if err := fileio.WriteExclusive(output, data, 0600); err != nil {
		return fmt.Errorf("署名ファイルの書き出し: %w", err)
	}
	if err := fileio.WriteExclusive(tstOutput, token, 0600); err != nil {
		_ = os.Remove(output)
		return fmt.Errorf("時刻証明ファイルの書き出し: %w", err)
	}
	if _, err := fmt.Fprintln(stdout, "完了:", visible.Text(output)); err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, "完了:", visible.Text(tstOutput))
	return err
}

func runTimestamp(args []string, stdout, stderr io.Writer) error {
	fs := flags(stderr)
	var tsaURL, tsaRoots, output string
	var digestOnly bool
	fs.StringVar(&tsaURL, "tsa", "", "タイムスタンプ局の URL")
	fs.StringVar(&tsaRoots, "tsa-roots", "", "信頼する TSA ルート証明書の PEM ファイル")
	fs.StringVar(&output, "o", "", "出力先")
	fs.BoolVar(&digestOnly, "digest", false, "対象ハッシュを 16 進で表示する")
	if err := parseFlags(fs, args, 1); err != nil {
		return err
	}
	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	sigPath := fs.Arg(0)
	sigData, err := sign.ReadSignature(sigPath)
	if err != nil {
		return err
	}
	digest, err := sign.TimestampDigest(sigData)
	if err != nil {
		return err
	}
	if digestOnly {
		_, err := fmt.Fprintln(stdout, hex.EncodeToString(digest[:]))
		return err
	}
	resolvedURL, err := resolveTSAURL(tsaURL)
	if err != nil {
		return err
	}
	roots, err := loadTSARoots(tsaRoots, setFlags["tsa-roots"])
	if err != nil {
		return err
	}
	if output == "" {
		output = sigPath + ".tst"
	}
	if err := ensureNotExists(output); err != nil {
		return err
	}
	token, err := timestamp.Request(context.Background(), nil, resolvedURL, digest)
	if err != nil {
		return fmt.Errorf("時刻証明の取得に失敗しました: %w", err)
	}
	if _, err := timestamp.Verify(token, digest, roots, time.Now()); err != nil {
		return fmt.Errorf("取得した時刻証明の検証に失敗しました: %w", err)
	}
	if err := fileio.WriteExclusive(output, token, 0600); err != nil {
		return fmt.Errorf("時刻証明ファイルの書き出し: %w", err)
	}
	_, err = fmt.Fprintln(stdout, "完了:", visible.Text(output))
	return err
}

func resolveTSAURL(flagVal string) (string, error) {
	if flagVal != "" {
		return flagVal, nil
	}
	if env := envvar.Get("TSA"); env != "" {
		return env, nil
	}
	return "", errors.New("TSA の URL が指定されていません。--tsa または環境変数 MISTSIGN_TSA を指定してください")
}

func loadTSARoots(flagVal string, flagSet bool) (*x509.CertPool, error) {
	var raw string
	if flagSet {
		raw = flagVal
		if strings.TrimSpace(raw) == "" {
			return nil, errors.New("--tsa-roots にルート証明書ファイルを指定してください")
		}
	} else {
		raw = envvar.Get("TSA_ROOTS")
		if raw == "" {
			return nil, nil
		}
	}
	paths := filepath.SplitList(raw)
	if len(paths) == 0 {
		return nil, errors.New("ルート証明書ファイルが指定されていません")
	}
	return timestamp.LoadRoots(paths)
}

func readTimestampFile(path string, required bool) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if !required && errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("時刻証明ファイルを確認できません: %w", err)
	}
	if !info.Mode().IsRegular() {
		if !required {
			return nil, nil
		}
		return nil, errors.New("時刻証明ファイルは通常ファイルを指定してください")
	}
	if info.Size() > timestamp.MaxTokenSize {
		return nil, errors.New("時刻証明ファイルは 64 KiB 以下にしてください")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("時刻証明ファイルを開けません: %w", err)
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !actual.Mode().IsRegular() || !os.SameFile(info, actual) {
		return nil, errors.New("判定した通常ファイルと読み込み対象が一致しません")
	}
	data, err := io.ReadAll(io.LimitReader(f, timestamp.MaxTokenSize+1))
	if err != nil {
		return nil, fmt.Errorf("時刻証明ファイルを読み込めません: %w", err)
	}
	if len(data) > timestamp.MaxTokenSize {
		return nil, errors.New("時刻証明ファイルは 64 KiB 以下にしてください")
	}
	return data, nil
}

func ensureNotExists(path string) error {
	_, err := os.Lstat(path)
	if err == nil {
		return fmt.Errorf("出力先が既に存在します: %s", path)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("出力先を確認できません: %w", err)
	}
	return nil
}

func readStates(paths []string) ([][]byte, error) {
	var states [][]byte
	for _, path := range paths {
		data, err := sign.ReadState(path)
		if err != nil {
			return nil, fmt.Errorf("状態記録 %q: %w", path, err)
		}
		states = append(states, data)
	}
	return states, nil
}

// activeGrant はリンク中の、用途 use の Grant を返します。リンクしていなければ nil です。
func activeGrant(dir, did, use string, now time.Time, stderr io.Writer) (map[string]any, error) {
	g, err := keystore.LoadGrant(dir, use)
	if errors.Is(err, os.ErrNotExist) {
		legacy, err := keystore.HasLegacyDelegation(dir)
		if err != nil {
			return nil, err
		}
		if legacy {
			return nil, errors.New("リンク中の委任は、用途の指定がない旧形式なので使えません。mistl key link-mistsign で Grant をリンクし直すか、--no-delegation を指定してください")
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	raw, err := stablejson.Marshal(g)
	if err != nil {
		return nil, err
	}
	info, reason := grant.Usable(raw, did, now)
	if reason == "" && info.Use != use {
		reason = "purpose"
	}
	if reason != "" {
		return nil, fmt.Errorf("リンク中の Grant は使えません: %s。mistl key link-mistsign で出し直すか、--no-delegation を指定してください", sign.GrantReason(reason))
	}
	if info.Expires.Sub(now) < 24*time.Hour && use == grant.FileSign {
		fmt.Fprintln(stderr, "注意: Grant の有効期限まで24時間未満です")
	}
	return g, nil
}

func runKey(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("鍵のコマンドを指定してください")
	}
	command, args := args[0], args[1:]
	if command == "revoke" {
		return revokeKey(args, stdin, stdout, stderr)
	}
	fs := flags(stderr)
	store := fs.String("keystore", "", "鍵ストア")
	var passwordFile, importPassphraseFile, exportPassphraseFile, output, leaf, ttlText, storage string
	var force, asJSON bool
	inputCount := 0
	switch command {
	case "generate", "import", "export", "delegate":
		fs.StringVar(&passwordFile, "password-file", "", "パスワードファイル")
		if command == "generate" || command == "import" {
			fs.BoolVar(&force, "force", false, "既存の鍵を退避して置き換える")
			fs.StringVar(&storage, "storage", "auto", "鍵の保存方式")
		}
		switch command {
		case "import":
			inputCount = 1
			fs.StringVar(&importPassphraseFile, "import-passphrase-file", "", "取り込み用パスフレーズファイル")
		case "export":
			fs.StringVar(&output, "o", "", "出力先")
			fs.StringVar(&exportPassphraseFile, "export-passphrase-file", "", "書き出し用パスフレーズファイル")
		case "delegate":
			fs.StringVar(&leaf, "leaf", "", "署名を任せる鍵の DID")
			fs.StringVar(&ttlText, "ttl", "7d", "Grant の有効期間(最長 14d)")
		}
	case "show":
		fs.BoolVar(&asJSON, "json", false, "鍵と Grant を JSON で出力")
	case "storage":
		fs.StringVar(&passwordFile, "password-file", "", "パスワードファイル")
	case "link":
		inputCount = 1
	case "did", "unlink":
	case "help", "-h", "--help":
		_, err := fmt.Fprint(stdout, usage)
		return err
	default:
		return errors.New("鍵のコマンドが正しくありません。使い方は mistsign help を参照してください")
	}
	if command == "storage" {
		// 保存方式の前後どちらにもオプションを指定できます。
		if err := parseOptions(fs, args); err != nil {
			return err
		}
		storage = fs.Arg(0)
		if storage != keystore.StorageKeychain && storage != keystore.StoragePassword {
			return errors.New("保存方式は keychain または password を指定してください")
		}
		if err := parseFlags(fs, fs.Args()[1:], 0); err != nil {
			return err
		}
	} else if err := parseFlags(fs, args, inputCount); err != nil {
		return err
	}
	dir, err := keystore.Path(*store)
	if err != nil {
		return err
	}
	switch command {
	case "did":
		did, err := keystore.ReadDID(dir)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, did)
		return err
	case "show":
		return showKey(dir, asJSON, stdout)
	case "link":
		return linkKey(dir, fs.Arg(0), stdin)
	case "unlink":
		return keystore.Unlink(dir)
	case "generate", "import":
		if storage == "auto" {
			fs.Visit(func(f *flag.Flag) {
				if f.Name == "password-file" {
					storage = keystore.StoragePassword
				}
			})
		}
		return createKey(command, dir, fs.Arg(0), storage, passwordFile, importPassphraseFile, force, stdin, stdout, stderr)
	case "storage":
		return changeKeyStorage(dir, storage, passwordFile, stdin, stdout, stderr)
	case "delegate":
		if _, err := didkey.ToPublicKey(leaf); err != nil {
			return errors.New("--leaf に正しい Ed25519 did:key を指定してください")
		}
		ttl, err := sign.ParseTTL(ttlText)
		if err != nil {
			return errors.New("--ttl は 1〜14 日の範囲で 7d のように指定してください")
		}
		id, err := unlockKey(dir, passwordFile, stdin, stderr)
		if err != nil {
			return err
		}
		defer clear(id.PrivateKey)
		issued, err := grant.Issue(id.PrivateKey, leaf, time.Now(), ttl)
		if err != nil {
			return err
		}
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(issued)
	default: // export
		return exportKey(dir, output, passwordFile, exportPassphraseFile, stdin, stdout, stderr)
	}
}

func unlockKey(dir, passwordFile string, stdin io.Reader, stderr io.Writer) (didkey.Identity, error) {
	return keystore.UnlockIdentity(dir, func() ([]byte, error) {
		return readKeyPassword(stdin, stderr, passwordFile, "パスワード", false)
	})
}

func revokeKey(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flags(stderr)
	store := fs.String("keystore", "", "鍵ストア")
	passwordFile := fs.String("password-file", "", "パスワードファイル")
	leaf := fs.String("leaf", "", "失効させる鍵の DID")
	atText := fs.String("at", "", "失効の開始時刻(RFC 3339)")
	reason := fs.String("reason", "", "失効の理由")
	from := fs.String("from", "", "引き継ぐ失効文書")
	output := fs.String("o", "", "出力先")
	if err := parseFlags(fs, args, 0); err != nil {
		return err
	}
	if _, err := didkey.ToPublicKey(*leaf); err != nil {
		return errors.New("--leaf に正しい Ed25519 did:key を指定してください")
	}
	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })
	now := time.Now()
	at := now
	if setFlags["at"] {
		var err error
		at, err = time.Parse(time.RFC3339, *atText)
		if err != nil {
			return errors.New("--at に RFC 3339 の時刻を指定してください")
		}
	}
	if !setFlags["reason"] {
		reason = nil
	}
	var previous []byte
	if setFlags["from"] {
		var err error
		previous, err = sign.ReadRevocation(*from)
		if err != nil {
			return fmt.Errorf("失効文書 %q: %w", *from, err)
		}
	}
	dir, err := keystore.Path(*store)
	if err != nil {
		return err
	}
	id, err := unlockKey(dir, *passwordFile, stdin, stderr)
	if err != nil {
		return err
	}
	defer clear(id.PrivateKey)
	data, err := sign.IssueRevocation(id.PrivateKey, *leaf, at, reason, previous, now)
	if err != nil {
		return err
	}
	if *output == "" {
		_, err = stdout.Write(data)
		return err
	}
	if err := fileio.WriteExclusive(*output, data, 0600); err != nil {
		return fmt.Errorf("失効文書の書き出し: %w", err)
	}
	return nil
}

func exportKey(dir, output, passwordFile, passphraseFile string, stdin io.Reader, stdout, stderr io.Writer) error {
	id, err := unlockKey(dir, passwordFile, stdin, stderr)
	if err != nil {
		return err
	}
	defer clear(id.PrivateKey)
	passphrase, err := keystore.ReadPassword(stdin, stderr, passphraseFile, "書き出し用パスフレーズ", true)
	if err != nil {
		return err
	}
	defer clear(passphrase)
	data, err := keystore.Export(id, passphrase)
	if err != nil {
		return err
	}
	if output == "" {
		_, err = stdout.Write(data)
		return err
	}
	if err := fileio.WriteExclusive(output, data, 0600); err != nil {
		return fmt.Errorf("鍵の書き出し: %w", err)
	}
	return nil
}

func createKey(command, dir, input, storage, passwordFile, passphraseFile string, force bool, stdin io.Reader, stdout, stderr io.Writer) error {
	if storage != "auto" && storage != keystore.StorageKeychain && storage != keystore.StoragePassword {
		return errors.New("--storage は auto、keychain、password のいずれかを指定してください")
	}
	if !force {
		if _, err := keystore.ReadDID(dir); err == nil {
			return errors.New("鍵が既にあります。退避して作り直す場合は --force を指定してください")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	var id didkey.Identity
	if command == "generate" {
		public, private, err := ed25519.GenerateKey(nil)
		if err != nil {
			return err
		}
		id = didkey.Identity{DID: didkey.FromPublicKey(public), PrivateKey: private, CreatedAt: sign.FormatTime(time.Now())}
	} else {
		var err error
		id, err = readImport(input, passphraseFile, stdin, stderr)
		if err != nil {
			return err
		}
	}
	defer clear(id.PrivateKey)
	if storage != keystore.StoragePassword {
		err := keystore.SaveKeychainIdentity(dir, id, force)
		if err == nil {
			_, err = fmt.Fprintln(stdout, "DID:", id.DID)
			return err
		}
		if storage == keystore.StorageKeychain || !errors.Is(err, keystore.ErrKeychainUnavailable) {
			return err
		}
		fmt.Fprintln(stderr, "キーチェーンが使えないためパスワードで暗号化して保存します:", err)
	}
	password, err := readKeyPassword(stdin, stderr, passwordFile, "パスワード", true)
	if err != nil {
		return err
	}
	defer clear(password)
	if err := keystore.SaveIdentity(dir, id, password, force); err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, "DID:", id.DID)
	return err
}

func storageLabel(storage string) string {
	if storage == keystore.StorageKeychain {
		return "キーチェーン"
	}
	return "パスワード"
}

func changeKeyStorage(dir, storage, passwordFile string, stdin io.Reader, stdout, stderr io.Writer) error {
	changed, err := keystore.ChangeStorage(dir, storage, func(confirm bool) ([]byte, error) {
		prompt := "パスワード"
		if confirm {
			prompt = "新しいパスワード"
		}
		return readKeyPassword(stdin, stderr, passwordFile, prompt, confirm)
	})
	if err != nil {
		return err
	}
	if !changed {
		_, err = fmt.Fprintf(stdout, "既に%s方式で保存されています\n", storageLabel(storage))
	} else {
		_, err = fmt.Fprintf(stdout, "%s方式に移行しました\n", storageLabel(storage))
	}
	return err
}

func readImport(input, passphraseFile string, stdin io.Reader, stderr io.Writer) (didkey.Identity, error) {
	data, err := jsoninput.Read(input, stdin)
	if err != nil {
		return didkey.Identity{}, fmt.Errorf("鍵の取り込み: %w", err)
	}
	defer clear(data)
	var passphrase []byte
	if keystore.IsEnvelope(data) {
		passphrase, err = keystore.ReadPassword(stdin, stderr, passphraseFile, "取り込み用パスフレーズ", false)
		if err != nil {
			return didkey.Identity{}, err
		}
		defer clear(passphrase)
	}
	return keystore.Import(data, passphrase)
}

func linkKey(dir, path string, stdin io.Reader) error {
	unlock, err := keystore.Lock(dir)
	if err != nil {
		return err
	}
	defer unlock()

	did, err := keystore.ReadDID(dir)
	if err != nil {
		return err
	}
	data, err := jsoninput.Read(path, stdin)
	if err != nil {
		return fmt.Errorf("Grant の読み込み: %w", err)
	}
	var input map[string]any
	if jsoninput.ValidateCharacters(data) != nil || json.Unmarshal(data, &input) != nil || input == nil {
		return errors.New("Grant を JSON として読み込めません")
	}
	if _, legacy := input["leaf"]; legacy {
		return errors.New("用途の指定がない旧形式の委任は使えません。mistl を更新し、mistl key link-mistsign で Grant をリンクしてください")
	}
	// mistl key delegate は {"grants":[...]} を出力する。
	items := []any{input}
	if list, ok := input["grants"].([]any); ok {
		items = list
	}
	if len(items) == 0 {
		return errors.New("Grant がありません")
	}
	// すべて確かめてから保存する。一部だけをリンクした状態にしない。
	grants := map[string]map[string]any{}
	for _, item := range items {
		raw, err := stablejson.Marshal(item)
		if err != nil {
			return err
		}
		info, reason := grant.Usable(raw, did, time.Now())
		if reason == "" && info.Use != grant.FileSign && info.Use != grant.Agreement {
			reason = "purpose"
		}
		if reason == "purpose" || reason == "action" {
			return errors.New("mistsign で使えるのは、用途が file-sign か agreement の Grant だけです。mistl key link-mistsign を使うか、mistl key delegate に --use file-sign を指定してください")
		}
		if reason != "" {
			return fmt.Errorf("この鍵では使えない Grant です: %s", sign.GrantReason(reason))
		}
		if grants[info.Use] != nil {
			return errors.New("同じ用途の Grant が複数あります")
		}
		grants[info.Use] = item.(map[string]any)
	}
	for use, g := range grants {
		if err := keystore.SaveGrant(dir, use, g); err != nil {
			return err
		}
	}
	return nil
}

type linkedGrant struct {
	Issuer  string `json:"iss"`
	Use     string `json:"use"`
	Expires string `json:"exp"`
}

func readLinked(dir, use string) (*linkedGrant, error) {
	g, err := keystore.LoadGrant(dir, use)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	raw, err := stablejson.Marshal(g)
	if err != nil {
		return nil, err
	}
	info, err := grant.Parse(raw)
	if err != nil {
		return nil, err
	}
	return &linkedGrant{info.Issuer, info.Use, sign.FormatTime(info.Expires)}, nil
}

func showKey(dir string, asJSON bool, stdout io.Writer) error {
	document, err := keystore.Read(dir)
	did := document.DID
	if err != nil {
		return err
	}
	fileSign, err := readLinked(dir, grant.FileSign)
	if err != nil {
		return err
	}
	agreementGrant, err := readLinked(dir, grant.Agreement)
	if err != nil {
		return err
	}
	legacy, err := keystore.HasLegacyDelegation(dir)
	if err != nil {
		return err
	}
	if asJSON {
		return json.NewEncoder(stdout).Encode(struct {
			DID              string       `json:"did"`
			CreatedAt        string       `json:"createdAt,omitempty"`
			Storage          string       `json:"storage"`
			Grant            *linkedGrant `json:"grant,omitempty"`
			AgreementGrant   *linkedGrant `json:"agreementGrant,omitempty"`
			LegacyDelegation bool         `json:"legacyDelegation,omitempty"`
		}{did, document.CreatedAt, document.Storage, fileSign, agreementGrant, legacy})
	}
	var text strings.Builder
	fmt.Fprintln(&text, "DID:", did)
	fmt.Fprintln(&text, "保存方式:", storageLabel(document.Storage))
	for _, g := range []*linkedGrant{fileSign, agreementGrant} {
		if g != nil {
			fmt.Fprintf(&text, "Grant (%s): %s(有効期限: %s)\n", g.Use, g.Issuer, g.Expires)
		}
	}
	if legacy {
		fmt.Fprintln(&text, "注意: 旧形式の委任が残っています。もう使えません。mistl key link-mistsign で Grant をリンクしてください")
	}
	_, err = io.WriteString(stdout, text.String())
	return err
}
