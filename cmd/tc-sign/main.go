package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/fileio"
	"github.com/tik-choco/tc-sign/internal/jsoninput"
	"github.com/tik-choco/tc-sign/internal/keystore"
	"github.com/tik-choco/tc-sign/internal/sign"
)

const version = "0.1.0"

const usage = `tc-sign - ファイル電子署名 CLI

使い方:
  tc-sign [-o 出力] [--comment 文] [--password-file ファイル] 入力
  tc-sign sign [-o 出力] [--comment 文] [--no-delegation] [--password-file ファイル] 入力
  tc-sign verify [--sig 署名ファイル] [--expect DID] [--json] 入力
  tc-sign key generate [--force] [--storage auto|keychain|password] [--password-file ファイル]
  tc-sign key show [--json]
  tc-sign key did
  tc-sign key import [--force] [--storage auto|keychain|password] [--password-file ファイル] [--import-passphrase-file ファイル] 入力|-
  tc-sign key export [-o 出力] [--password-file ファイル] [--export-passphrase-file ファイル]
  tc-sign key storage keychain|password [--password-file ファイル]
  tc-sign key link 入力|-
  tc-sign key unlink
  tc-sign key delegate --leaf DID [--ttl 60d] [--password-file ファイル]
  tc-sign version
  tc-sign help

オプションは入力パスより前に指定します。- で始まる入力名には -- を付けます。
鍵ストアは --keystore ディレクトリ または環境変数 TC_SIGN_HOME で指定できます。
鍵の保存方式は既定で auto です（--password-file 指定時は password、それ以外はキーチェーンを優先）。
既存の出力先は上書きしません。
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
	case errors.Is(err, errInvalidSignature):
		return 2
	default:
		fmt.Fprintln(stderr, "エラー:", err)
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
		_, err := fmt.Fprintln(stdout, "tc-sign", version)
		return err
	case "key":
		return runKey(args[1:], stdin, stdout, stderr)
	case "sign", "verify":
		return runFile(args[0], args[1:], stdin, stdout, stderr)
	default:
		return runFile("", args, stdin, stdout, stderr)
	}
}

func flags(stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("tc-sign", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	return fs
}

func parseOptions(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errors.New("オプションの指定が正しくありません。使い方は tc-sign help を参照してください")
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

func runFile(command string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flags(stderr)
	var output, comment, passwordFile, store, sigPath, expect string
	var noDelegation, asJSON bool
	if command != "verify" {
		fs.StringVar(&output, "o", "", "出力先")
		fs.StringVar(&comment, "comment", "", "署名に含めるコメント")
		fs.StringVar(&passwordFile, "password-file", "", "パスワードファイル")
		fs.StringVar(&store, "keystore", "", "鍵ストア")
	}
	switch command {
	case "sign":
		fs.BoolVar(&noDelegation, "no-delegation", false, "委任を添付しない")
	case "verify":
		fs.StringVar(&sigPath, "sig", "", "署名ファイル")
		fs.StringVar(&expect, "expect", "", "期待する署名者の DID")
		fs.BoolVar(&asJSON, "json", false, "検証結果を JSON で出力")
	}
	if err := parseFlags(fs, args, 1); err != nil {
		return err
	}
	input := fs.Arg(0)
	autoVerify := false
	if command == "" {
		var err error
		autoVerify, err = sign.DetectSignature(input)
		if err != nil {
			return err
		}
	}
	if command == "verify" || autoVerify {
		fmt.Fprintln(stderr, "検証:", input)
		inputIsSignature := autoVerify || strings.HasSuffix(strings.ToLower(input), ".tcsig")
		return runVerification(input, sigPath, expect, inputIsSignature, asJSON, stdout)
	}
	var includedComment *string
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "comment" {
			includedComment = &comment
		}
	})
	fmt.Fprintln(stderr, "署名:", input)
	return runSigning(input, output, store, passwordFile, includedComment, noDelegation, stdin, stdout, stderr)
}

func runVerification(input, sigPath, expect string, inputIsSignature, asJSON bool, stdout io.Writer) error {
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
	result, err := sign.VerifyFile(target, sigPath, expect)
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

func runSigning(input, output, store, passwordFile string, comment *string, noDelegation bool, stdin io.Reader, stdout, stderr io.Writer) error {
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
	var delegation map[string]any
	if !noDelegation {
		delegation, err = activeDelegation(dir, id.DID, now, stderr)
		if err != nil {
			return err
		}
	}
	data, err := sign.File(input, id, comment, delegation, now)
	if err != nil {
		return err
	}
	if output == "" {
		output = input + ".tcsig"
	}
	if err := fileio.WriteExclusive(output, data, 0600); err != nil {
		return fmt.Errorf("署名ファイルの書き出し: %w", err)
	}
	_, err = fmt.Fprintln(stdout, "完了:", output)
	return err
}

func activeDelegation(dir, did string, now time.Time, stderr io.Writer) (map[string]any, error) {
	delegation, err := keystore.LoadDelegation(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err == nil {
		err = sign.VerifyDelegation(delegation, now, did)
	}
	if err != nil {
		return nil, fmt.Errorf("委任が無効です。mistl key delegate --leaf %s で再発行するか、--no-delegation を指定してください: %w", did, err)
	}
	exp, _ := time.Parse(time.RFC3339, delegation["exp"].(string))
	if exp.Sub(now) < 7*24*time.Hour {
		fmt.Fprintln(stderr, "注意: 委任の有効期限まで7日未満です")
	}
	return delegation, nil
}

func runKey(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("鍵のコマンドを指定してください")
	}
	command, args := args[0], args[1:]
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
			fs.StringVar(&leaf, "leaf", "", "委任先の DID")
			fs.StringVar(&ttlText, "ttl", "60d", "委任の有効期間")
		}
	case "show":
		fs.BoolVar(&asJSON, "json", false, "鍵と委任を JSON で出力")
	case "storage":
		fs.StringVar(&passwordFile, "password-file", "", "パスワードファイル")
	case "link":
		inputCount = 1
	case "did", "unlink":
	case "help", "-h", "--help":
		_, err := fmt.Fprint(stdout, usage)
		return err
	default:
		return errors.New("鍵のコマンドが正しくありません。使い方は tc-sign help を参照してください")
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
		return keystore.UnlinkDelegation(dir)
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
			return err
		}
		id, err := unlockKey(dir, passwordFile, stdin, stderr)
		if err != nil {
			return err
		}
		defer clear(id.PrivateKey)
		delegation, err := sign.IssueDelegation(id.PrivateKey, leaf, time.Now(), ttl)
		if err != nil {
			return err
		}
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(delegation)
	default: // export
		return exportKey(dir, output, passwordFile, exportPassphraseFile, stdin, stdout, stderr)
	}
}

func unlockKey(dir, passwordFile string, stdin io.Reader, stderr io.Writer) (didkey.Identity, error) {
	return keystore.UnlockIdentity(dir, func() ([]byte, error) {
		return readKeyPassword(stdin, stderr, passwordFile, "パスワード", false)
	})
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
		return fmt.Errorf("委任の読み込み: %w", err)
	}
	var delegation map[string]any
	if jsoninput.ValidateCharacters(data) != nil || json.Unmarshal(data, &delegation) != nil {
		return errors.New("委任を JSON として読み込めません")
	}
	if err := sign.VerifyDelegation(delegation, time.Now(), did); err != nil {
		return err
	}
	return keystore.SaveDelegation(dir, delegation)
}

func showKey(dir string, asJSON bool, stdout io.Writer) error {
	document, err := keystore.Read(dir)
	did := document.DID
	if err != nil {
		return err
	}
	info := struct {
		DID        string            `json:"did"`
		CreatedAt  string            `json:"createdAt,omitempty"`
		Storage    string            `json:"storage"`
		Delegation map[string]string `json:"delegation,omitempty"`
	}{DID: did, CreatedAt: document.CreatedAt, Storage: document.Storage}
	delegation, err := keystore.LoadDelegation(dir)
	if err == nil {
		root, rootOK := delegation["root"].(string)
		exp, expOK := delegation["exp"].(string)
		if !rootOK || !expOK {
			return errors.New("リンク中の委任に root または有効期限がありません")
		}
		info.Delegation = map[string]string{"root": root, "exp": exp}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if asJSON {
		return json.NewEncoder(stdout).Encode(info)
	}
	if _, err := fmt.Fprintln(stdout, "DID:", did); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(stdout, "保存方式:", storageLabel(info.Storage)); err != nil {
		return err
	}
	if info.CreatedAt != "" {
		if _, err := fmt.Fprintln(stdout, "作成日時:", info.CreatedAt); err != nil {
			return err
		}
	}
	if info.Delegation != nil {
		_, err := fmt.Fprintf(stdout, "委任の root: %s\n委任の有効期限: %s\n", info.Delegation["root"], info.Delegation["exp"])
		return err
	}
	return nil
}
