package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tik-choco/tc-sign/internal/agreement"
	"github.com/tik-choco/tc-sign/internal/fileio"
	"github.com/tik-choco/tc-sign/internal/keystore"
	"github.com/tik-choco/tc-sign/internal/sign"
	"github.com/tik-choco/tc-sign/internal/visible"
)

// テストでは時刻と nonce を固定します。
var (
	requestNow   = time.Now
	requestNonce = ""
)

type stringList []string

func (list *stringList) String() string { return strings.Join(*list, ", ") }

func (list *stringList) Set(value string) error {
	*list = append(*list, value)
	return nil
}

// runIdentity は自分の DID(と、リンク中の Grant)を表示します。
func runIdentity(args []string, stdout, stderr io.Writer) error {
	fs := flags(stderr)
	store := fs.String("keystore", "", "鍵ストア")
	asJSON := fs.Bool("json", false, "JSON で出力")
	if err := parseFlags(fs, args, 0); err != nil {
		return err
	}
	dir, err := keystore.Path(*store)
	if err != nil {
		return err
	}
	return showKey(dir, *asJSON, stdout)
}

// runInspect は対象ファイルを読まずに、署名ファイルの中身を表示します。
func runInspect(args []string, stdout, stderr io.Writer) error {
	fs := flags(stderr)
	asJSON := fs.Bool("json", false, "JSON で出力")
	if err := parseFlags(fs, args, 1); err != nil {
		return err
	}
	path := fs.Arg(0)
	data, err := sign.ReadSignature(path)
	if err != nil {
		return err
	}
	inspection, err := sign.Inspect(data)
	if err != nil {
		return err
	}
	timestampPath := ""
	if inspection.Intact {
		if info, err := os.Stat(path + ".tst"); err == nil && info.Mode().IsRegular() {
			timestampPath = path + ".tst"
		}
	}
	if *asJSON {
		out := struct {
			sign.Inspection
			TimestampFile string `json:"timestampFile,omitempty"`
		}{inspection, timestampPath}
		if err := json.NewEncoder(stdout).Encode(out); err != nil {
			return err
		}
	} else if err := printInspection(stdout, inspection, timestampPath); err != nil {
		return err
	}
	if !inspection.Intact {
		return errInvalidSignature
	}
	return nil
}

func printInspection(w io.Writer, in sign.Inspection, timestampPath string) error {
	var b strings.Builder
	if in.Intact {
		fmt.Fprintln(&b, "署名ファイル: 形式と電子署名は正しい")
	} else {
		fmt.Fprintln(&b, "署名ファイル: 壊れています")
		for _, message := range in.Errors {
			fmt.Fprintln(&b, "  理由:", visible.Text(message))
		}
	}
	if in.Signer != "" {
		fmt.Fprintln(&b, "署名者:", in.Signer)
	}
	if g := in.Grant; g != nil {
		if g.ValidAtSignedAt {
			fmt.Fprintf(&b, "Grant: 署名日時の時点で有効 (発行者: %s、用途: %s、期間: %s 〜 %s)\n", g.Issuer, g.Use, g.NotBefore, g.Expires)
		} else {
			fmt.Fprintf(&b, "Grant: ファイル署名に使えません: %s (発行者: %s、用途: %s)\n", sign.GrantReason(g.Reason), g.Issuer, g.Use)
		}
	}
	if d := in.Delegation; d != nil {
		state := "署名日時の時点で有効"
		if !d.ValidAtSignedAt {
			state = "無効"
		}
		fmt.Fprintf(&b, "旧形式の委任(用途の指定なし、既定では認めない): %s (root: %s、期間: %s 〜 %s)\n", state, visible.Text(d.Root), visible.Text(d.Iat), visible.Text(d.Exp))
	}
	if in.SignedAt != "" {
		fmt.Fprintln(&b, "署名日時(署名者の申告):", in.SignedAt)
	}
	if in.Comment != nil {
		fmt.Fprintln(&b, "コメント:", visible.Text(*in.Comment))
	}
	if f := in.File; f != nil {
		fmt.Fprintln(&b, "対象ファイル:", visible.Text(f.Name))
		fmt.Fprintf(&b, "  大きさ: %.0f バイト\n", f.Size)
		fmt.Fprintln(&b, "  SHA-256:", f.SHA256)
	}
	if timestampPath != "" {
		fmt.Fprintln(&b, "時刻証明ファイル:", visible.Text(timestampPath), "(未確認)")
	}
	if in.Intact {
		fmt.Fprintln(&b, "対象ファイルとの一致、時刻証明、失効、署名者の本人確認は確かめていません。確かめるには mistsign verify を使ってください")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// runRequest は署名依頼(mistsign:agreement の提案)を作ります。
func runRequest(args []string, stdout, stderr io.Writer) error {
	fs := flags(stderr)
	var to stringList
	var output, store, terms, purpose, mediaType, ttlText string
	fs.Var(&to, "to", "署名を依頼する相手の DID(複数回指定可)")
	fs.StringVar(&output, "o", "", "出力先")
	fs.StringVar(&store, "keystore", "", "鍵ストア")
	fs.StringVar(&terms, "terms", "", "条件の文")
	fs.StringVar(&purpose, "purpose", agreement.DefaultPurpose, "用途")
	fs.StringVar(&mediaType, "media-type", "", "対象ファイルのメディアタイプ")
	fs.StringVar(&ttlText, "ttl", "", "回答の期限(作成からの期間)")
	if err := parseFlags(fs, args, 1); err != nil {
		return err
	}
	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })
	if setFlags["terms"] && terms == "" {
		return errors.New("--terms には空でない文を指定してください")
	}
	if len(to) == 0 {
		return errors.New("署名を依頼する相手の DID を --to で指定してください(複数の相手には --to を繰り返します)")
	}
	input := fs.Arg(0)
	if output == "" {
		output = input + agreement.Extension
	}
	if err := ensureNotExists(output); err != nil {
		return err
	}
	dir, err := keystore.Path(store)
	if err != nil {
		return err
	}
	requester, err := keystore.ReadDID(dir)
	if err != nil {
		return err
	}
	size, digest, err := sign.HashFile(input)
	if err != nil {
		return err
	}
	name := filepath.Base(input)
	if !agreement.ValidName(name) {
		name = ""
	}
	if mediaType == "" {
		mediaType = agreement.MediaTypeFor(input)
	}
	now := requestNow()
	request := agreement.Request{
		Requester: requester,
		Signers:   to,
		Subject:   agreement.Subject{Name: name, Size: size, SHA256: digest, MediaType: mediaType},
		Terms:     terms,
		Purpose:   purpose,
		CreatedAt: now,
		Nonce:     requestNonce,
	}
	if ttlText != "" {
		ttl, err := sign.ParseTTL(ttlText)
		if err != nil {
			return errors.New("--ttl は 1〜365 日の範囲で 14d のように指定してください")
		}
		request.ExpiresAt = now.Add(ttl)
	}
	proposal, err := request.Proposal()
	if err != nil {
		return err
	}
	data, id, err := agreement.Encode(proposal)
	if err != nil {
		return err
	}
	fmt.Fprintln(stderr, "署名依頼:", visible.Text(input))
	if err := fileio.WriteExclusive(output, data, 0644); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "完了: %s\n合意 ID: %s\n", visible.Text(output), id)
	return err
}
