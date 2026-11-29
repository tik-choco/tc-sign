package keystore

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

func ReadPassword(stdin io.Reader, stderr io.Writer, filename, prompt string, confirm bool) ([]byte, error) {
	if filename != "" {
		f, err := os.Open(filename)
		if err != nil {
			return nil, fmt.Errorf("パスワードファイル: %w", err)
		}
		defer f.Close()
		p, err := io.ReadAll(io.LimitReader(f, 4097))
		if err != nil {
			clear(p)
			return nil, err
		}
		if len(p) > 4096 {
			clear(p)
			return nil, errors.New("パスワードファイルは4096バイト以下にしてください")
		}
		full := p
		if bytes.HasSuffix(p, []byte("\r\n")) {
			p = p[:len(p)-2]
		} else {
			p = bytes.TrimSuffix(p, []byte("\n"))
		}
		clear(full[len(p):])
		if len(p) == 0 {
			clear(full)
			return nil, errors.New("空のパスワードは使えません")
		}
		return p, nil
	}
	file, ok := stdin.(*os.File)
	if !ok || !term.IsTerminal(int(file.Fd())) {
		return nil, errors.New("対話端末がありません。パスワードファイルを指定してください（--password-file / --import-passphrase-file / --export-passphrase-file）")
	}
	fmt.Fprint(stderr, prompt, " ")
	p, err := term.ReadPassword(int(file.Fd()))
	fmt.Fprintln(stderr)
	if err != nil {
		clear(p)
		return nil, err
	}
	if len(p) == 0 {
		return nil, errors.New("空のパスワードは使えません")
	}
	if confirm {
		fmt.Fprint(stderr, "確認: ")
		second, err := term.ReadPassword(int(file.Fd()))
		fmt.Fprintln(stderr)
		match := bytes.Equal(p, second)
		clear(second)
		if err != nil || !match {
			clear(p)
			return nil, errors.New("パスワードの確認に失敗しました")
		}
	}
	return p, nil
}
