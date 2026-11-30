package timestamp

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
)

// LoadRoots は PEM 形式のルート証明書ファイルを読み込み、CertPool を返します。
func LoadRoots(paths []string) (*x509.CertPool, error) {
	if len(paths) == 0 {
		return nil, errors.New("ルート証明書ファイルが指定されていません")
	}
	pool := x509.NewCertPool()
	total := 0
	for _, path := range paths {
		if path == "" {
			return nil, errors.New("ルート証明書ファイルのパスが空です")
		}
		data, err := readRootFile(path)
		if err != nil {
			return nil, err
		}
		count := 0
		rest := data
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("ルート証明書 %s を解析できません: %w", path, err)
			}
			pool.AddCert(cert)
			count++
		}
		if count == 0 {
			return nil, fmt.Errorf("ルート証明書 %s に CERTIFICATE ブロックがありません", path)
		}
		total += count
	}
	if total == 0 {
		return nil, errors.New("ルート証明書を読み込めませんでした")
	}
	return pool, nil
}

func readRootFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("ルート証明書を確認できません: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("ルート証明書は通常ファイルを指定してください: %s", path)
	}
	if info.Size() > MaxRootFileSize {
		return nil, fmt.Errorf("ルート証明書は 1 MiB 以下にしてください: %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("ルート証明書を開けません: %w", err)
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !actual.Mode().IsRegular() || !os.SameFile(info, actual) {
		return nil, fmt.Errorf("判定した通常ファイルと読み込み対象が一致しません: %s", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxRootFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("ルート証明書を読み込めません: %w", err)
	}
	if len(data) > MaxRootFileSize {
		return nil, fmt.Errorf("ルート証明書は 1 MiB 以下にしてください: %s", path)
	}
	return data, nil
}
