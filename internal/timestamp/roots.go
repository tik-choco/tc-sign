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
	for _, path := range paths {
		if path == "" {
			return nil, errors.New("ルート証明書ファイルのパスが空です")
		}
		data, err := readRootFile(path)
		if err != nil {
			return nil, err
		}
		if err := addRootCertificates(pool, data, "ルート証明書 "+path); err != nil {
			return nil, err
		}
	}
	return pool, nil
}

// ParseRoots は PEM 形式のルート証明書を解析し、CertPool を返します。
func ParseRoots(pems [][]byte) (*x509.CertPool, error) {
	if len(pems) == 0 {
		return nil, errors.New("ルート証明書が指定されていません")
	}
	pool := x509.NewCertPool()
	for i, data := range pems {
		label := fmt.Sprintf("ルート証明書 %d 番目", i+1)
		if len(data) > MaxRootFileSize {
			return nil, fmt.Errorf("%sは 1 MiB 以下にしてください", label)
		}
		if err := addRootCertificates(pool, data, label); err != nil {
			return nil, err
		}
	}
	return pool, nil
}

func addRootCertificates(pool *x509.CertPool, data []byte, label string) error {
	found := false
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("%s を解析できません: %w", label, err)
		}
		pool.AddCert(cert)
		found = true
	}
	if !found {
		return fmt.Errorf("%s に CERTIFICATE ブロックがありません", label)
	}
	return nil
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
