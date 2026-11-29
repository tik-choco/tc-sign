package jsoninput

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"unicode/utf8"
)

const MaxKeySize = 64 * 1024

func ReadLimited(reader io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, MaxKeySize+1))
	if err == nil && len(data) > MaxKeySize {
		err = errors.New("入力は 64 KiB 以下にしてください")
	}
	if err != nil {
		clear(data)
		return nil, err
	}
	return data, nil
}

// encoding/json が置換文字へ正規化する前に、生の文字とエスケープを検査します。
func ValidateCharacters(data []byte) error {
	invalid := errors.New("JSON の UTF-8 または Unicode エスケープが不正です")
	if !utf8.Valid(data) {
		return invalid
	}
	inString := false
	for i := 0; i < len(data); i++ {
		if data[i] == '"' {
			inString = !inString
			continue
		}
		if !inString || data[i] != '\\' {
			continue
		}
		i++
		if i >= len(data) {
			return invalid
		}
		if data[i] != 'u' {
			continue
		}
		if i+4 >= len(data) {
			return invalid
		}
		code, err := strconv.ParseUint(string(data[i+1:i+5]), 16, 16)
		if err != nil {
			return invalid
		}
		i += 4
		if code >= 0xdc00 && code <= 0xdfff {
			return invalid
		}
		if code < 0xd800 || code > 0xdbff {
			continue
		}
		if i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
			return invalid
		}
		low, err := strconv.ParseUint(string(data[i+3:i+7]), 16, 16)
		if err != nil || low < 0xdc00 || low > 0xdfff {
			return invalid
		}
		i += 6
	}
	return nil
}

// 全トークンを見るため、未知フィールドと重複キーで隠れた数値も検査されます。
func ValidateSignature(data []byte) error {
	if err := ValidateCharacters(data); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		number, ok := token.(json.Number)
		if !ok {
			continue
		}
		text := string(number)
		integer, err := strconv.ParseInt(text, 10, 64)
		if err != nil || integer < -9007199254740991 || integer > 9007199254740991 {
			return errors.New("署名ファイルの数値は絶対値 2^53−1 以下の整数で指定してください")
		}
	}
}

func Read(path string, stdin io.Reader) ([]byte, error) {
	if path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		return ReadLimited(file)
	}
	if stdin == nil {
		return nil, errors.New("標準入力を読み込めません")
	}
	return ReadLimited(stdin)
}
