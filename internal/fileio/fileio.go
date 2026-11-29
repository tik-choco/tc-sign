package fileio

import (
	"errors"
	"os"
	"path/filepath"
)

// 完成した一時ファイルを排他的に確保した出力先へ公開します。
func WriteExclusive(filename string, data []byte, mode os.FileMode) (err error) {
	reserved, err := os.OpenFile(filename, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if err = reserved.Close(); err != nil {
		os.Remove(filename)
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(filename))
		}
	}()
	return WriteAtomic(filename, data, mode)
}

func WriteAtomic(filename string, data []byte, mode os.FileMode) (err error) {
	temp, err := os.CreateTemp(filepath.Dir(filename), ".tc-sign-")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer os.Remove(name)
	defer temp.Close()
	if err = temp.Chmod(mode); err != nil {
		return err
	}
	if _, err = temp.Write(data); err != nil {
		return err
	}
	if err = temp.Sync(); err != nil {
		return err
	}
	if err = temp.Close(); err != nil {
		return err
	}
	return os.Rename(name, filename)
}
