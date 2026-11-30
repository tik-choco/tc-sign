package webverify

import (
	"crypto/x509"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/tik-choco/tc-sign/internal/sign"
	"github.com/tik-choco/tc-sign/internal/timestamp"
)

// ChunkSize は Content から 1 回に読み込むサイズ(4 MiB)です。
const ChunkSize = 4 << 20

// Content は検証対象ファイルをランダムアクセスで読むための受け渡し口です。
type Content interface {
	Name() string
	Size() int64
	ReadAt(p []byte, off int64) (int, error)
}

// Request は検証ページからの検証要求です。
type Request struct {
	Signature        []byte
	Content          Content
	Timestamp        []byte // nil = なし
	Roots            [][]byte
	Revocations      [][]byte
	Signers          []byte // nil = なし
	SignerName       string
	Expect           string
	RequireTimestamp bool
	Now              time.Time
	Location         *time.Location
	LocationLabel    string
	Progress         func(int64)
}

// Response は検証ページへ返す検証応答です。
type Response struct {
	Exit        int              `json:"exit"` // 0: 有効, 1: エラー, 2: 無効
	Result      *sign.Result     `json:"result,omitempty"`
	Explanation sign.Explanation `json:"explanation"`
	Error       string           `json:"error,omitempty"`
}

// Handle は検証要求を sign.Verify と sign.Explain で処理し、応答を返します。
func Handle(req Request) Response {
	if req.Signature == nil {
		return errorResponse(errors.New("署名ファイルが指定されていません"), req.Location, req.LocationLabel)
	}
	if len(req.Timestamp) > timestamp.MaxTokenSize {
		return errorResponse(errors.New("時刻証明ファイルは 64 KiB 以下にしてください"), req.Location, req.LocationLabel)
	}

	var tsaRoots *x509.CertPool
	if len(req.Roots) > 0 {
		var err error
		tsaRoots, err = timestamp.ParseRoots(req.Roots)
		if err != nil {
			return errorResponse(err, req.Location, req.LocationLabel)
		}
	}

	var open sign.OpenContent
	var contentName string
	if req.Content != nil {
		size := req.Content.Size()
		if size < 0 {
			return errorResponse(errors.New("対象ファイルのサイズが不正です"), req.Location, req.LocationLabel)
		}
		contentName = req.Content.Name()
		open = func(string) (io.ReadCloser, string, error) {
			return &contentReader{
				content: req.Content,
				size:    size,
			}, contentName, nil
		}
	}

	opts := sign.VerifyOptions{
		Expect:           strings.TrimSpace(req.Expect),
		Now:              req.Now,
		Timestamp:        req.Timestamp,
		TSARoots:         tsaRoots,
		RequireTimestamp: req.RequireTimestamp,
		Revocations:      req.Revocations,
		Signers:          req.Signers,
		SignerName:       req.SignerName,
	}

	result, err := sign.Verify(sign.Input{
		Signature:   req.Signature,
		Content:     open,
		ContentName: contentName,
		Options:     opts,
		Progress:    req.Progress,
	})
	if err != nil {
		return errorResponse(err, req.Location, req.LocationLabel)
	}

	exitCode := 2
	if result.Valid {
		exitCode = 0
	}
	return Response{
		Exit:        exitCode,
		Result:      &result,
		Explanation: sign.Explain(result, nil, req.Location, req.LocationLabel),
	}
}

func errorResponse(err error, loc *time.Location, label string) Response {
	return Response{
		Exit:        1,
		Explanation: sign.Explain(sign.Result{}, err, loc, label),
		Error:       err.Error(),
	}
}

type contentReader struct {
	content Content
	size    int64
	offset  int64
	buf     []byte
	pos     int
	eof     bool
}

func (r *contentReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.pos >= len(r.buf) {
		if r.eof {
			return 0, io.EOF
		}
		remain := r.size - r.offset
		if remain <= 0 {
			r.eof = true
			return 0, io.EOF
		}
		want := int64(ChunkSize)
		if remain < want {
			want = remain
		}
		if cap(r.buf) < int(want) {
			r.buf = make([]byte, want)
		} else {
			r.buf = r.buf[:want]
		}
		n, err := r.content.ReadAt(r.buf, r.offset)
		r.buf = r.buf[:n]
		r.pos = 0
		r.offset += int64(n)
		if err == io.EOF {
			r.eof = true
			if n == 0 {
				return 0, io.EOF
			}
		} else if err != nil {
			return 0, err
		} else if n == 0 {
			r.eof = true
			return 0, io.EOF
		}
	}
	n := copy(p, r.buf[r.pos:])
	r.pos += n
	if r.pos >= len(r.buf) && r.offset >= r.size {
		r.eof = true
		return n, io.EOF
	}
	return n, nil
}

func (r *contentReader) Close() error {
	r.buf = nil
	return nil
}
