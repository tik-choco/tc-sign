//go:build js && wasm

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"syscall/js"
	"time"

	"github.com/tik-choco/tc-sign/internal/sign"
	"github.com/tik-choco/tc-sign/internal/webverify"
)

func main() {
	js.Global().Set("tcSignVerify", js.FuncOf(tcSignVerify))
	select {}
}

func tcSignVerify(_ js.Value, args []js.Value) any {
	if len(args) < 1 || args[0].Type() != js.TypeObject || args[0].IsNull() || args[0].IsUndefined() {
		return marshalResponse(webverify.Response{
			Exit:        1,
			Explanation: sign.Explain(sign.Result{}, errors.New("検証要求の引数が不正です"), time.UTC, "UTC"),
			Error:       "検証要求の引数が不正です",
		})
	}
	reqVal := args[0]

	req := webverify.Request{
		Signature:        optionalBytes(reqVal.Get("signature")),
		Timestamp:        optionalBytes(reqVal.Get("timestamp")),
		Roots:            optionalBytesList(reqVal.Get("roots")),
		Revocations:      optionalBytesList(reqVal.Get("revocations")),
		Signers:          optionalBytes(reqVal.Get("signers")),
		SignerName:       optionalString(reqVal.Get("signerName")),
		Expect:           optionalString(reqVal.Get("expect")),
		RequireTimestamp: optionalBool(reqVal.Get("requireTimestamp")),
		LocationLabel:    optionalString(reqVal.Get("tzLabel")),
	}

	if nowVal := reqVal.Get("nowMs"); nowVal.Type() == js.TypeNumber {
		ms := nowVal.Float()
		if !math.IsNaN(ms) && !math.IsInf(ms, 0) {
			req.Now = time.UnixMilli(int64(ms)).UTC()
		}
	}

	// tzOffsetMinutes は UTC からの東向きオフセット(分)。日本時間(UTC+09:00)は +540。
	offsetMinutes := 0
	if offVal := reqVal.Get("tzOffsetMinutes"); offVal.Type() == js.TypeNumber {
		v := offVal.Float()
		if !math.IsNaN(v) && !math.IsInf(v, 0) {
			offsetMinutes = int(math.Round(v))
		}
	}
	if offsetMinutes == 0 && (req.LocationLabel == "" || req.LocationLabel == "UTC") {
		req.Location = time.UTC
	} else {
		locName := req.LocationLabel
		if locName == "" {
			locName = "Local"
		}
		req.Location = time.FixedZone(locName, offsetMinutes*60)
	}

	if contentVal := reqVal.Get("content"); contentVal.Type() == js.TypeObject && !contentVal.IsNull() && !contentVal.IsUndefined() {
		sizeVal := contentVal.Get("size")
		readVal := contentVal.Get("read")
		if sizeVal.Type() == js.TypeNumber && readVal.Type() == js.TypeFunction {
			req.Content = &jsContent{
				name: optionalString(contentVal.Get("name")),
				size: int64(sizeVal.Float()),
				read: readVal,
			}
		}
	}

	if progressVal := reqVal.Get("onProgress"); progressVal.Type() == js.TypeFunction {
		req.Progress = func(read int64) {
			progressVal.Invoke(float64(read))
		}
	}

	return marshalResponse(webverify.Handle(req))
}

func marshalResponse(resp webverify.Response) string {
	data, err := json.Marshal(resp)
	if err != nil {
		fallback, _ := json.Marshal(webverify.Response{
			Exit:        1,
			Explanation: sign.Explain(sign.Result{}, err, time.UTC, "UTC"),
			Error:       err.Error(),
		})
		return string(fallback)
	}
	return string(data)
}

func optionalBytes(v js.Value) []byte {
	if v.IsNull() || v.IsUndefined() {
		return nil
	}
	length := v.Get("byteLength").Int()
	buf := make([]byte, length)
	if length > 0 {
		js.CopyBytesToGo(buf, v)
	}
	return buf
}

func optionalBytesList(v js.Value) [][]byte {
	if v.IsNull() || v.IsUndefined() || v.Type() != js.TypeObject {
		return nil
	}
	n := v.Length()
	if n == 0 {
		return nil
	}
	list := make([][]byte, n)
	for i := range n {
		list[i] = optionalBytes(v.Index(i))
	}
	return list
}

func optionalString(v js.Value) string {
	if v.Type() != js.TypeString {
		return ""
	}
	return v.String()
}

func optionalBool(v js.Value) bool {
	if v.Type() != js.TypeBoolean {
		return false
	}
	return v.Bool()
}

type jsContent struct {
	name string
	size int64
	read js.Value
}

func (c *jsContent) Name() string { return c.name }
func (c *jsContent) Size() int64  { return c.size }

func (c *jsContent) ReadAt(p []byte, off int64) (n int, err error) {
	defer func() {
		if r := recover(); r != nil {
			n = 0
			err = fmt.Errorf("対象ファイルを読み込めません: %v", r)
		}
	}()
	if off >= c.size {
		return 0, io.EOF
	}
	chunk := c.read.Invoke(float64(off), float64(len(p)))
	if chunk.IsNull() || chunk.IsUndefined() {
		return 0, io.EOF
	}
	length := chunk.Get("byteLength").Int()
	if length == 0 {
		return 0, io.EOF
	}
	copied := js.CopyBytesToGo(p, chunk)
	if off+int64(copied) >= c.size {
		return copied, io.EOF
	}
	return copied, nil
}
