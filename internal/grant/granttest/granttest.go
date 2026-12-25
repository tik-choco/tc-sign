// Package granttest は、検証データとテストのための Grant と状態記録を作ります。
// 検証側のコードを通さずに署名するので、期限切れや用途違いなど、発行できない内容も作れます。
package granttest

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/stablejson"
)

var actions = map[string]string{"chat": "post", "profile": "publish", "file-sign": "sign", "agreement": "accept"}

// DID は鍵の DID です。
func DID(key ed25519.PrivateKey) string {
	return didkey.FromPublicKey(key.Public().(ed25519.PublicKey))
}

// Grant は issuer が端末 audience に出した、用途 use の Grant を返します。id は "00…01" です。
// edits は署名する前の内容を書き換えます。
func Grant(issuer ed25519.PrivateKey, audience, use string, nbf, exp time.Time, edits ...func(map[string]any)) map[string]any {
	g := map[string]any{
		"t": "mist-grant", "v": 1, "id": strings.Repeat("0", 31) + "1", "iss": DID(issuer), "aud": audience,
		"rel": "device", "use": use, "act": []any{actions[use]}, "res": "*",
		"nbf": nbf.UnixMilli(), "exp": exp.UnixMilli(), "par": nil,
	}
	for _, edit := range edits {
		edit(g)
	}
	return Sign(issuer, "mist-grant/v1\n", g)
}

// State は root が署名した状態記録を返します。devices は、記録に載せる端末の DID(昇順)です。
func State(root ed25519.PrivateKey, seq int, ts time.Time, devices []string, edits ...func(map[string]any)) map[string]any {
	list := []any{}
	for _, did := range devices {
		list = append(list, map[string]any{"did": did, "kind": "native", "added": ts.UnixMilli()})
	}
	s := map[string]any{
		"t": "mist-state", "v": 1, "root": DID(root), "seq": seq, "ts": ts.UnixMilli(),
		"prev": nil, "next": nil, "pred": nil, "devices": list,
		"revoked": map[string]any{"devices": []any{}, "grants": []any{}},
	}
	if seq > 1 {
		s["prev"] = strings.Repeat("0", 64)
	}
	for _, edit := range edits {
		edit(s)
	}
	return Sign(root, "mist-state/v1\n", s)
}

// Sign は sig を付け直し、JSON を読み込んだときと同じ型の値にして返します。
func Sign(key ed25519.PrivateKey, prefix string, o map[string]any) map[string]any {
	delete(o, "sig")
	o["sig"] = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(prefix+string(JSON(o)))))
	var out map[string]any
	if err := json.Unmarshal(JSON(o), &out); err != nil {
		panic(err)
	}
	return out
}

// JSON は正規 JSON を返します。
func JSON(o map[string]any) []byte {
	data, err := stablejson.Marshal(o)
	if err != nil {
		panic(err)
	}
	return data
}
