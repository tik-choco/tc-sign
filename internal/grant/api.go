// Package grant は、本人の端末へ用途を限って署名を任せる Grant(mist-grant v1)と、
// 端末の一覧・失効を持つ状態記録(mist-state v1)を検証します。
// 仕様は tik-choco-lab/protocol の docs/plans/auth/grant.md と state.md です。
package grant

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
)

// mistsign が扱う用途です。
const (
	FileSign  = "file-sign"
	Agreement = "agreement"
)

// MaxSize は Grant、MaxStateSize は状態記録の大きさの上限です。
const (
	MaxSize      = 8192
	MaxStateSize = 49152
)

// 用途ごとに求める操作です。agreement の accept は、拒否と取り下げにも使います。
var requiredAction = map[string]string{FileSign: "sign", Agreement: "accept"}

// Info は Grant の表示用の内容です。検証の結果ではありません。
type Info struct {
	ID, Issuer, Audience, Use string
	NotBefore, Expires        time.Time
}

// Parse は 1 段の Grant の形を検査して内容を返します。署名・期限・失効は調べません。
func Parse(raw []byte) (Info, error) {
	g, reason := parseOne(raw)
	if reason != "" {
		return Info{}, fmt.Errorf("Grant の形式が正しくありません(%s)", reason)
	}
	return g.info(), nil
}

func parseOne(raw []byte) (*parsed, string) {
	if len(raw) > MaxSize {
		return nil, "size"
	}
	v, reason := parseJSON(raw)
	if reason != "" {
		return nil, reason
	}
	o, _ := v.(object)
	return readGrant(o)
}

func (g *parsed) info() Info {
	return Info{
		ID: g.id, Issuer: g.iss, Audience: g.aud, Use: g.use,
		NotBefore: time.UnixMilli(g.nbf).UTC(), Expires: time.UnixMilli(g.exp).UTC(),
	}
}

// Request は、署名を本人のものとして認めるために Grant へ求める内容です。
type Request struct {
	At         time.Time // 判定時刻
	TimeProven bool      // At を時刻証明で確かめたか
	Holder     string    // 署名した鍵の DID
	Verifier   string    // 検証者の DID。空なら、使える相手を限った Grant は認めない
	Use        string    // FileSign か Agreement
	Resource   string    // file-sign は "*"、agreement は合意 ID
}

// Verify は Grant が Holder による署名を発行者本人のものとして認めるかを調べます。
// 認めないときは、仕様の理由のコード(purpose、time、revoked など)を返します。
func Verify(raw []byte, req Request, states *States) (Info, string) {
	who, reason := verifyGrant(raw, grantContext{
		At: req.At.UnixMilli(), TimeProven: req.TimeProven, Holder: req.Holder, Verifier: req.Verifier,
		Use: req.Use, Act: requiredAction[req.Use], Res: req.Resource,
	}, states.store())
	if reason != "" {
		return Info{}, reason
	}
	g, reason := parseOne(raw)
	if reason != "" {
		return Info{}, reason
	}
	// 何人もが検証する署名では使用量を数えられない。無視すると発行者の意図より広く認めてしまう。
	if g.lim != nil {
		return Info{}, "limit"
	}
	// mistsign の用途では、本人が端末へ直接出した 1 段の Grant だけになる。
	if g.wire["par"] != nil || who.Person != g.iss {
		return Info{}, "rel"
	}
	return g.info(), ""
}

// Usable は、holder が手元に置いて使える Grant かを調べます。
// agreement に要る状態記録は署名のときに渡すので、ここでは求めません。
func Usable(raw []byte, holder string, now time.Time) (Info, string) {
	g, reason := parseOne(raw)
	if reason != "" {
		return Info{}, reason
	}
	if _, reason := Verify(raw, Request{At: now, Holder: holder, Use: g.use, Resource: g.res}, nil); reason != "" && reason != "state-unavailable" {
		return Info{}, reason
	}
	return g.info(), ""
}

// Issue は key の持ち主の端末 audience に、file-sign の Grant を発行します。
// agreement には発行者の状態記録が要るため、状態記録を管理する mistl だけが発行します。
func Issue(key ed25519.PrivateKey, audience string, now time.Time, ttl time.Duration) (map[string]any, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("署名鍵の長さが正しくありません")
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	nbf := now.UnixMilli()
	o := object{
		"t": "mist-grant", "v": int64(1), "id": hex.EncodeToString(id[:]),
		"iss": didkey.FromPublicKey(key.Public().(ed25519.PublicKey)), "aud": audience,
		"rel": "device", "use": FileSign, "act": []any{requiredAction[FileSign]}, "res": "*",
		"nbf": nbf, "exp": nbf + ttl.Milliseconds(), "par": nil,
	}
	o["sig"] = sign(key, signingString(o, "sig", grantPrefix))
	if _, reason := readGrant(o); reason != "" {
		if reason == "lifetime" {
			return nil, errors.New("Grant の期間は 14 日以内にしてください")
		}
		return nil, fmt.Errorf("Grant を発行できません(%s)", reason)
	}
	return o, nil
}

// States は検証に使う状態記録です。ゼロ値と nil は記録がないことを表します。
type States struct{ roots stateStore }

func (s *States) store() stateStore {
	if s == nil {
		return nil
	}
	return s.roots
}

// Add は署名を確かめて状態記録を取り込み、書き手の DID と digest を返します。
// どの root の記録を渡すかは、呼び出し側が決めます。
func (s *States) Add(raw []byte, now time.Time) (root, digest string, err error) {
	root, _, err = InspectState(raw)
	if err != nil {
		return "", "", err
	}
	if s.roots == nil {
		s.roots = stateStore{}
	}
	_, digest, reason := s.roots.ingest(raw, []string{root}, now.UnixMilli())
	if reason != "" {
		return "", "", stateError(reason)
	}
	return root, digest, nil
}

// InspectState は状態記録の形と署名を調べ、書き手の DID と digest を返します。
func InspectState(raw []byte) (root, digestValue string, err error) {
	r, reason := readState(raw)
	if reason == "" && !r.signed() {
		reason = "signature"
	}
	if reason != "" {
		return "", "", stateError(reason)
	}
	return r.root, digest(canonical(r.wire)), nil
}

func stateError(reason string) error {
	return fmt.Errorf("状態記録が正しくありません(%s)", reason)
}

// CheckRecent は、最新の失効を確かめられる root の状態記録(now の前 24 時間以内のもの)があるかを調べます。
// なければ理由のコードを返します。
func (s *States) CheckRecent(root string, now time.Time) string {
	state := s.store()[root]
	if state == nil {
		return "state-unavailable"
	}
	switch record := state.recordAt(now.UnixMilli()); {
	case record == nil:
		return "state-unavailable"
	case record.ts < now.UnixMilli()-day:
		return "state-stale"
	}
	return ""
}

// Stopped は、root の署名(device が空でなければ、その端末による署名)を止める理由を返します。
// Grant を伴わない署名に、番号の衝突・引き継ぎ・端末の失効を適用するために使います。
func (s *States) Stopped(root, device string, at time.Time, timeProven bool) string {
	store := s.store()
	state := store[root]
	if state == nil {
		return ""
	}
	ms := at.UnixMilli()
	if revokedAt, ok := state.revokedDevice[device]; state.revocationOverflow && device != "" || ok && (!timeProven || ms >= revokedAt) {
		return "revoked"
	}
	if _, retiredAt := store.succession(root); retiredAt != nil && (!timeProven || ms >= *retiredAt) {
		return "revoked"
	}
	if state.evidence != nil {
		return "state-conflict"
	}
	return ""
}

// CheckRecord は、署名者が署名に含めた digest の状態記録が、判定時刻に使えるものかを調べます。
// 後から日付をさかのぼって作った記録を根拠にさせないための検査です。
func (s *States) CheckRecord(root, digestValue, device string, at time.Time) string {
	ms := at.UnixMilli()
	if state := s.store()[root]; state != nil {
		for _, r := range state.records {
			if r.digest != digestValue {
				continue
			}
			switch {
			case r.ts > ms+5*minute:
				return "state-unavailable"
			case r.ts < ms-day:
				return "state-stale"
			case !r.devices[device]:
				return "device-unlisted"
			}
			return ""
		}
	}
	return "state-unavailable"
}
