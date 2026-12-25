package grant

import (
	"crypto/ed25519"
	"slices"
	"strings"
	"unicode/utf8"
)

type purpose struct {
	actions  []string
	guest    bool
	lifetime int64
}

var purposes = map[string]purpose{
	"chat":      {[]string{"post"}, false, 14 * day},
	"profile":   {[]string{"publish"}, false, 14 * day},
	"ai":        {[]string{"infer"}, true, 14 * day},
	"escrow":    {[]string{"read", "write"}, true, 14 * day},
	"tunnel":    {[]string{"connect", "stdio"}, true, day},
	"file-sign": {[]string{"sign"}, false, 14 * day},
	"agreement": {[]string{"accept"}, false, day},
}

type parsed struct {
	wire                        object
	key                         ed25519.PublicKey
	sig                         []byte
	id, iss, aud, rel, use, res string
	nbf, exp                    int64
	act, to                     []string
	lim                         object
}

func readGrant(o object) (*parsed, string) {
	if !fields(o, "t v id iss aud rel use act res nbf exp par sig", "to lim") ||
		o["t"] != "mist-grant" || o["v"] != int64(1) || !lowerHex(o["id"], 32) ||
		!natural(o["nbf"]) || !natural(o["exp"]) {
		return nil, "schema"
	}
	g := &parsed{
		wire: o, key: didKey(o["iss"]), sig: signature(o["sig"]), id: str(o["id"]),
		iss: str(o["iss"]), aud: str(o["aud"]), rel: str(o["rel"]), use: str(o["use"]), res: str(o["res"]),
		nbf: o["nbf"].(int64), exp: o["exp"].(int64), act: stringList(o["act"]),
	}
	_, useIsString := o["use"].(string)
	parent, hasParent := o["par"].(object)
	if g.key == nil || didKey(o["aud"]) == nil || g.iss == g.aud || g.sig == nil ||
		g.nbf >= g.exp || (g.rel != "device" && g.rel != "guest") || !useIsString ||
		g.act == nil || (o["par"] != nil && !hasParent) || !validResource(g.res) {
		return nil, "schema"
	}
	if to, present := o["to"]; present {
		g.to = stringList(to)
		if g.to == nil {
			return nil, "schema"
		}
		for _, did := range g.to {
			if didKey(did) == nil {
				return nil, "schema"
			}
		}
	}
	if lim, present := o["lim"]; present {
		g.lim, _ = lim.(object)
		if !validLimits(g.lim) {
			return nil, "schema"
		}
	}
	p, known := purposes[g.use]
	switch {
	case !known:
		return nil, "unknown-purpose"
	case !subset(g.act, p.actions):
		return nil, "unknown-action"
	case (g.rel == "guest" && !p.guest) || (g.rel == "device" && parent["rel"] == "device"):
		return nil, "rel"
	case g.exp-g.nbf > p.lifetime:
		return nil, "lifetime"
	}
	return g, ""
}

func stringList(v any) []string {
	a, ok := v.([]any)
	if !ok || len(a) < 1 || len(a) > 8 {
		return nil
	}
	list := make([]string, len(a))
	for i, v := range a {
		s, ok := v.(string)
		if !ok || (i > 0 && utf16Compare(list[i-1], s) >= 0) {
			return nil
		}
		list[i] = s
	}
	return list
}

func validLimits(lim object) bool {
	if len(lim) < 2 || !fields(lim, "period", "max_requests max_output_chars max_stored_bytes") ||
		!slices.Contains([]string{"day", "month", "total"}, str(lim["period"])) {
		return false
	}
	for key, value := range lim {
		if key != "period" && !natural(value) {
			return false
		}
	}
	return true
}

func subset(a, b []string) bool {
	for _, s := range a {
		if !slices.Contains(b, s) {
			return false
		}
	}
	return true
}

const (
	resourceChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~:-"
	upperHex      = "0123456789ABCDEF"
)

func validResource(res string) bool {
	if len(res) > 512 {
		return false
	}
	parts := strings.Split(res, "/")
	if len(parts) > 8 {
		return false
	}
	for i, part := range parts {
		if part == "*" && i == len(parts)-1 {
			continue
		}
		if !resourceSegment(part) {
			return false
		}
	}
	return true
}

func resourceSegment(s string) bool {
	if s == "" {
		return false
	}
	var decoded strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' {
			if i+2 >= len(s) {
				return false
			}
			hi, lo := strings.IndexByte(upperHex, s[i+1]), strings.IndexByte(upperHex, s[i+2])
			if hi < 0 || lo < 0 {
				return false
			}
			c = byte(hi*16 + lo)
			i += 2
			if strings.IndexByte(resourceChars, c) >= 0 {
				return false
			}
		} else if strings.IndexByte(resourceChars, c) < 0 {
			return false
		}
		decoded.WriteByte(c)
	}
	return utf8.ValidString(decoded.String())
}

func containsResource(parent, child string) bool {
	prefix, wildcard := strings.CutSuffix(parent, "*")
	return parent == "*" || parent == child || (wildcard && strings.HasSuffix(prefix, "/") && strings.HasPrefix(child, prefix))
}

func (g *parsed) narrows(parent *parsed) bool {
	if g.iss != parent.aud || g.use != parent.use || !subset(g.act, parent.act) ||
		!containsResource(parent.res, g.res) || g.nbf < parent.nbf || g.exp > parent.exp ||
		(parent.to != nil && (g.to == nil || !subset(g.to, parent.to))) {
		return false
	}
	if parent.lim != nil {
		if g.lim["period"] != parent.lim["period"] {
			return false
		}
		for key, value := range parent.lim {
			if key != "period" {
				n, ok := g.lim[key].(int64)
				if !ok || n > value.(int64) {
					return false
				}
			}
		}
	}
	return true
}

type grantContext struct {
	At                              int64
	TimeProven                      bool
	Holder, Verifier, Use, Act, Res string
	TrustedRoots                    []string
}

type identity struct {
	Holder    string `json:"holder"`
	Person    string `json:"person"`
	Authority string `json:"authority"`
}

func verifyGrant(raw []byte, ctx grantContext, states stateStore) (identity, string) {
	if len(raw) > 8192 {
		return identity{}, "size"
	}
	v, reason := parseJSON(raw)
	if reason != "" {
		return identity{}, reason
	}
	var chain []*parsed
	for {
		if len(chain) == 3 {
			return identity{}, "depth"
		}
		o, _ := v.(object)
		g, reason := readGrant(o)
		if reason != "" {
			return identity{}, reason
		}
		chain = append(chain, g)
		v = o["par"]
		if v == nil {
			break
		}
	}

	audience := ctx.Holder
	for i, g := range chain {
		switch {
		case ctx.At < g.nbf-2*minute || ctx.At >= g.exp:
			return identity{}, "time"
		case g.aud != audience:
			return identity{}, "audience"
		case g.use != ctx.Use:
			return identity{}, "purpose"
		case !slices.Contains(g.act, ctx.Act):
			return identity{}, "action"
		case !containsResource(g.res, ctx.Res):
			return identity{}, "resource"
		case g.to != nil && !slices.Contains(g.to, ctx.Verifier):
			return identity{}, "verifier"
		case isRevoked(chain[i:], ctx, states):
			return identity{}, "revoked"
		case i+1 < len(chain) && !g.narrows(chain[i+1]):
			return identity{}, "attenuation"
		case !verify(g.key, signingString(g.wire, "sig", grantPrefix), g.sig):
			return identity{}, "signature"
		}
		audience = g.iss
	}
	authority := chain[len(chain)-1].iss
	person := authority
	for i := len(chain) - 1; i >= 0; i-- {
		if chain[i].rel == "guest" {
			if !slices.Contains(ctx.TrustedRoots, authority) {
				return identity{}, "untrusted-root"
			}
			person = chain[i].aud
		}
	}
	if reason := grantState(chain, ctx, states); reason != "" {
		return identity{}, reason
	}
	return identity{ctx.Holder, person, authority}, ""
}

func isRevoked(chain []*parsed, ctx grantContext, states stateStore) bool {
	g := chain[0]
	before := ctx.TimeProven && (g.use == "file-sign" || g.use == "agreement")
	for _, issuer := range chain {
		s := states[issuer.iss]
		if s == nil {
			continue
		}
		deviceAt, device := s.revokedDevice[g.aud]
		grantAt, grant := s.revokedGrant[g.id]
		if s.revocationOverflow || (device && (!before || ctx.At >= deviceAt)) ||
			(grant && (!before || ctx.At >= grantAt)) {
			return true
		}
		if _, retiredAt := states.succession(issuer.iss); retiredAt != nil && (!before || ctx.At >= *retiredAt) {
			return true
		}
	}
	return false
}

func grantState(chain []*parsed, ctx grantContext, states stateStore) string {
	required := ctx.Use == "tunnel" || ctx.Use == "agreement"
	if !required && ctx.Use != "file-sign" {
		return ""
	}
	for i := len(chain) - 1; i >= 0; i-- {
		g := chain[i]
		if i != len(chain)-1 && g.rel != "device" {
			continue
		}
		s := states[g.iss]
		var record *stateRecord
		if required && s != nil {
			record = s.recordAt(ctx.At)
		}
		switch {
		case required && record == nil:
			return "state-unavailable"
		case s != nil && s.evidence != nil:
			return "state-conflict"
		case required && record.ts < ctx.At-day:
			return "state-stale"
		case required && g.rel == "device" && !record.devices[g.aud]:
			return "device-unlisted"
		}
	}
	return ""
}
