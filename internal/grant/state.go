package grant

import (
	"crypto/ed25519"
	"maps"
	"slices"
)

type predecessor struct {
	root string
	at   int64
}

type stateRecord struct {
	wire                        object
	root                        string
	key                         ed25519.PublicKey
	sig                         []byte
	seq, ts                     int64
	prev, next, digest          string
	pred                        predecessor
	devices                     map[string]bool
	revokedDevice, revokedGrant revocations
}

type revocations map[string]int64

func readState(raw []byte) (*stateRecord, string) {
	if len(raw) > 49152 {
		return nil, "size"
	}
	v, reason := parseJSON(raw)
	if reason != "" {
		return nil, reason
	}
	o, _ := v.(object)
	if !fields(o, "t v root seq ts prev next pred devices revoked sig", "") ||
		o["t"] != "mist-state" || o["v"] != int64(1) || !natural(o["seq"]) ||
		o["seq"] == int64(0) || !natural(o["ts"]) {
		return nil, "schema"
	}
	r := &stateRecord{
		wire: o, root: str(o["root"]), key: didKey(o["root"]), sig: signature(o["sig"]),
		seq: o["seq"].(int64), ts: o["ts"].(int64), prev: str(o["prev"]), next: str(o["next"]),
	}
	if r.key == nil || r.sig == nil ||
		(r.seq == 1 && o["prev"] != nil) || (r.seq > 1 && !lowerHex(o["prev"], 64)) ||
		(o["next"] != nil && !lowerHex(o["next"], 64)) {
		return nil, "schema"
	}
	if o["pred"] != nil {
		p, _ := o["pred"].(object)
		if !fields(p, "root at", "") || didKey(p["root"]) == nil || p["root"] == r.root || !natural(p["at"]) {
			return nil, "schema"
		}
		r.pred = predecessor{str(p["root"]), p["at"].(int64)}
	}
	revoked, _ := o["revoked"].(object)
	if !fields(revoked, "devices grants", "") {
		return nil, "schema"
	}
	maxTime := r.ts + 5*minute
	r.revokedDevice = readRevocations(revoked["devices"], "did", 256, maxTime)
	r.revokedGrant = readRevocations(revoked["grants"], "id", 128, maxTime)
	if _, selfRevoked := r.revokedDevice[r.root]; selfRevoked || r.revokedDevice == nil || r.revokedGrant == nil {
		return nil, "schema"
	}
	devices, ok := o["devices"].([]any)
	if !ok || len(devices) > 64 {
		return nil, "schema"
	}
	r.devices = make(map[string]bool, len(devices))
	last := ""
	for _, v := range devices {
		d, _ := v.(object)
		did := str(d["did"])
		_, revoked := r.revokedDevice[did]
		if !fields(d, "did kind added", "") || didKey(d["did"]) == nil ||
			did <= last || did == r.root || revoked || (d["kind"] != "browser" && d["kind"] != "native") ||
			!natural(d["added"]) || d["added"].(int64) > maxTime {
			return nil, "schema"
		}
		r.devices[did] = true
		last = did
	}
	return r, ""
}

func readRevocations(v any, field string, max int, maxTime int64) revocations {
	items, ok := v.([]any)
	if !ok || len(items) > max {
		return nil
	}
	out := make(revocations, len(items))
	last := ""
	for _, item := range items {
		o, _ := item.(object)
		key := str(o[field])
		if !fields(o, field+" at", "") || key <= last || !natural(o["at"]) || o["at"].(int64) > maxTime {
			return nil
		}
		if (field == "did" && didKey(key) == nil) || (field == "id" && !lowerHex(key, 32)) {
			return nil
		}
		out[key] = o["at"].(int64)
		last = key
	}
	return out
}

func (r *stateRecord) signed() bool {
	return verify(r.key, signingString(r.wire, "sig", statePrefix), r.sig)
}

type stateStore map[string]*rootState

// rootState は渡された記録をすべて持つ。古い合意の確認には、その時点の記録が要るため間引かない。
type rootState struct {
	records                     map[int64]*stateRecord
	evidence                    map[string]*stateRecord
	latest                      *stateRecord
	revokedDevice, revokedGrant revocations
	revocationOverflow          bool
	next                        map[string]bool
	pred                        map[string]int64
}

func (s stateStore) ingest(raw []byte, known []string, now int64) (outcome, digestValue, reason string) {
	r, reason := readState(raw)
	if reason != "" {
		return "", "", reason
	}
	if !slices.Contains(known, r.root) {
		prior := s[r.pred.root]
		if prior == nil {
			return "", "", "unknown-root"
		}
		if !prior.next[digest(r.root)] {
			return "", "", "succession"
		}
	}
	if !r.signed() {
		return "", "", "signature"
	}
	if r.ts > now+5*minute {
		return "", "", "future-ts"
	}
	r.digest = digest(canonical(r.wire))
	root := s[r.root]
	if root == nil {
		if len(s) >= 1024 {
			return "", "", "root-limit"
		}
		root = &rootState{
			records:       make(map[int64]*stateRecord),
			revokedDevice: revocations{}, revokedGrant: revocations{},
			next: make(map[string]bool), pred: make(map[string]int64),
		}
		s[r.root] = root
	}
	if old := root.records[r.seq]; (old != nil && old.digest == r.digest) || root.evidence[r.digest] != nil {
		return "duplicate", r.digest, ""
	}
	deviceOverflow := root.revokedDevice.add(r.revokedDevice)
	grantOverflow := root.revokedGrant.add(r.revokedGrant)
	root.revocationOverflow = root.revocationOverflow || deviceOverflow || grantOverflow
	if r.next != "" {
		root.next[r.next] = true
	}
	if r.pred.root != "" {
		if at, seen := root.pred[r.pred.root]; !seen || r.pred.at < at {
			root.pred[r.pred.root] = r.pred.at
		}
	}
	if old := root.conflictingRecord(r); old != nil {
		if root.evidence == nil {
			root.evidence = map[string]*stateRecord{old.digest: old, r.digest: r}
		}
		return "conflict", r.digest, ""
	}

	root.records[r.seq] = r
	outcome = "stale"
	if root.latest == nil || r.seq > root.latest.seq {
		root.latest = r
		outcome = "updated"
	}
	return outcome, r.digest, ""
}

func (s stateStore) succession(root string) ([]string, *int64) {
	successors := []string{}
	var retiredAt *int64
	if prior := s[root]; prior != nil && len(prior.next) != 0 {
		for did, candidate := range s {
			if at, seen := candidate.pred[root]; seen && prior.next[digest(did)] {
				successors = append(successors, did)
				if retiredAt == nil || at < *retiredAt {
					retiredAt = &at
				}
			}
		}
	}
	slices.Sort(successors)
	return successors, retiredAt
}

func (s *rootState) conflictingRecord(r *stateRecord) *stateRecord {
	for _, seq := range slices.Sorted(maps.Keys(s.records)) {
		old := s.records[seq]
		if old.seq == r.seq || old.pred != r.pred {
			return old
		}
		earlier, later := old, r
		if earlier.seq > later.seq {
			earlier, later = later, earlier
		}
		if (earlier.seq+1 == later.seq && earlier.digest != later.prev) ||
			(earlier.next != "" && earlier.next != later.next) {
			return old
		}
	}
	return nil
}

func (s *rootState) recordAt(at int64) *stateRecord {
	var best *stateRecord
	for seq, r := range s.records {
		if r.ts <= at+5*minute && (best == nil || seq > best.seq) {
			best = r
		}
	}
	return best
}

func (r revocations) add(in revocations) bool {
	const limit = 1024
	for key, at := range in {
		if old, ok := r[key]; !ok || at < old {
			r[key] = at
		}
	}
	if len(r) <= limit {
		return false
	}
	// The root's Grants stay invalid after overflow. Retain a deterministic subset.
	for _, key := range slices.Sorted(maps.Keys(r))[limit:] {
		delete(r, key)
	}
	return true
}
