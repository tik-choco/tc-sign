package sign

import (
	"slices"
	"sort"
	"time"
)

// DisplayZone は検証ページで日時を表示する時間帯です。
type DisplayZone interface {
	Name() string             // IANA の名前。分からなければ空文字。
	OffsetAt(t time.Time) int // その時点の UTC からの時差(秒、東が正)。
}

type locationZone struct {
	loc *time.Location
}

// LocationZone は time.Location を表示用の時間帯に変換します。nil は UTC として扱います。
func LocationZone(loc *time.Location) DisplayZone {
	if loc == nil {
		loc = time.UTC
	}
	return locationZone{loc: loc}
}

func (z locationZone) Name() string {
	name := z.loc.String()
	if name == "Local" {
		return ""
	}
	return name
}

func (z locationZone) OffsetAt(t time.Time) int {
	_, offset := t.In(z.loc).Zone()
	return offset
}

type zoneChange = struct {
	FromUnixMs    int64
	OffsetMinutes int
}

type tableZone struct {
	name    string
	changes []zoneChange
}

// TableZone は時差の変わり目の表から表示用の時間帯を作ります。
// 表は時刻の昇順で、最初の行より前にもその行の時差を使います。空の表では時差は 0 です。
func TableZone(name string, changes []zoneChange) DisplayZone {
	return tableZone{name: name, changes: slices.Clone(changes)}
}

func (z tableZone) Name() string { return z.name }

func (z tableZone) OffsetAt(t time.Time) int {
	if len(z.changes) == 0 {
		return 0
	}
	ms := t.UnixMilli()
	next := sort.Search(len(z.changes), func(i int) bool {
		return z.changes[i].FromUnixMs > ms
	})
	return z.changes[max(0, next-1)].OffsetMinutes * 60
}
