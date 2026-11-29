package stablejson

import (
	"encoding/json"
	"math"
	"testing"
)

func TestStableJSONEdgeCases(t *testing.T) {
	cases := []struct {
		input    any
		expected string
	}{
		{math.Copysign(0, -1), "0"}, {1e-6, "0.000001"}, {1e-7, "1e-7"}, {1e20, "100000000000000000000"}, {1e21, "1e+21"}, {-1e-7, "-1e-7"}, {2.0, "2"},
		{"<>&\u2028\u2029", "\"<>&\u2028\u2029\""},
		{map[string]any{"𐀀": float64(1), "\ue000": float64(2)}, "{\"\ue000\":2,\"𐀀\":1}"},
	}
	for _, test := range cases {
		data, err := Marshal(test.input)
		if err != nil || string(data) != test.expected {
			t.Fatalf("%v => %s expected %s, %v", test.input, data, test.expected, err)
		}
	}
	var controls []byte
	for i := 0; i < 32; i++ {
		controls = append(controls, byte(i))
	}
	data, err := Marshal(string(controls))
	if err != nil {
		t.Fatal(err)
	}
	var roundtrip string
	if err := json.Unmarshal(data, &roundtrip); err != nil || roundtrip != string(controls) {
		t.Fatal("制御文字の引用が不正")
	}
	for _, bad := range []any{math.NaN(), math.Inf(1), string([]byte{255})} {
		if _, err := Marshal(bad); err == nil {
			t.Fatal("不正な JSON 値を受理")
		}
	}
}
