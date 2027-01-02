package jstream

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"
)

func mkReader(s string) *bytes.Reader { return bytes.NewReader([]byte(s)) }

func TestDecoderSimple(t *testing.T) {
	var (
		counter int
		mv      *MetaValue
		body    = `[{"bio":"bada bing bada boom","id":1,"name":"Charles","falseVal":false}]`
	)

	decoder := NewDecoder(mkReader(body), 1)

	for mv = range decoder.Stream() {
		counter++
		t.Logf("depth=%d offset=%d len=%d (%v)", mv.Depth, mv.Offset, mv.Length, mv.Value)
	}

	if err := decoder.Err(); err != nil {
		t.Fatalf("decoder error: %s", err)
	}
}

func TestDecoderNested(t *testing.T) {
	var (
		counter int
		mv      *MetaValue
		body    = `{
  "1": {
    "bio": "bada bing bada boom",
    "id": 0,
    "name": "Roberto",
    "nested1": {
      "bio": "utf16 surrogate (\ud834\udcb2)\n\u201cutf 8\u201d",
      "id": 1.5,
      "name": "Roberto*Maestro",
      "nested2": { "nested2arr": [0,1,2], "nested3": {
        "nested4": { "depth": "recursion" }}
			}
		}
  },
  "2": {
    "nullfield": null,
    "id": -2
  }
}`
	)

	decoder := NewDecoder(mkReader(body), 2)

	for mv = range decoder.Stream() {
		counter++
		t.Logf("depth=%d offset=%d len=%d (%v)", mv.Depth, mv.Offset, mv.Length, mv.Value)
	}

	if err := decoder.Err(); err != nil {
		t.Fatalf("decoder error: %s", err)
	}
}

func TestDecoderFlat(t *testing.T) {
	var (
		counter int
		mv      *MetaValue
		body    = `[
  "1st test string",
  "Roberto*Maestro", "Charles",
  0, null, false,
  1, 2.5
]`
		expected = []struct {
			Value     any
			ValueType ValueType
		}{
			{
				"1st test string",
				String,
			},
			{
				"Roberto*Maestro",
				String,
			},
			{
				"Charles",
				String,
			},
			{
				0.0,
				Number,
			},
			{
				nil,
				Null,
			},
			{
				false,
				Boolean,
			},
			{
				1.0,
				Number,
			},
			{
				2.5,
				Number,
			},
		}
	)

	decoder := NewDecoder(mkReader(body), 1)

	for mv = range decoder.Stream() {
		if mv.Value != expected[counter].Value {
			t.Fatalf("got %v, expected: %v", mv.Value, expected[counter])
		}
		if mv.ValueType != expected[counter].ValueType {
			t.Fatalf("got %v value type, expected: %v value type", mv.ValueType, expected[counter].ValueType)
		}
		counter++
		t.Logf("depth=%d offset=%d len=%d (%v)", mv.Depth, mv.Offset, mv.Length, mv.Value)
	}

	if err := decoder.Err(); err != nil {
		t.Fatalf("decoder error: %s", err)
	}
}

func TestDecoderPreserveLargeInts(t *testing.T) {
	const numbers = "9007199254740991 9007199254740992 -9007199254740993 2.0 -1e+2 9223372036854775807 -9223372036854775808"
	d := NewDecoder(mkReader(numbers), 0).PreserveLargeInts()
	var got []any
	for mv := range d.Stream() {
		got = append(got, mv.Value)
	}
	want := []any{9007199254740991.0, int64(1 << 53), int64(-9007199254740993), 2.0, -100.0, int64(math.MaxInt64), int64(math.MinInt64)}
	if d.Err() != nil || !slices.Equal(got, want) {
		t.Fatalf("got %#v (%v), want %#v", got, d.Err(), want)
	}
}

func TestDecoderExponents(t *testing.T) {
	for _, input := range []string{
		"1e-7", "1e-07", "1.5e-10", "-1.5e-10", "1e+21", "1E+21", "1E-7", "2.5e+3", "6.02214076e+23",
		"1.7976931348623157e+308", "2.2250738585072014e-308", "0e+0", "1e-0", "1e7", "1.5E10", "0.000001", "-3.25",
	} {
		t.Run(input, func(t *testing.T) {
			want, err := strconv.ParseFloat(input, 64)
			if err != nil {
				t.Fatal(err)
			}
			decoder := NewDecoder(mkReader("["+input+", "+input+"]"), 1)
			count := 0
			for mv := range decoder.Stream() {
				count++
				if mv.ValueType != Number || mv.Value != want {
					t.Errorf("got %v (%v), want %v", mv.Value, mv.ValueType, want)
				}
			}
			if err := decoder.Err(); err != nil {
				t.Fatal(err)
			}
			if count != 2 {
				t.Fatalf("got %d values, want 2", count)
			}
		})
	}
}

func TestDecoderNumberAtEOF(t *testing.T) {
	for _, test := range []struct {
		number string
		pad    int
		want   float64
	}{
		{"0", 0, 0},
		{"9007199254740993", 0, 1 << 53},
		{"-1.5", 0, -1.5},
		{"1e-7", 0, 1e-7},
		// The first exponent digit starts a new scanner buffer.
		{"6.02E+23", chunk - len("6.02E+"), 6.02e+23},
	} {
		input := strings.Repeat(" ", test.pad) + test.number
		d := NewDecoder(mkReader(input), 0)
		count := 0
		for mv := range d.Stream() {
			count++
			if mv.Value != test.want || mv.Offset != test.pad || mv.Length != len(test.number) {
				t.Errorf("%s: got %+v, want %g at offset %d with length %d", test.number, mv, test.want, test.pad, len(test.number))
			}
		}
		if count != 1 || d.Err() != nil {
			t.Errorf("%s: got %d values, %v", test.number, count, d.Err())
		}
	}
}

func TestDecoderInterruptedExponent(t *testing.T) {
	// The prefix could be a valid number, but the read failed before a delimiter.
	for _, r := range []io.Reader{
		iotest.TimeoutReader(mkReader("1e-7")),
		iotest.DataErrReader(iotest.TimeoutReader(mkReader("1e-7"))),
	} {
		d := NewDecoder(r, 0)
		for mv := range d.Stream() {
			t.Errorf("unexpected partial number: %v", mv.Value)
		}
		if err, ok := d.Err().(DecoderError); !ok || err.ReaderErr() != iotest.ErrTimeout {
			t.Errorf("expected underlying read error, got %v", d.Err())
		}
	}
}

func TestDecoderRejectsEmptyExponents(t *testing.T) {
	for _, input := range []string{"1e", "1e+", "1e-", "1e-x", "1e+-7"} {
		t.Run(input, func(t *testing.T) {
			decoder := NewDecoder(mkReader("["+input+"]"), 1)
			for range decoder.Stream() {
			}
			if decoder.Err() == nil {
				t.Fatal("want an error")
			}
		})
	}
}

func TestDecoderMultiDoc(t *testing.T) {
	var (
		counter int
		mv      *MetaValue
		body    = `{ "bio": "bada bing bada boom", "id": 1, "name": "Charles" }
{ "bio": "bada bing bada boom", "id": 2, "name": "Charles" }
{ "bio": "bada bing bada boom", "id": 3, "name": "Charles" }
{ "bio": "bada bing bada boom", "id": 4, "name": "Charles" }
{ "bio": "bada bing bada boom", "id": 5, "name": "Charles" }
`
	)

	decoder := NewDecoder(mkReader(body), 0)

	for mv = range decoder.Stream() {
		if mv.ValueType != Object {
			t.Fatalf("got %v value type, expected: Object value type", mv.ValueType)
		}
		counter++
		t.Logf("depth=%d offset=%d len=%d (%v)", mv.Depth, mv.Offset, mv.Length, mv.Value)
	}
	if err := decoder.Err(); err != nil {
		t.Fatalf("decoder error: %s", err)
	}
	if counter != 5 {
		t.Fatalf("expected 5 items, got %d", counter)
	}

	// test at depth level 1
	counter = 0
	kvcounter := 0
	decoder = NewDecoder(mkReader(body), 1)

	for mv = range decoder.Stream() {
		switch mv.Value.(type) {
		case KV:
			kvcounter++
		default:
			counter++
		}
		t.Logf("depth=%d offset=%d len=%d (%v)", mv.Depth, mv.Offset, mv.Length, mv.Value)
	}
	if err := decoder.Err(); err != nil {
		t.Fatalf("decoder error: %s", err)
	}
	if kvcounter != 0 {
		t.Fatalf("expected 0 keyvalue items, got %d", kvcounter)
	}
	if counter != 15 {
		t.Fatalf("expected 15 items, got %d", counter)
	}

	// test at depth level 1 w/ emitKV
	counter = 0
	kvcounter = 0
	decoder = NewDecoder(mkReader(body), 1).EmitKV()

	for mv = range decoder.Stream() {
		switch mv.Value.(type) {
		case KV:
			kvcounter++
		default:
			counter++
		}
		t.Logf("depth=%d offset=%d len=%d (%v)", mv.Depth, mv.Offset, mv.Length, mv.Value)
	}
	if err := decoder.Err(); err != nil {
		t.Fatalf("decoder error: %s", err)
	}
	if kvcounter != 15 {
		t.Fatalf("expected 15 keyvalue items, got %d", kvcounter)
	}
	if counter != 0 {
		t.Fatalf("expected 0 items, got %d", counter)
	}
}

func TestDecoderReaderFailure(t *testing.T) {
	var (
		failAfter = 900
		mockData  = byte('[')
	)

	r := newMockReader(failAfter, mockData)
	decoder := NewDecoder(r, -1)

	for mv := range decoder.Stream() {
		t.Logf("depth=%d offset=%d len=%d (%v)", mv.Depth, mv.Offset, mv.Length, mv.Value)
	}

	err := decoder.Err()
	t.Logf("got error: %s", err)
	if err == nil {
		t.Fatalf("missing expected decoder error")
	}

	derr, ok := err.(DecoderError)
	if !ok {
		t.Fatalf("expected error of type DecoderError, got %T", err)
	}

	if derr.ReaderErr() == nil {
		t.Fatalf("missing expected underlying reader error")
	}
}

func TestDecoderMaxDepth(t *testing.T) {
	tests := []struct {
		input    string
		maxDepth int
		mustFail bool
	}{
		// No limit
		{input: `[{"bio":"bada bing bada boom","id":1,"name":"Charles","falseVal":false}]`, maxDepth: 0, mustFail: false},
		// Array + object = depth 2 = false
		{input: `[{"bio":"bada bing bada boom","id":1,"name":"Charles","falseVal":false}]`, maxDepth: 1, mustFail: true},
		// Depth 2 = ok
		{input: `[{"bio":"bada bing bada boom","id":1,"name":"Charles","falseVal":false}]`, maxDepth: 2, mustFail: false},
		// Arrays:
		{input: `[[[[[[[[[[[[[[[[[[[[[["ok"]]]]]]]]]]]]]]]]]]]]]]`, maxDepth: 2, mustFail: true},
		{input: `[[[[[[[[[[[[[[[[[[[[[["ok"]]]]]]]]]]]]]]]]]]]]]]`, maxDepth: 10, mustFail: true},
		{input: `[[[[[[[[[[[[[[[[[[[[[["ok"]]]]]]]]]]]]]]]]]]]]]]`, maxDepth: 100, mustFail: false},
		// Objects:
		{input: `{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"ok":false}}}}}}}}}}}}}}}}}}}}}}`, maxDepth: 2, mustFail: true},
		{input: `{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"ok":false}}}}}}}}}}}}}}}}}}}}}}`, maxDepth: 10, mustFail: true},
		{input: `{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"ok":false}}}}}}}}}}}}}}}}}}}}}}`, maxDepth: 100, mustFail: false},
	}

	for _, test := range tests {
		decoder := NewDecoder(mkReader(test.input), 0).MaxDepth(test.maxDepth)
		var mv *MetaValue
		for mv = range decoder.Stream() {
			t.Logf("depth=%d offset=%d len=%d (%v)", mv.Depth, mv.Offset, mv.Length, mv.Value)
		}

		err := decoder.Err()
		if test.mustFail && err != ErrMaxDepth {
			t.Fatalf("missing expected decoder error, got %q", err)
		}
		if !test.mustFail && err != nil {
			t.Fatalf("unexpected error: %q", err)
		}
	}
}

func TestDecoderMaxValues(t *testing.T) {
	// The object, array, two elements and empty object count as five values.
	const input = `{"items":[null,2],"meta":{}}`
	for _, test := range []struct {
		limit   int
		records int
		err     error
	}{
		{-1, 1, nil},
		{0, 1, nil},
		{5, 1, nil},
		{4, 0, ErrMaxValues},
	} {
		d := NewDecoder(mkReader(input), 0).ObjectAsKVS().MaxValues(test.limit)
		var records int
		for range d.Stream() {
			records++
		}
		if records != test.records || d.Err() != test.err {
			t.Errorf("limit %d: got %d records, %v, want %d records, %v", test.limit, records, d.Err(), test.records, test.err)
		}
	}
}

func TestDecoderMaxValuesWindow(t *testing.T) {
	// With one buffered record, count three consecutive records at a time.
	// The first two windows contain six values each, the last contains seven.
	d := NewDecoder(mkReader(`[1,2] true [3] [4,5] [6]`), 0).MaxValues(6)
	d.metaCh = make(chan *MetaValue, 1)
	var records int
	for range d.Stream() {
		records++
	}
	if records != 4 || d.Err() != ErrMaxValues {
		t.Fatalf("got %d records, %v, want four complete records and ErrMaxValues", records, d.Err())
	}
}

func TestDecoderMaxValuesStopsScanner(t *testing.T) {
	// The scanner must finish even with another chunk ready to deliver.
	synctest.Test(t, func(t *testing.T) {
		input := `{"id":1}` + strings.Repeat(" ", chunk)
		d := NewDecoder(mkReader(input), 0).MaxValues(1)
		for range d.Stream() {
			t.Error("unexpected partial object")
		}
		if err := d.Err(); err != ErrMaxValues {
			t.Fatalf("got %v, want ErrMaxValues", err)
		}
	})
}

func TestKVSMarshalJSON(t *testing.T) {
	kvs := KVS{
		{Key: "z", Value: KVS{{Key: "a\"b\\c\n", Value: []any{true, 1.5, "<x>"}}}},
		{Key: "a", Value: []any{nil, []any{KVS{{Key: "名字", Value: "雪"}}}, []any{}, []any(nil)}},
		{Key: "z", Value: KVS(nil)},
	}
	const want = `{"z":{"a\"b\\c\n":[true,1.5,"\u003cx\u003e"]},"a":[null,[{"名字":"雪"}],[],null],"z":{}}`
	got, err := json.Marshal(kvs)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestKVSMarshalJSONError(t *testing.T) {
	kvs := KVS{{Key: "readings", Value: []any{1, KVS{{Key: "value", Value: math.NaN()}}}}}
	if got, err := kvs.MarshalJSON(); err == nil || got != nil {
		t.Fatalf("expected an error and no partial JSON, got %s, %v", got, err)
	}
}

func TestKVSMarshalJSONAllocations(t *testing.T) {
	// Compare the same number of keys, allowing for buffer growth but
	// not a fresh output buffer for each nested object.
	const levels = 16
	var flat, nested KVS
	for range levels {
		flat = append(flat, KV{Key: "item", Value: nil})
		nested = KVS{{Key: "item", Value: []any{nested}}}
	}
	allocs := func(kvs KVS) float64 {
		return testing.AllocsPerRun(50, func() {
			if _, err := kvs.MarshalJSON(); err != nil {
				t.Fatal(err)
			}
		})
	}
	if base, got := allocs(flat), allocs(nested); got > base+levels/2 {
		t.Fatalf("nested object used %.0f allocations, flat object used %.0f", got, base)
	}
}

func TestDecoderReadErrorBetweenValues(t *testing.T) {
	for _, r := range []io.Reader{
		iotest.TimeoutReader(mkReader("{}\n")),
		iotest.DataErrReader(iotest.TimeoutReader(mkReader("{}\n"))),
	} {
		d := NewDecoder(r, 0)
		n := 0
		for range d.Stream() {
			n++
		}
		if err, ok := d.Err().(DecoderError); n != 1 || !ok || err.ReaderErr() != iotest.ErrTimeout {
			t.Errorf("got %d values and %v, want one complete value followed by the read error", n, d.Err())
		}
	}
}
