package jsonx

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestT33ParseRejectsAmbiguousDocuments(t *testing.T) {
	for in, want := range map[string]error{
		`{"a":1,"a":2}`:                      ErrDuplicateKey,
		`{"a":{"b":1,"b":1}}`:                ErrDuplicateKey,
		`{"a":1,"\u0061":2}`:                 ErrDuplicateKey,
		"{\"a\":\"\xff\"}":                   ErrInvalidUTF8,
		`{"a":"\ud800"}`:                     ErrSurrogate,
		`{"a":"\udc00\ud800"}`:               ErrSurrogate,
		`{} {}`:                              ErrTrailing,
		strings.Repeat("[", 100):             ErrTooDeep,
		`"` + strings.Repeat("x", 300) + `"`: ErrTooLarge,
	} {
		if _, err := Parse([]byte(in), Limits{MaxBytes: 200, MaxDepth: 20}); !errors.Is(err, want) {
			t.Errorf("Parse(%.40q) = %v, want %v", in, err, want)
		}
	}
	for _, in := range []string{"", "{", `{"a"}`, `[1,]`, `nul`, `{"a":01}`, "{\"a\":\"\n\"}"} {
		if _, err := Parse([]byte(in), DefaultLimits); err == nil {
			t.Errorf("Parse(%q) succeeded", in)
		}
	}
	if _, err := Parse([]byte(`{"a":"\ud83d\ude00"}`), DefaultLimits); err != nil {
		t.Errorf("valid surrogate pair rejected: %v", err)
	}
}

func TestCanonicalMatchesRFC8785Examples(t *testing.T) {
	for in, want := range map[string]string{
		`{"b":2,"a":1}`:         `{"a":1,"b":2}`,
		` [ 1 , true , null ] `: `[1,true,null]`,
		`"\u20ac$\u000f\u000aA'\u0042\u0022\u005c\\\"\/"`: `"€$\u000f\nA'B\"\\\\\"/"`,
		`{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}`: "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"ö\":\"Latin Small Letter O With Diaeresis\",\"€\":\"Euro Sign\",\"😀\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}",
		`"<>&"`:      `"<>&"`,
		"\"\u2028\"": "\"\u2028\"",
	} {
		v, err := Parse([]byte(in), DefaultLimits)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		got, err := Canonical(v)
		if err != nil || string(got) != want {
			t.Errorf("Canonical(%s)\n got %s\nwant %s (%v)", in, got, want, err)
		}
	}
}

func TestCanonicalRestrictsNumbers(t *testing.T) {
	for _, in := range []string{"1.5", "1e3", "9007199254740992", "-9007199254740992"} {
		v, err := Parse([]byte(in), DefaultLimits)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := Canonical(v); err == nil {
			t.Errorf("Canonical(%s) = %s, want an error", in, got)
		}
	}
	v, err := Parse([]byte("[9007199254740991,-9007199254740991,0]"), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Canonical(v); err != nil || string(got) != "[9007199254740991,-9007199254740991,0]" {
		t.Errorf("%s %v", got, err)
	}
}

func TestDecodeStrictRejectsUnknownFields(t *testing.T) {
	var out struct {
		A int `json:"a"`
	}
	if err := DecodeStrict([]byte(`{"a":1,"b":2}`), DefaultLimits, &out); err == nil {
		t.Error("unknown field accepted")
	}
	if err := DecodeStrict([]byte(`{"a":1}`), DefaultLimits, &out); err != nil || out.A != 1 {
		t.Errorf("%v %+v", err, out)
	}
}

func TestIndentPreservesOrderAndNumbers(t *testing.T) {
	in := `{"z":1.50,"a":[],"m":{"k":1e5,"b":{}},"s":"<é>"}`
	v, err := Parse([]byte(in), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Indent(v)
	if err != nil {
		t.Fatal(err)
	}
	var flat bytes.Buffer
	if err := json.Compact(&flat, out); err != nil {
		t.Fatal(err)
	}
	if flat.String() != in {
		t.Errorf("got %s, want %s", flat.String(), in)
	}
}

func TestValueEditing(t *testing.T) {
	v := NewObject(Member{Key: "a", Value: NewString("1")})
	v.Set("a", NewString("2"))
	v.Set("b", NewArray(NewString("x")))
	if v.GetString("a") != "2" || len(v.Get("b").Items) != 1 || v.Get("c") != nil || v.GetString("b") != "" {
		t.Errorf("unexpected value %+v", v)
	}
	var none *Value
	if none.Get("a") != nil || none.GetString("a") != "" {
		t.Error("nil value is not safe to read")
	}
}

func FuzzCanonical(f *testing.F) {
	for _, s := range []string{`{"b":[1,2,{"a":null}],"a":"\u00e9"}`, `[]`, `"\ud83d\ude00"`, `{"a":1,"a":2}`, `[[[[]]]]`, `-0`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := Parse(data, Limits{MaxBytes: 1 << 16, MaxDepth: 32})
		if err != nil {
			return
		}
		if !json.Valid(data) {
			t.Fatalf("accepted invalid JSON %q", data)
		}
		first, err := Canonical(v)
		if err != nil {
			return
		}
		again, err := Parse(first, Limits{MaxBytes: 1 << 20, MaxDepth: 32})
		if err != nil {
			t.Fatalf("canonical form %q does not parse: %v", first, err)
		}
		second, err := Canonical(again)
		if err != nil || !bytes.Equal(first, second) {
			t.Fatalf("canonical form is not stable: %q %q %v", first, second, err)
		}
		pretty, err := Indent(v)
		if err != nil {
			t.Fatal(err)
		}
		reread, err := Parse(pretty, Limits{MaxBytes: 1 << 22, MaxDepth: 32})
		if err != nil {
			t.Fatalf("indented form %q does not parse: %v", pretty, err)
		}
		if third, err := Canonical(reread); err != nil || !bytes.Equal(first, third) {
			t.Fatalf("indenting changed the content: %q %q %v", first, third, err)
		}
	})
}

func TestParseTimeDoesNotDependOnKeyLength(t *testing.T) {
	const n = 300_000
	doc := []byte(`{"` + strings.Repeat("k", n) + `":[` + strings.Repeat("0,", n) + `0]}`)
	start := time.Now()
	if _, err := Parse(doc, DefaultLimits); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("a %d byte document took %v", len(doc), took)
	}
}

func TestParseErrorsNameTheLocation(t *testing.T) {
	_, err := Parse([]byte(`{"a":[0,{"b":{"c":1,"c":2}}]}`), DefaultLimits)
	if !errors.Is(err, ErrDuplicateKey) || !strings.Contains(err.Error(), `"c" at $.a[1].b`) {
		t.Errorf("%v", err)
	}
	long := strings.Repeat("k", 5000)
	_, err = Parse([]byte(`{"`+long+`":{"`+long+`":1,"`+long+`":2}}`), DefaultLimits)
	if !errors.Is(err, ErrDuplicateKey) || len(err.Error()) > 1000 {
		t.Errorf("%d byte error", len(err.Error()))
	}
}

func TestWrittenDocumentsHoldNoTerminalControls(t *testing.T) {
	const text = "a\u009b31mred\u009c\x7f\u202eback\u2069 é 世界"
	in := map[string]string{"k": text}
	parsed, err := Parse([]byte(`{"k":"`+text+`"}`), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	for name, write := range map[string]func() ([]byte, error){
		"indent": func() ([]byte, error) { return MarshalIndent(in) },
		"line":   func() ([]byte, error) { return MarshalLine(in) },
		"value":  func() ([]byte, error) { return Indent(parsed) },
	} {
		data, err := write()
		if err != nil {
			t.Fatal(err)
		}
		if bytes.ContainsFunc(data, terminalControl) || !bytes.Contains(data, []byte(`\u009b31m`)) || !bytes.Contains(data, []byte("é 世界")) {
			t.Errorf("%s: %q", name, data)
		}
		var back map[string]string
		if err := json.Unmarshal(data, &back); err != nil || back["k"] != text {
			t.Errorf("%s: %q %v", name, back["k"], err)
		}
	}
	canonical, err := CanonicalOf(in)
	if err != nil || string(canonical) != `{"k":"`+text+`"}` {
		t.Errorf("the canonical form changed: %q %v", canonical, err)
	}
}
