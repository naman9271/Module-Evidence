package jsonx

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"
)

type Kind int

const (
	Null Kind = iota
	Bool
	Number
	String
	Array
	Object
)

type Member struct {
	Key   string
	Value *Value
}

type Value struct {
	Kind    Kind
	Bool    bool
	Number  string
	Str     string
	Items   []*Value
	Members []Member
}

type Limits struct {
	MaxBytes int64
	MaxDepth int
}

var DefaultLimits = Limits{MaxBytes: 64 << 20, MaxDepth: 64}

var (
	ErrTooLarge     = errors.New("json document exceeds size limit")
	ErrTooDeep      = errors.New("json document exceeds nesting limit")
	ErrDuplicateKey = errors.New("duplicate object key")
	ErrInvalidUTF8  = errors.New("json document is not valid UTF-8")
	ErrSurrogate    = errors.New("json string contains an unpaired surrogate escape")
	ErrTrailing     = errors.New("unexpected data after json document")
)

func Parse(data []byte, limits Limits) (*Value, error) {
	if limits.MaxBytes > 0 && int64(len(data)) > limits.MaxBytes {
		return nil, fmt.Errorf("%w (%d bytes, limit %d)", ErrTooLarge, len(data), limits.MaxBytes)
	}
	if !utf8.Valid(data) {
		return nil, ErrInvalidUTF8
	}
	if err := checkDepth(data, limits.MaxDepth); err != nil {
		return nil, err
	}
	if err := checkSurrogates(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := parseValue(dec, nil)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrTrailing
	}
	return v, nil
}

const maxLocation = 200

type location struct {
	parent *location
	key    string
	index  int
}

func (l *location) String() string {
	var parts []string
	for ; l != nil; l = l.parent {
		part := "." + l.key
		if l.index >= 0 {
			part = fmt.Sprintf("[%d]", l.index)
		}
		parts = append(parts, part)
	}
	slices.Reverse(parts)
	var out strings.Builder
	out.WriteByte('$')
	for _, part := range parts {
		if out.Len()+len(part) > maxLocation {
			out.WriteString("...")
			break
		}
		out.WriteString(part)
	}
	return out.String()
}

func shorten(key string) string {
	if len(key) <= maxLocation {
		return key
	}
	return strings.ToValidUTF8(key[:maxLocation], "") + "..."
}

func parseValue(dec *json.Decoder, at *location) (*Value, error) {
	tok, err := dec.Token()
	if err != nil {
		if err == io.EOF {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	switch t := tok.(type) {
	case nil:
		return &Value{Kind: Null}, nil
	case bool:
		return &Value{Kind: Bool, Bool: t}, nil
	case json.Number:
		return &Value{Kind: Number, Number: t.String()}, nil
	case string:
		return &Value{Kind: String, Str: t}, nil
	case json.Delim:
		if t == '[' {
			return parseArray(dec, at)
		}
		if t == '{' {
			return parseObject(dec, at)
		}
	}
	return nil, fmt.Errorf("unexpected token %v at %s", tok, at)
}

func parseArray(dec *json.Decoder, at *location) (*Value, error) {
	v := &Value{Kind: Array}
	here := &location{parent: at}
	for i := 0; dec.More(); i++ {
		here.index = i
		item, err := parseValue(dec, here)
		if err != nil {
			return nil, err
		}
		v.Items = append(v.Items, item)
	}
	if _, err := dec.Token(); err != nil {
		return nil, unexpectedEOF(err)
	}
	return v, nil
}

func parseObject(dec *json.Decoder, at *location) (*Value, error) {
	v := &Value{Kind: Object}
	here := &location{parent: at, index: -1}
	seen := make(map[string]struct{})
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, unexpectedEOF(err)
		}
		key, ok := tok.(string)
		if !ok {
			return nil, fmt.Errorf("non-string object key at %s", at)
		}
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("%w %q at %s", ErrDuplicateKey, shorten(key), at)
		}
		seen[key] = struct{}{}
		here.key = key
		child, err := parseValue(dec, here)
		if err != nil {
			return nil, err
		}
		v.Members = append(v.Members, Member{Key: key, Value: child})
	}
	if _, err := dec.Token(); err != nil {
		return nil, unexpectedEOF(err)
	}
	return v, nil
}

func unexpectedEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

func checkDepth(data []byte, limit int) error {
	if limit <= 0 {
		return nil
	}
	depth := 0
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			switch c {
			case '\\':
				i++
			case '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > limit {
				return fmt.Errorf("%w (%d)", ErrTooDeep, limit)
			}
		case '}', ']':
			depth--
		}
	}
	return nil
}

func checkSurrogates(data []byte) error {
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		if i+1 >= len(data) || data[i+1] != 'u' {
			i++
			continue
		}
		unit, ok := hexUnit(data, i+2)
		if !ok {
			i++
			continue
		}
		switch {
		case unit >= 0xDC00 && unit <= 0xDFFF:
			return ErrSurrogate
		case unit >= 0xD800 && unit <= 0xDBFF:
			if i+7 >= len(data) || data[i+6] != '\\' || data[i+7] != 'u' {
				return ErrSurrogate
			}
			low, ok := hexUnit(data, i+8)
			if !ok || low < 0xDC00 || low > 0xDFFF {
				return ErrSurrogate
			}
			i += 11
		default:
			i += 5
		}
	}
	return nil
}

func hexUnit(data []byte, at int) (int, bool) {
	if at+4 > len(data) {
		return 0, false
	}
	n := 0
	for _, c := range data[at : at+4] {
		n <<= 4
		switch {
		case c >= '0' && c <= '9':
			n |= int(c - '0')
		case c >= 'a' && c <= 'f':
			n |= int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			n |= int(c-'A') + 10
		default:
			return 0, false
		}
	}
	return n, true
}

func DecodeStrict(data []byte, limits Limits, out any) error {
	if _, err := Parse(data, limits); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(out)
}

func (v *Value) Get(key string) *Value {
	if v == nil || v.Kind != Object {
		return nil
	}
	for i := range v.Members {
		if v.Members[i].Key == key {
			return v.Members[i].Value
		}
	}
	return nil
}

func (v *Value) GetString(key string) string {
	c := v.Get(key)
	if c == nil || c.Kind != String {
		return ""
	}
	return c.Str
}

func (v *Value) Set(key string, child *Value) {
	for i := range v.Members {
		if v.Members[i].Key == key {
			v.Members[i].Value = child
			return
		}
	}
	v.Members = append(v.Members, Member{Key: key, Value: child})
}

func NewString(s string) *Value {
	return &Value{Kind: String, Str: s}
}

func NewArray(items ...*Value) *Value {
	return &Value{Kind: Array, Items: items}
}

func NewObject(members ...Member) *Value {
	return &Value{Kind: Object, Members: members}
}
