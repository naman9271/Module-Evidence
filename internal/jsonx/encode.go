package jsonx

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

const maxSafeInteger = 1<<53 - 1

var ErrNumberDomain = errors.New("number outside the canonical integer domain")

func Canonical(v *Value) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func CanonicalOf(in any) ([]byte, error) {
	raw, err := marshalPlain(in)
	if err != nil {
		return nil, err
	}
	v, err := Parse(raw, Limits{MaxDepth: DefaultLimits.MaxDepth})
	if err != nil {
		return nil, err
	}
	return Canonical(v)
}

func DigestOf(in any) (string, error) {
	data, err := CanonicalOf(in)
	if err != nil {
		return "", err
	}
	return Digest(data), nil
}

func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func marshalPlain(in any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(in); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func MarshalIndent(in any) ([]byte, error) {
	raw, err := marshalPlain(in)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		return nil, err
	}
	buf.WriteByte('\n')
	return escapeControls(buf.Bytes()), nil
}

func MarshalLine(in any) ([]byte, error) {
	raw, err := marshalPlain(in)
	if err != nil {
		return nil, err
	}
	return append(escapeControls(raw), '\n'), nil
}

func terminalControl(r rune) bool {
	return r >= 0x7f && r <= 0x9f || r == 0x200e || r == 0x200f || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069
}

func escapeControls(doc []byte) []byte {
	if !bytes.ContainsFunc(doc, terminalControl) {
		return doc
	}
	var out bytes.Buffer
	for _, r := range string(doc) {
		if terminalControl(r) {
			fmt.Fprintf(&out, `\u%04x`, r)
		} else {
			out.WriteRune(r)
		}
	}
	return out.Bytes()
}

func writeCanonical(buf *bytes.Buffer, v *Value) error {
	switch v.Kind {
	case Null:
		buf.WriteString("null")
	case Bool:
		buf.WriteString(strconv.FormatBool(v.Bool))
	case Number:
		n, err := strconv.ParseInt(v.Number, 10, 64)
		if err != nil || n > maxSafeInteger || n < -maxSafeInteger || strconv.FormatInt(n, 10) != v.Number {
			return fmt.Errorf("%w: %s", ErrNumberDomain, v.Number)
		}
		buf.WriteString(v.Number)
	case String:
		return writeString(buf, v.Str)
	case Array:
		buf.WriteByte('[')
		for i, item := range v.Items {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case Object:
		members := append([]Member(nil), v.Members...)
		sort.SliceStable(members, func(i, j int) bool {
			return lessUTF16(members[i].Key, members[j].Key)
		})
		buf.WriteByte('{')
		for i, m := range members {
			if i > 0 {
				if members[i-1].Key == m.Key {
					return fmt.Errorf("%w %q", ErrDuplicateKey, m.Key)
				}
				buf.WriteByte(',')
			}
			if err := writeString(buf, m.Key); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeCanonical(buf, m.Value); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	}
	return nil
}

func lessUTF16(a, b string) bool {
	x, y := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return len(x) < len(y)
}

func writeString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return ErrInvalidUTF8
	}
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\t':
			buf.WriteString(`\t`)
		case '\n':
			buf.WriteString(`\n`)
		case '\f':
			buf.WriteString(`\f`)
		case '\r':
			buf.WriteString(`\r`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
	return nil
}

func Indent(v *Value) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeOrdered(&buf, v); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := json.Indent(&out, buf.Bytes(), "", "  "); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	return escapeControls(out.Bytes()), nil
}

func writeOrdered(buf *bytes.Buffer, v *Value) error {
	switch v.Kind {
	case Number:
		buf.WriteString(v.Number)
	case Array:
		buf.WriteByte('[')
		for i, item := range v.Items {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeOrdered(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case Object:
		buf.WriteByte('{')
		for i, m := range v.Members {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeString(buf, m.Key); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeOrdered(buf, m.Value); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return writeCanonical(buf, v)
	}
	return nil
}
