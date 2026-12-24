package spdx

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
)

//go:embed list.json
var listData []byte

type entry struct {
	ID         string `json:"id"`
	Deprecated bool   `json:"deprecated"`
}

type list struct {
	Version    string  `json:"list_version"`
	Licenses   []entry `json:"licenses"`
	Exceptions []entry `json:"exceptions"`
	byLicense  map[string]entry
	byExcept   map[string]entry
}

var load = sync.OnceValue(func() *list {
	l := new(list)
	if err := json.Unmarshal(listData, l); err != nil {
		panic("spdx: embedded list is corrupt: " + err.Error())
	}
	l.byLicense = make(map[string]entry, len(l.Licenses))
	for _, e := range l.Licenses {
		l.byLicense[strings.ToLower(e.ID)] = e
	}
	l.byExcept = make(map[string]entry, len(l.Exceptions))
	for _, e := range l.Exceptions {
		l.byExcept[strings.ToLower(e.ID)] = e
	}
	return l
})

func ListVersion() string {
	return load().Version
}

func Lookup(id string) (canonical string, deprecated, ok bool) {
	e, ok := load().byLicense[strings.ToLower(id)]
	return e.ID, e.Deprecated, ok
}

type Expression struct {
	Normalized string
	Licenses   []string
	Unknown    []string
	Deprecated []string
	Compound   bool
}

var ErrExpression = errors.New("invalid SPDX license expression")

const (
	maxExpressionLength = 1024
	maxExpressionDepth  = 32
)

type parser struct {
	tokens []string
	pos    int
	depth  int
	expr   Expression
}

func ParseExpression(s string) (Expression, error) {
	if len(s) > maxExpressionLength {
		return Expression{}, fmt.Errorf("%w: longer than %d bytes", ErrExpression, maxExpressionLength)
	}
	tokens, err := tokenize(s)
	if err != nil {
		return Expression{}, err
	}
	if len(tokens) == 0 {
		return Expression{}, fmt.Errorf("%w: empty", ErrExpression)
	}
	p := &parser{tokens: tokens}
	out, err := p.or()
	if err != nil {
		return Expression{}, err
	}
	if p.pos != len(tokens) {
		return Expression{}, fmt.Errorf("%w: unexpected %q", ErrExpression, tokens[p.pos])
	}
	p.expr.Normalized = out
	p.expr.Licenses = sortedUnique(p.expr.Licenses)
	p.expr.Unknown = sortedUnique(p.expr.Unknown)
	p.expr.Deprecated = sortedUnique(p.expr.Deprecated)
	return p.expr, nil
}

func sortedUnique(in []string) []string {
	slices.Sort(in)
	return slices.Compact(in)
}

func tokenize(s string) ([]string, error) {
	var tokens []string
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t':
			i++
		case c == '(' || c == ')':
			tokens = append(tokens, string(c))
			i++
		case isIDChar(c):
			start := i
			for i < len(s) && isIDChar(s[i]) {
				i++
			}
			tokens = append(tokens, s[start:i])
		default:
			return nil, fmt.Errorf("%w: unexpected character %q", ErrExpression, c)
		}
	}
	return tokens, nil
}

func isIDChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '+' || c == ':'
}

func (p *parser) peek() string {
	if p.pos < len(p.tokens) {
		return p.tokens[p.pos]
	}
	return ""
}

func isOperator(token, name string) bool {
	return token == name || token == strings.ToLower(name)
}

func (p *parser) or() (string, error) {
	return p.binary("OR", p.and)
}

func (p *parser) and() (string, error) {
	return p.binary("AND", p.with)
}

func (p *parser) binary(op string, next func() (string, error)) (string, error) {
	left, err := next()
	if err != nil {
		return "", err
	}
	for isOperator(p.peek(), op) {
		p.pos++
		p.expr.Compound = true
		right, err := next()
		if err != nil {
			return "", err
		}
		left += " " + op + " " + right
	}
	return left, nil
}

func (p *parser) with() (string, error) {
	left, simple, err := p.primary()
	if err != nil {
		return "", err
	}
	if !isOperator(p.peek(), "WITH") {
		return left, nil
	}
	if !simple {
		return "", fmt.Errorf("%w: WITH must follow a license identifier", ErrExpression)
	}
	p.pos++
	id := p.peek()
	if id == "" || id == "(" || id == ")" {
		return "", fmt.Errorf("%w: missing exception after WITH", ErrExpression)
	}
	p.pos++
	p.expr.Compound = true
	if e, ok := load().byExcept[strings.ToLower(id)]; ok {
		if e.Deprecated {
			p.expr.Deprecated = append(p.expr.Deprecated, e.ID)
		}
		return left + " WITH " + e.ID, nil
	}
	p.expr.Unknown = append(p.expr.Unknown, id)
	return left + " WITH " + id, nil
}

func (p *parser) primary() (text string, simple bool, err error) {
	token := p.peek()
	switch {
	case token == "":
		return "", false, fmt.Errorf("%w: unexpected end", ErrExpression)
	case token == ")" || isOperator(token, "AND") || isOperator(token, "OR") || isOperator(token, "WITH"):
		return "", false, fmt.Errorf("%w: unexpected %q", ErrExpression, token)
	case token == "(":
		p.depth++
		if p.depth > maxExpressionDepth {
			return "", false, fmt.Errorf("%w: nested too deeply", ErrExpression)
		}
		p.pos++
		inner, err := p.or()
		if err != nil {
			return "", false, err
		}
		if p.peek() != ")" {
			return "", false, fmt.Errorf("%w: missing closing parenthesis", ErrExpression)
		}
		p.pos++
		p.depth--
		return "(" + inner + ")", false, nil
	}
	p.pos++
	return p.license(token)
}

func (p *parser) license(token string) (string, bool, error) {
	if isReference(token) {
		p.expr.Unknown = append(p.expr.Unknown, token)
		return token, true, nil
	}
	if strings.Contains(token, ":") {
		return "", false, fmt.Errorf("%w: malformed identifier %q", ErrExpression, token)
	}
	base, plus := strings.CutSuffix(token, "+")
	if id, deprecated, ok := Lookup(token); ok {
		return p.known(id, deprecated, ""), true, nil
	}
	if plus {
		if id, deprecated, ok := Lookup(base); ok {
			return p.known(id, deprecated, "+"), true, nil
		}
	}
	if base == "" || strings.Contains(base, "+") {
		return "", false, fmt.Errorf("%w: malformed identifier %q", ErrExpression, token)
	}
	p.expr.Unknown = append(p.expr.Unknown, token)
	return token, true, nil
}

func (p *parser) known(id string, deprecated bool, suffix string) string {
	p.expr.Licenses = append(p.expr.Licenses, id+suffix)
	if deprecated {
		p.expr.Deprecated = append(p.expr.Deprecated, id)
	}
	return id + suffix
}

func isReference(token string) bool {
	if rest, ok := strings.CutPrefix(token, "DocumentRef-"); ok {
		doc, ref, ok := strings.Cut(rest, ":")
		return ok && doc != "" && validRef(ref)
	}
	return validRef(token)
}

func validRef(s string) bool {
	rest, ok := strings.CutPrefix(s, "LicenseRef-")
	return ok && rest != "" && !strings.ContainsAny(rest, ":+")
}
