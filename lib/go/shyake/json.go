package shyake

import (
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

type jsonKind uint8

const (
	jsonNull jsonKind = iota
	jsonBool
	jsonNumber
	jsonString
	jsonArray
	jsonObject
)

type jsonValue struct {
	kind    jsonKind
	text    string
	invalid bool
	array   []jsonValue
	members map[string]jsonValue
}

const maxJSONDepth = 64

// maxJSONInteger is the largest integer that every JSON parser reads exactly
// (RFC 8259 §6).
const maxJSONInteger = 1<<53 - 1

type jsonParser struct {
	b     []byte
	i     int
	depth int
}

// parseJSONObject parses a JSON body by the rules of SPEC.md §9.1 and RFC
// 8259: the top-level value is an object, and no object repeats a member
// name. A string that is not valid UTF-8 or holds an escaped unpaired
// surrogate is kept as invalid: SPEC.md §9.1 makes it a member of the wrong
// type where a string is expected, and an unknown member is ignored.
func parseJSONObject(b []byte) (jsonValue, error) {
	p := &jsonParser{b: b}
	p.space()
	v, err := p.value()
	if err != nil {
		return jsonValue{}, err
	}
	p.space()
	if p.i != len(p.b) {
		return jsonValue{}, jsonError(ReasonJSONSyntax, "")
	}
	if v.kind != jsonObject {
		return jsonValue{}, jsonError(ReasonJSONType, "")
	}
	return v, nil
}

func (p *jsonParser) space() {
	for p.i < len(p.b) {
		switch p.b[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *jsonParser) literal(s string) bool {
	if len(p.b)-p.i < len(s) || string(p.b[p.i:p.i+len(s)]) != s {
		return false
	}
	p.i += len(s)
	return true
}

func (p *jsonParser) value() (jsonValue, error) {
	bad := jsonError(ReasonJSONSyntax, "")
	if p.i >= len(p.b) {
		return jsonValue{}, bad
	}
	switch c := p.b[p.i]; {
	case c == '{':
		return p.object()
	case c == '[':
		return p.array()
	case c == '"':
		s, ok, err := p.string()
		return jsonValue{kind: jsonString, text: s, invalid: !ok}, err
	case c == 't' && p.literal("true"):
		return jsonValue{kind: jsonBool, text: "true"}, nil
	case c == 'f' && p.literal("false"):
		return jsonValue{kind: jsonBool, text: "false"}, nil
	case c == 'n' && p.literal("null"):
		return jsonValue{kind: jsonNull}, nil
	case c == '-' || isDigit(c):
		return p.number()
	}
	return jsonValue{}, bad
}

func (p *jsonParser) enter() error {
	p.depth++
	if p.depth > maxJSONDepth {
		return jsonError(ReasonJSONSyntax, "")
	}
	return nil
}

func (p *jsonParser) object() (jsonValue, error) {
	if err := p.enter(); err != nil {
		return jsonValue{}, err
	}
	defer func() { p.depth-- }()
	bad := jsonError(ReasonJSONSyntax, "")
	v := jsonValue{kind: jsonObject, members: map[string]jsonValue{}}
	p.i++
	p.space()
	if p.i < len(p.b) && p.b[p.i] == '}' {
		p.i++
		return v, nil
	}
	for {
		p.space()
		if p.i >= len(p.b) || p.b[p.i] != '"' {
			return jsonValue{}, bad
		}
		start := p.i
		name, ok, err := p.string()
		if err != nil {
			return jsonValue{}, err
		}
		if !ok {
			// 0xff never occurs in UTF-8, so an invalid name matches only
			// the same literal.
			name = "\xff" + string(p.b[start:p.i])
		}
		if _, dup := v.members[name]; dup {
			return jsonValue{}, jsonError(ReasonJSONDuplicate, name)
		}
		p.space()
		if p.i >= len(p.b) || p.b[p.i] != ':' {
			return jsonValue{}, bad
		}
		p.i++
		p.space()
		m, err := p.value()
		if err != nil {
			return jsonValue{}, err
		}
		v.members[name] = m
		p.space()
		if p.i >= len(p.b) {
			return jsonValue{}, bad
		}
		switch p.b[p.i] {
		case ',':
			p.i++
		case '}':
			p.i++
			return v, nil
		default:
			return jsonValue{}, bad
		}
	}
}

func (p *jsonParser) array() (jsonValue, error) {
	if err := p.enter(); err != nil {
		return jsonValue{}, err
	}
	defer func() { p.depth-- }()
	bad := jsonError(ReasonJSONSyntax, "")
	v := jsonValue{kind: jsonArray, array: []jsonValue{}}
	p.i++
	p.space()
	if p.i < len(p.b) && p.b[p.i] == ']' {
		p.i++
		return v, nil
	}
	for {
		p.space()
		e, err := p.value()
		if err != nil {
			return jsonValue{}, err
		}
		v.array = append(v.array, e)
		p.space()
		if p.i >= len(p.b) {
			return jsonValue{}, bad
		}
		switch p.b[p.i] {
		case ',':
			p.i++
		case ']':
			p.i++
			return v, nil
		default:
			return jsonValue{}, bad
		}
	}
}

func (p *jsonParser) digits() int {
	n := 0
	for p.i < len(p.b) && isDigit(p.b[p.i]) {
		p.i++
		n++
	}
	return n
}

func (p *jsonParser) number() (jsonValue, error) {
	bad := jsonError(ReasonJSONSyntax, "")
	start := p.i
	if p.b[p.i] == '-' {
		p.i++
	}
	if p.i < len(p.b) && p.b[p.i] == '0' {
		p.i++
	} else if p.digits() == 0 {
		return jsonValue{}, bad
	}
	if p.i < len(p.b) && p.b[p.i] == '.' {
		p.i++
		if p.digits() == 0 {
			return jsonValue{}, bad
		}
	}
	if p.i < len(p.b) && (p.b[p.i] == 'e' || p.b[p.i] == 'E') {
		p.i++
		if p.i < len(p.b) && (p.b[p.i] == '+' || p.b[p.i] == '-') {
			p.i++
		}
		if p.digits() == 0 {
			return jsonValue{}, bad
		}
	}
	return jsonValue{kind: jsonNumber, text: string(p.b[start:p.i])}, nil
}

func hexDigit(c byte) (rune, bool) {
	switch {
	case isDigit(c):
		return rune(c - '0'), true
	case c >= 'a' && c <= 'f':
		return rune(c-'a') + 10, true
	case c >= 'A' && c <= 'F':
		return rune(c-'A') + 10, true
	}
	return 0, false
}

func (p *jsonParser) hex4() (rune, bool) {
	if len(p.b)-p.i < 4 {
		return 0, false
	}
	var r rune
	for k := range 4 {
		d, ok := hexDigit(p.b[p.i+k])
		if !ok {
			return 0, false
		}
		r = r<<4 | d
	}
	p.i += 4
	return r, true
}

// string reads a JSON string. ok is false for a string that is not valid
// UTF-8 or holds an escaped unpaired surrogate (SPEC.md §9.1).
func (p *jsonParser) string() (string, bool, error) {
	bad := jsonError(ReasonJSONSyntax, "")
	p.i++
	var out []byte
	valid := true
	for {
		if p.i >= len(p.b) {
			return "", false, bad
		}
		c := p.b[p.i]
		switch {
		case c == '"':
			p.i++
			return string(out), valid && utf8.Valid(out), nil
		case c < 0x20:
			return "", false, bad
		case c != '\\':
			out = append(out, c)
			p.i++
			continue
		}
		p.i++
		if p.i >= len(p.b) {
			return "", false, bad
		}
		e := p.b[p.i]
		p.i++
		switch e {
		case '"', '\\', '/':
			out = append(out, e)
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			r, ok := p.hex4()
			if !ok {
				return "", false, bad
			}
			if utf16.IsSurrogate(r) {
				if r, ok = p.lowSurrogate(r); !ok {
					valid = false
					continue
				}
			}
			out = utf8.AppendRune(out, r)
		default:
			return "", false, bad
		}
	}
}

// lowSurrogate completes a high surrogate with the escape that follows it.
// It reports false for an unpaired surrogate.
func (p *jsonParser) lowSurrogate(hi rune) (rune, bool) {
	if hi >= 0xdc00 || len(p.b)-p.i < 6 || p.b[p.i] != '\\' || p.b[p.i+1] != 'u' {
		return 0, false
	}
	save := p.i
	p.i += 2
	lo, ok := p.hex4()
	if !ok || lo < 0xdc00 || lo > 0xdfff {
		p.i = save
		return 0, false
	}
	return utf16.DecodeRune(hi, lo), true
}

func (v jsonValue) member(name string) (jsonValue, bool) {
	m, ok := v.members[name]
	return m, ok
}

func (v jsonValue) requireKind(name string, k jsonKind) (jsonValue, error) {
	m, ok := v.member(name)
	if !ok {
		return jsonValue{}, jsonError(ReasonJSONMissing, name)
	}
	if m.kind != k {
		return jsonValue{}, jsonError(ReasonJSONType, name)
	}
	return m, nil
}

func (v jsonValue) str(name string) (string, error) {
	m, err := v.requireKind(name, jsonString)
	if err == nil && m.invalid {
		return "", jsonError(ReasonJSONType, name)
	}
	return m.text, err
}

// integer reads a member that is an integer: a JSON number without a sign,
// fraction, or exponent, at most 2^53 - 1.
func (v jsonValue) integer(name string) (uint64, error) {
	m, err := v.requireKind(name, jsonNumber)
	if err != nil {
		return 0, err
	}
	return jsonInteger(m, name)
}

func jsonInteger(m jsonValue, name string) (uint64, error) {
	for i := 0; i < len(m.text); i++ {
		if !isDigit(m.text[i]) {
			return 0, jsonError(ReasonJSONType, name)
		}
	}
	n, err := strconv.ParseUint(m.text, 10, 64)
	if err != nil || n > maxJSONInteger {
		return 0, jsonError(ReasonJSONType, name)
	}
	return n, nil
}

func (v jsonValue) binary(name string) ([]byte, error) {
	s, err := v.str(name)
	if err != nil {
		return nil, err
	}
	b, err := DecodeBase64(s)
	if err != nil {
		return nil, jsonError(ReasonTextForm, name)
	}
	return b, nil
}

func (v jsonValue) dsaKey(name string) (DSAPublicKey, error) {
	var k DSAPublicKey
	b, err := v.binary(name)
	if err != nil {
		return k, err
	}
	if len(b) != len(k) {
		return k, jsonError(ReasonLength, name)
	}
	copy(k[:], b)
	return k, nil
}

// JSONObject is a JSON body parsed by the rules of SPEC.md §9.1. Its methods
// read members by exact name. Members it is not asked for are ignored.
type JSONObject struct{ v jsonValue }

// ParseJSONObject parses a request or response body (SPEC.md §9.1). Every
// failure, here and in the methods of JSONObject, is a *JSONError.
func ParseJSONObject(b []byte) (*JSONObject, error) {
	v, err := parseJSONObject(b)
	if err != nil {
		return nil, err
	}
	return &JSONObject{v}, nil
}

// Has reports whether the object has a member of that name.
func (o *JSONObject) Has(name string) bool {
	_, ok := o.v.member(name)
	return ok
}

// String reads a required string member.
func (o *JSONObject) String(name string) (string, error) { return o.v.str(name) }

// OptionalString reads a string member that may be absent. ok is false when
// it is absent.
func (o *JSONObject) OptionalString(name string) (s string, ok bool, err error) {
	if !o.Has(name) {
		return "", false, nil
	}
	s, err = o.v.str(name)
	return s, err == nil, err
}

// Integer reads a required integer member (SPEC.md §9.1).
func (o *JSONObject) Integer(name string) (uint64, error) { return o.v.integer(name) }

// OptionalInteger reads an integer member that may be absent. ok is false
// when it is absent.
func (o *JSONObject) OptionalInteger(name string) (n uint64, ok bool, err error) {
	if !o.Has(name) {
		return 0, false, nil
	}
	n, err = o.v.integer(name)
	return n, err == nil, err
}

// Binary reads a required base64url member (SPEC.md §6.2).
func (o *JSONObject) Binary(name string) ([]byte, error) { return o.v.binary(name) }

// OptionalBinary reads a base64url member that may be absent. ok is false
// when it is absent.
func (o *JSONObject) OptionalBinary(name string) (b []byte, ok bool, err error) {
	if !o.Has(name) {
		return nil, false, nil
	}
	b, err = o.v.binary(name)
	return b, err == nil, err
}
