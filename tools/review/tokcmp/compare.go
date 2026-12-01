package main

import (
	"fmt"
	"go/scanner"
	"go/token"
	"strconv"
	"strings"
)

const (
	resyncWindow = 80
	resyncRun    = 6
)

type lexeme struct {
	tok  token.Token
	lit  string
	line int
}

func (l lexeme) same(m lexeme) bool { return l.tok == m.tok && l.lit == m.lit }

func (l lexeme) String() string {
	switch {
	case l.tok == token.STRING:
		return strconv.Quote(l.lit)
	case l.lit != "":
		return l.lit
	}
	return l.tok.String()
}

func compare(old, cur []byte) ([]string, error) {
	a, aw, err := lex(old)
	if err != nil {
		return nil, fmt.Errorf("old: %w", err)
	}
	b, bw, err := lex(cur)
	if err != nil {
		return nil, fmt.Errorf("new: %w", err)
	}
	hunks := diff(a, b)
	for i := range max(len(aw), len(bw)) {
		if x, y := word(aw, i), word(bw, i); x != y {
			h := fmt.Sprintf("comments differ at word %d: %q, %q", i+1, x, y)
			return append(hunks, h), nil
		}
	}
	return hunks, nil
}

func word(ws []string, i int) string {
	if i < len(ws) {
		return ws[i]
	}
	return ""
}

func lex(src []byte) ([]lexeme, []string, error) {
	fset := token.NewFileSet()
	file := fset.AddFile("", -1, len(src))
	var errs scanner.ErrorList
	var s scanner.Scanner
	s.Init(file, src, errs.Add, scanner.ScanComments)
	var code []lexeme
	var words []string
	for {
		pos, tok, lit := s.Scan()
		line := fset.Position(pos).Line
		switch {
		case tok == token.EOF:
			return normalize(code), words, errs.Err()
		case tok == token.COMMENT:
			words = append(words, commentWords(lit)...)
		case tok == token.SEMICOLON && lit == "\n":
		case tok == token.STRING:
			v, err := strconv.Unquote(lit)
			if err != nil {
				return nil, nil, fmt.Errorf("line %d: %w", line, err)
			}
			code = append(code, lexeme{tok, v, line})
		default:
			code = append(code, lexeme{tok, lit, line})
		}
	}
}

func commentWords(c string) []string {
	if s, ok := strings.CutPrefix(c, "//"); ok {
		return strings.Fields(s)
	}
	return strings.Fields(strings.TrimSuffix(strings.TrimPrefix(c, "/*"), "*/"))
}

func normalize(code []lexeme) []lexeme {
	var out []lexeme
	for i, l := range code {
		if l.tok == token.COMMA && i+1 < len(code) && closing(code[i+1].tok) {
			continue
		}
		n := len(out)
		if l.tok == token.STRING && n >= 2 && out[n-1].tok == token.ADD &&
			out[n-2].tok == token.STRING {
			out[n-2].lit += l.lit
			out = out[:n-1]
			continue
		}
		out = append(out, l)
	}
	return out
}

func closing(t token.Token) bool {
	return t == token.RPAREN || t == token.RBRACE || t == token.RBRACK
}

func diff(a, b []lexeme) []string {
	var hunks []string
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		if i < len(a) && j < len(b) && a[i].same(b[j]) {
			i++
			j++
			continue
		}
		la, lb := line(a, i), line(b, j)
		di, dj, ok := resync(a, b, i, j)
		if !ok {
			h := fmt.Sprintf("old:%d new:%d\nno common tokens follow", la, lb)
			return append(hunks, h)
		}
		del, ins := join(a[i:i+di]), join(b[j:j+dj])
		hunks = append(hunks, fmt.Sprintf("old:%d new:%d\n- %s\n+ %s", la, lb, del, ins))
		i += di
		j += dj
	}
	return hunks
}

func resync(a, b []lexeme, i, j int) (int, int, bool) {
	for s := 1; s <= resyncWindow; s++ {
		for di := 0; di <= s; di++ {
			dj := s - di
			if i+di <= len(a) && j+dj <= len(b) && agree(a, b, i+di, j+dj) {
				return di, dj, true
			}
		}
	}
	return 0, 0, false
}

func agree(a, b []lexeme, i, j int) bool {
	for d := range resyncRun {
		if i+d >= len(a) || j+d >= len(b) {
			return i+d >= len(a) && j+d >= len(b)
		}
		if !a[i+d].same(b[j+d]) {
			return false
		}
	}
	return true
}

func line(ls []lexeme, i int) int {
	switch {
	case i < len(ls):
		return ls[i].line
	case len(ls) > 0:
		return ls[len(ls)-1].line
	}
	return 0
}

func join(ls []lexeme) string {
	s := make([]string, len(ls))
	for i, l := range ls {
		s[i] = l.String()
	}
	return strings.Join(s, " ")
}
