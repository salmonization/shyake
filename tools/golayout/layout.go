package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"sort"
)

const (
	maxColumns = 100
	tabColumns = 8
	maxRounds  = 10

	msgBroken = "%s spans lines: break the line after %s, end the last element " +
		"with a comma, and put %s on a line of its own (AGENTS.md, Go)"
	msgValue = "value spans lines among aligned key-value pairs: " +
		"move it into a local variable (AGENTS.md, Go)"
)

type finding struct {
	pos token.Position
	msg string
}

type group struct {
	what        string
	open, close token.Pos
	elems       []ast.Node
	end         token.Pos
}

type edit struct {
	start, end int
	text       string
}

type file struct {
	fset *token.FileSet
	ast  *ast.File
	src  []byte
}

func parse(name string, src []byte) (*file, error) {
	fset := token.NewFileSet()
	mode := parser.ParseComments | parser.SkipObjectResolution
	f, err := parser.ParseFile(fset, name, src, mode)
	if err != nil {
		return nil, err
	}
	return &file{fset, f, src}, nil
}

func (f *file) line(p token.Pos) int { return f.fset.Position(p).Line }

func (f *file) off(p token.Pos) int { return f.fset.Position(p).Offset }

func (f *file) oneLine(n ast.Node) bool { return f.line(n.Pos()) == f.line(n.End()) }

func span[T ast.Node](what string, open, close token.Pos, elems []T) group {
	g := group{what: what, open: open, close: close, end: elems[len(elems)-1].End()}
	for _, e := range elems {
		g.elems = append(g.elems, e)
	}
	return g
}

func (f *file) groups() []group {
	var gs []group
	fields := func(what string, l *ast.FieldList) {
		if l != nil && l.Opening.IsValid() && len(l.List) > 0 {
			gs = append(gs, span(what, l.Opening, l.Closing, l.List))
		}
	}
	ast.Inspect(f.ast, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			if len(n.Args) == 0 {
				break
			}
			g := span("call", n.Lparen, n.Rparen, n.Args)
			if n.Ellipsis.IsValid() {
				g.end = n.Ellipsis + token.Pos(len(token.ELLIPSIS.String()))
			}
			gs = append(gs, g)
		case *ast.FuncType:
			fields("parameter list", n.Params)
			fields("result list", n.Results)
		case *ast.CompositeLit:
			if len(n.Elts) > 0 {
				g := span("composite literal", n.Lbrace, n.Rbrace, n.Elts)
				gs = append(gs, g)
			}
		}
		return true
	})
	return gs
}

func (f *file) broken(g group) bool {
	open, close, end := f.line(g.open), f.line(g.close), f.line(g.end)
	if open == close || f.hugs(g) {
		return false
	}
	return f.line(g.elems[0].Pos()) == open || end == close
}

func (f *file) hugs(g group) bool {
	open, close := f.line(g.open), f.line(g.close)
	block := -1
	for i, e := range g.elems {
		if f.line(e.Pos()) != f.line(g.elemEnd(i)) {
			if block >= 0 {
				return false
			}
			block = i
		}
	}
	if block < 0 {
		return false
	}
	for i, e := range g.elems {
		switch {
		case i < block && f.line(g.elemEnd(i)) != open:
			return false
		case i == block && (f.line(e.Pos()) != open || f.line(g.elemEnd(i)) != close):
			return false
		case i > block && f.line(e.Pos()) != close:
			return false
		}
	}
	return true
}

func (g group) elemEnd(i int) token.Pos {
	if i == len(g.elems)-1 {
		return g.end
	}
	return g.elems[i].End()
}

func (f *file) splitValues() []ast.Expr {
	var out []ast.Expr
	ast.Inspect(f.ast, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		aligned := false
		for _, e := range lit.Elts {
			if kv, ok := e.(*ast.KeyValueExpr); ok && f.oneLine(kv) {
				aligned = true
			}
		}
		if !aligned {
			return true
		}
		for _, e := range lit.Elts {
			kv, ok := e.(*ast.KeyValueExpr)
			if ok && !f.oneLine(kv.Value) && !blockValue(kv.Value) {
				out = append(out, kv.Value)
			}
		}
		return true
	})
	return out
}

func blockValue(e ast.Expr) bool {
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = u.X
	}
	switch e.(type) {
	case *ast.CompositeLit, *ast.FuncLit:
		return true
	}
	return stringConcat(e)
}

func stringConcat(e ast.Expr) bool {
	switch e := e.(type) {
	case *ast.BasicLit:
		return e.Kind == token.STRING
	case *ast.BinaryExpr:
		return e.Op == token.ADD && stringConcat(e.X) && stringConcat(e.Y)
	case *ast.ParenExpr:
		return stringConcat(e.X)
	}
	return false
}

func check(name string, src []byte) ([]finding, error) {
	f, err := parse(name, src)
	if err != nil {
		return nil, err
	}
	var out []finding
	for _, g := range f.groups() {
		if f.broken(g) {
			open, close := bracket(f.src[f.off(g.open)]), bracket(f.src[f.off(g.close)])
			msg := fmt.Sprintf(msgBroken, g.what, open, close)
			out = append(out, finding{f.fset.Position(g.open), msg})
		}
	}
	for _, v := range f.splitValues() {
		out = append(out, finding{f.fset.Position(v.Pos()), msgValue})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].pos.Offset < out[j].pos.Offset })
	return out, nil
}

func bracket(b byte) string { return "\"" + string(b) + "\"" }

func fix(name string, src []byte) ([]byte, error) {
	for range maxRounds {
		f, err := parse(name, src)
		if err != nil {
			return nil, err
		}
		var edits []edit
		for _, g := range f.groups() {
			if f.broken(g) {
				edits = append(edits, f.rebreak(g)...)
			}
		}
		if len(edits) == 0 {
			return src, nil
		}
		src, err = format.Source(apply(src, edits))
		if err != nil {
			return nil, err
		}
	}
	return src, nil
}

func (f *file) rebreak(g group) []edit {
	open, close, end := f.off(g.open), f.off(g.close), f.off(g.end)
	if texts, ok := f.oneLineTexts(g); ok {
		joined := string(bytes.Join(texts, []byte(", ")))
		start := bytes.LastIndexByte(f.src[:open], '\n') + 1
		stop := bytes.IndexByte(f.src[close:], '\n')
		if stop < 0 {
			stop = len(f.src) - close
		}
		single := string(f.src[start:open+1]) + joined + string(f.src[close:close+stop])
		if columns(single) <= maxColumns {
			return []edit{{open + 1, close, joined}}
		}
		indent := f.src[start:open]
		indent = indent[:len(indent)-len(bytes.TrimLeft(indent, " \t"))]
		if columns(string(indent)+"\t"+joined+",") <= maxColumns {
			return []edit{{open + 1, close, "\n" + joined + ",\n"}}
		}
	}
	var edits []edit
	if f.line(g.elems[0].Pos()) == f.line(g.open) {
		edits = append(edits, edit{open + 1, open + 1, "\n"})
	}
	if f.line(g.end) == f.line(g.close) {
		edits = append(edits, edit{end, end, ",\n"})
	}
	return edits
}

func (f *file) oneLineTexts(g group) ([][]byte, bool) {
	for _, c := range f.ast.Comments {
		if c.Pos() > g.open && c.Pos() < g.close {
			return nil, false
		}
	}
	texts := make([][]byte, len(g.elems))
	for i, e := range g.elems {
		texts[i] = f.src[f.off(e.Pos()):f.off(g.elemEnd(i))]
		if bytes.IndexByte(texts[i], '\n') >= 0 {
			return nil, false
		}
	}
	return texts, true
}

func apply(src []byte, edits []edit) []byte {
	sort.SliceStable(edits, func(i, j int) bool { return edits[i].start < edits[j].start })
	var kept []edit
	for _, e := range edits {
		if len(kept) > 0 && e.start <= kept[len(kept)-1].end {
			continue
		}
		kept = append(kept, e)
	}
	out := make([]byte, 0, len(src)+len(kept)*2)
	last := 0
	for _, e := range kept {
		out = append(out, src[last:e.start]...)
		out = append(out, e.text...)
		last = e.end
	}
	return append(out, src[last:]...)
}

func columns(s string) int {
	n := 0
	for _, r := range s {
		if r == '\t' {
			n += tabColumns
		} else {
			n++
		}
	}
	return n
}
