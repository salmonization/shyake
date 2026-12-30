package main

import (
	"go/format"
	"slices"
	"strings"
	"testing"
)

func src(s string) string {
	if strings.HasPrefix(s, "package ") {
		return s
	}
	return "package p\n\nfunc f() {\n" + s + "}\n"
}

var fixCases = []struct {
	name, in, want string
	kinds          []string
}{
	{
		name:  "joins a call that fits on one line",
		in:    "\tg(1,\n\t\t2)\n",
		want:  "\tg(1, 2)\n",
		kinds: []string{"call"},
	},
	{
		name: "puts the arguments on one line of their own",
		in: "\tresult, err := someLongFunctionName(" +
			"argumentNumberOne, argumentNumberTwo,\n" +
			"\t\targumentNumberThree, argumentFour)\n",
		want: "\tresult, err := someLongFunctionName(\n" +
			"\t\targumentNumberOne, argumentNumberTwo, " +
			"argumentNumberThree, argumentFour,\n" +
			"\t)\n",
		kinds: []string{"call"},
	},
	{
		name: "keeps the lines of arguments that do not fit on one",
		in: "\tr, err := someLongFunctionName(" +
			"argumentNumberOne, argumentNumberTwo, argumentThree,\n" +
			"\t\targumentNumberFour, argumentNumberFive, " +
			"argumentNumberSix, argumentSeven)\n",
		want: "\tr, err := someLongFunctionName(\n" +
			"\t\targumentNumberOne, argumentNumberTwo, argumentThree,\n" +
			"\t\targumentNumberFour, argumentNumberFive, " +
			"argumentNumberSix, argumentSeven,\n" +
			"\t)\n",
		kinds: []string{"call"},
	},
	{
		name: "keeps a call that hugs one multi-line argument",
		in: "\tt.Run(\"x\", func() {\n\t\tg(1)\n\t})\n" +
			"\twithContent(build(mc{\n\t\tname: \"x\",\n\t}), a, b)\n",
	},
	{
		name:  "breaks a call with a comment without joining it",
		in:    "\tg(1, // one\n\t\t2)\n",
		want:  "\tg(\n\t\t1, // one\n\t\t2,\n\t)\n",
		kinds: []string{"call"},
	},
	{
		name:  "keeps the ellipsis of the last argument",
		in:    "\tg(a,\n\t\tb...)\n",
		want:  "\tg(a, b...)\n",
		kinds: []string{"call"},
	},
	{
		name:  "rebreaks a composite literal",
		in:    "\tx := []int{1,\n\t\t2}\n",
		want:  "\tx := []int{1, 2}\n",
		kinds: []string{"composite literal"},
	},
	{
		name:  "rebreaks a parameter list",
		in:    "package p\n\nfunc s(a int,\n\tb int) error {\n\treturn nil\n}\n",
		want:  "package p\n\nfunc s(a int, b int) error {\n\treturn nil\n}\n",
		kinds: []string{"parameter list"},
	},
	{
		name:  "rebreaks a result list",
		in:    "package p\n\nfunc s() (a int,\n\tb int) {\n\treturn 0, 0\n}\n",
		want:  "package p\n\nfunc s() (a int, b int) {\n\treturn 0, 0\n}\n",
		kinds: []string{"result list"},
	},
	{
		name: "reports a value split among aligned pairs and leaves it",
		in: "\tm := map[string]string{\n\t\t\"a\":   \"b\",\n" +
			"\t\t\"ccc\": h(\"ddddddddddddddddddddddddddddddddddddddddddddddddd\",\n" +
			"\t\t\t\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\"),\n\t}\n",
		want: "\tm := map[string]string{\n\t\t\"a\": \"b\",\n" +
			"\t\t\"ccc\": h(\n" +
			"\t\t\t\"ddddddddddddddddddddddddddddddddddddddddddddddddd\",\n" +
			"\t\t\t\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\",\n" +
			"\t\t),\n\t}\n",
		kinds: []string{"value", "call"},
	},
	{
		name: "accepts a value that is a literal or a concatenated string",
		in: "\tm := map[string]any{\n\t\t\"a\": 1,\n" +
			"\t\t\"b\": []int{\n\t\t\t1,\n\t\t},\n" +
			"\t\t\"c\": \"one \" +\n\t\t\t\"two\",\n" +
			"\t\t\"d\": func() {\n\t\t},\n\t}\n",
	},
}

func kinds(t *testing.T, s string) []string {
	t.Helper()
	fs, err := check("x.go", []byte(s))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range fs {
		k, _, _ := strings.Cut(f.msg, " spans lines")
		out = append(out, k)
	}
	return out
}

func TestFix(t *testing.T) {
	for _, c := range fixCases {
		t.Run(c.name, func(t *testing.T) {
			in, want := src(c.in), src(c.want)
			if c.want == "" {
				want = in
			}
			if got := kinds(t, in); !slices.Equal(got, c.kinds) {
				t.Errorf("findings %q, want %q", got, c.kinds)
			}
			if formatted, err := format.Source([]byte(want)); err != nil {
				t.Fatal(err)
			} else if string(formatted) != want {
				t.Fatalf("the expected output is not gofmt output:\n%s", formatted)
			}
			got, err := fix("x.go", []byte(in))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != want {
				t.Errorf("fix:\n%s\nwant:\n%s", got, want)
			}
			again, err := fix("x.go", got)
			if err != nil || string(again) != string(got) {
				t.Errorf("fix is not idempotent: %v\n%s", err, again)
			}
		})
	}
}

func TestColumns(t *testing.T) {
	for s, want := range map[string]int{"": 0, "\t": 8, "\t\tab": 18, "§é": 2, "a\tb": 10} {
		if got := columns(s); got != want {
			t.Errorf("columns(%q) = %d, want %d", s, got, want)
		}
	}
}

func FuzzFix(f *testing.F) {
	for _, c := range fixCases {
		f.Add(src(c.in))
	}
	f.Fuzz(func(t *testing.T, in string) {
		// go/printer counts a form feed in a literal or a comment as a line break.
		if strings.ContainsRune(in, '\f') {
			return
		}
		if _, err := parse("x.go", []byte(in)); err != nil {
			return
		}
		out, err := fix("x.go", []byte(in))
		if err != nil {
			return
		}
		for _, k := range kinds(t, string(out)) {
			if k != "value" {
				t.Fatalf("a %s is still broken after fix:\n%s", k, out)
			}
		}
		again, err := fix("x.go", out)
		if err != nil || string(again) != string(out) {
			t.Fatalf("fix is not idempotent: %v\n%s\n%s", err, out, again)
		}
	})
}
