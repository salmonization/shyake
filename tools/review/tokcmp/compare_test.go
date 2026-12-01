package main

import (
	"strings"
	"testing"
)

const old = `package p

// Sum adds the numbers
// it is given.
func Sum(xs ...int) int {
	return f(xs, "a long string", 1)
}
`

func TestCompare(t *testing.T) {
	call := `return f(xs, "a long string", 1)`
	hoisted := strings.Replace(old, call, "s := \"a long string\"\n\treturn f(xs, s, 1)", 1)
	tests := []struct {
		name  string
		cur   string
		hunks int
		want  string
	}{
		{
			name: "layout",
			cur: `package p

// Sum adds the numbers it is
// given.
func Sum(
	xs ...int,
) int {
	return f(
		xs,
		"a long " +
			"string",
		1,
	)
}
`,
		},
		{
			name:  "identifier",
			cur:   strings.Replace(old, "f(", "g(", 1),
			hunks: 1,
			want:  "- f\n+ g",
		},
		{
			name:  "string",
			cur:   strings.Replace(old, "long", "short", 1),
			hunks: 1,
			want:  `"a short string"`,
		},
		{
			name:  "comment",
			cur:   strings.Replace(old, "numbers", "integers", 1),
			hunks: 1,
			want:  `word 4: "numbers", "integers"`,
		},
		{
			name:  "new variable",
			cur:   hoisted,
			hunks: 1,
			want:  "+ s := \"a long string\" return",
		},
		{
			name:  "removed tail",
			cur:   strings.TrimSuffix(old, "}\n"),
			hunks: 1,
			want:  "- }\n+ ",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hunks, err := compare([]byte(old), []byte(tt.cur))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(hunks, "\n")
			if len(hunks) != tt.hunks {
				t.Errorf("got %d hunks, want %d:\n%s", len(hunks), tt.hunks, got)
			}
			if !strings.Contains(got, tt.want) {
				t.Errorf("the hunks do not contain %q:\n%s", tt.want, got)
			}
		})
	}
}

func TestCompareBadSource(t *testing.T) {
	if _, err := compare([]byte(old), []byte("package p\nvar s = \"open\n")); err == nil {
		t.Error("an unterminated string was accepted")
	}
}
