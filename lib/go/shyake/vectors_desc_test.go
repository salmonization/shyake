package shyake

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var (
	descEscape = regexp.MustCompile(`\\u[0-9a-fA-F]{4}`)
	descByte   = regexp.MustCompile(`\b(?:holds|with) the byte 0x([0-9a-f]{2})\b`)
	descBytes  = regexp.MustCompile(`\bholds ([0-9A-F]{2}(?: [0-9A-F]{2})+)\b`)
)

// TestVectorDescriptionsMatchBodies checks that every \uXXXX escape, "the byte
// 0xNN", and "holds C0 AF" a vector's description names is in the vector's bytes.
func TestVectorDescriptionsMatchBodies(t *testing.T) {
	files, err := generateVectors()
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	checked := 0
	for _, name := range names {
		var doc any
		if err := json.Unmarshal(files[name], &doc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		checked += checkDescriptions(t, name, doc)
	}
	if checked == 0 {
		t.Fatal("no description names an escape or a byte")
	}
}

func checkDescriptions(t *testing.T, file string, v any) int {
	t.Helper()
	n := 0
	switch v := v.(type) {
	case []any:
		for _, e := range v {
			n += checkDescriptions(t, file, e)
		}
	case map[string]any:
		desc, _ := v["description"].(string)
		if vname, _ := v["name"].(string); vname != "" && desc != "" {
			n += checkDescription(t, file+": "+vname, desc, vectorBytes(v))
		}
		for _, e := range v {
			n += checkDescriptions(t, file, e)
		}
	}
	return n
}

func checkDescription(t *testing.T, where, desc string, hay []byte) int {
	t.Helper()
	named := descEscape.FindAllString(desc, -1)
	for _, m := range descByte.FindAllStringSubmatch(desc, -1) {
		b, _ := hex.DecodeString(m[1])
		named = append(named, string(b))
	}
	for _, m := range descBytes.FindAllStringSubmatch(desc, -1) {
		b, _ := hex.DecodeString(strings.ReplaceAll(m[1], " ", ""))
		named = append(named, string(b))
	}
	for _, s := range named {
		if !bytes.Contains(hay, []byte(s)) {
			t.Errorf("%s: the description names %q, the vector lacks it", where, s)
		}
	}
	return len(named)
}

// vectorBytes collects the strings of a vector other than its names and
// descriptions, each also decoded from hex where it is hex.
func vectorBytes(v any) []byte {
	var out []byte
	switch v := v.(type) {
	case string:
		out = append(out, v...)
		if b, err := hex.DecodeString(v); err == nil {
			out = append(out, b...)
		}
	case []any:
		for _, e := range v {
			out = append(out, vectorBytes(e)...)
		}
	case map[string]any:
		for k, e := range v {
			if k != "name" && k != "description" {
				out = append(out, vectorBytes(e)...)
			}
		}
	}
	return out
}
