package shyake

import (
	"bytes"
	"errors"
	"testing"
)

func TestSplitFileJoins(t *testing.T) {
	data := bytes.Repeat([]byte("salmon"), 1000)
	parts, err := SplitFile("beans.txt", ContentTypeText, data, 999)
	if err != nil || len(parts) != 7 {
		t.Fatalf("split: %d parts, %v", len(parts), err)
	}
	again, err := SplitFile("beans.txt", ContentTypeText, data, 999)
	if err != nil || again[0].Part.FileID == parts[0].Part.FileID {
		t.Fatalf("file_id is not random: %v", err)
	}
	whole, err := JoinParts(parts)
	if err != nil || !bytes.Equal(whole.Data, data) || whole.Part != nil {
		t.Fatalf("join: %v", err)
	}
	c := Content{ContentType: ContentTypeText, Attachments: parts[:3]}
	b, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseContent(b)
	if err != nil || !sameAttachments(got.Attachments, c.Attachments) {
		t.Fatalf("round trip: %v", err)
	}
	clear(b)
	if !bytes.Equal(got.Attachments[0].Data, parts[0].Data) {
		t.Fatal("attachment data aliases the plaintext")
	}
}

func TestSplitFileRefuses(t *testing.T) {
	for _, v := range []struct {
		name, mediaType string
		size, partSize  int
	}{
		{"a", ContentTypeText, 10, 0},
		{"", ContentTypeText, 10, 5},
		{"a/b", ContentTypeText, 10, 5},
		{"a", "Text/Plain", 10, 5},
		{"a", ContentTypeText, 0x10000, 1},
	} {
		_, err := SplitFile(v.name, v.mediaType, make([]byte, v.size), v.partSize)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%q %q %d/%d: %v", v.name, v.mediaType, v.size, v.partSize, err)
		}
	}
	if parts, err := SplitFile("a", ContentTypeText, make([]byte, 0xffff), 1); err != nil ||
		len(parts) != 0xffff {
		t.Errorf("65535 parts: %v", err)
	}
}

func TestJoinPartsRefuses(t *testing.T) {
	parts := must(splitFile(testFileID, "a", ContentTypeText, []byte("abcdef"), 2))
	whole := Attachment{Name: "a", MediaType: ContentTypeText, Data: []byte("x")}
	badCount := *parts[0].Part
	badCount.Count = 1
	for _, v := range []struct {
		name, reason string
		parts        []Attachment
	}{
		{"repeated, one missing", JoinMissing, []Attachment{parts[0], parts[1], parts[1]}},
	} {
		_, err := JoinParts(v.parts)
		var je *JoinError
		if !errors.As(err, &je) || je.Reason != v.reason || !errors.Is(err, ErrJoin) {
			t.Errorf("%s: %v, want %s", v.name, err, v.reason)
		}
	}
	for name, ps := range map[string][]Attachment{
		"empty":            nil,
		"whole file":       {whole},
		"whole file later": {parts[0], whole},
		"invalid part":     {{Name: "a", MediaType: ContentTypeText, Part: &badCount}},
	} {
		if _, err := JoinParts(ps); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

func TestContentMarshalRefusesAttachments(t *testing.T) {
	ok := Attachment{Name: "a", MediaType: ContentTypeText}
	many := make([]Attachment, MaxAttachments+1)
	for i := range many {
		many[i] = ok
	}
	for name, atts := range map[string][]Attachment{
		"65":         many,
		"name":       {{Name: "..", MediaType: ContentTypeText}},
		"media type": {{Name: "a", MediaType: "text"}},
		"space":      {{Name: "a", MediaType: "text/plain; x=y"}},
		"part":       {{Name: "a", MediaType: ContentTypeText, Part: &Part{Count: 1}}},
	} {
		c := Content{ContentType: ContentTypeText, Attachments: atts}
		if _, err := c.Marshal(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDescriptorNotify(t *testing.T) {
	body := `{"protocol": 1, "host": "eee.coffee", "registration": "open", ` +
		`"federation": "open", "max_envelope_size": 65536, "pow_bits": 16`
	for _, v := range []struct {
		member string
		want   bool
	}{{"", false}, {`, "notify": true`, true}, {`, "notify": false`, false}} {
		d, err := ParseInstanceDescriptor([]byte(body + v.member + "}"))
		if err != nil || d.Notify != v.want {
			t.Errorf("%q: %v, %v", v.member, d, err)
		}
	}
}
