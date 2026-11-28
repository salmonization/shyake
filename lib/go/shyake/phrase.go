package shyake

import (
	_ "embed"
	"strings"
)

// bip39_english.txt is bitcoin/bips bip-0039/english.txt, byte for byte.
//
//go:embed bip39_english.txt
var wordListText string

// PhraseWords is the number of words in a recovery phrase (SPEC.md §6.9).
const PhraseWords = 24

var (
	wordList  = strings.Fields(wordListText)
	wordIndex = indexWords(wordList)
	abbrIndex = indexAbbreviations(wordList)
)

func indexWords(words []string) map[string]int {
	m := make(map[string]int, len(words))
	for i, w := range words {
		m[w] = i
	}
	return m
}

func indexAbbreviations(words []string) map[string]int {
	m := make(map[string]int, len(words))
	for i, w := range words {
		if len(w) > 4 {
			m[w[:4]] = i
		}
	}
	return m
}

// EncodePhrase returns the recovery phrase of a seed (SPEC.md §6.9).
func EncodePhrase(seed [32]byte) string {
	sum := sha256Sum(seed[:])
	var bits [33]byte
	copy(bits[:], seed[:])
	bits[32] = sum[0]
	words := make([]string, PhraseWords)
	for i := range words {
		words[i] = wordList[bitsAt(bits[:], 11*i)]
	}
	wipe(bits[:])
	return strings.Join(words, " ")
}

// ParsePhrase decodes a recovery phrase strictly (SPEC.md §6.9). The caller
// should wipe the result.
func ParsePhrase(phrase string) ([32]byte, error) { return parsePhrase(phrase, false) }

// ParsePhraseAbbreviated also accepts the first four letters of a word in
// place of the word (SPEC.md §6.9).
func ParsePhraseAbbreviated(phrase string) ([32]byte, error) { return parsePhrase(phrase, true) }

func parsePhrase(phrase string, abbreviated bool) ([32]byte, error) {
	var seed [32]byte
	words := strings.Split(phrase, " ")
	if len(words) != PhraseWords {
		return seed, malformed(ReasonPhraseLength, "phrase")
	}
	var bits [33]byte
	defer wipe(bits[:])
	for i, w := range words {
		idx, ok := wordIndex[w]
		if !ok && abbreviated && len(w) == 4 {
			idx, ok = abbrIndex[w]
		}
		if !ok {
			return seed, malformed(ReasonPhraseWord, "phrase")
		}
		setBitsAt(bits[:], 11*i, idx)
	}
	copy(seed[:], bits[:32])
	if sha256Sum(seed[:])[0] != bits[32] {
		wipe(seed[:])
		return seed, malformed(ReasonPhraseChecksum, "phrase")
	}
	return seed, nil
}

func bitsAt(b []byte, off int) int {
	v := 0
	for i := off; i < off+11; i++ {
		v = v<<1 | int(b[i/8]>>(7-i%8)&1)
	}
	return v
}

func setBitsAt(b []byte, off, v int) {
	for i := 0; i < 11; i++ {
		if v>>(10-i)&1 == 1 {
			p := off + i
			b[p/8] |= 1 << (7 - p%8)
		}
	}
}
