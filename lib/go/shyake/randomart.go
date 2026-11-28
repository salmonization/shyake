package shyake

import "strings"

// Randomart (SPEC.md Appendix A): the OpenSSH "drunken bishop" walk over all
// 32 bytes of a fingerprint, on a field of 17 × 9 cells.

const (
	RandomartWidth  = 17
	RandomartHeight = 9
)

const randomartSymbols = " .o+=*BOX@%&#/^"

// Randomart returns the 9 rows of 17 cells. The cells are normative. The
// frame is not: see RandomartFramed.
func Randomart(fp Fingerprint) [RandomartHeight]string {
	var count [RandomartWidth][RandomartHeight]int
	x, y := RandomartWidth/2, RandomartHeight/2
	for _, b := range fp {
		for range 4 {
			if b&1 != 0 {
				x++
			} else {
				x--
			}
			if b&2 != 0 {
				y++
			} else {
				y--
			}
			x = min(max(x, 0), RandomartWidth-1)
			y = min(max(y, 0), RandomartHeight-1)
			if count[x][y] < 14 {
				count[x][y]++
			}
			b >>= 2
		}
	}
	var rows [RandomartHeight]string
	for j := range rows {
		row := make([]byte, RandomartWidth)
		for i := range row {
			row[i] = randomartSymbols[count[i][j]]
		}
		rows[j] = string(row)
	}
	start := []byte(rows[RandomartHeight/2])
	start[RandomartWidth/2] = 'S'
	rows[RandomartHeight/2] = string(start)
	end := []byte(rows[y])
	end[x] = 'E'
	rows[y] = string(end)
	return rows
}

// RandomartFramed returns the randomart in the recommended frame, with
// "[ML-DSA-87]" in the top border and "[SHA256]" in the bottom border.
func RandomartFramed(fp Fingerprint) string {
	rows := Randomart(fp)
	var sb strings.Builder
	sb.WriteString(border("[ML-DSA-87]"))
	for _, r := range rows {
		sb.WriteString("|" + r + "|\n")
	}
	sb.WriteString(border("[SHA256]"))
	return sb.String()
}

// border centers a label in a border line the way OpenSSH does.
func border(label string) string {
	pad := RandomartWidth - len(label)
	left := pad / 2
	return "+" + strings.Repeat("-", left) + label + strings.Repeat("-", pad-left) + "+\n"
}
