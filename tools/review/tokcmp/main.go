// Tokcmp reports where two Go files differ in anything but layout: line breaks, trailing commas,
// string literals split with +, and the wrapping of comments. Run it on a change that claims to
// touch only layout (docs/WORKFLOW.md).
package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("tokcmp: ")
	if len(os.Args) != 3 {
		fail(errors.New("usage: tokcmp old.go new.go"))
	}
	old, err := readFile(os.Args[1])
	if err != nil {
		fail(err)
	}
	cur, err := readFile(os.Args[2])
	if err != nil {
		fail(err)
	}
	hunks, err := compare(old, cur)
	if err != nil {
		fail(err)
	}
	for _, h := range hunks {
		if _, err := fmt.Fprintln(os.Stdout, h); err != nil {
			fail(err)
		}
	}
	if len(hunks) > 0 {
		os.Exit(1)
	}
}

func fail(err error) {
	log.Print(err)
	os.Exit(2)
}

func readFile(path string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	src, err := root.ReadFile(filepath.Base(path))
	return src, errors.Join(err, root.Close())
}
