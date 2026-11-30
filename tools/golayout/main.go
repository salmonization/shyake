// Golayout checks how Go code breaks calls, signatures, and composite literals across lines, as
// AGENTS.md (Go) asks. With -w it rewrites every break it can fix without a new variable.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"os"
	"strings"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("golayout: ")
	write := flag.Bool("w", false, "rewrite the breaks that need no new variable")
	flag.Usage = func() {
		log.Print("usage: golayout [-w] directory ...")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	found := 0
	for _, dir := range flag.Args() {
		n, err := walk(dir, *write)
		if err != nil {
			log.Fatal(err)
		}
		found += n
	}
	if found > 0 {
		os.Exit(1)
	}
}

func walk(dir string, write bool) (int, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, err
	}
	found := 0
	err = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != "." && skipDir(d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		n, err := run(root, path, write)
		found += n
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		return nil
	})
	return found, errors.Join(err, root.Close())
}

func skipDir(name string) bool {
	return name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".")
}

func run(root *os.Root, path string, write bool) (int, error) {
	src, err := root.ReadFile(path)
	if err != nil {
		return 0, err
	}
	name := root.Name() + string(os.PathSeparator) + path
	if write {
		out, err := fix(name, src)
		if err != nil {
			return 0, err
		}
		if !bytes.Equal(out, src) {
			info, err := root.Stat(path)
			if err != nil {
				return 0, err
			}
			if err := root.WriteFile(path, out, info.Mode().Perm()); err != nil {
				return 0, err
			}
			src = out
		}
	}
	findings, err := check(name, src)
	if err != nil {
		return 0, errors.Join(errors.New("cannot parse"), err)
	}
	for _, f := range findings {
		if _, err := fmt.Fprintf(os.Stdout, "%s: %s\n", f.pos, f.msg); err != nil {
			return 0, err
		}
	}
	return len(findings), nil
}
