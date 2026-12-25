//go:build unix

package main

import (
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/salmonization/shyake/server/go/internal/store"
)

func TestExportFileMode(t *testing.T) {
	st, err := store.Open(t.TempDir(), "eee.coffee")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	path := filepath.Join(t.TempDir(), "backup.shyi")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	old := syscall.Umask(0o277)
	defer syscall.Umask(old)
	if err := exportTo(slog.New(slog.DiscardHandler), st, path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("export file has mode %o", mode)
	}
}
