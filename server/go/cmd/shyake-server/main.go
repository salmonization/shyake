// Command shyake-server runs a Shyake instance (SPEC.md §16).
package main

import (
	"context"
	"errors"
	"flag"
	"io"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/salmonization/shyake/server/go/internal/config"
	"github.com/salmonization/shyake/server/go/internal/fed"
	"github.com/salmonization/shyake/server/go/internal/server"
	"github.com/salmonization/shyake/server/go/internal/store"
)

var version = "0.1.0"

const housekeepingEvery = 10 * time.Minute

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	action, args := "serve", os.Args[1:]
	if len(args) > 0 && (args[0] == "export" || args[0] == "import") {
		action, args = args[0], args[1:]
	}
	if err := run(log, action, args); err != nil {
		log.Error("shyake-server failed", "error", err.Error())
		os.Exit(1)
	}
}

// run runs one action. Without -config, the suite contract of
// conformance/suite/README.md applies: SHYAKE_SUITE_CONFIG names the
// configuration, SHYAKE_SUITE_ACTION picks export or import, and
// SHYAKE_SUITE_EXPORT names the export file.
func run(log *slog.Logger, action string, args []string) error {
	fs := flag.NewFlagSet("shyake-server "+action, flag.ContinueOnError)
	path := fs.String("config", "", "configuration file")
	var file *string
	switch action {
	case "export":
		file = fs.String("out", "", "file to write the export to")
	case "import":
		file = fs.String("in", "", "file to read the export from")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	suite := false
	if *path == "" {
		*path, suite = os.Getenv("SHYAKE_SUITE_CONFIG"), true
		a := os.Getenv("SHYAKE_SUITE_ACTION")
		if *path != "" && a != "" && action == "serve" {
			action, file = a, new(os.Getenv("SHYAKE_SUITE_EXPORT"))
		}
	}
	if *path == "" {
		return errors.New("no configuration: pass -config or set SHYAKE_SUITE_CONFIG")
	}
	cfg, err := config.Load(*path, suite)
	if err != nil {
		return err
	}
	//nolint:gosec // G703: the operator names the data directory.
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	st, err := store.Open(cfg.DataDir, cfg.Host)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	switch action {
	case "export":
		return exportTo(log, st, *file)
	case "import":
		return importFrom(log, st, *file)
	case "serve":
		return serve(log, cfg, st)
	}
	return errors.New("unknown action " + action)
}

func serve(log *slog.Logger, cfg *config.Config, st *store.Store) error {

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	srv := server.New(cfg, st, fed.New(cfg.DevAllowHosts), log, "shyake-server-go "+version)
	hs := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
		BaseContext:       server.BaseContext(ctx),
		ErrorLog:          stdlog.New(io.Discard, "", 0),
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	log.Info(
		"shyake-server started", "version", version, "host", cfg.Host,
		"listen", cfg.Listen, "tls", cfg.TLSCert != "",
	)

	go housekeeping(ctx, srv, log)
	errc := make(chan error, 1)
	go func() {
		if cfg.TLSCert != "" {
			errc <- hs.ServeTLS(ln, cfg.TLSCert, cfg.TLSKey)
		} else {
			errc <- hs.Serve(ln)
		}
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := hs.Shutdown(shutdown); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if err := srv.Shutdown(shutdown); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	log.Info("shyake-server stopped")
	return nil
}

// exportTo writes an instance data export (SPEC.md §16.3) to a new file in
// path's directory, then renames it to path. The file has mode 0600.
func exportTo(log *slog.Logger, st *store.Store, path string) error {
	if path == "" {
		return errors.New("no export file")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".shyake-export-*")
	if err != nil {
		return err
	}
	//nolint:gosec // G703: the operator names the export file.
	defer func() { _ = os.Remove(f.Name()) }()
	err = st.Export(f, uint64(max(time.Now().Unix(), 0)))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path) //nolint:gosec // G703: as above.
	}
	if err != nil {
		return err
	}
	log.Info("shyake-server export written")
	return nil
}

// importFrom imports an instance data export (SPEC.md §16.3) into empty
// storage.
func importFrom(log *slog.Logger, st *store.Store, path string) error {
	if path == "" {
		return errors.New("no export file")
	}
	f, err := os.Open(path) //nolint:gosec // G304: the operator names the export file.
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := st.Import(f); err != nil {
		return err
	}
	log.Info("shyake-server import done")
	return nil
}

func housekeeping(ctx context.Context, srv *server.Server, log *slog.Logger) {
	t := time.NewTicker(housekeepingEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := srv.Housekeeping(); err != nil {
				log.Error("housekeeping", "error", err.Error())
			}
		}
	}
}
