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
	if err := run(log); err != nil {
		log.Error("shyake-server stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	path := flag.String("config", "", "configuration file")
	flag.Parse()
	suite := false
	if *path == "" {
		*path, suite = os.Getenv("SHYAKE_SUITE_CONFIG"), true
	}
	if *path == "" {
		return errors.New("no configuration: pass -config or set SHYAKE_SUITE_CONFIG")
	}
	cfg, err := config.Load(*path, suite)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	st, err := store.Open(cfg.DataDir, cfg.Host)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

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
	log.Info("shyake-server stopped")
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
