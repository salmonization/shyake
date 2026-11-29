package suite

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestHelperDummyServer is invoked as a subprocess by harness unit tests to
// exercise StartInstance and Stop without requiring a real Shyake server.
func TestHelperDummyServer(t *testing.T) {
	if os.Getenv("SHYAKE_TEST_HELPER_DUMMY") != "1" {
		return
	}
	cfgPath := os.Getenv(EnvConfig)
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	var cfg InstanceConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("parse config: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/_shyake/v1/instance", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"protocol":          1,
			"host":              cfg.Host,
			"registration":      cfg.Registration,
			"federation":        cfg.Federation,
			"max_envelope_size": cfg.MaxEnvelopeSize,
			"pow_bits":          cfg.PowBits,
		})
	})

	srv := &http.Server{
		Addr:              cfg.Host,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	_ = srv.ListenAndServe()
	os.Exit(0)
}

func TestHarnessStartAndStop(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := fmt.Sprintf("SHYAKE_TEST_HELPER_DUMMY=1 %q -test.run=^TestHelperDummyServer$", exe)

	inst, err := StartInstance(context.Background(), cmd, InstanceConfig{
		Registration:    "invite",
		Invites:         []InviteConfig{{Code: "test-code", MaxUses: 1}},
		ReservedLocals:  []string{"admin"},
		Federation:      "allowlist",
		PowBits:         16,
		MaxEnvelopeSize: 65536,
	})
	if err != nil {
		t.Fatalf("StartInstance: %v", err)
	}
	dataDir := inst.Config.DataDir
	if _, err := os.Stat(dataDir); err != nil {
		t.Fatalf("data dir missing: %v", err)
	}
	if err := inst.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
		t.Fatalf("data dir not cleaned up after Stop: %v", err)
	}
}

func TestHarnessFailsFastOnImmediateExit(t *testing.T) {
	_, err := StartInstance(context.Background(), "echo boom >&2; exit 2", InstanceConfig{})
	if err == nil {
		t.Fatal("expected StartInstance to fail when process exits immediately")
	}
	if !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected stderr in error, got: %v", err)
	}
}
