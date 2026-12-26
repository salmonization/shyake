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
	if inst.Config.SenderSharePercent != 100 || inst.Config.HostSharePercent != 100 {
		t.Fatalf(
			"share defaults = (%d, %d), want (100, 100)",
			inst.Config.SenderSharePercent, inst.Config.HostSharePercent,
		)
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

func TestHarnessRunAction(t *testing.T) {
	dataDir := t.TempDir()
	expPath := dataDir + "/out.shyi"
	cfg := InstanceConfig{Host: "127.0.0.1:18080", Port: 18080, DataDir: dataDir}

	cmdOK := `printf '%s:%s' "$SHYAKE_SUITE_ACTION" "$SHYAKE_SUITE_EXPORT" ` +
		`> "$SHYAKE_SUITE_EXPORT"`
	code, out, err := RunAction(context.Background(), cmdOK, "export", expPath, cfg)
	if err != nil || code != 0 {
		t.Fatalf("RunAction ok: code=%d err=%v out=%q", code, err, out)
	}
	got, err := os.ReadFile(expPath)
	if err != nil {
		t.Fatalf("read export file: %v", err)
	}
	if want := "export:" + expPath; string(got) != want {
		t.Fatalf("export file = %q, want %q", got, want)
	}

	code3, _, err3 := RunAction(context.Background(), "exit 3", "export", expPath, cfg)
	if err3 == nil || code3 != ExitUnsupported {
		t.Fatalf(
			"RunAction unsupported: code=%d err=%v, want %d",
			code3, err3, ExitUnsupported,
		)
	}

	cmdFail := "echo bad >&2; exit 1"
	code1, out1, err1 := RunAction(context.Background(), cmdFail, "import", expPath, cfg)
	if err1 == nil || code1 != 1 || !strings.Contains(out1, "bad") {
		t.Fatalf("RunAction fail: code=%d err=%v out=%q", code1, err1, out1)
	}
}

func TestHarnessSharePercentConfig(t *testing.T) {
	dataDir := t.TempDir()
	dumpCmd := `cat "$SHYAKE_SUITE_CONFIG" > "$SHYAKE_SUITE_EXPORT"`

	t.Run("defaults_to_100", func(t *testing.T) {
		outPath := dataDir + "/default.json"
		cfg := InstanceConfig{Host: "127.0.0.1:18080", Port: 18080, DataDir: dataDir}
		code, out, err := RunAction(context.Background(), dumpCmd, "export", outPath, cfg)
		if err != nil || code != 0 {
			t.Fatalf("RunAction: code=%d err=%v out=%q", code, err, out)
		}
		raw, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("read config dump: %v", err)
		}
		var parsed InstanceConfig
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Fatalf("unmarshal config dump: %v", err)
		}
		if parsed.SenderSharePercent != 100 || parsed.HostSharePercent != 100 {
			t.Fatalf(
				"written share defaults = (%d, %d), want (100, 100)",
				parsed.SenderSharePercent, parsed.HostSharePercent,
			)
		}
	})

	t.Run("preserves_explicit_values", func(t *testing.T) {
		outPath := dataDir + "/custom.json"
		cfg := InstanceConfig{
			Host:               "127.0.0.1:18080",
			Port:               18080,
			DataDir:            dataDir,
			SenderSharePercent: 10,
			HostSharePercent:   19,
		}
		code, out, err := RunAction(context.Background(), dumpCmd, "export", outPath, cfg)
		if err != nil || code != 0 {
			t.Fatalf("RunAction: code=%d err=%v out=%q", code, err, out)
		}
		raw, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("read config dump: %v", err)
		}
		var parsed InstanceConfig
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Fatalf("unmarshal config dump: %v", err)
		}
		if parsed.SenderSharePercent != 10 || parsed.HostSharePercent != 19 {
			t.Fatalf(
				"written share values = (%d, %d), want (10, 19)",
				parsed.SenderSharePercent, parsed.HostSharePercent,
			)
		}
	})
}
