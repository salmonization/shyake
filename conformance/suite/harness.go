package suite

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/salmonization/shyake/lib/go/shyake"
)

// Environment variables that configure the black-box suites.
const (
	EnvServer = "SHYAKE_SUITE_SERVER"
	EnvPeer   = "SHYAKE_SUITE_PEER"
	EnvConfig = "SHYAKE_SUITE_CONFIG"
	EnvAction = "SHYAKE_SUITE_ACTION"
	EnvExport = "SHYAKE_SUITE_EXPORT"
)

// ExitUnsupported is the exit code a server command returns when it does not
// offer instance data export/import (SPEC.md §16.3).
const ExitUnsupported = 3

const (
	defaultPowBits         = 16
	defaultMaxEnvelopeSize = 65536
	startupTimeout         = 30 * time.Second
	shutdownTimeout        = 5 * time.Second
	actionTimeout          = 60 * time.Second
	pollInterval           = 50 * time.Millisecond
)

// InviteConfig defines one pre-seeded invite code in a test instance
// configuration (SPEC.md §12.2).
type InviteConfig struct {
	Code      string `json:"code"`
	MaxUses   int    `json:"max_uses"`
	ExpiresAt uint64 `json:"expires_at,omitempty"`
}

// InstanceConfig is the JSON configuration written to SHYAKE_SUITE_CONFIG for
// each instance process started by the harness.
type InstanceConfig struct {
	Host                string         `json:"host"`
	Port                int            `json:"port"`
	DataDir             string         `json:"data_dir"`
	Registration        string         `json:"registration"`
	Invites             []InviteConfig `json:"invites,omitempty"`
	ReservedLocals      []string       `json:"reserved_locals,omitempty"`
	Federation          string         `json:"federation"`
	FederationAllowlist []string       `json:"federation_allowlist,omitempty"`
	PowBits             int            `json:"pow_bits"`
	MaxEnvelopeSize     int            `json:"max_envelope_size"`
	DevAllowHosts       []string       `json:"dev_allow_hosts,omitempty"`
	MaxMailboxBytes     int            `json:"max_mailbox_bytes,omitempty"`
}

// Instance is a running Shyake server process managed by the harness.
type Instance struct {
	Config  InstanceConfig
	Host    string
	BaseURL string

	rootDir string
	cmd     *exec.Cmd
	done    chan struct{}
	exitErr error
	logs    *syncBuffer

	stopOnce sync.Once
	stopErr  error
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Ports below the ephemeral ranges of Linux (from 32768) and macOS (from
// 49152), so that no process that binds port 0 takes one before its instance
// starts.
const (
	portFirst = 20000
	portCount = 12000
)

var (
	portMu   sync.Mutex
	portNext = portFirst + os.Getpid()%portCount
)

// AllocPort returns a TCP port on 127.0.0.1 that is free now and that it has
// not returned before.
func AllocPort() (int, error) {
	portMu.Lock()
	defer portMu.Unlock()
	for range portCount {
		port := portNext
		portNext = portFirst + (portNext-portFirst+1)%portCount
		ln, err := net.Listen("tcp", LoopbackHost(port))
		if err != nil {
			continue
		}
		if err := ln.Close(); err != nil {
			return 0, fmt.Errorf("close port probe: %w", err)
		}
		return port, nil
	}
	return 0, errors.New("allocate port: no free port below the ephemeral range")
}

// LoopbackHost formats a canonical loopback host for port (SPEC.md §4.1.1).
func LoopbackHost(port int) string {
	return fmt.Sprintf("127.0.0.1:%d", port)
}

// StartInstance writes cfg to a temporary file, starts command with
// SHYAKE_SUITE_CONFIG pointing to it, and waits until GET instance succeeds.
func StartInstance(ctx context.Context, command string, cfg InstanceConfig) (*Instance, error) {
	if command == "" {
		return nil, errors.New("start instance: empty server command")
	}
	if cfg.Port == 0 {
		port, err := AllocPort()
		if err != nil {
			return nil, err
		}
		cfg.Port = port
	}
	if cfg.Host == "" {
		cfg.Host = LoopbackHost(cfg.Port)
	}
	if cfg.Registration == "" {
		cfg.Registration = "open"
	}
	if cfg.Federation == "" {
		cfg.Federation = "open"
	}
	if cfg.PowBits == 0 {
		cfg.PowBits = defaultPowBits
	}
	if cfg.MaxEnvelopeSize == 0 {
		cfg.MaxEnvelopeSize = defaultMaxEnvelopeSize
	}

	rootDir, err := os.MkdirTemp("", "shyake-suite-*")
	if err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}
	if cfg.DataDir == "" {
		dataDir := filepath.Join(rootDir, "data")
		if err := os.Mkdir(dataDir, 0o700); err != nil {
			_ = os.RemoveAll(rootDir)
			return nil, fmt.Errorf("create data dir: %w", err)
		}
		cfg.DataDir = dataDir
	}

	rawCfg, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		_ = os.RemoveAll(rootDir)
		return nil, fmt.Errorf("marshal config: %w", err)
	}
	cfgPath := filepath.Join(rootDir, "config.json")
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		_ = os.RemoveAll(rootDir)
		return nil, fmt.Errorf("write config: %w", err)
	}

	logs := &syncBuffer{}
	//nolint:gosec // G204: runs the operator-supplied server command under test.
	cmd := exec.Command("/bin/sh", "-c", command)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Env = append(os.Environ(), EnvConfig+"="+cfgPath)
	cmd.Stdout = logs
	cmd.Stderr = logs

	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(rootDir)
		return nil, fmt.Errorf("start server %q: %w", command, err)
	}

	inst := &Instance{
		Config:  cfg,
		Host:    cfg.Host,
		BaseURL: fmt.Sprintf("http://%s/_shyake/v1/", cfg.Host),
		rootDir: rootDir,
		cmd:     cmd,
		done:    make(chan struct{}),
		logs:    logs,
	}
	go func() {
		inst.exitErr = cmd.Wait()
		close(inst.done)
	}()

	readyCtx, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()

	if err := inst.waitReady(readyCtx); err != nil {
		_ = inst.Stop()
		return nil, fmt.Errorf(
			"instance %s not ready: %w\nserver output:\n%s",
			cfg.Host, err, logs.String(),
		)
	}
	return inst, nil
}

func (i *Instance) waitReady(ctx context.Context) error {
	client := &http.Client{Timeout: 2 * time.Second}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	var lastErr error
	for {
		if err := i.probe(ctx, client); err == nil {
			return nil
		} else {
			lastErr = err
		}

		select {
		case <-i.done:
			return fmt.Errorf("process exited before ready: %w", i.exitErr)
		case <-ctx.Done():
			return fmt.Errorf(
				"timed out (%w): last probe error: %v", ctx.Err(), lastErr,
			)
		case <-ticker.C:
		}
	}
}

func (i *Instance) probe(ctx context.Context, client *http.Client) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, i.BaseURL+"instance", nil)
	if err != nil {
		return err
	}
	req.Host = i.Host

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET instance returned %d", resp.StatusCode)
	}
	desc, err := shyake.ParseInstanceDescriptor(body)
	if err != nil {
		return fmt.Errorf("decode GET instance: %w", err)
	}
	if desc.Host != i.Host {
		return fmt.Errorf("GET instance host = %q, want %q", desc.Host, i.Host)
	}
	return nil
}

// Logs returns the captured stdout and stderr of the instance process.
func (i *Instance) Logs() string {
	if i == nil || i.logs == nil {
		return ""
	}
	return i.logs.String()
}

// Stop terminates the instance process group and removes its temporary files.
func (i *Instance) Stop() error {
	if i == nil {
		return nil
	}
	i.stopOnce.Do(func() {
		if i.cmd != nil && i.cmd.Process != nil {
			pgid := i.cmd.Process.Pid
			_ = syscall.Kill(-pgid, syscall.SIGTERM)

			timer := time.NewTimer(shutdownTimeout)
			defer timer.Stop()

			select {
			case <-i.done:
			case <-timer.C:
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
				<-i.done
			}
		}
		if i.rootDir != "" {
			i.stopErr = os.RemoveAll(i.rootDir)
		}
	})
	return i.stopErr
}

// RunAction executes command once with SHYAKE_SUITE_ACTION (export or import),
// SHYAKE_SUITE_EXPORT, and SHYAKE_SUITE_CONFIG set, returning its exit code
// and captured output (SPEC.md §16.3).
func RunAction(
	ctx context.Context,
	command, action, exportPath string,
	cfg InstanceConfig,
) (int, string, error) {
	if command == "" {
		return -1, "", errors.New("run action: empty server command")
	}
	if cfg.DataDir == "" {
		return -1, "", errors.New("run action: empty data_dir")
	}
	if cfg.Host == "" && cfg.Port != 0 {
		cfg.Host = LoopbackHost(cfg.Port)
	}
	if cfg.Registration == "" {
		cfg.Registration = "open"
	}
	if cfg.Federation == "" {
		cfg.Federation = "open"
	}
	if cfg.PowBits == 0 {
		cfg.PowBits = defaultPowBits
	}
	if cfg.MaxEnvelopeSize == 0 {
		cfg.MaxEnvelopeSize = defaultMaxEnvelopeSize
	}

	tmpDir, err := os.MkdirTemp("", "shyake-suite-action-*")
	if err != nil {
		return -1, "", fmt.Errorf("create temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	rawCfg, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return -1, "", fmt.Errorf("marshal config: %w", err)
	}
	cfgPath := filepath.Join(tmpDir, "config.json")
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		return -1, "", fmt.Errorf("write config: %w", err)
	}

	logs := &syncBuffer{}
	//nolint:gosec // G204: runs the operator-supplied server command under test.
	cmd := exec.Command("/bin/sh", "-c", command)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Env = append(
		os.Environ(),
		EnvConfig+"="+cfgPath,
		EnvAction+"="+action,
		EnvExport+"="+exportPath,
	)
	cmd.Stdout = logs
	cmd.Stderr = logs

	if err := cmd.Start(); err != nil {
		return -1, "", fmt.Errorf("start action %q: %w", action, err)
	}

	var waitErr error
	done := make(chan struct{})
	go func() {
		waitErr = cmd.Wait()
		close(done)
	}()

	actCtx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()

	select {
	case <-done:
	case <-actCtx.Done():
		pgid := cmd.Process.Pid
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-done
		return -1, logs.String(), fmt.Errorf(
			"action %q timed out (%w)", action, actCtx.Err(),
		)
	}

	if waitErr == nil {
		return 0, logs.String(), nil
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		return exitErr.ExitCode(), logs.String(), waitErr
	}
	return -1, logs.String(), waitErr
}
