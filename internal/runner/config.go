// Package runner is the runner of 0006 §7: a small program in a private
// network that keeps outbound WebSocket connections to the gate and, when
// the gate asks, opens a TCP connection to a destination on its own local
// list and copies bytes between it and one more WebSocket to the gate. It
// listens on nothing, runs no commands, holds no credential and parses no
// protocol: SSH and TLS end in the gate, the runner sees ciphertext.
//
// It trusts the gate twice: the gate's TLS certificate (system roots) and
// the gate's identity key (gate_key in its file), whose private half exists
// only inside the gate's open secret store. Nothing is opened for a gate that
// has not proven that key on the connection, and every open carries its own
// signature by that key. A site's people keep the last word: only the
// destinations listed in the file can ever be reached, whatever the gate
// asks, and every connection is logged locally (H5).
package runner

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/jetsoft-cz/agent-gate/internal/tunnel/proto"
)

// Config is the runner's file (TOML), the one file it is configured with.
type Config struct {
	// GateURL is the gate's public URL (https://host[:port]).
	GateURL string `toml:"gate_url"`
	// GateKey is the gate's identity public key, "ed25519:…", copied from
	// the gate's Settings → Runners page.
	GateKey string `toml:"gate_key"`
	// Connections is the number of standing control connections (1–16,
	// default 2).
	Connections int `toml:"connections,omitempty"`
	// Destinations are the only host:port the runner ever connects to,
	// compared literally with what the gate asks (host case-insensitively,
	// no wildcards, no name resolution in the comparison).
	Destinations []string `toml:"destinations"`
	// KeyFile is the runner's private key (created at the first start, mode
	// 0600); default runner.key beside the configuration file.
	KeyFile string `toml:"key_file,omitempty"`
	// LogFile, if set, receives the local log as well as stdout.
	LogFile string `toml:"log_file,omitempty"`
	// StatusFile is where the state is kept for `agent-gate runner status`;
	// default runner.status.json beside the configuration file.
	StatusFile string `toml:"status_file,omitempty"`
	// MaxStreams bounds the connections open at once (default 16).
	MaxStreams int `toml:"max_streams,omitempty"`
	// IdleTimeout closes a stream without traffic in either direction for
	// that long (default 10m).
	IdleTimeout duration `toml:"idle_timeout,omitempty"`
	// DrainTimeout is how long a stopping runner (SIGTERM, a service or
	// container stop) waits for its open connections to finish before it
	// closes them; meanwhile it opens no new ones (default 15s, at most 5m).
	// A connection cut while a command runs leaves its result unknown.
	DrainTimeout duration `toml:"drain_timeout,omitempty"`

	path    string
	gateURL string
	gateKey []byte
	dests   []dest
}

type dest struct {
	host string
	port int
}

type duration struct{ time.Duration }

func (d *duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

func (d duration) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

// Defaults.
const (
	DefaultConnections = 2
	DefaultMaxStreams  = 16
	DefaultIdleTimeout = 10 * time.Minute
	// the gate's write steps have a 60s timeout by default, its reads 30s:
	// 15s lets the usual command finish, and stays well inside the stop
	// timeouts of systemd (90s) and lxc-stop (60s)
	DefaultDrainTimeout = 15 * time.Second
	MaxDrainTimeout     = 5 * time.Minute
)

// LoadConfig reads and checks the runner's file.
func LoadConfig(path string) (*Config, error) {
	var c Config
	md, err := toml.DecodeFile(path, &c)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, len(und))
		for i, k := range und {
			keys[i] = k.String()
		}
		return nil, fmt.Errorf("%s: unknown keys: %s", path, strings.Join(keys, ", "))
	}
	c.path = path
	if err := c.check(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

func (c *Config) check() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	u, err := proto.NormalizeGateURL(c.GateURL)
	switch {
	case err != nil:
		add("gate_url: %v", err)
	case !strings.HasPrefix(u, "https://"):
		add("gate_url must be https (the runner verifies the gate's certificate)")
	}
	c.gateURL = u
	if k, err := proto.ParseKey(c.GateKey); err != nil {
		add("gate_key: %v – copy it from the gate's Settings → Runners page", err)
	} else {
		c.gateKey = k
	}
	if c.Connections == 0 {
		c.Connections = DefaultConnections
	}
	if c.Connections < 1 || c.Connections > proto.MaxConnections {
		add("connections must be 1-%d", proto.MaxConnections)
	}
	if c.MaxStreams == 0 {
		c.MaxStreams = DefaultMaxStreams
	}
	if c.MaxStreams < 1 || c.MaxStreams > 1024 {
		add("max_streams must be 1-1024")
	}
	if c.IdleTimeout.Duration == 0 {
		c.IdleTimeout.Duration = DefaultIdleTimeout
	}
	if c.IdleTimeout.Duration < 10*time.Second {
		add("idle_timeout must be at least 10s")
	}
	if c.DrainTimeout.Duration == 0 {
		c.DrainTimeout.Duration = DefaultDrainTimeout
	}
	if c.DrainTimeout.Duration < 0 || c.DrainTimeout.Duration > MaxDrainTimeout {
		add("drain_timeout must be positive and at most 5m")
	}
	if len(c.Destinations) > proto.MaxDestinations {
		add("at most %d destinations", proto.MaxDestinations)
	}
	c.dests = nil
	for _, d := range c.Destinations {
		h, p, err := proto.ParseDest(d)
		if err != nil {
			add("destinations: %v", err)
			continue
		}
		c.dests = append(c.dests, dest{h, p})
	}
	dir := filepath.Dir(c.path)
	if c.KeyFile == "" {
		c.KeyFile = filepath.Join(dir, "runner.key")
	}
	if c.StatusFile == "" {
		c.StatusFile = filepath.Join(dir, "runner.status.json")
	}
	return errors.Join(errs...)
}

// Allowed reports whether host:port is on the destination list.
func (c *Config) Allowed(host string, port int) bool {
	for _, d := range c.dests {
		if proto.SameDest(d.host, d.port, host, port) {
			return true
		}
	}
	return false
}

// GateURLNormalized is the gate URL as the hello binds it.
func (c *Config) GateURLNormalized() string { return c.gateURL }

// ConfigFromFields builds a checked configuration without a file (tests and
// embedding); dir is where the key and status files go by default.
func ConfigFromFields(c Config, dir string) (*Config, error) {
	c.path = filepath.Join(dir, "runner.toml")
	if err := c.check(); err != nil {
		return nil, err
	}
	return &c, nil
}

// ExampleConfig is the file the Runners page and the docs show.
func ExampleConfig(gateURL, gateKey string) string {
	return fmt.Sprintf(`# agent-gate runner
gate_url    = %q
gate_key    = %q
connections = 2

# The only host:port this runner ever connects to (exact, no wildcards).
destinations = [
  # "192.168.1.12:22",
  # "nas.lan:443",
]
`, gateURL, gateKey)
}

// readFileLimited reads a small file.
func readFileLimited(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, max)
	}
	return b, nil
}
