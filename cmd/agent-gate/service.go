package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/jetsoft-cz/agent-gate/internal/runner"
)

// `agent-gate service …` runs the gate or a runner as a service of this
// machine: a Windows service (service_windows.go) or a systemd unit
// (service_linux.go). This file holds what both share: the arguments, the
// defaults, the environment handling – all testable on any OS.

const (
	modeGate   = "gate"
	modeRunner = "runner"
)

// serviceOpts is what `service <action>` was asked for, defaults filled in.
type serviceOpts struct {
	Action  string
	Mode    string
	Name    string // service name
	Config  string // gate: optional bootstrap file; runner: its configuration (kept in Data)
	Data    string // the service's directory: state, key, logs
	Account string // Windows: service account; Linux: system user
	Env     []string
	EnvFile string
	NoStart bool
}

const serviceUsage = `usage:
  agent-gate service install   --mode gate|runner [--name n] [--config file] [--data dir]
                               [--account a] [--env KEY=VALUE]... [--env-file file] [--no-start]
  agent-gate service uninstall|start|stop|status --mode gate|runner [--name n] [--config file] [--data dir]

  --mode     gate (agent-gate serve) or runner (agent-gate runner); required
  --name     service name (default agent-gate / agent-gate-runner)
  --config   runner: its configuration file, required by install – it is copied into --data when it is
             elsewhere, the key and status files live beside it; gate: the bootstrap file, optional
             (the bootstrap can come from --env alone, except tls_cert/tls_key, which are file-only;
             tls = acme needs no file: --env AGENT_GATE_TLS=acme)
  --data     the service's directory, readable only by administrators and the service account
             (default %ProgramData%\<name> on Windows, /var/lib/<name> on Linux)
  --account  Windows: the service account (default NT SERVICE\<name>, a virtual account);
             Linux: the system user, created if missing (default agent-gate / agent-gate-runner)
  --env, --env-file   gate: bootstrap values (AGENT_GATE_*, PORT, HTTP(S)_PROXY, NO_PROXY, SSL_CERT_*) kept
             by the service: the service's Environment value (Windows), /etc/agent-gate/<name>.env (Linux)
  --no-start install only: do not start the service
`

func defaultServiceName(mode string) string {
	if mode == modeRunner {
		return "agent-gate-runner"
	}
	return "agent-gate"
}

// pathFor joins elements the way goos does (the Linux unit is built on any OS).
func pathFor(goos string, elem ...string) string {
	if goos == "windows" {
		return strings.Join(elem, `\`)
	}
	return strings.Join(elem, "/")
}

func defaultServiceData(goos, name string, getenv func(string) string) string {
	if goos == "windows" {
		pd := getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return pathFor(goos, strings.TrimRight(pd, `\`), name)
	}
	return "/var/lib/" + name
}

// multiFlag collects a repeatable flag.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// parseServiceArgs reads `service <action> flags`. goos decides the defaults.
func parseServiceArgs(goos string, args []string, getenv func(string) string) (*serviceOpts, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("%s", serviceUsage)
	}
	o := &serviceOpts{Action: args[0]}
	switch o.Action {
	case "install", "uninstall", "start", "stop", "status", "run":
	default:
		return nil, fmt.Errorf("unknown service command %q\n%s", o.Action, serviceUsage)
	}
	fs := flag.NewFlagSet("service "+o.Action, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var env multiFlag
	fs.StringVar(&o.Mode, "mode", "", "gate or runner")
	fs.StringVar(&o.Name, "name", "", "service name")
	fs.StringVar(&o.Config, "config", "", "configuration file")
	fs.StringVar(&o.Data, "data", "", "data directory")
	fs.StringVar(&o.Account, "account", "", "service account")
	fs.Var(&env, "env", "KEY=VALUE for the gate (repeatable)")
	fs.StringVar(&o.EnvFile, "env-file", "", "file of KEY=VALUE lines")
	fs.BoolVar(&o.NoStart, "no-start", false, "do not start after install")
	if err := fs.Parse(args[1:]); err != nil {
		return nil, err
	}
	if fs.NArg() != 0 {
		return nil, fmt.Errorf("unexpected argument %q\n%s", fs.Arg(0), serviceUsage)
	}
	if o.Mode != modeGate && o.Mode != modeRunner {
		return nil, fmt.Errorf("--mode gate|runner is required\n%s", serviceUsage)
	}
	if o.Name == "" {
		o.Name = defaultServiceName(o.Mode)
	}
	if !validServiceName(o.Name) {
		return nil, fmt.Errorf("--name %q: use letters, digits, '-', '_' and '.' only", o.Name)
	}
	if o.Data == "" {
		o.Data = defaultServiceData(goos, o.Name, getenv)
	}
	if o.Config != "" && o.Action != "run" {
		o.Config = absFor(goos, o.Config)
	}
	o.Data = absFor(goos, o.Data)
	if o.Mode == modeRunner && o.Action == "install" && o.Config == "" {
		return nil, fmt.Errorf("--config is required for a runner: its configuration file (docs/runner.md §1)")
	}
	if o.Action != "install" && (len(env) > 0 || o.EnvFile != "" || o.NoStart || o.Account != "") {
		return nil, fmt.Errorf("--env, --env-file, --account and --no-start belong to install")
	}
	if o.Mode == modeRunner && (len(env) > 0 || o.EnvFile != "") {
		return nil, fmt.Errorf("--env and --env-file are for the gate; a runner is configured by its file")
	}
	// the runner's configuration is kept in the data directory (key and
	// status files are created beside it): default location
	if o.Mode == modeRunner && o.Config == "" {
		o.Config = pathFor(goos, o.Data, "runner.toml")
	}
	envs, err := collectEnv(env, o.EnvFile)
	if err != nil {
		return nil, err
	}
	o.Env = envs
	return o, nil
}

func validServiceName(n string) bool {
	if n == "" || len(n) > 80 {
		return false
	}
	for _, r := range n {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

// absFor makes p absolute on the running OS; for the other OS (tests) it is
// left alone when it already looks absolute there.
func absFor(goos, p string) string {
	if goos != runtime.GOOS {
		return p
	}
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}

// envAllowed: what a service may be given. The bootstrap, the port a platform
// names, and the proxy / CA variables of Go's standard library.
func envAllowed(k string) bool {
	if strings.HasPrefix(k, "AGENT_GATE_") {
		return true
	}
	switch strings.ToUpper(k) {
	case "PORT", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR":
		return true
	}
	return false
}

// parseEnvLine reads KEY=VALUE (optional "export ", optional quotes).
func parseEnvLine(line string) (k, v string, err error) {
	k, v, ok := strings.Cut(line, "=")
	k = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(k), "export "))
	if !ok || k == "" || strings.ContainsAny(k, " \t\"'") {
		return "", "", fmt.Errorf("%q is not KEY=VALUE", line)
	}
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		v = v[1 : len(v)-1]
	}
	if strings.ContainsAny(v, "\r\n\x00") {
		return "", "", fmt.Errorf("%s: the value has a line break", k)
	}
	if !envAllowed(k) {
		return "", "", fmt.Errorf("%s: a service takes AGENT_GATE_*, PORT, HTTP_PROXY, HTTPS_PROXY, NO_PROXY, SSL_CERT_FILE and SSL_CERT_DIR only", k)
	}
	return k, v, nil
}

// collectEnv merges --env-file and --env (the flags win), as KEY=VALUE in a
// stable order, one entry per key.
func collectEnv(flags []string, file string) ([]string, error) {
	vals := map[string]string{}
	var order []string
	add := func(k, v string) {
		if _, ok := vals[k]; !ok {
			order = append(order, k)
		}
		vals[k] = v
	}
	if file != "" {
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for n := 1; sc.Scan(); n++ {
			line := strings.TrimSpace(sc.Text())
			if n == 1 {
				line = strings.TrimPrefix(line, "\ufeff")
			}
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, err := parseEnvLine(line)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %v", file, n, err)
			}
			add(k, v)
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	for _, e := range flags {
		k, v, err := parseEnvLine(e)
		if err != nil {
			return nil, fmt.Errorf("--env: %v", err)
		}
		add(k, v)
	}
	out := make([]string, 0, len(order))
	for _, k := range order {
		out = append(out, k+"="+vals[k])
	}
	return out, nil
}

func envLookup(env []string, key string) (string, bool) {
	for _, e := range env {
		if k, v, _ := strings.Cut(e, "="); k == key {
			return v, true
		}
	}
	return "", false
}

// withGateDefaults adds the state and audit directories under the data
// directory unless the caller named them or a bootstrap file is given (the
// environment overrides the file, so a default here would shadow the file).
func withGateDefaults(goos string, o *serviceOpts) []string {
	env := slices.Clone(o.Env)
	if o.Mode != modeGate || o.Config != "" {
		return env
	}
	if _, ok := envLookup(env, "AGENT_GATE_STATE_DIR"); !ok {
		env = append(env, "AGENT_GATE_STATE_DIR="+pathFor(goos, o.Data, "state"))
	}
	if _, ok := envLookup(env, "AGENT_GATE_AUDIT_DIR"); !ok {
		env = append(env, "AGENT_GATE_AUDIT_DIR="+pathFor(goos, o.Data, "audit"))
	}
	return env
}

// pathInside reports whether p is dir or below it (case-insensitively on Windows).
func pathInside(goos, dir, p string) bool {
	sep := "/"
	if goos == "windows" {
		sep = `\`
		dir, p = strings.ToLower(dir), strings.ToLower(p)
		dir, p = strings.ReplaceAll(dir, "/", sep), strings.ReplaceAll(p, "/", sep)
	}
	dir = strings.TrimRight(dir, sep)
	return p == dir || strings.HasPrefix(p, dir+sep)
}

// gateListenPort is the port the gate would listen on, from the effective
// environment or the bootstrap file; 0 when it cannot be told.
func gateListenPort(env []string, cfgFile string) int {
	getenv := func(k string) string { v, _ := envLookup(env, k); return v }
	listen := getenv("AGENT_GATE_LISTEN")
	if listen == "" {
		if c, err := loadBootstrapFile(cfgFile, getenv); err == nil {
			listen = c
		}
	}
	if listen == "" {
		if p := getenv("PORT"); p != "" {
			listen = "0.0.0.0:" + p
		}
	}
	i := strings.LastIndex(listen, ":")
	if i < 0 {
		return 0
	}
	n := 0
	for _, r := range listen[i+1:] {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// serviceCmd is `agent-gate service …`.
func serviceCmd(args []string) {
	o, err := parseServiceArgs(runtime.GOOS, args, os.Getenv)
	if err != nil {
		fail(2, err.Error())
	}
	if err := serviceDo(o); err != nil {
		fail(1, "service "+o.Action+": "+err.Error())
	}
}

// printRunnerStatus prints the runner status of the configuration at path
// (the same output and exit codes as `agent-gate runner status`).
func printRunnerStatus(path string) error {
	cfg, err := runner.LoadConfig(path)
	if err != nil {
		return err
	}
	runnerStatus(cfg)
	return nil
}
