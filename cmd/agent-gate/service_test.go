package main

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var updatePackaging = flag.Bool("update-packaging", false, "rewrite packaging/systemd from the generator")

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestParseServiceArgs(t *testing.T) {
	get := envOf(map[string]string{"ProgramData": `D:\PD`})
	o, err := parseServiceArgs("windows", []string{"install", "--mode", "gate", "--env", "AGENT_GATE_URL=https://g.example.com", "--no-start"}, get)
	if err != nil {
		t.Fatal(err)
	}
	if o.Name != "agent-gate" || o.Data != `D:\PD\agent-gate` || !o.NoStart || len(o.Env) != 1 {
		t.Fatalf("%+v", o)
	}
	o, err = parseServiceArgs("linux", []string{"install", "--mode", "runner", "--config", "/etc/r.toml"}, get)
	if err != nil {
		t.Fatal(err)
	}
	if o.Name != "agent-gate-runner" || o.Data != "/var/lib/agent-gate-runner" || o.Config != "/etc/r.toml" {
		t.Fatalf("%+v", o)
	}
	for name, args := range map[string][]string{
		"no mode":            {"install"},
		"runner no config":   {"install", "--mode", "runner"},
		"env on a runner":    {"install", "--mode", "runner", "--config", "x", "--env", "AGENT_GATE_URL=a"},
		"env on start":       {"start", "--mode", "gate", "--env", "AGENT_GATE_URL=a"},
		"unknown":            {"frobnicate", "--mode", "gate"},
		"bad name":           {"install", "--mode", "gate", "--name", "a b"},
		"bad env key":        {"install", "--mode", "gate", "--env", "PATH=x"},
		"env without equals": {"install", "--mode", "gate", "--env", "AGENT_GATE_URL"},
		"extra argument":     {"stop", "--mode", "gate", "oops"},
		"nothing":            {},
	} {
		if _, err := parseServiceArgs("windows", args, get); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a runner's configuration defaults to <data>\runner.toml for status
	o, err = parseServiceArgs("windows", []string{"status", "--mode", "runner"}, get)
	if err != nil || o.Config != `D:\PD\agent-gate-runner\runner.toml` {
		t.Fatalf("%+v %v", o, err)
	}
}

func TestEnvFileAndPrecedence(t *testing.T) {
	f := filepath.Join(t.TempDir(), "gate.env")
	os.WriteFile(f, []byte("\ufeff# bootstrap\nAGENT_GATE_URL=https://a.example\nexport AGENT_GATE_LISTEN=\"0.0.0.0:443\"\n\nAGENT_GATE_TLS='on'\n"), 0o600)
	got, err := collectEnv([]string{"AGENT_GATE_URL=https://b.example"}, f)
	if err != nil {
		t.Fatal(err)
	}
	want := "AGENT_GATE_URL=https://b.example AGENT_GATE_LISTEN=0.0.0.0:443 AGENT_GATE_TLS=on"
	if strings.Join(got, " ") != want {
		t.Fatalf("%q", got)
	}
	os.WriteFile(f, []byte("AGENT_GATE_URL=a\nPATH=/evil\n"), 0o600)
	if _, err := collectEnv(nil, f); err == nil || !strings.Contains(err.Error(), ":2:") {
		t.Fatalf("%v", err)
	}
}

func TestGateDefaults(t *testing.T) {
	o := &serviceOpts{Mode: modeGate, Data: `C:\PD\agent-gate`, Env: []string{"AGENT_GATE_AUDIT_DIR=D:\\audit"}}
	got := strings.Join(withGateDefaults("windows", o), "|")
	if got != `AGENT_GATE_AUDIT_DIR=D:\audit|AGENT_GATE_STATE_DIR=C:\PD\agent-gate\state` {
		t.Fatal(got)
	}
	// a bootstrap file names its own directories: the environment must not shadow them
	o.Config = "x.toml"
	if got := withGateDefaults("windows", o); len(got) != 1 {
		t.Fatal(got)
	}
}

func TestPathInsideAndPort(t *testing.T) {
	if !pathInside("windows", `C:\ProgramData\agent-gate-runner`, `c:\programdata\AGENT-GATE-RUNNER\runner.toml`) {
		t.Error("inside, case-insensitive")
	}
	if pathInside("windows", `C:\ProgramData\agent-gate`, `C:\ProgramData\agent-gate-runner\runner.toml`) {
		t.Error("a sibling with the same prefix is not inside")
	}
	if !pathInside("linux", "/var/lib/x", "/var/lib/x/runner.toml") || pathInside("linux", "/var/lib/x", "/etc/r.toml") {
		t.Error("linux")
	}
	for env, want := range map[string]int{"AGENT_GATE_LISTEN=0.0.0.0:443": 443, "AGENT_GATE_LISTEN=[::]:8443": 8443, "PORT=80": 80, "AGENT_GATE_LISTEN=nonsense": 0} {
		if got := gateListenPort([]string{env}, ""); got != want {
			t.Errorf("%s: %d, want %d", env, got, want)
		}
	}
}

func TestSystemdUnits(t *testing.T) {
	g := unitParams{Mode: modeGate, Exe: "/usr/local/bin/agent-gate", User: "agent-gate", Data: "/var/lib/agent-gate", Describe: "agent-gate", EnvFile: "/etc/agent-gate/agent-gate.env",
		Env: []string{"AGENT_GATE_STATE_DIR=/var/lib/agent-gate/state"}}
	u := systemdUnit(g)
	for _, must := range []string{
		"User=agent-gate", "Type=simple", "ExecStart=/usr/local/bin/agent-gate serve\n", "EnvironmentFile=-/etc/agent-gate/agent-gate.env",
		"NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
		"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes",
		"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX", "RestrictNamespaces=yes", "LockPersonality=yes",
		"MemoryDenyWriteExecute=yes", "SystemCallFilter=@system-service", "LimitMEMLOCK=infinity",
		"ReadWritePaths=/var/lib/agent-gate", "Restart=on-failure", "RestartSec=5", "CapabilityBoundingSet=\n",
	} {
		if !strings.Contains(u, must) {
			t.Errorf("the gate unit lacks %q", must)
		}
	}
	if strings.Contains(u, "AmbientCapabilities") {
		t.Error("no ambient capability for a high port")
	}
	g.LowPort, g.Config = true, "/etc/agent gate/g.toml"
	u = systemdUnit(g)
	if !strings.Contains(u, "AmbientCapabilities=CAP_NET_BIND_SERVICE") || !strings.Contains(u, `ExecStart=/usr/local/bin/agent-gate serve --config "/etc/agent gate/g.toml"`) {
		t.Errorf("low port / quoting:\n%s", u)
	}
	r := systemdUnit(unitParams{Mode: modeRunner, Exe: "/usr/local/bin/agent-gate", User: "agent-gate-runner", Data: "/var/lib/agent-gate-runner", Config: "/var/lib/agent-gate-runner/runner.toml", Describe: "agent-gate runner"})
	for _, must := range []string{"ExecStart=/usr/local/bin/agent-gate runner --config /var/lib/agent-gate-runner/runner.toml", "CapabilityBoundingSet=\n", "MemoryDenyWriteExecute=yes"} {
		if !strings.Contains(r, must) {
			t.Errorf("the runner unit lacks %q", must)
		}
	}
	for _, not := range []string{"EnvironmentFile", "LimitMEMLOCK", "AmbientCapabilities"} {
		if strings.Contains(r, not) {
			t.Errorf("the runner unit has %q", not)
		}
	}
}

func TestPlanLinux(t *testing.T) {
	o := &serviceOpts{Mode: modeGate, Name: "agent-gate", Data: "/var/lib/agent-gate", Env: []string{"AGENT_GATE_LISTEN=0.0.0.0:443", "AGENT_GATE_URL=https://g.example.com"}}
	p, err := planLinux(o, "/usr/local/bin/agent-gate")
	if err != nil {
		t.Fatal(err)
	}
	if p.UnitPath != "/etc/systemd/system/agent-gate.service" || p.User != "agent-gate" || p.EnvFilePath != "/etc/agent-gate/agent-gate.env" {
		t.Fatalf("%+v", p)
	}
	if !strings.Contains(p.Unit, "AmbientCapabilities=CAP_NET_BIND_SERVICE") || strings.Contains(p.Unit, "AGENT_GATE_URL") {
		t.Errorf("port 443 needs the capability; values go to the env file, not the unit:\n%s", p.Unit)
	}
	if !strings.Contains(p.EnvFile, "AGENT_GATE_URL=https://g.example.com") {
		t.Error(p.EnvFile)
	}
	if _, err := planLinux(o, "/home/me/agent-gate"); err == nil {
		t.Error("a binary under /home cannot run under ProtectHome")
	}
	r, err := planLinux(&serviceOpts{Mode: modeRunner, Name: "agent-gate-runner", Data: "/var/lib/agent-gate-runner", Config: "/home/me/runner.toml"}, "/usr/local/bin/agent-gate")
	if err != nil || !r.CopyConfig || r.ConfigDest != "/var/lib/agent-gate-runner/runner.toml" || !strings.Contains(r.Unit, "runner --config /var/lib/agent-gate-runner/runner.toml") {
		t.Fatalf("%+v %v", r, err)
	}
}

// packaging/systemd holds the units for installing by hand: the same text
// `service install` writes with the defaults.
func TestPackagedUnitsMatch(t *testing.T) {
	dir := filepath.Join("..", "..", "packaging", "systemd")
	for name, want := range defaultUnits() {
		path := filepath.Join(dir, name)
		if *updatePackaging {
			os.MkdirAll(dir, 0o755)
			if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.ReplaceAll(string(got), "\r\n", "\n") != want {
			t.Errorf("%s differs from the generated unit: go test ./cmd/agent-gate -run TestPackagedUnitsMatch -update-packaging", path)
		}
	}
}

// A gate with its own certificate issuance needs no bootstrap file: the
// environment carries tls = acme and its settings, the unit may write the
// cache under the data directory, and port 443 gets the capability.
func TestServiceACME(t *testing.T) {
	args := []string{"install", "--mode", "gate",
		"--env", "AGENT_GATE_TLS=acme", "--env", "AGENT_GATE_ACME_DIRECTORY=https://acme-staging-v02.api.letsencrypt.org/directory",
		"--env", "AGENT_GATE_ACME_EMAIL=ops@example.net", "--env", "AGENT_GATE_LISTEN=0.0.0.0:443"}
	o, err := parseServiceArgs("linux", args, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	p, err := planLinux(o, "/usr/local/bin/agent-gate")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"AGENT_GATE_TLS=acme", "AGENT_GATE_ACME_DIRECTORY=https://acme-staging-v02.api.letsencrypt.org/directory", "AGENT_GATE_ACME_EMAIL=ops@example.net"} {
		if !strings.Contains(p.EnvFile, want) {
			t.Errorf("%s missing from the environment file:\n%s", want, p.EnvFile)
		}
	}
	if !strings.Contains(p.Unit, "ReadWritePaths=/var/lib/agent-gate\n") || !strings.Contains(p.Unit, "AmbientCapabilities=CAP_NET_BIND_SERVICE") {
		t.Errorf("unit:\n%s", p.Unit)
	}
	// the state directory the service gets by default is below the writable path
	if !strings.Contains(p.Unit, "AGENT_GATE_STATE_DIR=/var/lib/agent-gate/state") {
		t.Errorf("state directory:\n%s", p.Unit)
	}
	// forwarded port: no capability needed for a listen port above 1023
	args[len(args)-1] = "AGENT_GATE_LISTEN=0.0.0.0:8443"
	o, _ = parseServiceArgs("linux", args, func(string) string { return "" })
	if p, err = planLinux(o, "/usr/local/bin/agent-gate"); err != nil || strings.Contains(p.Unit, "AmbientCapabilities") {
		t.Errorf("port 8443: %v\n%s", err, p.Unit)
	}
}
