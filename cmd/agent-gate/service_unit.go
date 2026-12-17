package main

import (
	"fmt"
	"strings"
)

// The systemd units. One generator serves `service install` and the static
// copies in packaging/systemd/ (a test keeps them equal), so nothing here is
// OS-specific code: it only builds text.

// unitParams are the variable parts of a unit.
type unitParams struct {
	Mode     string
	Exe      string // absolute path of the binary
	User     string
	Data     string // read-write directory (0700, owned by User)
	Config   string // gate: bootstrap file (optional); runner: its configuration
	EnvFile  string // gate: EnvironmentFile (optional, may be absent)
	Env      []string
	LowPort  bool // the gate listens below 1024
	Name     string
	Describe string
}

const (
	linuxUnitDir      = "/etc/systemd/system"
	linuxEnvDir       = "/etc/agent-gate"
	defaultLinuxExe   = "/usr/local/bin/agent-gate"
	unitHeaderComment = "# agent-gate as a service (docs/deploy.md §4.4, docs/runner.md §6). Written by `agent-gate service install`;\n# packaging/systemd/ holds the same text for installing by hand.\n"
)

// unitQuote quotes an ExecStart / Environment word for systemd when needed.
func unitQuote(s string) string {
	if s == "" || strings.ContainsAny(s, " \t\"'\\;$%") {
		r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`)
		return `"` + r.Replace(s) + `"`
	}
	return s
}

func unitEnvQuote(kv string) string {
	if strings.ContainsAny(kv, " \t\"'\\%") {
		r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`)
		return `"` + r.Replace(kv) + `"`
	}
	return kv
}

// systemdUnit renders the unit of p.
func systemdUnit(p unitParams) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	b.WriteString(unitHeaderComment)
	w("[Unit]")
	w("Description=%s", p.Describe)
	w("Documentation=https://github.com/jetsoft-cz/agent-gate")
	w("After=network-online.target")
	w("Wants=network-online.target")
	w("")
	w("[Service]")
	w("Type=simple")
	w("User=%s", p.User)
	w("Group=%s", p.User)
	exec := unitQuote(p.Exe)
	if p.Mode == modeRunner {
		exec += " runner --config " + unitQuote(p.Config)
	} else {
		exec += " serve"
		if p.Config != "" {
			exec += " --config " + unitQuote(p.Config)
		}
	}
	w("ExecStart=%s", exec)
	if p.Mode == modeGate {
		for _, e := range p.Env {
			w("Environment=%s", unitEnvQuote(e))
		}
		// bootstrap values (0600, root): the dash makes the file optional
		w("EnvironmentFile=-%s", p.EnvFile)
	}
	w("Restart=on-failure")
	w("RestartSec=5")
	w("")
	w("# The state directory holds the encrypted store, the passkeys, the policy, the audit and, with tls = acme, the certificate cache (or the runner's key).")
	w("ReadWritePaths=%s", p.Data)
	w("UMask=0077")
	w("NoNewPrivileges=yes")
	w("ProtectSystem=strict")
	w("ProtectHome=yes")
	w("PrivateTmp=yes")
	w("PrivateDevices=yes")
	w("ProtectProc=invisible")
	w("ProcSubset=pid")
	w("ProtectClock=yes")
	w("ProtectHostname=yes")
	w("ProtectKernelLogs=yes")
	w("ProtectKernelTunables=yes")
	w("ProtectKernelModules=yes")
	w("ProtectControlGroups=yes")
	w("RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX")
	w("RestrictNamespaces=yes")
	w("RestrictRealtime=yes")
	w("RestrictSUIDSGID=yes")
	w("LockPersonality=yes")
	w("MemoryDenyWriteExecute=yes")
	w("SystemCallArchitectures=native")
	w("SystemCallFilter=@system-service")
	w("SystemCallErrorNumber=EPERM")
	if p.Mode == modeGate {
		w("# memory holding unlocked secrets is locked in RAM (mlockall), never written to swap; no core dumps")
		w("LimitMEMLOCK=infinity")
		w("LimitCORE=0")
		if p.LowPort {
			w("# the gate listens on a port below 1024")
			w("AmbientCapabilities=CAP_NET_BIND_SERVICE")
			w("CapabilityBoundingSet=CAP_NET_BIND_SERVICE")
		} else {
			w("CapabilityBoundingSet=")
		}
	} else {
		w("CapabilityBoundingSet=")
	}
	w("")
	w("[Install]")
	w("WantedBy=multi-user.target")
	return b.String()
}

// linuxPlan is everything `service install` does on Linux, as data.
type linuxPlan struct {
	UnitPath    string
	Unit        string
	User        string
	Data        string
	EnvFilePath string // gate with --env: written 0600 root
	EnvFile     string
	CopyConfig  bool // runner: the configuration is copied into Data
	ConfigDest  string
	Warnings    []string
}

// planLinux works out the Linux installation of o (exe is the binary's path).
func planLinux(o *serviceOpts, exe string) (*linuxPlan, error) {
	user := o.Account
	if user == "" {
		user = defaultServiceName(o.Mode)
	}
	if !validServiceName(user) {
		return nil, fmt.Errorf("--account %q is not a valid user name", user)
	}
	if strings.HasPrefix(exe, "/home/") || strings.HasPrefix(exe, "/root/") || strings.HasPrefix(exe, "/tmp/") {
		return nil, fmt.Errorf("the binary %s is where the unit cannot run it (ProtectHome, PrivateTmp): install it first, e.g. `install -m 0755 agent-gate %s`, and run this command from there", exe, defaultLinuxExe)
	}
	p := unitParams{Mode: o.Mode, Exe: exe, User: user, Data: o.Data, Name: o.Name}
	plan := &linuxPlan{UnitPath: linuxUnitDir + "/" + o.Name + ".service", User: user, Data: o.Data}
	switch o.Mode {
	case modeRunner:
		p.Describe = "agent-gate runner"
		p.Config = o.Config
		if !pathInside("linux", o.Data, o.Config) {
			plan.CopyConfig = true
			plan.ConfigDest = o.Data + "/runner.toml"
			p.Config = plan.ConfigDest
		}
	default:
		p.Describe = "agent-gate"
		p.Config = o.Config
		p.EnvFile = linuxEnvDir + "/" + o.Name + ".env"
		// the values given now go to the environment file, not into the unit (0600 root)
		if len(o.Env) > 0 {
			plan.EnvFilePath = p.EnvFile
			plan.EnvFile = "# Bootstrap of the agent-gate service (0600 root). Read by the unit: EnvironmentFile=-" + p.EnvFile + "\n" + strings.Join(o.Env, "\n") + "\n"
		}
		// state and audit defaults only; the file written above overrides them
		p.Env = withGateDefaults("linux", &serviceOpts{Mode: o.Mode, Data: o.Data, Config: o.Config})
		port := gateListenPort(o.Env, o.Config)
		if port == 0 {
			plan.Warnings = append(plan.Warnings, "the listen address is not known yet (AGENT_GATE_LISTEN, PORT or the bootstrap file): if the gate listens below 1024, add AmbientCapabilities=CAP_NET_BIND_SERVICE and CapabilityBoundingSet=CAP_NET_BIND_SERVICE to the unit")
		}
		p.LowPort = port > 0 && port < 1024
	}
	plan.Unit = systemdUnit(p)
	return plan, nil
}

// defaultUnits are the units of packaging/systemd/: the defaults of install.
func defaultUnits() map[string]string {
	g := unitParams{Mode: modeGate, Exe: defaultLinuxExe, User: "agent-gate", Data: "/var/lib/agent-gate", Describe: "agent-gate", Name: "agent-gate",
		EnvFile: linuxEnvDir + "/agent-gate.env"}
	g.Env = withGateDefaults("linux", &serviceOpts{Mode: modeGate, Data: g.Data})
	r := unitParams{Mode: modeRunner, Exe: defaultLinuxExe, User: "agent-gate-runner", Data: "/var/lib/agent-gate-runner",
		Config: "/var/lib/agent-gate-runner/runner.toml", Describe: "agent-gate runner", Name: "agent-gate-runner"}
	return map[string]string{
		"agent-gate.service":        systemdUnit(g),
		"agent-gate-runner.service": systemdUnit(r),
	}
}
