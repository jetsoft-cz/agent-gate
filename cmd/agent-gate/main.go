// Command agent-gate is the gateway between AI agents and infrastructure.
package main

import (
	"fmt"
	"log"
	"os"

	"golang.org/x/term"

	"github.com/jetsoft-cz/agent-gate/internal/config"
)

// version is set by the release build (-ldflags "-X main.version=v1.2.3").
var version = "dev"

// releaseVersion is the version for the runner's hello: empty for a build
// that has none (the runner then reports what the build information says).
func releaseVersion() string {
	if version == "dev" {
		return ""
	}
	return version
}

const defaultConfig = "/etc/agent-gate/agent-gate.toml"

// configDefault is the default of --config: AGENT_GATE_CONFIG, else the
// standard path.
func configDefault() string {
	if p := os.Getenv(config.EnvConfig); p != "" {
		return p
	}
	return defaultConfig
}

const usage = `usage:
  agent-gate serve [--config /etc/agent-gate/agent-gate.toml]   (default: $AGENT_GATE_CONFIG)
      serve MCP at <url>/mcp (Entra access tokens) and the UI at <url>/admin (Entra sign-in)
      on one address – or, with auth = "single-user", without an identity provider: the
      owner signs in with a passkey and /mcp takes no token (docs/enhancements/0008). The bootstrap (URL, Entra, listen, directories) comes from the file,
      if there is one, and the environment (AGENT_GATE_*); the policy – targets, allowlists,
      rw filters, sources, settings, assignments – is kept sealed in <state_dir> and changed
      only on the settings page, with an administrator's passkey

  agent-gate check-config <file>
      validate a policy to import (a complete agent-gate.toml or an export of the settings
      page): what the import would take, and what it ignores

  agent-gate runner [--config /etc/agent-gate/runner.toml]
      run a runner (0006 §7): keep outbound connections to the gate and open TCP
      connections to the destinations listed in the file when the gate asks; it listens
      on nothing (docs/runner.md)

  agent-gate runner status [--config /etc/agent-gate/runner.toml]
      the state of the runner of that file (exit 0 connected, 1 otherwise, 3 not running)

  agent-gate recover [--credential <id>]... [--all] [--passkeys <dir>] <secrets.json> <oid>
      offline, on a copy of secrets.json: give the store to the person's enrolled passkeys you
      choose (listed; asked at a terminal, else --credential or --all) with the recovery key
      (asked for) – when no passkey that unlocks is left

  agent-gate allow-passkey [--config /etc/agent-gate/agent-gate.toml] [--ttl 15m]
      single-user gate only, on its host: let one passkey be registered for the owner without
      signing in (a one-time permit in <state_dir> and a printed code, valid at most 1h) – when
      every passkey is lost

  agent-gate service install|uninstall|start|stop|status --mode gate|runner [--name n] [--config file]
                [--data dir] [--account a] [--env KEY=VALUE]... [--env-file f] [--no-start]
      run the gate (serve) or a runner as a service of this machine: a Windows service or a
      systemd unit; needs an elevated prompt or root (docs/deploy.md §4.4, docs/runner.md §6)

  agent-gate version

 Secrets are entered on the settings page (Settings → Secrets), with an administrator's
 passkey; there is no command for them.
`

func main() {
	if len(os.Args) < 2 {
		fail(2, usage)
	}
	maybeRunAsWindowsService()
	switch os.Args[1] {
	case "version", "--version":
		fmt.Println("agent-gate", version)
	case "service":
		serviceCmd(os.Args[2:])
	case "check-config":
		if len(os.Args) != 3 {
			fail(2, usage)
		}
		checkConfig(os.Args[2])
	case "assignments":
		fail(2, "agent-gate assignments is no longer used: assignments are part of the policy – change them on the settings page (with your passkey), or import a policy with an [assignments] section")
	case "enroll":
		fail(2, "agent-gate enroll is no longer used: nothing is sealed – the Passbolt account key is a record of the gate's secret store, entered on the settings page (Settings → Secrets)")
	case "secrets":
		fail(2, "agent-gate secrets is no longer used: secrets are entered, generated and removed on the settings page (Settings → Secrets), confirmed with an administrator's passkey; people are granted and removed on the passkeys page")
	case "recover":
		recoverCmd(os.Args[2:])
	case "allow-passkey":
		allowPasskeyCmd(os.Args[2:])
	case "serve":
		serve(os.Args[2:])
	case "runner":
		runnerCmd(os.Args[2:])
	default:
		fail(2, usage)
	}
}

func prompt(label string) []byte {
	fmt.Fprint(os.Stderr, label)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		fail(1, err.Error())
	}
	return b
}

// fatalHook, when set (a Windows service has no console), also receives
// every message that ends the process.
var fatalHook func(msg string)

func fail(code int, msg string) {
	fmt.Fprintln(os.Stderr, msg)
	if fatalHook != nil {
		fatalHook(msg)
	}
	os.Exit(code)
}

// die ends the process with err (what log.Fatal did, but visible to the
// service manager's log as well).
func die(err error) {
	log.Print(err)
	if fatalHook != nil {
		fatalHook(err.Error())
	}
	os.Exit(1)
}

// checkConfig validates a policy document offline, as an import would read
// it, and says what it holds and what an import ignores.
func checkConfig(path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		fail(1, err.Error())
	}
	c, notes, err := config.ParseImport(b)
	if err != nil {
		fail(1, path+": "+err.Error())
	}
	for _, n := range notes {
		fmt.Printf("note: %s\n", n)
	}
	fmt.Printf("ok: %d targets, %d allowlists, %d rw filters, %d sources", len(c.Targets), len(c.Allowlists), len(c.RWFilters), len(c.Sources))
	if c.HasAssignments() {
		n := 0
		for _, m := range c.Assignments {
			n += len(m)
		}
		fmt.Printf(", %d assignments", n)
	}
	fmt.Println()
}
