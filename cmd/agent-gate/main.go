// Command agent-gate is the gateway between AI agents and infrastructure.
package main

import (
	"fmt"
	"os"

	"golang.org/x/term"

	"github.com/jetsoft-cz/agent-gate/internal/config"
)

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
      on one address; people unlock with a passkey (the gate's own secret store in
      <state_dir>/secrets.json), followed by an OTP where [passbolt] is set

  agent-gate check-config <file>
      validate a configuration file

  agent-gate assignments [--config <file>] list
  agent-gate assignments [--config <file>] set agent-gate-scope-<name> <target> ro|rw [--filter <rw-filter>]
  agent-gate assignments [--config <file>] remove agent-gate-scope-<name> <target>
      inspect / seed <state_dir>/assignments.json (permission role → target;
      a permission role is an Entra app role agent-gate-scope-<name>);
      run as the service user; a running gate applies changes within 30 s
      (bootstrap and scripting – day-to-day editing is in the admin UI)

  agent-gate secrets …
      the gate's own secret store: add / seal / import / remove / list, revoke, and
      passbolt-key (the Passbolt account key) – "agent-gate secrets" lists them

  agent-gate recover <secrets.json> <oid>
      offline, on a copy of secrets.json: give the store to a person's enrolled passkeys
      with the recovery key (asked for) – when no passkey that unlocks is left
`

func main() {
	if len(os.Args) < 2 {
		fail(2, usage)
	}
	switch os.Args[1] {
	case "check-config":
		if len(os.Args) != 3 {
			fail(2, usage)
		}
		c, err := config.Load(os.Args[2])
		if err != nil {
			fail(1, err.Error())
		}
		fmt.Printf("ok: %d targets, %d allowlists\n", len(c.Targets), len(c.Allowlists))
	case "assignments":
		assignmentsCmd(os.Args[2:])
	case "enroll":
		fail(2, "agent-gate enroll is no longer used: nothing is sealed – the Passbolt account key is a record of the gate's secret store, added with `agent-gate secrets passbolt-key`")
	case "secrets":
		secretsCmd(os.Args[2:])
	case "recover":
		recoverCmd(os.Args[2:])
	case "serve":
		serve(os.Args[2:])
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

func fail(code int, msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(code)
}
