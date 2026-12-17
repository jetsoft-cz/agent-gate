// Command agent-gate is the gateway between AI agents and infrastructure.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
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
      on one address;
      with Passbolt: needs CREDENTIALS_DIRECTORY (systemd) with the sealed Passbolt key;
      with [vault] backend = "local": nothing sealed, people unlock with a passkey

  agent-gate check-config <file>
      validate a configuration file

  agent-gate assignments [--config <file>] list
  agent-gate assignments [--config <file>] set agent-gate-scope-<name> <target> ro|rw [--filter <rw-filter>]
  agent-gate assignments [--config <file>] remove agent-gate-scope-<name> <target>
      inspect / seed <state_dir>/assignments.json (permission role → target;
      a permission role is an Entra app role agent-gate-scope-<name>);
      run as the service user; a running gate applies changes within 30 s
      (bootstrap and scripting – day-to-day editing is in the admin UI)

  agent-gate enroll --url <passbolt-url> --key <private-key.asc> | \
      systemd-creds encrypt --with-key=tpm2 --name=<cred> - /etc/credstore.encrypted/<cred>
      verify the gate's Passbolt account (asks for the key passphrase and an OTP) and
      write the sealed-key JSON to stdout – only into a pipe, never a terminal

  agent-gate secrets …
      the gate's own secret store ([vault] backend = "local", no Passbolt): add / seal /
      import / remove / list, revoke – "agent-gate secrets" lists them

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
		enroll(os.Args[2:])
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

func enroll(args []string) {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	url := fs.String("url", "", "Passbolt URL")
	keyFile := fs.String("key", "", "armored private key of the gate's Passbolt account")
	fs.Parse(args)
	if *url == "" || *keyFile == "" {
		fail(2, usage)
	}
	if term.IsTerminal(int(os.Stdout.Fd())) {
		fail(1, "refusing to print the sealed key to a terminal – pipe it into systemd-creds encrypt")
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		fail(1, "enroll needs an interactive terminal on stdin")
	}
	key, err := os.ReadFile(*keyFile)
	if err != nil {
		fail(1, err.Error())
	}
	defer vault.Wipe(key)

	pass := prompt("Key passphrase: ")
	defer vault.Wipe(pass)
	otp := prompt("OTP: ")

	sk := &vault.SealedKey{PrivateKey: string(key), Passphrase: string(pass)}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	user, err := vault.Verify(ctx, *url, sk, strings.TrimSpace(string(otp)))
	if err != nil {
		fail(1, "verification failed: "+err.Error())
	}
	fmt.Fprintf(os.Stderr, "ok: logged in to Passbolt as %s\n", user)

	if err := json.NewEncoder(os.Stdout).Encode(sk); err != nil {
		fail(1, err.Error())
	}
	fmt.Fprintf(os.Stderr, "now delete the key file: shred -u %s\n", *keyFile)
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
