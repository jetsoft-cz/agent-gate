package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/mcpserver"
	"github.com/jetsoft-cz/agent-gate/internal/router"
	"github.com/jetsoft-cz/agent-gate/internal/ui"
)

// A single-user gate (auth = "single-user", docs/enhancements/0008): no
// identity provider; what is here is the start log that says so, the
// warning about an MCP endpoint open to every source, and the host's way
// back when every passkey is lost (allow-passkey).

// logSingleUserStart says at every start what a single-user gate is, and
// what of it needs the operator's attention now.
func logSingleUserStart(logf func(string, ...any), cfg *config.Config, g *gate.Gate, d *access.Decider) {
	logf("agent-gate: auth = \"single-user\": the gate runs WITHOUT an identity provider – one owner signs in to the UI with a passkey; %s is UNAUTHENTICATED: whoever reaches it acts as the owner whenever the gate is unlocked (reads through every open ro target, submits writes for the owner to approve). Keep it on an internal network and restrict mcp_allowed_sources (docs/enhancements/0008-single-user.md)",
		cfg.MCPURL())
	logf("agent-gate: only requests for the host of %s reach /mcp and /admin (Host check); /mcp refuses requests from web pages of other origins", cfg.Server.URL)
	for _, e := range d.Store().Snapshot() {
		if e.Role != access.OwnerRole {
			logf("warning: assignment %s → %s: on a single-user gate only %s applies (the owner's one role) – this assignment never takes effect", e.Role, e.Target, access.OwnerRole)
		}
	}
	st := g.SetupState()
	switch {
	case st.Problem != "":
		logf("warning: the setup state cannot be decided (setup stays closed): %s", st.Problem)
	case st.Virgin:
		logf("warning: this gate is NOT SET UP: no passkey and no secret store – whoever reaches %s first registers the first passkey and becomes the owner. Set it up now", cfg.UIURL())
	case st.Permit:
		logf("warning: a passkey permit is pending until %s: whoever reaches %s before then can register a passkey for the owner (agent-gate allow-passkey)",
			st.PermitExpires.Local().Format(time.RFC3339), cfg.UIURL())
	}
}

// mcpSourcesWarner warns when the policy in effect lets every source reach
// the unauthenticated /mcp of a single-user gate: at the first policy (the
// start) and whenever that changes – not again for every verification of
// the same policy.
type mcpSourcesWarner struct {
	logf func(string, ...any)
	mu   sync.Mutex
	seen bool
	open bool
}

func (m *mcpSourcesWarner) policy(c *config.Config) { m.sources(c.MCPAllowedSources()) }

// sources is policy with the policy's parsed mcp_allowed_sources.
func (m *mcpSourcesWarner) sources(allowed []netip.Prefix) {
	open := len(allowed) == 0
	m.mu.Lock()
	defer m.mu.Unlock()
	first := !m.seen
	if !first && open == m.open {
		return
	}
	m.seen, m.open = true, open
	if open {
		m.logf("warning: the policy in effect has no mcp_allowed_sources: every address that reaches the gate reaches its unauthenticated /mcp – set it on Settings to the agents' addresses")
	} else if !first {
		m.logf("agent-gate: /mcp is restricted to mcp_allowed_sources %v", allowed)
	}
}

const allowPasskeyUsage = `usage: agent-gate allow-passkey [--config /etc/agent-gate/agent-gate.toml] [--ttl 15m]
      single-user gate (auth = "single-user") only: let one passkey be registered for the owner
      without signing in – the way back when every passkey is lost. Writes a one-time permit
      into state_dir and prints its one-time code (only a hash is stored); until it expires
      (at most 1h) the sign-in page offers "Register a new passkey" to whoever enters the code,
      the first registration consumes the permit, 5 wrong codes void it. The passkey
      registered stays, and every other UI session ends. Run it on the gate's host as root (or
      the service account). If the secret store exists, give it to the new passkey afterwards:
      enrol the passkey for unlocking (My passkeys), then agent-gate recover <copy of
      secrets.json> ` + access.OwnerOID + ` and grant only that passkey.
`

func allowPasskeyCmd(args []string) {
	if err := runAllowPasskey(args, os.Stdout, time.Now()); err != nil {
		fail(1, err.Error())
	}
}

func runAllowPasskey(args []string, out io.Writer, now time.Time) error {
	fs := flag.NewFlagSet("allow-passkey", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", configDefault(), "bootstrap file (optional when the environment has everything)")
	ttl := fs.Duration("ttl", gate.PermitTTL, "how long the permit is valid (at most 1h)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return errors.New(allowPasskeyUsage)
	}
	cfg, err := loadBootstrap(*cfgPath)
	if err != nil {
		return err
	}
	if !cfg.SingleUser() {
		return fmt.Errorf("this gate signs people in with Entra (server.auth = %q): a lost passkey is replaced after a fresh Entra sign-in on My passkeys – there is no permit", config.ServerAuthEntra)
	}
	expires, code, err := gate.WritePermit(cfg.Server.StateDir, now, *ttl, ownerOf(cfg.Server.StateDir))
	if err != nil {
		return fmt.Errorf("the permit was not written: %w", err)
	}
	// The code is printed here and nowhere else: the file keeps a salted
	// hash, the gate never logs it.
	fmt.Fprintf(out, "permit written: %s\n\n"+
		"    code: %s\n\n"+
		"Until %s the sign-in page at %s offers \"Register a new passkey\" for the owner, once,\n"+
		"to whoever enters this code (%d wrong codes void the permit). Keep the code to yourself.\n"+
		"The passkey registered with it STAYS: it signs in to the gate like any other, and every other\n"+
		"UI session ends when it is registered. It does not hold the secret store. If the store exists:\n"+
		"  1. sign in with the new passkey and enrol it for unlocking on My passkeys;\n"+
		"  2. copy secrets.json away and run: agent-gate recover <copy> %s\n"+
		"     – it lists the owner's passkeys waiting for the store; grant ONLY the one you just enrolled\n"+
		"     (compare its label and time), then enter the recovery key;\n"+
		"  3. put the copy back as secrets.json in %s.\n",
		filepath.Join(cfg.Server.StateDir, gate.PermitFileName), code,
		expires.Local().Format(time.RFC3339), cfg.UIURL(), gate.MaxPermitAttempts, access.OwnerOID, cfg.Server.StateDir)
	return nil
}

// singleUserHandler is the whole HTTP side of a single-user gate: /mcp
// without a token acting as the owner, the UI with the passkey sign-in, the
// runner endpoints, and the router with the Host and Origin checks for the
// host of server.url (serve; tested without a network).
func singleUserHandler(cfg *config.Config, g *gate.Gate, events ui.Events) (http.Handler, *ui.Server) {
	uiServer := ui.NewSingleUser(g, events, g)
	return router.New(router.Options{
		MCP: mcpserver.Handler(mcpserver.Options{Gate: g, SingleUser: true}), UI: uiServer.Handler(),
		Runner:           g.RunnerHandler(),
		SourceLimits:     g.SourceLimits,
		TrustedProxyHops: cfg.Server.TrustedProxyHops,
		PublicURL:        cfg.Server.URL,
	}), uiServer
}
