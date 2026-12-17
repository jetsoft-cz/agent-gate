package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/entra"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/listen"
	"github.com/jetsoft-cz/agent-gate/internal/mcpserver"
	"github.com/jetsoft-cz/agent-gate/internal/pki"
	"github.com/jetsoft-cz/agent-gate/internal/ratelimit"
	"github.com/jetsoft-cz/agent-gate/internal/router"
	"github.com/jetsoft-cz/agent-gate/internal/ui"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// logAssignmentWarnings reports assignments that do not act as stored: on a
// target not in effect, rw on a target without rw, an unusable rw filter.
func logAssignmentWarnings(logf func(string, ...any), d *access.Decider) {
	for _, e := range d.Dangling() {
		logf("warning: assignment %s → %s: target is not configured, ignored", e.Role, e.Target)
	}
	for _, e := range d.Capped() {
		logf("warning: assignment %s → %s = rw: target defines no rw, acts as ro", e.Role, e.Target)
	}
	for _, u := range d.UnusableFilters() {
		logf("warning: assignment %s → %s = %s: %s", u.Role, u.Target, u.Grant(), u.Reason)
	}
}

func serve(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", configDefault(), "configuration file")
	fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	if err := lockMemory(); err != nil {
		// Expected in a container or on a platform service (H10 of 0006):
		// one line, the gate carries on.
		log.Printf("warning: could not lock memory, secrets may be swapped or dumped by the host: %v", err)
	}

	auditLog, err := audit.Open(cfg.Server.AuditDir, 0)
	if err != nil {
		log.Fatal(err)
	}
	defer auditLog.Close()

	// Forwarding to a remote syslog receiver: every record is also queued for
	// the sink after it was written locally; it never blocks the gate.
	var forwarder *audit.Forwarder
	if cfg.Audit.Forward != "" {
		forwarder, err = audit.NewForwarder(audit.ForwardOptions{URL: cfg.Audit.Forward, CAFile: cfg.Audit.ForwardCA, Report: auditLog.Record})
		if err != nil {
			log.Fatal(err)
		}
		auditLog.SetForwarder(forwarder)
		log.Printf("agent-gate: audit records are forwarded to %s", cfg.Audit.Forward)
	}

	// A fresh volume (container) has no state directory yet.
	if err := os.MkdirAll(cfg.Server.StateDir, 0o700); err != nil {
		log.Fatal(err)
	}
	store, err := access.Open(filepath.Join(cfg.Server.StateDir, access.FileName))
	if err != nil {
		log.Fatal(err)
	}
	decider := access.NewDecider(store, cfg.AccessTargets())

	// The gate's own secret store: a person's passkey opens secrets.json
	// (gate.ActivateWithPasskey); nothing on this host takes part and
	// nothing is sealed. The vault has no source of its own.
	secrets := local.Open(cfg.Server.StateDir)
	g := gate.New(cfg, vault.New(nil, cfg.Unlock.MaxTTL.Duration), decider)
	g.SetLocalVault(secrets)
	info, err := secrets.Info()
	switch {
	case errors.Is(err, local.ErrNoStore):
		log.Printf("agent-gate: the secret store (%s) does not exist yet: the first administrator who enrols a passkey in the UI creates it", secrets.Path())
	case err != nil:
		log.Printf("warning: the secret store cannot be used: %v", err)
	default:
		log.Printf("agent-gate: secrets are kept in the gate's own store (%s): %d records, %d people, store key fingerprint %s",
			secrets.Path(), len(info.Records), len(info.People), local.Fingerprint(info.StoreKey))
	}
	// Passbolt as an additional source behind the passkey (0006 §5.5): the
	// account key is a record of the store, unlocking adds an OTP.
	if cfg.PassboltEnabled() {
		g.SetPassbolt(&vault.Passbolt{URL: cfg.Passbolt.URL, FolderID: cfg.Passbolt.FolderID})
		log.Printf("agent-gate: credentials are also loaded from the Passbolt folder %s at %s (unlocking: passkey, then an OTP of the gate's Passbolt account)",
			cfg.Passbolt.FolderID, cfg.Passbolt.URL)
		if err == nil && !slices.ContainsFunc(info.Records, func(r local.Record) bool { return r.Name == vault.PassboltRecord }) {
			log.Printf("warning: [passbolt] is set but the secret store has no Passbolt account key (%s): nobody can unlock until an administrator adds it with `agent-gate secrets passbolt-key`", vault.PassboltRecord)
		}
	}
	g.Audit = auditLog
	g.UIURL = cfg.UIURL()
	if forwarder != nil {
		g.AuditForward = forwarder
	}
	// Targets defined in the UI (targets.json in state_dir), only with
	// [server] ui_targets = true. One that does not validate against this
	// configuration is left out and reported; a file that does not parse
	// stops the start.
	if cfg.Server.UITargets {
		problems, err := g.LoadUITargets(cfg.Server.StateDir)
		if err != nil {
			log.Fatalf("UI targets: %v", err)
		}
		for _, p := range problems {
			log.Printf("warning: UI target %q is not in effect: %v", p.Name, p.Err)
		}
		log.Printf("agent-gate: administrators can define targets in the UI ([server] ui_targets = true)")
	} else if _, err := os.Stat(filepath.Join(cfg.Server.StateDir, gate.TargetsFileName)); err == nil {
		log.Printf("warning: %s is ignored: [server] ui_targets is off, only the configuration file's targets are in effect",
			filepath.Join(cfg.Server.StateDir, gate.TargetsFileName))
	}
	// Assignments are checked against the targets in effect (the file's and
	// the UI's), so only after the UI targets are loaded.
	logAssignmentWarnings(log.Printf, decider)
	// Passkeys (passkeys.json in state_dir) are opened on first use; report
	// a problem now. Where a passkey is required, approval is refused until
	// it is fixed (fail closed); the gate itself keeps running.
	if err := g.PasskeysAvailable(); err != nil {
		if cfg.AnyPasskeyRequired() {
			log.Printf("warning: %v", err)
		}
	} else if cfg.AnyPasskeyRequired() {
		log.Printf("agent-gate: passkey at approval required for some targets (relying party %s)", cfg.PasskeyConfig().RPID)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// One publicly trusted certificate, renewed in place (e.g. lego / certbot)
	// and re-read without a restart.
	var tlsConfig *tls.Config
	if cfg.TLSEnabled() {
		cert, err := pki.LoadFileCert(cfg.Server.TLSCert, cfg.Server.TLSKey)
		if err != nil {
			log.Fatal(err)
		}
		tlsConfig = cert.TLSConfig()
	}

	// MCP: Entra access tokens (resource server only). Discovery happens here:
	// if Entra is unreachable the gate exits and systemd restarts it.
	verifier, err := entra.NewVerifier(ctx, cfg.EntraConfig())
	if err != nil {
		log.Fatal(err)
	}
	mcpHandler := mcpserver.Handler(mcpserver.Options{
		Gate: g, Verifier: verifier,
		// the detail never contains the token itself; called within the
		// unauthenticated budget for rejected tokens
		OnReject: func(r *http.Request, err error) {
			ip, _ := ratelimit.RemoteAddr(r)
			log.Printf("mcp: rejected request from %s: %v", ip, err)
		},
	})

	// UI: Entra sign-in (authorization code + PKCE) as a public client – no
	// client secret that could expire and silently break the UI.
	auth, err := entra.NewAuthenticator(ctx, cfg.EntraConfig(), cfg.RedirectURL())
	if err != nil {
		log.Fatal(err)
	}

	// One server: /mcp and the metadata for agents, /admin for people.
	uiServer := ui.New(g, auditLog, auth)
	handler := router.New(router.Options{
		MCP: mcpHandler, UI: uiServer.Handler(),
		MCPAllowedSources: cfg.MCPAllowedSources(), UIAllowedSources: cfg.UIAllowedSources(),
		TrustedProxyHops: cfg.Server.TrustedProxyHops,
	})
	// Server messages: noise from clients that are not signed in (TLS
	// handshake errors, malformed requests) within the unauthenticated budget,
	// anything else (panics, accept errors) always.
	srv := listen.NewServer(cfg.Server.Listen, handler, tlsConfig, g.ServerLog(os.Stderr))
	// open live streams of the UI never become idle: end them on shutdown
	srv.RegisterOnShutdown(uiServer.Close)

	// Behind a trusted proxy every connection comes from the proxy: the
	// per-source connection cap would count everybody as one source.
	perSource := listen.MaxConnsPerSource
	if cfg.Server.TrustedProxyHops > 0 {
		perSource = listen.MaxConns
	}
	errc := make(chan error, 1)
	go func() { errc <- listen.Serve(srv, cfg.TLSEnabled(), perSource) }()
	mode := "TLS"
	if !cfg.TLSEnabled() {
		mode = "plain HTTP (TLS ends in front of the gate)"
	}
	log.Printf("agent-gate: listening on %s, %s – MCP %s, UI %s; %d targets, %d assignments",
		cfg.Server.Listen, mode, cfg.MCPURL(), cfg.UIURL(), len(cfg.Targets), len(store.Snapshot()))
	if cfg.Server.TrustedProxyHops > 0 {
		log.Printf("agent-gate: client address = entry %d from the right of X-Forwarded-For (trusted_proxy_hops); a request without it is refused", cfg.Server.TrustedProxyHops)
	} else if !cfg.TLSEnabled() {
		log.Printf("warning: plain HTTP without trusted_proxy_hops: every client is seen with the proxy's address (limits, *_allowed_sources)")
	}

	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Printf("server error: %v", err)
		}
	}
	g.Shutdown()
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(shutdown)
	if forwarder != nil {
		// send what is queued (at most audit.FlushTimeout), before the local
		// log is closed
		auditLog.SetForwarder(nil)
		forwarder.Close(audit.FlushTimeout)
	}
	fmt.Fprintln(os.Stderr, "agent-gate stopped, all activations ended and secrets wiped")
}
