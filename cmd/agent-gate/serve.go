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
	"strings"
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

// logACMEStart says what tls = "acme" means, at every start: the agreement it
// accepts, what must be true for issuance to work, and that nothing is issued
// before the first handshake.
func logACMEStart(logf func(string, ...any), cfg *config.Config) {
	host := cfg.ACMEHost()
	logf("agent-gate: tls = \"acme\": the gate obtains and renews its own certificate for %s from %s (cached in %s; secrets, never logged)",
		host, cfg.Server.ACMEDirectory, cfg.ACMECacheDir())
	logf("agent-gate: by this setting the operator accepts the certificate authority's subscriber agreement (the URL is logged when the CA presents it)")
	logf("agent-gate: %s must resolve to this machine and be reachable from the internet on port 443 (the listen address %s may be a forwarded port); the CA validates it with TLS-ALPN-01 on 443. Nothing is issued until the first TLS handshake for that name arrives",
		host, cfg.Server.Listen)
	if strings.Contains(strings.ToLower(cfg.Server.ACMEDirectory), "staging") {
		logf("warning: acme_directory is a staging endpoint: its certificates are not trusted by browsers, MCP clients or runners – use it only to check that issuance works")
	}
}

// serve is `agent-gate serve` in the foreground: Ctrl-C or SIGTERM ends it.
func serve(args []string) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := serveRun(ctx, args); err != nil {
		stop()
		fail(1, err.Error())
	}
}

// serveRun is the gate until ctx ends (a signal in the foreground, the
// service manager's stop request under a service). Startup errors end the
// process through die; an error returned is a server that stopped by itself.
func serveRun(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", configDefault(), "bootstrap file (optional when the environment has everything)")
	fs.Parse(args)

	// The bootstrap only (0006 §6): URL, Entra, listen, directories – from
	// the file if there is one, and the environment. Policy is never read
	// from a file: it is stored in state_dir, sealed, and changed on the
	// settings page.
	cfg, err := loadBootstrap(*cfgPath)
	if err != nil {
		die(err)
	}
	if err := lockMemory(); err != nil {
		// Expected in a container or on a platform service (H10 of 0006):
		// one line, the gate carries on.
		log.Printf("warning: could not lock memory, secrets may be swapped or dumped by the host: %v", err)
	}

	auditLog, err := audit.Open(cfg.Server.AuditDir, 0)
	if err != nil {
		die(err)
	}
	defer auditLog.Close()

	// A fresh volume (container) has no state directory yet.
	if err := os.MkdirAll(cfg.Server.StateDir, 0o700); err != nil {
		die(err)
	}
	if _, err := os.Stat(filepath.Join(cfg.Server.StateDir, "targets.json")); err == nil {
		log.Printf("warning: %s is IGNORED: targets defined in the UI before 0006 are not part of the sealed policy – export them from the old gate (or copy their definitions) and import them on Settings → Import",
			filepath.Join(cfg.Server.StateDir, "targets.json"))
	}
	decider := access.NewDecider(access.NewMemory(nil), nil)

	// The gate's own secret store: a person's passkey opens secrets.json
	// (gate.ActivateWithPasskey); nothing on this host takes part. The vault
	// has no source of its own; config.MaxTTL caps every activation (the
	// policy's [unlock] max_ttl may only be lower).
	secrets := local.Open(cfg.Server.StateDir)
	g := gate.New(cfg, vault.New(nil, config.MaxTTL), decider)
	g.SetLocalVault(secrets)
	g.Audit = auditLog
	g.UIURL = cfg.UIURL()
	g.SetSingleUser(cfg.SingleUser())
	g.Logf = log.Printf // operator-facing problems of the single-user setup (0008)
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

	// Audit forwarding follows the policy (OnPolicy): switched on, changed
	// or off whenever the policy in effect changes. Before the first unlock
	// the stored setting is used unverified; a seal mismatch switches it off
	// only if this process never verified the policy (gate.verifyPolicy: a
	// verified forwarding stays, so changing the files cannot silence it).
	fw := &forwarding{log: auditLog}
	defer fw.close()
	g.AuditForward = fw
	// single-user (0008): a warning whenever the policy lets every source
	// reach the unauthenticated /mcp
	var mcpWarn *mcpSourcesWarner
	if cfg.SingleUser() {
		mcpWarn = &mcpSourcesWarner{logf: log.Printf}
	}
	g.SetPolicyHook(func(c *config.Config, st gate.SealState) {
		if mcpWarn != nil {
			mcpWarn.policy(c)
		}
		if st == gate.SealMismatch {
			fw.set("", "", false)
			return
		}
		fw.set(c.Audit.Forward, c.Audit.ForwardCA, c.Audit.ForwardContent)
	})
	// The policy (policy.json, assignments.json, policy.seal in state_dir).
	if err := g.LoadPolicy(cfg.Server.StateDir); err != nil {
		die(fmt.Errorf("policy: %w", err))
	}
	rev, _, problem, _ := g.PolicyStatus()
	if problem != "" {
		log.Printf("warning: the stored policy is not in effect (an empty policy is served until it is fixed on the settings page): %s", problem)
	} else {
		log.Printf("agent-gate: policy revision %d loaded from %s, not verified yet: the seal is checked at the first unlock (until then only the source restrictions and audit forwarding act on it, unverified)",
			rev, cfg.Server.StateDir)
	}
	logAssignmentWarnings(log.Printf, decider)
	if err := g.PasskeysAvailable(); err != nil {
		// approval and every policy change need a passkey: refused until fixed
		log.Printf("warning: %v", err)
	}

	// One publicly trusted certificate, renewed in place (e.g. lego / certbot)
	// and re-read without a restart.
	// With tls = "acme" the gate obtains and renews its own certificate for
	// the host of server.url (internal/pki/acme.go).
	var tlsConfig *tls.Config
	switch {
	case cfg.ACME():
		acmeCert, err := pki.NewACME(pki.ACMEOptions{
			Host: cfg.ACMEHost(), Directory: cfg.Server.ACMEDirectory, Email: cfg.Server.ACMEEmail,
			CacheDir: cfg.ACMECacheDir(), Logf: log.Printf,
		})
		if err != nil {
			die(err)
		}
		tlsConfig = acmeCert.TLSConfig()
		go acmeCert.Watch(ctx)
		logACMEStart(log.Printf, cfg)
	case cfg.TLSEnabled():
		cert, err := pki.LoadFileCert(cfg.Server.TLSCert, cfg.Server.TLSKey)
		if err != nil {
			die(err)
		}
		tlsConfig = cert.TLSConfig()
	}

	var (
		handler  http.Handler
		uiServer *ui.Server
	)
	if cfg.SingleUser() {
		// No identity provider (0008): nothing of Entra is created and
		// nothing is fetched from Microsoft. /mcp acts as the owner without
		// a token; the owner signs in to the UI with a passkey.
		handler, uiServer = singleUserHandler(cfg, g, auditLog)
		logSingleUserStart(log.Printf, cfg, g, decider)
	} else {
		// MCP: Entra access tokens (resource server only). Discovery happens here:
		// if Entra is unreachable the gate exits and systemd restarts it.
		verifier, err := entra.NewVerifier(ctx, cfg.EntraConfig())
		if err != nil {
			die(err)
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
			die(err)
		}
		uiServer = ui.New(g, auditLog, auth)

		// One server: /mcp and the metadata for agents, /admin for people.
		handler = router.New(router.Options{
			MCP: mcpHandler, UI: uiServer.Handler(),
			Runner:           g.RunnerHandler(),
			SourceLimits:     g.SourceLimits,
			TrustedProxyHops: cfg.Server.TrustedProxyHops,
		})
	}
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
	if cfg.ACME() {
		mode = "TLS (certificate issued by the gate itself)"
	}
	if !cfg.TLSEnabled() {
		mode = "plain HTTP (TLS ends in front of the gate)"
	}
	_, _, _, ntargets := g.PolicyStatus()
	log.Printf("agent-gate: listening on %s, %s – MCP %s, UI %s; %d targets, %d assignments in effect",
		cfg.Server.Listen, mode, cfg.MCPURL(), cfg.UIURL(), ntargets, len(decider.Store().Snapshot()))
	if cfg.Server.TrustedProxyHops > 0 {
		log.Printf("agent-gate: client address = entry %d from the right of X-Forwarded-For (trusted_proxy_hops); a request without it is refused", cfg.Server.TrustedProxyHops)
	} else if !cfg.TLSEnabled() {
		log.Printf("warning: plain HTTP without trusted_proxy_hops: every client is seen with the proxy's address (limits, *_allowed_sources)")
	}

	var serverErr error
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Printf("server error: %v", err)
			serverErr = fmt.Errorf("server error: %w", err)
		}
	}
	g.Shutdown()
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(shutdown)
	fmt.Fprintln(os.Stderr, "agent-gate stopped, all activations ended and secrets wiped")
	return serverErr
}
