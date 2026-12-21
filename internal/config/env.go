package config

import (
	"fmt"
	"strconv"
	"strings"
)

// Environment variables that override the file (0006 §3, §10 step 2). They
// are applied before Validate, so the same rules check them. A variable that
// is set but empty is treated as not set.
const (
	EnvConfig          = "AGENT_GATE_CONFIG" // path of the file (read by the commands, not by ApplyEnv)
	EnvURL             = "AGENT_GATE_URL"
	EnvAuth            = "AGENT_GATE_AUTH" // entra | single-user (0008)
	EnvEntraTenantID   = "AGENT_GATE_ENTRA_TENANT_ID"
	EnvEntraClientID   = "AGENT_GATE_ENTRA_CLIENT_ID"
	EnvMCPClientIDs    = "AGENT_GATE_MCP_CLIENT_IDS" // comma-separated
	EnvListen          = "AGENT_GATE_LISTEN"
	EnvStateDir        = "AGENT_GATE_STATE_DIR"
	EnvAuditDir        = "AGENT_GATE_AUDIT_DIR"
	EnvTLS             = "AGENT_GATE_TLS" // on | acme | off
	EnvACMEDirectory   = "AGENT_GATE_ACME_DIRECTORY"
	EnvACMEEmail       = "AGENT_GATE_ACME_EMAIL"
	EnvTrustedProxyHop = "AGENT_GATE_TRUSTED_PROXY_HOPS"
	// EnvPort is set by hosting platforms (App Service, Cloud Run, ...): the
	// port to listen on. Used only when no listen address is given anywhere.
	EnvPort = "PORT"
)

// ApplyEnv overrides settings of c from the environment. Precedence, highest
// first: the AGENT_GATE_* variables, the configuration file, and for the
// listen address only, last of all, 0.0.0.0:$PORT when PORT is set. The
// result is not validated; Validate does that.
func ApplyEnv(c *Config, getenv func(string) string) error {
	set := func(name string, dst *string) {
		if v := strings.TrimSpace(getenv(name)); v != "" {
			*dst = v
		}
	}
	set(EnvURL, &c.Server.URL)
	set(EnvAuth, &c.Server.Auth)
	set(EnvEntraTenantID, &c.Entra.TenantID)
	set(EnvEntraClientID, &c.Entra.ClientID)
	set(EnvListen, &c.Server.Listen)
	set(EnvStateDir, &c.Server.StateDir)
	set(EnvAuditDir, &c.Server.AuditDir)
	set(EnvTLS, &c.Server.TLS)
	set(EnvACMEDirectory, &c.Server.ACMEDirectory)
	set(EnvACMEEmail, &c.Server.ACMEEmail)
	if v := strings.TrimSpace(getenv(EnvMCPClientIDs)); v != "" {
		var ids []string
		for _, id := range strings.Split(v, ",") {
			if id = strings.TrimSpace(id); id != "" {
				ids = append(ids, id)
			}
		}
		c.Entra.MCPClientIDs = ids
	}
	if v := strings.TrimSpace(getenv(EnvTrustedProxyHop)); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("%s: want a number, got %q", EnvTrustedProxyHop, v)
		}
		c.Server.TrustedProxyHops = n
	}
	if c.Server.Listen == "" {
		if p := strings.TrimSpace(getenv(EnvPort)); p != "" {
			c.Server.Listen = "0.0.0.0:" + p
		}
	}
	return nil
}
