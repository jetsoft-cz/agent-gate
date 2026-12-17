package main

import (
	"fmt"
	"os"
	"os/user"
	"strconv"

	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
)

// cliAuditPrefix: the CLI writes its audit records to
// <audit_dir>/audit-cli-YYYY-MM-DD.jsonl (same format as the service's
// audit-YYYY-MM-DD.jsonl), so it can never create the service's daily file
// with an owner the service cannot write.
const cliAuditPrefix = "audit-cli"

// auditWriter is what the CLI needs from its audit log (*audit.Log).
type auditWriter interface {
	Write(audit.Event) error
	Close() error
}

// openAudit opens the CLI's audit log (replaced in tests).
var openAudit = func(cfg *config.Config) (auditWriter, error) { return openCLIAudit(cfg) }

// openCLIAudit opens the CLI's audit file before anything is changed: no
// audit log, no change.
func openCLIAudit(cfg *config.Config) (*audit.Log, error) {
	l, err := audit.OpenNamed(cfg.Server.AuditDir, cliAuditPrefix)
	if err != nil {
		return nil, fmt.Errorf("%w – nothing changed (run as the service user)", err)
	}
	return l, nil
}

func osUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	if n := os.Getenv("USER"); n != "" {
		return n
	}
	return "uid " + strconv.Itoa(os.Getuid())
}
