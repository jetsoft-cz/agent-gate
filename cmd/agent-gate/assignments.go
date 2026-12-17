package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

// assignments inspects and changes <state_dir>/assignments.json from the
// shell – for bootstrap (assignments before anybody uses the admin UI) and
// for scripting; day-to-day editing happens in the admin UI:
//
//	agent-gate assignments [--config …] list
//	agent-gate assignments [--config …] set agent-gate-scope-<name> <target> ro|rw [--filter <rw-filter>]
//	agent-gate assignments [--config …] remove agent-gate-scope-<name> <target>
//
// Changes are validated against the targets in effect (the configuration
// file's and, with [server] ui_targets = true, the UI's), printed and recorded
// in <audit_dir>/audit-cli-YYYY-MM-DD.jsonl (no audit log, no change). Run it as
// the service user (the file is written with mode 0600). No restart is
// needed: a running gate re-reads the changed file before the next change in
// the UI, on the next load of the admin page and on the decision path within
// access.RefreshInterval (30 s). A file that does not load leaves the running
// gate on its last good assignments, with UI changes refused until it is
// fixed. The CLI itself sets values without an expected old value: it is the
// operator's tool, and the UI's conflict check detects its changes.
func assignmentsCmd(args []string) {
	if err := runAssignments(args, os.Stdout); err != nil {
		fail(1, err.Error())
	}
}

func runAssignments(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("assignments", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", configDefault(), "configuration file")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%v\n%s", err, usage)
	}
	rest, filter, err := filterFlag(fs.Args())
	if err != nil {
		return fmt.Errorf("%v\n%s", err, usage)
	}
	if len(rest) == 0 {
		return fmt.Errorf("%s", usage)
	}
	if filter != nil && (rest[0] != "set" || len(rest) != 4) {
		return fmt.Errorf("--filter goes only with set … rw\n%s", usage)
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	store, err := access.Open(filepath.Join(cfg.Server.StateDir, access.FileName))
	if err != nil {
		return err
	}
	d, problems, err := targetsInEffect(cfg, store)
	if err != nil {
		return err
	}

	switch {
	case rest[0] == "list" && len(rest) == 1:
		for _, p := range problems {
			fmt.Fprintf(out, "warning: UI target %q is not in effect: %v\n", p.Name, p.Err)
		}
		key := func(e access.Entry) string { return e.Role + "\x00" + e.Target }
		flags := map[string]string{}
		for _, e := range d.Dangling() {
			flags[key(e)] = "  (target not configured – ignored)"
		}
		for _, e := range d.Capped() {
			flags[key(e)] = "  (target defines no rw – acts as ro)"
		}
		for _, u := range d.UnusableFilters() {
			flags[key(u.Entry)] = "  (" + u.Reason + ")"
		}
		entries := store.Snapshot()
		if len(entries) == 0 {
			fmt.Fprintf(out, "no assignments in %s\n", store.Path())
		}
		for _, e := range entries {
			right := e.Right.String()
			if e.Filter != "" {
				right += " filter=" + e.Filter
			}
			fmt.Fprintf(out, "%s\t%s\t%s%s\n", e.Role, e.Target, right, flags[key(e)])
		}
		return nil
	case rest[0] == "set" && len(rest) == 4:
		r, err := access.ParseRight(rest[3])
		if err != nil {
			return err
		}
		g := access.Grant{Right: r}
		if filter != nil {
			if r != access.RW {
				return fmt.Errorf("--filter narrows rw; it cannot be used with %s", r)
			}
			if *filter == "" {
				return errors.New("--filter needs the name of an [rw_filters.<name>] entry of the configuration")
			}
			g.Filter = *filter
		}
		log, err := openAudit(cfg)
		if err != nil {
			return err
		}
		defer log.Close()
		c, err := d.SetGrant(rest[1], rest[2], g)
		if err != nil {
			return err
		}
		printChange(out, c)
		return auditChange(log, c)
	case rest[0] == "remove" && len(rest) == 3:
		log, err := openAudit(cfg)
		if err != nil {
			return err
		}
		defer log.Close()
		c, err := store.Remove(rest[1], rest[2])
		if err != nil {
			return err
		}
		printChange(out, c)
		return auditChange(log, c)
	}
	return fmt.Errorf("%s", usage)
}

// targetsInEffect returns the decider over the targets a gate started with
// this configuration has in effect: the configuration file's and, with
// [server] ui_targets = true, the UI's (targets.json in state_dir, loaded the
// way the gate loads it at start; only read). problems are the UI targets
// left out because they do not validate.
func targetsInEffect(cfg *config.Config, store *access.Store) (*access.Decider, []config.TargetProblem, error) {
	d := access.NewDecider(store, cfg.AccessTargets())
	d.SetFilters(cfg.AccessFilters())
	if !cfg.Server.UITargets {
		return d, nil, nil
	}
	// The vault is never asked: the gate is only used to load the UI targets
	// into d.
	g := gate.New(cfg, vault.New(nil, cfg.Unlock.MaxTTL.Duration), d)
	problems, err := g.LoadUITargets(cfg.Server.StateDir)
	if err != nil {
		return nil, nil, fmt.Errorf("UI targets: %w", err)
	}
	return d, problems, nil
}

// filterFlag takes "--filter <name>" or "--filter=<name>" out of the
// arguments after the subcommand (the flag package stops at the first
// positional argument). filter is nil when the flag is absent.
func filterFlag(args []string) (rest []string, filter *string, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--filter" || a == "-filter":
			if i+1 >= len(args) {
				return nil, nil, errors.New("--filter needs a value")
			}
			if filter != nil {
				return nil, nil, errors.New("--filter given twice")
			}
			v := args[i+1]
			filter = &v
			i++
		case strings.HasPrefix(a, "--filter=") || strings.HasPrefix(a, "-filter="):
			if filter != nil {
				return nil, nil, errors.New("--filter given twice")
			}
			_, v, _ := strings.Cut(a, "=")
			filter = &v
		default:
			rest = append(rest, a)
		}
	}
	return rest, filter, nil
}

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

// auditChange records a change (spec §3.3: every change is an audit record
// with the old and the new value). The actor is the OS user running the CLI.
func auditChange(l auditWriter, c access.Change) error {
	if c.NoOp() {
		return nil
	}
	err := l.Write(audit.Event{
		Type: audit.TypeAssignment, PrincipalName: osUser() + " (cli)", Target: c.Target,
		Message: c.AuditMessage(),
	})
	if err != nil {
		return fmt.Errorf("the change WAS applied (%s → %s: %s → %s) but was NOT audited: %w – record it in the audit log by hand", c.Role, c.Target, c.OldGrant(), c.NewGrant(), err)
	}
	return nil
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

func printChange(out io.Writer, c access.Change) {
	if c.NoOp() {
		fmt.Fprintf(out, "%s → %s: unchanged (%s)\n", c.Role, c.Target, c.NewGrant())
		return
	}
	fmt.Fprintf(out, "%s → %s: %s → %s\n", c.Role, c.Target, c.OldGrant(), c.NewGrant())
	fmt.Fprintln(out, "a running agent-gate applies it within 30 s (no restart needed)")
}
