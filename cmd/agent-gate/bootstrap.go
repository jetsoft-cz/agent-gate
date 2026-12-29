package main

import (
	"log"
	"os"
	"sync"

	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
)

// loadBootstrap reads the bootstrap (0006 §6): the file at path if it
// exists, then the environment. The file is optional – with a complete
// environment the gate starts without one – unless it was named explicitly
// (--config or AGENT_GATE_CONFIG): then it must exist.
func loadBootstrap(path string) (*config.Config, error) {
	return config.LoadBootstrap(path, path != defaultConfig, os.Getenv)
}

// forwarding is audit forwarding as the policy says: the forwarder is
// replaced when the policy's [audit] settings change, and
// removed when they are cleared (or the policy's seal does not match).
type forwarding struct {
	log *audit.Log

	mu      sync.Mutex
	url, ca string
	content bool
	fw      *audit.Forwarder
}

func (f *forwarding) set(url, ca string, content bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if url == f.url && ca == f.ca && content == f.content {
		return
	}
	old := f.fw
	f.url, f.ca, f.content, f.fw = url, ca, content, nil
	if url != "" {
		fw, err := audit.NewForwarder(audit.ForwardOptions{URL: url, CAFile: ca, Content: content, Report: f.log.Record})
		if err != nil {
			// validated with the policy; a CA file that went missing since
			log.Printf("warning: audit forwarding to %s cannot start: %v", url, err)
			f.log.Record(audit.Event{Type: audit.TypeError, Code: "audit_forward", Message: "audit forwarding cannot start: " + err.Error()})
		} else {
			f.fw = fw
			what := "without the content of writes and outputs"
			if content {
				what = "with the content of writes and outputs"
			}
			log.Printf("agent-gate: audit records are forwarded to %s, %s", url, what)
		}
	} else if old != nil {
		log.Printf("agent-gate: audit forwarding is off")
	}
	f.log.SetForwarder(f.fw)
	if old != nil {
		go old.Close(audit.FlushTimeout) // sends what is queued, without blocking the change
	}
}

// State is the forwarder's state for the admin page (zero: forwarding off).
func (f *forwarding) State() audit.ForwardState {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fw == nil {
		return audit.ForwardState{URL: f.url}
	}
	return f.fw.State()
}

// close sends what is queued (at most audit.FlushTimeout) before the local
// log is closed.
func (f *forwarding) close() {
	f.mu.Lock()
	fw := f.fw
	f.fw = nil
	f.mu.Unlock()
	f.log.SetForwarder(nil)
	if fw != nil {
		fw.Close(audit.FlushTimeout)
	}
}

// loadBootstrapFile is the listen address a bootstrap file and the given
// environment come to, for `service install` (empty and an error when the
// bootstrap does not load).
func loadBootstrapFile(path string, getenv func(string) string) (string, error) {
	c, err := config.LoadBootstrap(path, path != "", getenv)
	if err != nil {
		return "", err
	}
	return c.Server.Listen, nil
}
