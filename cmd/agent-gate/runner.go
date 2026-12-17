package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/runner"
)

const defaultRunnerConfig = "/etc/agent-gate/runner.toml"

// runnerCmd is `agent-gate runner [status] --config <file>`.
func runnerCmd(args []string) {
	status := len(args) > 0 && args[0] == "status"
	if status {
		args = args[1:]
	}
	fs := flag.NewFlagSet("runner", flag.ExitOnError)
	path := fs.String("config", defaultRunnerConfig, "the runner's configuration file")
	fs.Parse(args)
	if fs.NArg() != 0 {
		fail(2, usage)
	}
	cfg, err := runner.LoadConfig(*path)
	if err != nil {
		fail(1, err.Error())
	}
	if status {
		runnerStatus(cfg)
		return
	}
	r, err := runner.New(cfg, runner.Options{})
	if err != nil {
		fail(1, err.Error())
	}
	fmt.Printf("runner id %s, public key %s\n(compare the id with the pending runner on the gate's Settings → Runners page before approving it)\n", r.ID(), r.PublicKey())
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	r.Run(ctx)
}

func runnerStatus(cfg *runner.Config) {
	s, err := runner.ReadStatus(cfg)
	if err != nil {
		fail(1, err.Error())
	}
	if s.State == runner.StateOff {
		fmt.Printf("state: off (no status file: the runner has not run with this configuration)\ngate:  %s\n", s.GateURL)
		os.Exit(3)
	}
	fmt.Printf("runner:      %s (%s)\n", s.ID, s.PublicKey)
	fmt.Printf("state:       %s since %s\n", s.State, s.Since.Local().Format(time.DateTime))
	fmt.Printf("gate:        %s\n", s.GateURL)
	fmt.Printf("connections: %d of %d up, %d streams open\n", s.Connected, s.Connections, s.Streams)
	if s.LastError != "" {
		fmt.Printf("last error:  %s\n", s.LastError)
	}
	fmt.Printf("version:     %s, pid %d, updated %s\n", s.Version, s.PID, s.Updated.Local().Format(time.DateTime))
	if s.State != runner.StateStopped && time.Since(s.Updated) > 2*time.Minute {
		fmt.Println("warning: the status is older than two minutes – the runner is probably not running")
		os.Exit(3)
	}
	if s.State != runner.StateConnected {
		os.Exit(1)
	}
}
