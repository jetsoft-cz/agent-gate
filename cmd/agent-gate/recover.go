package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/jetsoft-cz/agent-gate/internal/vault"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

const recoverUsage = `usage: agent-gate recover <secrets.json> <oid>
      give the gate's secret store to the passkeys the person <oid> enrolled in the UI, with
      the store's recovery key – the way back when no passkey that unlocks is left.
      Run it OFFLINE, on an administrator's machine, against a copy of secrets.json taken
      from the gate's state directory; then put the file back. Do not change the store on
      the gate in between (that change would be lost).
      The recovery key is read from the terminal, or from the first line of stdin – never
      from the command line. It needs no configuration and no gate key.
`

func recoverCmd(args []string) {
	readKey := func() ([]byte, error) {
		if term.IsTerminal(int(os.Stdin.Fd())) {
			return prompt("Recovery key: "), nil
		}
		return readLine(os.Stdin)
	}
	if err := runRecover(args, readKey, os.Stdout); err != nil {
		fail(1, err.Error())
	}
}

// readLine reads one line (at most 4 KiB) – the recovery key piped in.
func readLine(r io.Reader) ([]byte, error) {
	line, err := bufio.NewReaderSize(io.LimitReader(r, 4096), 4096).ReadSlice('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return append([]byte(nil), line...), nil
}

func runRecover(args []string, readKey func() ([]byte, error), out io.Writer) error {
	if len(args) != 2 || strings.HasPrefix(args[0], "-") {
		return errors.New(recoverUsage)
	}
	path, oid := args[0], args[1]
	store := local.OpenFile(path)
	info, err := store.Info()
	if err != nil {
		return err
	}
	waiting := 0
	for _, e := range info.Person(oid).Passkeys {
		if !e.Granted {
			waiting++
		}
	}
	if waiting == 0 {
		return fmt.Errorf("%s has no enrolled passkey waiting for a grant in %s – the person enrols a passkey on the passkeys page of the UI first (it needs no unlock), then take a fresh copy of secrets.json", oid, path)
	}
	line, err := readKey()
	if err != nil {
		return err
	}
	defer vault.Wipe(line)
	priv, err := local.ParseRecoveryKey(strings.TrimSpace(string(line)))
	if err != nil {
		return err
	}
	defer vault.Wipe(priv)
	n, err := store.GrantWithRecovery(priv, oid, time.Now())
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "secret store granted to %d passkey(s) of %s with the recovery key (store key fingerprint %s).\n"+
		"Put %s back as secrets.json in the gate's state directory; the person can unlock at once.\n",
		n, oid, local.Fingerprint(info.StoreKey), path)
	return nil
}
