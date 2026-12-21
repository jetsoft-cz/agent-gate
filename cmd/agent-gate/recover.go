package main

import (
	"bufio"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/jetsoft-cz/agent-gate/internal/passkey"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

const recoverUsage = `usage: agent-gate recover [--credential <id>]... [--all] [--passkeys <dir>] <secrets.json> <oid>
      give the gate's secret store to passkeys the person <oid> enrolled in the UI, with the
      store's recovery key – the way back when no passkey that unlocks is left.
      Run it OFFLINE, on an administrator's machine, against a copy of secrets.json taken
      from the gate's state directory; then put the file back. Do not change the store on
      the gate in between (that change would be lost).
      It lists the person's passkeys waiting for the store (credential id, label, enrolled)
      and grants only those you choose: at the terminal it asks; otherwise name them with
      --credential <id or its first characters> (repeatable), or --all for every waiting
      one. Nothing is granted without a choice. Labels are read from passkeys.json in
      --passkeys <dir> (default: next to secrets.json, if there).
      The recovery key is read from the terminal, or from the first line of stdin – never
      from the command line. It needs no configuration and no gate key.
`

// minCredentialPrefix is the shortest --credential prefix accepted.
const minCredentialPrefix = 6

// recoverIO is how recover talks to the operator: the recovery key, and –
// at a terminal only – the choice of passkeys (choose nil: not a terminal,
// the choice must come from the flags).
type recoverIO struct {
	readKey func() ([]byte, error)
	choose  func(prompt string) (string, error)
}

func recoverCmd(args []string) {
	tty := term.IsTerminal(int(os.Stdin.Fd()))
	in := recoverIO{readKey: func() ([]byte, error) {
		if tty {
			return prompt("Recovery key: "), nil
		}
		return readLine(os.Stdin)
	}}
	if tty {
		stdin := bufio.NewReader(os.Stdin)
		in.choose = func(p string) (string, error) {
			fmt.Fprint(os.Stderr, p)
			line, err := stdin.ReadString('\n')
			if err != nil && !errors.Is(err, io.EOF) {
				return "", err
			}
			return strings.TrimSpace(line), nil
		}
	}
	if err := runRecover(args, in, os.Stdout); err != nil {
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

// waitingPasskey is one enrolment waiting for the store, as listed.
type waitingPasskey struct {
	id       []byte
	idString string
	label    string
	enrolled time.Time
}

func runRecover(args []string, in recoverIO, out io.Writer) error {
	fs := flag.NewFlagSet("recover", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var creds multiFlag
	fs.Var(&creds, "credential", "")
	all := fs.Bool("all", false, "")
	pkDir := fs.String("passkeys", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 2 || strings.HasPrefix(fs.Arg(0), "-") || (*all && len(creds) > 0) {
		return errors.New(recoverUsage)
	}
	path, oid := fs.Arg(0), fs.Arg(1)
	store := local.OpenFile(path)
	info, err := store.Info()
	if err != nil {
		return err
	}
	var waiting []waitingPasskey
	for _, e := range info.Person(oid).Passkeys {
		if !e.Granted {
			waiting = append(waiting, waitingPasskey{id: e.CredentialID, idString: base64.RawURLEncoding.EncodeToString(e.CredentialID), enrolled: e.EnrolledAt})
		}
	}
	if len(waiting) == 0 {
		return fmt.Errorf("%s has no enrolled passkey waiting for a grant in %s – the person enrols a passkey on the passkeys page of the UI first (it needs no unlock), then take a fresh copy of secrets.json", oid, path)
	}
	labels(waiting, oid, *pkDir, filepath.Dir(path))
	fmt.Fprintf(out, "Passkeys of %s waiting for the secret store:\n", oid)
	for i, w := range waiting {
		fmt.Fprintf(out, "  [%d] %s  %-24s  enrolled %s\n", i+1, shortCred(w.idString), w.label, w.enrolled.Local().Format(time.RFC3339))
	}

	chosen, err := choosePasskeys(waiting, creds, *all, in.choose)
	if err != nil {
		return err
	}
	line, err := in.readKey()
	if err != nil {
		return err
	}
	defer vault.Wipe(line)
	priv, err := local.ParseRecoveryKey(strings.TrimSpace(string(line)))
	if err != nil {
		return err
	}
	defer vault.Wipe(priv)
	ids := make([][]byte, len(chosen))
	for i, w := range chosen {
		ids[i] = w.id
	}
	n, err := store.GrantWithRecoveryTo(priv, oid, ids, time.Now())
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "secret store granted with the recovery key (store key fingerprint %s) to %d passkey(s) of %s:\n", local.Fingerprint(info.StoreKey), n, oid)
	for _, w := range chosen {
		fmt.Fprintf(out, "  %s  %s\n", shortCred(w.idString), w.label)
	}
	fmt.Fprintf(out, "Put %s back as secrets.json in the gate's state directory; the person can unlock at once.\n", path)
	return nil
}

// labels fills in the labels from passkeys.json in dir (or fallback, if a
// passkeys.json is there); unknown labels stay "(label unknown)".
func labels(ws []waitingPasskey, oid, dir, fallback string) {
	for i := range ws {
		ws[i].label = "(label unknown)"
	}
	if dir == "" {
		if _, err := os.Stat(filepath.Join(fallback, passkey.FileName)); err != nil {
			return
		}
		dir = fallback
	}
	st, err := passkey.OpenStore(dir)
	if err != nil {
		return
	}
	cs, err := st.List(oid)
	if err != nil {
		return
	}
	for i := range ws {
		for _, c := range cs {
			if c.IDString() == ws[i].idString {
				ws[i].label = strconv.Quote(c.Label)
			}
		}
	}
}

func shortCred(id string) string {
	if len(id) > 16 {
		return id[:16] + "…"
	}
	return id
}

// choosePasskeys decides which waiting passkeys are granted: --all, the
// --credential prefixes (each must name exactly one waiting passkey), or –
// at a terminal – the operator's answer. Never "all" by default.
func choosePasskeys(ws []waitingPasskey, creds []string, all bool, choose func(string) (string, error)) ([]waitingPasskey, error) {
	switch {
	case all:
		return ws, nil
	case len(creds) > 0:
		var out []waitingPasskey
		for _, c := range creds {
			w, err := matchCredential(ws, c)
			if err != nil {
				return nil, err
			}
			out = appendUnique(out, w)
		}
		return out, nil
	case choose == nil:
		return nil, errors.New("not at a terminal: name the passkeys to grant with --credential <id> (repeatable) or --all – nothing was granted")
	}
	answer, err := choose("Grant the store to which passkeys? Numbers (e.g. 1 3) or \"all\"; empty cancels: ")
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(answer, "all") {
		return ws, nil
	}
	var out []waitingPasskey
	for _, f := range strings.FieldsFunc(answer, func(r rune) bool { return r == ' ' || r == ',' }) {
		i, err := strconv.Atoi(f)
		if err != nil || i < 1 || i > len(ws) {
			return nil, fmt.Errorf("%q is not one of the numbers listed – nothing was granted", f)
		}
		out = appendUnique(out, ws[i-1])
	}
	if len(out) == 0 {
		return nil, errors.New("cancelled – nothing was granted")
	}
	return out, nil
}

func matchCredential(ws []waitingPasskey, prefix string) (waitingPasskey, error) {
	prefix = strings.TrimSuffix(strings.TrimSpace(prefix), "…")
	if len(prefix) < minCredentialPrefix {
		return waitingPasskey{}, fmt.Errorf("--credential %q: give at least %d characters of the credential id", prefix, minCredentialPrefix)
	}
	var found []waitingPasskey
	for _, w := range ws {
		if strings.HasPrefix(w.idString, prefix) {
			found = append(found, w)
		}
	}
	switch len(found) {
	case 0:
		return waitingPasskey{}, fmt.Errorf("--credential %q names no waiting passkey of this person – nothing was granted", prefix)
	case 1:
		return found[0], nil
	}
	return waitingPasskey{}, fmt.Errorf("--credential %q names %d waiting passkeys – give more characters", prefix, len(found))
}

func appendUnique(ws []waitingPasskey, w waitingPasskey) []waitingPasskey {
	for _, x := range ws {
		if x.idString == w.idString {
			return ws
		}
	}
	return append(ws, w)
}
