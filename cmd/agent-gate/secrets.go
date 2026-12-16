package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/BurntSushi/toml"
	"golang.org/x/term"

	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

const secretsUsage = `usage: agent-gate secrets <command>   (the gate's own secret store, [vault] backend = "local")

 setting up, on the gate VM:
  agent-gate secrets gate-key | systemd-creds encrypt --with-key=tpm2 --name=<cred> - /etc/credstore.encrypted/<cred>
      a new gate key (the [vault] credential) – only into a pipe, never a terminal
  agent-gate secrets [--config <file>] init [--recovery-public <key>] [--no-first-access]
      create <state_dir>/secrets.json; prints the recovery key ONCE (keep it offline),
      or uses the public half of a recovery key made elsewhere (below).
      Start the gate once before: it writes <state_dir>/gate-key.pub, with which the new
      store is prepared for its first access – the first administrator who enrols a
      passkey in the UI gets the store. --no-first-access: no such thing, the first
      person is granted with the recovery key (grant).
  agent-gate secrets recovery-key
      a new recovery key pair (run it on another machine)
  agent-gate secrets [--config <file>] grant <oid>
      give the store to the passkeys a person enrolled in the UI, with the recovery key
      (asked for): the way back when no passkey opens the store

 secrets (no key is needed to add one; they become usable at the next unlock):
  agent-gate secrets [--config <file>] add --name <kind:name> [--username U] [--uri URI]
                     [--description D] [--secret-file <file>]
      add or replace one record; the secret is asked for (or read from the file)
  agent-gate secrets seal --store-key <key> (--in <records.toml> | --name … as for add) > bundle.json
      encrypt records for a store anywhere (your workstation); the bundle holds nothing readable
  agent-gate secrets [--config <file>] import <bundle.json>
  agent-gate secrets [--config <file>] remove <kind:name>
  agent-gate secrets [--config <file>] list
      records (names and metadata), people and the store key

 people:
  agent-gate secrets [--config <file>] revoke <oid>
      remove every enrolled passkey of a person from the store

 records.toml:   [[record]]
                 name = "token:api"          # ssh:<name> | token:<name> | key:<name>
                 username = "svc"            # optional, as are uri and description
                 secret = "…"                # or  secret_file = "key.pem"
`

func secretsCmd(args []string) {
	if err := runSecrets(args, os.Stdout); err != nil {
		fail(1, err.Error())
	}
}

func runSecrets(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("secrets", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfgPath := fs.String("config", defaultConfig, "configuration file")
	if err := fs.Parse(args); err != nil || fs.NArg() == 0 {
		return errors.New(secretsUsage)
	}
	cmd, rest := fs.Arg(0), fs.Args()[1:]

	// Commands that need neither the configuration nor the store.
	switch cmd {
	case "gate-key":
		if len(rest) != 0 {
			return errors.New(secretsUsage)
		}
		if term.IsTerminal(int(os.Stdout.Fd())) {
			return errors.New("refusing to print the gate key to a terminal – pipe it into systemd-creds encrypt")
		}
		key := local.NewGateKey()
		defer vault.Wipe(key)
		data, err := local.EncodeGateKey(key)
		if err != nil {
			return err
		}
		defer vault.Wipe(data)
		_, err = out.Write(append(data, '\n'))
		return err
	case "seal":
		return secretsSeal(rest, out)
	case "recovery-key":
		// For an operator who wants the recovery key never to exist on the
		// gate: run this on another machine and give init the public half.
		if len(rest) != 0 {
			return errors.New(secretsUsage)
		}
		if !term.IsTerminal(int(os.Stderr.Fd())) {
			return errors.New("recovery-key prints a private key – run it interactively")
		}
		priv, pub := local.NewRecoveryKey()
		defer vault.Wipe(priv)
		fmt.Fprintf(os.Stderr, "\nRECOVERY KEY – keep it offline:\n\n  %s\n\npublic half, for `agent-gate secrets init --recovery-public`:\n\n", local.FormatRecoveryKey(priv))
		fmt.Fprintln(out, encodeKey(pub))
		return nil
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if !cfg.LocalVault() {
		return fmt.Errorf("%s: [vault] backend is %q – the secret store is used only with backend \"local\"", *cfgPath, cfg.Vault.Backend)
	}
	dir := cfg.Server.StateDir
	store := local.Open(dir)
	now := time.Now()

	// audited runs a change with the CLI's audit log open (no audit log, no
	// change) and records it.
	audited := func(change func() (string, error)) error {
		log, err := openAudit(cfg)
		if err != nil {
			return err
		}
		defer log.Close()
		msg, err := change()
		if err != nil {
			return err
		}
		fmt.Fprintln(out, msg)
		if err := log.Write(audit.Event{Type: audit.TypeVault, PrincipalName: osUser() + " (cli)", Message: msg}); err != nil {
			return fmt.Errorf("the change WAS applied (%s) but was NOT audited: %w – record it in the audit log by hand", msg, err)
		}
		return nil
	}

	switch cmd {
	case "init":
		ifs := flag.NewFlagSet("init", flag.ContinueOnError)
		ifs.SetOutput(io.Discard)
		recPub := ifs.String("recovery-public", "", "public half of a recovery key made elsewhere")
		noFirst := ifs.Bool("no-first-access", false, "the first person is granted with the recovery key")
		if err := ifs.Parse(rest); err != nil || ifs.NArg() != 0 {
			return errors.New(secretsUsage)
		}
		var pub []byte
		if *recPub != "" {
			if pub, err = decodeKey(*recPub, "--recovery-public"); err != nil {
				return err
			}
		} else if !term.IsTerminal(int(os.Stderr.Fd())) {
			return errors.New("init prints the recovery key once, to the terminal – run it interactively, or pass --recovery-public")
		}
		var gatePub []byte
		if !*noFirst {
			if gatePub, err = local.ReadGatePublic(dir); errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%s does not exist: start the gate once with [vault] backend = \"local\" (it writes the file), then run init again – "+
					"or pass --no-first-access to create a store whose first person is granted with the recovery key", filepath.Join(dir, local.GatePublicFile))
			} else if err != nil {
				return err
			}
		}
		return audited(func() (string, error) {
			priv, err := local.Init(dir, pub, gatePub, now)
			if err != nil {
				return "", err
			}
			info, err := store.Info()
			if err != nil {
				return "", err
			}
			if priv != nil {
				fmt.Fprintf(os.Stderr, "\nRECOVERY KEY – shown once, keep it offline (a safe, not this machine):\n\n  %s\n\n"+
					"It opens the store without a passkey: `agent-gate secrets grant <oid>` asks for it.\n\n", local.FormatRecoveryKey(priv))
				vault.Wipe(priv)
			}
			first := "the first person is granted with the recovery key (agent-gate secrets grant)"
			if info.FirstAccess {
				first = "the first administrator who enrols a passkey in the UI gets the store"
			}
			return fmt.Sprintf("secret store created: %s, store key %s (fingerprint %s), recovery key fingerprint %s; %s",
				store.Path(), encodeKey(info.StoreKey), local.Fingerprint(info.StoreKey), strings.Join(info.Recovery, ", "), first), nil
		})

	case "list":
		if len(rest) != 0 {
			return errors.New(secretsUsage)
		}
		info, err := store.Info()
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "store key: %s  (fingerprint %s)\nrecovery keys: %s\n", encodeKey(info.StoreKey), local.Fingerprint(info.StoreKey), strings.Join(info.Recovery, ", "))
		if info.FirstAccess {
			fmt.Fprintln(out, "first access: open – nobody holds the store yet; the first administrator who enrols a passkey in the UI gets it")
		}
		fmt.Fprintln(out)
		tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "RECORD\tUSERNAME\tURI\tREAD-ONLY\tUPDATED")
		for _, r := range info.Records {
			ro := ""
			if vault.MetaOf(vault.Resource{Description: r.Description}).ReadOnly {
				ro = "yes"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.Name, r.Username, r.URI, ro, r.UpdatedAt.Local().Format("2006-01-02 15:04"))
		}
		tw.Flush()
		if len(info.Records) == 0 {
			fmt.Fprintln(out, "(no records)")
		}
		fmt.Fprintln(out)
		tw = tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "PERSON\tPASSKEYS THAT OPEN THE STORE\tWAITING FOR A GRANT")
		for _, p := range info.People {
			granted := 0
			for _, e := range p.Passkeys {
				if e.Granted {
					granted++
				}
			}
			fmt.Fprintf(tw, "%s\t%d\t%d\n", p.OID, granted, len(p.Passkeys)-granted)
		}
		tw.Flush()
		if len(info.People) == 0 {
			fmt.Fprintln(out, "(nobody enrolled a passkey yet – people do it on the passkeys page of the UI)")
		}
		return nil

	case "add":
		recs, err := plainRecords(rest, false)
		if err != nil {
			return err
		}
		defer wipeRecords(recs)
		info, err := store.Info()
		if err != nil {
			return err
		}
		b, err := local.Seal(info.StoreKey, recs)
		if err != nil {
			return err
		}
		return audited(func() (string, error) { return importBundle(store, b, now) })

	case "import":
		if len(rest) != 1 {
			return errors.New(secretsUsage)
		}
		data, err := os.ReadFile(rest[0])
		if err != nil {
			return err
		}
		b, err := local.ParseBundle(data)
		if err != nil {
			return err
		}
		return audited(func() (string, error) { return importBundle(store, b, now) })

	case "remove":
		if len(rest) != 1 {
			return errors.New(secretsUsage)
		}
		return audited(func() (string, error) {
			if err := store.RemoveRecord(rest[0]); err != nil {
				return "", err
			}
			return "record " + rest[0] + " removed from the secret store", nil
		})

	case "grant":
		if len(rest) != 1 {
			return errors.New(secretsUsage)
		}
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return errors.New("grant asks for the recovery key – run it interactively")
		}
		line := prompt("Recovery key: ")
		defer vault.Wipe(line)
		priv, err := local.ParseRecoveryKey(strings.TrimSpace(string(line)))
		if err != nil {
			return err
		}
		defer vault.Wipe(priv)
		return audited(func() (string, error) {
			n, err := store.GrantWithRecovery(priv, rest[0], now)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("secret store granted to %d passkey(s) of %s with the recovery key", n, rest[0]), nil
		})

	case "revoke":
		if len(rest) != 1 {
			return errors.New(secretsUsage)
		}
		return audited(func() (string, error) {
			n, err := store.RemovePerson(rest[0])
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("%d passkey(s) of %s removed from the secret store (an activation of theirs that is live now ends on its own; lock it in the UI to end it at once)", n, rest[0]), nil
		})
	}
	return errors.New(secretsUsage)
}

func importBundle(store *local.Store, b *local.Bundle, now time.Time) (string, error) {
	added, replaced, err := store.Import(b, now)
	if err != nil {
		return "", err
	}
	names := make([]string, len(b.Records))
	for i, r := range b.Records {
		names[i] = r.Name
	}
	return fmt.Sprintf("secret store: %d record(s) added, %d replaced (%s); usable from the next unlock", added, replaced, strings.Join(names, ", ")), nil
}

// secretsSeal encrypts records for a store given by its public key and
// writes the bundle to out. It needs no configuration and no store.
func secretsSeal(args []string, out io.Writer) error {
	recs, key, err := sealArgs(args)
	if err != nil {
		return err
	}
	defer wipeRecords(recs)
	b, err := local.Seal(key, recs)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(b)
}

func sealArgs(args []string) ([]local.Plain, []byte, error) {
	var keyText string
	var rest []string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--store-key" || args[i] == "-store-key":
			if i+1 >= len(args) {
				return nil, nil, errors.New("--store-key needs a value")
			}
			keyText = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--store-key="):
			keyText = strings.TrimPrefix(args[i], "--store-key=")
		default:
			rest = append(rest, args[i])
		}
	}
	if keyText == "" {
		return nil, nil, errors.New("seal needs --store-key <key> (the store key printed by `agent-gate secrets list`)")
	}
	key, err := decodeKey(keyText, "--store-key")
	if err != nil {
		return nil, nil, err
	}
	recs, err := plainRecords(rest, true)
	return recs, key, err
}

// plainRecords reads the records to encrypt: one from flags (the secret
// asked for or read from a file) or, with allowFile, several from a TOML
// file.
func plainRecords(args []string, allowFile bool) ([]local.Plain, error) {
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	in := fs.String("in", "", "TOML file of records")
	name := fs.String("name", "", "record name, kind:name")
	username := fs.String("username", "", "username")
	uri := fs.String("uri", "", "URI")
	desc := fs.String("description", "", "description")
	secretFile := fs.String("secret-file", "", "file holding the secret")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return nil, errors.New(secretsUsage)
	}
	if *in != "" {
		if !allowFile || *name != "" {
			return nil, errors.New("--in goes with seal, without --name")
		}
		return recordsFile(*in)
	}
	if *name == "" {
		return nil, errors.New("--name <kind:name> is required")
	}
	p := local.Plain{Name: *name, Username: *username, URI: *uri, Description: *desc}
	if *secretFile != "" {
		b, err := os.ReadFile(*secretFile)
		if err != nil {
			return nil, err
		}
		p.Secret = trimNewline(b)
	} else {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return nil, errors.New("the secret is asked for on the terminal – run it interactively, or pass --secret-file")
		}
		p.Secret = prompt("Secret for " + *name + ": ")
	}
	return []local.Plain{p}, nil
}

func recordsFile(path string) ([]local.Plain, error) {
	var f struct {
		Record []struct {
			Name        string `toml:"name"`
			Username    string `toml:"username"`
			URI         string `toml:"uri"`
			Description string `toml:"description"`
			Secret      string `toml:"secret"`
			SecretFile  string `toml:"secret_file"`
		} `toml:"record"`
	}
	md, err := toml.DecodeFile(path, &f)
	if err != nil {
		return nil, err
	}
	if un := md.Undecoded(); len(un) > 0 {
		return nil, fmt.Errorf("%s: unknown keys: %v", path, un)
	}
	if len(f.Record) == 0 {
		return nil, fmt.Errorf("%s: no [[record]] entries", path)
	}
	var out []local.Plain
	for _, r := range f.Record {
		p := local.Plain{Name: r.Name, Username: r.Username, URI: r.URI, Description: r.Description}
		switch {
		case r.Secret != "" && r.SecretFile != "":
			wipeRecords(out)
			return nil, fmt.Errorf("%s: record %s has both secret and secret_file", path, r.Name)
		case r.SecretFile != "":
			b, err := os.ReadFile(r.SecretFile)
			if err != nil {
				wipeRecords(out)
				return nil, fmt.Errorf("record %s: %w", r.Name, err)
			}
			p.Secret = trimNewline(b)
		default:
			p.Secret = []byte(r.Secret)
		}
		out = append(out, p)
	}
	return out, nil
}

// trimNewline drops the line end an editor leaves at the end of a file; a
// multi-line secret (a PEM key) keeps its inner lines.
func trimNewline(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}

func wipeRecords(rs []local.Plain) {
	for _, r := range rs {
		vault.Wipe(r.Secret)
	}
}

func encodeKey(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func decodeKey(s, what string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != local.KeySize {
		return nil, fmt.Errorf("%s must be a %d-byte key in base64url (as printed by `agent-gate secrets list`)", what, local.KeySize)
	}
	return b, nil
}
