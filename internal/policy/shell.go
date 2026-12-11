// Package policy decides what may pass through the ro channel.
//
// For targets without a read-only account (ssh-allowlist mode) the gate itself
// guarantees that a command only reads. An SSH exec request is always run by the
// remote user's shell ($SHELL -c), so the gate makes sure the shell receives
// nothing it could interpret:
//
//  1. Split rejects shell metacharacters and non-printable characters outright.
//  2. Allowlist.Check requires an allowlisted program and applies argument rules.
//  3. RemoteCommand re-quotes every argument, so the remote shell sees literals only.
package policy

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ForbiddenChars are rejected anywhere in a read-only command, even inside
// quotes. Backslash is included so that quoting rules stay trivial. (Control
// and other non-printable characters, including newlines, are refused too.)
const ForbiddenChars = ";|&><$`(){}\\"

const forbidden = ForbiddenChars

// ErrEmpty is returned for a command with no words.
var ErrEmpty = errors.New("empty command")

// Split parses a command line into argv.
//
// Supported: words separated by spaces, single quotes and double quotes (both
// purely literal – no escapes, no expansion). Everything else that a shell would
// interpret is rejected rather than parsed.
func Split(cmd string) ([]string, error) {
	if !utf8.ValidString(cmd) {
		return nil, errors.New("command is not valid UTF-8")
	}
	var (
		args  []string
		cur   strings.Builder
		inArg bool
		quote rune // 0, '\'' or '"'
	)
	for i, r := range cmd {
		if !unicode.IsPrint(r) {
			return nil, fmt.Errorf("non-printable character %U at byte %d", r, i)
		}
		if strings.ContainsRune(forbidden, r) {
			return nil, fmt.Errorf("character %q is not allowed in read-only commands", r)
		}
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
			inArg = true
		case r == ' ':
			if inArg {
				args = append(args, cur.String())
				cur.Reset()
				inArg = false
			}
		default:
			cur.WriteRune(r)
			inArg = true
		}
	}
	if quote != 0 {
		return nil, errors.New("unterminated quote")
	}
	if inArg {
		args = append(args, cur.String())
	}
	if len(args) == 0 {
		return nil, ErrEmpty
	}
	return args, nil
}

// Quote returns s as a single POSIX shell word that the shell takes literally.
func Quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// RemoteCommand builds the string sent in the SSH exec request: the fixed prefix
// from the configuration followed by every argument quoted. The prefix never
// comes from the agent.
func RemoteCommand(prefix string, argv []string) string {
	var b strings.Builder
	if prefix != "" {
		b.WriteString(prefix)
		b.WriteByte(' ')
	}
	for i, a := range argv {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(Quote(a))
	}
	return b.String()
}

// ParseRemoteCommand is the inverse of RemoteCommand without a prefix: it
// accepts exactly the form RemoteCommand produces – one or more words, each
// a single-quoted literal in which a quote is written as Quote writes it
// (quote, backslash, quote, quote), separated by single spaces – and returns
// argv. Every argument is subject to the same
// character rules as Split (printable, none of the shell metacharacters
// except the quote itself), so an argv recovered here is one Split could
// have produced. Anything else is an error.
func ParseRemoteCommand(cmd string) ([]string, error) {
	if !utf8.ValidString(cmd) {
		return nil, errors.New("command is not valid UTF-8")
	}
	var args []string
	rest := cmd
	for {
		if !strings.HasPrefix(rest, "'") {
			return nil, errors.New("not a re-quoted command")
		}
		rest = rest[1:]
		var cur strings.Builder
		for {
			i := strings.IndexByte(rest, '\'')
			if i < 0 {
				return nil, errors.New("unterminated quote")
			}
			cur.WriteString(rest[:i])
			rest = rest[i+1:]
			if strings.HasPrefix(rest, `\''`) {
				cur.WriteByte('\'')
				rest = rest[3:]
				continue
			}
			break
		}
		arg := cur.String()
		for _, r := range arg {
			if !unicode.IsPrint(r) || strings.ContainsRune(forbidden, r) {
				return nil, fmt.Errorf("character %q is not allowed in an argument", r)
			}
		}
		args = append(args, arg)
		if rest == "" {
			break
		}
		if !strings.HasPrefix(rest, " ") {
			return nil, errors.New("not a re-quoted command")
		}
		rest = rest[1:]
	}
	if RemoteCommand("", args) != cmd {
		return nil, errors.New("not in canonical form")
	}
	return args, nil
}
