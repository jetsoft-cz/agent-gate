package sshexec

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

// ErrPassword means the password was sent and the login did not succeed. It
// is never sent a second time by the same Run.
var ErrPassword = errors.New("the password login was not accepted")

// errPrompt means the target asked for something else than the password.
var errPrompt = errors.New("the target asks for something the gate does not answer (only one password prompt is supported, no one-time code and no password change)")

// passwordLogin is one login with a password: one method, chosen from what
// the target offers, and the password sent at most once. Without it
// x/crypto would go on to keyboard-interactive after a refused "password",
// a second failed attempt that brings an account or address lockout closer.
type passwordLogin struct {
	user     string
	password []byte
	picked   bool  // a method was chosen
	sent     bool  // the password was handed to the library for sending
	cause    error // why the login was given up
}

// next is the ssh.ClientConfig.AuthCallback: called when the target listed
// its methods, and again when the chosen one did not finish the login.
func (l *passwordLogin) next(c *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
	switch {
	case l.cause != nil:
		return nil, l.cause
	case l.sent && len(c.PartialSuccessMethods) > 0:
		return nil, fmt.Errorf("%w: the target wants a second factor", ErrPassword)
	case l.sent:
		return nil, ErrPassword
	case l.picked:
		return nil, errors.New("the target refused the login without asking for the password")
	}
	l.picked = true
	switch {
	case slices.Contains(c.AllowedMethods, "password"):
		return ssh.PasswordCallback(func() (string, error) {
			l.sent = true
			return string(l.password), nil
		}), nil
	case slices.Contains(c.AllowedMethods, "keyboard-interactive"):
		return ssh.KeyboardInteractive(l.answer), nil
	}
	return nil, fmt.Errorf("the target offers no password login (it offers %s)", clip(strings.Join(c.AllowedMethods, ", ")))
}

// answer replies to one round of keyboard-interactive prompts.
func (l *passwordLogin) answer(_, _ string, prompts []string, echo []bool) ([]string, error) {
	if len(prompts) == 0 { // a message without a question (PAM)
		return nil, nil
	}
	one := len(prompts) == 1 && !echo[0] && asksPassword(prompts[0], l.user)
	switch {
	case one && !l.sent:
		l.sent = true
		return []string{string(l.password)}, nil
	case one: // asked again: the first answer was wrong
		l.cause = ErrPassword
	default:
		l.cause = fmt.Errorf("%w: %s", errPrompt, clip(strings.Join(prompts, " | ")))
	}
	return nil, l.cause
}

var (
	rePasswordPrompt = regexp.MustCompile(`(?i)password`)
	// prompts that contain "password" but want something else
	reOtherPrompt = regexp.MustCompile(`(?i)\b(new|old|current|retype|re-?enter|repeat|confirm|again|expired|one[- ]?time|otp|token|code|verification)\b`)
)

// asksPassword reports whether a prompt asks for the account's password. The
// user name, which many prompts repeat, does not count.
func asksPassword(prompt, user string) bool {
	return rePasswordPrompt.MatchString(prompt) && !reOtherPrompt.MatchString(strings.ReplaceAll(prompt, user, ""))
}

// clip quotes text of the target for an error.
func clip(s string) string {
	if len(s) > 120 {
		s = s[:120] + "…"
	}
	return fmt.Sprintf("%q", s)
}
