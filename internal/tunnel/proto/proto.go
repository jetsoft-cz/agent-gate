package proto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// The protocol, version 1 (0006 §7, "As built: runners").
//
// Transport: WebSockets over the gate's public HTTPS endpoint, subprotocol
// Subprotocol, no cookies. Two kinds of connection, both opened by the
// runner:
//
//   - control (ControlPath): a runner keeps N of them (its "connections",
//     1–16). They carry only the JSON messages below, as text frames of at
//     most MaxControlMessage bytes; keep-alive pings every KeepAlive in both
//     directions.
//   - stream (StreamPath): one per TCP connection the gate asked for (an
//     open). After the handshake it carries the raw bytes of that one TCP
//     connection both ways as binary frames of at most MaxFrame bytes, and is
//     closed with it.
//
// Handshake, the same for both kinds (each line one message):
//
//	gate   → runner  challenge {v, nonce: 32 random bytes (gate nonce)}
//	runner → gate    hello     {v, purpose, key, instance, nonce: 32 random bytes (runner nonce),
//	                            gate_url, open_id (stream only), info (control only),
//	                            sig = Sign(runner key, HelloSigned(…))}
//	gate   → runner  welcome   {runner_id, name, ready} (control) – or a close with a Close* code
//	gate   → runner  proof     {sig = Sign(gate identity key, ProofSigned(…))}
//
// The runner's signature covers both nonces, the purpose, the open id and
// the gate URL it connected to: it cannot be replayed on another connection,
// for another purpose or to another gate. The gate's proof covers the same
// nonces, the runner's key and id, the purpose and the open id: it shows that
// the party on this very connection holds the gate's identity key, which
// exists only inside the gate's open secret store (0006 §7.2, decision 2).
// On a control connection the proof may come later than the welcome (the
// runner is waitingForGate until it does); on a stream it comes at once or
// the stream is refused. The runner opens nothing, and pipes nothing, on a
// connection without a verified proof.
//
// Opens: the gate sends {t: "open", id, host, port, sig} on a proven control
// connection, sig = Sign(gate identity key, OpenSigned(…)) – bound to that
// control connection's nonces, so each dial is individually authorised by
// the identity key and cannot be replayed on another connection. The runner
// checks the signature, its local destination list (exact host:port), its
// stream limit, dials the destination and then a stream connection carrying
// the open id. A refusal goes back on the control connection as {t:
// "refused", id, reason}. The gate matches a stream to a waiting open by id
// (random, single use, expiring after OpenTimeout).

const (
	// Subprotocol is the WebSocket subprotocol of version 1.
	Subprotocol = "agent-gate.runner.v1"
	// Version is the protocol version carried in challenge and hello.
	Version = 1

	// PathPrefix is the prefix of the runner endpoints (not under /admin or
	// /mcp: no cookies, no Entra).
	PathPrefix  = "/runner/"
	ControlPath = PathPrefix + "control"
	StreamPath  = PathPrefix + "stream"

	// MaxControlMessage bounds one message of a control connection (and the
	// handshake of a stream).
	MaxControlMessage = 64 << 10
	// MaxFrame bounds one binary frame of a stream (read side); writers send
	// at most StreamChunk bytes per frame.
	MaxFrame    = 1 << 20
	StreamChunk = 32 << 10

	// KeepAlive is the WebSocket ping interval of control connections.
	KeepAlive = 30 * time.Second
	// PingTimeout bounds the answer to one ping.
	PingTimeout = 20 * time.Second
	// HandshakeTimeout bounds the handshake of a connection (both sides).
	HandshakeTimeout = 10 * time.Second
	// OpenTimeout bounds an open: from the gate's request to the stream's
	// arrival (or the caller's deadline, if earlier).
	OpenTimeout = 15 * time.Second
	// DialTimeout bounds the runner's dial of a destination.
	DialTimeout = 10 * time.Second

	// MaxConnections bounds a runner's control connections.
	MaxConnections = 16
	// MaxDestinations bounds a runner's destination list.
	MaxDestinations = 256
	// MaxInfo bounds the encoded description of a runner.
	MaxInfo   = 16 << 10
	nonceSize = 32
)

// NonceSize is the size of both nonces of the handshake.
const NonceSize = nonceSize

// Purposes of a connection.
const (
	PurposeControl = "control"
	PurposeStream  = "stream"
)

// Message types.
const (
	TChallenge = "challenge"
	THello     = "hello"
	TWelcome   = "welcome"
	TProof     = "proof"
	TGate      = "gate" // the gate's identity key became available / was dropped (display only)
	TOpen      = "open"
	TRefused   = "refused"
)

// Close codes of the gate (WebSocket application codes) and their meaning
// for the runner's state and retry policy (internal/runner).
const (
	CloseProtocol    = 4000 // malformed message or handshake: rejected
	ClosePending     = 4001 // unknown key, stored as pending: pendingApproval
	CloseInvalid     = 4002 // bad signature, wrong gate URL, unknown or used open id: rejected (invalid)
	CloseDisabled    = 4003 // the runner is disabled: disabled
	CloseRejected    = 4004 // dismissed, removed, or another refusal: rejected
	CloseReplaced    = 4005 // another connection set with the same key replaced this one
	CloseNoProof     = 4006 // stream: the gate cannot prove itself now (locked)
	CloseRateLimited = 4029 // too many attempts; reason "retry-after=<seconds>"
)

// Reasons of a refused open (runner → gate). The gate writes them to the
// audit record; the agent sees only "unavailable".
const (
	ReasonNotAllowed   = "not_allowed"   // not on the runner's destination list
	ReasonDialFailed   = "dial_failed"   // the destination refused or is unreachable
	ReasonTimeout      = "timeout"       // the destination did not answer in DialTimeout
	ReasonBusy         = "busy"          // the runner's stream limit is reached
	ReasonBadSignature = "bad_signature" // the open's signature does not verify
	ReasonNotProven    = "not_proven"    // the gate has not proven itself on this connection
	ReasonStream       = "stream_failed" // the stream connection to the gate failed
	ReasonStopping     = "stopping"      // the runner is stopping: it lets open connections finish, opens no new ones
)

// Info is what a runner says about itself on a control connection: for the
// person who approves it and the Runners page; it proves nothing.
type Info struct {
	Machine      string   `json:"machine,omitempty"`
	Version      string   `json:"version,omitempty"`
	Connections  int      `json:"connections,omitempty"`
	Destinations []string `json:"destinations,omitempty"`
}

// Digest is the SHA-256 of the canonical encoding of i (nil: of nothing).
func (i *Info) Digest() []byte {
	if i == nil {
		return nil
	}
	b, _ := json.Marshal(i)
	sum := sha256.Sum256(b)
	return sum[:]
}

// Check bounds an Info received from a runner.
func (i *Info) Check() error {
	if i == nil {
		return nil
	}
	b, _ := json.Marshal(i)
	switch {
	case len(b) > MaxInfo:
		return fmt.Errorf("the description is longer than %d bytes", MaxInfo)
	case len(i.Destinations) > MaxDestinations:
		return fmt.Errorf("more than %d destinations", MaxDestinations)
	case i.Connections < 0 || i.Connections > MaxConnections:
		return fmt.Errorf("connections must be 1-%d", MaxConnections)
	}
	for _, s := range append([]string{i.Machine, i.Version}, i.Destinations...) {
		if strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return errors.New("the description contains a non-printable character")
		}
	}
	return nil
}

// Msg is every message of the protocol; T says which fields are used.
// []byte fields are base64 in JSON.
type Msg struct {
	T string `json:"t"`
	V int    `json:"v,omitempty"`

	Nonce []byte `json:"nonce,omitempty"` // challenge: gate nonce; hello: runner nonce

	// hello
	Purpose  string `json:"purpose,omitempty"`
	Key      string `json:"key,omitempty"`      // FormatKey of the runner's key
	Instance string `json:"instance,omitempty"` // random per runner process: one connection set
	GateURL  string `json:"gate_url,omitempty"` // as the runner connected to it (NormalizeGateURL)
	OpenID   string `json:"open_id,omitempty"`
	Info     *Info  `json:"info,omitempty"`

	Sig []byte `json:"sig,omitempty"` // hello, proof, open

	// welcome
	RunnerID string `json:"runner_id,omitempty"`
	Name     string `json:"name,omitempty"`
	Ready    bool   `json:"ready,omitempty"` // welcome, gate: the gate can prove itself now

	// open, refused
	ID     string `json:"id,omitempty"`
	Host   string `json:"host,omitempty"`
	Port   int    `json:"port,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// transcript is label followed by each field, length-prefixed (uint32 big
// endian): unambiguous whatever the fields contain.
func transcript(label string, fields ...[]byte) []byte {
	b := []byte(label)
	b = append(b, 0)
	for _, f := range fields {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return b
}

// HelloSigned is what a runner signs in its hello.
func HelloSigned(purpose string, gateNonce, runnerNonce []byte, key ed25519.PublicKey, instance, openID, gateURL string, info *Info) []byte {
	return transcript("agent-gate runner hello v1", []byte(purpose), gateNonce, runnerNonce, key,
		[]byte(instance), []byte(openID), []byte(gateURL), info.Digest())
}

// ProofSigned is what the gate signs to prove itself on one connection.
func ProofSigned(purpose string, runnerKey ed25519.PublicKey, gateNonce, runnerNonce []byte, openID, gateURL string) []byte {
	return transcript("agent-gate gate proof v1", []byte(purpose), []byte(RunnerID(runnerKey)), runnerKey,
		gateNonce, runnerNonce, []byte(openID), []byte(gateURL))
}

// OpenSigned is what the gate signs for one open on a control connection
// (whose nonces bind it there).
func OpenSigned(runnerKey ed25519.PublicKey, gateNonce, runnerNonce []byte, openID, host string, port int) []byte {
	return transcript("agent-gate open v1", []byte(RunnerID(runnerKey)), gateNonce, runnerNonce,
		[]byte(openID), []byte(host), []byte(strconv.Itoa(port)))
}

// NormalizeGateURL reduces a gate URL to scheme://host[:port] with the host
// in lower case – what both sides compare (the runner's hello binds it).
func NormalizeGateURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%q is not a URL", raw)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", fmt.Errorf("%q: the scheme must be https", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return "", fmt.Errorf("%q: give only the gate's base URL (https://host[:port])", raw)
	}
	host := strings.ToLower(u.Hostname())
	if p := u.Port(); p != "" {
		host = net.JoinHostPort(host, p)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return u.Scheme + "://" + host, nil
}

// ParseDest reads a destination "host:port" (IPv6 in brackets).
func ParseDest(s string) (host string, port int, err error) {
	h, p, err := net.SplitHostPort(strings.TrimSpace(s))
	if err != nil {
		return "", 0, fmt.Errorf("%q is not host:port", s)
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return "", 0, fmt.Errorf("%q: the port must be 1-65535", s)
	}
	if h == "" || len(h) > 253 || strings.ContainsAny(h, "*?/ \t") || strings.ContainsFunc(h, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", 0, fmt.Errorf("%q: the host must be a literal name or address (no wildcards)", s)
	}
	return h, n, nil
}

// FormatDest is "host:port" (IPv6 in brackets).
func FormatDest(host string, port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }

// SameDest reports whether two destinations are the same: the hosts
// compared literally (ASCII case-insensitive, as DNS names are), the ports
// equal. No resolution, no wildcards.
func SameDest(h1 string, p1 int, h2 string, p2 int) bool {
	return p1 == p2 && strings.EqualFold(h1, h2)
}

// RetryAfterReason is the close reason of CloseRateLimited.
func RetryAfterReason(d time.Duration) string {
	return "retry-after=" + strconv.Itoa(int(d.Round(time.Second)/time.Second))
}

// ParseRetryAfter reads the close reason of CloseRateLimited (0 if absent).
func ParseRetryAfter(reason string) time.Duration {
	s, ok := strings.CutPrefix(reason, "retry-after=")
	if !ok {
		return 0
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0
	}
	return time.Duration(n) * time.Second
}
