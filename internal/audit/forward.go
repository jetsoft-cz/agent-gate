package audit

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ── forwarding to a remote syslog sink ──────────────────────────────────────
//
// A compromised gate must not be able to rewrite its own history: every
// record written to the local file is additionally sent to a remote syslog
// receiver as it is written. The local file stays the primary record and is
// written first; forwarding never blocks or fails a gate operation.
//
//   - One record = one RFC 5424 message: facility authpriv (10), severity
//     warning for denied and warning records, err for error records, info
//     otherwise; APP-NAME "agent-gate", PROCID the process id, MSGID the record
//     type, no structured data, MSG the JSON record (already masked), without
//     a BOM. By default the content stays in the local file: the steps of a
//     write (headers, bodies, files) and every output are left out of the
//     message, which then says content_omitted and has the SHA-256 of the
//     local line (record_sha256), so that the local copy can be checked
//     against it. The reason, the summary of the steps and the result codes
//     are always sent. With ForwardOptions.Content the MSG is the local line,
//     cut to MaxRecord and flagged truncated (with record_sha256) if longer.
//   - TCP and TLS use octet-counting framing (RFC 6587 §3.4.1: "<length> <message>");
//     the receiver must support it and accept messages up to MaxRecord plus the
//     header (about 65 KiB). UDP sends one datagram per record, at most
//     MaxUDPMessage bytes: a longer record is re-serialized with its text fields
//     cut and flagged truncated (the same semantics as MaxRecord).
//   - A bounded queue (DefaultQueueRecords records, DefaultQueueBytes bytes)
//     drained by one goroutine; when it is full the oldest queued records are
//     dropped and counted. Reconnects back off from 1 s to 30 s.
//   - Delivery is at least once per record the forwarder saw fail, and best
//     effort otherwise: a record leaves the queue once it was written to the
//     connection; a record whose write failed is sent again on the next
//     connection (so the receiver may see it twice); a connection the receiver
//     closed is noticed before the next write, but syslog has no
//     acknowledgements, so records the kernel accepted shortly before a
//     connection broke can be lost without notice. Order is preserved.
//   - Loss is made visible: when records were dropped, or the sink has been
//     unreachable for more than DownWarnAfter, one local warning record
//     audit_forward_lost is written per incident (not per record), and one
//     audit_forward_recovered with the number lost when the queue has been
//     drained to the sink again. Both go to the sink as well.
//   - TLS: the server certificate is always verified (system roots or the
//     configured CA bundle), TLS 1.2 or newer; there is no way to switch
//     verification off.
//
// It protects the history up to the moment of a compromise: an attacker who
// controls the gate can stop forwarding or send false records from then on,
// but cannot recall what was already sent.

// Forwarding defaults.
const (
	DefaultQueueRecords = 10000
	DefaultQueueBytes   = 16 << 20
	MaxUDPMessage       = 2048 // RFC 5426: senders SHOULD NOT exceed 2048 octets without knowing the receiver
	DownWarnAfter       = time.Minute
	FlushTimeout        = 3 * time.Second

	dialTimeout  = 10 * time.Second
	writeTimeout = 30 * time.Second
	backoffMin   = time.Second
	backoffMax   = 30 * time.Second

	facilityAuthpriv = 10
	sevErr           = 3
	sevWarning       = 4
	sevInfo          = 6
)

// Warning codes the forwarder writes to the local log.
const (
	CodeForwardLost      = "audit_forward_lost"
	CodeForwardRecovered = "audit_forward_recovered"
)

// Forward schemes.
const (
	SchemeTLS = "syslog+tls"
	SchemeTCP = "syslog+tcp"
	SchemeUDP = "syslog+udp"
)

// ParseForward checks a forward URL – syslog+tls://host:port,
// syslog+tcp://host:port or syslog+udp://host:port, nothing else – and
// returns its scheme and host:port.
func ParseForward(raw string) (scheme, addr string, err error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", errors.New("not a URL")
	}
	switch u.Scheme {
	case SchemeTLS, SchemeTCP, SchemeUDP:
	default:
		return "", "", fmt.Errorf("scheme must be %s, %s or %s", SchemeTLS, SchemeTCP, SchemeUDP)
	}
	switch {
	case u.User != nil:
		return "", "", errors.New("must not contain user info")
	case u.Opaque != "" || u.Hostname() == "":
		return "", "", errors.New("needs host:port")
	case (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#"):
		return "", "", errors.New("must be scheme://host:port without a path, query or fragment")
	}
	p := u.Port()
	if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
		return "", "", errors.New("needs a port between 1 and 65535 (e.g. 6514 for syslog over TLS)")
	}
	return u.Scheme, net.JoinHostPort(u.Hostname(), p), nil
}

// ForwardOptions configures a Forwarder.
type ForwardOptions struct {
	URL    string // syslog+tls|tcp|udp://host:port
	CAFile string // PEM CA bundle for syslog+tls (empty: system roots)
	// Content also sends the steps of writes and outputs (default: only that
	// they were left out, see above).
	Content bool

	// Report writes a local audit record about the forwarder itself
	// (audit_forward_lost / _recovered); normally Log.Record. It is called
	// from the forwarder's goroutine, never from Enqueue.
	Report func(Event)

	QueueRecords int // 0: DefaultQueueRecords
	QueueBytes   int // 0: DefaultQueueBytes
	Hostname     string

	// for tests
	rootCAs   *x509.CertPool
	now       func() time.Time
	downAfter time.Duration
	backoff   [2]time.Duration
	dial      func(ctx context.Context, network, addr string) (net.Conn, error)
}

// ForwardState is the forwarder's state for the admin page.
type ForwardState struct {
	URL       string
	Connected bool
	DownSince *time.Time // set while the sink is unreachable
	LastError string
	Queued    int
	Dropped   uint64 // dropped from a full queue since the start
	Sent      uint64
}

// Forwarder sends audit records to a remote syslog receiver (see above).
type Forwarder struct {
	opt      ForwardOptions
	scheme   string
	addr     string
	tls      *tls.Config
	host     string
	pid      string
	report   func(Event)
	maxRec   int
	maxBytes int

	mu         sync.Mutex
	queue      [][]byte // formatted messages (without framing), oldest first
	head       int      // index of the oldest in queue (ring via slicing)
	bytes      int
	dropped    uint64 // total
	sent       uint64
	connected  bool
	downSince  time.Time
	lastErr    string
	incident   bool   // a lost incident is open (warning written)
	incDropped uint64 // dropped since the incident (or the last recovery) began
	closing    bool

	wake    chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc
	flushBy time.Time // set by Close
	done    chan struct{}
}

// NewForwarder validates the options, loads the CA bundle and starts the
// sender goroutine. It does not connect yet (the first record does).
func NewForwarder(opt ForwardOptions) (*Forwarder, error) {
	scheme, addr, err := ParseForward(opt.URL)
	if err != nil {
		return nil, fmt.Errorf("audit forward %q: %w", opt.URL, err)
	}
	f := &Forwarder{opt: opt, scheme: scheme, addr: addr, report: opt.Report, maxRec: opt.QueueRecords, maxBytes: opt.QueueBytes,
		wake: make(chan struct{}, 1), done: make(chan struct{})}
	if f.maxRec <= 0 {
		f.maxRec = DefaultQueueRecords
	}
	if f.maxBytes <= 0 {
		f.maxBytes = DefaultQueueBytes
	}
	if f.report == nil {
		f.report = func(Event) {}
	}
	if f.opt.now == nil {
		f.opt.now = time.Now
	}
	if f.opt.downAfter == 0 {
		f.opt.downAfter = DownWarnAfter
	}
	if f.opt.backoff == [2]time.Duration{} {
		f.opt.backoff = [2]time.Duration{backoffMin, backoffMax}
	}
	if f.opt.dial == nil {
		d := &net.Dialer{Timeout: dialTimeout}
		f.opt.dial = d.DialContext
	}
	if opt.CAFile != "" && scheme != SchemeTLS {
		return nil, fmt.Errorf("audit forward: forward_ca is only for %s", SchemeTLS)
	}
	if scheme == SchemeTLS {
		host, _, _ := net.SplitHostPort(addr)
		roots := opt.rootCAs
		if opt.CAFile != "" {
			pem, err := os.ReadFile(opt.CAFile)
			if err != nil {
				return nil, fmt.Errorf("audit forward: forward_ca: %w", err)
			}
			roots = x509.NewCertPool()
			if !roots.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("audit forward: forward_ca %s contains no PEM certificate", opt.CAFile)
			}
		}
		// RootCAs nil = the system roots; verification is never skipped.
		f.tls = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: roots}
	}
	f.host = sanitizeHeader(opt.Hostname, 255)
	if f.host == "-" {
		if h, err := os.Hostname(); err == nil {
			f.host = sanitizeHeader(h, 255)
		}
	}
	f.pid = strconv.Itoa(os.Getpid())
	f.ctx, f.cancel = context.WithCancel(context.Background())
	go f.run()
	return f, nil
}

// sanitizeHeader makes s a valid RFC 5424 header field: printable US-ASCII
// without spaces, at most max bytes, "-" if empty.
func sanitizeHeader(s string, max int) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < max; i++ {
		if c := s[i]; c > 32 && c < 127 {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

// severity maps a record type to a syslog severity.
func severity(typ string) int {
	switch typ {
	case TypeError:
		return sevErr
	case TypeDenied, TypeWarning:
		return sevWarning
	}
	return sevInfo
}

// Format returns the RFC 5424 message of a record (without framing): line is
// the record's JSON line as written to the local file.
func (f *Forwarder) Format(e Event, line []byte) []byte {
	if !f.opt.Content {
		if o := e.withoutContent(line); o.ContentOmitted {
			if short, _, err := marshalWithin(o, MaxRecord); err == nil {
				e, line = o, short
			}
		}
	}
	if len(line) > MaxRecord {
		sum := sha256.Sum256(line)
		e.RecordSHA256 = hex.EncodeToString(sum[:])
		if short, _, err := marshalWithin(e, MaxRecord); err == nil {
			line = short
		}
	}
	hdr := fmt.Sprintf("<%d>1 %s %s agent-gate %s %s - ", facilityAuthpriv*8+severity(e.Type),
		e.Time.UTC().Format("2006-01-02T15:04:05.000000Z"), f.host, f.pid, sanitizeHeader(e.Type, 32))
	if f.scheme == SchemeUDP && len(hdr)+len(line) > MaxUDPMessage {
		if cut, _, err := marshalWithin(e, MaxUDPMessage-len(hdr)); err == nil {
			line = cut
		}
	}
	return append([]byte(hdr), line...)
}

// Enqueue queues one record for sending; it never blocks on the network. If
// the queue is full, the oldest queued records are dropped and counted.
// After Close it does nothing.
func (f *Forwarder) Enqueue(e Event, line []byte) {
	msg := f.Format(e, line)
	f.mu.Lock()
	if f.closing {
		f.mu.Unlock()
		return
	}
	f.queue = append(f.queue, msg)
	f.bytes += len(msg)
	for (len(f.queue)-f.head > f.maxRec || f.bytes > f.maxBytes) && len(f.queue)-f.head > 1 {
		f.bytes -= len(f.queue[f.head])
		f.queue[f.head] = nil
		f.head++
		f.dropped++
		f.incDropped++
	}
	f.compact()
	f.mu.Unlock()
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

// compact drops the consumed prefix of the queue's backing array once it is
// large; f.mu is held.
func (f *Forwarder) compact() {
	if f.head > 1024 && f.head*2 > len(f.queue) {
		f.queue = append([][]byte(nil), f.queue[f.head:]...)
		f.head = 0
	}
}

// State returns the current state (for the admin page).
func (f *Forwarder) State() ForwardState {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := ForwardState{URL: f.opt.URL, Connected: f.connected, LastError: f.lastErr,
		Queued: len(f.queue) - f.head, Dropped: f.dropped, Sent: f.sent}
	if !f.downSince.IsZero() {
		t := f.downSince
		st.DownSince = &t
	}
	return st
}

// Close sends what is queued within timeout (FlushTimeout if 0), then stops
// the goroutine and closes the connection. Records enqueued after Close are
// ignored. It waits for the goroutine to end.
func (f *Forwarder) Close(timeout time.Duration) {
	if timeout <= 0 {
		timeout = FlushTimeout
	}
	f.mu.Lock()
	if f.closing {
		f.mu.Unlock()
		<-f.done
		return
	}
	f.closing = true
	f.flushBy = time.Now().Add(timeout)
	f.mu.Unlock()
	select {
	case f.wake <- struct{}{}:
	default:
	}
	t := time.AfterFunc(timeout, f.cancel)
	<-f.done
	t.Stop()
	f.cancel()
}

// conn is one connection to the sink with a reader that notices when the
// receiver closes it (a syslog receiver never sends anything).
type conn struct {
	net.Conn
	dead chan struct{}
	stop func() bool
}

func (c *conn) Close() error {
	c.stop()
	return c.Conn.Close()
}

func (f *Forwarder) connect() (*conn, error) {
	network := "tcp"
	if f.scheme == SchemeUDP {
		network = "udp"
	}
	ctx, cancel := context.WithTimeout(f.ctx, dialTimeout)
	defer cancel()
	nc, err := f.opt.dial(ctx, network, f.addr)
	if err != nil {
		return nil, err
	}
	if f.tls != nil {
		tc := tls.Client(nc, f.tls)
		if err := tc.HandshakeContext(ctx); err != nil {
			nc.Close()
			return nil, err
		}
		nc = tc
	}
	c := &conn{Conn: nc, dead: make(chan struct{})}
	// Close (and the flush deadline) interrupts a write blocked on a slow
	// receiver by closing the connection.
	c.stop = context.AfterFunc(f.ctx, func() { nc.Close() })
	if f.scheme != SchemeUDP {
		go func() {
			buf := make([]byte, 512)
			for {
				if _, err := c.Read(buf); err != nil {
					close(c.dead)
					return
				}
			}
		}()
	}
	return c, nil
}

func (c *conn) closed() bool {
	select {
	case <-c.dead:
		return true
	default:
		return false
	}
}

// run is the sender goroutine.
func (f *Forwarder) run() {
	defer close(f.done)
	var (
		c     *conn
		delay = f.opt.backoff[0]
	)
	drop := func(err error) {
		if c != nil {
			c.Close()
			c = nil
		}
		f.mu.Lock()
		f.connected = false
		if f.downSince.IsZero() {
			f.downSince = f.opt.now()
		}
		if err != nil {
			f.lastErr = err.Error()
		}
		f.mu.Unlock()
	}
	defer func() {
		if c != nil {
			c.Close()
		}
		f.mu.Lock()
		f.connected = false
		f.mu.Unlock()
	}()
	for {
		f.checkIncident()
		f.mu.Lock()
		empty, closing, flushBy := len(f.queue) == f.head, f.closing, f.flushBy
		f.mu.Unlock()
		if empty {
			if closing {
				return
			}
			select {
			case <-f.wake:
			case <-f.ctx.Done():
				return
			case <-time.After(f.opt.downAfter / 2): // re-check incidents while idle
			}
			continue
		}
		if closing && time.Now().After(flushBy) {
			return
		}
		if c != nil && c.closed() {
			drop(errors.New("the receiver closed the connection"))
		}
		if c == nil {
			nc, err := f.connect()
			if err != nil {
				drop(err)
				f.checkIncident()
				select {
				case <-time.After(delay):
				case <-f.ctx.Done():
					return
				}
				delay = min(delay*2, f.opt.backoff[1])
				continue
			}
			c, delay = nc, f.opt.backoff[0]
			f.mu.Lock()
			f.connected, f.downSince, f.lastErr = true, time.Time{}, ""
			f.mu.Unlock()
		}
		f.mu.Lock()
		msg := f.queue[f.head]
		f.mu.Unlock()
		frame := msg
		if f.scheme != SchemeUDP {
			frame = append([]byte(strconv.Itoa(len(msg))+" "), msg...)
		}
		c.SetWriteDeadline(time.Now().Add(writeTimeout))
		if _, err := c.Write(frame); err != nil {
			// the record stays queued and is sent again on the next
			// connection (at least once)
			drop(err)
			continue
		}
		f.mu.Lock()
		// the record may have been dropped from a full queue meanwhile:
		// pop only if it is still the oldest
		if f.head < len(f.queue) && len(f.queue[f.head]) == len(msg) && &f.queue[f.head][0] == &msg[0] {
			f.bytes -= len(msg)
			f.queue[f.head] = nil
			f.head++
			f.compact()
		}
		f.sent++
		f.mu.Unlock()
	}
}

// checkIncident writes the lost / recovered warning records. An incident
// starts when records were dropped or the sink has been unreachable for
// longer than downAfter; it ends when the queue has been drained to a
// connected sink. Called from the sender goroutine only, without f.mu.
func (f *Forwarder) checkIncident() {
	f.mu.Lock()
	now := f.opt.now()
	var ev *Event
	switch {
	case !f.incident && (f.incDropped > 0 || (!f.downSince.IsZero() && now.Sub(f.downSince) > f.opt.downAfter)):
		f.incident = true
		msg := fmt.Sprintf("audit records are not reaching %s", f.opt.URL)
		if !f.downSince.IsZero() {
			msg += fmt.Sprintf("; unreachable since %s", f.downSince.UTC().Format(time.RFC3339))
			if f.lastErr != "" {
				msg += " (" + f.lastErr + ")"
			}
		}
		msg += fmt.Sprintf("; %d dropped from the full queue so far, %d queued – the local file has all of them", f.incDropped, len(f.queue)-f.head)
		ev = &Event{Type: TypeWarning, Code: CodeForwardLost, Message: msg}
	case f.incident && f.connected && len(f.queue) == f.head:
		f.incident = false
		ev = &Event{Type: TypeWarning, Code: CodeForwardRecovered,
			Message: fmt.Sprintf("audit records reach %s again; %d were dropped from the full queue during the incident (they are in the local file only)", f.opt.URL, f.incDropped)}
		f.incDropped = 0
	case !f.incident && f.connected && len(f.queue) == f.head:
		f.incDropped = 0
	}
	f.mu.Unlock()
	if ev != nil {
		f.report(*ev)
	}
}
