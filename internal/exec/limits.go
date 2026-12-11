// Package exec holds what the SSH and HTTP executors share.
package exec

// DefaultMaxOutput is the output an executor keeps per stream (ssh) or body
// (http) when the caller sets no limit; more is cut and reported as truncated.
const DefaultMaxOutput = 256 << 10

// LimitedBuffer keeps at most Max bytes and remembers that more were written.
// Write never fails, so the remote side is not blocked by a full buffer.
type LimitedBuffer struct {
	Max       int
	buf       []byte
	Truncated bool
}

func (b *LimitedBuffer) Write(p []byte) (int, error) {
	room := b.Max - len(b.buf)
	if room < len(p) {
		b.Truncated = true
		if room > 0 {
			b.buf = append(b.buf, p[:room]...)
		}
		return len(p), nil
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *LimitedBuffer) Bytes() []byte  { return b.buf }
func (b *LimitedBuffer) String() string { return string(b.buf) }
