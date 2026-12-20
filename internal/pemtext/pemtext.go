// Package pemtext rebuilds PEM text whose line breaks were lost.
//
// A vault's password field is often single-line (Passbolt's web UI, for one):
// a pasted key or certificate arrives with its line breaks removed or turned
// into spaces, and encoding/pem then finds no block at all.
package pemtext

import (
	"bytes"
	"regexp"
)

// lineWidth is the base64 line length of the rebuilt blocks (RFC 7468).
const lineWidth = 64

var block = regexp.MustCompile(`-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END ([A-Z0-9 ]+)-----`)

// Rewrap rebuilds every PEM block of data – header, base64 body without white
// space re-wrapped at 64 characters, footer – in the order they appear; text
// between the blocks is dropped. ok is false (and out nil) when data holds no
// block, a block's BEGIN and END types differ, or a body is empty. A block
// with headers (legacy "Proc-Type: 4,ENCRYPTED") is not restored and stays
// unparsable. The caller owns out and clears it after use; data is not
// modified.
func Rewrap(data []byte) (out []byte, ok bool) {
	ms := block.FindAllSubmatchIndex(data, -1)
	if len(ms) == 0 {
		return nil, false
	}
	// Sized up front so that the slice never grows: growing would leave a
	// copy of the key material behind in the old array.
	b := make([]byte, 0, 2*len(data)+64)
	for _, m := range ms {
		typ, body, end := data[m[2]:m[3]], data[m[4]:m[5]], data[m[6]:m[7]]
		if !bytes.Equal(typ, end) {
			clear(b)
			return nil, false
		}
		b = append(b, "-----BEGIN "...)
		b = append(b, typ...)
		b = append(b, "-----\n"...)
		col := 0
		for _, c := range body {
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f' {
				continue
			}
			if col == lineWidth {
				b = append(b, '\n')
				col = 0
			}
			b = append(b, c)
			col++
		}
		if col == 0 {
			clear(b)
			return nil, false
		}
		b = append(b, "\n-----END "...)
		b = append(b, typ...)
		b = append(b, "-----\n"...)
	}
	return b, true
}
