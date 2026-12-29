package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// The record of a write holds all of it, however long; the copy in memory
// and for observers does not.
func TestWholeWriteInFile(t *testing.T) {
	l, err := Open(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var seen []Event
	l.Observe(func(e Event) { seen = append(seen, e) })
	body, out := strings.Repeat("<b>\n", 256<<10), strings.Repeat("o", 256<<10)
	l.Record(Event{Type: TypeRWRequest, Request: "r1", Message: "why", Steps: []Step{{HTTP: &HTTP{Method: "PUT", Path: "/x", Headers: map[string]string{"If-None-Match": "*"}, Body: body}}}})
	l.Record(Event{Type: TypeRWResult, Request: "r1", Step: 1, Output: out})
	l.Record(Event{Type: TypeRO, Output: out})

	var got []Event
	if err := l.HistoryOf(`"type":"rw_`, func(e Event) bool { got = append(got, e); return true }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Output != out || got[0].Truncated || got[1].Truncated || got[1].Steps[0].HTTP.Body != body ||
		got[1].Steps[0].HTTP.Headers["If-None-Match"] != "*" {
		t.Fatalf("%d records, not whole", len(got))
	}
	for _, evs := range [][]Event{l.Recent(10), seen} {
		for _, e := range evs {
			if e.Steps != nil || len(e.Output) > MaxOutput {
				t.Errorf("%s kept whole in memory", e.Type)
			}
		}
	}
}

// By default a remote sink gets no content, only that it was left out and the
// hash of the local record; with Content it does, up to MaxRecord.
func TestForwardContent(t *testing.T) {
	e := Event{Type: TypeRWRequest, Request: "r1", Message: "why", Command: "PUT /x", Steps: []Step{{HTTP: &HTTP{Method: "PUT", Path: "/x", Body: "BODY"}}}}
	res := Event{Type: TypeRWResult, Request: "r1", Status: 201, Output: "OUTPUT"}
	big := e
	big.Steps = []Step{{HTTP: &HTTP{Method: "PUT", Path: "/x", Body: strings.Repeat("b", 2*MaxRecord)}}}
	msg := func(content bool, e Event) (Event, string, string) {
		f, err := NewForwarder(ForwardOptions{URL: "syslog+tcp://192.0.2.1:514", Content: content})
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close(1)
		line, _, _ := marshal(e)
		m := string(f.Format(e, line))
		m = m[strings.Index(m, " - {")+3:]
		var got Event
		if err := json.Unmarshal([]byte(m), &got); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(line)
		return got, m, hex.EncodeToString(sum[:])
	}
	for _, ev := range []Event{e, res, big} {
		got, m, sum := msg(false, ev)
		if strings.Contains(m, "BODY") || strings.Contains(m, "OUTPUT") || strings.Contains(m, "bbb") || !got.ContentOmitted || got.RecordSHA256 != sum ||
			got.Message != ev.Message || got.Command != ev.Command || got.Status != ev.Status {
			t.Errorf("without content: %.300s", m)
		}
	}
	if got, m, _ := msg(false, Event{Type: TypeLock}); got.ContentOmitted || got.RecordSHA256 != "" {
		t.Errorf("a record without content: %s", m)
	}
	if got, _, _ := msg(true, e); got.ContentOmitted || got.Steps[0].HTTP.Body != "BODY" {
		t.Error("with content: body missing")
	}
	if got, m, sum := msg(true, big); len(m) > MaxRecord || !got.Truncated || got.RecordSHA256 != sum || big.Steps[0].HTTP.Body[2*MaxRecord-1] != 'b' {
		t.Errorf("with content, too long: %d bytes", len(m))
	}
}
