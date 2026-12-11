package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecordRotateRecent(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	day1 := time.Date(2026, 11, 18, 23, 59, 0, 0, time.UTC)
	l.Record(Event{Time: day1, Type: TypeRO, Principal: "p", Command: "cat a"})
	l.Record(Event{Time: day1, Type: TypeDenied, Principal: "p", Command: "rm a"})
	l.Record(Event{Time: day1.Add(2 * time.Minute), Type: TypeRO, Principal: "p", Output: strings.Repeat("x", MaxOutput+10)})
	l.Record(Event{Time: day1.Add(3 * time.Minute), Type: TypeLock, Principal: "p"})

	lines := func(name string) []Event {
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		var out []Event
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 64<<10)
		for sc.Scan() {
			var e Event
			if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
				t.Fatal(err)
			}
			out = append(out, e)
		}
		return out
	}
	if got := lines("audit-2026-11-18.jsonl"); len(got) != 2 || got[1].Command != "rm a" {
		t.Fatalf("day 1: %+v", got)
	}
	day2 := lines("audit-2026-11-19.jsonl")
	if len(day2) != 2 || len(day2[0].Output) != MaxOutput || !day2[0].Truncated {
		t.Fatalf("day 2: %d events", len(day2))
	}

	recent := l.Recent(10)
	if len(recent) != 3 || recent[0].Type != TypeLock {
		t.Fatalf("recent: %+v", recent)
	}
	if info, _ := os.Stat(filepath.Join(dir, "audit-2026-11-19.jsonl")); info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("audit file too permissive: %v", info.Mode())
	}
}

func TestSubscribe(t *testing.T) {
	l, _ := Open(t.TempDir(), 0)
	defer l.Close()
	ch, stop := l.Subscribe()
	l.Record(Event{Type: TypeActivate, Principal: "p"})
	select {
	case e := <-ch:
		if e.Type != TypeActivate || e.Time.IsZero() {
			t.Fatalf("got %+v", e)
		}
	case <-time.After(time.Second):
		t.Fatal("no event")
	}
	stop()
	l.Record(Event{Type: TypeLock})
	select {
	case e := <-ch:
		t.Fatalf("event after stop: %+v", e)
	default:
	}
}

// A record is never larger than MaxRecord serialized, whatever its fields
// hold (also when every byte needs a JSON escape); a cut record says so.
func TestRecordHardCap(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, fill := range []string{"a", "\x01", "ü", "<"} {
		big := strings.Repeat(fill, 1<<20)
		l.Record(Event{Type: TypeDenied, Principal: big, PrincipalName: big, Session: big, Source: big, Request: big,
			Target: big, Command: big, Method: big, Path: big, Code: big, Message: big, Output: big})
	}
	l.Record(Event{Type: TypeRO, Command: "small"})
	b, err := os.ReadFile(filepath.Join(dir, "audit-"+time.Now().Format("2006-01-02")+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 5 {
		t.Fatalf("%d lines", len(lines))
	}
	for i, line := range lines {
		if len(line) > MaxRecord {
			t.Errorf("line %d: %d bytes", i, len(line))
		}
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		if i < 4 && (!e.Truncated || e.Type != TypeDenied) {
			t.Errorf("line %d not flagged as truncated", i)
		}
		if i == 4 && (e.Truncated || e.Command != "small") {
			t.Errorf("small record changed: %+v", e)
		}
	}
}

// Observe: every record as written (time set, cut), outside the lock (an
// observer may write itself), nothing lost; stop ends the calls.
func TestObserve(t *testing.T) {
	l, _ := Open(t.TempDir(), 0)
	defer l.Close()
	var got []Event
	stop := l.Observe(func(e Event) {
		_ = l.Recent(1) // not under the log's lock
		got = append(got, e)
	})
	for i := 0; i < 1000; i++ {
		l.Record(Event{Type: TypeRO, Principal: "p"})
	}
	l.Record(Event{Type: TypeError, Message: strings.Repeat("x", 2*MaxRecord)})
	if len(got) != 1001 || got[0].Time.IsZero() || !got[1000].Truncated || len(got[1000].Message) >= 2*MaxRecord {
		t.Fatalf("%d events", len(got))
	}
	stop()
	l.Record(Event{Type: TypeLock})
	if len(got) != 1001 {
		t.Error("called after stop")
	}
}

// History reads every daily file of the directory – the service's and the
// CLI's – newest first, merged by time within a day, survives a restart (a
// new Log on the same directory), skips undecodable lines and stops when
// asked.
func TestHistoryFromFiles(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	d1 := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	d2 := d1.Add(24 * time.Hour)
	l.Record(Event{Time: d1, Type: TypeRO, Command: "a"})
	l.Record(Event{Time: d1.Add(2 * time.Minute), Type: TypeRO, Command: "c"})
	l.Record(Event{Time: d2, Type: TypeRO, Command: "d"})
	l.Close()
	cli, err := OpenNamed(dir, "audit-cli")
	if err != nil {
		t.Fatal(err)
	}
	cli.Record(Event{Time: d1.Add(time.Minute), Type: TypeAssignment, Command: "b"})
	cli.Close()
	f, _ := os.OpenFile(filepath.Join(dir, "audit-2026-11-19.jsonl"), os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString(`{"time":"2026-11-19T11:00:00Z","type":"ro","comm`) // a record being written
	f.Close()
	os.WriteFile(filepath.Join(dir, "notes.jsonl"), []byte(`{"type":"ro","command":"x"}`+"\n"), 0o600)

	again, err := Open(dir, 1) // after a restart: nothing in memory
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	var got []string
	if err := again.History(func(e Event) bool { got = append(got, e.Command); return true }); err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, "") != "dcba" {
		t.Fatalf("history order %q, want dcba", strings.Join(got, ""))
	}
	got = nil
	again.History(func(e Event) bool { got = append(got, e.Command); return len(got) < 2 })
	if strings.Join(got, "") != "dc" {
		t.Fatalf("stopped history %q", strings.Join(got, ""))
	}
}
