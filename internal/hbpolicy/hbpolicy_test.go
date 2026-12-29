package hbpolicy

import (
	"strings"
	"testing"
	"time"
)

func mustParse(t *testing.T, spec string) *Window {
	t.Helper()
	w, err := ParseWindow(spec)
	if err != nil {
		t.Fatalf("ParseWindow(%q): %v", spec, err)
	}
	if w == nil {
		t.Fatalf("ParseWindow(%q) = nil", spec)
	}
	return w
}

func TestParseWindowValid(t *testing.T) {
	if w, err := ParseWindow("   "); err != nil || w != nil {
		t.Fatalf("empty spec = (%v, %v), want (nil, nil)", w, err)
	}
	shanghai, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatalf("load Asia/Shanghai: %v", err)
	}
	w := mustParse(t, "  Mon-Fri   09:00-19:00   Asia/Shanghai ")
	if w.String() != "Mon-Fri 09:00-19:00 Asia/Shanghai" {
		t.Fatalf("normalized spec = %q", w.String())
	}
	if w.loc.String() != shanghai.String() {
		t.Fatalf("loc = %v, want Asia/Shanghai", w.loc)
	}
	// Monday 2026-01-05 10:00 Shanghai == 02:00 UTC.
	mon10 := time.Date(2026, 1, 5, 10, 0, 0, 0, shanghai)
	if !w.Active(mon10) {
		t.Fatal("Monday 10:00 Shanghai should be active")
	}
	if w.Active(mon10.UTC().Add(-2 * time.Hour)) { // 08:00 Shanghai
		t.Fatal("Monday 08:00 Shanghai should be inactive")
	}
	if w.Active(time.Date(2026, 1, 10, 10, 0, 0, 0, shanghai)) { // Saturday
		t.Fatal("Saturday should be inactive")
	}

	all := mustParse(t, "* 00:00-24:00 UTC")
	for _, ts := range []time.Time{
		time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 1, 10, 23, 59, 59, 0, time.UTC),
	} {
		if !all.Active(ts) {
			t.Fatalf("all-day window should be active at %v", ts)
		}
	}

	// Timezone defaults to UTC; single weekday and comma lists work.
	utc := mustParse(t, "mon,wed 13:00-14:00")
	if !utc.Active(time.Date(2026, 1, 7, 13, 30, 0, 0, time.UTC)) {
		t.Fatal("Wednesday 13:30 UTC should be active")
	}
	if utc.Active(time.Date(2026, 1, 6, 13, 30, 0, 0, time.UTC)) {
		t.Fatal("Tuesday should be inactive")
	}

	split := mustParse(t, "Sat 09:00-12:00,13:00-17:00 UTC")
	if split.Active(time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)) {
		t.Fatal("12:00 should be inactive (range end is exclusive)")
	}
	if split.Active(time.Date(2026, 1, 10, 12, 59, 59, 0, time.UTC)) {
		t.Fatal("12:59:59 should be inactive")
	}
	if !split.Active(time.Date(2026, 1, 10, 13, 0, 0, 0, time.UTC)) {
		t.Fatal("13:00 should be active")
	}
}

func TestParseWindowRejects(t *testing.T) {
	long := "Mon-Fri " + strings.Repeat("0", 130) + "-19:00 UTC"
	cases := []string{
		"Mon",
		"Mon 09:00",
		"Funday 09:00-10:00",
		"Fri-Mon 09:00-10:00",
		"*,Mon 09:00-10:00",
		"Mon, 09:00-10:00",
		"Mon 19:00-09:00",
		"Mon 10:00-10:00",
		"Mon 24:00-24:30",
		"Mon 09:60-10:00",
		"Mon 9-10",
		"Mon 09:00-10:00,10:00-11:00, UTC",
		"Mon 09:00-10:00 Mars/Olympus",
		"Mon 09:00-10:00 UTC extra",
		long,
	}
	for _, spec := range cases {
		if w, err := ParseWindow(spec); err == nil || w != nil {
			t.Errorf("ParseWindow(%q) = (%v, %v), want error", spec, w, err)
		}
	}
}

func TestNextStartAndGap(t *testing.T) {
	w := mustParse(t, "Mon-Fri 09:00-19:00 UTC")
	at := func(day, hour, min, sec int) time.Time {
		return time.Date(2026, 1, day, hour, min, sec, 0, time.UTC)
	}

	// Inside the window: no gap, NextStart is now.
	inside := at(5, 10, 0, 0)
	if gap := w.OffWindowGap(inside); gap != 0 {
		t.Fatalf("gap inside window = %v", gap)
	}
	if ns := w.NextStart(inside); !ns.Equal(inside) {
		t.Fatalf("NextStart inside window = %v, want now", ns)
	}
	// Before the Monday window: gap until Monday 09:00.
	early := at(5, 8, 59, 59)
	if gap := w.OffWindowGap(early); gap != 1*time.Second {
		t.Fatalf("early gap = %v, want 1s", gap)
	}
	if ns := w.NextStart(early); !ns.Equal(at(5, 9, 0, 0)) {
		t.Fatalf("early NextStart = %v", ns)
	}
	// Monday 19:00:00 is past the end (exclusive): next start Tuesday 09:00.
	after := at(5, 19, 0, 0)
	if ns := w.NextStart(after); !ns.Equal(at(6, 9, 0, 0)) {
		t.Fatalf("after-hours NextStart = %v, want Tuesday 09:00", ns)
	}
	// Friday evening: next start is Monday 09:00.
	fri := at(9, 19, 30, 0)
	if ns := w.NextStart(fri); !ns.Equal(at(12, 9, 0, 0)) {
		t.Fatalf("Friday night NextStart = %v, want Monday 09:00", ns)
	}
	if gap := w.OffWindowGap(fri); gap != 61*time.Hour+30*time.Minute {
		t.Fatalf("Friday night gap = %v", gap)
	}
	// Saturday: next start Monday 09:00.
	if ns := w.NextStart(at(10, 12, 0, 0)); !ns.Equal(at(12, 9, 0, 0)) {
		t.Fatalf("Saturday NextStart = %v", ns)
	}

	// Multi-range: lunch break jumps to 13:00; after 17:00 jumps to next day.
	split := mustParse(t, "Mon-Fri 09:00-12:00,13:00-17:00 UTC")
	if ns := split.NextStart(at(5, 12, 30, 0)); !ns.Equal(at(5, 13, 0, 0)) {
		t.Fatalf("lunch NextStart = %v", ns)
	}
	if ns := split.NextStart(at(5, 17, 0, 0)); !ns.Equal(at(6, 9, 0, 0)) {
		t.Fatalf("afternoon NextStart = %v", ns)
	}

	// A nil window never restricts.
	var nilWin *Window
	if nilWin.OffWindowGap(inside) != 0 || nilWin.NextStart(inside) != inside || !nilWin.Active(inside) {
		t.Fatal("nil window must be always active")
	}
}

func TestParseAndGap(t *testing.T) {
	w := mustParse(t, "Mon 09:00-10:00 UTC")
	now := time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)
	if got := ParseAndGap(w.String(), now); got != time.Hour {
		t.Fatalf("ParseAndGap = %v, want 1h", got)
	}
	if got := ParseAndGap("", now); got != 0 {
		t.Fatalf("ParseAndGap empty = %v", got)
	}
	if got := ParseAndGap("not a window", now); got != 0 {
		t.Fatalf("ParseAndGap invalid = %v", got)
	}
}

func TestActiveElapsed(t *testing.T) {
	at := func(day, hour, min int) time.Time {
		return time.Date(2026, 1, day, hour, min, 0, 0, time.UTC)
	}
	// 2026-01-05 is Monday, 2026-01-09 Friday, 2026-01-11 Sunday.
	spec := "Mon-Fri 09:00-19:00 UTC"
	cases := []struct {
		name     string
		from, to time.Time
		want     time.Duration
	}{
		{"same instant", at(5, 10, 0), at(5, 10, 0), 0},
		{"reversed", at(5, 10, 0), at(5, 9, 0), 0},
		{"weekday midnight to midnight", at(5, 0, 0), at(6, 0, 0), 10 * time.Hour},
		{"full weekday", at(5, 0, 0), at(6, 0, 0), 10 * time.Hour},
		{"partial", at(5, 8, 0), at(5, 20, 0), 10 * time.Hour},
		{"saturday", at(10, 0, 0), at(11, 0, 0), 0},
		{"saturday to monday morning", at(10, 12, 0), at(12, 10, 0), time.Hour},
		{"friday evening to monday", at(9, 18, 0), at(12, 10, 0), 2 * time.Hour},
		{"whole week", at(5, 0, 0), at(12, 0, 0), 50 * time.Hour},
	}
	for _, tc := range cases {
		if got := ActiveElapsed(spec, tc.from, tc.to); got != tc.want {
			t.Errorf("%s: ActiveElapsed = %v, want %v", tc.name, got, tc.want)
		}
	}
	if got := ActiveElapsed("", at(5, 0, 0), at(6, 0, 0)); got != 24*time.Hour {
		t.Errorf("empty spec elapsed = %v", got)
	}
	if got := ActiveElapsed("bad spec", at(5, 0, 0), at(6, 0, 0)); got != 24*time.Hour {
		t.Errorf("invalid spec elapsed = %v", got)
	}

	split := "Mon-Fri 09:00-12:00,13:00-17:00 UTC"
	if got := ActiveElapsed(split, at(5, 0, 0), at(6, 0, 0)); got != 7*time.Hour {
		t.Errorf("split ranges elapsed = %v, want 7h", got)
	}

	// Cross-timezone: 09:00-19:00 Asia/Shanghai is 01:00-11:00 UTC.
	from := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 1, 6, 0, 0, 0, 0, time.UTC)
	if got := ActiveElapsed("Mon-Fri 09:00-19:00 Asia/Shanghai", from, to); got != 10*time.Hour {
		t.Errorf("Asia/Shanghai elapsed = %v, want 10h", got)
	}
}

func TestActiveElapsedLongSpanProrates(t *testing.T) {
	spec := "* 09:00-17:00 UTC"
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(40 * 24 * time.Hour)
	want := 40 * 8 * time.Hour
	got := ActiveElapsed(spec, from, to)
	diff := got - want
	if diff < 0 {
		diff = -diff
	}
	if diff > time.Minute {
		t.Fatalf("long-span elapsed = %v, want ~%v", got, want)
	}
}

func TestOverrideEffective(t *testing.T) {
	if s, j := (Override{}).Effective(5, 10); s != 5 || j != 10 {
		t.Fatalf("no generation effective = (%d,%d)", s, j)
	}
	// Cleared override (generation advanced, sleep 0) falls back to reported.
	if s, j := (Override{Generation: 3}).Effective(5, 10); s != 5 || j != 10 {
		t.Fatalf("cleared override effective = (%d,%d)", s, j)
	}
	o := Override{Generation: 2, SleepSec: 30, JitterPct: 15, WorkWindow: "Mon-Fri 09:00-19:00 UTC"}
	if !o.Active() {
		t.Fatal("override should be active")
	}
	if s, j := o.Effective(5, 10); s != 30 || j != 15 {
		t.Fatalf("active override effective = (%d,%d), want (30,15)", s, j)
	}
}

func TestMaxIntervalAndLongTailDelay(t *testing.T) {
	if got := MaxInterval(10, 0, 0); got != 10*time.Second {
		t.Fatalf("MaxInterval(10,0,0) = %v", got)
	}
	if got := MaxInterval(10, 50, 100); got != 30*time.Second {
		t.Fatalf("MaxInterval(10,50,100) = %v, want 30s", got)
	}
	if got := MaxInterval(10, 0, 9999); got != 50*time.Second {
		t.Fatalf("MaxInterval clamped tail = %v, want 50s", got)
	}
	if got := MaxInterval(0, 0, 0); got != time.Second {
		t.Fatalf("MaxInterval zero sleep = %v, want 1s", got)
	}
	if got := LongTailDelay(10*time.Second, 0, 0.99); got != 10*time.Second {
		t.Fatalf("LongTailDelay without tail = %v", got)
	}
	if got := LongTailDelay(10*time.Second, 100, 0); got != 10*time.Second {
		t.Fatalf("LongTailDelay u=0 = %v", got)
	}
	if got := LongTailDelay(10*time.Second, 100, 1); got != 20*time.Second {
		t.Fatalf("LongTailDelay u=1 = %v, want 20s", got)
	}
	if got := LongTailDelay(8*time.Second, 100, 0.5); got != 9*time.Second {
		t.Fatalf("LongTailDelay cubic mid = %v, want 9s", got)
	}
	if got := LongTailDelay(10*time.Second, 9999, 1); got != 50*time.Second {
		t.Fatalf("LongTailDelay clamped tail = %v, want 50s", got)
	}
	if got := LongTailDelay(10*time.Second, 50, 2); got != 15*time.Second {
		t.Fatalf("LongTailDelay clamped u = %v, want 15s", got)
	}
	active := Override{Generation: 2, SleepSec: 30, LongTailPct: 100}
	if got := active.EffectiveLongTail(); got != 100 {
		t.Fatalf("active EffectiveLongTail = %d", got)
	}
	if got := (Override{Generation: 2, SleepSec: 30, LongTailPct: 9999}).EffectiveLongTail(); got != MaxLongTailPct {
		t.Fatalf("clamped EffectiveLongTail = %d", got)
	}
	if got := (Override{Generation: 2, SleepSec: 30}).EffectiveLongTail(); got != 0 {
		t.Fatalf("zero tail EffectiveLongTail = %d", got)
	}
	if got := (Override{LongTailPct: 50}).EffectiveLongTail(); got != 0 {
		t.Fatalf("inactive EffectiveLongTail = %d", got)
	}
}
