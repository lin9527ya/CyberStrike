// Package hbpolicy holds the session heartbeat override and work-window rules
// shared by the Teamserver (gateway, lifecycle reconciler, task engine) and
// the Workhorse implant, so both sides agree on when an implant is supposed
// to poll and how long it has been idle while outside its work window.
package hbpolicy

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // embed IANA zones so Windows/static builds resolve e.g. Asia/Shanghai
)

const (
	// MaxSpecLen bounds a normalized work-window specification.
	MaxSpecLen = 128
	// MaxSleepSec and MaxJitterPct bound an operator heartbeat override.
	MaxSleepSec  = 86400
	MaxJitterPct = 90
	// MaxLongTailPct bounds the non-uniform long-tail extension added on top
	// of the jittered idle sleep (400 = at most 5x the base interval).
	MaxLongTailPct = 400

	dayMinutes    = 24 * 60
	maxElapsedDay = 30
)

// minuteRange is a half-open [start, end) range of minutes within one local day.
type minuteRange struct {
	start, end int
}

// Window is a parsed work-window specification: on the listed weekdays the
// implant may poll during the listed local-time ranges only.
type Window struct {
	days   [7]bool // indexed by time.Weekday (Sunday = 0)
	ranges []minuteRange
	loc    *time.Location
	raw    string
}

var weekdayNames = map[string]time.Weekday{
	"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday,
	"thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday,
}

// ParseWindow parses a work-window spec of the form
//
//	<days> <HH:MM>-<HH:MM>[,<HH:MM>-<HH:MM>...] [<IANA timezone>]
//
// where <days> is "*" or a comma-separated list of weekday names (Mon..Sun)
// and inclusive day ranges (e.g. "Mon-Fri"), the timezone defaults to UTC, and
// "24:00" is accepted only as a range end. The empty spec means "always
// active" and returns (nil, nil). Ranges must not wrap past midnight.
func ParseWindow(spec string) (*Window, error) {
	raw := strings.Join(strings.Fields(spec), " ")
	if raw == "" {
		return nil, nil
	}
	if len(raw) > MaxSpecLen {
		return nil, fmt.Errorf("work window is too long (%d > %d characters)", len(raw), MaxSpecLen)
	}
	fields := strings.Fields(raw)
	if len(fields) < 2 || len(fields) > 3 {
		return nil, errors.New(`work window must look like "Mon-Fri 09:00-19:00 Asia/Shanghai" (timezone optional)`)
	}
	days, err := parseDays(fields[0])
	if err != nil {
		return nil, err
	}
	ranges, err := parseRanges(fields[1])
	if err != nil {
		return nil, err
	}
	loc := time.UTC
	if len(fields) == 3 {
		loc, err = time.LoadLocation(fields[2])
		if err != nil {
			return nil, fmt.Errorf("unknown work window timezone %q", fields[2])
		}
	}
	return &Window{days: days, ranges: ranges, loc: loc, raw: raw}, nil
}

func parseDays(token string) ([7]bool, error) {
	var days [7]bool
	if token == "*" {
		for i := range days {
			days[i] = true
		}
		return days, nil
	}
	for _, part := range strings.Split(token, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return days, errors.New("empty weekday in work window")
		}
		if part == "*" {
			return days, errors.New(`"*" must be used alone as the day list`)
		}
		if from, to, isRange := strings.Cut(part, "-"); isRange {
			a, okA := weekdayNames[strings.ToLower(strings.TrimSpace(from))]
			b, okB := weekdayNames[strings.ToLower(strings.TrimSpace(to))]
			if !okA || !okB {
				return days, fmt.Errorf("invalid weekday range %q", part)
			}
			if a > b {
				return days, fmt.Errorf("weekday range %q wraps past Sunday", part)
			}
			for d := a; d <= b; d++ {
				days[d] = true
			}
			continue
		}
		d, ok := weekdayNames[strings.ToLower(part)]
		if !ok {
			return days, fmt.Errorf("invalid weekday %q", part)
		}
		days[d] = true
	}
	return days, nil
}

func parseRanges(token string) ([]minuteRange, error) {
	var ranges []minuteRange
	for _, part := range strings.Split(token, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, errors.New("empty time range in work window")
		}
		from, to, ok := strings.Cut(part, "-")
		if !ok {
			return nil, fmt.Errorf("invalid time range %q (want HH:MM-HH:MM)", part)
		}
		start, err := parseClock(from, false)
		if err != nil {
			return nil, fmt.Errorf("invalid time range %q: %w", part, err)
		}
		end, err := parseClock(to, true)
		if err != nil {
			return nil, fmt.Errorf("invalid time range %q: %w", part, err)
		}
		if end <= start {
			return nil, fmt.Errorf("time range %q must end after it starts (overnight ranges are not supported)", part)
		}
		ranges = append(ranges, minuteRange{start: start, end: end})
	}
	// Merge overlapping or adjacent ranges so ActiveElapsed never double counts.
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].start < ranges[j].start })
	merged := ranges[:1]
	for _, r := range ranges[1:] {
		last := &merged[len(merged)-1]
		if r.start <= last.end {
			if r.end > last.end {
				last.end = r.end
			}
			continue
		}
		merged = append(merged, r)
	}
	return merged, nil
}

// parseClock parses "HH:MM" into minutes since midnight. "24:00" (1440) is
// only accepted when allowEndOfDay is set.
func parseClock(token string, allowEndOfDay bool) (int, error) {
	token = strings.TrimSpace(token)
	h, m, ok := strings.Cut(token, ":")
	if !ok || len(h) == 0 || len(h) > 2 || len(m) != 2 {
		return 0, fmt.Errorf("bad clock %q (want HH:MM)", token)
	}
	hour, err := strconv.Atoi(h)
	if err != nil {
		return 0, fmt.Errorf("bad clock %q (want HH:MM)", token)
	}
	minute, err := strconv.Atoi(m)
	if err != nil || minute < 0 || minute > 59 {
		return 0, fmt.Errorf("bad clock %q (want HH:MM)", token)
	}
	if hour == 24 && minute == 0 {
		if allowEndOfDay {
			return dayMinutes, nil
		}
		return 0, fmt.Errorf("24:00 is only allowed as a range end")
	}
	if hour < 0 || hour > 23 {
		return 0, fmt.Errorf("bad clock %q (want HH:MM)", token)
	}
	return hour*60 + minute, nil
}

// String returns the normalized spec.
func (w *Window) String() string {
	if w == nil {
		return ""
	}
	return w.raw
}

// Active reports whether polling is allowed at the given instant. A nil
// window (no restriction) is always active.
func (w *Window) Active(now time.Time) bool {
	if w == nil {
		return true
	}
	lt := now.In(w.loc)
	if !w.days[lt.Weekday()] {
		return false
	}
	minute := lt.Hour()*60 + lt.Minute()
	for _, r := range w.ranges {
		if minute >= r.start && minute < r.end {
			return true
		}
	}
	return false
}

// NextStart returns the earliest instant at or after now at which the window
// is active. For an active window or a nil window it returns now.
func (w *Window) NextStart(now time.Time) time.Time {
	if w == nil || w.Active(now) {
		return now
	}
	lt := now.In(w.loc)
	day := time.Date(lt.Year(), lt.Month(), lt.Day(), 0, 0, 0, 0, w.loc)
	for i := 0; i < 8; i++ {
		if w.days[day.Weekday()] {
			for _, r := range w.ranges {
				cand := time.Date(day.Year(), day.Month(), day.Day(), r.start/60, r.start%60, 0, 0, w.loc)
				if cand.After(now) {
					return cand
				}
			}
		}
		day = day.AddDate(0, 0, 1)
	}
	return now
}

// OffWindowGap returns how long until the next active instant, or 0 when the
// window is currently active (or unrestricted).
func (w *Window) OffWindowGap(now time.Time) time.Duration {
	if w == nil || w.Active(now) {
		return 0
	}
	gap := w.NextStart(now).Sub(now)
	if gap < 0 {
		return 0
	}
	return gap
}

// ParseAndGap parses spec and returns the off-window gap at now. An empty or
// invalid spec yields 0 (no restriction).
func ParseAndGap(spec string, now time.Time) time.Duration {
	w, err := ParseWindow(spec)
	if err != nil || w == nil {
		return 0
	}
	return w.OffWindowGap(now)
}

// ActiveElapsed returns the time in [from, to) that falls inside the window
// described by spec. Without a window (or with an invalid spec) it equals
// to.Sub(from). Above maxElapsedDay the remaining span is prorated by the
// window's weekly active fraction.
func ActiveElapsed(spec string, from, to time.Time) time.Duration {
	if !to.After(from) {
		return 0
	}
	w, err := ParseWindow(spec)
	if err != nil || w == nil {
		return to.Sub(from)
	}
	return w.activeElapsed(from, to)
}

func (w *Window) activeElapsed(from, to time.Time) time.Duration {
	fromT, toT := from.In(w.loc), to.In(w.loc)
	day := time.Date(fromT.Year(), fromT.Month(), fromT.Day(), 0, 0, 0, 0, w.loc)
	var active time.Duration
	for i := 0; ; i++ {
		if !day.Before(toT) {
			return active
		}
		if i >= maxElapsedDay {
			start := day
			if start.Before(from) {
				start = from
			}
			rest := to.Sub(start)
			if rest > 0 {
				active += time.Duration(float64(rest) * w.weeklyFraction())
			}
			return active
		}
		if w.days[day.Weekday()] {
			for _, r := range w.ranges {
				start := time.Date(day.Year(), day.Month(), day.Day(), r.start/60, r.start%60, 0, 0, w.loc)
				end := time.Date(day.Year(), day.Month(), day.Day(), r.end/60, r.end%60, 0, 0, w.loc)
				if start.Before(from) {
					start = from
				}
				if end.After(to) {
					end = to
				}
				if end.After(start) {
					active += end.Sub(start)
				}
			}
		}
		day = day.AddDate(0, 0, 1)
	}
}

func (w *Window) weeklyFraction() float64 {
	minutes := 0
	for d := 0; d < 7; d++ {
		if !w.days[time.Weekday(d)] {
			continue
		}
		for _, r := range w.ranges {
			minutes += r.end - r.start
		}
	}
	return float64(minutes) / float64(7*dayMinutes)
}

// Override is the stored per-session heartbeat override. Generation 0 means no
// operator change was ever made; Generation > 0 with SleepSec == 0 means the
// override was cleared (the implant was told to revert to its build config).
type Override struct {
	Generation  uint32
	SleepSec    uint32
	JitterPct   uint32
	WorkWindow  string
	LongTailPct uint32
}

// Active reports whether the override currently replaces the reported values.
func (o Override) Active() bool { return o.Generation > 0 && o.SleepSec > 0 }

// Effective returns the sleep/jitter that should govern session liveness,
// task deadlines and probing.
func (o Override) Effective(reportedSleep, reportedJitter uint32) (uint32, uint32) {
	if o.Active() {
		return o.SleepSec, o.JitterPct
	}
	return reportedSleep, reportedJitter
}

// EffectiveLongTail returns the bounded long-tail percentage that applies to
// idle sleeps. Long tails are only carried by an active operator override.
func (o Override) EffectiveLongTail() uint32 {
	if o.Active() {
		if o.LongTailPct > MaxLongTailPct {
			return MaxLongTailPct
		}
		return o.LongTailPct
	}
	return 0
}

// MaxInterval returns the worst-case idle poll interval for the given
// effective sleep/jitter/long-tail settings, including the bounded long tail:
// base*(1 + jitter/100)*(1 + longTail/100). Lifecycle liveness and task
// deadlines use it so a legitimately long-tailed implant is not marked
// offline or timed out early.
func MaxInterval(sleepSec, jitterPct, longTailPct uint32) time.Duration {
	if sleepSec == 0 {
		sleepSec = 1
	}
	if jitterPct > 1000 {
		jitterPct = 1000
	}
	if longTailPct > MaxLongTailPct {
		longTailPct = MaxLongTailPct
	}
	base := time.Duration(sleepSec) * time.Second
	upper := base + base*time.Duration(jitterPct)/100
	upper += upper * time.Duration(longTailPct) / 100
	return upper
}

// LongTailDelay applies the bounded non-uniform long-tail extension to one
// sampled base sleep. u is a uniform sample in [0,1); the cubic curve keeps
// most sleeps close to base while producing occasional long waits up to
// base*(1 + longTailPct/100).
func LongTailDelay(base time.Duration, longTailPct uint32, u float64) time.Duration {
	if base <= 0 || longTailPct == 0 {
		return base
	}
	if longTailPct > MaxLongTailPct {
		longTailPct = MaxLongTailPct
	}
	if u < 0 {
		u = 0
	} else if u > 1 {
		u = 1
	}
	extra := float64(base) * float64(longTailPct) / 100 * u * u * u
	return base + time.Duration(extra)
}
