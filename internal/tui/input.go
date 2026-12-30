package tui

import (
	"context"
	"io"
	"time"
	"unicode/utf8"
)

// KeyType classifies parsed terminal input.
type KeyType int

const (
	KeyRune KeyType = iota
	KeyUp
	KeyDown
	KeyLeft
	KeyRight
	KeyPageUp
	KeyPageDown
	KeyEnter
	KeyEsc
	KeyBackspace
	KeyTab
	KeyCtrlC
)

// Key is one decoded key event.
type Key struct {
	Type KeyType
	Rune rune
}

// parseOne decodes one key from buf. When needMore is true the caller should
// wait for more bytes (or call again with final=true at EOF/timeout).
func parseOne(buf []byte, final bool) (key Key, consumed int, valid bool, needMore bool) {
	if len(buf) == 0 {
		return Key{}, 0, false, !final
	}
	switch buf[0] {
	case 0x1b:
		if len(buf) == 1 {
			if final {
				return Key{Type: KeyEsc}, 1, true, false
			}
			return Key{}, 0, false, true
		}
		if buf[1] != '[' && buf[1] != 'O' {
			return Key{Type: KeyEsc}, 1, true, false
		}
		// CSI/SS3 sequence terminated by a byte in 0x40..0x7e.
		end := -1
		for i := 2; i < len(buf) && i < 10; i++ {
			if buf[i] >= '@' && buf[i] <= '~' {
				end = i
				break
			}
		}
		if end < 0 {
			if final || len(buf) >= 10 {
				// Unrecognized/incomplete escape: treat ESC as a key and keep
				// the remaining bytes for subsequent parsing.
				return Key{Type: KeyEsc}, 1, true, false
			}
			return Key{}, 0, false, true
		}
		seq := string(buf[1 : end+1])
		var k Key
		switch seq {
		case "[A", "OA":
			k = Key{Type: KeyUp}
		case "[B", "OB":
			k = Key{Type: KeyDown}
		case "[C", "OC":
			k = Key{Type: KeyRight}
		case "[D", "OD":
			k = Key{Type: KeyLeft}
		case "[5~":
			k = Key{Type: KeyPageUp}
		case "[6~":
			k = Key{Type: KeyPageDown}
		case "[H", "[1~", "OH":
			k = Key{Type: KeyUp}
		case "[F", "[4~", "OF":
			k = Key{Type: KeyDown}
		default:
			return Key{}, end + 1, false, false // consume unknown sequence
		}
		return k, end + 1, true, false
	case 0x03:
		return Key{Type: KeyCtrlC}, 1, true, false
	case '\r':
		if len(buf) > 1 && buf[1] == '\n' {
			return Key{Type: KeyEnter}, 2, true, false
		}
		return Key{Type: KeyEnter}, 1, true, false
	case '\n':
		return Key{Type: KeyEnter}, 1, true, false
	case '\t':
		return Key{Type: KeyTab}, 1, true, false
	case 0x7f, 0x08:
		return Key{Type: KeyBackspace}, 1, true, false
	}
	if buf[0] < 0x20 {
		return Key{}, 1, false, false
	}
	if !utf8.FullRune(buf) {
		if !final {
			return Key{}, 0, false, true
		}
		return Key{}, 1, false, false
	}
	r, size := utf8.DecodeRune(buf)
	if r == utf8.RuneError && size == 1 {
		return Key{}, 1, false, false
	}
	return Key{Type: KeyRune, Rune: r}, size, true, false
}

// ReadKeys decodes raw terminal bytes (as produced by platformMakeRaw) into
// key events. Arrow/Page keys use CSI/SS3 sequences; a lone ESC is delivered
// after a short timeout (or immediately at EOF).
func ReadKeys(ctx context.Context, r io.Reader) <-chan Key {
	out := make(chan Key, 32)
	go func() {
		defer close(out)
		if r == nil {
			return
		}
		bytesCh := make(chan []byte, 16)
		go func() {
			defer close(bytesCh)
			b := make([]byte, 64)
			for {
				n, err := r.Read(b)
				if n > 0 {
					chunk := make([]byte, n)
					copy(chunk, b[:n])
					select {
					case bytesCh <- chunk:
					case <-ctx.Done():
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()
		var buf []byte
		timer := time.NewTimer(time.Hour)
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timerArmed := false
		stopTimer := func() {
			if timerArmed {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timerArmed = false
			}
		}
		armTimer := func() {
			stopTimer()
			timer.Reset(35 * time.Millisecond)
			timerArmed = true
		}
		send := func(k Key) bool {
			select {
			case out <- k:
				return true
			case <-ctx.Done():
				return false
			}
		}
		drain := func(final bool) (waiting bool, stop bool) {
			for len(buf) > 0 {
				k, n, valid, needMore := parseOne(buf, final)
				if needMore {
					return true, false
				}
				buf = buf[n:]
				if valid {
					if !send(k) {
						return false, true
					}
				}
			}
			return false, false
		}
		defer stopTimer()
		for {
			var timeout <-chan time.Time
			if timerArmed {
				timeout = timer.C
			}
			select {
			case <-ctx.Done():
				return
			case chunk, ok := <-bytesCh:
				if !ok {
					for len(buf) > 0 {
						k, n, valid, _ := parseOne(buf, true)
						buf = buf[n:]
						if valid && !send(k) {
							return
						}
					}
					return
				}
				stopTimer()
				buf = append(buf, chunk...)
				waiting, stop := drain(false)
				if stop {
					return
				}
				if waiting {
					armTimer()
				}
			case <-timeout:
				timerArmed = false
				// Flush a lone/partial ESC as Esc, then continue parsing any
				// remaining buffered bytes normally.
				if len(buf) > 0 && buf[0] == 0x1b {
					buf = buf[1:]
					if !send(Key{Type: KeyEsc}) {
						return
					}
				}
				waiting, stop := drain(true)
				if stop {
					return
				}
				if waiting {
					armTimer()
				}
			}
		}
	}()
	return out
}
