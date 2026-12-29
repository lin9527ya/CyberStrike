package edge

import (
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// fingerprintStore maps a connection RemoteAddr to its TLS ClientHello JA3
// fingerprint. The edge's Accept hook fills it before the TLS handshake, and
// the HTTP handler reads it while processing requests on that connection.
type fingerprintStore struct {
	mu      sync.RWMutex
	entries map[string]string
}

func newFingerprintStore() *fingerprintStore {
	return &fingerprintStore{entries: make(map[string]string)}
}

func (f *fingerprintStore) set(remoteAddr, fingerprint string) {
	f.mu.Lock()
	f.entries[remoteAddr] = fingerprint
	f.mu.Unlock()
}

func (f *fingerprintStore) get(remoteAddr string) string {
	f.mu.RLock()
	v, ok := f.entries[remoteAddr]
	f.mu.RUnlock()
	if ok && v != "" {
		return v
	}
	return "unknown"
}

func (f *fingerprintStore) delete(remoteAddr string) {
	f.mu.Lock()
	delete(f.entries, remoteAddr)
	f.mu.Unlock()
}

// fingerprintListener peeks at the TLS ClientHello of each accepted
// connection to compute JA3 before handing the bytes to tls.NewListener.
//
// The ClientHello read runs in a per-connection goroutine so a slow or idle
// client (or a plaintext probe) can never stall Accept() for other clients.
// A background janitor records the fingerprint once the ClientHello arrives
// (or marks it "unknown" on timeout/error) and puts the buffered bytes back
// in front of the connection. The server handler always runs after the TLS
// handshake, which cannot complete without the full ClientHello, so the
// fingerprint is guaranteed to be populated before admit() reads it.
type fingerprintListener struct {
	net.Listener
	store *fingerprintStore
	wg    sync.WaitGroup
	once  sync.Once
}

const clientHelloTimeout = 5 * time.Second

func (l *fingerprintListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	pc := &peekedConn{
		Conn:  c,
		peek:  make(chan []byte, 1),
		done:  make(chan struct{}),
		ready: make(chan struct{}),
	}
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		fp, prefix, readErr := readClientHelloFingerprint(c)
		_ = readErr
		l.store.set(c.RemoteAddr().String(), fp)
		pc.peek <- prefix
		close(pc.ready)
	}()
	return pc, nil
}

// Close waits for in-flight ClientHello probes bounded by the read deadline.
func (l *fingerprintListener) Close() error {
	err := l.Listener.Close()
	done := make(chan struct{})
	go func() {
		l.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(clientHelloTimeout + 500*time.Millisecond):
	}
	return err
}

// peekedConn lets the TLS listener Read the ClientHello bytes once the
// fingerprint goroutine has replayed them through the peek channel.
type peekedConn struct {
	net.Conn
	peek  chan []byte
	done  chan struct{}
	ready chan struct{}
	once  sync.Once
	mu    sync.Mutex
	buf   []byte
}

func (c *peekedConn) waitPeek() {
	c.once.Do(func() {
		<-c.ready
		prefix := <-c.peek
		c.mu.Lock()
		c.buf = prefix
		c.mu.Unlock()
	})
}

func (c *peekedConn) Read(p []byte) (int, error) {
	c.waitPeek()
	c.mu.Lock()
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	return c.Conn.Read(p)
}

// CloseWrite/CloseRead are preserved if the wrapped conn supports them.
func (c *peekedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func isGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a
}

func readClientHelloFingerprint(conn net.Conn) (string, []byte, error) {
	_ = conn.SetReadDeadline(time.Now().Add(clientHelloTimeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var all []byte
	var handshake []byte
	for len(all) < 64<<10 {
		var hdr [5]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return "unknown", all, err
		}
		all = append(all, hdr[:]...)
		if hdr[0] != 22 { // handshake record
			return "unknown", all, errors.New("edge: not a TLS handshake record")
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen <= 0 || recLen > 20<<10 {
			return "unknown", all, errors.New("edge: invalid TLS record length")
		}
		rec := make([]byte, recLen)
		if _, err := io.ReadFull(conn, rec); err != nil {
			return "unknown", append(all, rec...), err
		}
		all = append(all, rec...)
		if len(handshake) == 0 {
			handshake = rec
		} else {
			handshake = append(handshake, rec...)
		}
		if len(handshake) < 4 {
			continue
		}
		if handshake[0] != 1 {
			return "unknown", all, errors.New("edge: first handshake is not ClientHello")
		}
		msgLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
		if len(handshake) < 4+msgLen {
			continue
		}
		fp, err := parseJA3(handshake[4 : 4+msgLen])
		return fp, all, err
	}
	return "unknown", all, errors.New("edge: ClientHello too large")
}

func parseJA3(msg []byte) (string, error) {
	pos := 0
	need := func(n int) error {
		if pos+n > len(msg) {
			return errors.New("edge: truncated ClientHello")
		}
		return nil
	}
	if err := need(2 + 32); err != nil {
		return "", err
	}
	version := binary.BigEndian.Uint16(msg[pos : pos+2])
	pos += 2 + 32
	if err := need(1); err != nil {
		return "", err
	}
	sessionLen := int(msg[pos])
	pos++
	if err := need(sessionLen); err != nil {
		return "", err
	}
	pos += sessionLen
	if err := need(2); err != nil {
		return "", err
	}
	cipherLen := int(binary.BigEndian.Uint16(msg[pos : pos+2]))
	pos += 2
	if cipherLen%2 != 0 {
		return "", errors.New("edge: odd cipher suite length")
	}
	if err := need(cipherLen); err != nil {
		return "", err
	}
	var ciphers []string
	for i := 0; i < cipherLen; i += 2 {
		v := binary.BigEndian.Uint16(msg[pos+i : pos+i+2])
		if !isGREASE(v) {
			ciphers = append(ciphers, strconv.Itoa(int(v)))
		}
	}
	pos += cipherLen
	if err := need(1); err != nil {
		return "", err
	}
	compLen := int(msg[pos])
	pos++
	if err := need(compLen); err != nil {
		return "", err
	}
	pos += compLen

	var extTypes, curves, points []string
	if pos < len(msg) {
		if err := need(2); err != nil {
			return "", err
		}
		extLen := int(binary.BigEndian.Uint16(msg[pos : pos+2]))
		pos += 2
		if err := need(extLen); err != nil {
			return "", err
		}
		end := pos + extLen
		for pos+4 <= end {
			typ := binary.BigEndian.Uint16(msg[pos : pos+2])
			l := int(binary.BigEndian.Uint16(msg[pos+2 : pos+4]))
			pos += 4
			if pos+l > end {
				return "", errors.New("edge: truncated extension")
			}
			data := msg[pos : pos+l]
			pos += l
			if !isGREASE(typ) {
				extTypes = append(extTypes, strconv.Itoa(int(typ)))
			}
			switch typ {
			case 10: // supported_groups
				if len(data) >= 2 {
					n := int(binary.BigEndian.Uint16(data[:2]))
					for i := 2; i+2 <= len(data) && i < 2+n; i += 2 {
						v := binary.BigEndian.Uint16(data[i : i+2])
						if !isGREASE(v) {
							curves = append(curves, strconv.Itoa(int(v)))
						}
					}
				}
			case 11: // ec_point_formats
				if len(data) >= 1 {
					n := int(data[0])
					for i := 1; i <= n && i < len(data); i++ {
						points = append(points, strconv.Itoa(int(data[i])))
					}
				}
			}
		}
	}
	ja3 := fmt.Sprintf("%d,%s,%s,%s,%s", version, strings.Join(ciphers, "-"),
		strings.Join(extTypes, "-"), strings.Join(curves, "-"), strings.Join(points, "-"))
	sum := md5.Sum([]byte(ja3))
	return hex.EncodeToString(sum[:]), nil
}
