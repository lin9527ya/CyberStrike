// Package dnstunnel encodes CyberStrike carrier action frames inside standard
// DNS TXT query/response messages. It is a minimal, dependency-free wire
// format used by the Workhorse dns:// carrier and the Teamserver DNS
// listener: request chunks travel as base32 labels in the QNAME, reply chunks
// travel in TXT records, and larger frames are split into bounded chunks that
// the receiver reassembles (out-of-order chunks are accepted).
package dnstunnel

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	// MaxChunkBytes is the number of raw request bytes carried by one label.
	// 35 bytes encode to exactly 56 base32 characters (a multiple of 8), so
	// concatenating raw-base32 labels decodes without bit realignment.
	MaxChunkBytes = 35
	// MaxPayloadLabels bounds the payload labels placed after the header label.
	// Three labels carry 105 bytes per query while leaving room for a domain.
	MaxPayloadLabels = 3
	// MaxQueryChunkBytes is the maximum raw request payload carried in one query.
	MaxQueryChunkBytes = MaxChunkBytes * MaxPayloadLabels
	// ReplyHeaderLen is the fixed binary header inside a TXT character-string.
	ReplyHeaderLen = 10
	// MaxReplyChunkBytes bounds a single reply chunk. A TXT character-string is
	// at most 255 bytes: 1 length byte + 10 header bytes + 244 data bytes.
	MaxReplyChunkBytes = 244
	// MaxQNAMELength is the RFC 1035 maximum presentation length of a name.
	MaxQNAMELength = 253
	// Version is the reply header version byte.
	Version = 1
)

var (
	// ErrMalformed indicates a syntactically invalid or truncated DNS message.
	ErrMalformed = errors.New("dnstunnel: malformed message")
	// ErrNotTunnelQuery indicates a valid DNS query that is not a tunnel query.
	ErrNotTunnelQuery = errors.New("dnstunnel: not a tunnel query")
	// ErrTooLarge indicates a chunk or frame exceeds the configured bound.
	ErrTooLarge = errors.New("dnstunnel: message too large")
)

var base32Raw = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// Query is a decoded DNS tunnel request.
type Query struct {
	ID    uint16 // DNS transaction id
	Mid   uint16 // tunnel message id chosen by the client
	Seq   uint16 // data chunk sequence or requested reply chunk sequence
	Total uint16 // data chunk count (0 for fetch queries)
	Fetch bool   // true when requesting a reply chunk rather than sending data
	Chunk []byte // raw request data chunk for data queries
}

// Reply is a decoded DNS tunnel response chunk.
type Reply struct {
	ID        uint16 // DNS transaction id
	Mid       uint16 // tunnel message id
	Seq       uint16 // reply chunk sequence
	Total     uint16 // total reply chunks (0 = acknowledgement only)
	Status    byte   // 0 = success, non-zero = application error (chunk is text)
	Chunk     []byte // reply data chunk
	Truncated bool   // TC bit set; client should retry over TCP
	Ack       bool   // empty NOERROR response acknowledging an intermediate chunk
}

func appendUint16(b []byte, v uint16) []byte { return append(b, byte(v>>8), byte(v)) }
func appendUint32(b []byte, v uint32) []byte {
	return append(b, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func randomUint16() (uint16, error) {
	var buf [2]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(buf[:]), nil
}

func splitLabels(name string) ([]string, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return nil, ErrMalformed
	}
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return nil, fmt.Errorf("%w: bad label length", ErrMalformed)
		}
	}
	if len(name) > MaxQNAMELength {
		return nil, fmt.Errorf("%w: qname too long", ErrMalformed)
	}
	return labels, nil
}

func queryHeaderLabel(fetch bool, mid, seq, total uint16, payloadLabels int) string {
	kind := "d"
	if fetch {
		kind = "f"
	}
	return fmt.Sprintf("cs%s%04x%04x%04x%x", kind, mid, seq, total, payloadLabels)
}

func parseQueryHeaderLabel(label string) (fetch bool, mid, seq, total uint16, payloadLabels int, err error) {
	if len(label) != 16 || !strings.HasPrefix(strings.ToLower(label), "cs") {
		return false, 0, 0, 0, 0, ErrNotTunnelQuery
	}
	lower := strings.ToLower(label)
	switch lower[2] {
	case 'd':
		fetch = false
	case 'f':
		fetch = true
	default:
		return false, 0, 0, 0, 0, ErrNotTunnelQuery
	}
	midRaw, err1 := hex.DecodeString(lower[3:7])
	seqRaw, err2 := hex.DecodeString(lower[7:11])
	totalRaw, err3 := hex.DecodeString(lower[11:15])
	plenRaw, err4 := hex.DecodeString("0" + lower[15:16])
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		return false, 0, 0, 0, 0, ErrNotTunnelQuery
	}
	mid = binary.BigEndian.Uint16(midRaw)
	seq = binary.BigEndian.Uint16(seqRaw)
	total = binary.BigEndian.Uint16(totalRaw)
	payloadLabels = int(plenRaw[0])
	if payloadLabels > MaxPayloadLabels {
		return false, 0, 0, 0, 0, ErrMalformed
	}
	if fetch && payloadLabels != 0 {
		return false, 0, 0, 0, 0, ErrMalformed
	}
	return fetch, mid, seq, total, payloadLabels, nil
}

// NormalizeSuffix validates and normalizes a tunnel domain suffix. An empty
// suffix defaults to "cs". A leading/trailing dot is ignored.
func NormalizeSuffix(suffix string) (string, error) {
	s := strings.Trim(strings.TrimSpace(suffix), ".")
	if s == "" {
		return "cs", nil
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return "", fmt.Errorf("dnstunnel: invalid suffix label length")
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", fmt.Errorf("dnstunnel: invalid suffix label %q", l)
			}
		}
	}
	if len(s) > 66 {
		return "", fmt.Errorf("dnstunnel: suffix too long (%d > 66)", len(s))
	}
	return strings.ToLower(s), nil
}

// BuildQuery encodes one tunnel query. For data queries chunk is split into
// payload labels (at most MaxQueryChunkBytes); fetch queries carry no payload.
// suffix is the trailing domain appended after the payload labels.
func BuildQuery(mid uint16, seq, total uint16, fetch bool, chunk []byte, suffix string) ([]byte, error) {
	if len(chunk) > MaxQueryChunkBytes {
		return nil, ErrTooLarge
	}
	if total > 4096 {
		return nil, fmt.Errorf("%w: total chunks %d", ErrTooLarge, total)
	}
	if !fetch && (total == 0 || seq >= total) {
		return nil, fmt.Errorf("%w: bad seq/total %d/%d", ErrMalformed, seq, total)
	}
	if fetch {
		total = 0
	}
	suffix, err := NormalizeSuffix(suffix)
	if err != nil {
		return nil, err
	}
	id, err := randomUint16()
	if err != nil {
		return nil, err
	}
	var payloadLabels []string
	if !fetch {
		for off := 0; off < len(chunk); off += MaxChunkBytes {
			end := off + MaxChunkBytes
			if end > len(chunk) {
				end = len(chunk)
			}
			payloadLabels = append(payloadLabels, base32Raw.EncodeToString(chunk[off:end]))
		}
	}
	labels := []string{queryHeaderLabel(fetch, mid, seq, total, len(payloadLabels))}
	labels = append(labels, payloadLabels...)
	labels = append(labels, strings.Split(suffix, ".")...)
	qname := strings.Join(labels, ".")
	if len(qname) > MaxQNAMELength {
		return nil, fmt.Errorf("%w: qname length %d exceeds %d", ErrTooLarge, len(qname), MaxQNAMELength)
	}
	out := make([]byte, 0, 12+len(qname)+2+4)
	out = appendUint16(out, id)
	out = appendUint16(out, 0x0100) // RD
	out = appendUint16(out, 1)      // QDCOUNT
	out = appendUint16(out, 0)      // ANCOUNT
	out = appendUint16(out, 0)      // NSCOUNT
	out = appendUint16(out, 0)      // ARCOUNT
	for _, l := range strings.Split(qname, ".") {
		out = append(out, byte(len(l)))
		out = append(out, l...)
	}
	out = append(out, 0)
	out = appendUint16(out, 16) // TXT
	out = appendUint16(out, 1)  // IN
	return out, nil
}

// readName parses a DNS name starting at off. Compression pointers are not
// accepted (queries are sent uncompressed); the returned offset points just
// past the terminating zero label.
func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	total := 0
	for {
		if off >= len(msg) {
			return "", 0, ErrMalformed
		}
		l := int(msg[off])
		off++
		if l == 0 {
			break
		}
		if l&0xC0 != 0 {
			return "", 0, fmt.Errorf("%w: compressed qname", ErrMalformed)
		}
		if off+l > len(msg) {
			return "", 0, ErrMalformed
		}
		total += l + 1
		if total > MaxQNAMELength+1 {
			return "", 0, ErrMalformed
		}
		labels = append(labels, string(msg[off:off+l]))
		off += l
	}
	return strings.Join(labels, "."), off, nil
}

// skipName parses and skips a DNS name, allowing compression pointers (used
// in responses from recursive resolvers). Pointers must point backwards into
// the message and loops are bounded.
func skipName(msg []byte, off int) (int, error) {
	next := -1
	jumps := 0
	for {
		if off >= len(msg) {
			return 0, ErrMalformed
		}
		l := int(msg[off])
		if l == 0 {
			off++
			if next >= 0 {
				return next, nil
			}
			return off, nil
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return 0, ErrMalformed
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF)
			if next < 0 {
				next = off + 2
			}
			if ptr >= len(msg) {
				return 0, ErrMalformed
			}
			jumps++
			if jumps > 64 {
				return 0, ErrMalformed
			}
			off = ptr
			continue
		}
		if l&0xC0 != 0 {
			return 0, ErrMalformed
		}
		if off+1+l > len(msg) {
			return 0, ErrMalformed
		}
		off += 1 + l
	}
}

// DecodeQuery parses a DNS tunnel query. Non-tunnel queries (other QTYPEs or
// unmatched QNAME) return ErrNotTunnelQuery so a DNS listener can answer them
// with a normal non-tunnel error/NXDOMAIN path.
func DecodeQuery(msg []byte) (Query, error) {
	if len(msg) < 12 {
		return Query{}, ErrMalformed
	}
	id := binary.BigEndian.Uint16(msg[0:2])
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 != 0 {
		return Query{}, ErrMalformed // QR bit set: not a query
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	if qd != 1 {
		return Query{}, ErrNotTunnelQuery
	}
	off := 12
	name, next, err := readName(msg, off)
	if err != nil {
		return Query{}, err
	}
	off = next
	if off+4 > len(msg) {
		return Query{}, ErrMalformed
	}
	qtype := binary.BigEndian.Uint16(msg[off : off+2])
	qclass := binary.BigEndian.Uint16(msg[off+2 : off+4])
	if qtype != 16 || qclass != 1 {
		return Query{}, ErrNotTunnelQuery
	}
	labels, err := splitLabels(name)
	if err != nil {
		return Query{}, err
	}
	fetch, mid, seq, total, payloadCount, err := parseQueryHeaderLabel(labels[0])
	if err != nil {
		return Query{}, err
	}
	q := Query{ID: id, Mid: mid, Seq: seq, Total: total, Fetch: fetch}
	if fetch {
		return q, nil
	}
	if total == 0 || seq >= total {
		return Query{}, fmt.Errorf("%w: bad seq/total %d/%d", ErrMalformed, seq, total)
	}
	if len(labels) < 1+payloadCount {
		return Query{}, ErrMalformed
	}
	if payloadCount == 0 {
		return Query{}, ErrMalformed
	}
	payloadLabels := labels[1 : 1+payloadCount]
	encoded := strings.ToLower(strings.Join(payloadLabels, ""))
	raw, err := base32Raw.DecodeString(encoded)
	if err != nil {
		return Query{}, fmt.Errorf("%w: base32: %v", ErrMalformed, err)
	}
	if len(raw) > MaxQueryChunkBytes {
		return Query{}, ErrTooLarge
	}
	q.Chunk = raw
	return q, nil
}

// questionSection returns the raw bytes of the single question in a query
// message (QNAME + QTYPE + QCLASS). It is echoed verbatim in responses.
func questionSection(msg []byte) ([]byte, error) {
	if len(msg) < 12 {
		return nil, ErrMalformed
	}
	if binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return nil, ErrMalformed
	}
	_, off, err := readName(msg, 12)
	if err != nil {
		return nil, err
	}
	if off+4 > len(msg) {
		return nil, ErrMalformed
	}
	return msg[12 : off+4], nil
}

// EncodeResponse builds a DNS TXT response echoing the question of queryMsg.
// chunk must be at most MaxReplyChunkBytes. ttl sets the answer record TTL.
func EncodeResponse(queryMsg []byte, mid, total, seq uint16, status byte, chunk []byte, ttl uint32) ([]byte, error) {
	if len(chunk) > MaxReplyChunkBytes {
		return nil, ErrTooLarge
	}
	if total == 0 {
		// Acknowledgement of an intermediate request chunk: no answer RR.
		qs, err := questionSection(queryMsg)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 0, 12+len(qs))
		out = appendUint16(out, binary.BigEndian.Uint16(queryMsg[0:2]))
		out = appendUint16(out, 0x8180)
		out = appendUint16(out, 1)
		out = appendUint16(out, 0)
		out = appendUint16(out, 0)
		out = appendUint16(out, 0)
		out = append(out, qs...)
		return out, nil
	}
	if total > 4096 || seq >= total {
		return nil, fmt.Errorf("%w: bad reply seq/total %d/%d", ErrMalformed, seq, total)
	}
	qs, err := questionSection(queryMsg)
	if err != nil {
		return nil, err
	}
	rdata := make([]byte, 1+ReplyHeaderLen+len(chunk))
	rdata[0] = byte(ReplyHeaderLen + len(chunk))
	rdata[1] = Version
	rdata[2] = status
	binary.BigEndian.PutUint16(rdata[3:5], total)
	binary.BigEndian.PutUint16(rdata[5:7], seq)
	binary.BigEndian.PutUint16(rdata[7:9], mid)
	rdata[9] = 0
	rdata[10] = 0
	copy(rdata[1+ReplyHeaderLen:], chunk)
	out := make([]byte, 0, 12+len(qs)+12+2+4+2+len(rdata))
	out = appendUint16(out, binary.BigEndian.Uint16(queryMsg[0:2]))
	out = appendUint16(out, 0x8180) // QR | RD | RA
	out = appendUint16(out, 1)      // QDCOUNT
	out = appendUint16(out, 1)      // ANCOUNT
	out = appendUint16(out, 0)      // NSCOUNT
	out = appendUint16(out, 0)      // ARCOUNT
	out = append(out, qs...)
	out = appendUint16(out, 0xC00C) // answer name: pointer to question
	out = appendUint16(out, 16)     // TXT
	out = appendUint16(out, 1)      // IN
	out = appendUint32(out, ttl)
	out = appendUint16(out, uint16(len(rdata)))
	out = append(out, rdata...)
	return out, nil
}

// DecodeResponse parses a DNS response carrying one tunnel TXT answer.
func DecodeResponse(msg []byte) (Reply, error) {
	if len(msg) < 12 {
		return Reply{}, ErrMalformed
	}
	reply := Reply{ID: binary.BigEndian.Uint16(msg[0:2])}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 {
		return Reply{}, ErrMalformed
	}
	reply.Truncated = flags&0x0200 != 0
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		next, err := skipName(msg, off)
		if err != nil {
			return Reply{}, err
		}
		if next+4 > len(msg) {
			return Reply{}, ErrMalformed
		}
		off = next + 4
	}
	if reply.Truncated {
		return reply, nil
	}
	rcode := flags & 0x000F
	if an == 0 && rcode == 0 {
		reply.Ack = true
		return reply, nil
	}
	if rcode != 0 {
		return Reply{}, fmt.Errorf("%w: dns rcode %d", ErrMalformed, rcode)
	}
	for i := 0; i < an; i++ {
		next, err := skipName(msg, off)
		if err != nil {
			return Reply{}, err
		}
		off = next
		if off+10 > len(msg) {
			return Reply{}, ErrMalformed
		}
		rrType := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return Reply{}, ErrMalformed
		}
		rdata := msg[off : off+rdlen]
		off += rdlen
		if rrType != 16 {
			continue
		}
		if len(rdata) < 1 {
			continue
		}
		slen := int(rdata[0])
		if slen < ReplyHeaderLen || 1+slen > len(rdata) {
			return Reply{}, fmt.Errorf("%w: bad TXT string", ErrMalformed)
		}
		s := rdata[1 : 1+slen]
		if s[0] != Version {
			return Reply{}, fmt.Errorf("%w: unsupported version %d", ErrMalformed, s[0])
		}
		reply.Status = s[1]
		reply.Total = binary.BigEndian.Uint16(s[2:4])
		reply.Seq = binary.BigEndian.Uint16(s[4:6])
		reply.Mid = binary.BigEndian.Uint16(s[6:8])
		reply.Chunk = append([]byte(nil), s[ReplyHeaderLen:]...)
		return reply, nil
	}
	return Reply{}, fmt.Errorf("%w: no TXT answer", ErrMalformed)
}

// SplitChunks splits data into chunks of at most size bytes. Empty data yields
// one empty chunk so a message always has at least one chunk.
func SplitChunks(data []byte, size int) [][]byte {
	if size <= 0 {
		size = MaxChunkBytes
	}
	if len(data) == 0 {
		return [][]byte{{}}
	}
	out := make([][]byte, 0, (len(data)+size-1)/size)
	for off := 0; off < len(data); off += size {
		end := off + size
		if end > len(data) {
			end = len(data)
		}
		out = append(out, append([]byte(nil), data[off:end]...))
	}
	return out
}

// ParseSuffixFromURLPath converts a URL path such as "/t.example.com" into a
// tunnel domain suffix. An empty path returns "".
func ParseSuffixFromURLPath(path string) string {
	s := strings.Trim(strings.TrimSpace(path), "/")
	if s == "" {
		return ""
	}
	return strings.ReplaceAll(s, "/", ".")
}
